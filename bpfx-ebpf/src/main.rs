#![no_main]
#![no_std]
#![allow(non_camel_case_types)]

mod bindings;
mod trace_bindings;

use crate::bindings::{dentry, file, in6_addr, inode, path, renamedata};
use crate::bindings::{sock, socket, task_struct};
use aya_ebpf::helpers::r#gen::{
    bpf_d_path, bpf_get_current_task_btf, bpf_ktime_get_ns, bpf_probe_read_kernel_str,
};
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_probe_read_kernel,
    bpf_probe_read_kernel_buf, bpf_probe_read_kernel_str_bytes,
};
use aya_ebpf::macros::tracepoint;
use aya_ebpf::maps::{HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::{FEntryContext, LsmContext, TracePointContext};
use aya_ebpf::programs::{FExitContext, RetProbeContext};
use aya_ebpf::{EbpfContext, TASK_COMM_LEN};
use aya_ebpf_macros::{fentry, lsm, map};
use aya_ebpf_macros::{fexit, kretprobe};
use bpfx_common::raw::*;
use bpfx_common::raw::{IpVersion, RawProtocol};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

const HARD_LINK: u64 = 0;
const SYMBOLIC_LINK: u64 = 1;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

#[map]
static CONFIG: HashMap<u32, FileModeFilter> = HashMap::with_max_entries(1, 0);

#[map]
static TEMP: PerCpuArray<RawFileRenameEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static FILTER: HashMap<u32, FilterKey> = HashMap::with_max_entries(5, 0);

#[map]
static FILE_PATH_MAP: HashMap<u64, RawFilePath> = HashMap::with_max_entries(4 * 1024, 0);

#[map]
static PATH_BUF: PerCpuArray<[u8; 256]> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct PendingUnlink {
    dentry: u64,
    path: [u8; 256],
    file_mode: FileModeFilter,
}

#[map]
static UNLINK_PENDING: HashMap<u64, PendingUnlink> = HashMap::with_max_entries(4096, 0);

#[map]
static UNLINK_TEMP: PerCpuArray<PendingUnlink> = PerCpuArray::with_max_entries(1, 0);

#[map]
static UNLINK_NAME_TEMP: PerCpuArray<[u8; 256]> = PerCpuArray::with_max_entries(1, 0);

use aya_ebpf::helpers::r#gen::bpf_snprintf;

#[map]
static UNLINK_PARENT_TEMP: PerCpuArray<[u8; 256]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static MKDIR_PATH_MAP: LruHashMap<u64, RawFilePath> = LruHashMap::with_max_entries(4096, 0);

#[map]
static PATH_TEMP: PerCpuArray<[u8; 512]> = PerCpuArray::with_max_entries(1, 0);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawRmdirContext {
    pub file_path: [u8; 256],
    pub inode: u64,
    pub mode: u16,
    pub _padding: [u8; 6],
}

#[map]
static RMDIR_PATH_MAP: LruHashMap<u64, RawRmdirContext> = LruHashMap::with_max_entries(4096, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct PendingTruncate {
    dentry: u64,
    file: u64,
    file_path: [u8; 256],
}

#[map]
static TRUNCATE_PENDING: HashMap<u64, PendingTruncate> = HashMap::with_max_entries(4096, 0);

#[map]
static TRUNCATE_TEMP: PerCpuArray<PendingTruncate> = PerCpuArray::with_max_entries(1, 0);

#[map]
static FTRUNCATE_ACTIVE: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct PendingChown {
    path_addr: u64,
    file_path: [u8; 256],
}

#[map]
static CHOWN_PENDING: HashMap<u64, PendingChown> = HashMap::with_max_entries(4096, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct PendingChmod {
    path_addr: u64,
    file_path: [u8; 256],
}

#[map]
static CHMOD_PENDING: HashMap<u64, PendingChmod> = HashMap::with_max_entries(4096, 0);

#[repr(C)]
struct LinkPathKey {
    pid_tgid: u64,
    dentry_addr: u64,
    operation: u64,
}

#[map]
static LINK_PATHS: LruHashMap<LinkPathKey, [u8; 256]> = LruHashMap::with_max_entries(4096, 0);

#[map]
static SYMLINK_EVENT_TEMP: PerCpuArray<RawFileSymlinkEvent> = PerCpuArray::with_max_entries(1, 0);

static UNLINK_PATH_FMT: [u8; 6] = *b"%s/%s\0";
static UNLINK_ROOT_FMT: [u8; 5] = *b"%s%s\0";

pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub _pad: [u8; 8],
}

pub struct SockaddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[inline(always)]
fn collect_process_ctx() -> (u64, u32, u32, u32, u32, u32, [u8; TASK_COMM_LEN]) {
    unsafe {
        let tgid = bpf_get_current_pid_tgid();
        let pid = (tgid >> 32) as u32;
        let tid = tgid as u32;
        let timestamp = bpf_ktime_get_ns();
        let uid_gid = bpf_get_current_uid_gid();
        let uid = uid_gid as u32;
        let gid = (uid_gid >> 32) as u32;
        let task = bpf_get_current_task_btf() as *const task_struct;

        let ppid = if task.is_null() {
            0
        } else {
            match bpf_probe_read_kernel(core::ptr::addr_of!((*task).real_parent)) {
                Ok(parent) if !parent.is_null() => {
                    bpf_probe_read_kernel(core::ptr::addr_of!((*parent).tgid)).unwrap_or(0) as u32
                }
                _ => 0,
            }
        };

        let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);
        (timestamp, pid, tid, ppid, uid, gid, comm)
    }
}

#[inline(always)]
fn build_event_header(event_type: EventType) -> RawEventHeader {
    let (timestamp, pid, tid, ppid, uid, gid, comm) = collect_process_ctx();

    RawEventHeader {
        event_type,
        timestamp_ns: timestamp,
        pid,
        tid,
        ppid,
        uid,
        gid,
        comm,
    }
}

#[inline(always)]
fn sock_daddr(sock: *const sock) -> u32 {
    unsafe {
        bpf_probe_read_kernel(core::ptr::addr_of!(
            (*sock)
                .__sk_common
                .__bindgen_anon_1
                .__bindgen_anon_1
                .skc_daddr
        ))
        .unwrap_or(0)
    }
}

#[inline(always)]
fn sock_rcv_saddr(sock: *const sock) -> u32 {
    unsafe {
        bpf_probe_read_kernel(core::ptr::addr_of!(
            (*sock)
                .__sk_common
                .__bindgen_anon_1
                .__bindgen_anon_1
                .skc_rcv_saddr
        ))
        .unwrap_or(0)
    }
}

#[inline(always)]
fn sock_dport(sock: *const sock) -> u16 {
    unsafe {
        bpf_probe_read_kernel(core::ptr::addr_of!(
            (*sock)
                .__sk_common
                .__bindgen_anon_3
                .__bindgen_anon_1
                .skc_dport
        ))
        .unwrap_or(0)
    }
}

#[inline(always)]
fn sock_num(sock: *const sock) -> u16 {
    unsafe {
        bpf_probe_read_kernel(core::ptr::addr_of!(
            (*sock)
                .__sk_common
                .__bindgen_anon_3
                .__bindgen_anon_1
                .skc_num
        ))
        .unwrap_or(0)
    }
}

#[inline(always)]
fn emit_v4(
    sock: *const sock,
    retval: Option<i32>,
    protocol: u8,
    event_type: EventType,
) -> Result<i32, i32> {
    let mut events = match EVENTS.reserve::<PendingConnect>(0) {
        Some(e) => e,
        None => return Ok(0),
    };

    let header = build_event_header(event_type);
    if filter_events(FilterOwner::Network, &header, None, None) {
        events.discard(0);
        return Ok(0);
    }

    let tid = bpf_get_current_pid_tgid() as u32;

    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&sock_daddr(sock).to_ne_bytes());

    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&sock_rcv_saddr(sock).to_ne_bytes());

    events.write(PendingConnect {
        header,
        protocol: RawProtocol::try_from(protocol).unwrap(), // unwrap is fine here.
        tid,
        src_port: sock_num(sock),
        dst_port: sock_dport(sock),
        ip_version: IpVersion::V4,
        src_addr,
        dst_addr,
        retval,
    });

    events.submit(0);
    Ok(0)
}

#[inline(always)]
fn emit_v6(
    sock: *const sock,
    retval: Option<i32>,
    protocol: u8,
    event_type: EventType,
) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<PendingConnect>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        let header = build_event_header(event_type);
        if filter_events(FilterOwner::Network, &header, None, None) {
            events.discard(0);
            return Ok(0);
        }

        let tid = bpf_get_current_pid_tgid() as u32;

        let daddr = match read_v6_addr(core::ptr::addr_of!((*sock).__sk_common.skc_v6_daddr)) {
            Ok(a) => a,
            Err(_) => {
                events.discard(0);
                return Ok(0);
            }
        };

        let src_addr = match read_v6_addr(core::ptr::addr_of!((*sock).__sk_common.skc_v6_rcv_saddr))
        {
            Ok(a) => a,
            Err(_) => {
                events.discard(0);
                return Ok(0);
            }
        };

        events.write(PendingConnect {
            header,
            protocol: RawProtocol::try_from(protocol).unwrap(),
            tid,
            src_port: sock_num(sock),
            dst_port: sock_dport(sock),
            ip_version: IpVersion::V6,
            src_addr,
            dst_addr: daddr,
            retval,
        });

        events.submit(0);
    }

    Ok(0)
}

// ConnectEvent for TCP and UDP - v4
#[fexit]
pub fn tcp_v4_connect(ctx: FExitContext) -> i32 {
    match { try_tcp_v4_connect(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_tcp_v4_connect(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let sock: *const sock = ctx.arg(0);
        if sock.is_null() {
            return Ok(0);
        }

        emit_v4(sock, Some(ctx.arg(3)), 1, EventType::Connect)?;
    }

    Ok(0)
}

// AcceptEvent for TCP (Only)
#[kretprobe]
pub fn inet_csk_accept(ctx: RetProbeContext) -> i32 {
    match { try_inet_csk_accept_impl(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_inet_csk_accept_impl(ctx: RetProbeContext) -> Result<i32, i32> {
    unsafe {
        let sock: *const sock = match ctx.ret::<*const sock>() {
            Some(s) => {
                if !s.is_null() {
                    s
                } else {
                    return Ok(0);
                }
            }
            None => {
                return Ok(0);
            }
        };

        let family = match bpf_probe_read_kernel::<u16>(&(*sock).__sk_common.skc_family) {
            Ok(val) => val,
            Err(_) => {
                return Ok(0);
            }
        };

        match family {
            AF_INET => emit_v4(sock, None, 1, EventType::Accept)?,
            AF_INET6 => emit_v6(sock, None, 1, EventType::Accept)?,
            _ => {
                return Ok(0);
            }
        };
    }

    Ok(0)
}

// CloseEvent for TCP - v4 and v6
#[fexit]
pub fn tcp_close(ctx: FExitContext) -> i32 {
    match { try_tcp_close(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_tcp_close(ctx: FExitContext) -> Result<i32, i32> {
    let sock: *const sock = unsafe { ctx.arg(0) };

    let family = match unsafe { bpf_probe_read_kernel::<u16>(&(*sock).__sk_common.skc_family) } {
        Ok(val) => val,
        Err(_) => {
            return Ok(0);
        }
    };

    match family {
        AF_INET => emit_v4(sock, None, 1, EventType::Close)?,
        AF_INET6 => emit_v6(sock, None, 1, EventType::Close)?,
        _ => return Ok(0),
    };

    Ok(0)
}

#[fexit]
pub fn udp_destroy_sock(ctx: FExitContext) -> i32 {
    match { try_udp_destroy_sock(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_udp_destroy_sock(ctx: FExitContext) -> Result<i32, i32> {
    let sock: *const sock = unsafe { ctx.arg(0) };
    if sock.is_null() {
        return Ok(0);
    }

    let family = match unsafe { bpf_probe_read_kernel::<u16>(&(*sock).__sk_common.skc_family) } {
        Ok(val) => val,
        Err(_) => {
            return Ok(0);
        }
    };

    match family {
        AF_INET => emit_v4(sock, None, 2, EventType::Close)?,
        AF_INET6 => emit_v6(sock, None, 2, EventType::Close)?,
        _ => return Ok(0),
    };

    Ok(0)
}

// ConnectEvent for TCP and UDP - v6
#[fexit]
pub fn tcp_v6_connect(ctx: FExitContext) -> i32 {
    match { try_tcp_v6_connect(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_tcp_v6_connect(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let sock: *const sock = ctx.arg(0);
        if sock.is_null() {
            return Ok(0);
        }

        emit_v6(sock, Some(ctx.arg(3)), 1, EventType::Connect)
    }
}

#[inline(always)]
fn read_v6_addr(field_ptr: *const in6_addr) -> Result<[u8; 16], i32> {
    unsafe {
        match bpf_probe_read_kernel(field_ptr) {
            Ok(i) => Ok(i.in6_u.u6_addr8),
            Err(_) => Err(0),
        }
    }
}

#[fexit]
pub fn udp_connect(ctx: FExitContext) -> i32 {
    match { try_udp_connect(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_udp_connect(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let sock: *const sock = ctx.arg(0);
        if sock.is_null() {
            return Ok(0);
        }

        emit_v4(sock, Some(ctx.arg(3)), 2, EventType::Connect)?;
    }

    Ok(0)
}

#[fexit]
pub fn udpv6_connect(ctx: FExitContext) -> i32 {
    match { try_udpv6_connect(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_udpv6_connect(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let sock: *const sock = ctx.arg(0);
        if sock.is_null() {
            return Ok(0);
        }

        emit_v6(sock, Some(ctx.arg(3)), 2, EventType::Connect)
    }
}

#[inline(always)]
fn read_network_endpoints(sk: *const sock) -> Result<RawNetworkEndpoints, i32> {
    if sk.is_null() {
        return Err(-22);
    }

    unsafe {
        let family = bpf_probe_read_kernel(core::ptr::addr_of!((*sk).__sk_common.skc_family))
            .map_err(|_| -14)?;

        let (ip_version, src_addr, dst_addr) = match family {
            AF_INET => {
                let mut src = [0; 16];
                let mut dst = [0; 16];

                src[..4].copy_from_slice(&sock_rcv_saddr(sk).to_ne_bytes());
                dst[..4].copy_from_slice(&sock_daddr(sk).to_ne_bytes());

                (IpVersion::V4, src, dst)
            }
            AF_INET6 => {
                let src = read_v6_addr(core::ptr::addr_of!((*sk).__sk_common.skc_v6_rcv_saddr))
                    .map_err(|_| -14)?;

                let dst = read_v6_addr(core::ptr::addr_of!((*sk).__sk_common.skc_v6_daddr))
                    .map_err(|_| -14)?;

                (IpVersion::V6, src, dst)
            }
            _ => return Err(-97),
        };

        Ok(RawNetworkEndpoints {
            src_addr,
            dst_addr,
            src_port: sock_num(sk),
            dst_port: sock_dport(sk),
            ip_version,
        })
    }
}

#[fexit]
pub fn tcp_sendmsg_exit(ctx: FExitContext) -> i32 {
    emit_send(&ctx, 1)
}

#[fexit]
pub fn udp_sendmsg_exit(ctx: FExitContext) -> i32 {
    emit_send(&ctx, 2)
}

#[inline(always)]
fn emit_send(ctx: &FExitContext, protocol: u8) -> i32 {
    let key = bpf_get_current_pid_tgid();

    let start = if protocol == 1 {
        let start = unsafe { TCP_SENDMSG_START.get(&key).copied() };
        let _ = TCP_SENDMSG_START.remove(&key);
        start
    } else {
        let start = unsafe { UDP_SENDMSG_START.get(&key).copied() };
        let _ = UDP_SENDMSG_START.remove(&key);
        start
    };

    let duration_ns = start.map(|start| unsafe { bpf_ktime_get_ns() }.saturating_sub(start));

    let header = build_event_header(EventType::Send);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return 0;
    }

    let Ok(protocol) = RawProtocol::try_from(protocol) else {
        return 0;
    };

    let sk: *const sock = unsafe { ctx.arg(0) };
    let Ok(endpoints) = read_network_endpoints(sk) else {
        return 0;
    };

    let requested_len: usize = unsafe { ctx.arg(2) };
    let retval: i32 = unsafe { ctx.arg(3) };

    if let Some(mut entry) = EVENTS.reserve::<RawSendEvent>(0) {
        entry.write(RawSendEvent {
            duration_ns,
            header,
            protocol,
            endpoints,
            requested_len: requested_len as u64,
            retval,
        });

        entry.submit(0);
    }

    0
}

#[fexit]
pub fn tcp_recvmsg_exit(ctx: FExitContext) -> i32 {
    emit_receive(&ctx, 1, 3, 4)
}

#[fexit]
pub fn udp_recvmsg_exit(ctx: FExitContext) -> i32 {
    emit_receive(&ctx, 2, 3, 4)
}

#[inline(always)]
fn emit_receive(ctx: &FExitContext, protocol: u8, flags_arg: usize, retval_arg: usize) -> i32 {
    let key = bpf_get_current_pid_tgid();

    let start = if protocol == 1 {
        let start = unsafe { TCP_RECVMSG_START.get(&key).copied() };
        let _ = TCP_RECVMSG_START.remove(&key);
        start
    } else {
        let start = unsafe { UDP_RECVMSG_START.get(&key).copied() };
        let _ = UDP_RECVMSG_START.remove(&key);
        start
    };

    let duration_ns = start.map(|start| unsafe { bpf_ktime_get_ns() }.saturating_sub(start));

    let header = build_event_header(EventType::Receive);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return 0;
    }

    let Ok(protocol) = RawProtocol::try_from(protocol) else {
        return 0;
    };

    let sk: *const sock = unsafe { ctx.arg(0) };
    let Ok(endpoints) = read_network_endpoints(sk) else {
        return 0;
    };

    let requested_len: usize = unsafe { ctx.arg(2) };
    let flags: i32 = unsafe { ctx.arg(flags_arg) };
    let retval: i32 = unsafe { ctx.arg(retval_arg) };

    if let Some(mut entry) = EVENTS.reserve::<RawReceiveEvent>(0) {
        entry.write(RawReceiveEvent {
            duration_ns,
            header,
            protocol,
            endpoints,
            requested_len: requested_len as u64,
            flags,
            retval,
        });

        entry.submit(0);
    }

    0
}

type RetransmitTrace = trace_bindings::trace_event_raw_tcp_retransmit_skb;
type StateChangeTrace = trace_bindings::trace_event_raw_inet_sock_set_state;

macro_rules! trace_field {
    ($data:expr, $field:ident) => {
        bpf_probe_read_kernel(core::ptr::addr_of!((*$data).$field)).map_err(|_| -14)?
    };
}

macro_rules! trace_endpoints {
    ($data:expr) => {{
        let family: u16 = trace_field!($data, family);

        let (ip_version, src_addr, dst_addr) = match family {
            AF_INET => {
                let src: [u8; 4] = trace_field!($data, saddr);
                let dst: [u8; 4] = trace_field!($data, daddr);

                let mut src_addr = [0; 16];
                let mut dst_addr = [0; 16];

                src_addr[..4].copy_from_slice(&src);
                dst_addr[..4].copy_from_slice(&dst);

                (IpVersion::V4, src_addr, dst_addr)
            }
            AF_INET6 => (
                IpVersion::V6,
                trace_field!($data, saddr_v6),
                trace_field!($data, daddr_v6),
            ),
            _ => return Err(-97),
        };

        let dst_port: u16 = trace_field!($data, dport);

        RawNetworkEndpoints {
            src_addr,
            dst_addr,
            src_port: trace_field!($data, sport),
            dst_port: dst_port.to_be(),
            ip_version,
        }
    }};
}

#[tracepoint]
pub fn tcp_retransmit_skb(ctx: TracePointContext) -> u32 {
    let _ = try_tcp_retransmit_skb(&ctx);
    0
}

#[inline(always)]
fn try_tcp_retransmit_skb(ctx: &TracePointContext) -> Result<(), i32> {
    let header = build_event_header(EventType::TcpRetransmit);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return Ok(());
    }

    let record = unsafe {
        let data = ctx.as_ptr().cast::<RetransmitTrace>();

        RawTcpRetransmitEvent {
            header,
            endpoints: trace_endpoints!(data),
            state: trace_field!(data, state),
        }
    };

    if let Some(mut entry) = EVENTS.reserve::<RawTcpRetransmitEvent>(0) {
        entry.write(record);
        entry.submit(0);
    }

    Ok(())
}

#[tracepoint]
pub fn inet_sock_set_state(ctx: TracePointContext) -> u32 {
    let _ = try_inet_sock_set_state(&ctx);
    0
}

#[inline(always)]
fn try_inet_sock_set_state(ctx: &TracePointContext) -> Result<(), i32> {
    let record = unsafe {
        let data = ctx.as_ptr().cast::<StateChangeTrace>();
        let protocol = trace_field!(data, protocol) as u16;

        if protocol != 6 {
            return Ok(());
        }

        let header = build_event_header(EventType::TcpStateChange);
        if filter_events(FilterOwner::Network, &header, None, None) {
            return Ok(());
        }

        RawTcpStateChangeEvent {
            header,
            endpoints: trace_endpoints!(data),
            old_state: trace_field!(data, oldstate),
            new_state: trace_field!(data, newstate),
        }
    };

    if let Some(mut entry) = EVENTS.reserve::<RawTcpStateChangeEvent>(0) {
        entry.write(record);
        entry.submit(0);
    }

    Ok(())
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    match { try_sched_process_exec(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_sched_process_exec(ctx: TracePointContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawProcessStartEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::ProcessStart);
        if filter_events(FilterOwner::Process, &header, None, None) {
            events.discard(0);
            return Ok(0);
        }

        let data_loc: u32 = match ctx.read_at(8) {
            Ok(v) => v,
            Err(_) => {
                events.discard(0);
                return Ok(0);
            }
        };

        let offset = (data_loc & 0xffff) as usize;
        let p = (ctx.as_ptr() as *const u8).add(offset);

        let mut filename = [0u8; 256];

        bpf_probe_read_kernel_str(
            filename.as_mut_ptr() as *mut _,
            filename.len() as u32,
            p as *const _,
        );

        events.write(RawProcessStartEvent { header, filename });

        events.submit(0);
    }

    Ok(0)
}

#[fentry]
fn do_group_exit(ctx: FEntryContext) -> i32 {
    match { try_do_group_exit(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_do_group_exit(ctx: FEntryContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawProcessExitEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::ProcessExit);
        if filter_events(FilterOwner::Process, &header, None, None) {
            events.discard(0);
            return Ok(0);
        }

        let exit_code: i32 = ctx.arg(0);

        events.write(RawProcessExitEvent { header, exit_code });

        events.submit(0);
    }

    Ok(0)
}

#[lsm]
fn file_open(ctx: LsmContext) -> i32 {
    match { try_file_open(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_file_open(ctx: LsmContext) -> Result<i32, i32> {
    unsafe {
        let file: *const file = ctx.arg(0);
        if file.is_null() {
            return Ok(0);
        }

        let path_buf = match PATH_BUF.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return Ok(0),
        };

        let path =
            core::ptr::addr_of!((*file).__bindgen_anon_1.f_path) as *mut aya_ebpf::bindings::path;

        path_buf.fill(0);

        let ret = bpf_d_path(path, path_buf.as_mut_ptr() as *mut _, path_buf.len() as u32);

        if ret < 0 {
            return Ok(0);
        }

        let key = file as u64;

        let value = RawFilePath {
            filepath: *path_buf,
        };

        let _ = FILE_PATH_MAP.insert(&key, &value, 0);
    }

    Ok(0)
}

const FMODE_CREATED: u32 = 0x100000;
const MAX_ERRNO: u64 = 4095;

#[fexit]
fn do_filp_open(ctx: FExitContext) -> i32 {
    match try_do_filp_open(ctx) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_do_filp_open(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawFileCreateEvent>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        let file: *const file = ctx.arg(3);
        let key = file as u64;

        if file.is_null() || key >= u64::MAX - MAX_ERRNO + 1 {
            events.discard(0);
            return Ok(0);
        }

        if (*file).f_mode & FMODE_CREATED == 0 {
            events.discard(0);
            return Ok(0);
        }

        let output = capture_file(file);

        if !output.0 {
            events.discard(0);
            return Ok(0);
        }

        let header = build_event_header(EventType::FileCreate);

        let file_path = match FILE_PATH_MAP.get(&key) {
            Some(val) => val.filepath,
            None => {
                events.discard(0);
                return Ok(0);
            }
        };

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            events.discard(0);
            return Ok(0);
        }

        events.write(RawFileCreateEvent {
            header,
            file_path,
            file_mode: output.1,
            inode: (*(*file).f_inode).i_ino,
            retval: 0,
            flags: (*file).f_flags,
        });

        events.submit(0);
    }

    Ok(0)
}

#[inline(always)]
fn resolve_path(
    parent: *const path,
    target: *const dentry,
    buf: &mut [u8; 256],
) -> Result<usize, i32> {
    unsafe {
        if parent.is_null() || target.is_null() {
            return Err(-22);
        }

        // PATH_TEMP is 512 bytes.
        let path_temp = match PATH_TEMP.get_ptr_mut(0) {
            Some(p) => &mut *p,
            None => return Err(-12),
        };

        let ptr = path_temp.as_mut_ptr();

        // Constant-size zeroing: everything past the path stays 0.
        *path_temp = [0u8; 512];

        let name = bpf_probe_read_kernel(core::ptr::addr_of!((*target).__bindgen_anon_1.d_name))
            .map_err(|_| -14)?;

        let nlen_raw = name.__bindgen_anon_1.__bindgen_anon_1.len;
        if nlen_raw == 0 || nlen_raw > 253 {
            return Err(-36);
        }

        let nlen = (nlen_raw & 0xff) as u32;

        // Parent path, right-aligned in path_temp[256-n .. 256), NUL at path_temp[255].
        let n = bpf_d_path(parent as *mut _, ptr as *mut _, 256);
        if n < 2 || n > 256 {
            return Err(-36);
        }

        let n = (n as u32) & 0x1ff;
        let start = 256 - n; // 0..=254

        let len: u32;
        if n == 2 {
            // Parent is "/" - reuse the NUL slot.
            let dst = core::slice::from_raw_parts_mut(ptr.add(255), nlen as usize);
            bpf_probe_read_kernel_buf(name.name, dst).map_err(|_| -14)?;

            len = 1 + nlen;
        } else {
            *ptr.add(255) = b'/';

            let dst = core::slice::from_raw_parts_mut(ptr.add(256), nlen as usize);
            bpf_probe_read_kernel_buf(name.name, dst).map_err(|_| -14)?;

            len = n + nlen;
        }

        // Keep at least one trailing NUL inside the 256-byte window.
        if len > 255 {
            return Err(-36);
        }

        // Constant 256-byte copy: source extent is start (<= 254) + 256 = 510 < 512.
        bpf_probe_read_kernel_buf(ptr.add((start & 0xff) as usize).cast_const(), buf)
            .map_err(|_| -14)?;

        Ok(len as usize)
    }
}

#[lsm(hook = "path_mkdir", sleepable)]
pub fn path_mkdir(ctx: LsmContext) -> i32 {
    let _ = try_path_mkdir(&ctx);
    0
}

fn try_path_mkdir(ctx: &LsmContext) -> Result<i32, i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();

        let _ = MKDIR_PATH_MAP.remove(&key);

        let parent: *const path = ctx.arg(0);
        let target: *const dentry = ctx.arg(1);

        let path_buf = match PATH_BUF.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return Ok(0),
        };

        if resolve_path(parent, target, path_buf).is_err() {
            return Ok(0);
        }

        let value = RawFilePath {
            filepath: *path_buf,
        };

        let _ = MKDIR_PATH_MAP.insert(&key, &value, 0);
    }

    Ok(0)
}

#[fexit]
fn vfs_mkdir(ctx: FExitContext) -> i32 {
    match try_vfs_mkdir(ctx) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vfs_mkdir(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();

        let file_path = match MKDIR_PATH_MAP.get(&key) {
            Some(value) => value.filepath,
            None => return Ok(0),
        };

        let _ = MKDIR_PATH_MAP.remove(&key);

        let result: *const dentry = ctx.arg(4);

        if result.is_null() {
            return Ok(0);
        }

        let (inode, mode, retval) = if result as u64 >= u64::MAX - 4094 {
            let retval = result as i64 as i32;
            let mode: u16 = ctx.arg(3);

            (0u64, mode, retval)
        } else {
            let inode = (*result).d_inode;

            if inode.is_null() {
                return Ok(0);
            }

            ((*inode).i_ino, (*inode).i_mode, 0i32)
        };

        let header = build_event_header(EventType::Mkdir);

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            return Ok(0);
        }

        let mut events = match EVENTS.reserve::<RawMkdirEvent>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        events.write(RawMkdirEvent {
            header,
            file_path,
            inode,
            mode,
            retval,
        });

        events.submit(0);
    }

    Ok(0)
}

#[lsm(hook = "path_rmdir", sleepable)]
pub fn path_rmdir(ctx: LsmContext) -> i32 {
    let _ = try_path_rmdir(&ctx);
    0
}

fn try_path_rmdir(ctx: &LsmContext) -> Result<i32, i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();

        let _ = RMDIR_PATH_MAP.remove(&key);

        let parent: *const path = ctx.arg(0);
        let target: *const dentry = ctx.arg(1);

        if parent.is_null() || target.is_null() {
            return Ok(0);
        }

        let inode =
            bpf_probe_read_kernel(core::ptr::addr_of!((*target).d_inode)).map_err(|_| -14)?;

        if inode.is_null() {
            return Ok(0);
        }

        let ino = bpf_probe_read_kernel(core::ptr::addr_of!((*inode).i_ino)).map_err(|_| -14)?;

        let mode = bpf_probe_read_kernel(core::ptr::addr_of!((*inode).i_mode)).map_err(|_| -14)?;

        let path_buf = match PATH_BUF.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return Ok(0),
        };

        if resolve_path(parent, target, path_buf).is_err() {
            return Ok(0);
        }

        let value = RawRmdirContext {
            file_path: *path_buf,
            inode: ino,
            mode,
            _padding: [0; 6],
        };

        let _ = RMDIR_PATH_MAP.insert(&key, &value, 0);
    }

    Ok(0)
}

#[fexit]
fn vfs_rmdir(ctx: FExitContext) -> i32 {
    match try_vfs_rmdir(ctx) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vfs_rmdir(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();

        let value = match RMDIR_PATH_MAP.get(&key) {
            Some(value) => *value,
            None => return Ok(0),
        };

        let _ = RMDIR_PATH_MAP.remove(&key);

        let retval: i32 = ctx.arg(3);

        let header = build_event_header(EventType::Rmdir);

        if filter_events(FilterOwner::File, &header, Some(&value.file_path), None) {
            return Ok(0);
        }

        let mut events = match EVENTS.reserve::<RawRmdirEvent>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        events.write(RawRmdirEvent {
            header,
            file_path: value.file_path,
            inode: value.inode,
            mode: value.mode,
            retval,
        });

        events.submit(0);
    }

    Ok(0)
}

#[fexit]
fn security_path_rmdir_exit(ctx: FExitContext) -> i32 {
    unsafe {
        let retval: i32 = ctx.arg(2);

        if retval != 0 {
            let key = bpf_get_current_pid_tgid();
            let _ = RMDIR_PATH_MAP.remove(&key);
        }

        0
    }
}

#[fexit]
fn vfs_open(ctx: FExitContext) -> i32 {
    match { try_vfs_open(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[fexit]
fn vfs_fsync_range_exit(ctx: FExitContext) -> i32 {
    let _ = try_vfs_fsync_range_exit(&ctx);
    0
}

#[inline(always)]
fn try_vfs_fsync_range_exit(ctx: &FExitContext) -> Result<(), i32> {
    unsafe {
        let filp: *const file = ctx.arg(0);
        if filp.is_null() {
            return Ok(());
        }

        let inode_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*filp).f_inode)).map_err(|_| -14)?;

        if inode_ptr.is_null() {
            return Ok(());
        }

        let inode =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_ino)).map_err(|_| -14)? as u64;

        let mode: u16 =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_mode)).map_err(|_| -14)?;

        let start: i64 = ctx.arg(1);
        let end: i64 = ctx.arg(2);
        let datasync: i32 = ctx.arg(3);
        let retval: i32 = ctx.arg(4);

        let header = build_event_header(EventType::FileSync);

        if filter_events(FilterOwner::File, &header, None, None) {
            return Ok(());
        }

        let Some(mut entry) = EVENTS.reserve::<RawFileSyncEvent>(0) else {
            return Ok(());
        };

        entry.write(RawFileSyncEvent {
            header,
            file_path: [0; 256],
            inode,
            start,
            end,
            datasync,
            retval,
            mode,
        });

        entry.submit(0);
    }

    Ok(())
}

fn try_vfs_open(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawFileOpenEvent>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::FileOpen);

        let file: *const file = ctx.arg(1);

        if file.is_null() {
            events.discard(0);
            return Ok(0);
        }

        let output = capture_file(file);

        if !output.0 {
            events.discard(0);
            return Ok(0);
        }

        let flags = (*file).f_flags;
        let key = file as u64;

        let file_path = if let Some(val) = FILE_PATH_MAP.get(&key) {
            val.filepath
        } else {
            events.discard(0);
            return Ok(0);
        };

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            events.discard(0);
            return Ok(0);
        }

        events.write(RawFileOpenEvent {
            header,
            file_path,
            file_mode: output.1,
            inode: (*(*file).f_inode).i_ino,
            retval: ctx.arg(2),
            flags,
        });

        events.submit(0);
    }

    Ok(0)
}

#[fexit]
pub fn __fput(ctx: FExitContext) -> i32 {
    match try_fput(ctx) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_fput(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let file: *const file = ctx.arg(0);
        let key = file as u64;
        let _ = FILE_PATH_MAP.remove(&key);
    }

    Ok(0)
}

#[fexit]
pub fn filp_close(ctx: FExitContext) -> i32 {
    match try_flip_close(ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_flip_close(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawFileCloseEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::FileClose);

        let file: *const file = ctx.arg(0);

        if file.is_null() {
            events.discard(0);
            return Ok(0);
        }

        let flags = (*file).f_flags;

        let output = capture_file(file);

        if !output.0 {
            events.discard(0);
            return Ok(0);
        }

        if file.is_null() {
            events.discard(0);
            return Ok(0);
        }

        let key = file as u64;

        let file_path = if let Some(val) = FILE_PATH_MAP.get(&key) {
            val.filepath
        } else {
            events.discard(0);
            return Ok(0);
        };

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            events.discard(0);
            return Ok(0);
        }

        events.write(RawFileCloseEvent {
            header,
            file_path,
            file_mode: output.1,
            inode: (*(*file).f_inode).i_ino,
            retval: ctx.arg(2),
            flags,
        });

        events.submit(0);
    }

    Ok(0)
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> i32 {
    match { try_sched_process_fork(ctx) } {
        Ok(e) => e,
        Err(_) => 0,
    }
}

fn try_sched_process_fork(ctx: TracePointContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawProcessForkEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::ProcessFork);
        if filter_events(FilterOwner::Process, &header, None, None) {
            events.discard(0);
            return Ok(0);
        }

        let data_loc: u32 = match ctx.read_at(16) {
            Ok(e) => e,
            Err(_) => {
                events.discard(0);
                return Ok(0);
            }
        };

        let child_pid: u32 = match ctx.read_at(20) {
            Ok(v) => v,
            Err(_) => {
                events.discard(0);
                return Ok(0);
            }
        };

        let offset = (data_loc & 0xffff) as usize;
        let ptr = (ctx.as_ptr() as *const u8).add(offset);

        let mut child_comm = [0u8; TASK_COMM_LEN];

        bpf_probe_read_kernel_str(
            child_comm.as_mut_ptr() as *mut _,
            child_comm.len() as u32,
            ptr as *const _,
        );

        events.write(RawProcessForkEvent {
            parent: header,
            child_pid,
            child_comm,
        });

        events.submit(0);
    }

    Ok(0)
}

#[fentry]
fn vfs_truncate_enter(ctx: FEntryContext) -> i32 {
    let _ = try_vfs_truncate_enter(&ctx);
    0
}

#[inline(always)]
fn try_vfs_truncate_enter(ctx: &FEntryContext) -> Result<(), i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();
        let _ = TRUNCATE_PENDING.remove(&key);

        let target: *const path = ctx.arg(0);
        if target.is_null() {
            return Ok(());
        }

        let target_dentry =
            bpf_probe_read_kernel(core::ptr::addr_of!((*target).dentry)).map_err(|_| -14)?;

        if target_dentry.is_null() {
            return Ok(());
        }

        let temp = PATH_TEMP.get_ptr_mut(0).ok_or(-12)?;
        let temp_ptr = (*temp).as_mut_ptr();

        let len = bpf_d_path(target.cast_mut().cast(), temp_ptr.cast(), 256);
        if len <= 0 || len > 256 {
            return Ok(());
        }

        save_truncate_path(key, target_dentry, 0, temp_ptr, len as usize)
    }
}

#[inline(always)]
unsafe fn save_truncate_path(
    key: u64,
    target: *const dentry,
    file_addr: u64,
    source: *const u8,
    len: usize,
) -> Result<(), i32> {
    unsafe {
        let pending = &mut *TRUNCATE_TEMP.get_ptr_mut(0).ok_or(-12)?;
        pending.dentry = target as u64;
        pending.file = file_addr;
        pending.file_path = [0; 256];

        // Both callers bound len to 1..=256. Copy through the NUL and
        // keep the remaining bytes zero for exact path filtering.
        let dst = core::slice::from_raw_parts_mut(pending.file_path.as_mut_ptr(), len);
        bpf_probe_read_kernel_buf(source, dst).map_err(|_| -14)?;

        let _ = TRUNCATE_PENDING.insert(&key, pending, 0);
        Ok(())
    }
}

#[fexit]
fn do_truncate_exit(ctx: FExitContext) -> i32 {
    let _ = try_do_truncate_exit(&ctx);
    0
}

#[inline(always)]
fn try_do_truncate_exit(ctx: &FExitContext) -> Result<(), i32> {
    unsafe {
        let target: *const dentry = ctx.arg(1);
        if target.is_null() {
            return Ok(());
        }

        let filp: *const file = ctx.arg(4);

        let file_path = if filp.is_null() {
            let key = bpf_get_current_pid_tgid();

            let Some(pending) = TRUNCATE_PENDING.get(&key) else {
                return Ok(());
            };

            if pending.dentry != target as u64 {
                return Ok(());
            }

            let file_path = pending.file_path;
            let _ = TRUNCATE_PENDING.remove(&key);
            file_path
        } else {
            [0u8; 256]
        };

        let inode_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*target).d_inode)).map_err(|_| -14)?;

        if inode_ptr.is_null() {
            return Ok(());
        }

        let inode =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_ino)).map_err(|_| -14)? as u64;

        let mode: u16 =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_mode)).map_err(|_| -14)?;

        let requested_size: i64 = ctx.arg(2);
        let retval: i32 = ctx.arg(5);

        let header = build_event_header(EventType::Truncate);

        let filter_path = if filp.is_null() {
            Some(&file_path)
        } else {
            None
        };

        if filter_events(FilterOwner::File, &header, filter_path, None) {
            return Ok(());
        }

        let Some(mut entry) = EVENTS.reserve::<RawFileTruncateEvent>(0) else {
            return Ok(());
        };

        entry.write(RawFileTruncateEvent {
            header,
            file_path,
            inode,
            mode,
            requested_size,
            retval,
        });

        entry.submit(0);

        Ok(())
    }
}

#[fexit]
fn vfs_truncate_exit(_ctx: FExitContext) -> i32 {
    let key = bpf_get_current_pid_tgid();
    let _ = TRUNCATE_PENDING.remove(&key);
    0
}

#[fexit]
fn do_ftruncate_cleanup(ctx: FExitContext) -> i32 {
    unsafe {
        let key = bpf_get_current_pid_tgid();
        let filp: *const file = ctx.arg(0);

        if let Some(pending) = TRUNCATE_PENDING.get(&key) {
            if pending.file == filp as u64 {
                let _ = TRUNCATE_PENDING.remove(&key);
            }
        }

        let _ = FTRUNCATE_ACTIVE.remove(&key);
        0
    }
}

#[lsm(hook = "path_chown", sleepable)]
pub fn path_chown(ctx: LsmContext) -> i32 {
    unsafe {
        let previous_ret: i32 = ctx.arg(3);

        let key = bpf_get_current_pid_tgid();
        let _ = CHOWN_PENDING.remove(&key);

        if previous_ret == 0 {
            let _ = try_capture_path_chown(&ctx, key);
        }

        previous_ret
    }
}

#[inline(always)]
fn try_capture_path_chown(ctx: &LsmContext, key: u64) -> Result<(), i32> {
    unsafe {
        let target: *const path = ctx.arg(0);
        if target.is_null() {
            return Ok(());
        }

        let temp = PATH_TEMP.get_ptr_mut(0).ok_or(-12)?;
        let temp_ptr = (*temp).as_mut_ptr();

        let len = bpf_d_path(target.cast_mut().cast(), temp_ptr.cast(), 256);
        if len <= 0 || len > 256 {
            return Ok(());
        }

        let path_buf = &mut *PATH_BUF.get_ptr_mut(0).ok_or(-12)?;
        *path_buf = [0; 256];

        // Copy the NUL too, keeping the remaining bytes zero for path filters.
        let dst = core::slice::from_raw_parts_mut(path_buf.as_mut_ptr(), len as usize);
        bpf_probe_read_kernel_buf(temp_ptr.cast_const(), dst).map_err(|_| -14)?;

        let pending = PendingChown {
            path_addr: target as u64,
            file_path: *path_buf,
        };

        let _ = CHOWN_PENDING.insert(&key, &pending, 0);
        Ok(())
    }
}

#[fexit]
fn chown_common_exit(ctx: FExitContext) -> i32 {
    let _ = try_chown_common_exit(&ctx);
    0
}

#[inline(always)]
fn try_chown_common_exit(ctx: &FExitContext) -> Result<(), i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();
        let target: *const path = ctx.arg(0);

        let mut file_path = [0u8; 256];
        let mut has_path = false;

        if let Some(pending) = CHOWN_PENDING.get(&key) {
            if !target.is_null() && pending.path_addr == target as u64 {
                file_path = pending.file_path;
                has_path = true;
            }

            let _ = CHOWN_PENDING.remove(&key);
        }

        if target.is_null() {
            return Ok(());
        }

        let dentry_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*target).dentry)).map_err(|_| -14)?;

        if dentry_ptr.is_null() {
            return Ok(());
        }

        let inode_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*dentry_ptr).d_inode)).map_err(|_| -14)?;

        if inode_ptr.is_null() {
            return Ok(());
        }

        let inode =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_ino)).map_err(|_| -14)? as u64;

        let requested_uid: u32 = ctx.arg(1);
        let requested_gid: u32 = ctx.arg(2);
        let retval: i32 = ctx.arg(3);

        let header = build_event_header(EventType::FileChown);
        let filter_path = if has_path { Some(&file_path) } else { None };

        if filter_events(FilterOwner::File, &header, filter_path, None) {
            return Ok(());
        }

        let Some(mut entry) = EVENTS.reserve::<RawFileChownEvent>(0) else {
            return Ok(());
        };

        entry.write(RawFileChownEvent {
            header,
            file_path,
            inode,
            requested_uid,
            requested_gid,
            retval,
        });

        entry.submit(0);
    }

    Ok(())
}

#[lsm(hook = "path_chmod", sleepable)]
pub fn path_chmod(ctx: LsmContext) -> i32 {
    unsafe {
        let previous_ret: i32 = ctx.arg(2);
        let key = bpf_get_current_pid_tgid();

        let _ = CHMOD_PENDING.remove(&key);

        if previous_ret == 0 {
            let _ = try_capture_path_chmod(&ctx, key);
        }

        previous_ret
    }
}

#[inline(always)]
fn try_capture_path_chmod(ctx: &LsmContext, key: u64) -> Result<(), i32> {
    unsafe {
        let target: *const path = ctx.arg(0);
        if target.is_null() {
            return Ok(());
        }

        let scratch = PATH_TEMP.get_ptr_mut(0).ok_or(-12)?;
        let scratch_ptr = (*scratch).as_mut_ptr();

        let len = bpf_d_path(target.cast_mut().cast(), scratch_ptr.cast(), 256);
        if len <= 0 || len > 256 {
            return Ok(());
        }

        let path_buf = &mut *PATH_BUF.get_ptr_mut(0).ok_or(-12)?;
        *path_buf = [0; 256];

        // Copy through the NUL and leave the rest zeroed for exact-path filters.
        let dst = core::slice::from_raw_parts_mut(path_buf.as_mut_ptr(), len as usize);
        bpf_probe_read_kernel_buf(scratch_ptr.cast_const(), dst).map_err(|_| -14)?;

        let pending = PendingChmod {
            path_addr: target as u64,
            file_path: *path_buf,
        };

        let _ = CHMOD_PENDING.insert(&key, &pending, 0);
        Ok(())
    }
}

#[fexit]
fn chmod_common_exit(ctx: FExitContext) -> i32 {
    let _ = try_chmod_common_exit(&ctx);
    0
}

#[inline(always)]
fn try_chmod_common_exit(ctx: &FExitContext) -> Result<(), i32> {
    unsafe {
        let key = bpf_get_current_pid_tgid();
        let target: *const path = ctx.arg(0);

        let mut file_path = [0u8; 256];
        let mut has_path = false;

        if let Some(pending) = CHMOD_PENDING.get(&key) {
            if !target.is_null() && pending.path_addr == target as u64 {
                file_path = pending.file_path;
                has_path = true;
            }

            let _ = CHMOD_PENDING.remove(&key);
        }

        if target.is_null() {
            return Ok(());
        }

        let dentry_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*target).dentry)).map_err(|_| -14)?;

        if dentry_ptr.is_null() {
            return Ok(());
        }

        let inode_ptr =
            bpf_probe_read_kernel(core::ptr::addr_of!((*dentry_ptr).d_inode)).map_err(|_| -14)?;

        if inode_ptr.is_null() {
            return Ok(());
        }

        let inode =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_ino)).map_err(|_| -14)? as u64;

        let inode_mode: u16 =
            bpf_probe_read_kernel(core::ptr::addr_of!((*inode_ptr).i_mode)).map_err(|_| -14)?;

        let mode: u16 = ctx.arg(1);
        let requested_mode = mode & 0o7777;
        let retval: i32 = ctx.arg(2);

        let header = build_event_header(EventType::FileChmod);
        let filter_path = if has_path { Some(&file_path) } else { None };

        if filter_events(FilterOwner::File, &header, filter_path, None) {
            return Ok(());
        }

        let Some(mut entry) = EVENTS.reserve::<RawFileChmodEvent>(0) else {
            return Ok(());
        };

        entry.write(RawFileChmodEvent {
            header,
            file_path,
            inode,
            requested_mode,
            inode_mode,
            retval,
        });

        entry.submit(0);

        Ok(())
    }
}

#[inline(always)]
fn link_path_key(child: *const dentry, operation: u64) -> LinkPathKey {
    LinkPathKey {
        pid_tgid: bpf_get_current_pid_tgid(),
        dentry_addr: child as u64,
        operation,
    }
}

#[inline(always)]
fn capture_link_path(parent: *const path, child: *const dentry, operation: u64, previous_ret: i32) {
    let key = link_path_key(child, operation);
    let _ = LINK_PATHS.remove(&key);

    if previous_ret != 0 || parent.is_null() || child.is_null() {
        return;
    }

    let Some(path_ptr) = PATH_BUF.get_ptr_mut(0) else {
        return;
    };

    unsafe {
        let path_buf = &mut *path_ptr;

        if resolve_path(parent, child, path_buf).is_ok() {
            let _ = LINK_PATHS.insert(&key, path_buf, 0);
        }
    }
}

#[lsm(hook = "path_link", sleepable)]
pub fn path_link(ctx: LsmContext) -> i32 {
    unsafe {
        let previous_ret: i32 = ctx.arg(3);

        capture_link_path(ctx.arg(1), ctx.arg(2), HARD_LINK, previous_ret);

        previous_ret
    }
}

#[lsm(hook = "path_symlink", sleepable)]
pub fn path_symlink(ctx: LsmContext) -> i32 {
    unsafe {
        let previous_ret: i32 = ctx.arg(3);

        capture_link_path(ctx.arg(0), ctx.arg(1), SYMBOLIC_LINK, previous_ret);

        previous_ret
    }
}

#[inline(always)]
fn take_link_path(child: *const dentry, operation: u64, out: &mut [u8; 256]) -> bool {
    let key = link_path_key(child, operation);

    unsafe {
        if let Some(saved) = LINK_PATHS.get(&key) {
            *out = *saved;
            let _ = LINK_PATHS.remove(&key);
            true
        } else {
            *out = [0; 256];
            false
        }
    }
}

#[inline(always)]
fn link_inode_number(entry: *const dentry) -> u64 {
    if entry.is_null() {
        return 0;
    }

    unsafe {
        let Ok(inode) = bpf_probe_read_kernel(core::ptr::addr_of!((*entry).d_inode)) else {
            return 0;
        };

        if inode.is_null() {
            return 0;
        }

        bpf_probe_read_kernel(core::ptr::addr_of!((*inode).i_ino)).unwrap_or(0) as u64
    }
}

#[fexit]
fn vfs_link_exit(ctx: FExitContext) -> i32 {
    unsafe {
        let source: *const dentry = ctx.arg(0);
        let destination: *const dentry = ctx.arg(3);
        let retval: i32 = ctx.arg(5);

        let mut file_path = [0; 256];
        let has_path = take_link_path(destination, HARD_LINK, &mut file_path);

        let header = build_event_header(EventType::FileLink);
        let filter_path = if has_path { Some(&file_path) } else { None };

        if filter_events(FilterOwner::File, &header, filter_path, None) {
            return 0;
        }

        let source_inode = link_inode_number(source);

        let Some(mut entry) = EVENTS.reserve::<RawFileLinkEvent>(0) else {
            return 0;
        };

        entry.write(RawFileLinkEvent {
            header,
            file_path,
            source_inode,
            retval,
        });

        entry.submit(0);
        0
    }
}

#[fexit]
fn vfs_symlink_exit(ctx: FExitContext) -> i32 {
    unsafe {
        let destination: *const dentry = ctx.arg(2);
        let target: *const u8 = ctx.arg(3);
        let retval: i32 = ctx.arg(4);

        let Some(record_ptr) = SYMLINK_EVENT_TEMP.get_ptr_mut(0) else {
            return 0;
        };

        let record = &mut *record_ptr;

        let has_path = take_link_path(destination, SYMBOLIC_LINK, &mut record.file_path);

        let header = build_event_header(EventType::FileSymLink);
        let filter_path = if has_path {
            Some(&record.file_path)
        } else {
            None
        };

        if filter_events(FilterOwner::File, &header, filter_path, None) {
            return 0;
        }

        record.header = header;
        record.inode = if retval == 0 {
            link_inode_number(destination)
        } else {
            0
        };
        record.retval = retval;
        record.target = [0; 256];

        if !target.is_null() && bpf_probe_read_kernel_str_bytes(target, &mut record.target).is_err()
        {
            record.target = [0; 256];
        }

        let Some(mut entry) = EVENTS.reserve::<RawFileSymlinkEvent>(0) else {
            return 0;
        };

        entry.write(*record);
        entry.submit(0);

        0
    }
}

#[fexit]
pub fn vfs_read(ctx: FExitContext) -> i32 {
    match { try_vfs_read(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

const S_IFMT: u16 = 0o170000;
const S_IFIFO: u16 = 0o010000;
const S_IFCHR: u16 = 0o020000;
const S_IFDIR: u16 = 0o040000;
const S_IFBLK: u16 = 0o060000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const S_IFSOCK: u16 = 0o140000;

#[inline(always)]
fn capture_file(file: *const file) -> (bool, FileModeFilter) {
    unsafe {
        let file_mode = FileModeFilter { mode: 0 };

        let config = match CONFIG.get(&0) {
            Some(v) => v,
            None => return (false, file_mode),
        };

        let ty = match (*(*file).f_inode).i_mode & S_IFMT {
            S_IFREG => FILE_REG,
            S_IFDIR => FILE_DIR,
            S_IFCHR => FILE_CHR,
            S_IFBLK => FILE_BLK,
            S_IFIFO => FILE_FIFO,
            S_IFLNK => FILE_LNK,
            S_IFSOCK => FILE_SOCK,
            _ => 0,
        };

        ((config.mode & ty) != 0, FileModeFilter { mode: ty })
    }
}

fn try_vfs_read(ctx: FExitContext) -> Result<i32, i32> {
    let key = bpf_get_current_pid_tgid();
    let start = unsafe { READ_START.get(&key).copied() };
    let _ = READ_START.remove(&key);

    let duration_ns = start.map(|start| unsafe { bpf_ktime_get_ns() }.saturating_sub(start));

    unsafe {
        let mut events = match EVENTS.reserve::<RawFileReadEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::FileRead);

        let file: *const file = ctx.arg(0);
        if file.is_null() {
            events.discard(0);
            return Ok(0);
        }

        let output = capture_file(file);
        if !output.0 {
            events.discard(0);
            return Ok(0);
        }

        let key = file as u64;

        let file_path = if let Some(val) = FILE_PATH_MAP.get(&key) {
            val.filepath
        } else {
            events.discard(0);
            return Ok(0);
        };

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            events.discard(0);
            return Ok(0);
        }

        let flags = (*file).f_flags;

        events.write(RawFileReadEvent {
            requested_bytes: ctx.arg::<usize>(2) as u64,
            duration_ns,
            header,
            file_path,
            file_mode: output.1,
            inode: (*(*file).f_inode).i_ino,
            retval: ctx.arg(4),
            flags,
        });

        events.submit(0);
    }

    Ok(0)
}

#[fexit]
pub fn vfs_write(ctx: FExitContext) -> i32 {
    match { try_vfs_write(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vfs_write(ctx: FExitContext) -> Result<i32, i32> {
    let key = bpf_get_current_pid_tgid();
    let start = unsafe { WRITE_START.get(&key).copied() };
    let _ = WRITE_START.remove(&key);

    let duration_ns = start.map(|start| unsafe { bpf_ktime_get_ns() }.saturating_sub(start));

    unsafe {
        let mut events = match EVENTS.reserve::<RawFileWriteEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::FileWrite);

        let file: *const file = ctx.arg(0);

        if file.is_null() {
            events.discard(0);
            return Ok(0);
        }

        let output = capture_file(file);
        if !output.0 {
            events.discard(0);
            return Ok(0);
        }

        let key = file as u64;

        let file_path = if let Some(val) = FILE_PATH_MAP.get(&key) {
            val.filepath
        } else {
            events.discard(0);
            return Ok(0);
        };

        if filter_events(FilterOwner::File, &header, Some(&file_path), None) {
            events.discard(0);
            return Ok(0);
        }

        let flags = (*file).f_flags;

        events.write(RawFileWriteEvent {
            requested_bytes: ctx.arg::<usize>(2) as u64,
            duration_ns,
            header,
            file_path,
            file_mode: output.1,
            inode: (*(*file).f_inode).i_ino,
            retval: ctx.arg(4),
            flags,
        });

        events.submit(0);
    }

    Ok(0)
}

#[inline(always)]
fn capture_inode(inode: *const inode) -> (bool, FileModeFilter) {
    unsafe {
        let file_mode = FileModeFilter { mode: 0 };

        if inode.is_null() {
            return (false, file_mode);
        }

        let config = match CONFIG.get(&0) {
            Some(v) => v,
            None => return (false, file_mode),
        };

        let mode = match bpf_probe_read_kernel(core::ptr::addr_of!((*inode).i_mode)) {
            Ok(v) => v,
            Err(_) => return (false, file_mode),
        };

        let ty = match mode & S_IFMT {
            S_IFREG => FILE_REG,
            S_IFDIR => FILE_DIR,
            S_IFCHR => FILE_CHR,
            S_IFBLK => FILE_BLK,
            S_IFIFO => FILE_FIFO,
            S_IFLNK => FILE_LNK,
            S_IFSOCK => FILE_SOCK,
            _ => 0,
        };

        ((config.mode & ty) != 0, FileModeFilter { mode: ty })
    }
}

#[lsm(hook = "path_unlink", sleepable)]
pub fn path_unlink(ctx: LsmContext) -> i32 {
    unsafe {
        let ret: i32 = ctx.arg(2);

        if ret != 0 {
            return ret;
        }

        let tid = bpf_get_current_pid_tgid();

        let _ = UNLINK_PENDING.remove(&tid);

        let dir: *const aya_ebpf::bindings::path = ctx.arg(0);
        let target: *const dentry = ctx.arg(1);

        if dir.is_null() || target.is_null() {
            return ret;
        }

        let inode = (*target).d_inode;

        if inode.is_null() {
            return ret;
        }

        let (capture, file_mode) = capture_inode(inode);

        if !capture {
            return ret;
        }

        let pending = match UNLINK_TEMP.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return ret,
        };

        let parent = match UNLINK_PARENT_TEMP.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return ret,
        };

        let name = match UNLINK_NAME_TEMP.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return ret,
        };

        pending.dentry = target as u64;
        pending.file_mode = file_mode;

        pending.path.fill(0);

        // Resolve the parent directory.
        // bpf_d_path returns the length including NUL.
        let parent_n = bpf_d_path(dir as *mut _, parent.as_mut_ptr() as *mut _, 256);

        if parent_n <= 1 || parent_n > 256 {
            return ret;
        }

        let name_ptr = match bpf_probe_read_kernel(core::ptr::addr_of!(
            (*target).__bindgen_anon_1.d_name.name
        )) {
            Ok(ptr) => ptr,
            Err(_) => return ret,
        };

        if name_ptr.is_null() {
            return ret;
        }

        let name_n =
            bpf_probe_read_kernel_str(name.as_mut_ptr() as *mut _, 256, name_ptr as *const _);

        if name_n <= 1 || name_n > 256 {
            return ret;
        }

        // Reject truncation before formatting.
        // parent_n and name_n both include their
        // terminating NUL bytes.
        let parent_len = parent_n as usize - 1;
        let name_len = name_n as usize - 1;

        // Root already contains '/'.
        // "/" + "file" => "/file"

        // Other parents require a separator:
        // "/tmp" + "/" + "file" => "/tmp/file"
        let is_root = parent_len == 1;

        let separator_len = if is_root { 0usize } else { 1usize };

        let required = parent_len + separator_len + name_len + 1;

        if required > 256 {
            return ret;
        }

        // bpf_snprintf expects an array of u64 arguments.
        // For %s, each argument is a pointer to a
        // NUL-terminated string.
        let mut args = [parent.as_ptr() as u64, name.as_ptr() as u64];

        let (fmt, fmt_len) = if is_root {
            (UNLINK_ROOT_FMT.as_ptr(), 5usize)
        } else {
            (UNLINK_PATH_FMT.as_ptr(), 6usize)
        };

        let _ = fmt_len;

        let written = bpf_snprintf(
            pending.path.as_mut_ptr() as *mut _,
            256,
            fmt as *const _,
            args.as_mut_ptr(),
            core::mem::size_of_val(&args) as u32,
        );

        if written <= 0 || written > 256 {
            return ret;
        }

        if written as usize != required {
            return ret;
        }

        let _ = UNLINK_PENDING.insert(&tid, pending, 0);

        ret
    }
}

#[fexit]
pub fn vfs_unlink(ctx: FExitContext) -> i32 {
    match try_vfs_unlink(ctx) {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

fn try_vfs_unlink(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let tid = bpf_get_current_pid_tgid();
        let target: *const dentry = ctx.arg(2);

        let result = try_emit_unlink(ctx, tid, target);

        let _ = UNLINK_PENDING.remove(&tid);
        result
    }
}

fn try_emit_unlink(ctx: FExitContext, tid: u64, target: *const dentry) -> Result<i32, i32> {
    unsafe {
        if target.is_null() {
            return Ok(0);
        }

        let retval: i32 = ctx.arg(4);

        if retval != 0 {
            return Ok(0);
        }

        let pending = match UNLINK_PENDING.get(&tid) {
            Some(p) if p.dentry == target as u64 => p,
            _ => return Ok(0),
        };

        let header = build_event_header(EventType::FileDelete);

        if filter_events(FilterOwner::File, &header, Some(&pending.path), None) {
            return Ok(0);
        }

        let mut events = match EVENTS.reserve::<RawFileDeleteEvent>(0) {
            Some(e) => e,
            None => return Ok(0),
        };

        let event = events.as_mut_ptr().cast::<RawFileDeleteEvent>();

        core::ptr::addr_of_mut!((*event).header).write(header);

        core::ptr::copy_nonoverlapping(
            pending.path.as_ptr(),
            core::ptr::addr_of_mut!((*event).file_path).cast::<u8>(),
            256,
        );

        core::ptr::addr_of_mut!((*event).file_mode).write(pending.file_mode);

        core::ptr::addr_of_mut!((*event).retval).write(retval);

        events.submit(0);

        Ok(0)
    }
}

#[fexit]
pub fn vfs_rename_retval(ctx: FExitContext) -> i32 {
    match { try_vfs_rename_retval(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vfs_rename_retval(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawFileRtrEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        events.write(RawFileRtrEvent {
            header: build_event_header(EventType::PendingFileRename),
            retval: ctx.arg(1),
        });

        events.submit(0);
    }

    Ok(0)
}

#[fentry]
pub fn vfs_rename(ctx: FEntryContext) -> i32 {
    match { try_vfs_rename(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vfs_rename(ctx: FEntryContext) -> Result<i32, i32> {
    unsafe {
        let header = build_event_header(EventType::FileRename);

        let renamedata: *const renamedata = ctx.arg(0);
        let old_dentry = (*renamedata).old_dentry;
        let new_dentry = (*renamedata).new_dentry;

        let old_inode = (*old_dentry).d_inode;

        let output = capture_inode(old_inode);

        if !output.0 {
            return Ok(0);
        }

        let old_filename = (*old_dentry).__bindgen_anon_1.d_name.name;
        let new_filename = (*new_dentry).__bindgen_anon_1.d_name.name;

        let event = match TEMP.get_ptr_mut(0) {
            Some(ptr) => &mut *ptr,
            None => return Ok(0),
        };

        event.header = header;
        event.file_mode = output.1;

        bpf_probe_read_kernel_str(
            event.old_filename.as_mut_ptr() as *mut _,
            event.old_filename.len() as u32,
            old_filename as *const _,
        );

        bpf_probe_read_kernel_str(
            event.new_filename.as_mut_ptr() as *mut _,
            event.new_filename.len() as u32,
            new_filename as *const _,
        );

        if filter_events(
            FilterOwner::File,
            &header,
            Some(&event.old_filename),
            Some(&event.new_filename),
        ) {
            return Ok(0);
        }

        let mut events = match EVENTS.reserve::<RawFileRenameEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        events.write(*event);

        events.submit(0);
    }

    Ok(0)
}

#[fexit]
pub fn inet_bind(ctx: FExitContext) -> i32 {
    match { try_inet_bind(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_inet_bind(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let socket: *const socket = ctx.arg(0);
        let sock = (*socket).sk;

        if sock.is_null() || socket.is_null() {
            return Ok(0);
        }

        let family = match bpf_probe_read_kernel::<u16>(&(*sock).__sk_common.skc_family) {
            Ok(val) => val,
            Err(_) => {
                return Ok(0);
            }
        };

        match family {
            AF_INET => emit_v4(sock, Some(ctx.arg(3)), 1, EventType::Bind)?,
            AF_INET6 => emit_v6(sock, Some(ctx.arg(3)), 1, EventType::Bind)?,
            _ => {
                return Ok(0);
            }
        };
    }

    Ok(0)
}

#[fexit]
pub fn inet_listen(ctx: FExitContext) -> i32 {
    match { try_inet_listen(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_inet_listen(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let socket: *const socket = ctx.arg(0);
        let sock = (*socket).sk;

        if sock.is_null() || socket.is_null() {
            return Ok(0);
        }

        let family = match bpf_probe_read_kernel::<u16>(&(*sock).__sk_common.skc_family) {
            Ok(val) => val,
            Err(_) => {
                return Ok(0);
            }
        };

        match family {
            AF_INET => emit_v4(sock, Some(ctx.arg(2)), 1, EventType::Listen)?,
            AF_INET6 => emit_v6(sock, Some(ctx.arg(2)), 1, EventType::Listen)?,
            _ => {
                return Ok(0);
            }
        };
    }

    Ok(0)
}

/// Returns true when an event must be discarded.
/// `path` and `secondary_path` are NUL-padded kernel byte buffers.
/// For rename events, either the old or the new name can match.
#[inline(always)]
fn filter_events(
    filter_owner: FilterOwner,
    header: &RawEventHeader,
    path: Option<&[u8; 256]>,
    secondary_path: Option<&[u8; 256]>,
) -> bool {
    unsafe {
        let filter_owner = filter_owner as u32;

        let key = match FILTER.get(&filter_owner) {
            Some(key) => key,
            None => return false,
        };

        match key {
            FilterKey::None => false,
            FilterKey::Path(expected) => {
                if filter_owner != (FilterOwner::File as u32) {
                    return true;
                }

                let first_matches = match path {
                    Some(actual) => path_matches(expected, actual),
                    None => false,
                };

                let second_matches = match secondary_path {
                    Some(actual) => path_matches(expected, actual),
                    None => false,
                };

                !(first_matches || second_matches)
            }
            FilterKey::Pid(pid) => header.pid != *pid,
            FilterKey::Tid(tid) => header.tid != *tid,
            FilterKey::Ppid(ppid) => header.ppid != *ppid,
            FilterKey::Uid(uid) => header.uid != *uid,
            FilterKey::Gid(gid) => header.gid != *gid,
            _ => false,
        }
    }
}

/// Exact comparison of two fixed-size NUL-padded path buffers.
/// Avoids a 256-byte stack copy of the map value.
#[inline(always)]
fn path_matches(expected: &[u8; 256], actual: &[u8; 256]) -> bool {
    for i in 0..256 {
        if expected[i] != actual[i] {
            return false;
        }

        if expected[i] == 0 {
            return true;
        }
    }

    true
}

#[fexit]
pub fn vm_mmap_pgoff(ctx: FExitContext) -> i32 {
    match { try_vm_mmap_pgoff(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vm_mmap_pgoff(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawMemoryMapEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        let header = build_event_header(EventType::MemoryMap);

        if filter_events(FilterOwner::Memory, &header, None, None) {
            events.discard(0);
            return Ok(0);
        }

        events.write(RawMemoryMapEvent {
            header,
            requested_address: ctx.arg(1),
            length: ctx.arg(2),
            protection: ctx.arg(3),
            flags: ctx.arg(4),
            mapped_address: ctx.arg(6),
        });

        events.submit(0);
    }

    Ok(0)
}

#[fexit]
pub fn __vm_munmap(ctx: FExitContext) -> i32 {
    match { try_vm_munmap(ctx) } {
        Ok(v) => v,
        Err(_) => 0,
    }
}

fn try_vm_munmap(ctx: FExitContext) -> Result<i32, i32> {
    unsafe {
        let mut events = match EVENTS.reserve::<RawMemoryUnmapEvent>(0) {
            Some(s) => s,
            None => return Ok(0),
        };

        events.write(RawMemoryUnmapEvent {
            header: build_event_header(EventType::MemoryUnMap),
            requested_address: ctx.arg(0),
            length: ctx.arg(1),
            mapped_address: ctx.arg(3),
        });

        events.submit(0);
    }

    Ok(0)
}

#[map]
static PENDING_PROTECT: LruHashMap<u64, [u64; 3]> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
fn enter_mprotect(ctx: TracePointContext) -> u32 {
    let args = unsafe { ctx.read_at::<[u64; 3]>(16) };

    if let Ok(args) = args {
        let _ = PENDING_PROTECT.insert(&bpf_get_current_pid_tgid(), &args, 0);
    }

    0
}

#[tracepoint]
fn exit_mprotect(ctx: TracePointContext) -> u32 {
    let key = bpf_get_current_pid_tgid();
    let args = unsafe { PENDING_PROTECT.get(&key).copied() };
    let _ = PENDING_PROTECT.remove(&key);

    let Some(args) = args else {
        return 0;
    };

    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    let header = build_event_header(EventType::MemoryProtect);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawMemoryProtectEvent>(0) {
        entry.write(RawMemoryProtectEvent {
            header,
            address: args[0],
            length: args[1],
            protection: args[2],
            retval,
        });

        entry.submit(0);
    }

    0
}

#[map]
static PENDING_REMAP: LruHashMap<u64, [u64; 5]> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
fn enter_mremap(ctx: TracePointContext) -> u32 {
    let args = unsafe { ctx.read_at::<[u64; 5]>(16) };

    if let Ok(args) = args {
        let _ = PENDING_REMAP.insert(&bpf_get_current_pid_tgid(), &args, 0);
    }

    0
}

#[tracepoint]
fn exit_mremap(ctx: TracePointContext) -> u32 {
    let key = bpf_get_current_pid_tgid();
    let args = unsafe { PENDING_REMAP.get(&key).copied() };
    let _ = PENDING_REMAP.remove(&key);

    let Some(args) = args else {
        return 0;
    };

    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    let header = build_event_header(EventType::MemoryRemap);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawMemoryRemapEvent>(0) {
        entry.write(RawMemoryRemapEvent {
            header,
            old_address: args[0],
            old_length: args[1],
            new_length: args[2],
            flags: args[3],
            new_address: args[4],
            retval,
        });

        entry.submit(0);
    }

    0
}

#[map]
static PENDING_BRK: LruHashMap<u64, [u64; 1]> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
fn enter_brk(ctx: TracePointContext) -> u32 {
    let args = unsafe { ctx.read_at::<[u64; 1]>(16) };

    if let Ok(args) = args {
        let _ = PENDING_BRK.insert(&bpf_get_current_pid_tgid(), &args, 0);
    }

    0
}

#[tracepoint]
fn exit_brk(ctx: TracePointContext) -> u32 {
    let key = bpf_get_current_pid_tgid();
    let args = unsafe { PENDING_BRK.get(&key).copied() };
    let _ = PENDING_BRK.remove(&key);

    let Some(args) = args else {
        return 0;
    };

    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    let header = build_event_header(EventType::MemoryBrk);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawMemoryBrkEvent>(0) {
        entry.write(RawMemoryBrkEvent {
            header,
            address: args[0],
            retval,
        });

        entry.submit(0);
    }

    0
}

#[tracepoint]
fn exit_execve(ctx: TracePointContext) -> u32 {
    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    if retval >= 0 {
        return 0;
    }

    let header = build_event_header(EventType::ProcessExecFailure);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessExecFailureEvent>(0) {
        entry.write(RawProcessExecFailureEvent { header, retval });
        entry.submit(0);
    }

    0
}

#[tracepoint]
fn exit_execveat(ctx: TracePointContext) -> u32 {
    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    if retval >= 0 {
        return 0;
    }

    let header = build_event_header(EventType::ProcessExecFailure);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessExecFailureEvent>(0) {
        entry.write(RawProcessExecFailureEvent { header, retval });
        entry.submit(0);
    }

    0
}

#[map]
static PENDING_NAMESPACE: LruHashMap<u64, [u64; 1]> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
fn enter_unshare(ctx: TracePointContext) -> u32 {
    let args = unsafe { ctx.read_at::<[u64; 1]>(16) };

    if let Ok(args) = args {
        let _ = PENDING_NAMESPACE.insert(&bpf_get_current_pid_tgid(), &args, 0);
    }

    0
}

#[tracepoint]
fn exit_unshare(ctx: TracePointContext) -> u32 {
    let key = bpf_get_current_pid_tgid();
    let args = unsafe { PENDING_NAMESPACE.get(&key).copied() };
    let _ = PENDING_NAMESPACE.remove(&key);

    let Some(args) = args else {
        return 0;
    };

    let Ok(retval) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };

    let header = build_event_header(EventType::ProcessNamespace);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessNamespaceEvent>(0) {
        entry.write(RawProcessNamespaceEvent {
            header,
            flags: args[0],
            retval,
        });

        entry.submit(0);
    }

    0
}

#[fentry]
fn oom_victim(ctx: FEntryContext) -> i32 {
    let task: *const task_struct = unsafe { ctx.arg(0) };

    if task.is_null() {
        return 0;
    }

    let Ok(victim_pid) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*task).tgid)) })
    else {
        return 0;
    };

    let Ok(comm) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*task).comm)) }) else {
        return 0;
    };

    let victim_comm = comm.map(|byte| byte as u8);

    let header = build_event_header(EventType::OomKill);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawOomKillEvent>(0) {
        entry.write(RawOomKillEvent {
            header,
            victim_pid: victim_pid as u32,
            victim_comm,
        });

        entry.submit(0);
    }

    0
}

#[tracepoint]
fn page_fault(ctx: TracePointContext) -> u32 {
    let Ok(address) = (unsafe { ctx.read_at::<u64>(8) }) else {
        return 0;
    };

    let Ok(instruction_pointer) = (unsafe { ctx.read_at::<u64>(16) }) else {
        return 0;
    };

    let Ok(error_code) = (unsafe { ctx.read_at::<u64>(24) }) else {
        return 0;
    };

    let header = build_event_header(EventType::PageFault);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawPageFaultEvent>(0) {
        entry.write(RawPageFaultEvent {
            header,
            address,
            instruction_pointer,
            error_code,
        });

        entry.submit(0);
    }

    0
}

#[map]
static RECLAIM_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
fn reclaim_begin(_ctx: TracePointContext) -> u32 {
    let _ = RECLAIM_START.insert(
        &bpf_get_current_pid_tgid(),
        &unsafe { bpf_ktime_get_ns() },
        0,
    );

    0
}

#[tracepoint]
fn reclaim_end(ctx: TracePointContext) -> u32 {
    let key = bpf_get_current_pid_tgid();
    let start = unsafe { RECLAIM_START.get(&key).copied() };
    let _ = RECLAIM_START.remove(&key);

    let Some(start) = start else {
        return 0;
    };

    let duration_ns = unsafe { bpf_ktime_get_ns() }.saturating_sub(start);

    let Ok(reclaimed_pages) = (unsafe { ctx.read_at::<u64>(8) }) else {
        return 0;
    };

    let header = build_event_header(EventType::MemoryReclaim);
    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawMemoryReclaimEvent>(0) {
        entry.write(RawMemoryReclaimEvent {
            header,
            duration_ns,
            reclaimed_pages,
        });

        entry.submit(0);
    }

    0
}

#[inline(always)]
fn capture_swap(write: bool) -> i32 {
    let header = build_event_header(EventType::MemorySwap);

    if filter_events(FilterOwner::Memory, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawMemorySwapEvent>(0) {
        entry.write(RawMemorySwapEvent { header, write });
        entry.submit(0);
    }

    0
}

#[fentry]
fn swap_write(_ctx: FEntryContext) -> i32 {
    capture_swap(true)
}

#[fentry]
fn swap_read(_ctx: FEntryContext) -> i32 {
    capture_swap(false)
}

#[tracepoint]
fn signal_generate(ctx: TracePointContext) -> u32 {
    let Ok(signal) = (unsafe { ctx.read_at::<i32>(8) }) else {
        return 0;
    };

    let Ok(target_pid) = (unsafe { ctx.read_at::<i32>(36) }) else {
        return 0;
    };

    let Ok(result) = (unsafe { ctx.read_at::<i32>(44) }) else {
        return 0;
    };

    let header = build_event_header(EventType::ProcessSignal);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessSignalEvent>(0) {
        entry.write(RawProcessSignalEvent {
            header,
            target_pid,
            signal,
            result,
        });

        entry.submit(0);
    }

    0
}

#[fentry]
fn commit_creds(ctx: FEntryContext) -> i32 {
    let cred: *const bindings::cred = unsafe { ctx.arg(0) };

    if cred.is_null() {
        return 0;
    }

    let Ok(uid) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*cred).uid.val)) }) else {
        return 0;
    };

    let Ok(gid) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*cred).gid.val)) }) else {
        return 0;
    };

    let Ok(euid) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*cred).euid.val)) }) else {
        return 0;
    };

    let Ok(egid) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*cred).egid.val)) }) else {
        return 0;
    };

    let header = build_event_header(EventType::ProcessCredential);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessCredentialEvent>(0) {
        entry.write(RawProcessCredentialEvent {
            header,
            uid,
            gid,
            euid,
            egid,
        });

        entry.submit(0);
    }

    0
}

#[tracepoint]
fn task_rename(ctx: TracePointContext) -> u32 {
    let Ok(target_pid) = (unsafe { ctx.read_at::<u32>(8) }) else {
        return 0;
    };

    let Ok(comm) = (unsafe { ctx.read_at::<[u8; 16]>(28) }) else {
        return 0;
    };

    let header = build_event_header(EventType::ProcessCommChange);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessCommChangeEvent>(0) {
        entry.write(RawProcessCommChangeEvent {
            header,
            target_pid,
            comm,
        });

        entry.submit(0);
    }

    0
}

#[tracepoint]
fn cgroup_attach(ctx: TracePointContext) -> u32 {
    let Ok(destination_id) = (unsafe { ctx.read_at::<u64>(16) }) else {
        return 0;
    };

    let Ok(target_pid) = (unsafe { ctx.read_at::<i32>(28) }) else {
        return 0;
    };

    let header = build_event_header(EventType::ProcessCgroup);
    if filter_events(FilterOwner::Process, &header, None, None) {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawProcessCgroupEvent>(0) {
        entry.write(RawProcessCgroupEvent {
            header,
            target_pid,
            destination_id,
        });

        entry.submit(0);
    }

    0
}

#[map]
static READ_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn vfs_read_enter(_ctx: FEntryContext) -> i32 {
    let _ = READ_START.insert(
        &bpf_get_current_pid_tgid(),
        &unsafe { bpf_ktime_get_ns() },
        0,
    );

    0
}

#[map]
static WRITE_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn vfs_write_enter(_ctx: FEntryContext) -> i32 {
    let _ = WRITE_START.insert(
        &bpf_get_current_pid_tgid(),
        &unsafe { bpf_ktime_get_ns() },
        0,
    );

    0
}

#[tracepoint]
fn tcp_send_reset(ctx: TracePointContext) -> u32 {
    // tcp_send_reset contains skbaddr before skaddr.
    let Ok(sk) = (unsafe { ctx.read_at::<*const sock>(16) }) else {
        return 0;
    };

    emit_tcp_reset(sk, true);
    0
}

#[tracepoint]
fn tcp_receive_reset(ctx: TracePointContext) -> u32 {
    let Ok(sk) = (unsafe { ctx.read_at::<*const sock>(8) }) else {
        return 0;
    };

    emit_tcp_reset(sk, false);
    0
}

#[inline(always)]
fn emit_tcp_reset(sk: *const sock, sent: bool) {
    let Ok(endpoints) = read_network_endpoints(sk) else {
        return;
    };

    let header = build_event_header(EventType::TcpReset);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawTcpResetEvent>(0) {
        entry.write(RawTcpResetEvent {
            header,
            protocol: RawProtocol::Tcp,
            endpoints,
            sent,
        });

        entry.submit(0);
    }
}

#[tracepoint]
fn tcp_error(ctx: TracePointContext) -> u32 {
    let _ = try_socket_error(&ctx);
    0
}

#[repr(C)]
struct SocketErrorTrace {
    common: [u8; 8],
    error: i32,
    sport: u16,
    dport: u16,
    family: u16,
    protocol: u16,
    saddr: [u8; 4],
    daddr: [u8; 4],
    saddr_v6: [u8; 16],
    daddr_v6: [u8; 16],
}

#[inline(always)]
fn try_socket_error(ctx: &TracePointContext) -> Result<(), i32> {
    let data = ctx.as_ptr().cast::<SocketErrorTrace>();

    let header = build_event_header(EventType::SocketError);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return Ok(());
    }

    unsafe {
        if trace_field!(data, protocol) != 6 {
            return Ok(());
        }

        let endpoints = trace_endpoints!(data);
        let error = trace_field!(data, error);

        if let Some(mut entry) = EVENTS.reserve::<RawSocketErrorEvent>(0) {
            entry.write(RawSocketErrorEvent {
                header,
                protocol: RawProtocol::Tcp,
                endpoints,
                error,
            });

            entry.submit(0);
        }
    }

    Ok(())
}

#[fexit]
fn inet_shutdown(ctx: FExitContext) -> i32 {
    let socket: *const socket = unsafe { ctx.arg(0) };

    if socket.is_null() {
        return 0;
    }

    let Ok(socket_type) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*socket).type_)) })
    else {
        return 0;
    };

    if socket_type != 1 {
        return 0;
    }

    let Ok(sk) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*socket).sk)) }) else {
        return 0;
    };

    if sk.is_null() {
        return 0;
    }

    let Ok(protocol) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*sk).sk_protocol)) })
    else {
        return 0;
    };

    if protocol != 6 {
        return 0;
    }

    let Ok(endpoints) = read_network_endpoints(sk) else {
        return 0;
    };

    let header = build_event_header(EventType::SocketShutdown);
    if filter_events(FilterOwner::Network, &header, None, None) {
        return 0;
    }

    let how: i32 = unsafe { ctx.arg(1) };
    let retval: i32 = unsafe { ctx.arg(2) };

    if let Some(mut entry) = EVENTS.reserve::<RawSocketShutdownEvent>(0) {
        entry.write(RawSocketShutdownEvent {
            header,
            protocol: RawProtocol::Tcp,
            endpoints,
            how,
            retval,
        });

        entry.submit(0);
    }

    0
}

#[fexit]
fn vfs_setxattr(ctx: FExitContext) -> i32 {
    let dentry: *const dentry = unsafe { ctx.arg(1) };
    let name: *const u8 = unsafe { ctx.arg(2) };
    let retval: i32 = unsafe { ctx.arg(6) };

    if dentry.is_null() || name.is_null() {
        return 0;
    }

    let header = build_event_header(EventType::FileSetxattr);
    if filter_events(FilterOwner::File, &header, None, None) {
        return 0;
    }

    let Ok(inode) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*dentry).d_inode)) })
    else {
        return 0;
    };

    if inode.is_null() || !capture_inode(inode).0 {
        return 0;
    }

    let Some(buffer) = PATH_BUF.get_ptr_mut(0) else {
        return 0;
    };

    let buffer = unsafe { &mut *buffer };
    *buffer = [0; 256];

    if unsafe { bpf_probe_read_kernel_str_bytes(name, buffer) }.is_err() {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawFileSetxattrEvent>(0) {
        entry.write(RawFileSetxattrEvent {
            header,
            inode: link_inode_number(dentry),
            name: *buffer,
            retval,
        });

        entry.submit(0);
    }

    0
}

#[fexit]
fn vfs_removexattr(ctx: FExitContext) -> i32 {
    let dentry: *const dentry = unsafe { ctx.arg(1) };
    let name: *const u8 = unsafe { ctx.arg(2) };
    let retval: i32 = unsafe { ctx.arg(3) };

    if dentry.is_null() || name.is_null() {
        return 0;
    }

    let header = build_event_header(EventType::FileRemovexattr);
    if filter_events(FilterOwner::File, &header, None, None) {
        return 0;
    }

    let Ok(inode) = (unsafe { bpf_probe_read_kernel(core::ptr::addr_of!((*dentry).d_inode)) })
    else {
        return 0;
    };

    if inode.is_null() || !capture_inode(inode).0 {
        return 0;
    }

    let Some(buffer) = PATH_BUF.get_ptr_mut(0) else {
        return 0;
    };

    let buffer = unsafe { &mut *buffer };
    *buffer = [0; 256];

    if unsafe { bpf_probe_read_kernel_str_bytes(name, buffer) }.is_err() {
        return 0;
    }

    if let Some(mut entry) = EVENTS.reserve::<RawFileRemovexattrEvent>(0) {
        entry.write(RawFileRemovexattrEvent {
            header,
            inode: link_inode_number(dentry),
            name: *buffer,
            retval,
        });

        entry.submit(0);
    }

    0
}

#[map]
static TCP_SENDMSG_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn tcp_sendmsg_enter(_ctx: FEntryContext) -> i32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let _ = TCP_SENDMSG_START.insert(&bpf_get_current_pid_tgid(), &start, 0);
    0
}

#[map]
static UDP_SENDMSG_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn udp_sendmsg_enter(_ctx: FEntryContext) -> i32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let _ = UDP_SENDMSG_START.insert(&bpf_get_current_pid_tgid(), &start, 0);
    0
}

#[map]
static TCP_RECVMSG_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn tcp_recvmsg_enter(_ctx: FEntryContext) -> i32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let _ = TCP_RECVMSG_START.insert(&bpf_get_current_pid_tgid(), &start, 0);
    0
}

#[map]
static UDP_RECVMSG_START: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

#[fentry]
fn udp_recvmsg_enter(_ctx: FEntryContext) -> i32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let _ = UDP_RECVMSG_START.insert(&bpf_get_current_pid_tgid(), &start, 0);
    0
}

use core::panic::PanicInfo;

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(_: &PanicInfo) -> ! {
    loop {}
}
