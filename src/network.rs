use crate::{
    Bpfx,
    common::EventHeader,
    core::{Subscription, attach_network_probe},
};
use crate::{ProcessId, error::*};
use bpfx_common::raw::FilterKey;
use core::fmt;
use futures::Stream;
use std::fmt::Display;
use std::time::Duration;
use std::{
    net::IpAddr,
    ops::{BitOr, BitOrAssign},
};
use tokio::sync::mpsc::Sender;

/// Describes Protocol Types
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Protocol {
    Tcp = 1,
    Udp = 2,
}

impl Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
        }
    }
}

/// Describes the local and remote endpoints of a network socket.
///
/// Contains the IP address and port for both sides of a socket connection.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SocketEndpoints {
    /// IP address of the local socket endpoint.
    pub local_ip: IpAddr,

    /// Port number of the local socket endpoint.
    pub local_port: u16,

    /// IP address of the remote socket endpoint.
    pub remote_ip: IpAddr,

    /// Port number of the remote socket endpoint.
    pub remote_port: u16,
}

impl Display for SocketEndpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{} -> {}:{}",
            self.local_ip, self.local_port, self.remote_ip, self.remote_port,
        )
    }
}

/// A stream of network events.
///
/// Instances of this type are returned by [`Bpfx::subscribe`] when subscribing
/// with a [`NetworkFilter`].
///
/// Implements [`futures::Stream`], yielding [`NetworkEvent`].
pub struct PollNetwork {
    rx: tokio::sync::mpsc::Receiver<NetworkEvent>,
}

impl Stream for PollNetwork {
    type Item = NetworkEvent;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let pn = self.get_mut();
        pn.rx.poll_recv(cx)
    }
}

/// Bitmask describing which transport protocols should be monitored.
///
/// # Examples
///
/// ```rust
/// # use bpfx::network::ProtocolMask;
/// let protocols = ProtocolMask::TCP | ProtocolMask::UDP;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProtocolMask(u8);

impl ProtocolMask {
    pub const TCP: Self = Self(1 << 0);
    pub const UDP: Self = Self(1 << 1);

    pub const ALL: Self = Self(Self::TCP.0 | Self::UDP.0);

    /// Returns whether this mask includes every bit set in `other`.
    pub fn contains(&self, other: &Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for ProtocolMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ProtocolMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Bitmask describing which network events should generate notifications.
///
/// # Examples
///
/// ```rust
/// # use bpfx::network::NetworkMask;
/// let mask = NetworkMask::CONNECT | NetworkMask::CLOSE;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NetworkMask(u16);

impl NetworkMask {
    pub const CONNECT: Self = Self(1 << 0);
    pub const ACCEPT: Self = Self(1 << 1);
    pub const CLOSE: Self = Self(1 << 2);
    pub const BIND: Self = Self(1 << 3);
    pub const LISTEN: Self = Self(1 << 4);
    pub const SEND: Self = Self(1 << 5);
    pub const RECEIVE: Self = Self(1 << 6);
    pub const TCP_RETRANSMIT: Self = Self(1 << 7);
    pub const TCP_STATE_CHANGE: Self = Self(1 << 8);
    pub const SOCKET_ERROR: Self = Self(1 << 11);
    pub const SOCKET_SHUTDOWN: Self = Self(1 << 10);
    pub const TCP_RESET: Self = Self(1 << 9);

    pub const ALL: Self = Self(
        Self::CONNECT.0
            | Self::ACCEPT.0
            | Self::CLOSE.0
            | Self::BIND.0
            | Self::LISTEN.0
            | Self::SEND.0
            | Self::RECEIVE.0
            | Self::TCP_RETRANSMIT.0
            | Self::TCP_STATE_CHANGE.0
            | Self::TCP_RESET.0
            | Self::SOCKET_SHUTDOWN.0
            | Self::SOCKET_ERROR.0,
    );

    /// Returns whether this mask includes every bit set in `other`.
    pub fn contains(&self, other: &Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for NetworkMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NetworkMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Configures which network events are delivered.
///
/// A `NetworkFilter` controls:
///
/// - which transport protocols are monitored (`protocol_mask`)
/// - which network operations generate events (`event_mask`)
/// - an optional process-based filter (`filter`)
///
/// # Examples
///
/// Monitor TCP connect events from a specific process:
///
/// ```rust
/// # use bpfx::{NetworkFilter, NetworkMask, ProtocolMask};
/// use bpfx_common::raw::FilterKey;
/// let filter = NetworkFilter {
///     protocol_mask: ProtocolMask::TCP,
///     event_mask: NetworkMask::CONNECT,
///     filter: FilterKey::Pid(1234),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash)]
pub struct NetworkFilter {
    pub protocol_mask: ProtocolMask,
    pub event_mask: NetworkMask,
    pub filter: FilterKey,
}

impl Default for NetworkFilter {
    fn default() -> Self {
        Self {
            protocol_mask: ProtocolMask::ALL,
            event_mask: NetworkMask::ALL,
            filter: FilterKey::None,
        }
    }
}

/// Internal registration state for a network event subscription.
///
/// A registration owns the [`NetworkFilter`] used to configure the attached
/// probes and the channel through which matching [`NetworkEvent`]s are
/// delivered to the associated [`PollNetwork`] stream.
#[derive(Debug, Clone)]
pub(crate) struct NetworkRegister {
    pub filter: NetworkFilter,
    pub tx: Sender<NetworkEvent>,
}

impl Subscription for NetworkFilter {
    type Event = NetworkEvent;
    type Stream = PollNetwork;

    /// Registers the network-event probes and creates a stream for matching
    /// events.
    ///
    /// The subscription creates a bounded channel using the configured
    /// channel capacity, attaches the eBPF probes corresponding to the
    /// filter, and stores the registration in the [`Bpfx`] runtime.
    ///
    /// The returned [`PollNetwork`] receives events produced by the
    /// registered network-event probes.
    fn subscribe(self, bpfx: &mut Bpfx) -> Result<Self::Stream> {
        let (tx, rx) = tokio::sync::mpsc::channel(bpfx.config.channel_capacity);

        let reg = NetworkRegister { filter: self, tx };

        attach_network_probe(&reg.filter, &mut bpfx.bpf, &bpfx.btf)?;

        bpfx.network = Some(reg);

        Ok(PollNetwork { rx })
    }
}

impl NetworkFilter {
    /// Subscribes to all supported network protocols and events.
    ///
    /// No additional process or key filtering is applied.
    pub const ALL: Self = Self {
        protocol_mask: ProtocolMask::ALL,
        event_mask: NetworkMask::ALL,
        filter: FilterKey::None,
    };

    /// Subscribes to all supported TCP network events.
    ///
    /// All network event types are enabled, but only events associated with
    /// the TCP protocol are delivered.
    pub const TCP: Self = Self {
        protocol_mask: ProtocolMask::TCP,
        event_mask: NetworkMask::ALL,
        filter: FilterKey::None,
    };

    /// Subscribes to all supported UDP network events.
    ///
    /// All network event types are enabled, but only events associated with
    /// the UDP protocol are delivered.
    pub const UDP: Self = Self {
        protocol_mask: ProtocolMask::UDP,
        event_mask: NetworkMask::ALL,
        filter: FilterKey::None,
    };
}

/// Emitted after the kernel completes processing a successful connect() call.
/// Generated from `tcp_v4_connect()` and `tcp_v6_connect()` fpr TCP.
/// Generated from `udp_connect()` and `udpv6_connect()` for UDP.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ConnectEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub retval: i32,
}

impl Display for ConnectEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} CONNECT {} -> {}",
            self.header, self.protocol, self.endpoints, self.retval,
        )
    }
}

/// Emitted after the kernel accepts an incoming TCP connection.
/// Generated from `inet_csk_accept()`.
/// This event is only emitted for TCP.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AcceptEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
}

impl Display for AcceptEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} ACCEPT {}",
            self.header, self.protocol, self.endpoints,
        )
    }
}

/// Emitted when the kernel closes a socket.
/// Generated from `tcp_close()` for TCP sockets and
/// `udp_destroy_sock()` for UDP sockets.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CloseEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
}

impl Display for CloseEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} CLOSE {}",
            self.header, self.protocol, self.endpoints,
        )
    }
}

/// Emitted when the kernel completes binding a socket to a local address.
/// Generated from the `inet_bind` fexit hook.
/// This event is emitted immediately after the kernel finishes processing
/// a socket bind operation.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BindEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub retval: i32,
}

impl Display for BindEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} BIND {} -> {}",
            self.header, self.protocol, self.endpoints, self.retval,
        )
    }
}

/// Emitted when the kernel completes putting a socket into the listening state.
/// Generated from the `inet_listen` fexit hook.
/// This event is emitted immediately after the kernel finishes processing
/// a listen operation.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ListenEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub retval: i32,
}

impl Display for ListenEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} LISTEN {} -> {}",
            self.header, self.protocol, self.endpoints, self.retval,
        )
    }
}

/// A network socket event.
///
/// This enum groups all network-related events emitted by bpfx, such as
/// connection establishment, socket binding, listening, accepting, and
/// socket closure.
///
/// Use pattern matching or the provided helper methods to inspect the
/// underlying event.
///
/// This enum is marked as `non_exhaustive` and may gain additional variants
/// in future releases.
#[non_exhaustive]
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum NetworkEvent {
    Connect(ConnectEvent),
    Accept(AcceptEvent),
    Close(CloseEvent),
    Bind(BindEvent),
    Listen(ListenEvent),
    Send(SendEvent),
    Receive(ReceiveEvent),
    TcpRetransmit(TcpRetransmitEvent),
    TcpStateChange(TcpStateChangeEvent),
    SocketError(SocketErrorEvent),
    SocketShutdown(SocketShutdownEvent),
    TcpReset(TcpResetEvent),
}

impl Display for NetworkEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => e.fmt(f),
            Self::Accept(e) => e.fmt(f),
            Self::Close(e) => e.fmt(f),
            Self::Bind(e) => e.fmt(f),
            Self::Listen(e) => e.fmt(f),
            Self::Send(e) => e.fmt(f),
            Self::Receive(e) => e.fmt(f),
            Self::TcpRetransmit(e) => e.fmt(f),
            Self::TcpStateChange(e) => e.fmt(f),
            Self::SocketError(e) => e.fmt(f),
            Self::SocketShutdown(e) => e.fmt(f),
            Self::TcpReset(e) => e.fmt(f),
        }
    }
}

impl NetworkEvent {
    /// Returns the process associated with this network event.
    pub fn process(&self) -> ProcessId {
        self.header().process()
    }

    /// Returns the timestamp at which the network event occurred.
    pub fn timestamp(&self) -> Duration {
        self.header().timestamp()
    }

    /// Returns `true` if the event originated from a kernel thread.
    pub fn is_kernel_thread(&self) -> bool {
        self.header().is_kernel_thread()
    }

    /// Returns the network protocol associated with this event.
    fn protocol(&self) -> &Protocol {
        match self {
            Self::Connect(e) => &e.protocol,
            Self::Accept(e) => &e.protocol,
            Self::Close(e) => &e.protocol,
            Self::Bind(e) => &e.protocol,
            Self::Listen(e) => &e.protocol,
            Self::Send(e) => &e.protocol,
            Self::Receive(e) => &e.protocol,
            Self::TcpRetransmit(e) => &e.protocol,
            Self::TcpStateChange(e) => &e.protocol,
            Self::SocketError(e) => &e.protocol,
            Self::SocketShutdown(e) => &e.protocol,
            Self::TcpReset(e) => &e.protocol,
        }
    }

    /// Returns `true` if this event uses the TCP protocol.
    pub fn is_tcp(&self) -> bool {
        *self.protocol() == Protocol::Tcp
    }

    /// Returns `true` if this event uses the UDP protocol.
    pub fn is_udp(&self) -> bool {
        *self.protocol() == Protocol::Udp
    }

    /// Returns the common event header.
    ///
    /// The header contains metadata shared by all network events, including
    /// the process identifier, timestamp, and kernel-thread information.
    pub fn header(&self) -> &EventHeader {
        match self {
            Self::Connect(e) => &e.header,
            Self::Accept(e) => &e.header,
            Self::Close(e) => &e.header,
            Self::Bind(e) => &e.header,
            Self::Listen(e) => &e.header,
            Self::Send(e) => &e.header,
            Self::Receive(e) => &e.header,
            Self::TcpStateChange(e) => &e.header,
            Self::SocketError(e) => &e.header,
            Self::SocketShutdown(e) => &e.header,
            Self::TcpReset(e) => &e.header,
            Self::TcpRetransmit(e) => &e.header,
        }
    }

    /// Returns the local and remote socket endpoints associated with this
    /// event.
    pub fn endpoints(&self) -> &SocketEndpoints {
        match self {
            Self::Connect(e) => &e.endpoints,
            Self::Accept(e) => &e.endpoints,
            Self::Close(e) => &e.endpoints,
            Self::Bind(e) => &e.endpoints,
            Self::Listen(e) => &e.endpoints,
            Self::Send(e) => &e.endpoints,
            Self::Receive(e) => &e.endpoints,
            Self::TcpRetransmit(e) => &e.endpoints,
            Self::TcpStateChange(e) => &e.endpoints,
            Self::SocketError(e) => &e.endpoints,
            Self::SocketShutdown(e) => &e.endpoints,
            Self::TcpReset(e) => &e.endpoints,
        }
    }
}

impl BitOr for NetworkFilter {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self {
            protocol_mask: self.protocol_mask,
            event_mask: self.event_mask | rhs.event_mask,
            filter: self.filter,
        }
    }
}

/// Emitted when the kernel handles a TCP or UDP send request.
/// Generated from the `tcp_sendmsg` and `udp_sendmsg` fexit hooks.
/// This event is emitted when the send operation returns, with the requested
/// length and the number of bytes sent or a negative error code.
#[non_exhaustive]
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct SendEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub duration_ns: Option<u64>,
    pub requested_len: u64,
    pub retval: i32,
}

impl Display for SendEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} SEND {} len={} retval={}",
            self.header, self.protocol, self.endpoints, self.requested_len, self.retval,
        )
    }
}

/// Emitted when the kernel handles a TCP or UDP receive request.
/// Generated from the `tcp_recvmsg` and `udp_recvmsg` fexit hooks.
/// This event is emitted when the receive operation returns, with the requested
/// buffer length, receive flags, and return value.
#[non_exhaustive]
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ReceiveEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub duration_ns: Option<u64>,
    pub requested_len: u64,
    pub flags: i32,
    pub retval: i32,
}

impl Display for ReceiveEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} RECEIVE {} len={} flags={} retval={}",
            self.header, self.protocol, self.endpoints, self.requested_len, self.flags, self.retval,
        )
    }
}

/// Emitted when the kernel retransmits a TCP segment.
/// Generated from the `tcp:tcp_retransmit_skb` tracepoint.
/// This event is emitted at the time of retransmission, with the current TCP
/// socket state.
#[non_exhaustive]
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct TcpRetransmitEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub state: i32,
}

impl Display for TcpRetransmitEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} TCP_RETRANSMIT {} state={}",
            self.header, self.protocol, self.endpoints, self.state,
        )
    }
}

/// Emitted when the kernel changes the state of a TCP socket.
/// Generated from the `sock:inet_sock_set_state` tracepoint.
/// This event is emitted at the state transition, with both the previous and
/// new TCP states.
#[non_exhaustive]
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct TcpStateChangeEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub old_state: i32,
    pub new_state: i32,
}

impl Display for TcpStateChangeEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} TCP_STATE_CHANGE {} old_state={} new_state={}",
            self.header, self.protocol, self.endpoints, self.old_state, self.new_state,
        )
    }
}

/// TCP reset observed for an existing socket. Sent resets without a socket are omitted.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TcpResetEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub sent: bool,
}

impl Display for TcpResetEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} TCP_RESET {} sent={}",
            self.header, self.protocol, self.endpoints, self.sent
        )
    }
}

/// Completion of inet_shutdown.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SocketShutdownEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub how: i32,
    pub retval: i32,
}

impl Display for SocketShutdownEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} SOCKET_SHUTDOWN {} how={} retval={}",
            self.header, self.protocol, self.endpoints, self.how, self.retval
        )
    }
}

/// TCP socket error notification; error is the kernel socket error.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SocketErrorEvent {
    pub header: EventHeader,
    pub protocol: Protocol,
    pub endpoints: SocketEndpoints,
    pub error: i32,
}

impl Display for SocketErrorEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} SOCKET_ERROR {} error={}",
            self.header, self.protocol, self.endpoints, self.error
        )
    }
}
