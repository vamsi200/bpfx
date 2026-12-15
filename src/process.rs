use crate::error::*;
use crate::{
    Bpfx,
    common::{EventHeader, ProcessId},
    core::{Subscription, attach_process_probe},
};
use bpfx_common::raw::FilterKey;
use futures::Stream;
use std::fmt::Display;
use std::{
    ops::{BitOr, BitOrAssign},
    time::Duration,
};
use tokio::sync::mpsc::Sender;

/// Emitted after the kernel successfully executes a new program image for a process.
/// Generated from the `sched_process_exec` tracepoint.
/// This event is emitted after a successful `execve()`- family call, when the
/// process begins executing the new executable.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessStartEvent {
    pub header: EventHeader,
    pub filename: String,
}

impl Display for ProcessStartEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} START {}", self.header, self.filename,)
    }
}

/// Emitted when a process exits.
/// Generated from `do_group_exit()`.
/// The `exit_code` contains the raw kernel exit status.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessExitEvent {
    pub header: EventHeader,
    pub exit_code: i32,
}

impl Display for ProcessExitEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} EXIT {}", self.header, self.status(),)
    }
}

impl ProcessExitEvent {
    /// Exit status for normal termination.
    pub fn status(&self) -> u8 {
        ((self.exit_code >> 8) & 0xff) as u8
    }

    /// Terminating signal, if the raw wait status encodes one.
    pub fn signal(&self) -> Option<u8> {
        let signal = (self.exit_code & 0x7f) as u8;
        (signal != 0 && signal != 0x7f).then_some(signal)
    }
}

/// Emitted when the kernel creates a new process.
/// Generated from the `sched_process_fork` tracepoint.
/// This event is emitted immediately after a new process has been created
/// by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessForkEvent {
    pub parent: EventHeader,
    pub child_pid: u32,
    pub child_comm: String,
}

impl Display for ProcessForkEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} FORK {}({})",
            self.parent, self.child_comm, self.child_pid,
        )
    }
}

/// A process lifecycle event.
///
/// This enum groups all process-related events emitted by bpfx, including
/// process creation, program execution, and process termination.
///
/// Use pattern matching or the provided helper methods to inspect the
/// underlying event.
///
/// This enum is marked as `non_exhaustive` and may gain additional variants
/// in future releases.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ProcessEvent {
    ExecFailure(ProcessExecFailureEvent),
    Namespace(ProcessNamespaceEvent),
    Signal(ProcessSignalEvent),
    Credential(ProcessCredentialEvent),
    CommChange(ProcessCommChangeEvent),
    Cgroup(ProcessCgroupEvent),
    Start(ProcessStartEvent),
    Fork(ProcessForkEvent),
    Exit(ProcessExitEvent),
}

impl Display for ProcessEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(e) => e.fmt(f),
            Self::ExecFailure(e) => e.fmt(f),
            Self::Namespace(e) => e.fmt(f),
            Self::Signal(e) => e.fmt(f),
            Self::Credential(e) => e.fmt(f),
            Self::CommChange(e) => e.fmt(f),
            Self::Cgroup(e) => e.fmt(f),
            Self::Fork(e) => e.fmt(f),
            Self::Exit(e) => e.fmt(f),
        }
    }
}

impl ProcessEvent {
    /// Returns the event header associated with this process event.
    ///
    /// For [`ProcessEvent::Fork`] events, the parent process header is used,
    /// while start and exit events use their own event header.
    pub fn header(&self) -> &EventHeader {
        match self {
            Self::Start(e) => &e.header,
            Self::ExecFailure(e) => &e.header,
            Self::Namespace(e) => &e.header,
            Self::Signal(e) => &e.header,
            Self::Credential(e) => &e.header,
            Self::CommChange(e) => &e.header,
            Self::Cgroup(e) => &e.header,
            Self::Fork(e) => &e.parent,
            Self::Exit(e) => &e.header,
        }
    }

    /// Returns the process associated with this event.
    pub fn process(&self) -> ProcessId {
        self.header().process()
    }

    /// Returns the timestamp at which the process event occurred.
    pub fn timestamp(&self) -> Duration {
        self.header().timestamp()
    }

    /// Returns `true` if the event originated from a kernel thread.
    pub fn is_kernel_thread(&self) -> bool {
        self.header().is_kernel_thread()
    }

    /// Returns `true` if this is a process start event.
    pub fn is_start(&self) -> bool {
        matches!(self, Self::Start(_))
    }

    /// Returns `true` if this is a process fork event.
    pub fn is_fork(&self) -> bool {
        matches!(self, Self::Fork(_))
    }

    /// Returns `true` if this is a process exit event.
    pub fn is_exit(&self) -> bool {
        matches!(self, Self::Exit(_))
    }
}

/// A stream of process events.
///
/// Instances of this type are returned by [`Bpfx::subscribe`] when subscribing
/// with a [`ProcessFilter`].
///
/// Implements [`futures::Stream`], yielding [`ProcessEvent`].
pub struct PollProcess {
    pub rx: tokio::sync::mpsc::Receiver<ProcessEvent>,
}

impl Stream for PollProcess {
    type Item = ProcessEvent;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let pn = self.get_mut();
        pn.rx.poll_recv(cx)
    }
}

/// Bitmask describing which process events should generate notifications.
///
/// # Examples
///
/// ```rust
/// # use bpfx::process::ProcessMask;
/// let mask = ProcessMask::START | ProcessMask::EXIT;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessMask(u16);

impl ProcessMask {
    pub const START: Self = Self(1 << 0);
    pub const FORK: Self = Self(1 << 1);
    pub const EXIT: Self = Self(1 << 2);

    pub const EXEC_FAILURE: Self = Self(1 << 3);
    pub const NAMESPACE: Self = Self(1 << 4);
    pub const SIGNAL: Self = Self(1 << 5);
    pub const CREDENTIAL: Self = Self(1 << 6);
    pub const COMM_CHANGE: Self = Self(1 << 7);
    pub const CGROUP: Self = Self(1 << 8);

    pub const ALL: Self = Self(
        Self::START.0
            | Self::FORK.0
            | Self::EXIT.0
            | Self::EXEC_FAILURE.0
            | Self::NAMESPACE.0
            | Self::SIGNAL.0
            | Self::CREDENTIAL.0
            | Self::COMM_CHANGE.0
            | Self::CGROUP.0,
    );

    /// Returns whether this mask includes every bit set in `other`.
    pub fn contains(&self, other: &Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for ProcessMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ProcessMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Configures which process events are delivered.
///
/// A `ProcessFilter` controls:
///
/// - which process events generate notifications (`mask`)
/// - an optional process or user filter (`filter`)
///
/// # Examples
///
/// Monitor process creation events:
///
/// ```rust
/// # use bpfx::process::ProcessFilter;
/// let filter = ProcessFilter::START;
/// ```
///
/// Monitor process exits for a specific user:
///
/// ```rust
/// # use bpfx::{ProcessFilter, ProcessMask};
/// use bpfx_common::raw::FilterKey;
/// let filter = ProcessFilter {
///     mask: ProcessMask::EXIT,
///     filter: FilterKey::Uid(1000),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessFilter {
    /// Bitmask specifying which process event types should be observed.
    pub mask: ProcessMask,

    /// Optional key used to further restrict the events matched by the filter.
    pub filter: FilterKey,
}

/// Internal registration state for a process event subscription.
///
/// Stores the active filter and the channel used to deliver events
/// to the corresponding event stream.
#[derive(Debug, Clone)]
pub(crate) struct ProcessRegister {
    pub filter: ProcessFilter,
    pub tx: Sender<ProcessEvent>,
}

impl Subscription for ProcessFilter {
    type Event = ProcessEvent;
    type Stream = PollProcess;

    /// Registers the process-event probes and creates a stream for matching
    /// events.
    ///
    /// The subscription creates a bounded channel using the configured
    /// channel capacity, attaches the eBPF probes corresponding to the
    /// filter, and stores the registration in the [`Bpfx`] runtime.
    ///
    /// The returned [`PollProcess`] receives events produced by the
    /// registered process-event probes.
    fn subscribe(self, bpfx: &mut Bpfx) -> Result<Self::Stream> {
        let (tx, rx) = tokio::sync::mpsc::channel::<ProcessEvent>(bpfx.config.channel_capacity);
        let pr = ProcessRegister { filter: self, tx };
        attach_process_probe(&pr.filter, &mut bpfx.bpf, &bpfx.btf)?;
        bpfx.process = Some(pr);

        Ok(PollProcess { rx })
    }
}

impl BitOr for ProcessFilter {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self {
            mask: self.mask | rhs.mask,
            filter: self.filter,
        }
    }
}

impl Default for ProcessFilter {
    /// Creates a filter that matches all process event types without an
    /// additional key filter.
    fn default() -> Self {
        Self {
            mask: ProcessMask::ALL,
            filter: FilterKey::None,
        }
    }
}

impl ProcessFilter {
    pub const EXEC_FAILURE: Self = Self {
        mask: ProcessMask::EXEC_FAILURE,
        filter: FilterKey::None,
    };

    pub const NAMESPACE: Self = Self {
        mask: ProcessMask::NAMESPACE,
        filter: FilterKey::None,
    };

    pub const SIGNAL: Self = Self {
        mask: ProcessMask::SIGNAL,
        filter: FilterKey::None,
    };

    pub const CREDENTIAL: Self = Self {
        mask: ProcessMask::CREDENTIAL,
        filter: FilterKey::None,
    };

    pub const COMM_CHANGE: Self = Self {
        mask: ProcessMask::COMM_CHANGE,
        filter: FilterKey::None,
    };

    pub const CGROUP: Self = Self {
        mask: ProcessMask::CGROUP,
        filter: FilterKey::None,
    };

    /// Subscribes to process start events.
    pub const START: Self = Self {
        mask: ProcessMask::START,
        filter: FilterKey::None,
    };

    /// Subscribes to process fork events.
    pub const FORK: Self = Self {
        mask: ProcessMask::FORK,
        filter: FilterKey::None,
    };

    /// Subscribes to process exit events.
    pub const EXIT: Self = Self {
        mask: ProcessMask::EXIT,
        filter: FilterKey::None,
    };

    /// Subscribes to all supported process events.
    pub const ALL: Self = Self {
        mask: ProcessMask::ALL,
        filter: FilterKey::None,
    };
}

/// Completion of `execve`; retval is the raw syscall result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessExecFailureEvent {
    pub header: EventHeader,
    pub retval: i64,
}

impl Display for ProcessExecFailureEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} EXEC_FAILURE retval={}",
            self.header, self.retval,
        )
    }
}

/// Completion of `unshare`; retval is the raw syscall result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessNamespaceEvent {
    pub header: EventHeader,
    pub flags: u64,
    pub retval: i64,
}

impl Display for ProcessNamespaceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} NAMESPACE flags={} retval={}",
            self.header, self.flags, self.retval,
        )
    }
}

/// Signal generation, not delivery.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessSignalEvent {
    pub header: EventHeader,
    pub target_pid: i32,
    pub signal: i32,
    pub result: i32,
}

impl Display for ProcessSignalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} SIGNAL target_pid={} signal={} result={}",
            self.header, self.target_pid, self.signal, self.result,
        )
    }
}

/// Credentials installed by commit_creds; IDs are kernel IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessCredentialEvent {
    pub header: EventHeader,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
}

impl Display for ProcessCredentialEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} CREDENTIAL uid={} gid={} euid={} egid={}",
            self.header, self.uid, self.gid, self.euid, self.egid,
        )
    }
}

/// Task name after a rename.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessCommChangeEvent {
    pub header: EventHeader,
    pub target_pid: u32,
    pub comm: String,
}

impl Display for ProcessCommChangeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} COMM_CHANGE target_pid={} comm={}",
            self.header, self.target_pid, self.comm,
        )
    }
}

/// Cgroup attach tracepoint; header identifies the executing task.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProcessCgroupEvent {
    pub header: EventHeader,
    pub target_pid: i32,
    pub destination_id: u64,
}

impl Display for ProcessCgroupEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} CGROUP target_pid={} destination_id={}",
            self.header, self.target_pid, self.destination_id,
        )
    }
}
