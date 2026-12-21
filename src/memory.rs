use crate::error::*;
use crate::{
    Bpfx,
    common::{EventHeader, ProcessId},
    core::{Subscription, attach_mem_probe},
};
use bpfx_common::raw::FilterKey;
use core::fmt;
use futures::Stream;
use std::fmt::Display;
use std::{
    ops::{BitOr, BitOrAssign},
    time::Duration,
};
use tokio::sync::mpsc::Sender;

/// Emitted when the kernel completes a virtual memory mapping operation.
/// Generated from the `vm_mmap_pgoff` fexit hook.
/// This event is emitted immediately after the kernel finishes creating a
/// virtual memory mapping.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryMapEvent {
    pub header: EventHeader,
    pub requested_address: usize,
    pub length: u64,
    pub protection: u32,
    pub flags: u32,
    pub mapped_address: usize,
}

impl Display for MemoryMapEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} MMAP addr={:#x} len={:#x} -> {:#x}",
            self.header, self.requested_address, self.length, self.mapped_address,
        )
    }
}

/// Emitted when the kernel completes a virtual memory unmapping operation.
/// Generated from the `__vm_munmap` fexit hook.
/// This event is emitted immediately after the kernel finishes removing a
/// virtual memory mapping.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryUnmapEvent {
    pub header: EventHeader,
    pub requested_address: usize,
    pub length: u64,
    pub mapped_address: usize,
}

impl Display for MemoryUnmapEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} MUNMAP addr={:#x} len={:#x}",
            self.header, self.requested_address, self.length,
        )
    }
}

/// A stream of memory events.
///
/// Instances of this type are returned by [`Bpfx::subscribe`] when subscribing
/// with a [`MemoryFilter`].
///
/// Implements [`futures::Stream`], yielding [`MemoryEvent`].
pub struct PollMem {
    rx: tokio::sync::mpsc::Receiver<MemoryEvent>,
}

impl Stream for PollMem {
    type Item = MemoryEvent;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let pm = self.get_mut();
        pm.rx.poll_recv(cx)
    }
}

/// A virtual memory event.
///
/// This enum groups virtual memory mapping and unmapping events emitted by
/// bpfx.
///
/// Use pattern matching or the provided helper methods to inspect the
/// underlying event.
///
/// This enum is marked as `non_exhaustive` and may gain additional variants
/// in future releases.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MemoryEvent {
    MemoryProtect(MemoryProtectEvent),
    MemoryRemap(MemoryRemapEvent),
    MemoryBrk(MemoryBrkEvent),
    OomKill(OomKillEvent),
    PageFault(PageFaultEvent),
    MemoryReclaim(MemoryReclaimEvent),
    MemorySwap(MemorySwapEvent),
    MemoryMap(MemoryMapEvent),
    MemoryUnMap(MemoryUnmapEvent),
}

impl Display for MemoryEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemoryMap(e) => e.fmt(f),
            Self::MemoryProtect(e) => e.fmt(f),
            Self::MemoryRemap(e) => e.fmt(f),
            Self::MemoryBrk(e) => e.fmt(f),
            Self::OomKill(e) => e.fmt(f),
            Self::PageFault(e) => e.fmt(f),
            Self::MemoryReclaim(e) => e.fmt(f),
            Self::MemorySwap(e) => e.fmt(f),
            Self::MemoryUnMap(e) => e.fmt(f),
        }
    }
}

impl MemoryEvent {
    /// Returns the event header associated with this memory event.
    pub fn header(&self) -> &EventHeader {
        match self {
            Self::MemoryMap(e) => &e.header,
            Self::MemoryProtect(e) => &e.header,
            Self::MemoryRemap(e) => &e.header,
            Self::MemoryBrk(e) => &e.header,
            Self::OomKill(e) => &e.header,
            Self::PageFault(e) => &e.header,
            Self::MemoryReclaim(e) => &e.header,
            Self::MemorySwap(e) => &e.header,
            Self::MemoryUnMap(e) => &e.header,
        }
    }

    /// Returns the process associated with this memory event.
    pub fn process(&self) -> ProcessId {
        self.header().process()
    }

    /// Returns the timestamp at which the memory event occurred.
    pub fn timestamp(&self) -> Duration {
        self.header().timestamp()
    }

    /// Returns `true` if the event originated from a kernel thread.
    pub fn is_kernel_thread(&self) -> bool {
        self.header().is_kernel_thread()
    }

    /// Returns `true` if this is a memory mapping event.
    pub fn is_mmap(&self) -> bool {
        matches!(self, Self::MemoryMap(_))
    }

    /// Returns `true` if this is a memory unmapping event.
    pub fn is_unmap(&self) -> bool {
        matches!(self, Self::MemoryUnMap(_))
    }
}

/// Bitmask describing which memory events should generate notifications.
///
/// # Examples
///
/// ```rust
/// # use bpfx::memory::MemoryMask;
/// let mask = MemoryMask::MMAP | MemoryMask::UNMAP;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Copy, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryMask(u16);

impl MemoryMask {
    pub const MMAP: Self = Self(1 << 0);
    pub const UNMAP: Self = Self(1 << 1);

    pub const PROTECT: Self = Self(1 << 2);
    pub const REMAP: Self = Self(1 << 3);
    pub const BRK: Self = Self(1 << 4);
    pub const OOM_KILL: Self = Self(1 << 5);
    pub const PAGE_FAULT: Self = Self(1 << 6);
    pub const RECLAIM: Self = Self(1 << 7);
    pub const SWAP: Self = Self(1 << 8);

    pub const ALL: Self = Self(
        Self::MMAP.0
            | Self::UNMAP.0
            | Self::PROTECT.0
            | Self::REMAP.0
            | Self::BRK.0
            | Self::OOM_KILL.0
            | Self::PAGE_FAULT.0
            | Self::RECLAIM.0
            | Self::SWAP.0,
    );

    /// Returns whether this mask includes every bit set in `other`.
    pub fn contains(&self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for MemoryMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MemoryMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0
    }
}

/// Configures which memory events are delivered.
///
/// A `MemoryFilter` controls:
///
/// - which memory operations generate events (`mask`)
/// - an optional process-based filter (`filter`)
///
/// # Examples
///
/// Monitor only `mmap` events from a specific process:
///
/// ```rust
/// # use bpfx::{MemoryFilter, MemoryMask};
/// use bpfx_common::raw::FilterKey;
/// let filter = MemoryFilter {
///     mask: MemoryMask::MMAP,
///     filter: FilterKey::Pid(1234),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemoryFilter {
    pub mask: MemoryMask,
    pub filter: FilterKey,
}

/// Internal registration state for a memory event subscription.
///
/// A registration owns the [`MemoryFilter`] used to configure the attached
/// probes and the channel through which matching [`MemoryEvent`]s are
/// delivered to the associated [`PollMem`] stream.
#[derive(Debug, Clone)]
pub(crate) struct MemRegister {
    pub filter: MemoryFilter,
    pub tx: Sender<MemoryEvent>,
}

impl Subscription for MemoryFilter {
    type Event = MemoryEvent;
    type Stream = PollMem;

    /// Registers the memory-event probes and creates a stream for matching
    /// events.
    ///
    /// The subscription creates a bounded channel using the configured
    /// channel capacity, attaches the eBPF probes corresponding to the
    /// filter, and stores the registration in the [`Bpfx`] runtime.
    ///
    /// The returned [`PollMem`] receives events produced by the registered
    /// memory-event probes.
    fn subscribe(self, bpfx: &mut Bpfx) -> Result<Self::Stream> {
        let (tx, rx) = tokio::sync::mpsc::channel::<MemoryEvent>(bpfx.config.channel_capacity);
        let fr = MemRegister { filter: self, tx };
        attach_mem_probe(&fr.filter, &mut bpfx.bpf, &bpfx.btf)?;
        bpfx.mem = Some(fr);

        Ok(PollMem { rx })
    }
}

impl Default for MemoryFilter {
    /// Creates a filter that subscribes to all supported memory events.
    fn default() -> Self {
        Self {
            mask: MemoryMask::ALL,
            filter: FilterKey::None,
        }
    }
}

impl MemoryFilter {
    pub const PROTECT: Self = Self {
        mask: MemoryMask::PROTECT,
        filter: FilterKey::None,
    };

    pub const REMAP: Self = Self {
        mask: MemoryMask::REMAP,
        filter: FilterKey::None,
    };

    pub const BRK: Self = Self {
        mask: MemoryMask::BRK,
        filter: FilterKey::None,
    };

    pub const OOM_KILL: Self = Self {
        mask: MemoryMask::OOM_KILL,
        filter: FilterKey::None,
    };

    pub const PAGE_FAULT: Self = Self {
        mask: MemoryMask::PAGE_FAULT,
        filter: FilterKey::None,
    };

    pub const RECLAIM: Self = Self {
        mask: MemoryMask::RECLAIM,
        filter: FilterKey::None,
    };

    pub const SWAP: Self = Self {
        mask: MemoryMask::SWAP,
        filter: FilterKey::None,
    };

    /// Subscribes to all supported memory events.
    ///
    /// No additional process or key filtering is applied.
    pub const ALL: Self = Self {
        mask: MemoryMask::ALL,
        filter: FilterKey::None,
    };

    /// Subscribes to memory mapping events.
    ///
    /// This includes events generated when memory is mapped into a process.
    pub const MMAP: Self = Self {
        mask: MemoryMask::MMAP,
        filter: FilterKey::None,
    };

    /// Subscribes to memory unmapping events.
    ///
    /// This includes events generated when a memory mapping is removed from
    /// a process.
    pub const UNMAP: Self = Self {
        mask: MemoryMask::UNMAP,
        filter: FilterKey::None,
    };
}

impl BitOr for MemoryFilter {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self {
            mask: self.mask | rhs.mask,
            filter: self.filter,
        }
    }
}

/// Completion of `mprotect`; retval is the raw syscall result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryProtectEvent {
    pub header: EventHeader,
    pub address: u64,
    pub length: u64,
    pub protection: u64,
    pub retval: i64,
}

impl Display for MemoryProtectEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} PROTECT address={} length={} protection={} retval={}",
            self.header, self.address, self.length, self.protection, self.retval,
        )
    }
}

/// Completion of `mremap`; retval is the raw syscall result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryRemapEvent {
    pub header: EventHeader,
    pub old_address: u64,
    pub old_length: u64,
    pub new_length: u64,
    pub flags: u64,
    pub new_address: u64,
    pub retval: i64,
}

impl Display for MemoryRemapEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} REMAP old_address={} old_length={} new_length={} flags={} new_address={} retval={}",
            self.header,
            self.old_address,
            self.old_length,
            self.new_length,
            self.flags,
            self.new_address,
            self.retval,
        )
    }
}

/// Completion of `brk`; retval is the raw syscall result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryBrkEvent {
    pub header: EventHeader,
    pub address: u64,
    pub retval: i64,
}

impl Display for MemoryBrkEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} BRK address={} retval={}",
            self.header, self.address, self.retval,
        )
    }
}

/// Victim selected by the OOM killer; header identifies the executing task.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OomKillEvent {
    pub header: EventHeader,
    pub victim_pid: u32,
    pub victim_comm: String,
}

impl Display for OomKillEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} OOM_KILL victim_pid={} victim_comm={}",
            self.header, self.victim_pid, self.victim_comm,
        )
    }
}

/// User-mode page fault on x86; not necessarily a failed access.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PageFaultEvent {
    pub header: EventHeader,
    pub address: u64,
    pub instruction_pointer: u64,
    pub error_code: u64,
}

impl Display for PageFaultEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} PAGE_FAULT address={} instruction_pointer={} error_code={}",
            self.header, self.address, self.instruction_pointer, self.error_code,
        )
    }
}

/// Direct reclaim completion; excludes background reclaim.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryReclaimEvent {
    pub header: EventHeader,
    pub duration_ns: u64,
    pub reclaimed_pages: u64,
}

impl Display for MemoryReclaimEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} RECLAIM duration_ns={} reclaimed_pages={}",
            self.header, self.duration_ns, self.reclaimed_pages,
        )
    }
}

/// Swap I/O submission, not completion or a page count.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "archive",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemorySwapEvent {
    pub header: EventHeader,
    pub write: bool,
}

impl Display for MemorySwapEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} SWAP write={}", self.header, self.write,)
    }
}
