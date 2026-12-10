# bpfx

`bpfx` is an eBPF-based Linux observability library for Rust that provides
structured, real-time visibility into process, filesystem, network, and
memory activity.

It exposes a unified, asynchronous API covering 47 event categories,
allowing applications to observe kernel-level activity without writing
or managing their own eBPF programs.

`bpfx` handles eBPF program loading, probe attachment, event filtering,
and event decoding, delivering typed Rust events through asynchronous
streams.

## Features

- Extensive process, filesystem, network, and memory observability.
- Selective event subscriptions using composable event masks.
- Process context associated with events, including PID, TID, PPID,
  UID, GID, command name, and timestamp.
- Kernel-side filtering by process identity, filesystem path, file
  type, and network protocol, where supported.
- Operation-specific metadata, including return values, inode numbers,
  network addresses, ports, and other kernel-level information,
  where available.
- Asynchronous `Stream`-based event consumption.
- Built on [Aya](https://github.com/aya-rs/aya).

## Supported Events

### Process

Monitor process lifecycle, execution, identity, and changes to the
process environment.

| Event mask | Description |
| --- | --- |
| `START` | Successful program execution |
| `FORK` | Process and thread creation |
| `EXIT` | Process group exit |
| `EXEC_FAILURE` | Failed `execve` and `execveat` operations |
| `NAMESPACE` | Namespace changes through `unshare` |
| `SIGNAL` | Signal generation |
| `CREDENTIAL` | Process credential changes |
| `COMM_CHANGE` | Task command name changes |
| `CGROUP` | Task attachment to control groups |

### Filesystem

Monitor file I/O, filesystem changes, directory operations, links,
permissions, ownership, and extended attributes.

| Event mask | Description |
| --- | --- |
| `OPEN` | File opens |
| `CLOSE` | File closes |
| `CREATE` | File creation |
| `READ` | File read operations |
| `WRITE` | File write operations |
| `DELETE` | File deletion |
| `RENAME` | File and directory renames |
| `MKDIR` | Directory creation |
| `RMDIR` | Directory removal |
| `TRUNCATE` | File truncation |
| `FILE_SYNC` | File synchronization (`fsync` and `fdatasync`) |
| `FILE_CHMOD` | File permission changes |
| `FILE_CHOWN` | File ownership changes |
| `FILE_LINK` | Hard link creation |
| `FILE_SYMLINK` | Symbolic link creation |
| `FILE_SETXATTR` | Extended attribute creation and modification |
| `FILE_REMOVEXATTR` | Extended attribute removal |

Depending on the operation, filesystem events expose metadata such as
file paths, inode numbers, file types, permissions, ownership, flags,
I/O sizes, and operation return values.

### Network

Monitor TCP and UDP socket activity, data transfer operations,
connection lifecycle, and TCP protocol events.

| Event mask | TCP | UDP | Description |
| --- | :---: | :---: | --- |
| `CONNECT` | Yes | Yes | Socket connection operations |
| `ACCEPT` | Yes | - | Incoming connection acceptance |
| `CLOSE` | Yes | Yes | Socket closure |
| `BIND` | Yes | - | Socket binding |
| `LISTEN` | Yes | - | Socket listening |
| `SEND` | Yes | Yes | Socket data transmission |
| `RECEIVE` | Yes | Yes | Socket data reception |
| `TCP_RETRANSMIT` | Yes | - | TCP retransmissions |
| `TCP_STATE_CHANGE` | Yes | - | TCP connection state transitions |
| `TCP_RESET` | Yes | - | Sent and received TCP resets |
| `SOCKET_ERROR` | Yes | - | Socket error reports |
| `SOCKET_SHUTDOWN` | Yes | - | Socket shutdown operations |

Network events expose connection and operation-specific information,
including local and remote addresses, ports, protocols, and other
socket metadata where available.

### Memory

Monitor virtual memory operations, memory pressure, page faults,
and swap activity.

| Event mask | Description |
| --- | --- |
| `MMAP` | Memory mappings |
| `UNMAP` | Memory unmapping |
| `PROTECT` | Memory protection changes (`mprotect`) |
| `REMAP` | Memory remapping (`mremap`) |
| `BRK` | Program break operations |
| `OOM_KILL` | Out-of-memory victim selection |
| `PAGE_FAULT` | Userspace page faults |
| `RECLAIM` | Direct memory reclaim activity |
| `SWAP` | Swap-in and swap-out activity |

Memory events provide visibility into memory management operations
and kernel activity associated with memory pressure.

Swap events represent swap operation attempts rather than completed
physical storage I/O.

## Filtering

Applications can control which events are captured through event masks
and category-specific filters.

Supported filtering criteria include:

- Process ID (PID)
- Thread ID (TID)
- Parent process ID (PPID)
- User ID (UID)
- Group ID (GID)
- Filesystem path
- File type
- Network protocol
- Event type

Multiple event masks can be combined using bitwise operators.

Filtering is performed in kernel space where supported, reducing
unnecessary event transfers to userspace.

Filter availability depends on the event category and the metadata
available at the corresponding kernel hook.

## Requirements

- Linux with eBPF and BTF support.
- Root privileges or the required Linux capabilities.
- Kernel support for the hooks associated with the subscribed events.

Some filesystem events require BPF LSM support.

Event availability depends on the running kernel version,
architecture, and configuration.

## Documentation

- [API Documentation](https://docs.rs/bpfx/latest/bpfx/)
- [crates.io](https://crates.io/crates/bpfx)

## Installation

```bash
cargo add bpfx
```

## Quick Start

Examples use the following dependencies btw:
```bash
cargo add futures anyhow
cargo add tokio --features macros,rt-multi-thread
```

Subscribe to all supported process events and consume them
asynchronously.

```rust
use bpfx::{Bpfx, process::ProcessFilter};
use futures::StreamExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(ProcessFilter::ALL)?;

    let _runtime = bpfx.run();

    while let Some(event) = events.next().await {
        println!("{event:?}");
    }

    Ok(())
}
```

## Examples

### Process Events

Monitor process start events.

```rust
use bpfx::{Bpfx, process::ProcessFilter};
use futures::StreamExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(ProcessFilter::START)?;

    let _runtime = bpfx.run();

    while let Some(event) = events.next().await {
        println!("{event:?}");
    }

    Ok(())
}
```

### File Events

Monitor file creation, deletion, renames, and directory changes
using a combination of event masks.

```rust
use bpfx::{
    Bpfx,
    file::{FileFilter, FileMask},
};
use futures::StreamExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(FileFilter {
        event_type: FileMask::CREATE
            | FileMask::DELETE
            | FileMask::RENAME
            | FileMask::MKDIR
            | FileMask::RMDIR,
        ..Default::default()
    })?;

    let _runtime = bpfx.run();

    while let Some(event) = events.next().await {
        println!("{event:?}");
    }

    Ok(())
}
```

### Network Events

Monitor TCP connections, state changes, retransmissions, and resets.

```rust
use bpfx::{
    Bpfx,
    network::{NetworkFilter, NetworkMask, ProtocolMask},
};
use futures::StreamExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(NetworkFilter {
        protocol_mask: ProtocolMask::TCP,
        event_mask: NetworkMask::CONNECT
            | NetworkMask::TCP_STATE_CHANGE
            | NetworkMask::TCP_RETRANSMIT
            | NetworkMask::TCP_RESET,
        ..Default::default()
    })?;

    let _runtime = bpfx.run();

    while let Some(event) = events.next().await {
        println!("{event:?}");
    }

    Ok(())
}
```

### Memory Events

Monitor memory pressure, page faults, reclaim, and swap activity.

```rust
use bpfx::{
    Bpfx,
    memory::{MemoryFilter, MemoryMask},
};
use futures::StreamExt;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut bpfx = Bpfx::new()?;

    let mut events = bpfx.subscribe(MemoryFilter {
        mask: MemoryMask::OOM_KILL
            | MemoryMask::PAGE_FAULT
            | MemoryMask::RECLAIM
            | MemoryMask::SWAP,
        ..Default::default()
    })?;

    let _runtime = bpfx.run();

    while let Some(event) = events.next().await {
        println!("{event:?}");
    }

    Ok(())
}
```

### Filtering by Process

Only receive events associated with a specific process.

```rust
use bpfx::{
    FilterKey,
    process::ProcessFilter,
};

let filter = ProcessFilter {
    filter: FilterKey::Pid(1234),
    ..ProcessFilter::ALL
};
```

## Architecture

`bpfx` uses a combination of kernel tracepoints, fentry/fexit probes,
kprobes, and BPF LSM hooks to capture system activity.

Events are filtered in kernel space and transferred to userspace
through BPF ring buffers. The userspace runtime decodes raw events
into typed Rust structures and delivers them through asynchronous
event streams.

```text
                  Linux Kernel
                       |
       +---------------+---------------+
       |               |               |
  Tracepoints    fentry/fexit    kprobes / LSM
       |               |               |
       +---------------+---------------+
                       |
               Kernel-side Filtering
                       |
                 BPF Ring Buffer
                       |
                  bpfx Runtime
                       |
              Typed Async Event Streams
                       |
                  Application
```

Applications interact with the subscription API rather than
directly managing kernel hooks, BPF maps, or raw event
representations.

## Use Cases

- System activity monitoring and event collection.
- Filesystem activity tracking and journaling.
- Process lifecycle and execution monitoring.
- Process credential, namespace, and cgroup monitoring.
- Network connection and socket activity monitoring.
- TCP connection diagnostics.
- Memory pressure and memory activity monitoring.
- Infrastructure observability agents.
- Security monitoring and event collection.
- Embedding kernel-level observability into Rust applications.

## Limitations

- Event availability depends on kernel version, architecture,
  and configuration.
- Filesystem paths and other operation-specific metadata may not
  be available for every event.
- Events may be dropped when the BPF ring buffer reaches capacity.

## License

Licensed under the MIT License.
