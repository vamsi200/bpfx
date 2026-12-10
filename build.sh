#!/usr/bin/env bash
set -e

if [[ "${REGENERATE_BINDINGS:-0}" == 1 ]]; then
  aya-tool generate renamedata dentry inode file path sock socket task_struct cred mount kernfs_open_file >bpfx-ebpf/src/bindings.rs
fi

RUSTFLAGS=-Awarnings cargo +nightly build \
  -Z build-std=core \
  --target bpfel-unknown-none \
  --release \
  --manifest-path bpfx-ebpf/Cargo.toml

mkdir -p assets
cp target/bpfel-unknown-none/release/bpfx-ebpf assets/bpfx-ebpf.o
