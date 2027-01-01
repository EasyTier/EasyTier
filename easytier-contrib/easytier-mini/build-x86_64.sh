#!/bin/sh
set -eu

mini_script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$mini_script_dir/../.."

RUSTC_BOOTSTRAP=1 \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=clang \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-fuse-ld=lld -Zlocation-detail=file" \
    cargo build \
        --profile mini \
        --target x86_64-unknown-linux-musl \
        -Z build-std=std,panic_abort \
        -Z build-std-features=optimize_for_size \
        -p easytier-mini
