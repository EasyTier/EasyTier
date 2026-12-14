#!/usr/bin/env bash

set -Eeuo pipefail

readonly binaryen_version=131
readonly binaryen_release="version_${binaryen_version}"
readonly script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly repository_root=$(cd -- "${script_dir}/.." && pwd)
cd "$repository_root"
readonly target_dir="${CARGO_TARGET_DIR:-target}"
readonly raw_artifact="${target_dir}/wasm32-wasip1/release/easytier_core.wasm"
readonly artifact="${target_dir}/wasm32-wasip1/release/easytier_core_go_host.wasm"
readonly guest_dir="${target_dir}/wasi-go-host"
readonly quinn_patch="${script_dir}/quinn-wasip1.patch"
temporary=
optimized=
trap 'rm -f "$temporary" "$optimized"' EXIT

sha256_file() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "sha256sum or shasum is required" >&2
        return 1
    fi
}

download_verified() {
    local archive=$1 url=$2 checksum=$3
    if [[ -f "$archive" && $(sha256_file "$archive") == "$checksum" ]]; then
        return
    fi
    temporary="${archive}.$$"
    curl --fail --location --output "$temporary" "$url"
    if [[ $(sha256_file "$temporary") != "$checksum" ]]; then
        echo "SHA-256 mismatch for $url" >&2
        return 1
    fi
    mv "$temporary" "$archive"
}

# Only the WASI guest needs Quinn's abstract socket without the socket2 backend.
# Keep the patched sources separate from both Cargo's cache and native builds.
quinn_checksum() {
    local name=$1 version=$2 checksum
    checksum=$(awk -F '"' -v name="$name" -v version="$version" '
        /^name = / { selected = ($2 == name) }
        /^version = / { selected = selected && ($2 == version) }
        selected && /^checksum = / { print $2; exit }
    ' Cargo.lock)
    if [[ -z "$checksum" ]]; then
        echo "Missing $name $version in Cargo.lock. Check quinn-wasip1.patch after upgrading Quinn." >&2
        return 1
    fi
    echo "$checksum"
}

extract_quinn_crate() {
    local name=$1 version=$2 checksum=$3 directory=$4 filename cached archive
    filename="${name}-${version}.crate"
    archive="$guest_dir/$filename"
    for cached in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$filename"; do
        if [[ -f "$cached" && $(sha256_file "$cached") == "$checksum" ]]; then
            archive=$cached
            break
        fi
    done
    if [[ "$archive" == "$guest_dir/$filename" ]]; then
        download_verified "$archive" "https://static.crates.io/crates/$name/$filename" "$checksum"
    fi
    mkdir -p "$directory/$name"
    tar -xzf "$archive" -C "$directory/$name" --strip-components=1
}

prepare_guest_manifest() {
    local quinn_version=0.11.12 udp_version=0.5.16 sources core quinn_sha udp_sha
    quinn_sha=$(quinn_checksum quinn "$quinn_version")
    udp_sha=$(quinn_checksum quinn-udp "$udp_version")
    sources="quinn-$quinn_version-$udp_version-$(sha256_file "$quinn_patch")"
    mkdir -p "$guest_dir/src"
    if [[ ! -f "$guest_dir/$sources/.patched" ]]; then
        extract_quinn_crate quinn "$quinn_version" "$quinn_sha" "$guest_dir/$sources"
        extract_quinn_crate quinn-udp "$udp_version" "$udp_sha" "$guest_dir/$sources"
        patch -d "$guest_dir/$sources" -p1 -F 0 < "$quinn_patch"
        touch "$guest_dir/$sources/.patched"
    fi

    # A separate Cargo root scopes the patches and lockfile to this build. Select
    # easytier-core directly with -p so only the existing cdylib is compiled.
    core="$repository_root/easytier-core"
    if command -v cygpath >/dev/null; then
        core=$(cygpath -m "$core")
    fi
    : > "$guest_dir/src/lib.rs"
    cat Cargo.lock > "$guest_dir/Cargo.lock"
    cat > "$guest_dir/Cargo.toml" <<EOF
[workspace]
resolver = "2"

[package]
name = "easytier-wasi-build"
version = "0.0.0"
edition = "2024"

[dependencies.easytier-core]
path = "$core"
default-features = false
features = [
    "management", "proxy-smoltcp-stack", "wasi-crypto-offload",
    "aes-gcm", "tcp-hole-punch", "quic-proxy",
]

[patch.crates-io]
quinn = { path = "$sources/quinn" }
quinn-udp = { path = "$sources/quinn-udp" }

EOF
    awk '/^\[/ { release = ($0 == "[profile.release]") } release' Cargo.toml >> "$guest_dir/Cargo.toml"
}

resolve_binaryen_asset() {
    local operating_system machine
    operating_system=$(uname -s)
    machine=$(uname -m)

    case "$machine" in
        x86_64 | amd64) machine=x86_64 ;;
        aarch64 | arm64) machine=arm64 ;;
        *)
            echo "unsupported Binaryen host architecture: ${machine}" >&2
            return 1
            ;;
    esac

    case "$operating_system" in
        Linux)
            if [[ "$machine" == arm64 ]]; then
                binaryen_platform=aarch64-linux
                binaryen_sha256=ba991f677edd9a21d2bc96c0144bc8ac5b112d4d98a3eb266e075e22e557df2a
            else
                binaryen_platform=x86_64-linux
                binaryen_sha256=b5bf1f0eaf17c63ee588ff7a5954dc8f6ce2c26989051c66f24dfe9ece3e46db
            fi
            ;;
        Darwin)
            binaryen_platform="${machine}-macos"
            if [[ "$machine" == arm64 ]]; then
                binaryen_sha256=e441b48dc22163d209b4f05e44dc7210909b01237642b6c9ae48fd710a3ef83e
            else
                binaryen_sha256=d209fadd8a894bdaf3bd3612a23c32a0af184d2f4a979b8c789e6e4f6a4de883
            fi
            ;;
        MINGW* | MSYS* | CYGWIN*)
            binaryen_platform="${machine}-windows"
            binaryen_executable=.exe
            if [[ "$machine" == arm64 ]]; then
                binaryen_sha256=e3eaed3d43bcbba867895e55f5e3e9fcfebf776bc4ed6ee59cae071f083cedb9
            else
                binaryen_sha256=2f4edac1703a2f695254d6ff52ede03481e67db1f094915763d863158c17d9bc
            fi
            ;;
        *)
            echo "unsupported Binaryen host operating system: ${operating_system}" >&2
            return 1
            ;;
    esac
}

download_wasm_opt() {
    local archive archive_name archive_url cache_dir
    resolve_binaryen_asset
    archive_name="binaryen-${binaryen_release}-${binaryen_platform}.tar.gz"
    archive_url="https://github.com/WebAssembly/binaryen/releases/download/${binaryen_release}/${archive_name}"
    cache_dir="${target_dir}/binaryen/${binaryen_release}-${binaryen_platform}"
    archive="${cache_dir}/${archive_name}"
    wasm_opt="${cache_dir}/binaryen-${binaryen_release}/bin/wasm-opt${binaryen_executable:-}"
    if [[ -x "$wasm_opt" ]]; then
        return
    fi

    mkdir -p "$cache_dir"
    download_verified "$archive" "$archive_url" "$binaryen_sha256"
    tar -xzf "$archive" -C "$cache_dir"
    if [[ ! -x "$wasm_opt" ]]; then
        echo "wasm-opt is missing from Binaryen archive" >&2
        return 1
    fi
}

wasm_opt=${WASM_OPT:-}
if [[ -z "$wasm_opt" ]]; then
    download_wasm_opt
fi
version=$("$wasm_opt" --version)
if [[ "$version" != *"version ${binaryen_version} "* ]]; then
    echo "wasm-opt ${binaryen_version} is required, got: ${version}" >&2
    exit 1
fi

prepare_guest_manifest
cargo build --release --target wasm32-wasip1 -p easytier-core \
    --manifest-path "$guest_dir/Cargo.toml" --target-dir "$target_dir"

optimized="${artifact}.wasm-opt.$$"
"$wasm_opt" -O4 \
    --enable-bulk-memory \
    --enable-bulk-memory-opt \
    --enable-nontrapping-float-to-int \
    "$raw_artifact" \
    -o "$optimized"
mv "$optimized" "$artifact"
echo "built ${artifact} with ${version}"
