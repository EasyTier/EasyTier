#!/usr/bin/env bash
# Reproduce KCP proxy destination fd retention without a TUN or root access.
# 用法：BUILD=1 scripts/repro_fd_leak.sh；只操作本脚本启动的进程。
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CORE=${EASYTIER_CORE_BIN:-"$ROOT/target/debug/easytier-core"}
CLI=${EASYTIER_CLI_BIN:-"$ROOT/target/debug/easytier-cli"}
BUILD=${BUILD:-0}
CONNECTIONS=${CONNECTIONS:-100}
CONCURRENCY=${CONCURRENCY:-16}
PAYLOAD_MB=${PAYLOAD_MB:-16}
LOG_LEVEL=${LOG_LEVEL:-info}

SOCKS_PORT=${SOCKS_PORT:-18080}
RPC_A_PORT=${RPC_A_PORT:-18081}
RPC_B_PORT=${RPC_B_PORT:-18082}
PEER_PORT=${PEER_PORT:-19010}
DST_PORT=${DST_PORT:-23426}
DST_IP=${DST_IP:-10.99.0.2}
RUN_DIR=${RUN_DIR:-"$ROOT/.repro/script-$(date +%Y%m%d-%H%M%S)-$$"}
NETWORK_NAME=${NETWORK_NAME:-"fdleak-repro-$(date +%Y%m%d-%H%M%S)-$$"}
mkdir -p "$RUN_DIR/logs" "$RUN_DIR/state-a" "$RUN_DIR/state-b"

if [[ "$BUILD" == 1 ]]; then
    cargo build --manifest-path "$ROOT/Cargo.toml" -p easytier \
        --bin easytier-core --bin easytier-cli
fi
[[ -x "$CORE" ]] || { printf 'missing easytier-core: %s\n' "$CORE" >&2; exit 2; }
[[ -x "$CLI" ]] || { printf 'missing easytier-cli: %s\n' "$CLI" >&2; exit 2; }

A_PID=
B_PID=
SERVER_PID=
cleanup() {
    local pids=()
    for pid in "$A_PID" "$B_PID" "$SERVER_PID"; do
        [[ -n "$pid" ]] && pids+=("$pid")
    done
    if ((${#pids[@]})); then
        kill -TERM "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

# 目的服务收到一个字节后发送 PAYLOAD_MB MiB，再关闭；客户端不读响应。
FD_LEAK_DST_PORT=$DST_PORT FD_LEAK_PAYLOAD_MB=$PAYLOAD_MB \
    python3 -I -u -c 'import os, socket, threading
port = int(os.environ["FD_LEAK_DST_PORT"])
payload_mb = int(os.environ["FD_LEAK_PAYLOAD_MB"])
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", port))
listener.listen()
print("flood-server-ready", flush=True)
def handle(conn):
    try:
        conn.recv(65536)
        chunk = b"x" * 1048576
        for _ in range(payload_mb):
            conn.sendall(chunk)
    except OSError:
        pass
    finally:
        conn.close()
while True:
    conn, _ = listener.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
' >"$RUN_DIR/logs/server.log" 2>&1 &
SERVER_PID=$!

COMMON=(
    --disable-env-parsing
    --network-name "$NETWORK_NAME"
    --network-secret fdleak-test-only
    --no-tun true
    --bind-device false
    --latency-first true
    --enable-kcp-proxy true
    --disable-kcp-input false
    --disable-udp-hole-punching true
    --disable-tcp-hole-punching true
    --disable-ipv6 true
    --stun-servers
    --stun-servers-v6
    --tcp-stun-servers
    --console-log-level "$LOG_LEVEL"
    --file-log-level off
)

"$CORE" "${COMMON[@]}" \
    --instance-name fdleak-b --ipv4 "$DST_IP/16" \
    --listeners "tcp://127.0.0.1:$PEER_PORT" \
    --rpc-portal "127.0.0.1:$RPC_B_PORT" \
    --state-dir "$RUN_DIR/state-b" \
    >"$RUN_DIR/logs/node-b.log" 2>&1 &
B_PID=$!

"$CORE" "${COMMON[@]}" \
    --instance-name fdleak-a --ipv4 10.99.0.1/16 \
    --peers "tcp://127.0.0.1:$PEER_PORT" --no-listener \
    --socks5 "$SOCKS_PORT" --rpc-portal "127.0.0.1:$RPC_A_PORT" \
    --state-dir "$RUN_DIR/state-a" \
    >"$RUN_DIR/logs/node-a.log" 2>&1 &
A_PID=$!

ready=0
for _ in {1..150}; do
    if ! kill -0 "$A_PID" 2>/dev/null || ! kill -0 "$B_PID" 2>/dev/null; then
        printf 'an EasyTier process exited; inspect %s/logs\n' "$RUN_DIR" >&2
        exit 1
    fi
    if "$CLI" -p "127.0.0.1:$RPC_A_PORT" peer 2>/dev/null | grep -q "$DST_IP"; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ "$ready" == 1 ]] || { printf 'peers did not connect\n' >&2; exit 1; }

SAMPLES="$RUN_DIR/fd-samples.tsv"
printf 'label\telapsed_seconds\tdestination_fds\ttotal_fds\n' >"$SAMPLES"
START=$(date +%s)
sample() {
    local label=$1 now output matching total
    now=$(date +%s)
    output=$(lsof -nP -p "$B_PID" 2>/dev/null)
    matching=$(printf '%s\n' "$output" | grep ' TCP ' | grep -c -- "->127.0.0.1:$DST_PORT" || true)
    total=$(printf '%s\n' "$output" | grep -c '^' || true)
    if ((total > 0)); then total=$((total - 1)); fi
    printf '%s\t%s\t%s\t%s\n' "$label" "$((now - START))" "$matching" "$total" | tee -a "$SAMPLES"
}

printf 'run_dir=%s connections=%s concurrency=%s payload_mb=%s\n' \
    "$RUN_DIR" "$CONNECTIONS" "$CONCURRENCY" "$PAYLOAD_MB"
"$CORE" --version
sample before

FD_LEAK_CONNECTIONS=$CONNECTIONS FD_LEAK_CONCURRENCY=$CONCURRENCY \
FD_LEAK_SOCKS_PORT=$SOCKS_PORT FD_LEAK_DST_IP=$DST_IP FD_LEAK_DST_PORT=$DST_PORT \
    python3 -I -u -c 'import concurrent.futures, os, socket, struct
connections = int(os.environ["FD_LEAK_CONNECTIONS"])
concurrency = int(os.environ["FD_LEAK_CONCURRENCY"])
socks_port = int(os.environ["FD_LEAK_SOCKS_PORT"])
dst_ip = os.environ["FD_LEAK_DST_IP"]
dst_port = int(os.environ["FD_LEAK_DST_PORT"])

def recv_exact(stream, size):
    reply = bytearray()
    while len(reply) < size:
        chunk = stream.recv(size - len(reply))
        if not chunk:
            raise EOFError(f"SOCKS reply ended after {len(reply)} of {size} bytes")
        reply.extend(chunk)
    return reply

def connect_and_abandon(i):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=15) as stream:
        stream.sendall(b"\x05\x01\x00")
        method = recv_exact(stream, 2)
        assert method == b"\x05\x00", (i, method)
        request = b"\x05\x01\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port)
        stream.sendall(request)
        response = recv_exact(stream, 10)
        assert response[1] == 0, (i, response)
        stream.sendall(b"x")
    return i

with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
    completed = len(list(pool.map(connect_and_abandon, range(connections))))
print(f"connections_completed={completed}", flush=True)
' | tee "$RUN_DIR/traffic.log"

sample immediate
sleep 5
sample after_5s
sleep 25
sample after_30s
sleep 60
sample after_90s
printf 'samples=%s\n' "$SAMPLES"
