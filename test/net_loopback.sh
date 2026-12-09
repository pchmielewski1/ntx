#!/bin/sh
# NSEC-only end-to-end network check for `make test-net`.
#   1. binary smoke: build banner, JSON port inside --port-lo/--port-hi
#   2. seed + leech over loopback through a local UDP tracker: the leech
#      verifies a sha1-known file — every peer byte crossed an NSEC channel
#   3. negative: a legacy plaintext BitTorrent handshake is refused with an
#      `nsec reject` (no plaintext path exists any more)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
test -x ./ntx
# Share needs a pinned HTTPS share-tracker table to pass the availability gate, and
# the release table is UNPINNABLE (no tracker serves an ML-DSA-87 cert — inventory
# §5), so the seed legs run on the test build, exactly like make test-share. The
# release ./ntx is still the binary under test for the smoke stage below.
NTX=${NTX:-./ntx-sharetest}
test -x "$NTX" || { echo "test-net: $NTX missing (run make ntx-sharetest)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "test-net: python3 required" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
PIDS=""
cleanup_pids() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap 'cleanup_pids; rm -rf "$WORK"' EXIT INT TERM

# ---------- ports ----------
read -r TRK_PORT SEED_PORT <<EOF
$(python3 - <<'PY'
import socket
def free():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
print(free(), free())
PY
)
EOF
test -n "$TRK_PORT" && test -n "$SEED_PORT"

# ---------- fixture: data file + an ntx-built hybrid torrent (BEP52) ----------
python3 - "$WORK" <<'PY'
import os, sys
work = sys.argv[1]
os.makedirs(os.path.join(work, "seedstore"), exist_ok=True)
os.makedirs(os.path.join(work, "leechstore"), exist_ok=True)
os.makedirs(os.path.join(work, "bootstrap"), exist_ok=True)
with open(os.path.join(work, "data.bin"), "wb") as f:
    f.write(bytes((i * 7 + 13) & 0xFF for i in range(65536)))
PY

read -r BOOT_PORT <<EOF
$(python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
EOF
timeout 60 "$NTX" --share="$WORK/data.bin" --store-dir="$WORK/bootstrap" \
    --allow-local-peers --port-lo="$BOOT_PORT" --port-hi="$BOOT_PORT" \
    >"$WORK/boot.out" 2>"$WORK/boot.err" || true
TORRENT=$(find "$WORK/bootstrap" -name '*.torrent' | head -n 1)
test -n "$TORRENT" || { echo "test-net: bootstrap share produced no .torrent" >&2; tail -20 "$WORK/boot.err" >&2; exit 1; }

# point the download-side announce at the local tracker (the info dict — and
# with it the info hash the share is keyed on — is left untouched)
python3 - "$TORRENT" "$WORK/seed.torrent" "$TRK_PORT" <<'PY'
import sys
src, dst, trk = sys.argv[1], sys.argv[2], ("udp://127.0.0.1:%s/announce" % sys.argv[3]).encode()
buf = open(src, "rb").read()

def dec(b, i=0):
    c = b[i:i+1]
    if c == b'i':
        j = b.index(b'e', i); return int(b[i+1:j]), j+1
    if c == b'l':
        i += 1; out = []
        while b[i:i+1] != b'e':
            v, i = dec(b, i); out.append(v)
        return out, i+1
    if c == b'd':
        i += 1; out = {}
        while b[i:i+1] != b'e':
            k, i = dec(b, i); v, i = dec(b, i); out[k] = v
        return out, i+1
    j = b.index(b':', i); n = int(b[i:j]); return b[j+1:j+1+n], j+1+n

def enc(o, out):
    if isinstance(o, int): out.append(b"i%de" % o)
    elif isinstance(o, bytes): out.append(b"%d:" % len(o) + o)
    elif isinstance(o, dict):
        out.append(b"d")
        for k in sorted(o): enc(k, out); enc(o[k], out)
        out.append(b"e")
    elif isinstance(o, list):
        out.append(b"l")
        for v in o: enc(v, out)
        out.append(b"e")

top, end = dec(buf)
assert end == len(buf)
top[b"announce"] = trk
top.pop(b"announce-list", None)
parts = []
enc(top, parts)
open(dst, "wb").write(b"".join(parts))
PY
test -s "$WORK/seed.torrent"

# ---------- local UDP tracker (BEP15): every announce returns the seeder ----------
python3 - "$TRK_PORT" "$SEED_PORT" >"$WORK/tracker.log" 2>&1 <<'PY' &
import socket, struct, sys
trk_port, seed_port = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", trk_port))
s.settimeout(120)
while True:
    try:
        pkt, addr = s.recvfrom(2048)
    except socket.timeout:
        break
    if len(pkt) < 16:
        continue
    proto, action, tid = struct.unpack_from("!qii", pkt)
    # replies carry NO protocol prefix: action i32 | tid i32 | ...
    if action == 0:
        s.sendto(struct.pack("!iiq", 0, tid, 0x4E534543), addr)
    elif action == 1:
        body = struct.pack("!iiiii", 1, tid, 15, 0, 1)
        body += socket.inet_aton("127.0.0.1") + struct.pack("!H", seed_port)
        s.sendto(body, addr)
PY
TRK_PID=$!
PIDS="$PIDS $TRK_PID"

# ---------- smoke: build banner + JSON port in range ----------
SMOKE_OUT=$WORK/smoke.out
SMOKE_ERR=$WORK/smoke.err
set +e
timeout 2 ./ntx --port-lo=6881 --port-hi=6891 --stats-json \
    'magnet:?xt=urn:btih:0000000000000000000000000000000000000000&dn=loopback-smoke' \
    >"$SMOKE_OUT" 2>"$SMOKE_ERR"
rc=$?
set -e
if [ "$rc" -ne 124 ] && [ "$rc" -ne 0 ]; then
    echo "test-net: ntx exited $rc" >&2
    cat "$SMOKE_ERR" >&2
    exit 1
fi
grep -q 'ntx: build' "$SMOKE_ERR" || { echo "test-net: missing build banner" >&2; exit 1; }
line=$(grep '"port"' "$SMOKE_OUT" | head -n 1)
echo "$line" | grep -q '"port"' || { echo "test-net: no JSON port" >&2; exit 1; }
port=$(printf '%s' "$line" | sed -n 's/.*"port":\([0-9][0-9]*\).*/\1/p')
test -n "$port"
if [ "$port" -lt 6881 ] || [ "$port" -gt 6891 ]; then
    echo "test-net: port $port outside 6881-6891" >&2
    exit 1
fi

# ---------- seeder ----------
"$NTX" --share-from="$WORK/seed.torrent" --share="$WORK/data.bin" \
    --allow-local-peers --port-lo="$SEED_PORT" --port-hi="$SEED_PORT" \
    --store-dir="$WORK/seedstore" --verbose --log="$WORK/seed.log" --stats-json \
    >"$WORK/seed.out" 2>"$WORK/seed.err" &
PIDS="$PIDS $!"

# ---------- leecher ----------
timeout 90 "$NTX" "$WORK/seed.torrent" --allow-local-peers \
    --store-dir="$WORK/leechstore" --verbose --log="$WORK/leech.log" --stats-json \
    >"$WORK/leech.out" 2>"$WORK/leech.err" || true

if ! cmp -s "$WORK/data.bin" "$WORK/leechstore/data.bin"; then
    echo "test-net: leech did not verify the fixture file" >&2
    tail -20 "$WORK/seed.err" >&2
    tail -20 "$WORK/leech.err" >&2
    exit 1
fi
grep -q 'nsec' "$WORK/leech.log" || { echo "test-net: no NSEC activity in leech log" >&2; tail -20 "$WORK/leech.err" >&2; exit 1; }

# ---------- negative: legacy plaintext handshake must be refused ----------
python3 - "$SEED_PORT" <<'PY'
import socket, struct, sys
port = int(sys.argv[1])
hs = struct.pack("!B19s", 19, b"BitTorrent protocol") + b"\x00" * 8 + b"\x01" * 20 + b"\x02" * 20
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(hs)
s.settimeout(5)
try:
    data = s.recv(4096)
except socket.timeout:
    data = None
s.close()
if data:
    print("legacy peer received %d reply bytes" % len(data), file=sys.stderr)
    sys.exit(1)
PY

# give the seeder a moment to log the reject
i=0
while [ $i -lt 20 ]; do
    grep -q 'nsec reject' "$WORK/seed.log" && break
    sleep 0.25
    i=$((i + 1))
done
grep -q 'nsec reject' "$WORK/seed.log" || { echo "test-net: legacy handshake not rejected in seed log" >&2; tail -20 "$WORK/seed.log" >&2; tail -20 "$WORK/seed.err" >&2; exit 1; }

cleanup_pids
PIDS=""
echo "net_loopback OK (port=$port, nsec e2e + legacy reject)"
