#!/bin/sh
# Private-share end-to-end (plan Task I1 step 1-2, design §12).
#
#   flock /tmp/ntx-maketest.lock ./test/interop/share/share_e2e.sh   # make test-share
#
# What it proves, in one run of a build whose share-tracker table is pinned to a
# throwaway local HTTPS tracker:
#   1. `--share` of a 5 MiB random file reaches ready and prints its magnet on
#      stdout — as that stream's only line, with every diagnostic on stderr
#      (docs/cli.md "Private shares" step 5); under --stats-json the link travels
#      only inside the JSON share event and nothing raw reaches stdout;
#   2. a second ntx leeches that magnet through the pinned HTTPS tracker to
#      completion and the bytes match byte for byte;
#   3. the tracker saw two distinct peers for the hash and never a /scrape
#      without info_hash;
#   4. neither the share nor the leech produced any dht/pex diagnostic — BEP 27;
#   5. the seed's store-dir A is created BY `--share` itself — mode 0700, and the
#      .torrent written into it is mode 0600 — while the shared file's mtime stays
#      untouched (the share is read-only, §5.1/§5.4; R2: the script must not
#      pre-create A, or the "created on demand" promise is never exercised);
#   6. an inbound plaintext BitTorrent handshake for the shared hash is torn
#      down with zero bytes sent back (Task 10/11: no plaintext peer path
#      survives — the seed drops the peer with an NSEC magic reject), observed
#      against the seed's own listen port.
#
# Rules obeyed: POSIX sh only (this box runs dash — no <<<, no arrays, no
# bashisms). Ports are always OS-assigned (bind port 0; the tracker prints
# PORT=<n>) because other suites own 6975-6995. Every wait carries an explicit
# `timeout`, the trap kills only the PIDs this script recorded, and the whole
# run stays well under 180 s.
#
# Evidence lives under test/.scratch/share-e2e/ (git-ignored). It is deleted on
# success; a FAIL keeps it and names the assertion that broke. KEEP_EVIDENCE=1
# keeps it on success too.
#
# CNSA tracker (Task 12 slice 5): the HTTPS tracker is the C helper
# test/interop/share/share_trk_cnsa.c — the in-process CNSA server machinery
# (test/support/pqc_tls_server.c, ML-DSA-87 CertificateVerify, ML-KEM-1024,
# suite 0x1302) built standalone. It replaces tracker_https.py, whose
# python-ssl EC-P-256 certificate the CNSA-only client can never accept —
# the accepted EXPECTED FAIL marker on make test-share (Task 11) is retired
# with this change. The served certificate is the committed fixture identity
# (test/fixtures/pqc/tls/mldsa87_seed.bin + spki.der); the pin rendered into
# trackers.inc is SHA-384(spki.der) — the CNSA pin digest (Task 12) — so pin
# and served certificate cannot drift apart.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
cd "$ROOT" || exit 1

WORK="$ROOT/test/.scratch/share-e2e"
BIN=".sharetest_e2e.tmp"
SRC="$WORK/src"
A="$WORK/storeA"
B="$WORK/storeB"
NAME=share_e2e_payload.bin
TRK_C="$ROOT/test/interop/share/share_trk_cnsa.c"
TRK_BIN="$ROOT/test/.scratch/share_trk_cnsa.bin"
SPKI_DER="$ROOT/test/fixtures/pqc/tls/spki.der"
TPL="$ROOT/test/interop/share/trackers.inc.in"

SECS_START=$(date +%s)
PIDS=""

# --------------------------------------------------------------- plumbing ---
say() { printf 'share_e2e: %s\n' "$*"; }

# fail <assertion-name> [evidence-file...] — names the assertion, tails the evidence.
fail() {
    why=$1
    shift
    printf 'FAIL share_e2e: %s\n' "$why"
    for f in "$@"; do
        [ -f "$f" ] || continue
        printf -- '--- tail %s ---\n' "$f"
        tail -n 12 "$f" 2>/dev/null || true
    done
    exit 1
}

kill_pids() {
    for p in $PIDS; do
        kill "$p" 2>/dev/null || true
    done
    # Every child is a `timeout -k 5 N ...` wrapper, so TERM is enough; the sleep
    # gives the wrapper its kill-after deadline and ntx its best-effort `stopped`
    # announce. Then a bounded KILL for anything wedged.
    sleep 1
    for p in $PIDS; do
        kill -9 "$p" 2>/dev/null || true
    done
    PIDS=""
}

cleanup() {
    rc=$?
    kill_pids
    rm -f "$ROOT/$BIN" 2>/dev/null || true
    if [ "$rc" -eq 0 ] && [ "${KEEP_EVIDENCE:-0}" != 1 ]; then
        rm -rf "$WORK" 2>/dev/null || true
    fi
    return $rc
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

spawn() { PIDS="$PIDS $!"; } # record the pid of the most recent `... &`

count() { # count FILE PATTERN -> number of matching lines
    c=$(grep -c "$2" "$1" 2>/dev/null || true)
    printf '%s\n' "${c:-0}"
}

# poll <secs> <file> <basic-regex> -> 0 seen / 1 timeout
poll() {
    _s=$1 _f=$2 _pat=$3 _i=0
    while [ "$_i" -lt "$_s" ]; do
        if [ -f "$_f" ] && grep -q "$_pat" "$_f" 2>/dev/null; then return 0; fi
        sleep 1
        _i=$((_i + 1))
    done
    return 1
}

# count_distinct_peer_ids <tracker.log> <ih> -> distinct peer_id values announced
peer_ids() {
    grep "^ANN $2 " "$1" 2>/dev/null \
        | sed -n 's/.* peer_id=\([0-9a-f]*\).*/\1/p' | sort -u | grep -c . || true
}

# ---------------------------------------------------------------- preflight --
for f in "$TRK_C" "$SPKI_DER" "$TPL"; do
    [ -f "$f" ] || fail "missing $f"
done
for t in python3 timeout stat find grep sed awk dd; do
    command -v "$t" >/dev/null 2>&1 || fail "missing tool $t"
done
[ -d src ] || fail "must run from the repo root (no src/ here)"

rm -rf "$WORK" 2>/dev/null || true
# $A (the seed's store dir) is deliberately NOT created: docs/cli.md promises
# "<store-dir> is created if missing (mode 0700 ...)" for a share, and creating it
# here would make that promise untestable — this is the end-to-end half of R2
# (the CLI half is test/cli_errors.sh's share-store-created-on-demand). `--share`
# must create it itself, and assertion 4 below proves it did by finding the 0600
# .torrent inside it. $B is created up front because the LEECH only writes a
# download there; ntx_store creates it too, but the leech is not the subject of
# this assertion.
mkdir -p "$SRC" "$B" || fail "cannot create $WORK"

# Build flags mirror the ntx-sharetest recipe, so the only difference from
# `make ntx-sharetest` is the rendered tracker table and the output name.
CC_BIN=${CC:-cc}
# -DNTX_WITH_SHA384 matches the Makefile's PQC_CFLAGS: the CNSA TLS 1.3 I/O
# (ntx_tls_read/write/init/close) is gated behind it in ntx_tls13.c, and
# without it this link fails on undefined ntx_tls_* before the tracker cell.
CFLAGS=${CFLAGS:--O2 -std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -DNTX_WITH_SHA384 -ffunction-sections}
HARDEN_CFLAGS=${HARDEN_CFLAGS:--fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE}
LDFLAGS=${LDFLAGS:--Wl,--gc-sections}
HARDEN_LDFLAGS=${HARDEN_LDFLAGS:--pie -Wl,-z,relro,-z,now,-z,noexecstack}
LDLIBS=${LDLIBS:--lm}

# ------------------------------------------------------- payload + cert ------
# The two pinned hosts are loopback aliases, not 127.0.0.1/localhost: the
# built-in dev pin for 127.0.0.1 is consulted BEFORE the share table
# (ntx_https_pin_lookup), so a generated leaf can never pin-match there, and
# localhost would need a DNS reply (DoH is unreachable in this sandbox).
# Aliases keep both hosts literal IPv4, so no resolver is involved at all.
IP_A=127.0.0.2
IP_B=127.0.0.3

say "payload: 5 MiB random"
dd if=/dev/urandom of="$SRC/$NAME" bs=1048576 count=5 >/dev/null 2>&1 || fail "dd payload"
[ "$(stat -c%s "$SRC/$NAME")" -eq 5242880 ] || fail "payload size is not 5 MiB"
MT0=$(stat -c '%Y.%y' "$SRC/$NAME")

# The pin is SHA-384 over the served certificate's SubjectPublicKeyInfo, 96
# lowercase hex — the exact form strk_raw wants (strk_hex48 in
# src/proto/ntx_share_trackers.c, CNSA pin digest, Task 12). The tracker
# serves the committed fixture identity (mldsa87_seed.bin -> the pk whose
# SPKI is spki.der), so the pin and the served certificate cannot drift apart.
SPKI=$(timeout 30 sha384sum "$SPKI_DER" | awk '{print $1}')
case $SPKI in
    *[!0-9a-f]*) fail "SPKI pin is not lowercase hex: '$SPKI'" ;;
esac
[ "${#SPKI}" -eq 96 ] || fail "SPKI pin is not 96 hex chars: '$SPKI'"
say "pin: SPKI(sha384) $SPKI"

# ---------------------------------------------------------------- tracker ----
say "tracker: build share_trk_cnsa (CNSA TLS 1.3, ML-DSA-87 fixture identity)"
# shellcheck disable=SC2086
timeout -k 5 180 "$CC_BIN" $CFLAGS -o "$TRK_BIN" "$TRK_C" \
    -lpthread $LDLIBS >"$WORK/trk_build.log" 2>&1 \
    || fail "compiling share_trk_cnsa" "$WORK/trk_build.log"
[ -x "$TRK_BIN" ] || fail "tracker binary not produced" "$WORK/trk_build.log"

say "tracker: HTTPS on an ephemeral port, $IP_A + $IP_B"
timeout -k 5 300 "$TRK_BIN" "$WORK/tracker.log" "$IP_A,$IP_B" \
    >"$WORK/port.txt" 2>"$WORK/tracker.err" &
spawn
poll 20 "$WORK/port.txt" '^PORT=[0-9][0-9]*$' || fail "tracker never bound in 20s" "$WORK/port.txt" "$WORK/tracker.err"
PORT=$(sed -n 's/^PORT=\([0-9][0-9]*\)$/\1/p' "$WORK/port.txt" | head -n 1)
[ -n "$PORT" ] || fail "tracker printed no PORT= line" "$WORK/port.txt" "$WORK/tracker.err"
say "tracker: $IP_A:$PORT and $IP_B:$PORT"

# ---------------------------------------------------------------- build -------
say "build: render trackers.inc, compile $BIN"
timeout 30 sed -e "s/@PORT@/$PORT/g" -e "s/@SPKI@/$SPKI/g" \
    -e "s/@IP_A@/$IP_A/g" -e "s/@IP_B@/$IP_B/g" "$TPL" >"$WORK/trackers.inc" \
    || fail "rendering trackers.inc"
if grep -q '@[A-Z_]*@' "$WORK/trackers.inc"; then
    fail "placeholders left in the rendered trackers.inc" "$WORK/trackers.inc"
fi
INC="$WORK/trackers.inc"
SRCS=$(find src -name '*.c')
# shellcheck disable=SC2086
timeout -k 5 180 "$CC_BIN" $CFLAGS $HARDEN_CFLAGS -DNTX_SHARE_TRACKERS_INC="\"$INC\"" \
    -o "$BIN" $SRCS $LDFLAGS $HARDEN_LDFLAGS $LDLIBS >"$WORK/build.log" 2>&1 \
    || fail "compiling the share-test binary" "$WORK/build.log"
[ -x "$ROOT/$BIN" ] || fail "the share-test binary was not produced" "$WORK/build.log"

# ---------------------------------------------------------------- seed -------
say "seed: --share $NAME (store A)"
timeout -k 5 150 "$ROOT/$BIN" --share="$SRC/$NAME" --allow-local-peers \
    --store-dir="$A" --no-port-map --port-lo=0 --port-hi=0 \
    --verbose --log="$WORK/seed.diag.log" </dev/null \
    >"$WORK/magnet.txt" 2>"$WORK/seed.err" &
spawn
SEED_PID=$!
# docs/cli.md: the magnet goes to stdout once a share tracker answered; this is
# the same line `ntx --share=f > link.txt` is documented to produce.
# R2: this is also the end-to-end proof that --share created A on its own — with
# the store dir missing and nothing else touching it, a share that cannot write
# its .torrent dies here, so the message names that fact instead of just
# "no magnet".
if ! poll 60 "$WORK/magnet.txt" '^magnet:?xt=urn:btih:'; then
    if [ ! -d "$A" ]; then
        fail "r2: --share never created its store dir $A and never emitted a magnet" \
            "$WORK/seed.err" "$WORK/seed.diag.log" "$WORK/tracker.log" "$WORK/tracker.err"
    fi
    fail "magnet not emitted within 60s (store A exists, $(find "$A" -maxdepth 1 -type f -name '*.torrent' 2>/dev/null | wc -l) .torrent(s) in it)" \
        "$WORK/seed.err" "$WORK/seed.diag.log" "$WORK/tracker.log" "$WORK/tracker.err"
fi
MAG=$(grep '^magnet:?xt=urn:btih:' "$WORK/magnet.txt" | head -n 1)
IH=$(printf '%s' "$MAG" | sed -n 's/.*urn:btih:\([0-9a-f]\{40\}\).*/\1/p')
[ "${#IH}" -eq 40 ] || fail "magnet carries no 40-hex urn:btih" "$WORK/magnet.txt"
if ! grep -q "tr=https%3A%2F%2F$IP_A%3A$PORT%2Fannounce" "$WORK/magnet.txt"; then
    fail "magnet has no tr= for the pinned tracker" "$WORK/magnet.txt"
fi
# stdout is the link and nothing else: docs/cli.md step 5 makes `ntx --share=f >
# link.txt` a file ntx itself accepts, so the seed's whole stdout must be exactly
# the one magnet line — the banner, the status line and the `shared —` note belong
# on stderr, which the assertions below (dht/pex, plaintext_strict_share) read.
OUT_LINES=$(wc -l < "$WORK/magnet.txt" | tr -d ' \t')
MAG_LINES=$(count "$WORK/magnet.txt" '^magnet:?xt=urn:btih:')
[ "$MAG_LINES" -eq 1 ] || fail "stdout carries $MAG_LINES magnet line(s), want exactly 1" "$WORK/magnet.txt"
[ "$OUT_LINES" -eq 1 ] || { printf 'FAIL share_e2e: stdout holds %s line(s), want the magnet only\n' "$OUT_LINES"; head -n 5 "$WORK/magnet.txt" | cut -c1-160; exit 1; }
grep -q '^ntx: build ' "$WORK/seed.err" || fail "the banner is not on stderr" "$WORK/seed.err"
say "seed: stdout is the magnet alone (1 line)"
say "seed: ready, ih=$IH"

# ---------------------------------------------------------------- leech ------
say "leech: magnet -> store B"
timeout -k 5 150 "$ROOT/$BIN" --allow-local-peers --store-dir="$B" --no-port-map \
    --port-lo=0 --port-hi=0 --stats-json --verbose --log="$WORK/leech.diag.log" \
    "$WORK/magnet.txt" </dev/null >"$WORK/leech.ndjson" 2>"$WORK/leech.err" &
spawn
LEECH_PID=$!
poll 60 "$WORK/leech.ndjson" '"pct":100' || fail "leech did not complete within 60s" "$WORK/leech.ndjson" "$WORK/leech.err" "$WORK/leech.diag.log"
poll 15 "$B/$NAME" '.' >/dev/null 2>&1 || true
[ -f "$B/$NAME" ] || fail "downloaded file absent from store B" "$WORK/leech.err"

# Extra leech for the landing page (site/capture.sh): same download again
# against a fresh store, WITHOUT --stats-json, so ntx paints its real status
# line on stderr. The @hash -> @dl -> @seed progression recorded here is what
# the hero terminal replays; the NDJSON run above stays the machine-read one.
# Only taken when the caller asked to keep evidence, so plain `make test-share`
# pays nothing for it.
if [ "${KEEP_EVIDENCE:-0}" = 1 ]; then
  say "leech(status): replay without --stats-json for status-line capture"
  C="$WORK/storeC"
  mkdir -p "$C" || fail "cannot create $C"
  timeout -k 5 150 "$ROOT/$BIN" --allow-local-peers --store-dir="$C" --no-port-map \
      --port-lo=0 --port-hi=0 --verbose --log="$WORK/leech_status.diag.log" \
      "$WORK/magnet.txt" </dev/null >/dev/null 2>"$WORK/leech_status.err" &
  spawn
  STATUS_PID=$!
  poll 60 "$WORK/leech_status.err" '@seed' \
    || say "leech(status): no @seed within 60s, keeping whatever lines exist"
  kill "$STATUS_PID" 2>/dev/null || true
  cmp "$SRC/$NAME" "$C/$NAME" \
    || fail "status leech bytes differ source" "$WORK/leech_status.err"
  say "leech(status): status lines captured to leech_status.err"
fi

# ------------------------------------------------------------ assertions -----
# 1 — bytes
cmp "$SRC/$NAME" "$B/$NAME" || fail "cmp: downloaded bytes differ from the source" "$WORK/leech.err"

# 2 — tracker log: two distinct peers for this hash, zero /scrape without hash
PEERS=$(peer_ids "$WORK/tracker.log" "$IH")
[ "$PEERS" -ge 2 ] || fail "tracker log shows $PEERS distinct peer(s) for $IH, want >= 2" "$WORK/tracker.log"
SCRAPES=$(count "$WORK/tracker.log" '^SCRAPE_NOHASH')
[ "$SCRAPES" -eq 0 ] || fail "tracker log has $SCRAPES /scrape-without-info_hash hit(s)" "$WORK/tracker.log"
say "tracker: $PEERS distinct peers for $IH, $SCRAPES scrape-without-hash"

# 3 — no dht / pex diagnostics anywhere in either run (BEP 27 for a private share).
# The only legitimate source of the word is netx's fail-soft note when the shared
# UDP owner cannot bind the listen port ("dht standalone, utp off"), which says
# there is no UDP at all rather than that DHT ran; it is excluded by name, and the
# pattern still catches every real DHT/PEX diagnostic in src/.
for log in seed.err seed.diag.log leech.err leech.diag.log; do
    N=$(grep -inE 'dht|pex' "$WORK/$log" 2>/dev/null \
        | grep -vcE 'shared udp[6]? :.*dht standalone|shared udp[6]? :.*v6 utp off' || true)
    N=${N:-0}
    [ "$N" -eq 0 ] || { printf 'FAIL share_e2e: %s contains dht/pex line(s)\n' "$log"; grep -inE 'dht|pex' "$WORK/$log" | head -n 5; exit 1; }
done

# 4 — the .torrent written by the share is 0600, and store dir A itself is the
# 0700 directory --share created for it (R2: A was never created by this script,
# so finding these files inside it is the proof that the share made the dir).
[ -d "$A" ] || fail "store A was never created — --share did not create its store dir on demand"
AMODE=$(stat -c '%a' "$A")
[ "$AMODE" = "700" ] || fail "store A has mode $AMODE, want 700 (docs/cli.md: created mode 0700)"
TR_COUNT=$(find "$A" -maxdepth 1 -type f -name '*.torrent' | wc -l)
[ "$TR_COUNT" -eq 1 ] || fail "expected exactly 1 .torrent in store A, found $TR_COUNT"
TORRENT=$(find "$A" -maxdepth 1 -type f -name '*.torrent' | head -n 1)
MODE=$(stat -c '%a' "$TORRENT")
[ "$MODE" = "600" ] || fail "$TORRENT has mode $MODE, want 600"

# 5 — the shared file was never written
MT1=$(stat -c '%Y.%y' "$SRC/$NAME")
[ "$MT0" = "$MT1" ] || fail "source mtime changed: '$MT0' -> '$MT1'"

# 6 — inbound plaintext for the shared hash is dropped without a reply (§7.1)
SEED_PORT=$(grep "^ANN $IH " "$WORK/tracker.log" | sed -n 's/^ANN [0-9a-f]* [0-9.]* \([0-9]*\) started .*/\1/p' | head -n 1)
[ -n "$SEED_PORT" ] || fail "tracker log has no started announce for $IH" "$WORK/tracker.log"
BEFORE=$(count "$WORK/seed.diag.log" 'nsec reject magic')
say "probe: inbound plaintext -> seed 127.0.0.1:$SEED_PORT"

timeout -k 5 25 python3 - "$SEED_PORT" "$IH" <<'PY' >"$WORK/probe.out" 2>"$WORK/probe.err"
# Inbound-plaintext probe for §7.1: a second seeder greeting the share with a
# clear BitTorrent handshake must be dropped before ntx sends a single byte.
# The wire constants are the BitTorrent ones (the MSE-era hs_capture.py helper
# module went away with the MSE handshake; these three values are its surface).
import os
import socket
import sys
import time

MAGIC = b"BitTorrent protocol"
HANDSHAKE_LEN = 68

def is_plaintext(buf):
    if len(buf) >= HANDSHAKE_LEN:
        return buf[1:20] == MAGIC
    return buf[1:11] == MAGIC[:10]

port, ih = int(sys.argv[1]), bytes.fromhex(sys.argv[2])
if len(ih) != 20:
    print("PROBE_ERR bad-infohash")
    sys.exit(2)
hs = bytes([19]) + MAGIC + b"\x00" * 8 + ih + b"-SE0001-" + os.urandom(12)
if len(hs) != HANDSHAKE_LEN:
    print("PROBE_ERR bad-handshake-length")
    sys.exit(2)
# The NTX2 responder reads a full Msg A (NTX_NSEC_A_LEN = 4321 B) before it
# inspects the magic, so pad the greeting out to that length: the seed then
# reaches its memcmp("NTXSEC") check and logs the "nsec reject magic" the
# assertion below counts. The §7.1 promise is unchanged — the seed still
# answers the plaintext greeting with ZERO bytes and closes.
A_LEN = 6 + 2 + 2 + 2 + 1568 + 97 + 2592 + 20 + 32
hs += os.urandom(A_LEN - len(hs))
s = None
last = None
for _ in range(10):  # the listen socket is up for the seed's whole life; a bare
    try:            # ECONNREFUSED here is the loopback port allocator racing us
        s = socket.create_connection(("127.0.0.1", port), 2)
        break
    except OSError as e:
        last = e
        time.sleep(0.5)
if s is None:
    print("PROBE_ERR connect=%s" % last)
    sys.exit(2)
s.settimeout(3)
try:
    s.sendall(hs)
except OSError as e:
    print("PROBE_ERR send=%s" % e)
    sys.exit(2)
got = b""
try:
    got = s.recv(4096)
except OSError:
    pass
closed = got == b""
try:
    closed = s.recv(1) == b""
except OSError:
    closed = True
s.close()
print("PROBE bytes=%d plain=%d closed=%d" % (len(got), int(is_plaintext(got)), int(closed)))
PY
[ -s "$WORK/probe.out" ] || fail "plaintext probe printed nothing" "$WORK/probe.err"
say "probe: $(cat "$WORK/probe.out")"
grep -q '^PROBE bytes=0 plain=0' "$WORK/probe.out" || fail "plaintext probe received a reply" "$WORK/probe.out" "$WORK/probe.err"
poll 10 "$WORK/seed.diag.log" 'nsec reject magic' || fail "seed never logged an NSEC magic reject" "$WORK/seed.diag.log"
AFTER=$(count "$WORK/seed.diag.log" 'nsec reject magic')
[ "$AFTER" -gt "$BEFORE" ] || fail "plaintext drop not newly observed ($BEFORE -> $AFTER)" "$WORK/seed.diag.log"

# 7 — R4: a share that WAS ready and then loses its file still reports the
# failure. docs/cli.md: `ntx: share failed: <reason>` on stderr and exit 1;
# docs/json-api.md: under --stats-json the same failure is the slot's second
# `share` event with "ok":0. Pre-fix the error event was pushed against the
# slot's spent one-shot flag, so nothing reached either consumer.
say "r4: CLI share -> ready -> file changed"
R4A="$WORK/storeR4A"
mkdir -p "$R4A" || fail "cannot create $R4A"
dd if=/dev/urandom of="$SRC/r4.bin" bs=65536 count=32 >/dev/null 2>&1 || fail "dd r4 payload"
timeout -k 5 120 "$ROOT/$BIN" --share="$SRC/r4.bin" --allow-local-peers \
    --store-dir="$R4A" --no-port-map --port-lo=0 --port-hi=0 \
    </dev/null >"$WORK/r4.out" 2>"$WORK/r4.err" &
spawn
R4_PID=$!
poll 60 "$WORK/r4.out" '^magnet:?xt=urn:btih:' \
    || fail "r4: CLI share never got ready" "$WORK/r4.err"
grep -q '^ntx: shared — ' "$WORK/r4.err" || fail "r4: CLI ready note missing" "$WORK/r4.err"
# §5.5: the 1 s fstat on the held fd is what sees the append
printf 'r4-edit' >> "$SRC/r4.bin"
poll 20 "$WORK/r4.err" '^ntx: share failed: ' \
    || fail "r4: no 'share failed' line after the file changed" "$WORK/r4.err" "$WORK/r4.out"
rc4=0
wait "$R4_PID" 2>/dev/null || rc4=$?
[ "$rc4" -eq 1 ] || fail "r4: CLI exit $rc4 after a failed share, want 1" "$WORK/r4.err"
say "r4: CLI reported 'share failed' and exited 1"

# 8 — R33: a magnet that cannot be written to stdout is an honest failure, not a
# silent success. The two injections are the real thing, over the shipped binary:
# stdout = /dev/full (ENOSPC at the flush) and stdout = a pipe whose reader exited
# (EPIPE at the write — the binary ignores SIGPIPE, so it is an errno, not a death).
# Pre-fix both printed `ntx: shared — …` and exited 0 with no link delivered.
say "r33: CLI share with stdout on /dev/full"
R33A="$WORK/storeR33A"
mkdir -p "$R33A" || fail "cannot create $R33A"
dd if=/dev/urandom of="$SRC/r33.bin" bs=65536 count=32 >/dev/null 2>&1 || fail "dd r33 payload"
if [ -w /dev/full ] || [ -c /dev/full ]; then
    timeout -k 5 120 "$ROOT/$BIN" --share="$SRC/r33.bin" --allow-local-peers \
        --store-dir="$R33A" --no-port-map --port-lo=0 --port-hi=0 \
        </dev/null >/dev/full 2>"$WORK/r33.err" &
    spawn
    R33_PID=$!
    poll 60 "$WORK/r33.err" 'cannot write the magnet' \
        || fail "r33: /dev/full produced no 'cannot write the magnet' line" "$WORK/r33.err"
    if grep -qF 'ntx: shared —' "$WORK/r33.err"; then
        fail "r33: /dev/full still printed the 'shared —' note" "$WORK/r33.err"
    fi
    rc33=0
    wait "$R33_PID" 2>/dev/null || rc33=$?
    [ "$rc33" -eq 1 ] || fail "r33: /dev/full exit $rc33, want 1" "$WORK/r33.err"
    say "r33: ENOSPC on stdout reported and exit 1"
else
    say "r33: SKIP /dev/full (node absent on this host)"
fi

say "r33: CLI share into a pipe whose reader is gone"
R33B="$WORK/storeR33B"
mkdir -p "$R33B" || fail "cannot create $R33B"
dd if=/dev/urandom of="$SRC/r33p.bin" bs=65536 count=32 >/dev/null 2>&1 || fail "dd r33p payload"
FIFO="$WORK/r33.fifo"
rm -f "$FIFO"
if ! mkfifo "$FIFO" 2>/dev/null; then
    # sshfs mounts can refuse FIFO creation — same environment-gate style as
    # the /dev/full skip above; the gate is about ntx's EPIPE handling, not
    # about the filesystem.
    say "r33: SKIP closed-pipe leg (mkfifo not permitted on this filesystem)"
else
# The reader blocks in open() until ntx opens the other end, then reads nothing
# and exits, so the read end is closed long before the magnet is written.
head -c0 <"$FIFO" >/dev/null 2>&1 &
spawn
rc33p=0
timeout -k 5 120 "$ROOT/$BIN" --share="$SRC/r33p.bin" --allow-local-peers \
    --store-dir="$R33B" --no-port-map --port-lo=0 --port-hi=0 \
    </dev/null >"$FIFO" 2>"$WORK/r33p.err" || rc33p=$?
rm -f "$FIFO"
grep -q 'cannot write the magnet' "$WORK/r33p.err" \
    || fail "r33: a closed pipe produced no 'cannot write the magnet' line" "$WORK/r33p.err"
[ "$rc33p" -eq 1 ] || fail "r33: closed pipe exit $rc33p, want 1" "$WORK/r33p.err"
[ "$rc33p" -ne 141 ] || fail "r33: died on SIGPIPE (141) instead of reporting EPIPE"
say "r33: EPIPE on stdout reported and exit 1 (no SIGPIPE death)"
fi

say "r4: JSON share -> ready -> file changed -> one ok:0 event"
R4B="$WORK/storeR4B"
mkdir -p "$R4B" || fail "cannot create $R4B"
dd if=/dev/urandom of="$SRC/r4j.bin" bs=65536 count=32 >/dev/null 2>&1 || fail "dd r4j payload"
timeout -k 5 120 "$ROOT/$BIN" --share="$SRC/r4j.bin" --allow-local-peers \
    --store-dir="$R4B" --no-port-map --port-lo=0 --port-hi=0 --stats-json \
    </dev/null >"$WORK/r4j.ndjson" 2>"$WORK/r4j.err" &
spawn
R4J_PID=$!
poll 60 "$WORK/r4j.ndjson" '"type":"share","i":0,"ok":1' \
    || fail "r4: JSON share never got ready" "$WORK/r4j.ndjson" "$WORK/r4j.err"
printf 'r4-edit' >> "$SRC/r4j.bin"
poll 20 "$WORK/r4j.ndjson" '"type":"share","i":0,"ok":0,"code":"changed"' \
    || fail "r4: no ok:0 changed event after the file changed" "$WORK/r4j.ndjson" "$WORK/r4j.err"
R4EV=$(count "$WORK/r4j.ndjson" '"type":"share"')
[ "$R4EV" -eq 2 ] || fail "r4: $R4EV share event lines, want exactly 2 (ready + error)" "$WORK/r4j.ndjson"
# Under --stats-json the link travels inside the JSON share event and NOTHING raw
# may reach stdout (§9/C3): share_drain_events is CLI mode's emitter, so a ready
# JSON share must not also print the bare `magnet:` line. A line starting with
# `magnet:` is the failure here even though the event carries the same link under
# its "magnet" key.
RAW_MAG=$(count "$WORK/r4j.ndjson" '^magnet:')
[ "$RAW_MAG" -eq 0 ] || { printf 'FAIL share_e2e: r4j: %s raw magnet line(s) on stdout under --stats-json\n' "$RAW_MAG"; grep -n '^magnet:' "$WORK/r4j.ndjson" | head -n 3 | cut -c1-160; exit 1; }
grep -q '"type":"share","i":0,"ok":1,"ih":' "$WORK/r4j.ndjson" \
    || fail "r4: the ready share event carries no ih field" "$WORK/r4j.ndjson"
say "r4: JSON reported the failure as the slot's second share event, stdout stayed NDJSON"

# --------------------------------------------------------------- wrap-up -----
kill "$SEED_PID" 2>/dev/null || true
kill "$LEECH_PID" 2>/dev/null || true
say "all assertions ok in $(( $(date +%s) - SECS_START ))s"
printf 'PASS share_e2e\n'
