#!/usr/bin/env bash
# Smoke fuzz (60s/target, nsec slow leg 180s) for the 7 parser targets.
# Toolchain: gcc lacks -ffuzz-target -> clang -fsanitize=fuzzer,address,undefined (auto-detected).
# The corpus directory is passed as the POSITIONAL argument — clang's libFuzzer
# has no -corpus flag (a `-corpus=...` is silently ignored and the run starts
# from an empty corpus; Task 12 controller defect D1). Every run is gated on
# "Loaded N files" with N>0 and fails if libFuzzer reports an empty corpus.
# All outputs go to test/.scratch/ (binaries, logs, crash artifacts). Never touches build/, ./ntx, .test.tmp.
set -euo pipefail

cd "$(dirname "$0")/../.."
WORK=test/.scratch
FUZZ=test/fuzz
SEED=$FUZZ/corpus
# libFuzzer WRITES discovered inputs back into the positional corpus dir, so
# fuzzing runs against a scratch copy and test/fuzz/corpus/ stays seed-only.
CORPUS=$WORK/corpus
mkdir -p "$WORK"
rm -rf "$CORPUS"
mkdir -p "$CORPUS"/bencode "$CORPUS"/tracker "$CORPUS"/dht "$CORPUS"/http \
         "$CORPUS"/nsec "$CORPUS"/nsec_slow "$CORPUS"/x509
cp -R "$SEED"/. "$CORPUS"/ 2>/dev/null || true

# --- toolchain detection ----------------------------------------------------
PROBE=$WORK/t5_probe.c
printf '#include <stddef.h>\nint LLVMFuzzerTestOneInput(const unsigned char *d, size_t n){(void)d;(void)n;}\n' > "$PROBE"
CC=""
FUZZ_FLAGS=""
if cc -ffuzz-target -fsanitize=address,undefined -c "$PROBE" -o "$WORK/t5_probe.o" 2>/dev/null; then
  CC=cc
  FUZZ_FLAGS="-ffuzz-target -fsanitize=address,undefined"
elif command -v clang >/dev/null 2>&1 && clang -fsanitize=fuzzer,address,undefined -c "$PROBE" -o "$WORK/t5_probe.o" 2>/dev/null; then
  CC=clang
  FUZZ_FLAGS="-fsanitize=fuzzer,address,undefined"
else
  echo "TOOLCHAIN: no libFuzzer support (gcc -ffuzz-target missing, no clang). Harnesses delivered; smoke runs skipped."
  exit 0
fi
echo "TOOLCHAIN: $CC ($FUZZ_FLAGS)"

# --- seed corpus (valid inputs from fixtures / test files) ------------------
mkdir -p "$CORPUS"/bencode "$CORPUS"/tracker "$CORPUS"/dht "$CORPUS"/http "$CORPUS"/nsec "$CORPUS"/x509
cp test/vectors/bencode/spam.encoded   "$CORPUS/bencode/seed_spam"
cp test/vectors/bencode/nested.encoded "$CORPUS/bencode/seed_nested"
cp test/vectors/bencode/torrent.encoded "$CORPUS/bencode/seed_torrent"
cp test/vectors/doh/a_example.bin "$CORPUS/tracker/seed_doh_a"
cp test/fixtures/pqc/tls/spki.der "$CORPUS/x509/seed_spki"
cp test/vectors/tls_spki/test_leaf.der "$CORPUS/x509/seed_test_leaf"
cp test/vectors/tls_spki/google_rsa_leaf.der "$CORPUS/x509/seed_google_rsa_leaf"
python3 - "$CORPUS" <<'PYEOF'
import os, struct, sys

def be(x):
    if isinstance(x, int):
        return b"i" + str(x).encode() + b"e"
    if isinstance(x, bytes):
        return str(len(x)).encode() + b":" + x
    if isinstance(x, list):
        return b"l" + b"".join(be(i) for i in x) + b"e"
    items = sorted(x.items(), key=lambda kv: (len(kv[0]), kv[0]))
    return b"d" + b"".join(be(k.encode()) + be(v) for k, v in items) + b"e"

d = sys.argv[1]
def w(name, data):
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)

# tracker: valid UDP connect response (16 B) + announce response (20 B header + 3 peers)
w("tracker/seed_udp_connect", struct.pack(">IiQ", 0, 0xCAFE, 0x1234567890ABCDEF))
w("tracker/seed_udp_announce",
  struct.pack(">iiiii", 1, 0x1234, 1800, 5, 3) +
  struct.pack(">4sH", b"\x01\x02\x03\x04", 6881) +
  struct.pack(">4sH", b"\x05\x06\x07\x08", 6882) +
  struct.pack(">4sH", b"\x09\x0a\x0b\x0c", 6883))
w("tracker/seed_http_dict",
  be({"peers": b"\x01\x02\x03\x04\x1a\x41", "seeders": 1, "interval": 1800, "leechers": 2}))

# dht: BEP5 announce_peer query + find_node response (2 x 26 B nodes) + raw compact nodes blob
node = bytes(range(1, 21)) + struct.pack(">4sH", b"\x01\x02\x03\x04", 6881)
w("dht/seed_announce_peer",
  be({"a": {"id": bytes(20), "info_hash": bytes(range(20)), "port": 6881},
      "q": b"announce_peer", "t": b"\x12\x34", "y": b"q"}))
w("dht/seed_find_node_resp",
  be({"r": {"g": bytes(20), "nodes": node + node}, "t": b"\x12\x34", "y": b"r"}))
w("dht/seed_nodes_compact", node + node)

# http: valid URL + bencoded tracker dict
w("http/seed_url", b"http://tracker.example.com:8080/announce?info_hash=%AA%BB")
w("http/seed_dict",
  be({"peers": b"\x01\x02\x03\x04\x1a\x41", "seeders": 1, "interval": 1800, "leechers": 2}))

# nsec: NTXSEC header skeletons + ML-DSA pk material from the Task 10 identity
# fixture (the pk is the bulk of real A/B traffic — best mutation base).
import struct
spki = open("test/fixtures/pqc/tls/spki.der", "rb").read()
pk = spki[-2592:]
assert len(pk) == 2592
hdr = b"NTXSEC" + struct.pack(">HHH", 0x0002, 0x11ED, 0x1302)
w("nsec/seed_A_hdr", hdr + bytes(64))
w("nsec/seed_A_pk", hdr + pk)
w("nsec/seed_magic", b"NTXSEC" + bytes(64))
w("nsec/seed_record", struct.pack(">H", 32) + bytes(32))

# x509: a valid ML-DSA-87 leaf DER, same shape as t_tls13_pqc_handshake.c's
# build_cert (find_spki's happy path).
ALGID = bytes([0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13])
def der_seq(b):
    assert len(b) < 65536
    return b"\x30\x82" + len(b).to_bytes(2, "big") + b
spki_seq = der_seq(ALGID + b"\x03\x82" + (len(pk) + 1).to_bytes(2, "big") + b"\x00" + pk)
tbs = der_seq(b"\x02\x01\x01" + ALGID + b"\x30\x00\x30\x00\x30\x00" + spki_seq)
w("x509/seed_mldsa_cert", der_seq(tbs + ALGID + b"\x03\x01\x00"))

PYEOF

# --- build + smoke fuzz ------------------------------------------------------
# target:harness:corpus-dir:seconds:extra-cflags
# nsec is split (Task 12 defect D2): the fast leg fuzzes the record layer +
# pre-verify parse/framing with ML-DSA-87 stubbed out (gate >= 1000 exec/s),
# the slow leg drives the full sign/verify handshake legs over its own corpus
# in a longer 180 s window so it still gets real executions.
TARGETS=(
  "bencode:fuzz_bencode.c:bencode:60:"
  "tracker:fuzz_tracker.c:tracker:60:"
  "dht:fuzz_dht.c:dht:60:"
  "http:fuzz_http.c:http:60:"
  "nsec:fuzz_nsec.c:nsec:60:-DNTX_FUZZ_NSEC_FAST"
  "nsec_slow:fuzz_nsec.c:nsec_slow:180:"
  "x509:fuzz_x509.c:x509:60:"
)

mkdir -p "$CORPUS/nsec_slow"
cp -f "$CORPUS"/nsec/seed_* "$CORPUS/nsec_slow/" 2>/dev/null || true

FAIL=0
for spec in "${TARGETS[@]}"; do
  IFS=: read -r name harness corpus secs extra <<<"$spec"
  bin="$WORK/fuzz_$name"
  echo "== [$name] build"
  "$CC" -O1 -g -std=c11 -Wall -Wextra -D_POSIX_C_SOURCE=200809L $FUZZ_FLAGS $extra \
    -o "$bin" "$FUZZ/$harness" -lm
  echo "== [$name] fuzz ${secs}s"
  rm -f "$WORK"/fuzz_${name}_crash-* "$WORK"/fuzz_${name}_assertion-* 2>/dev/null || true
  set +e
  timeout "$secs" "$bin" "$CORPUS/$corpus" -max_len=4096 -timeout=5 \
    -artifact_prefix="$WORK/fuzz_${name}_" 2> "$WORK/fuzz_${name}.log"
  rc=$?
  set -e
  # D1 gate: libFuzzer must have LOADED the corpus (positional arg), never
  # started from an empty one.
  log="$WORK/fuzz_${name}.log"
  if grep -q "A corpus is not provided" "$log"; then
    echo "FAIL [$name]: corpus was NOT loaded (libFuzzer started from empty corpus)"
    FAIL=1
    continue
  fi
  # clang 21 libFuzzer prints "N files found in <dir>" + "seed corpus: files: N".
  loaded=$(grep -oE '[0-9]+ files found in' "$log" | head -1 | grep -oE '[0-9]+' || true)
  if [ -z "$loaded" ] || [ "$loaded" -eq 0 ]; then
    echo "FAIL [$name]: corpus load line missing or zero files"
    FAIL=1
    continue
  fi
  crash_n=0
  for c in "$WORK"/fuzz_${name}_crash-* "$WORK"/fuzz_${name}_assertion-*; do
    if [ -e "$c" ]; then crash_n=$((crash_n + 1)); fi
  done
  if [ "$crash_n" -gt 0 ]; then
    echo "CRASH [$name] (rc=$rc):"
    for c in "$WORK"/fuzz_${name}_crash-* "$WORK"/fuzz_${name}_assertion-*; do
      [ -e "$c" ] || continue
      echo "  $c"
      od -A d -t x1z "$c" | head -8
    done
  else
    execs=$(grep -oE 'exec/s: [0-9]+' "$log" | tail -1 | awk '{print $2}' || true)
    total=$(grep -oE '^#[0-9]+' "$log" | tail -1 | tr -d '#' || true)
    cov=$(grep -oE 'cov: [0-9]+' "$log" | tail -1 | awk '{print $2}' || true)
    ft=$(grep -oE 'ft: [0-9]+' "$log" | tail -1 | awk '{print $2}' || true)
    corp=$(grep -oE 'corp: [0-9]+/[0-9]+b' "$log" | tail -1 | awk '{print $2}' || true)
    echo "OK [$name]: no crash, loaded=$loaded files, ${execs:-?} exec/s, cov=${cov:-?} ft=${ft:-?} corp=${corp:-?} (${total:-0} total runs, rc=$rc)"
    if [ "$name" = "nsec" ] && [ -n "$execs" ] && [ "$execs" -lt 1000 ]; then
      echo "FAIL [$name]: fast leg exec/s ${execs} < 1000 gate"
      FAIL=1
    fi
  fi
done
[ "$FAIL" -eq 0 ] || { echo "== done (FAILURES)"; exit 1; }
echo "== done"
