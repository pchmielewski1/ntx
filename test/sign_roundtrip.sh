#!/bin/sh
# ML-DSA-87 release-signing gate for `make test-cli` (Task 12, advisory Action 4).
# genkey -> sign -> verify must exit 0; a tampered binary and a tampered
# signature must exit nonzero. Deterministic signing is asserted too: signing
# the same binary twice yields byte-identical signatures (FIPS 204, rnd=NULL).
# No network. The release key itself is never written outside the temp dir.
set -u
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
test -x ./ntx || { echo "sign_roundtrip: ./ntx not built (run make)" >&2; exit 1; }

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
fails=0
fail() { echo "FAIL sign_roundtrip: $*" >&2; fails=$((fails + 1)); }

make ntx-sign >/dev/null 2>&1 || { echo "FAIL sign_roundtrip: make ntx-sign" >&2; exit 1; }
test -x ./ntx-sign || { echo "FAIL sign_roundtrip: ./ntx-sign missing" >&2; exit 1; }

./ntx-sign genkey "$TMP/rel.key" >/dev/null 2>&1 || fail "genkey exited nonzero"
[ -f "$TMP/rel.key" ] || fail "sk not written"
[ "$(stat -c%s "$TMP/rel.key" 2>/dev/null)" = "4896" ] || fail "sk is not 4896 bytes (FIPS 204 Table 2)"
[ -f "$TMP/rel.key.pub" ] || fail "pk not written"
[ "$(stat -c%s "$TMP/rel.key.pub" 2>/dev/null)" = "2592" ] || fail "pk is not 2592 bytes (FIPS 204 Table 2)"
[ "$(stat -c%a "$TMP/rel.key" 2>/dev/null)" = "600" ] || fail "sk is not mode 0600"
./ntx-sign genkey "$TMP/rel.key" >/dev/null 2>&1 && fail "genkey overwrote an existing key"
echo "PASS sign_genkey"

./ntx-sign sign "$TMP/rel.key" ./ntx "$TMP/ntx.sig" >/dev/null 2>&1 || fail "sign exited nonzero"
[ "$(stat -c%s "$TMP/ntx.sig" 2>/dev/null)" = "4627" ] || fail "sig is not 4627 bytes (FIPS 204 Table 2)"
./ntx-sign sign "$TMP/rel.key" ./ntx "$TMP/ntx.sig2" >/dev/null 2>&1
cmp -s "$TMP/ntx.sig" "$TMP/ntx.sig2" || fail "signing is not deterministic (rnd=NULL, FIPS 204)"
./ntx-sign verify "$TMP/rel.key.pub" ./ntx "$TMP/ntx.sig" >/dev/null 2>&1 \
    || fail "verify of an honest signature exited nonzero"
echo "PASS sign_verify_roundtrip"

cp ./ntx "$TMP/tampered" || fail "cp"
printf 'X' | dd of="$TMP/tampered" bs=1 seek=1024 conv=notrunc >/dev/null 2>&1
./ntx-sign verify "$TMP/rel.key.pub" "$TMP/tampered" "$TMP/ntx.sig" >/dev/null 2>&1 \
    && fail "verify accepted a tampered binary"
cp "$TMP/ntx.sig" "$TMP/sig.bad"
printf '\x01' | dd of="$TMP/sig.bad" bs=1 seek=100 conv=notrunc >/dev/null 2>&1
./ntx-sign verify "$TMP/rel.key.pub" ./ntx "$TMP/sig.bad" >/dev/null 2>&1 \
    && fail "verify accepted a tampered signature"
./ntx-sign verify "$TMP/rel.key.pub" ./ntx "$TMP/ntx.sig2" >/dev/null 2>&1 \
    || fail "verify of the second deterministic signature failed"
echo "PASS sign_tamper_detection"

if [ "$fails" -ne 0 ]; then echo "FAIL sign_roundtrip: $fails"; exit 1; fi
echo PASS
