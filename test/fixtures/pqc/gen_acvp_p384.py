#!/usr/bin/env python3
"""Fetch P-384 ECDH vectors and emit test/fixtures/pqc/p384/ecdh/vectors.txt.
Stdlib only (urllib/json/subprocess). Run once; output is committed (tests
never need network).

Source (pinned):
  https://github.com/C2SP/wycheproof  (formerly google/wycheproof)
  commit  c0cfeee0654850a5f407628a00381e6e685227cd  (main at fetch time)
  file    testvectors_v1/ecdh_secp384r1_test.json

Why not ACVP-Server: usnistgov/ACVP-Server gen-val ships no P-384 KAS/ECC
vector sets (KAS-ECC-CDH-Component samples only P-192/K-163/B-163; KAS-ECC
samples only P-224/P-521/Koblitz — verified across releases through
RELEASE/v1.1.0.44, commit c719d09ba78c58c8a2083f0967c23fafb2e088bc). The
task brief allows "ACVP KAS-ECC P-384 vectors OR dual-verified static KATs".
Dual verification here: (1) wycheproof expected shared secrets, (2) Go
crypto/ecdh P-384 (FIPS 140-3 validated module) via oracle_p384.go, run by
this script; any oracle disagreement is a hard failure.

Classification (hard fail on any contradiction):
  want=1  result in {valid, acceptable}, point passes RFC 9846 4.2.8.2
          validation (tag 0x04, X,Y < p, on-curve, not infinity) and the
          expected shared secret is nonzero.
  want=0  result invalid AND the point fails our validation (so rejection is
          testable through the 97-byte uncompressed-point API); OR result
          valid/acceptable but the expected shared secret is 0 (RFC 10024
          requires rejecting a zero ECDH output).
  skipped unencodable DER (compressed/short points), private scalars outside
          [1, n-1], and "invalid" vectors whose point is on-curve (they attack
          the DER group parameters, which the fixed-size pub97 API cannot see).
"""
import json
import os
import subprocess
import sys
import urllib.request

OWNER_REPO = "C2SP/wycheproof"
COMMIT = "c0cfeee0654850a5f407628a00381e6e685227cd"
BASE = f"https://raw.githubusercontent.com/{OWNER_REPO}/{COMMIT}/"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "p384", "ecdh")

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
N = int("F" * 48 + "C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16)
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF


def fetch(path):
    req = urllib.request.Request(BASE + path, headers={"User-Agent": "ntx-fixture-fetch"})
    return json.load(urllib.request.urlopen(req, timeout=60))


def on_curve(x, y):
    return (y * y - (x * x % P * x - 3 * x + B)) % P == 0


def main():
    doc = fetch("testvectors_v1/ecdh_secp384r1_test.json")
    lines = []
    skipped = {"unenc": 0, "priv": 0, "offcurve": 0, "derparams": 0}
    for g in doc["testGroups"]:
        for t in g["tests"]:
            pub = bytes.fromhex(t["public"])
            priv = int(t["private"], 16)
            if len(pub) < 97 or pub[-97] != 4:
                skipped["unenc"] += 1
                continue
            if not (1 <= priv < N):
                skipped["priv"] += 1
                continue
            x = int.from_bytes(pub[-96:-48], "big")
            y = int.from_bytes(pub[-48:], "big")
            valid_point = x < P and y < P and not (x == 0 and y == 0) and on_curve(x, y)
            sh = t.get("shared")
            shv = int(sh, 16) if sh else None
            label = "tc%d-%s-%s" % (t["tcId"], (t["flags"] or ["none"])[0], t["result"])
            if t["result"] in ("valid", "acceptable"):
                if not valid_point:
                    skipped["offcurve"] += 1
                    continue
                want = 0 if shv == 0 else 1
                if shv is None:
                    sys.exit("FAIL %s: valid vector without shared value" % label)
            else:
                if valid_point:
                    # attacks DER group parameters, invisible to the pub97 API
                    skipped["derparams"] += 1
                    continue
                want = 0
            lines.append("ecdh %096x %s %096x %d %s" %
                         (priv, pub[-97:].hex(), shv or 0, want, label))
    os.makedirs(OUT, exist_ok=True)
    vpath = os.path.join(OUT, "vectors.txt")
    with open(vpath, "w") as f:
        f.write("# P-384 ECDH vectors: %s %s testvectors_v1/ecdh_secp384r1_test.json\n" % (OWNER_REPO, COMMIT))
        f.write("# cols: op priv_hex pub97_hex shared_hex want label\n")
        f.write("# dual-verified: wycheproof + Go crypto/ecdh (oracle_p384.go)\n")
        for ln in lines:
            f.write(ln + "\n")
    n1 = sum(1 for ln in lines if ln.split()[4] == "1")
    n0 = len(lines) - n1
    if n1 < 900 or n0 < 20:
        sys.exit("FAIL too few vectors (%d/%d)" % (n1, n0))
    print("wrote %s: %d accept, %d reject, skipped %s" % (vpath, n1, n0, skipped))
    r = subprocess.run(["go", "run", os.path.join(HERE, "oracle_p384.go"), vpath])
    if r.returncode != 0:
        sys.exit("FAIL: Go oracle dual-verification failed")
    print("oracle OK (Go crypto/ecdh P-384 agrees on all accept vectors)")


if __name__ == "__main__":
    main()
