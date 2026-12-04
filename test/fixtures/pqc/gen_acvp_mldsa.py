#!/usr/bin/env python3
"""Fetch ML-DSA-87 vectors from usnistgov/ACVP-Server and emit raw .bin
fixtures + index.txt files. Stdlib only (urllib/json/hashlib). Run once;
output is committed (tests never need network).

Sources (pinned at run time; see README.md for the commit SHA actually used):
  https://github.com/usnistgov/ACVP-Server
  gen-val/json-files/ML-DSA-keyGen-FIPS204/{prompt,expectedResults}.json
  gen-val/json-files/ML-DSA-sigGen-FIPS204/{prompt,expectedResults}.json
  gen-val/json-files/ML-DSA-sigVer-FIPS204/{prompt,expectedResults}.json
  revision: FIPS204; parameterSet: ML-DSA-87
  sigGen/sigVer groups used: signatureInterface "internal", externalMu false
  (pure ML-DSA: mu = H(tr || msg), no ctx prefix — matches FIPS 204
  Algorithm 7/8 ML-DSA.Sign_internal/Verify_internal with M' = msg).

This script embeds an independent FIPS 204 implementation (pseudocode
transcription, stdlib hashlib) and self-checks it against every fetched ACVP
vector before emitting anything: any mismatch aborts with a non-zero exit.
The same implementation then produces the "extra" vectors that ACVP does not
cover: deterministic sigGen for msg lengths 0, 1023, 1024 (seeds 0xA5..0xA7,
msg[i] = (3i+7) mod 256) and three mutated-ciphertext sigVer negatives
(expected 0, re-verified by the embedded implementation at generation time).
"""
import hashlib
import json
import os
import sys
import urllib.request

OWNER_REPO = "usnistgov/ACVP-Server"
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"  # master at fetch time
BASE = f"https://raw.githubusercontent.com/{OWNER_REPO}/{COMMIT}/gen-val/json-files/"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mldsa87")

# ---------------------------------------------------------------------------
# Embedded ML-DSA-87 reference (FIPS 204 pseudocode). Self-validated against
# ACVP below before any fixture is written.

Q = 8380417
ZETA = 1753
K, L = 8, 7
ETA = 2
TAU = 60
BETA = TAU * ETA          # 120
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32    # 261888
OMEGA = 75
D = 13
CL = 64                   # lambda/4 bytes of c-tilde
INV256 = pow(256, -1, Q)

PK_BYTES = 32 + 32 * K * 10          # 2592
SK_BYTES = 32 + 32 + 64 + 32 * ((K + L) * 3 + D * K)   # 4896
SIG_BYTES = CL + L * 32 * 20 + OMEGA + K               # 4627


def H(data, nbytes):
    return hashlib.shake_256(data).digest(nbytes)


def G(data, nbytes):
    return hashlib.shake_128(data).digest(nbytes)


def bitrev8(m):
    return int(f"{m:08b}"[::-1], 2)


ZETAS = {m: pow(ZETA, bitrev8(m), Q) for m in range(1, 256)}


def ntt(f):
    w = f[:]
    m = 0
    ln = 128
    while ln >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = (z * w[j + ln]) % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * ln
        ln //= 2
    return w


def invntt(wh):
    w = wh[:]
    m = 256
    ln = 1
    while ln < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-ZETAS[m]) % Q
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (t - w[j + ln]) % Q
                w[j + ln] = (z * w[j + ln]) % Q
            start += 2 * ln
        ln *= 2
    return [(INV256 * x) % Q for x in w]


def pointwise(a, b):
    return [(x * y) % Q for x, y in zip(a, b)]


def power2round(r):
    rp = r % Q
    r0 = rp % (1 << D)
    if r0 > (1 << (D - 1)):
        r0 -= (1 << D)
    return ((rp - r0) >> D, r0)


def decompose(r):
    rp = r % Q
    r0 = rp % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if rp - r0 == Q - 1:
        return (0, r0 - 1)
    return ((rp - r0) // (2 * GAMMA2), r0)


def highbits(r):
    return decompose(r)[0]


def lowbits(r):
    return decompose(r)[1]


def makehint(z, r):
    return 1 if highbits(r) != highbits((r + z) % Q) else 0


def usehint(h, r):
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = decompose(r)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def pack(vals, bits):
    out = bytearray(len(vals) * bits // 8)
    acc = 0
    nacc = 0
    pos = 0
    for v in vals:
        acc |= (v & ((1 << bits) - 1)) << nacc
        nacc += bits
        while nacc >= 8:
            out[pos] = acc & 0xFF
            acc >>= 8
            nacc -= 8
            pos += 1
    if nacc:
        out[pos] = acc & 0xFF
    return bytes(out)


def unpack(data, bits, count):
    vals = []
    acc = 0
    nacc = 0
    pos = 0
    for _ in range(count):
        while nacc < bits:
            acc |= data[pos] << nacc
            pos += 1
            nacc += 8
        vals.append(acc & ((1 << bits) - 1))
        acc >>= bits
        nacc -= bits
    return vals


def simplebitpack(poly, b):
    return pack(poly, (b).bit_length())


def simplebitunpack(v, b):
    return unpack(v, (b).bit_length(), 256)


def bitpack(w, a, b):          # writes b - w_i in bitlen(a+b) bits
    return pack([b - x for x in w], (a + b).bit_length())


def bitunpack(v, a, b):
    return [b - u for u in unpack(v, (a + b).bit_length(), 256)]


def hintbitpack(h):
    y = bytearray(OMEGA + K)
    index = 0
    for i in range(K):
        for j in range(256):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[OMEGA + i] = index
    return bytes(y)


def hintbitunpack(y):
    h = [[0] * 256 for _ in range(2 * K)]
    index = 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, OMEGA):
        if y[i] != 0:
            return None
    return h


def rej_ntt_poly(rho34):
    out = []
    buf = G(rho34, 3 * 1024)
    pos = 0
    extra = 3 * 1024
    while len(out) < 256:
        if pos + 3 > len(buf):
            extra *= 2
            buf = G(rho34, extra)
            pos = 0
            continue
        b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
        pos += 3
        b2p = b2 - 128 if b2 > 127 else b2
        z = (b2p << 16) | (b1 << 8) | b0
        if z < Q:
            out.append(z)
    return out


def expand_a(rho):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def rej_bounded_poly(rho66):
    out = []
    buf = H(rho66, 1024)
    pos = 0
    extra = 1024
    while len(out) < 256:
        if pos >= len(buf):
            extra *= 2
            buf = H(rho66, extra)
            pos = 0
            continue
        z = buf[pos]
        pos += 1
        for hb in (z & 15, z >> 4):
            if hb < 15:
                out.append(2 - (hb % 5))
                if len(out) == 256:
                    break
    return out


def expand_s(rhoprime):
    s1 = [rej_bounded_poly(rhoprime + r.to_bytes(2, "little")) for r in range(L)]
    s2 = [rej_bounded_poly(rhoprime + (r + L).to_bytes(2, "little")) for r in range(K)]
    return s1, s2


def expand_mask(rhpp, kappa):
    c = 20
    y = []
    for r in range(L):
        seed = rhpp + (kappa + r).to_bytes(2, "little")
        y.append(bitunpack(H(seed, 32 * c), GAMMA1 - 1, GAMMA1))
    return y


def sample_in_ball(ct):
    c = [0] * 256
    total = 8 + 256 * 2
    buf = H(ct, total)
    pos = 8
    h = [(buf[i >> 3] >> (i & 7)) & 1 for i in range(64)]
    for i in range(256 - TAU, 256):
        while True:
            j = buf[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = -1 if h[i + TAU - 256] else 1
    return c


def w1_encode(w1):
    m = (Q - 1) // (2 * GAMMA2) - 1
    return b"".join(simplebitpack(p, m) for p in w1)


def keygen_internal(xi):
    h = H(xi + bytes([K, L]), 128)
    rho, rhoprime, key = h[:32], h[32:96], h[96:128]
    ahat = expand_a(rho)
    s1, s2 = expand_s(rhoprime)
    t = []
    for i in range(K):
        acc = [0] * 256
        for j in range(L):
            sh = ntt(s1[j])
            p = pointwise(ahat[i][j], sh)
            acc = [(a + b) % Q for a, b in zip(acc, p)]
        acc = invntt(acc)
        t.append([(acc[n] + s2[i][n]) % Q for n in range(256)])
    t1 = [[power2round(x)[0] for x in t[i]] for i in range(K)]
    t0 = [[power2round(x)[1] for x in t[i]] for i in range(K)]
    pk = rho + b"".join(simplebitpack(p, (1 << (23 - D)) - 1) for p in t1)
    tr = H(pk, 64)
    sk = rho + key + tr
    sk += b"".join(bitpack(p, ETA, ETA) for p in s1)
    sk += b"".join(bitpack(p, ETA, ETA) for p in s2)
    sk += b"".join(bitpack(p, (1 << (D - 1)) - 1, 1 << (D - 1)) for p in t0)
    assert len(pk) == PK_BYTES and len(sk) == SK_BYTES
    return pk, sk


def sk_decode(sk):
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    pos = 128
    s1 = [bitunpack(sk[pos + 96 * i: pos + 96 * (i + 1)], ETA, ETA) for i in range(L)]
    pos += 96 * L
    s2 = [bitunpack(sk[pos + 96 * i: pos + 96 * (i + 1)], ETA, ETA) for i in range(K)]
    pos += 96 * K
    t0 = [bitunpack(sk[pos + 416 * i: pos + 416 * (i + 1)], (1 << (D - 1)) - 1, 1 << (D - 1)) for i in range(K)]
    return rho, key, tr, s1, s2, t0


def pk_decode(pk):
    rho = pk[:32]
    t1 = [simplebitunpack(pk[32 + 320 * i: 32 + 320 * (i + 1)], (1 << (23 - D)) - 1) for i in range(K)]
    return rho, t1


def sig_encode(ct, z, h):
    return ct + b"".join(bitpack(p, GAMMA1 - 1, GAMMA1) for p in z) + hintbitpack(h)


def sig_decode(sig):
    ct = sig[:CL]
    z = [bitunpack(sig[CL + 640 * i: CL + 640 * (i + 1)], GAMMA1 - 1, GAMMA1) for i in range(L)]
    h = hintbitunpack(sig[CL + 640 * L:])
    return ct, z, h


def sign_internal(sk, mp, rnd):
    rho, key, tr, s1, s2, t0 = sk_decode(sk)
    s1h = [ntt(p) for p in s1]
    s2h = [ntt(p) for p in s2]
    t0h = [ntt(p) for p in t0]
    ahat = expand_a(rho)
    mu = H(tr + mp, 64)
    rhpp = H(key + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(rhpp, kappa)
        yh = [ntt(p) for p in y]
        w = []
        for i in range(K):
            acc = [0] * 256
            for j in range(L):
                p = pointwise(ahat[i][j], yh[j])
                acc = [(a + b) % Q for a, b in zip(acc, p)]
            w.append(invntt(acc))
        w1 = [[highbits(x) for x in wi] for wi in w]
        ct = H(mu + w1_encode(w1), CL)
        c = sample_in_ball(ct)
        ch = ntt(c)
        cs1 = [invntt(pointwise(ch, s1h[j])) for j in range(L)]
        cs2 = [invntt(pointwise(ch, s2h[i])) for i in range(K)]
        z = [[(y[j][n] + cs1[j][n]) % Q for n in range(256)] for j in range(L)]

        def cinf(poly):
            return max(abs(x - Q) if x > Q // 2 else x for x in poly)

        if max(cinf(zj) for zj in z) >= GAMMA1 - BETA:
            kappa += L
            continue
        r0 = [[lowbits((w[i][n] - cs2[i][n]) % Q) for n in range(256)] for i in range(K)]
        if max(abs(x) for r in r0 for x in r) >= GAMMA2 - BETA:
            kappa += L
            continue
        ct0 = [invntt(pointwise(ch, t0h[i])) for i in range(K)]
        h = [[makehint((-ct0[i][n]) % Q, (w[i][n] - cs2[i][n] + ct0[i][n]) % Q)
              for n in range(256)] for i in range(K)]
        if max(cinf(p) for p in ct0) >= GAMMA2 or sum(sum(p) for p in h) > OMEGA:
            kappa += L
            continue
        return sig_encode(ct, [[x - Q if x > Q // 2 else x for x in zj] for zj in z], h)


def verify_internal(pk, mp, sig):
    rho, t1 = pk_decode(pk)
    if len(sig) != SIG_BYTES:
        return False
    ct, z, h = sig_decode(sig)
    if h is None:
        return False
    ahat = expand_a(rho)
    tr = H(pk, 64)
    mu = H(tr + mp, 64)
    c = sample_in_ball(ct)
    ch = ntt(c)
    t1d = [[(x << D) % Q for x in p] for p in t1]
    t1dh = [ntt(p) for p in t1d]
    zh = [ntt(p) for p in z]
    wap = []
    for i in range(K):
        acc = [0] * 256
        for j in range(L):
            p = pointwise(ahat[i][j], zh[j])
            acc = [(a + b) % Q for a, b in zip(acc, p)]
        cti = pointwise(ch, t1dh[i])
        acc = [(a - b) % Q for a, b in zip(acc, cti)]
        wap.append(invntt(acc))
    w1 = [[usehint(h[i][n], wap[i][n]) for n in range(256)] for i in range(K)]
    ct2 = H(mu + w1_encode(w1), CL)
    return max(abs(x) for zj in z for x in zj) < GAMMA1 - BETA and ct == ct2

# ---------------------------------------------------------------------------


def fetch(path):
    req = urllib.request.Request(BASE + path, headers={"User-Agent": "ntx-fixture-fetch"})
    return json.load(urllib.request.urlopen(req, timeout=60))


def unhex(s):
    return bytes.fromhex(s)


def write_bin(sub, name, data):
    d = os.path.join(OUT, sub)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name + ".bin")
    with open(p, "wb") as f:
        f.write(data)
    return f"{sub}/{name}.bin"


def groups_by_tcid(doc):
    return {t["tcId"]: t for g in doc["testGroups"] for t in g["tests"]}


def internal_groups(doc):
    return [g for g in doc["testGroups"]
            if g.get("parameterSet") == "ML-DSA-87"
            and g.get("signatureInterface") == "internal"
            and g.get("externalMu") is False]


def main():
    kg_p = fetch("ML-DSA-keyGen-FIPS204/prompt.json")
    kg_e = fetch("ML-DSA-keyGen-FIPS204/expectedResults.json")
    sg_p = fetch("ML-DSA-sigGen-FIPS204/prompt.json")
    sg_e = fetch("ML-DSA-sigGen-FIPS204/expectedResults.json")
    sv_p = fetch("ML-DSA-sigVer-FIPS204/prompt.json")
    sv_e = fetch("ML-DSA-sigVer-FIPS204/expectedResults.json")
    kg_exp = groups_by_tcid(kg_e)
    sg_exp = groups_by_tcid(sg_e)
    sv_exp = groups_by_tcid(sv_e)

    # --- self-check the embedded implementation against every ACVP vector ---
    n_kg = n_sg = n_sv = 0
    for g in kg_p["testGroups"]:
        if g.get("parameterSet") != "ML-DSA-87":
            continue
        for t in g["tests"]:
            pk, sk = keygen_internal(unhex(t["seed"]))
            e = kg_exp[t["tcId"]]
            if pk.hex() != e["pk"].lower() or sk.hex() != e["sk"].lower():
                sys.exit(f"self-check FAILED keyGen tcId {t['tcId']}")
            n_kg += 1
    for g in internal_groups(sg_p):
        for t in g["tests"]:
            rnd = bytes(32) if g["deterministic"] else unhex(t["rnd"])
            sig = sign_internal(unhex(t["sk"]), unhex(t["message"]), rnd)
            if sig.hex() != sg_exp[t["tcId"]]["signature"].lower():
                sys.exit(f"self-check FAILED sigGen tcId {t['tcId']}")
            n_sg += 1
    for g in internal_groups(sv_p):
        for t in g["tests"]:
            got = verify_internal(unhex(t["pk"]), unhex(t["message"]), unhex(t["signature"]))
            if got != sv_exp[t["tcId"]]["testPassed"]:
                sys.exit(f"self-check FAILED sigVer tcId {t['tcId']}")
            n_sv += 1
    print(f"self-check OK: keyGen {n_kg}, sigGen {n_sg}, sigVer {n_sv}")

    lines = {"keygen": [], "siggen": [], "sigver": [], "extra-siggen": [], "extra-sigver": []}

    for g in kg_p["testGroups"]:
        if g.get("parameterSet") != "ML-DSA-87":
            continue
        for t in g["tests"]:
            e = kg_exp[t["tcId"]]
            name = f"kg-{t['tcId']:03d}"
            seed = unhex(t["seed"])
            assert len(seed) == 32 and len(e["pk"]) // 2 == PK_BYTES and len(e["sk"]) // 2 == SK_BYTES
            pk = write_bin("keygen", name + "-pk", unhex(e["pk"]))
            sk = write_bin("keygen", name + "-sk", unhex(e["sk"]))
            lines["keygen"].append(f"{name} {seed.hex()} {pk} {sk}")

    for g in internal_groups(sg_p):
        for t in g["tests"]:
            e = sg_exp[t["tcId"]]
            name = f"sg-{t['tcId']:03d}"
            rnd = bytes(32) if g["deterministic"] else unhex(t["rnd"])
            sk = write_bin("siggen", name + "-sk", unhex(t["sk"]))
            msg = write_bin("siggen", name + "-msg", unhex(t["message"]))
            sig = write_bin("siggen", name + "-sig", unhex(e["signature"]))
            lines["siggen"].append(f"{name} {rnd.hex()} {sk} {msg} {sig}")

    first_valid = None
    for g in internal_groups(sv_p):
        for t in g["tests"]:
            e = sv_exp[t["tcId"]]
            name = f"sv-{t['tcId']:03d}"
            pk_b, msg_b, sig_b = unhex(t["pk"]), unhex(t["message"]), unhex(t["signature"])
            assert len(pk_b) == PK_BYTES and len(sig_b) == SIG_BYTES
            pk = write_bin("sigver", name + "-pk", pk_b)
            msg = write_bin("sigver", name + "-msg", msg_b)
            sig = write_bin("sigver", name + "-sig", sig_b)
            res = 1 if e["testPassed"] else 0
            lines["sigver"].append(f"{name} {pk} {msg} {sig} {res}")
            if res and first_valid is None:
                first_valid = (pk_b, msg_b, sig_b)

    # --- extra vectors (oracle-generated, provenance in README) ---
    # deterministic sigGen for msg lengths ACVP does not cover
    for name, seed_byte, mlen in (("det-0000", 0xA5, 0), ("det-1023", 0xA6, 1023), ("det-1024", 0xA7, 1024)):
        seed = bytes([seed_byte]) * 32
        pk, sk = keygen_internal(seed)
        msg = bytes((3 * i + 7) & 0xFF for i in range(mlen))
        sig = sign_internal(sk, msg, bytes(32))
        assert verify_internal(pk, msg, sig)
        sk_p = write_bin("extra-siggen", name + "-sk", sk)
        msg_p = write_bin("extra-siggen", name + "-msg", msg)
        sig_p = write_bin("extra-siggen", name + "-sig", sig)
        lines["extra-siggen"].append(f"{name} {bytes(32).hex()} {sk_p} {msg_p} {sig_p}")

    # sigVer negatives: mutate a valid signature/message/pk (expected 0)
    assert first_valid is not None, "no valid sigVer vector found"
    pk_b, msg_b, sig_b = first_valid
    muts = {
        "neg-flip-ct": (pk_b, msg_b, bytes(b ^ 0xFF for b in sig_b[:32]) + sig_b[32:]),
        "neg-flip-msg": (pk_b, bytes([msg_b[0] ^ 0xFF]) + msg_b[1:], sig_b),
        "neg-flip-pk": (pk_b[:32] + bytes([pk_b[32] ^ 0xFF]) + pk_b[33:], msg_b, sig_b),
    }
    for name, (pk_m, msg_m, sig_m) in muts.items():
        if verify_internal(pk_m, msg_m, sig_m):
            sys.exit(f"mutation {name} unexpectedly verifies")
        pk = write_bin("extra-sigver", name + "-pk", pk_m)
        msg = write_bin("extra-sigver", name + "-msg", msg_m)
        sig = write_bin("extra-sigver", name + "-sig", sig_m)
        lines["extra-sigver"].append(f"{name} {pk} {msg} {sig} 0")

    for sub, rows in lines.items():
        assert rows, f"no vectors for {sub}"
        with open(os.path.join(OUT, sub, "index.txt"), "w") as f:
            f.write("\n".join(rows) + "\n")
        print(f"{sub}: {len(rows)} vectors")


if __name__ == "__main__":
    main()
