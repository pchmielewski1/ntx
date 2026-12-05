# CNSA TLS 1.3 handshake identity fixtures (Task 9)

ML-DSA-87 server identity used by the in-process CNSA TLS 1.3 test server
(`test/support/pqc_tls_server.c`) and pinned by the client in
`test/t_tls13_pqc_handshake.c`.

## Provenance

Generated once, deterministically, by (command recorded verbatim):

```
cc -O2 -std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L \
   -o /tmp/gen_pqc_tls_fixtures test/support/gen_pqc_tls_fixtures.c -lm \
&& /tmp/gen_pqc_tls_fixtures test/fixtures/pqc/tls
```

Generator source: `test/support/gen_pqc_tls_fixtures.c` (in-tree, rerunning
reproduces these files byte-identically). Keygen is
`mldsa87_keypair(pk, sk, seed)` from `src/crypto/ntx_mldsa.c` (FIPS 204) with
the fixed seed below — the same seed the Task 8 certverify fixture in
`test/t_tls13_cnsa.c` uses (`0xC0, 0xC1, ..., 0xDF`).

Generated: 2026-12-05, branch `feat/pqc-cnsa2` (Task 9).

## Files

| File | Size | Content |
|---|---|---|
| `mldsa87_seed.bin` | 32 B | ML-DSA-87 keygen seed (`0xC0+i`) |
| `mldsa87_pk.bin` | 2592 B | public key = `mldsa87_keypair(seed)` |
| `spki.der` | 2614 B | SPKI DER: `id-ml-dsa-87` AlgorithmIdentifier (2.16.840.1.101.3.4.3.19, RFC 9881) + BIT STRING pk |
| `spki_sha384.hex` | 96 hex | SHA-384(`spki.der`) — the CNSA pin the client enforces |

The secret key is **not** committed: it is re-derived in-test from the seed
(deterministic keygen), which is exactly what the test server needs.

These fixtures are REQUIRED: a missing file is a hard test failure
(`t_tls13_cnsa`-style assert, no soft-skip).
