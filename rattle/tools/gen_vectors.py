#!/usr/bin/env python3
"""Extract Known-Answer vectors from the read-only C tree into Rattle source.

    python3 rattle/tools/gen_vectors.py <family>     # write rattle/testdata/<family>.rt
    python3 rattle/tools/gen_vectors.py <family> --check

`src/` and `test/` are oracles: this tool only ever reads them.

Output shape is pinned by the phase-1 plan:

    #[derive(Copy, Drop, Clone)]
    pub struct Kat { pub msg: &'static [u8], pub want: &'static [u8] }
    pub const KATS: &[Kat] = &[ ... ];

Byte strings are always `&[0x61u8, 0x62u8, ...]` literals, 16 bytes per line,
never `include_bytes!`. An empty slice is `&[]` — Rattle infers it from the
declared `&'static [u8]` field type (same rule as Rust). A run of one byte
`REPEAT_MIN` (64) bytes or longer is `&[0x61u8; 1000000]`: Rattle's prover will
not build a proof for an expanded literal that long, and `--check` expands the
form again.

EXTENSION POINT (families added by Tasks 4-14)
----------------------------------------------
Adding a family is exactly two things:
  1. write `extract_<family>(repo) -> (list[Block], list[str])`, reusing
     `parse_case_table` for `{"path","name","hex"}` driver tables and
     `cc_digests` when a fixture has no digest recorded in the driver;
  2. add one entry to `FAMILIES` below (and one to `CHECKS` to make it
     `--check`able — `--check` on a family without one is an error, not a pass).
`emit()` renders whatever blocks a family returns, so a KDF family is *not* a
fork: it returns `[kat_block(...), Block(HKDF_STRUCT, "HkdfKat", "HKDF_KATS",
items)]` and both consts land in the same `<family>.rt`. `HkdfKat` is a second
output type, declared next to `KAT_STRUCT` and built with the same `Block`.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parents[2]

# --- output types -----------------------------------------------------------

KAT_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct Kat { pub msg: &'static [u8], pub want: &'static [u8] }"
)

# KDF families (Task 8) add this next to KAT_STRUCT and emit it as a second
# block in the same file. Reserved here so the shape is pinned once.
HKDF_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct HkdfKat { pub salt: &'static [u8], pub ikm: &'static [u8], "
    "pub info: &'static [u8], pub okm: &'static [u8] }"
)

# SHAKE256 has no fixed digest width, so a vector records the bytes it squeezed. Same
# shape as Kat; a separate name so a test cannot mix the two kinds by position.
SHAKE_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct ShakeKat { pub msg: &'static [u8], pub want: &'static [u8] }"
)

BYTES_PER_LINE = 16


@dataclass(frozen=True)
class Vector:
    """One case: the message, the digest to emit, where the message came from, and what
    each oracle said about it (`None` where an oracle has no opinion).

    `recorded` is the digest the C driver itself embeds; `derived` is the one the C
    implementation gives when it is compiled and run by `cc_digests`. `triple_agreement`
    refuses to emit a case whose sources do not all say `want`."""

    name: str
    msg: bytes
    want: bytes
    origin: str
    outlen: int = 0
    recorded: bytes | None = None
    derived: bytes | None = None


@dataclass(frozen=True)
class Block:
    """One `pub const NAME: &[Struct] = &[ ... ];` and the struct it needs."""

    struct_decl: str
    struct_name: str  # e.g. "Kat" — the type the const is a slice of
    const_name: str  # e.g. "KATS"
    # each item: (comment label, already-rendered record text, e.g. `Kat { ... }`)
    items: list[tuple[str, str]]


# A run this long is written `[b; n]`: Rattle refuses to prove an expanded literal of
# millions of elements ("no proof can be generated yet for so long a string, constant or
# static"), and the C drivers use a filled array for the million-'a' case too.
REPEAT_MIN = 64
REPEAT_RE = re.compile(r"^\s*0x([0-9a-fA-F]{2})u8\s*;\s*(\d+)\s*$")


def byte_literal(data: bytes, indent: str) -> str:
    """`&[0x61u8, ...]`, 16 bytes per line; `&[]` when empty; `&[0x61u8; 1000000]` for a
    long run of one byte."""
    if not data:
        return "&[]"
    if len(data) >= REPEAT_MIN and all(b == data[0] for b in data):
        return f"&[0x{data[0]:02x}u8; {len(data)}]"
    toks = [f"0x{b:02x}u8" for b in data]
    if len(toks) <= BYTES_PER_LINE:
        return "&[" + ", ".join(toks) + "]"
    lines = []
    for i in range(0, len(toks), BYTES_PER_LINE):
        lines.append(indent + "    " + ", ".join(toks[i : i + BYTES_PER_LINE]) + ",")
    return "&[\n" + "\n".join(lines) + "\n" + indent + "]"


def kat_case(label: str, msg: bytes, want: bytes) -> tuple[str, str]:
    """One `Kat { ... }` entry plus the comment label it is filed under.

    Rendered at 4-space item indent, so fields sit at 8 and continuation bytes
    of a multi-line literal at 12 (byte_literal takes the field indent)."""
    body = (
        "Kat {\n"
        f"        msg: {byte_literal(msg, '        ')},\n"
        f"        want: {byte_literal(want, '        ')},\n"
        "    }"
    )
    return label, body


def kat_block(cases: list[tuple[str, bytes, bytes]]) -> Block:
    """cases: (label, msg, want) — the only thing a hash family has to produce."""
    return Block(KAT_STRUCT, "Kat", "KATS", [kat_case(lbl, m, w) for lbl, m, w in cases])


def shake_case(label: str, msg: bytes, want: bytes) -> tuple[str, str]:
    """One `ShakeKat { ... }`: the same two byte slices as `kat_case`, under the
    name that says the output is squeezed rather than fixed-width."""
    body = (
        "ShakeKat {\n"
        f"        msg: {byte_literal(msg, '        ')},\n"
        f"        want: {byte_literal(want, '        ')},\n"
        "    }"
    )
    return label, body


def shake_block(cases: list[tuple[str, bytes, bytes]]) -> Block:
    return Block(SHAKE_STRUCT, "ShakeKat", "SHAKE_KATS",
                 [shake_case(lbl, m, w) for lbl, m, w in cases])


def emit(family: str, blocks: list[Block], sources: list[str], notes: list[str] = ()) -> str:
    head = [
        "// Generated by rattle/tools/gen_vectors.py — do not edit by hand.",
        f"// family: {family}",
    ]
    head += [f"// source: {s}" for s in sources]
    head += [f"// {n}" for n in notes]
    out = ["", "// Known-answer vectors.", ""]
    for blk in blocks:
        out.append(blk.struct_decl)
        out.append("")
        out.append(f"pub const {blk.const_name}: &[{blk.struct_name}] = &[")
        for label, body in blk.items:
            out.append(f"    // {label}")
            out.append("    " + body + ",")
        out.append("];")
        out.append("")
    return "\n".join(head + out) + "\n"


# --- parsing the C drivers --------------------------------------------------

# Drivers record cases as `{ "test/vectors/.../x.bin", "name", "<hex>" }`.
CASE_TABLE_RE = re.compile(
    r'\{\s*"(?P<path>[^"]*\.bin)"\s*,\s*"(?P<name>[^"]+)"\s*,\s*"(?P<hex>[0-9a-fA-F]+)"\s*\}'
)
# Same rows, hex column unconstrained. A driver typo (missing char, stray `g`,
# truncated literal) makes the strict row vanish; comparing the two counts turns
# that silent drop into a hard error. Without it a dropped row is re-derived
# from the C implementation, so `--check` compares C against itself and passes
# vacuously — the KAT stops being an oracle.
CASE_ROW_RE = re.compile(r'\{\s*"[^"]*\.bin"\s*,\s*"[^"]*"\s*,\s*"[^"]*"\s*\}')


def parse_case_table(driver_text: str, digest_len: int) -> list[tuple[str, str, bytes]]:
    """(path, name, digest) triples in driver order; hex length must match digest_len.

    Order is contractual: a Rattle test indexing `KATS[i]` positionally against a
    C driver loop depends on it, so extractors must iterate this list's order.
    Every row that looks like a case must also parse as one — a row that only
    matches the loose pattern aborts rather than disappearing."""
    loose = len(CASE_ROW_RE.findall(driver_text))
    cases = []
    for m in CASE_TABLE_RE.finditer(driver_text):
        hexs = m.group("hex")
        if len(hexs) != 2 * digest_len:
            sys.exit(f"error: {m.group('name')}: hex length {len(hexs)} != {2 * digest_len}")
        cases.append((m.group("path"), m.group("name"), bytes.fromhex(hexs)))
    if loose > len(cases):
        sys.exit(
            f"error: driver has {loose} case-shaped rows but only {len(cases)} parsed; "
            "a malformed digest row would be dropped and self-derived from C"
        )
    if not cases:
        sys.exit("error: no {path,name,hex} cases found in driver")
    return cases


# --- native re-derivation (cc) ---------------------------------------------

DRIVER_C = r"""
/* Throwaway: one hex message per stdin line, one hex digest per stdout line. */
#include "%(header)s"
%(probe)s
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int hx(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
int main(void) {
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
    while ((len = getline(&line, &cap, stdin)) != -1) {
      /* one record per line; a blank line is the empty message, EOF is -1 */
      while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
      if (len %% 2 != 0) { fprintf(stderr, "odd hex length\n"); return 2; }
    size_t n = (size_t)len / 2;
    uint8_t *buf = malloc(n ? n : 1);
    if (!buf) { fprintf(stderr, "oom\n"); return 3; }
    for (size_t i = 0; i < n; i++) {
      int hi = hx(line[2 * i]), lo = hx(line[2 * i + 1]);
      if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex\n"); free(buf); return 2; }
      buf[i] = (uint8_t)((hi << 4) | lo);
    }
    uint8_t out[%(digest_len)d];
    %(call)s(buf, n, out);
    free(buf);
    for (int i = 0; i < %(digest_len)d; i++) printf("%%02x", out[i]);
    printf("\n");
    fflush(stdout);
  }
  free(line);
  return 0;
}
"""


# SHAKE256's output length is an argument, which DRIVER_C's three-argument call has no
# place for, so `probe=` compiles this shim instead and the digest length is the probe.
PROBE_SHIM = r"""
/* %(call)s: the fixed-length probe %(outlen)d bytes, for the sponge whose length is an
 * argument. Written by gen_vectors.py into a throwaway file; src/ is read-only. */
static void %(call)s(const uint8_t *d, size_t n, uint8_t *out) {
  ntx_shake256_oneshot(d, n, out, %(outlen)d);
}
"""

def cc_digests(messages: list[bytes], *, impl: str, header: str, call: str, digest_len: int,
               probe: int | None = None) -> list[bytes]:
    """Compile the read-only C implementation into a throwaway driver and hash
    every message with it. `impl`/`header` are paths under src/crypto. Scratch
    dir lives under rattle/ and is named .fex-* so git ignores it. `probe` is the
    squeezed length for a variable-output digest, and must equal `digest_len`."""
    if probe is not None and probe != digest_len:
        sys.exit(f"error: probe {probe} must equal digest_len {digest_len}")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        sys.exit("error: no C compiler found for --check")
    crypto = REPO_ROOT / "src" / "crypto"
    scratch = Path(tempfile.mkdtemp(prefix=".fex-kat-", dir=REPO_ROOT / "rattle"))
    try:
        src = scratch / "driver.c"
        src.write_text(
            DRIVER_C % {
                "header": header, "call": call, "digest_len": digest_len,
                "probe": (PROBE_SHIM % {"call": call, "outlen": probe} if probe else ""),
            },
            encoding="utf-8",
        )
        exe = scratch / "driver"
        cmd = [
            cc, "-O1", "-std=gnu11", "-I", str(crypto),
            str(src), str(crypto / impl), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.exit(f"error: driver compile failed:\n{proc.stdout}{proc.stderr}")
        stdin = "".join(m.hex() + "\n" for m in messages)
        run = subprocess.run([str(exe)], input=stdin, capture_output=True, text=True)
        if run.returncode != 0:
            sys.exit(f"error: driver failed: {run.stderr}")
        lines = [ln for ln in run.stdout.splitlines() if ln.strip()]
        if len(lines) != len(messages):
            sys.exit(f"error: driver returned {len(lines)} digests for {len(messages)} messages")
        return [bytes.fromhex(ln.strip()) for ln in lines]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# --- shared message corpus --------------------------------------------------

# test/vectors/sha1/v64.bin is "01234567" repeated, v80.bin is "0123456789"
# repeated, so the corpus's own shape is a repeating digit string. Lengths no C
# driver records get their bytes from that rule -- never from a hand-typed
# literal -- so `--check` regenerates exactly the same messages.
RAMP = b"0123456789"

# Review Focus 5 of the plan: the padding and length-field edges, where a
# self-consistent-but-wrong SHA still passes its own tests.
EDGE_LENGTHS = (0, 1, 55, 56, 63, 64, 80, 119, 120, 127, 128, 1_000_000)


def ramp(n: int) -> bytes:
    """The first `n` bytes of the repeating digit ramp."""
    return (RAMP * (n // len(RAMP) + 1))[:n]


def edge_cases(lengths: set[int]) -> list[tuple[str, bytes]]:
    """The Review Focus 5 lengths no case covers yet, as (name, message)."""
    return [(f"ramp{n}", ramp(n)) for n in EDGE_LENGTHS if n not in lengths]

def edge_message(n: int) -> tuple[str, bytes]:
    """(label, message) for one Review Focus 5 length.

    Up to a kilobyte it is the digit ramp, the fixture corpus's own shape. Longer than that
    it is one byte repeated, because that is the form `byte_literal` collapses to
    `&[0x61u8; N]`: a 1,000,000-byte ramp would put 17 MB of hex literals in the generated
    file for a single case, and the prover would have to read every one of them."""
    return (f"ramp{n}", ramp(n)) if n < 1000 else (f"a{n}", b"a" * n)


def cross_check(cases, *, algorithm: str, origin: str) -> None:
    """Every emitted digest must also be hashlib's. Two oracles, no third opinion.

    A disagreement means the C tree computes something other than FIPS 180-4. That
    is a bug in the oracle to report, never a vector to bend to either side.
    """
    factory = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}.get(algorithm)
    if factory is None:  # pragma: no cover - FAMILIES and CHECKS are written by hand
        sys.exit(f"error: no hashlib digest for family {algorithm!r}")
    for case in cases:
        name, message, want = case[0], case[1], case[2]
        got = factory(message).digest()
        if got != want:
            sys.exit(
                f"error: {origin}: {algorithm} of {name!r} ({len(message)} bytes) disagrees: "
                f"the C tree says {want.hex()}, hashlib says {got.hex()}"
            )


# --- families ---------------------------------------------------------------


def extract_sha1(repo: Path) -> tuple[list[Block], list[str]]:
    """Every test/vectors/sha1/*.bin, paired with the digest test/t_sha1.c
    records for it. A fixture the driver does not list is still emitted, with
    its digest re-derived from src/crypto/ntx_sha1.c and labelled as such."""
    vecdir = repo / "test" / "vectors" / "sha1"
    driver = repo / "test" / "t_sha1.c"
    if not vecdir.is_dir() or not driver.is_file():
        sys.exit(f"error: missing {vecdir} or {driver}")
    table = {}
    for path, name, digest in parse_case_table(driver.read_text(encoding="utf-8"), 20):
        table[Path(path).name] = (name, digest)

    fixtures = {f.name: f for f in vecdir.glob("*.bin")}
    if not fixtures:
        sys.exit(f"error: no .bin fixtures in {vecdir}")
    # Every row the driver lists is mandatory. Walking fixtures -> table alone
    # would let a mandatory case vanish from KATS in silence when its .bin goes
    # missing, so check the reverse direction here.
    missing = [p for p in table if p not in fixtures]
    if missing:
        sys.exit(f"error: driver cases with no fixture on disk: {', '.join(missing)}")

    # (name, msg, want, needs_compute, where the message came from)
    cases: list[tuple[str, bytes, bytes, bool, str]] = []
    # driver order first (contractual, see parse_case_table), then any fixture
    # the driver forgot, sorted by name so the output stays deterministic
    ordered = [fixtures[n] for n in table] + [fixtures[n] for n in sorted(fixtures) if n not in table]
    for f in ordered:
        msg = f.read_bytes()
        if f.name in table:
            name, want = table[f.name]
            cases.append((name, msg, want, False, f"test/vectors/sha1/{f.name}"))
        else:
            # no digest recorded in the driver: re-derive it from the C source
            cases.append((f.stem, msg, b"", True, f"test/vectors/sha1/{f.name}"))

    # Review Focus 5: the 1/55/63/119/120/127/128-byte edges the fixtures miss.
    for name, msg in edge_cases({len(m) for _, m, _, _, _ in cases}):
        cases.append((name, msg, b"", True, f"generated: ramp({len(msg)})"))

    todo = [c[1] for c in cases if c[3]]
    if todo:
        derived = iter(cc_digests(todo, impl="ntx_sha1.c", header="ntx_sha1.h",
                           call="ntx_sha1", digest_len=20))
        cases = [(n, m, next(derived) if need else w, need, o) for n, m, w, need, o in cases]

    cross_check(cases, algorithm="sha1", origin="test/t_sha1.c")

    rendered = [
        (
            f"{n} <- {o} (digest from "
            + ("src/crypto/ntx_sha1.c" if need else "test/t_sha1.c")
            + ")",
            m,
            w,
        )
        for n, m, w, need, o in cases
    ]
    return [kat_block(rendered)], [
        "test/t_sha1.c",
        "test/vectors/sha1/*.bin",
        "src/crypto/ntx_sha1.c",
    ]


# --- sha256 -----------------------------------------------------------------

# test/t_sha256.c records its cases as inline literals rather than the
# { "path", "name", "hex" } rows parse_case_table reads, so this family has its
# own row parser. It reads the two shapes that driver actually uses:
#   check("abc", (const uint8_t *)"abc", 3, "ba78..")   an inline string
#   check("million_a", ma, 1000000, "cdc7..")           a named static buffer
SHA256_CHECK_RE = re.compile(
    r"""\bcheck\(\s*"(?P<name>[^"]*)"\s*,\s*
        (?:\(const\s+uint8_t\s*\*\)\s*"(?P<literal>[^"]*)"|(?P<buffer>[A-Za-z_]\w*))\s*,\s*
        (?P<n>\d+)\s*,\s*"(?P<hex>[0-9a-fA-F]{64})"\s*\)""",
    re.VERBOSE,
)

# A named buffer's contents come from the driver's own fill loop, never from a
# guess: `static uint8_t ma[1000000]; for (i = 0; i < 1000000; i++) ma[i] = 'a';`
SHA256_FILL_RE = re.compile(
    r"""static\s+uint8_t\s+(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<size>\d+)\s*\]\s*;\s*
        for\s*\(\s*(?:size_t|int)\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*(?P=size)\s*;\s*\w+\+\+\s*\)\s*
        (?P=name)\s*\[\s*\w+\s*\]\s*=\s*'(?P<byte>\\.|[^\\'])'\s*;""",
    re.VERBOSE,
)

C_ESCAPES = {
    "\\0": 0, "\\a": 7, "\\b": 8, "\\t": 9, "\\n": 10, "\\v": 11, "\\f": 12,
    "\\r": 13, '\\"': 34, "\\'": 39, "\\\\": 92,
}


def _c_byte(literal: str) -> int:
    """One C character literal as its value."""
    if literal in C_ESCAPES:
        return C_ESCAPES[literal]
    if len(literal) != 1:
        sys.exit(f"error: cannot read the C character literal {literal!r}")
    return ord(literal)


def sha256_driver_cases(driver: Path) -> list[tuple[str, bytes, bytes]]:
    """The (name, message, digest) rows t_sha256.c records, in driver order.

    `check_stream` repeats a message its plain `check` already recorded, and a repeat
    says nothing a one-shot `digest` case does not already say, so repeats are dropped.
    """
    text = driver.read_text(errors="replace")
    filled: dict[str, bytes] = {}
    for m in SHA256_FILL_RE.finditer(text):
        filled[m["name"]] = bytes([_c_byte(m["byte"])]) * int(m["size"])

    rows: list[tuple[str, bytes, bytes]] = []
    for m in SHA256_CHECK_RE.finditer(text):
        if m["literal"] is not None:
            message = m["literal"].encode()
        elif m["buffer"] in filled:
            message = filled[m["buffer"]]
        else:
            sys.exit(f"error: {driver}: check({m['name']!r}) names {m['buffer']!r}, whose fill rule "
                "this extractor cannot read")
        declared = int(m["n"])
        if len(message) != declared:
            sys.exit(f"error: {driver}: check({m['name']!r}) declares {declared} bytes, the source gives "
                f"{len(message)}")
        row = (m["name"], message, bytes.fromhex(m["hex"]))
        if any(row[1] == r[1] for r in rows):
            continue
        rows.append(row)
    if not rows:
        sys.exit(f"error: {driver}: no check(...) row matched; this row parser does not fit the driver")
    return rows


def sha256_cases(repo: Path) -> list[tuple[str, bytes, bytes, str]]:
    """The sha256 corpus as (name, message, digest, where the message came from).

    The driver's own rows first, in its order. Everything else -- the test/vectors/sha1
    messages the driver lacks, and the Review Focus 5 lengths -- gets its digest from the
    C implementation itself (src/crypto/ntx_sha256.c via cc_digests), and every digest in
    the result is then confirmed against hashlib by cross_check.
    """
    driver = repo / "test" / "t_sha256.c"
    cases = [(name, msg, want, "test/t_sha256.c")
             for name, msg, want in sha256_driver_cases(driver)]
    have = {msg for _, msg, _, _ in cases}

    for f in sorted((repo / "test" / "vectors" / "sha1").glob("*.bin")):
        msg = f.read_bytes()
        if msg in have:
            continue
        have.add(msg)
        cases.append((f.stem, msg, b"", f"test/vectors/sha1/{f.name}"))

    for name, msg in edge_cases({len(m) for _, m, _, _ in cases}):
        cases.append((name, msg, b"", f"generated: ramp({len(msg)})"))

    todo = [c[1] for c in cases if not c[2]]
    if todo:
        derived = iter(cc_digests(todo, impl="ntx_sha256.c", header="ntx_sha256.h",
                                  call="ntx_sha256", digest_len=32))
        cases = [(n, m, next(derived) if not w else w, o) for n, m, w, o in cases]

    cross_check(cases, algorithm="sha256", origin="test/t_sha256.c")
    return cases


def check_sha256(repo: Path, rt: Path) -> int:
    """Re-derive every emitted case from src/crypto/ntx_sha256.c and re-pair it.

    parse_case_table's {path,name,hex} shape does not fit t_sha256.c, so the driver's
    rows come from sha256_driver_cases instead. hashlib has the last word inside
    sha256_cases (cross_check), which aborts if the C tree and hashlib disagree.
    """
    if not rt.is_file():
        sys.exit(f"error: {rt} missing — run without --check first")
    pairs = parse_rt_kats(rt.read_text(encoding="utf-8"))
    derived = cc_digests([m for m, _ in pairs], impl="ntx_sha256.c", header="ntx_sha256.h",
                       call="ntx_sha256", digest_len=32)

    fails = 0
    for (msg, want), got in zip(pairs, derived):
        if got != want:
            fails += 1
            print(f"FAIL len={len(msg)} want={want.hex()} got={got.hex()}")
        else:
            print(f"ok   len={len(msg)} {got.hex()}")

    # the file is what the extractor writes, entry for entry and in its order
    cases = sha256_cases(repo)
    emitted = [(m, w) for _, m, w, _ in cases]
    if emitted != pairs:
        fails += 1
        first = next((i for i, (a, b) in enumerate(zip(emitted, pairs)) if a != b), 0)
        print(f"FAIL {rt.name} has {len(pairs)} entries, regenerating gives {len(cases)}; "
              f"the first difference is at position {first}")

    # the driver's cases lead the file, in the driver's order (contractual)
    rows = sha256_driver_cases(repo / "test" / "t_sha256.c")
    by_msg = {m: w for m, w in pairs}
    for i, (name, msg, want) in enumerate(rows):
        if i >= len(pairs) or pairs[i] != (msg, want):
            fails += 1
            print(f"FAIL {name}: not the case at position {i} (order is contractual)")
        if msg not in by_msg:
            fails += 1
            print(f"FAIL {name}: t_sha256.c's message is not in {rt.name}")
        elif by_msg[msg] != want:
            fails += 1
            print(f"FAIL {name}: digest != test/t_sha256.c ({by_msg[msg].hex()} vs {want.hex()})")

    # Review Focus 5: the padding and length-field edges are really in the file
    lengths = {len(m) for m, _ in pairs}
    for n in EDGE_LENGTHS:
        if n not in lengths:
            fails += 1
            print(f"FAIL no message of length {n} (Review Focus 5)")

    print(f"{len(pairs)} cases, {fails} failure(s)")
    return 1 if fails else 0


def extract_sha256(repo: Path) -> tuple[list[Block], list[str]]:
    cases = sha256_cases(repo)
    rendered = [
        (
            f"{n} <- {o} (digest from "
            + ("test/t_sha256.c" if o == "test/t_sha256.c" else "src/crypto/ntx_sha256.c")
            + ")",
            m,
            w,
        )
        for n, m, w, o in cases
    ]
    return [kat_block(rendered)], [
        "test/t_sha256.c",
        "test/vectors/sha1/*.bin",
        "src/crypto/ntx_sha256.c",
    ]


# --- sha512 (SHA-384) and sha3 (SHA3-256/384 + SHAKE256) --------------------
#
# Neither driver fits `parse_case_table`, and the two do not fit each other either.
# t_sha512_kat.c records `check(name, is384, msg, n, S512_ABC)`: the expected digest is a
# named `static const char *` spelled as adjacent string literals, and the message is built
# by C code (`pattern(m112, 112)`, a memcpy loop, a memset). t_sha3_kat.c records neither
# shape: it calls `ntx_sha3_256(msg, n, out)` and checks `out` in the `eq(name, out, "hex", n)`
# that follows, so the *pair* is the case. Both drivers get their own row parser here, and
# every message the C code builds is rebuilt from the driver's own fill rule. The digest
# emitted is then the one *that* message hashes to, which is what makes a wrong
# reconstruction die in `triple_agreement` instead of quietly changing what is tested.
#
# `triple_agreement` is this tool's rule for both families: nothing enters `KATS` unless the
# digest the driver records, the digest the C implementation gives when compiled and run by
# `cc_digests`, and hashlib's all say the same bytes.

# 55/56 are the brief's set (Task 5 Step 5, and Task 4's list): 56 is where a 64-bit length
# field would start, so they are the pair that says the 128-bit field here really is 128 bits.
EDGE_LENGTHS_SHA512 = (0, 1, 55, 56, 63, 64, 111, 113, 119, 120, 127, 128, 1_000_000)

# The SHA3-256 rate is 136 and the SHA3-384 rate is 104, so 135/136/137 and 103/104/105 are
# where the domain-separation byte shares its byte with the 0x80 (Review Focus 5). The other
# lengths are Task 4's set, kept so the two SHA-2 families and this one agree.
EDGE_LENGTHS_SHA3 = (
    0, 1, 55, 56, 63, 64, 103, 104, 105, 119, 120, 127, 128, 135, 136, 137, 1000, 1_000_000,
)
RATE_BOUNDARIES = {"sha3-256": 136, "sha3-384": 104, "shake256": 136}
# what each label's vectors record: 32 for SHA3-256, 48 for SHA3-384, and 64 squeezed
# bytes for SHAKE256 -- the width the driver records for it.
SHA3_OUTLEN = {"sha3-256": 32, "sha3-384": 48, "shake256": 64}
# The squeezed lengths the corpus must hold, checked for presence by `check_sha3` below: 136 is
# one pull at SHAKE256's rate, 137 needs a second, and 1000 needs a second pull of a *long*
# message. `outlen` is an argument, not a type, so nothing else would notice their absence.
SHAKE_OUTLENS = (136, 137, 1_000)

# The two widths of one SHA-2 family share everything but the IV, so both are carried: a
# SHA-384 case is never covered by borrowed SHA-512 luck.
SHA512_WIDTHS = {
    64: ("sha512", hashlib.sha512, "ntx_sha512_oneshot"),
    48: ("sha384", hashlib.sha384, "ntx_sha384_oneshot"),
}
SHA3_WIDTHS = {
    32: ("sha3-256", hashlib.sha3_256, "ntx_sha3_256"),
    48: ("sha3-384", hashlib.sha3_384, "ntx_sha3_384"),
    # SHAKE256's output length is an argument, so the C call is the probe shim in cc_sha3.
    64: ("shake256", None, "sha256_probe"),
}


def hashlib_of(name: str, msg: bytes) -> bytes:
    """hashlib's digest of `msg` for the family a case name says it is."""
    family = name.split("-")[0] if "-" in name else name
    if family == "shake256":
        return hashlib.shake_256(msg).digest(64)
    factory = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512,
               "sha384": hashlib.sha384, "sha3": None}.get(family)
    if family == "sha3":
        width = name.split("-")[1]
        return {"256": hashlib.sha3_256, "384": hashlib.sha3_384}[width](msg).digest()
    if factory is None:
        sys.exit(f"error: no hashlib digest for a case named {name!r}")
    return factory(msg).digest()


def triple_agreement(cases: list[Vector]) -> None:
    """Every emitted digest must be what all three oracles say. No exceptions.

    The three: the digest the C driver records itself (`recorded`), the digest the read-only
    C implementation gives when `cc_digests` compiles and runs it (`derived`), and hashlib's.
    A message no driver lists has no recorded digest, so it needs the other two. Two oracles
    that disagree is already a bug in the oracle to report -- never a vector to bend to one
    side, which is why this stops the tool with all of them printed.
    """
    for c in cases:
        if c.derived is None:
            sys.exit(f"error: {c.origin}: {c.name!r}: no re-derivation from the C implementation; "
                     "every case needs at least two independent digests")
        squeezed = c.name.startswith("shake")
        other = hashlib.shake_256(c.msg).digest(len(c.want)) if squeezed else hashlib_of(c.name, c.msg)
        said = [("src/crypto", c.derived), ("hashlib", other)]
        if c.recorded is not None:
            said.append(("the C driver", c.recorded))
        bad = [(who, d) for who, d in said if d != c.want]
        if bad:
            detail = "; ".join(f"{who} says {d.hex()}" for who, d in bad)
            sys.exit(f"error: {c.origin}: {c.name!r} ({len(c.msg)} bytes) has no triple agreement: "
                     f"emitted {c.want.hex()}, {detail}")
        if len(c.want) != c.outlen:
            sys.exit(f"error: {c.name!r}: the digest is {len(c.want)} bytes, the case wants {c.outlen}")


# --- reading the C drivers' own constructions --------------------------------

# `"aa" "bb" "cc"` split across lines, in a `static const char *` or a `#define`.
HEX_CONST_RE = re.compile(
    r"""(?:\#define\s+(?P<def>[A-Za-z_]\w*)|static\s+const\s+char\s*\*\s*(?P<var>[A-Za-z_]\w*))\s*=\s*
        (?P<parts>(?:"[^"]*"\s*)+)\s*;?""",
    re.VERBOSE | re.S,
)

# A `static uint8_t a[8], b[4];` group, and each name with its size inside it.
BUF_DECL_RE = re.compile(r"\bstatic\s+uint8_t\s+(?P<group>[^;]+);")
BUF_NAME_SIZE_RE = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<size>\d+)\s*\]")

# Both drivers fill their long messages with the same three rules, and this reads those
# rules rather than trusting a copy of their bytes: pattern(), a repeated memcpy, a memset.
# The driver's own fill rule for its long messages, read from the function it defines
# rather than from a copy of its bytes: `m[i] = (uint8_t)('a' + (int)((i / 8 + i % 8) % 26))`.
PATTERN_DEF_RE = re.compile(
    r"""static\s+void\s+pattern\s*\(\s*uint8_t\s*\*\s*\w+\s*,\s*size_t\s+\w+\s*\)\s*\{
        (?P<body>.*?)\n\s*\}""",
    re.VERBOSE | re.S,
)
PATTERN_FILL_RE = re.compile(
    r"""for\s*\(\s*size_t\s+(?P<i>\w+)\s*=\s*0\s*;\s*(?P=i)\s*<\s*\w+\s*;\s*(?P=i)\+\+\s*\)\s*
        (?P<arr>\w+)\s*\[\s*(?P=i)\s*\]\s*=\s*\(uint8_t\)\(\s*'(?P<base>.)'\s*\+\s*\(int\)\(
        \s*\(?\s*(?P=i)\s*/\s*(?P<w>\d+)\s*\+\s*(?P=i)\s*%\s*(?P<w2>\d+)\s*\)?
        \s*%\s*(?P<mod>\d+)\s*\)\s*\)""",
    re.VERBOSE,
)
PATTERN_CALL_RE = re.compile(r"\bpattern\(\s*(?P<buf>[A-Za-z_]\w*)\s*,\s*(?P<n>\d+)\s*\)")
# `for (int r = 0; r < REPS; r++) memcpy(buf + STRIDE * r, "literal", LEN)` — the driver's way
# of spelling a repeated message. The multiply is read in either order, and the caller requires
# stride == LEN == len(literal) so the pieces tile the buffer with no gap and no overlap.
MEMCPY_LOOP_RE = re.compile(
    r"""for\s*\(\s*int\s+(?P<r>\w+)\s*=\s*0\s*;\s*(?P=r)\s*<\s*(?P<reps>\d+)\s*;\s*(?P=r)\+\+\s*\)\s*
        memcpy\(\s*(?P<buf>[A-Za-z_]\w*)\s*\+\s*(?:(?P<s1>\d+)\s*\*\s*(?P=r)|(?P=r)\s*\*\s*(?P<s2>\d+))\s*,\s*
        "(?P<lit>[^"]*)"\s*,\s*(?P<len>\d+)\s*\)""",
    re.VERBOSE,
)
MEMSET_RE = re.compile(
    r"""memset\(\s*(?P<buf>[A-Za-z_]\w*)\s*,\s*'(?P<byte>\\.|[^\\'])'\s*,\s*sizeof\s+(?P=buf)\s*\)"""
)
FILL_LOOP_RE = re.compile(
    r"""for\s*\(\s*size_t\s+(?P<i>\w+)\s*=\s*0\s*;\s*(?P=i)\s*<\s*sizeof\s+(?P<buf>[A-Za-z_]\w*)\s*;\s*
        (?P=i)\+\+\s*\)\s*(?P=buf)\s*\[\s*(?P=i)\s*\]\s*=\s*\(uint8_t\)\((?P<expr>[^)]*)\)\s*;""",
    re.VERBOSE,
)


def driver_buffers(text: str) -> dict[str, bytes]:
    """Every `static uint8_t name[n]` a driver fills, by the rule the driver itself writes.

    A buffer with no readable rule is simply absent; the caller that needs it names the case
    whose message it could not rebuild, which is the only way a driver change can be caught
    here rather than in a wrong digest later.
    """
    sizes: dict[str, int] = {}
    for m in BUF_DECL_RE.finditer(text):
        for d in BUF_NAME_SIZE_RE.finditer(m.group("group")):
            sizes[d["name"]] = int(d["size"])
    filled: dict[str, bytes] = {}

    pattern = PATTERN_DEF_RE.search(text)
    for m in PATTERN_CALL_RE.finditer(text):
        if pattern is None:
            sys.exit("error: the driver calls pattern(), but its definition is not the shape "
                     "this reader knows")
        rule = PATTERN_FILL_RE.search(pattern.group("body"))
        if rule is None:
            sys.exit("error: the driver's pattern() body is not the fill rule this reader knows:\n"
                     + pattern.group("body").strip())
        base = ord(rule["base"])
        w, w2, mod = int(rule["w"]), int(rule["w2"]), int(rule["mod"])
        filled[m["buf"]] = bytes((base + ((i // w + i % w2) % mod)) % 256
                                 for i in range(int(m["n"])))
    for m in MEMCPY_LOOP_RE.finditer(text):
        lit, reps = m["lit"].encode(), int(m["reps"])
        stride = int(m["s1"] or m["s2"])
        ln = int(m["len"])
        if ln != len(lit) or stride != ln:
            sys.exit(f"error: the memcpy loop into {m['buf']!r} copies {ln} bytes of a "
                     f"{len(lit)}-byte literal at stride {stride}")
        filled[m["buf"]] = lit * reps
    for m in MEMSET_RE.finditer(text):
        if m["buf"] not in sizes:
            sys.exit(f"error: memset of {m['buf']!r}, which no declaration sizes")
        filled[m["buf"]] = bytes([_c_byte(m["byte"])]) * sizes[m["buf"]]
    for m in FILL_LOOP_RE.finditer(text):
        # `(i * 7u + 3u)` or `(7u * i + 3u)`: the driver writes the coefficient on either side.
        digit = re.fullmatch(
            r"(?:(?P<a1>\d+)u?\s*\*\s*)?(?P<i>[A-Za-z_]\w*)\s*(?:\*\s*(?P<a2>\d+)u?)?"
            r"\s*(?:\+\s*(?P<b>\d+)u?)?",
            m["expr"].strip(),
        )
        if digit is None or digit["i"] != m["i"] or (digit["a1"] and digit["a2"]):
            sys.exit(f"error: cannot read the fill rule for {m['buf']!r}: ({m['expr'].strip()})")
        a = int(digit["a1"] or digit["a2"] or 1)
        b = int(digit["b"] or 0)
        if m["buf"] not in sizes:
            sys.exit(f"error: filled buffer {m['buf']!r} has no declaration to size it")
        filled[m["buf"]] = bytes(((a * i + b) % 256) for i in range(sizes[m["buf"]]))

    for name, body in filled.items():
        if name in sizes and len(body) != sizes[name]:
            sys.exit(f"error: buffer {name!r} is declared [{sizes[name]}] and its own rule "
                     f"fills {len(body)} bytes")
    return filled


def c_message(expr: str, filled: dict[str, bytes], driver: Path, case: str) -> bytes:
    """A driver's message expression as bytes: a string literal, cast or not, or a named
    buffer filled by the rule `driver_buffers` read out of the same file."""
    expr = expr.strip()
    lit = re.fullmatch(r'(?:\(const\s+(?:void|uint8_t)\s*\*\)\s*)?"(?P<lit>[^"]*)"', expr)
    if lit is not None:
        return lit["lit"].encode()
    if expr in filled:
        return filled[expr]
    sys.exit(f"error: {driver}: case {case!r} names {expr!r}, whose contents this reader cannot "
             "rebuild from the driver")


def c_length(declared: str, filled: dict[str, bytes], driver: Path, case: str) -> int:
    """A driver's length argument: a literal, or `sizeof name` for a buffer it filled."""
    declared = declared.strip()
    m = re.fullmatch(r"sizeof\s+(?P<buf>[A-Za-z_]\w*)", declared)
    if m is not None:
        if m["buf"] not in filled:
            sys.exit(f"error: {driver}: case {case!r} says sizeof {m['buf']}, which no fill rule "
                     "in the driver covers")
        return len(filled[m["buf"]])
    if declared.isdigit():
        return int(declared)
    sys.exit(f"error: {driver}: case {case!r} declares its length as {declared!r}")


def hex_of(parts: str, name: str, outlen: int, driver: Path) -> bytes:
    """Adjacent C string literals as the `outlen` bytes they must spell. A driver typo --
    a missing character, a stray `g`, a truncated literal -- is an error, not a short row."""
    text = "".join(re.findall(r'"([^"]*)"', parts))
    if re.fullmatch(r"[0-9a-fA-F]*", text) is None or len(text) != 2 * outlen:
        sys.exit(f"error: {driver}: {name!r} should hold {outlen} bytes of hex and spells {text!r}")
    return bytes.fromhex(text)


# --- sha512 ------------------------------------------------------------------

SHA512_CHECK_RE = re.compile(
    r"""\bcheck\(\s*"(?P<name>[^"]*)"\s*,\s*(?P<is384>[01])\s*,\s*(?P<args>[^;]*)\)\s*;""",
    re.VERBOSE,
)


def sha512_driver_cases(driver: Path) -> list[tuple[str, int, bytes, bytes]]:
    """The (name, is384, message, digest) rows t_sha512_kat.c records, in driver order.

    `check_stream` is deliberately not matched: it pushes a message `check` already recorded
    through a chunked `update`, and a one-shot case says the same thing about `digest_512` --
    what it pins (the context's buffering) is not what these crates implement.
    """
    text = driver.read_text(errors="replace")
    hexes = hex_constants(text)
    filled = driver_buffers(text)
    rows: list[tuple[str, int, bytes, bytes]] = []
    for m in SHA512_CHECK_RE.finditer(text):
        parts = [p.strip() for p in m["args"].split(",")]
        if len(parts) != 3:
            sys.exit(f"error: {driver}: check({m['name']!r}) gives {len(parts)} arguments after "
                     "the name, expected message, length and hex constant")
        expr, declared, const = parts
        if const not in hexes:
            sys.exit(f"error: {driver}: check({m['name']!r}) names the hex constant {const!r}, "
                     "which this reader cannot find")
        is384 = int(m["is384"])
        message = c_message(expr, filled, driver, m["name"])
        n = c_length(declared, filled, driver, m["name"])
        if len(message) != n:
            sys.exit(f"error: {driver}: check({m['name']!r}) declares {n} bytes, the source "
                     f"gives {len(message)}")
        want = hex_of(hexes[const], f"check({m['name']!r})", 48 if is384 else 64, driver)
        rows.append((m["name"], is384, message, want))
    if not rows:
        sys.exit(f"error: {driver}: no check(...) row matched; this row parser does not fit the driver")
    return rows


def hex_constants(text: str) -> dict[str, str]:
    """Each `static const char *NAME = "aa" "bb";` (or `#define NAME ...`), as the literals
    still written side by side. `hex_of` is what turns them into bytes."""
    out: dict[str, str] = {}
    for m in HEX_CONST_RE.finditer(text):
        out[m["def"] or m["var"]] = m["parts"]
    return out


def cc_sha512(messages: list[bytes], digest_len: int) -> list[bytes]:
    """The read-only C implementation's digest of each message, at that width."""
    _, _, call = SHA512_WIDTHS[digest_len]
    return cc_digests(messages, impl="ntx_sha512.c", header="ntx_sha512.h",
                      call=call, digest_len=digest_len)


def sha512_cases(repo: Path) -> list[Vector]:
    """The SHA-512 and SHA-384 corpus, both widths of every message, digests filled in."""
    driver = repo / "test" / "t_sha512_kat.c"
    if not driver.is_file():
        sys.exit(f"error: missing {driver}")

    cases: list[Vector] = []
    seen: set[tuple[int, bytes]] = set()

    def add(name: str, msg: bytes, outlen: int, origin: str, recorded: bytes | None = None) -> None:
        if (outlen, msg) in seen:
            return
        seen.add((outlen, msg))
        cases.append(Vector(name=name, msg=msg, want=b"", origin=origin, outlen=outlen,
                            recorded=recorded))

    for name, is384, msg, want in sha512_driver_cases(driver):
        outlen = 48 if is384 else 64
        add(f"{'sha384' if is384 else 'sha512'}-{name}", msg, outlen, str(driver.relative_to(repo)),
            recorded=want)

    # the sha1 corpus's messages too, so both crates see the same bytes as Tasks 3 and 4
    for f in sorted((repo / "test" / "vectors" / "sha1").glob("*.bin")):
        msg = f.read_bytes()
        for outlen, (label, _, _) in SHA512_WIDTHS.items():
            add(f"{label}-{f.stem}", msg, outlen, f"test/vectors/sha1/{f.name}")

    # Review Focus 5 of the plan: the padding and length-field edges at 128-byte block size
    for n in EDGE_LENGTHS_SHA512:
        msg_label, msg = edge_message(n)
        for outlen, (label, _, _) in SHA512_WIDTHS.items():
            add(f"{label}-{msg_label}", msg, outlen, f"generated: {msg_label}")

    derived: dict[tuple[int, bytes], bytes] = {}
    for outlen in SHA512_WIDTHS:
        group = [c.msg for c in cases if c.outlen == outlen]
        if group:
            for msg, got in zip(group, cc_sha512(group, outlen)):
                derived[(outlen, msg)] = got
    cases = [replace(c, want=c.recorded if c.recorded is not None else derived[(c.outlen, c.msg)],
                     derived=derived[(c.outlen, c.msg)]) for c in cases]
    triple_agreement(cases)
    return cases


def extract_sha512(repo: Path) -> tuple[list[Block], list[str]]:
    cases = sha512_cases(repo)
    rendered = [(where_the_digest_came_from(c, "test/t_sha512_kat.c", "src/crypto/ntx_sha512.c"),
                 c.msg, c.want) for c in cases]
    return [kat_block(rendered)], [
        "test/t_sha512_kat.c",
        "test/vectors/sha1/*.bin",
        "src/crypto/ntx_sha512.c",
    ]


def check_sha512(repo: Path, rt: Path) -> int:
    """Re-derive every emitted case from src/crypto/ntx_sha512.c and re-pair it.

    Each width goes back through its own oneshot (`ntx_sha512_oneshot` for 64,
    `ntx_sha384_oneshot` for 48), which is also what keeps a 48-byte vector from ever
    being checked against a SHA-512 digest.
    """
    if not rt.is_file():
        sys.exit(f"error: {rt} missing — run without --check first")
    pairs = parse_rt_kats(rt.read_text(encoding="utf-8"))
    fails = 0
    for digest_len in SHA512_WIDTHS:
        group = [(m, w) for m, w in pairs if len(w) == digest_len]
        if not group:
            fails += 1
            print(f"FAIL no {digest_len}-byte digest in {rt.name}")
            continue
        for (msg, want), got in zip(group, cc_sha512([m for m, _ in group], digest_len)):
            if got != want:
                fails += 1
                print(f"FAIL len={len(msg)} want={want.hex()} got={got.hex()}")
            else:
                print(f"ok   len={len(msg)} {got.hex()}")

    # the file is what the extractor writes, entry for entry and in its order
    cases = sha512_cases(repo)
    emitted = [(c.msg, c.want) for c in cases]
    if emitted != pairs:
        fails += 1
        first = next((i for i, (a, b) in enumerate(zip(emitted, pairs)) if a != b), 0)
        print(f"FAIL {rt.name} has {len(pairs)} entries, regenerating gives {len(cases)}; "
              f"the first difference is at position {first}")

    # every driver row is in the file with the digest the driver records for it
    by_key = {(len(w), m): w for m, w in pairs}
    for name, is384, msg, want in sha512_driver_cases(repo / "test" / "t_sha512_kat.c"):
        key = (48 if is384 else 64, msg)
        if key not in by_key:
            fails += 1
            print(f"FAIL {name} (sha{'384' if is384 else '512'}): t_sha512_kat.c's message is "
                  f"not in {rt.name}")
        elif by_key[key] != want:
            fails += 1
            print(f"FAIL {name} (sha{'384' if is384 else '512'}): digest != the driver's "
                  f"({by_key[key].hex()} vs {want.hex()})")

    # Review Focus 5: the edges are really in the file, for both widths
    for digest_len in SHA512_WIDTHS:
        lengths = {len(m) for m, w in pairs if len(w) == digest_len}
        for n in EDGE_LENGTHS_SHA512:
            if n not in lengths:
                fails += 1
                print(f"FAIL no {digest_len}-byte message of length {n} (Review Focus 5)")

    print(f"{len(pairs)} cases, {fails} failure(s)")
    return 1 if fails else 0


# --- sha3 --------------------------------------------------------------------

# One case is a sponge call and the `eq` that checks what it wrote: the call names the
# message, the `eq` names the digest. The 512-bit and SHAKE128 forms are read so the counts
# stay honest, and then reported as cases ntx_sha3 has no counterpart for. A message is a
# string literal (the driver writes `ntx_sha3_256("", 0, out)`) or a buffer it filled.
SHA3_CALL_RE = re.compile(
    r"""\bntx_sha3_(?P<width>256|384|512)\(\s*
        (?P<expr>(?:\(const\s+void\s*\*\)\s*)?"[^"]*"|[A-Za-z_]\w*)\s*,\s*
        (?P<n>[A-Za-z_]\w*|\d+)\s*,\s*out\s*\)""",
    re.VERBOSE,
)
SHA3_SHAKE_RE = re.compile(
    r"""\bntx_shake(?P<width>128|256)_oneshot\(\s*
        (?P<expr>(?:\(const\s+void\s*\*\)\s*)?"[^"]*"|[A-Za-z_]\w*)\s*,\s*
        (?P<n>[A-Za-z_]\w*|\d+)\s*,\s*out\s*,\s*(?P<outlen>\d+)\s*\)""",
    re.VERBOSE,
)
SHA3_EQ_RE = re.compile(
    r"""\beq\(\s*"(?P<name>[^"]*)"\s*,\s*out\s*,\s*(?P<parts>(?:"[^"]*"\s*)+)\s*,\s*(?P<n>\d+)\s*\)""",
    re.VERBOSE,
)


def sha3_driver_cases(driver: Path) -> tuple[list[tuple[str, bytes, int, bytes]], list[str]]:
    """The (name, message, output length, digest) cases t_sha3_kat.c records, in driver order,
    plus the names of the cases it records that ntx_sha3 does not implement.

    Each `eq` belongs to the last sponge call before it, and each call is used once: a call
    without its `eq`, or an `eq` without its call, means this row parser does not fit the
    driver and the tool says so instead of emitting a half-read family.
    """
    text = driver.read_text(errors="replace")
    filled = driver_buffers(text)
    calls: list[tuple[int, int, str, str, str, int | None]] = []
    for m in SHA3_CALL_RE.finditer(text):
        calls.append((m.start(), m.end(), f"sha3-{m['width']}", m["expr"], m["n"], None))
    for m in SHA3_SHAKE_RE.finditer(text):
        calls.append((m.start(), m.end(), f"shake{m['width']}", m["expr"], m["n"], int(m["outlen"])))
    calls.sort()
    eqs = list(SHA3_EQ_RE.finditer(text))
    if not calls or not eqs:
        sys.exit(f"error: {driver}: no sponge-call/eq pair matched; this parser does not fit the driver")
    if len(calls) != len(eqs):
        sys.exit(f"error: {driver}: {len(calls)} sponge calls but {len(eqs)} eq(...) digests — "
                 "every call must be followed by exactly one eq")

    taken: set[int] = set()
    rows: list[tuple[str, bytes, int, bytes]] = []
    skipped: list[str] = []
    for e in eqs:
        before = [c for c in calls if c[1] <= e.start() and c[0] not in taken]
        if not before:
            sys.exit(f"error: {driver}: eq({e['name']!r}) has no sponge call before it")
        call = before[-1]
        taken.add(call[0])
        _, _, kind, expr, n_expr, outlen = call
        declared = outlen if outlen is not None else int(e["n"])
        if outlen is not None and outlen != int(e["n"]):
            sys.exit(f"error: {driver}: eq({e['name']!r}) checks {e['n']} bytes but the call "
                     f"squeezed {outlen}")
        want = hex_of(e["parts"], f"eq({e['name']!r})", declared, driver)
        msg = c_message(expr, filled, driver, e["name"])
        n = c_length(n_expr, filled, driver, e["name"])
        if len(msg) != n:
            sys.exit(f"error: {driver}: {e['name']!r} absorbs {n} bytes, the source gives "
                     f"{len(msg)}")
        if kind in ("sha3-512", "shake128"):
            skipped.append(f"{e['name']} ({kind})")
            continue
        rows.append((e["name"], msg, declared, want))
    if len(taken) != len(calls):
        unclaimed = [c[2] for c in calls if c[0] not in taken]
        sys.exit(f"error: {driver}: these sponge calls have no eq of their own: "
                 f"{', '.join(unclaimed)}")
    return rows, skipped


def cc_sha3(messages: list[bytes], outlen: int) -> list[bytes]:
    """The C implementation's output for each message, at that output length.

    SHA3-256 and SHA3-384 have one fixed width each. SHAKE256's length is an argument, which
    DRIVER_C's three-argument call shape has no place for, so each squeezed length gets its
    own compile through the `sha256_probe` shim this file writes around
    `ntx_shake256_oneshot(d, n, out, PROBE)` -- the probe length is the digest length, which
    is also what makes `--check` reject a SHAKE256 vector of the wrong size.
    """
    entry = SHA3_WIDTHS.get(outlen)
    if entry is None or entry[2] == "sha256_probe":
        # any squeezed length: the probe of exactly that length, so a SHAKE256 vector of the
        # wrong size cannot pass by being compared against a differently-sized squeeze
        return cc_digests(messages, impl="ntx_sha3.c", header="ntx_sha3.h",
                          call="sha256_probe", digest_len=outlen, probe=outlen)
    return cc_digests(messages, impl="ntx_sha3.c", header="ntx_sha3.h",
                      call=entry[2], digest_len=outlen)


def sha3_cases(repo: Path) -> tuple[list[Vector], list[str]]:
    """The SHA3-256 / SHA3-384 / SHAKE256 corpus, digests filled in, plus what was skipped."""
    driver = repo / "test" / "t_sha3_kat.c"
    if not driver.is_file():
        sys.exit(f"error: missing {driver}")
    rows, skipped = sha3_driver_cases(driver)

    cases: list[Vector] = []
    seen: set[tuple[int, bytes]] = set()

    def add(name: str, msg: bytes, outlen: int, origin: str,
            recorded: bytes | None = None) -> None:
        if (outlen, msg) in seen:
            return
        seen.add((outlen, msg))
        cases.append(Vector(name=name, msg=msg, want=b"", origin=origin, outlen=outlen,
                            recorded=recorded))

    for name, msg, outlen, want in rows:
        add(name, msg, outlen, str(driver.relative_to(repo)), recorded=want)

    for f in sorted((repo / "test" / "vectors" / "sha1").glob("*.bin")):
        msg = f.read_bytes()
        add(f"sha3-256-{f.stem}", msg, 32, f"test/vectors/sha1/{f.name}")

    # the absorb-loop boundaries: rate-1, rate and rate+1 per width, so the domain byte is
    # seen sharing the last byte of a full block (136 for SHA3-256 and SHAKE256, 104 for 384)
    for label, rate in RATE_BOUNDARIES.items():
        for n in (rate - 1, rate, rate + 1):
            add(f"{label}-rate{n}", ramp(n), SHA3_OUTLEN[label],
                f"generated: ramp({n}) ({label} rate boundary)")

    for n in EDGE_LENGTHS_SHA3:
        msg_label, msg = edge_message(n)
        for label, outlen in (("sha3-256", 32), ("sha3-384", 48), ("shake256", 64)):
            add(f"{label}-{msg_label}", msg, outlen, f"generated: {msg_label}")

    # The squeeze's whole-block boundary: `outlen > rate` makes it pull more than one block, and
    # no fixed-width digest can (32 and 48 are both under every rate here). 136 bytes is exactly
    # one pull at SHAKE256's rate, 137 needs a second, and a second pull of a long message is
    # what the `pulled` invariant in proofs/Invariants.antt is about.
    for outlen, msg_label, msg in (
        (136, "abc", b"abc"),
        (137, "abc", b"abc"),
        (137, "rate135", ramp(135)),
        (1_000, "ramp1000", ramp(1_000)),
    ):
        add(f"shake256-out{outlen}-{msg_label}", msg, outlen,
            f"generated: {msg_label} ({outlen}-byte squeeze)")

    derived: dict[tuple[int, bytes], bytes] = {}
    for outlen in sorted({c.outlen for c in cases}):
        group = [c.msg for c in cases if c.outlen == outlen]
        for msg, got in zip(group, cc_sha3(group, outlen)):
            derived[(outlen, msg)] = got
    cases = [replace(c, want=c.recorded if c.recorded is not None else derived[(c.outlen, c.msg)],
                     derived=derived[(c.outlen, c.msg)]) for c in cases]
    triple_agreement(cases)
    return cases, skipped


def where_the_digest_came_from(c: Vector, recorded_by: str, impl: str) -> str:
    """The comment on one vector: where its message came from, and which file said the digest
    -- the driver's own constant when it had one, the C implementation when it did not."""
    return f"{c.name} <- {c.origin} (digest from {recorded_by if c.recorded is not None else impl})"

def sha3_partition(cases: list[Vector]) -> tuple[list[Vector], list[Vector]]:
    """(fixed-width, squeezed) — the two blocks sha3.rt is written as, each in case order.

    check_sha3 reads the file back in this same order, so what the extractor writes and what
    the checker expects cannot drift apart."""
    fixed = [c for c in cases if not c.name.startswith("shake")]
    squeezed = [c for c in cases if c.name.startswith("shake")]
    return fixed, squeezed

def extract_sha3(repo: Path) -> tuple[list[Block], list[str], list[str]]:
    cases, skipped = sha3_cases(repo)
    fixed, squeezed = sha3_partition(cases)
    blocks = [kat_block([(where_the_digest_came_from(c, "test/t_sha3_kat.c", "src/crypto/ntx_sha3.c"),
                          c.msg, c.want) for c in fixed])]
    if squeezed:
        blocks.append(shake_block([(where_the_digest_came_from(c, "test/t_sha3_kat.c",
                                                              "src/crypto/ntx_sha3.c"),
                                    c.msg, c.want) for c in squeezed]))
    notes = []
    if skipped:
        notes.append("not emitted: " + ", ".join(skipped)
                     + " — ntx_sha3 implements SHA3-256, SHA3-384 and SHAKE256 only")
    return blocks, [
        "test/t_sha3_kat.c",
        "test/vectors/sha1/*.bin",
        "src/crypto/ntx_sha3.c",
    ], notes


def check_sha3(repo: Path, rt: Path) -> int:
    """Re-derive every emitted case from src/crypto/ntx_sha3.c and re-pair it.

    A fixed-width digest goes back through its own oneshot -- only a 32-byte vector is ever
    compared to `ntx_sha3_256`, only a 48-byte one to `ntx_sha3_384` -- and a squeezed one
    through the SHAKE256 probe of exactly its length.
    """
    if not rt.is_file():
        sys.exit(f"error: {rt} missing — run without --check first")
    text = rt.read_text(encoding="utf-8")
    shake_pairs = parse_rt_kats(text, SHAKE_ENTRY_RE) if "ShakeKat" in text else []
    pairs = parse_rt_kats(text) + shake_pairs
    fails = 0
    for outlen in sorted({len(w) for _, w in pairs}):
        group = [(m, w) for m, w in pairs if len(w) == outlen]
        for (msg, want), got in zip(group, cc_sha3([m for m, _ in group], outlen)):
            if got != want:
                fails += 1
                print(f"FAIL out={outlen} len={len(msg)} want={want.hex()} got={got.hex()}")
            else:
                print(f"ok   out={outlen} len={len(msg)} {got.hex()}")

    cases, _ = sha3_cases(repo)
    fixed, squeezed = sha3_partition(cases)
    emitted = [(c.msg, c.want) for c in fixed + squeezed]
    if emitted != pairs:
        fails += 1
        first = next((i for i, (a, b) in enumerate(zip(emitted, pairs)) if a != b), 0)
        print(f"FAIL {rt.name} has {len(pairs)} entries, regenerating gives {len(cases)}; "
              f"the first difference is at position {first}")

    by_key = {(len(w), m): w for m, w in pairs}
    for name, msg, outlen, want in sha3_driver_cases(repo / "test" / "t_sha3_kat.c")[0]:
        if by_key.get((outlen, msg)) != want:
            fails += 1
            print(f"FAIL {name}: the driver's digest is not in {rt.name} "
                  f"({by_key.get((outlen, msg))} vs {want.hex()})")

    for label, rate in RATE_BOUNDARIES.items():
        outlen = SHA3_OUTLEN[label]
        lengths = {len(m) for m, w in pairs if len(w) == outlen}
        for n in (rate - 1, rate, rate + 1):
            if n not in lengths:
                fails += 1
                print(f"FAIL no {label} message of length {n} (the {rate}-byte rate boundary)")
    for label, outlen in (("sha3-256", 32), ("sha3-384", 48)):
        lengths = {len(m) for m, w in pairs if len(w) == outlen}
        for n in EDGE_LENGTHS_SHA3:
            if n not in lengths:
                fails += 1
                print(f"FAIL no {label} message of length {n} (Review Focus 5)")

    # The squeeze's own edges. `outlen` is an argument and not a type, so deleting the long
    # cases from sha3.rt changes nothing the loops above can see -- every remaining vector still
    # re-derives. Their presence is what keeps `pulled` and the second pull tested at all.
    squeezed_outlens = {len(w) for _, w in shake_pairs}
    for outlen in SHAKE_OUTLENS:
        if outlen not in squeezed_outlens:
            fails += 1
            print(f"FAIL no SHAKE256 output of {outlen} bytes (the squeeze's second pull)")

    print(f"{len(pairs)} cases, {fails} failure(s)")
    return 1 if fails else 0


FAMILIES: dict[str, Callable[[Path], Any]] = {
    "sha1": extract_sha1,
    "sha256": extract_sha256,
    "sha512": extract_sha512,
    "sha3": extract_sha3,
    # Tasks 6-14 add: hmac, hkdf, bencode, magnet,
    # torrent, bep52, ... — one function + one entry here, see EXTENSION POINT.
}


# --- --check ----------------------------------------------------------------

KAT_ENTRY_RE = re.compile(
    r"(?<!\w)Kat\s*\{\s*msg:\s*&\[(?P<msg>[^\]]*)\]\s*,\s*want:\s*&\[(?P<want>[^\]]*)\]\s*,?\s*\}",
    re.S,
)
HEX_BYTE_RE = re.compile(r"0x([0-9a-fA-F]{2})u8")


# The same record under the squeezed name; see SHAKE_STRUCT.
SHAKE_ENTRY_RE = re.compile(
    r"ShakeKat\s*\{\s*msg:\s*&\[(?P<msg>[^\]]*)\]\s*,\s*want:\s*&\[(?P<want>[^\]]*)\]\s*,?\s*\}",
    re.S,
)

def rt_bytes(body: str) -> bytes:
    """The inside of one `&[ ... ]`, in either of `byte_literal`'s two forms."""
    repeat = REPEAT_RE.match(body)
    if repeat:
        return bytes([int(repeat.group(1), 16)]) * int(repeat.group(2))
    return bytes(int(h, 16) for h in HEX_BYTE_RE.findall(body))

def parse_rt_kats(text: str, entry_re: re.Pattern[str] = KAT_ENTRY_RE) -> list[tuple[bytes, bytes]]:
    out = [(rt_bytes(m.group("msg")), rt_bytes(m.group("want"))) for m in entry_re.finditer(text)]
    if not out:
        sys.exit(f"error: no {entry_re.pattern[:8]}... entries in generated file")
    return out


def check_sha1(repo: Path, rt: Path) -> int:
    if not rt.is_file():
        sys.exit(f"error: {rt} missing — run without --check first")
    pairs = parse_rt_kats(rt.read_text(encoding="utf-8"))
    msgs = [m for m, _ in pairs]
    derived = cc_digests(msgs, impl="ntx_sha1.c", header="ntx_sha1.h",
                       call="ntx_sha1", digest_len=20)

    fails = 0
    for (msg, want), got in zip(pairs, derived):
        if got != want:
            fails += 1
            print(f"FAIL len={len(msg)} want={want.hex()} got={got.hex()}")
        else:
            print(f"ok   len={len(msg)} {got.hex()}")

    # pairing: every fixture is present and agrees with t_sha1.c's oracle
    table = {
        Path(p).name: d
        for p, _, d in parse_case_table(
            (repo / "test" / "t_sha1.c").read_text(encoding="utf-8"), 20
        )
    }
    by_msg = {m: w for m, w in pairs}
    for f in sorted((repo / "test" / "vectors" / "sha1").glob("*.bin")):
        data = f.read_bytes()
        if data not in by_msg:
            fails += 1
            print(f"FAIL {f.name}: fixture not in {rt.name}")
        elif f.name in table and by_msg[data] != table[f.name]:
            fails += 1
            print(f"FAIL {f.name}: digest != test/t_sha1.c ({by_msg[data].hex()} vs {table[f.name].hex()})")

    # Review Focus 5: the padding and length-field edges are really in the file. Without
    # this an edge case can disappear from sha1.rt and every check above still passes.
    lengths = {len(m) for m, _ in pairs}
    for n in EDGE_LENGTHS:
        if n not in lengths:
            fails += 1
            print(f"FAIL no message of length {n} (Review Focus 5)")

    print(f"{len(pairs)} cases, {fails} failure(s)")
    return 1 if fails else 0


CHECKS: dict[str, Callable[[Path, Path], int]] = {
    "sha1": check_sha1,
    "sha256": check_sha256,
    "sha512": check_sha512,
    "sha3": check_sha3,
}


# --- main -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Extract C KAT vectors into Rattle source.")
    ap.add_argument("family", choices=sorted(FAMILIES))
    ap.add_argument("--check", action="store_true",
                    help="re-derive every digest with the C implementation and fail on mismatch")
    args = ap.parse_args(argv)

    outdir = REPO_ROOT / "rattle" / "testdata"
    rt = outdir / f"{args.family}.rt"
    if args.check:
        if args.family not in CHECKS:
            sys.exit(f"error: family '{args.family}' has no --check driver yet")
        return CHECKS[args.family](REPO_ROOT, rt)

    produced = FAMILIES[args.family](REPO_ROOT)
    blocks, sources, notes = produced[0], produced[1], (produced[2] if len(produced) > 2 else [])
    outdir.mkdir(parents=True, exist_ok=True)
    rt.write_text(emit(args.family, blocks, sources, notes), encoding="utf-8")
    total = sum(len(b.items) for b in blocks)
    print(f"wrote {rt.relative_to(REPO_ROOT)} ({total} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
