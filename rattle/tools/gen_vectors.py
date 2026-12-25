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
import hmac as _py_hmac
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace, replace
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

# An HMAC vector carries a key next to the message, so it cannot be a `Kat`: a test that mixed
# the two by position would be checking an all-zero key without saying so.
HMAC_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct HmacKat { pub key: &'static [u8], pub msg: &'static [u8], "
    "pub want: &'static [u8] }"
)

# HKDF-Expand with the PRK handed to it directly, which is the shape
# test/vectors/mac/vectors.txt records (`hkdf prk info L okm`). `okm`'s length *is* the `len`
# argument, so a row cannot ask for one length and record another.
EXPAND_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct ExpandKat { pub prk: &'static [u8], pub info: &'static [u8], "
    "pub okm: &'static [u8] }"
)

# HKDF-Extract on its own (RFC 5869 sec. 2.2), so a wrong salt, a wrong ikm and a wrong
# expansion are three distinguishable failures rather than one wrong okm.
EXTRACT_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct ExtractKat { pub salt: &'static [u8], pub ikm: &'static [u8], "
    "pub prk: &'static [u8] }"
)

# One length `expand` has to refuse. Deliberately no `okm` field: a refused call has no output,
# and a field to fill is a field a bad vector could fill wrongly.
REJECT_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct Reject { pub prk: &'static [u8], pub info: &'static [u8], pub len: usize }"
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
    # One declaration per struct: the two widths of a family are the same record type, and a
    # module has one thing under one name.
    declared: set[str] = set()
    for blk in blocks:
        if blk.struct_decl in declared:
            continue
        declared.add(blk.struct_decl)
        out.append(blk.struct_decl)
        out.append("")
    for blk in blocks:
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

def _cc_run(src_text: str, impls: list[str], stdin_lines: list[str],
            root: Path | None = None) -> list[str]:
    """Compile `src_text` together with the named src/crypto translation units, feed it
    `stdin_lines` and return every stdout line, blank ones included. Scratch dir lives under
    rattle/ and is named .fex-* so git ignores it. `src/` is only ever read. `root` names the
    directory the units and their headers live in, for the families whose C is not in
    src/crypto (bencode's is in src/proto)."""
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        sys.exit("error: no C compiler found for --check")
    crypto = root if root is not None else REPO_ROOT / "src" / "crypto"
    scratch = Path(tempfile.mkdtemp(prefix=".fex-kat-", dir=REPO_ROOT / "rattle"))
    try:
        src = scratch / "driver.c"
        src.write_text(src_text, encoding="utf-8")
        exe = scratch / "driver"
        cmd = [
            cc, "-O1", "-std=gnu11", "-I", str(crypto),
            str(src), *(str(crypto / impl) for impl in impls), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.exit(f"error: driver compile failed:\n{proc.stdout}{proc.stderr}")
        stdin = "".join(ln + "\n" for ln in stdin_lines)
        run = subprocess.run([str(exe)], input=stdin, capture_output=True, text=True)
        if run.returncode != 0:
            sys.exit(f"error: driver failed: {run.stderr}")
        return run.stdout.splitlines()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def cc_digests(messages: list[bytes], *, impl: str, header: str, call: str, digest_len: int,
               probe: int | None = None, probe_text: str | None = None) -> list[bytes]:
    """Compile the read-only C implementation into a throwaway driver and hash
    every message with it. `impl`/`header` are paths under src/crypto. `probe` is the
    squeezed length for a variable-output digest, and must equal `digest_len`.
    `probe_text` replaces PROBE_SHIM with caller-written C (the HMAC and HKDF probes,
    which have to bake a key into the driver and so need their own argument shape)."""
    if probe is not None and probe != digest_len:
        sys.exit(f"error: probe {probe} must equal digest_len {digest_len}")
    shim = probe_text if probe_text is not None else (
        PROBE_SHIM % {"call": call, "outlen": probe} if probe else "")
    src_text = DRIVER_C % {
        "header": header, "call": call, "digest_len": digest_len, "probe": shim,
    }
    lines = _cc_run(src_text, [impl], [m.hex() for m in messages])
    lines = [ln for ln in lines if ln.strip()]
    if len(lines) != len(messages):
        sys.exit(f"error: driver returned {len(lines)} digests for {len(messages)} messages")
    return [bytes.fromhex(ln.strip()) for ln in lines]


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


# --- hmac and hkdf ------------------------------------------------------------
#
# What the C tree actually has: HMAC-SHA-256 (src/crypto/ntx_hmac.c), HMAC-SHA-384 (the same
# file, gated on NTX_WITH_SHA384), HKDF-SHA256 and HKDF-SHA384 (src/crypto/ntx_hkdf.c). It has
# no HMAC-SHA-512 and no HKDF-SHA512 -- ntx_hmac.c's second width is SHA-384, and
# test/t_hkdf384.c's HKDF384_* macros are 48-byte values. The 64-byte width these two files
# emit therefore has no C function that can be asked for it, and writing
# `ntx_hmac_sha512(...)` into a probe would be asking this tool to grade its own arithmetic.
# So every case carries at least three oracles, each named for what it is:
#
#   c        the compiled C. Width 32 links src/crypto's own ntx_hmac_sha256,
#            ntx_hkdf_extract and ntx_hkdf_expand. Width 64 runs RFC 2104 sec. 2 -- and
#            RFC 5869 sec. 2.3's T(i) chain -- from the throwaway driver over
#            ntx_sha512_oneshot: the pads, the xor and the concatenations are this tool's,
#            the compressions are the C tree's.
#   stdlib   CPython's `hmac` module over hashlib, an HMAC implementation of its own rather
#            than a second reading of the construction above.
#   openssl  the `openssl` CLI (`mac -digest ... HMAC`, `kdf ... HKDF`), another project
#            entirely. `openssl kdf` only does extract-then-expand together, so an
#            expand-only row reaches it through KdfVector.pair, a (salt, ikm) whose Extract
#            is that row's prk.
#   driver   the hex test/t_hmac_sha256.c, test/vectors/hkdf/*.expected or
#            test/vectors/mac/vectors.txt itself records, where one does.
#
# `agree` is the gate: fewer than three opinions, or any two that differ, stops the tool with
# every one of them printed. A disagreement is a bug in an oracle, never a vector to bend.

HMAC_HASH = {32: hashlib.sha256, 64: hashlib.sha512}
HMAC_NAME = {32: "sha256", 64: "sha512"}
EXPAND_BLOCKS = 255             # RFC 5869 sec. 2.3's input constraint on L: (<= 255*HashLen)
# The two PRK lengths `expand` has to refuse besides `L`: one octet under and one over HashLen,
# each with an otherwise valid `len`. `prk` reaches Rattle as a slice, so nothing in a type or a
# row count would notice these being deleted, which is why `check_hkdf` looks for them by length.
# They are the corpus's only contract-sourced rows: `ntx_hkdf_expand` takes `const uint8_t
# prk[32]` (src/crypto/ntx_hkdf.h:17) and reads all 32 of it (src/crypto/ntx_hkdf.c:24), so the
# C has no answer for a 31- or 33-byte key -- an over-read, not a refusal -- and CPython's hmac
# keys itself with one happily. What makes them true is ntx_hkdf's spec clause, quoted at the
# rows themselves, and the `#[test]` that asserts `None` for every row of the const.
WRONG_PRK_DELTAS = (-1, 1)


@dataclass(frozen=True)
class MacVector:
    """One HMAC case. `want` is the MAC; `oracles` is what each implementation said, and a
    name missing from it means that oracle has no opinion, never that it agreed."""

    width: int  # 32 or 64: the underlying hash's output length
    key: bytes
    msg: bytes
    want: bytes
    name: str
    origin: str
    oracles: dict[str, bytes]


@dataclass(frozen=True)
class KdfVector:
    """One HKDF case; `kind` picks the contract it exercises and which fields mean what.

      extract -- key = salt, msg = ikm, want = the PRK       (RFC 5869 sec. 2.2)
      expand  -- key = prk, info, want = the okm             (RFC 5869 sec. 2.3)
      hkdf    -- key = salt, msg = ikm, info, want = the okm (sec. 2.2, then sec. 2.3)
      reject  -- key = prk, info, length: a call `expand` must refuse, so no want

    `pair`, on an expand row, is a (salt, ikm) whose Extract is `key`: it exists so that row
    can be handed to `openssl kdf`, which has no expand-only mode."""

    kind: str
    width: int
    key: bytes
    msg: bytes
    info: bytes
    want: bytes
    name: str
    origin: str
    oracles: dict[str, bytes]
    pair: tuple[bytes, bytes] | None = None
    length: int = 0
    recorded: bytes = b""


def agree(case: MacVector | KdfVector) -> None:
    """Every oracle that spoke must say the emitted bytes, and at least three must have spoken.

    The three-oracle floor is what keeps the 64-byte width honest: with no HMAC-SHA-512 in the
    C tree, a case checked only against this tool's own RFC 2104 construction would be graded
    by the code that produced it."""
    said = sorted(case.oracles.items())
    if len(said) < 3:
        sys.exit(f"error: {case.origin}: {case.name}: only {len(said)} oracles spoke "
                 f"({', '.join(who for who, _ in said) or 'none'}); refusing to emit a vector "
                 f"fewer than three implementations agree on")
    bad = [(who, got) for who, got in said if got != case.want]
    if bad:
        detail = "; ".join(f"{who} says {got.hex()}" for who, got in bad)
        sys.exit(f"error: {case.origin}: {case.name}: no triple agreement -- emitting "
                 f"{case.want.hex()} while {detail}")
    if isinstance(case, MacVector) or case.kind == "extract":
        if len(case.want) != case.width:
            sys.exit(f"error: {case.origin}: {case.name}: {len(case.want)} bytes for a "
                     f"{case.width}-byte HMAC-{HMAC_NAME[case.width]} output")
    elif not 1 <= len(case.want) <= EXPAND_BLOCKS * case.width:
        sys.exit(f"error: {case.origin}: {case.name}: {len(case.want)} output bytes is outside "
                 f"1..{EXPAND_BLOCKS * case.width} for HashLen = {case.width}")


def _c_bytes(data: bytes) -> str:
    """`data` as a C braced initialiser; `0` for the empty one, which C has no spelling for."""
    return ", ".join(f"0x{b:02x}" for b in data) or "0"


# ntx_hmac_sha256 takes (key, klen, msg, n, out) while DRIVER_C's probe call passes one
# message, so the key is baked into the probe: one compile per distinct key, one process per
# key for all of its messages. `ntx_hkdf_extract` has the same shape with the salt in the
# key's place, which is RFC 5869 sec. 2.2 saying so.
HMAC_PROBE_256 = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* RFC 2104 sec. 2 as src/crypto/ntx_hmac.c implements it, under a baked-in key. */
static void %(call)s(const uint8_t *msg, size_t n, uint8_t *out) {
  static const uint8_t key[%(klen)d + 1] = { %(key)s };
  %(fn)s(key, %(klen)d, msg, n, out);
}
"""

# src/crypto has no HMAC-SHA-512, so this probe *is* RFC 2104 sec. 2: the pads, the xor and
# the two concatenations are written here, and both compressions are ntx_sha512_oneshot. The
# long-key branch (klen > B, hash the key first) is in here on purpose: it is the half of the
# contract the 127/128/129-byte key cases exist to exercise, and a probe that got it wrong
# would disagree with `stdlib` and `openssl`.
HMAC_PROBE_512 = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* RFC 2104 sec. 2, written here because src/crypto has no HMAC-SHA-512. Both compressions
 * are ntx_sha512_oneshot from src/crypto/ntx_sha512.c. */
static void %(call)s(const uint8_t *msg, size_t n, uint8_t *out) {
  static const uint8_t key[%(klen)d + 1] = { %(key)s };
  uint8_t kb[128], pad[128], inner[64], *buf;
  size_t i, kl = %(klen)d;
  if (kl > 128) { ntx_sha512_oneshot(key, kl, kb); kl = 64; } else { memcpy(kb, key, kl); }
  memset(kb + kl, 0, 128 - kl);
  for (i = 0; i < 128; i++) pad[i] = (uint8_t)(kb[i] ^ 0x36);
  buf = (uint8_t *)malloc(192 + n);
  if (!buf) { fprintf(stderr, "oom\n"); exit(4); }
  memcpy(buf, pad, 128); memcpy(buf + 128, msg, n);
  ntx_sha512_oneshot(buf, 128 + n, inner);
  for (i = 0; i < 128; i++) pad[i] = (uint8_t)(kb[i] ^ 0x5c);
  memcpy(buf, pad, 128); memcpy(buf + 128, inner, 64);
  ntx_sha512_oneshot(buf, 192, out);
  free(buf);
}
"""


def cc_hmac(key: bytes, msgs: list[bytes], width: int, extract: bool = False) -> list[bytes]:
    """The compiled C's MAC for each message under one key.

    Width 32 is the C tree's own code: `ntx_hmac_sha256`, or `ntx_hkdf_extract` when `extract`
    asks for the function the HKDF contract is actually about. Width 64 is HMAC_PROBE_512's
    reading of RFC 2104 sec. 2 over the C tree's SHA-512, which is also all that `extract` can
    be at that width -- src/crypto has no SHA-512-width HKDF either."""
    if not msgs:
        return []
    if width == 32:
        # Whatever the probe does not #include has to be the translation unit cc_digests
        # compiles alongside, or the link sees the symbol twice.
        fn = "ntx_hkdf_extract" if extract else "ntx_hmac_sha256"
        probe = '#include "ntx_sha256.c"\n' + ('#include "ntx_hmac.c"\n' if extract else "")
        return cc_digests(
            msgs,
            impl="ntx_hkdf.c" if extract else "ntx_hmac.c",
            header="ntx_hkdf.h" if extract else "ntx_hmac.h",
            call="kat_hmac", digest_len=32,
            probe_text=probe + HMAC_PROBE_256 % {"call": "kat_hmac", "fn": fn,
                                                 "klen": len(key), "key": _c_bytes(key)})
    return cc_digests(
        msgs, impl="ntx_sha512.c", header="ntx_sha512.h", call="kat_hmac", digest_len=64,
        probe_text=HMAC_PROBE_512 % {"call": "kat_hmac", "klen": len(key),
                                     "key": _c_bytes(key)})


def cc_batch_hmac(width: int, pairs: list[tuple[bytes, bytes]],
                  extract: bool = False) -> dict[tuple[bytes, bytes], bytes]:
    """{(key, msg): mac} for every pair, one compile per distinct key."""
    groups: dict[bytes, list[bytes]] = {}
    for key, msg in pairs:
        groups.setdefault(key, []).append(msg)
    out: dict[tuple[bytes, bytes], bytes] = {}
    for key, msgs in groups.items():
        uniq = list(dict.fromkeys(msgs))
        for msg, mac in zip(uniq, cc_hmac(key, uniq, width, extract)):
            out[(key, msg)] = mac
    return out


def py_hmac(key: bytes, msg: bytes, width: int) -> bytes:
    """CPython's own HMAC (Lib/hmac.py over hashlib), not a second reading of RFC 2104: an
    independent implementation is the whole point of a third oracle."""
    return _py_hmac.new(key, msg, HMAC_HASH[width]).digest()


def py_hkdf_expand(prk: bytes, info: bytes, length: int, width: int) -> bytes | None:
    """RFC 5869 sec. 2.3 spelled out: T(0) = [], T(i) = HMAC(prk, T(i-1) ++ info ++ u8(i)),
    okm = (T(1) ++ T(2) ++ ...) truncated to `length`.

    This is the second of the two loop implementations an expand row is checked against; the
    first is in the throwaway C driver. `None` is the refusal the Rattle contract makes too: a
    prk that is not HashLen bytes, or a length outside 1..255*HashLen."""
    if len(prk) != width or length < 1 or length > EXPAND_BLOCKS * width:
        return None
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = py_hmac(prk, t + info + bytes([i]), width)
        out += t
        i += 1
    return out[:length]


def _openssl(args: list[str], stdin: bytes = b"") -> bytes:
    exe = shutil.which("openssl")
    if not exe:
        sys.exit("error: no openssl on PATH, and it is one of the three oracles for a MAC")
    run = subprocess.run([exe, *args], input=stdin, capture_output=True)
    if run.returncode != 0:
        sys.exit(f"error: openssl {' '.join(args[:4])}...: "
                 f"{run.stderr.decode(errors='replace').strip()}")
    return run.stdout


def openssl_hmac(key: bytes, msg: bytes, width: int) -> bytes:
    """OpenSSL's HMAC (`openssl mac -digest ... HMAC`), a third implementation from a project
    that shares no code with the C tree or with CPython."""
    out = _openssl(["mac", "-digest", HMAC_NAME[width], "-macopt", "hexkey:" + key.hex(),
                    "HMAC"], msg)
    hexed = re.sub(rb"[^0-9a-fA-F]", b"", out.rsplit(b"=", 1)[-1]).decode()
    if len(hexed) != 2 * width:
        sys.exit(f"error: openssl HMAC said {out!r}, which is not {width} bytes")
    return bytes.fromhex(hexed)


def openssl_hkdf(salt: bytes, ikm: bytes, info: bytes, length: int, width: int) -> bytes:
    """OpenSSL's whole HKDF (`openssl kdf ... HKDF`). This OpenSSL has no expand-only mode --
    `-kdfopt mode:2` is refused by its hkdf.c -- which is why an expand-only row has to reach
    it as the (salt, ikm) whose Extract is that row's prk."""
    return _openssl(["kdf", "-keylen", str(length), "-kdfopt",
                     f"digest:{HMAC_NAME[width].upper()}", "-kdfopt", "hexkey:" + ikm.hex(),
                     "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", "hexinfo:" + info.hex(),
                     "-binary", "HKDF"])


# HKDF-Expand takes (prk, info, L) and answers with L bytes, neither of which DRIVER_C's
# fixed-width three-argument call can carry, so the expand rows get this driver instead --
# the same reason SHAKE256 has PROBE_SHIM. One prk baked in per compile; a row is
# `info_hex:L`, and an empty answer means the implementation refused it (RFC 5869 sec. 2.3's
# limit on L, spelled out at src/crypto/ntx_hkdf.c:20), which is how --check reads the C tree's
# own answer to the L refusals the Rattle contract has to match. The prk refusals are never put
# to this driver: see WRONG_PRK_DELTAS for why the C cannot be asked about them.
EXPAND_DRIVER_C = r"""
/* Written by gen_vectors.py into a throwaway file; src/ is read-only. */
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
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
    char *colon = strchr(line, ':');
    if (!colon) { fprintf(stderr, "bad row\n"); return 2; }
    *colon++ = 0;
    size_t L = (size_t)strtoul(colon, NULL, 10);
    size_t il = strlen(line) / 2;
    if (strlen(line) != 2 * il) { fprintf(stderr, "odd hex\n"); return 2; }
    uint8_t *info = (uint8_t *)malloc(il ? il : 1);
    uint8_t *okm = (uint8_t *)malloc(L ? L : 1);
    if (!info || !okm) { fprintf(stderr, "oom\n"); return 3; }
    for (size_t i = 0; i < il; i++) {
      int hi = hx(line[2 * i]), lo = hx(line[2 * i + 1]);
      if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex\n"); return 2; }
      info[i] = (uint8_t)((hi << 4) | lo);
    }
    if (%(expand)s) {
      for (size_t i = 0; i < L; i++) printf("%%02x", okm[i]);
    }
    putchar('\n');
    fflush(stdout);
    free(okm);
    free(info);
  }
  free(line);
  return 0;
}
"""

# Width 64 has no ntx_hkdf_expand_sha512 to call, so the T(i) chain is written here as well,
# on top of the same RFC 2104 construction the MAC probe uses. Refusing L = 0 and L over 255
# blocks is this driver's answer to those two refusals; py_hkdf_expand is the second opinion
# on them and the Rattle contract the third.
EXPAND_LOOP_512 = r"""
static int %(fn)s(const uint8_t *info, size_t il, size_t L, uint8_t *okm) {
  uint8_t t[64], *buf;
  size_t tlen = 0, done = 0;
  unsigned i;
  if (L == 0 || L > 255u * 64u) return 0;
  for (i = 1; done < L; i++) {
    buf = (uint8_t *)malloc(tlen + il + 1);
    if (!buf) { fprintf(stderr, "oom\n"); exit(4); }
    memcpy(buf, t, tlen);
    memcpy(buf + tlen, info, il);
    buf[tlen + il] = (uint8_t)i;
    kat_hmac(buf, tlen + il + 1, t);
    free(buf);
    tlen = 64;
    size_t n = L - done < 64 ? L - done : 64;
    memcpy(okm + done, t, n);
    done += n;
  }
  return 1;
}
"""


def cc_expand(prk: bytes, rows: list[tuple[bytes, int]], width: int) -> list[bytes | None]:
    """The compiled C's okm for each (info, L) under one prk; `None` where it refused.

    Width 32 calls src/crypto's own ntx_hkdf_expand -- the function test/t_mac_kat.c:67 calls,
    with the same `il ? info : NULL` argument shape it uses. Width 64 has nothing to call, so
    EXPAND_LOOP_512 runs the chain over HMAC_PROBE_512."""
    if not rows:
        return []
    stdin = [info.hex() + ":" + str(length) for info, length in rows]
    if width == 32:
        probe = ('#include "ntx_sha256.c"\n#include "ntx_hmac.c"\n'
                 f'static const uint8_t kat_prk[32] = {{ {_c_bytes(prk)} }};\n')
        expand = "(ntx_hkdf_expand(kat_prk, il ? info : NULL, il, L, okm) == 0)"
        impl, header = "ntx_hkdf.c", "ntx_hkdf.h"
    else:
        probe = (HMAC_PROBE_512 % {"call": "kat_hmac", "klen": len(prk), "key": _c_bytes(prk)}
                 + EXPAND_LOOP_512 % {"fn": "kat_expand"})
        expand = "kat_expand(info, il, L, okm)"
        impl, header = "ntx_sha512.c", "ntx_sha512.h"
    lines = _cc_run(EXPAND_DRIVER_C % {"header": header, "probe": probe, "expand": expand},
                    [impl], stdin)
    if len(lines) != len(rows):
        sys.exit(f"error: the expand driver answered {len(lines)} rows with {len(rows)}")
    out: list[bytes | None] = []
    for (info, length), line in zip(rows, lines):
        line = line.strip()
        if not line:
            out.append(None)
            continue
        if len(line) != 2 * length:
            sys.exit(f"error: the expand driver answered info={info.hex()} L={length} with "
                     f"{len(line) // 2} bytes")
        out.append(bytes.fromhex(line))
    return out


# --- the C tree's own HMAC and HKDF cases -------------------------------------

# test/t_hmac_sha256.c builds its keys and messages in loops rather than tables, so the rule
# in the loop is what the emitted case is built from; a fill rule neither of these reads stops
# the tool instead of falling back to bytes typed in by hand here.
FILL_CONST_RE = re.compile(
    r"for\s*\(\s*int\s+(?P<i>\w+)\s*=\s*0;\s*(?P=i)\s*<\s*(?P<n>\d+);\s*(?P=i)\+\+\s*\)\s*"
    r"(?P<buf>\w+)\s*\[\s*(?P=i)\s*\]\s*=\s*0x(?P<byte>[0-9a-fA-F]{1,2})\s*;")
FILL_MOD_RE = re.compile(
    r"for\s*\(\s*int\s+(?P<i>\w+)\s*=\s*0;\s*(?P=i)\s*<\s*(?P<n>\d+);\s*(?P=i)\+\+\s*\)\s*"
    r"(?P<buf>\w+)\s*\[\s*(?P=i)\s*\]\s*=\s*\(uint8_t\)\s*\(\s*(?P=i)\s*%\s*(?P<mod>\d+)\s*\)"
    r"\s*\+\s*(?P<base>\d+)\s*;")
CSTR_RE = re.compile(r'const\s+char\s*\*\s*(?P<name>\w+)\s*=\s*"(?P<lit>[^"]*)"')
HMAC_CALL_RE = re.compile(
    r'ntx_hmac_sha256\((?P<args>[^;]*?)\)\s*;\s*hex_to_bytes\(\s*"(?P<hex>[0-9a-fA-F]+)"'
    r'\s*,\s*exp\s*,\s*32\s*\)\s*;\s*check\(\s*"(?P<name>[^"]+)"', re.S)
MAC_ROW_RE = re.compile(r"^(\S+)\s+(?P<fields>(?:\S+\s*)+)$")


def split_args(text: str) -> list[str]:
    """A C argument list split at commas of depth zero, ignoring anything inside quotes,
    parentheses or braces -- `strlen("a, b")` is one argument, not two."""
    out: list[str] = []
    depth, quote, current = 0, "", ""
    for ch in text:
        if quote:
            current += ch
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            current += ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(current)
            current = ""
            continue
        current += ch
    out.append(current)
    return out


def hmac_driver_cases(repo: Path) -> list[tuple[str, bytes, bytes, bytes]]:
    """(name, key, message, mac) for every case test/t_hmac_sha256.c checks, in driver order.

    `parse_case_table` does not fit: this driver has no `{"path", "name", "hex"}` table, it is
    a sequence of `ntx_hmac_sha256(key, klen, msg, mlen, out)` calls each followed by the
    `hex_to_bytes("<hex>", exp, 32)` it is checked against and the `check("name", ...)` that
    names it."""
    driver = repo / "test" / "t_hmac_sha256.c"
    if not driver.is_file():
        sys.exit(f"error: missing {driver}")
    text = driver.read_text(encoding="utf-8", errors="replace")

    buffers: dict[str, bytes] = {}
    for m in FILL_CONST_RE.finditer(text):
        buffers[m["buf"]] = bytes([int(m["byte"], 16)]) * int(m["n"])
    for m in FILL_MOD_RE.finditer(text):
        n, mod, base = int(m["n"]), int(m["mod"]), int(m["base"])
        buffers[m["buf"]] = bytes(((i % mod) + base) % 256 for i in range(n))
    strings = dict(CSTR_RE.findall(text))

    def arg(expr: str, length: str) -> bytes:
        """One call argument: a `uint8_t` buffer filled above, a `const char *`, or a string
        written inline. The length that goes with it has to agree with what was read."""
        expr, length = expr.strip(), length.strip()
        inline = re.fullmatch(r'\(const uint8_t \*\)"([^"]*)"|"([^"]*)"', expr)
        if inline:
            return (inline.group(1) or inline.group(2)).encode()
        sized = re.fullmatch(r"strlen\(\s*(\w+)\s*\)", length)
        if sized and expr in strings:
            return strings[sized.group(1)].encode()
        if expr in buffers:
            if length.isdigit() and int(length) != len(buffers[expr]):
                sys.exit(f"error: {driver.name}: {expr} holds {len(buffers[expr])} bytes but "
                         f"the call passes {length}")
            return buffers[expr]
        sys.exit(f"error: {driver.name}: cannot read the {expr!r} argument of an "
                 f"ntx_hmac_sha256 call; the driver changed shape")

    cases = []
    for m in HMAC_CALL_RE.finditer(text):
        parts = split_args(m["args"])
        if len(parts) != 5 or parts[4].strip() != "out":
            sys.exit(f"error: {driver.name}: cannot read the arguments of "
                     f"ntx_hmac_sha256({m['args'].strip()[:60]}); the driver changed shape")
        key, klen, msg, mlen = (p.strip() for p in parts[:4])
        cases.append((m["name"], arg(key, klen), arg(msg, mlen), bytes.fromhex(m["hex"])))
    if not cases:
        sys.exit(f"error: {driver} has no ntx_hmac_sha256/hex_to_bytes/check triples")
    return cases


def mac_corpus(repo: Path) -> tuple[list[tuple[bytes, bytes, bytes]],
                                    list[tuple[bytes, bytes, int, bytes]]]:
    """The `hmac256` and `hkdf` rows of test/vectors/mac/vectors.txt, in file order.

    test/t_mac_kat.c is the C consumer and so defines the shape: whitespace-separated fields,
    a `-` meaning the empty octet string (its unhex()), and floors of 80 and 50 rows so a
    truncated corpus fails there. A malformed hex field stops this tool too: the C driver
    would have exited, and a silently dropped row is a missing edge case, not a smaller
    corpus. The `tls-prf` and `hmac1` rows the file still carries belong to code deleted with
    TLS 1.2 and the SHA-1 primitive (see t_mac_kat.c:3), so they are skipped."""
    path = repo / "test" / "vectors" / "mac" / "vectors.txt"
    if not path.is_file():
        sys.exit(f"error: missing {path}")
    macs: list[tuple[bytes, bytes, bytes]] = []
    kdfs: list[tuple[bytes, bytes, int, bytes]] = []

    def unhex(field: str, line: int, what: str) -> bytes:
        if field == "-":
            return b""
        try:
            return bytes.fromhex(field)
        except ValueError:
            sys.exit(f"error: {path.name}:{line}: malformed {what} {field[:20]!r}")

    for lineno, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        m = MAC_ROW_RE.match(line)
        if not m:
            sys.exit(f"error: {path.name}:{lineno}: unparsed row")
        fields = m["fields"].split()
        if m[1] == "hmac256":
            if len(fields) != 3:
                sys.exit(f"error: {path.name}:{lineno}: hmac256 takes key msg mac")
            macs.append((unhex(fields[0], lineno, "key"), unhex(fields[1], lineno, "msg"),
                         unhex(fields[2], lineno, "mac")))
        elif m[1] == "hkdf":
            if len(fields) != 4:
                sys.exit(f"error: {path.name}:{lineno}: hkdf takes prk info L okm")
            if not fields[2].isdigit():
                sys.exit(f"error: {path.name}:{lineno}: L is {fields[2]!r}")
            kdfs.append((unhex(fields[0], lineno, "prk"), unhex(fields[1], lineno, "info"),
                         int(fields[2]), unhex(fields[3], lineno, "okm")))
    if len(macs) < 80 or len(kdfs) < 50:
        sys.exit(f"error: {path.name} has {len(macs)} hmac256 and {len(kdfs)} hkdf rows; "
                 f"test/t_mac_kat.c needs 80 and 50")
    return macs, kdfs


def hkdf_fixtures(repo: Path) -> dict[str, bytes]:
    """test/vectors/hkdf/*.expected keyed by stem: the four RFC 5869 A.1 values the C driver
    test/t_hkdf.c loads at run time instead of embedding, and so their only record in the tree."""
    out: dict[str, bytes] = {}
    for f in sorted((repo / "test" / "vectors" / "hkdf").glob("*.expected")):
        hexed = re.sub(r"[^0-9a-fA-F]", "", f.read_text())
        if len(hexed) % 2:
            sys.exit(f"error: {f} is not a hex blob")
        out[f.stem] = bytes.fromhex(hexed)
    if len(out) != 4:
        sys.exit(f"error: test/vectors/hkdf has {len(out)} .expected files, expected 4 "
                 f"(extract1, expand1, expand1_64, expand1_32noinfo)")
    return out


# RFC 5869 A.1's inputs as test/t_hkdf.c builds them: :49 fills ikm with 22 x 0x0b, :51 fills
# salt with 00..0c and :77 writes info out as f0..f9.
IKM_0B = bytes([0x0B]) * 22
SALT_13 = bytes(range(13))
INFO_F0 = bytes(range(0xF0, 0xFA))


def _ramp(n: int) -> bytes:
    """n counting bytes from 1, the t_hmac_sha256.c:59 shape without the modulo: no two bytes
    equal, so a stale T(i-1) or a pad XORed twice cannot hide behind repetition."""
    return bytes((i % 251) + 1 for i in range(n))


def hmac_cases(repo: Path) -> tuple[list[MacVector], list[str]]:
    """Every HMAC case, with all of its oracles already in agreement (`agree`).

    Width 32 is the C tree's family: the six cases test/t_hmac_sha256.c checks plus all 90
    `hmac256` rows of test/vectors/mac/vectors.txt, every one recorded by a C driver. Width 64
    has no C function at all, so it takes the two long-key cases of that driver (80 x 0xaa and
    131 x ((i % 25) + 1), whose 32-byte MACs are recorded and whose 64-byte MACs are not), the
    32-byte corpus's nine key lengths against three message lengths, and the 127/128/129-byte
    keys that straddle SHA-512's 128-byte block -- a family with no C anchor is exactly the
    family that needs RFC 2104's boundary cases spelled out rather than trusted.

    Inputs are collected before any oracle runs, so the C compiles once per distinct key."""
    macs, _ = mac_corpus(repo)
    driver = hmac_driver_cases(repo)
    wanted: list[tuple[int, bytes, bytes, str, str, bytes | None]] = []
    seen: set[tuple[int, bytes, bytes]] = set()

    def want(width: int, key: bytes, msg: bytes, name: str, origin: str,
             recorded: bytes | None) -> None:
        if (width, key, msg) not in seen:
            seen.add((width, key, msg))
            wanted.append((width, key, msg, name, origin, recorded))

    for name, key, msg, value in driver:
        want(32, key, msg, name, "test/t_hmac_sha256.c", value)
        if name in ("hmac256-5", "hmac256-6"):
            # RFC 4231 4.5/4.6 are the same key and message at every width; this driver only
            # checks the SHA-256 half, so the 64-byte MAC has no recorded value and stands on
            # the construction, CPython and OpenSSL.
            want(64, key, msg, f"{name}-sha512", "test/t_hmac_sha256.c (key and message)", None)
    for i, (key, msg, value) in enumerate(macs, start=1):
        want(32, key, msg, f"mac-kat-{i}", "test/vectors/mac/vectors.txt", value)
    for klen in (0, 1, 20, 32, 63, 64, 65, 100, 200):
        for mlen in (0, 1, 127, 129, 1000):
            want(64, _ramp(klen), _ramp(mlen), f"sha512-k{klen}m{mlen}",
                 "gen_vectors.py (SHA-512 key and message boundaries)", None)
    for klen in (127, 128, 129):
        for mlen in (0, 128, 129):
            want(64, _ramp(klen), _ramp(mlen), f"sha512-block{klen}m{mlen}",
                 "gen_vectors.py (RFC 2104 sec. 3's B = 128 boundary)", None)

    cc = {32: cc_batch_hmac(32, [(k, m) for w, k, m, *_ in wanted if w == 32]),
          64: cc_batch_hmac(64, [(k, m) for w, k, m, *_ in wanted if w == 64])}

    cases: list[MacVector] = []
    for width, key, msg, name, origin, recorded in wanted:
        oracles = {"stdlib": py_hmac(key, msg, width),
                   "openssl": openssl_hmac(key, msg, width),
                   "c": cc[width][(key, msg)]}
        if recorded is not None:
            oracles["driver"] = recorded
        case = MacVector(width=width, key=key, msg=msg,
                         want=recorded if recorded is not None else oracles["c"],
                         name=name, origin=origin, oracles=oracles)
        agree(case)
        cases.append(case)
    notes = [
        "HMAC is RFC 2104 sec. 2: ipad 0x36, opad 0x5c, a key longer than the block hashed first.",
        "width 32: the c oracle is ntx_hmac_sha256 from src/crypto, and every value is recorded",
        "  by a C driver (test/t_hmac_sha256.c, test/vectors/mac/vectors.txt).",
        "width 64: src/crypto has no HMAC-SHA-512, so the c oracle is RFC 2104 sec. 2 written in",
        "  the throwaway driver over ntx_sha512_oneshot, while stdlib (hmac/hashlib) and openssl",
        "  are two opinions that are not that construction. No 64-byte MAC here is C-recorded.",
    ]
    return cases, notes


def hkdf_cases(repo: Path) -> tuple[list[KdfVector], list[str]]:
    """The HKDF cases: the end-to-end `HkdfKat`s, the PRK-in-hand `ExpandKat`s, and the
    lengths `expand` must refuse (that last family is `expand_rejects`, not this function).
    `agree` has checked every emitted row against three oracles.

    The kinds are one function because they are one RFC: the end-to-end rows are what a
    consumer calls, the expand rows are what test/vectors/mac/vectors.txt records (prk in
    hand, which no Extract of anything produces), and extract rows are sec. 2.2 on its own.

    Inputs are collected before any oracle runs, so the C compiles once per distinct key."""
    _, rows = mac_corpus(repo)
    fx = hkdf_fixtures(repo)
    wanted: list[KdfVector] = []
    seen: set[tuple[str, int, bytes, bytes, bytes, int]] = set()

    def want(kind: str, width: int, key: bytes, msg: bytes, info: bytes, name: str,
             origin: str, *, recorded: bytes | None = None, length: int = 0,
             pair: tuple[bytes, bytes] | None = None) -> None:
        length = length or (len(recorded) if recorded else 0)
        if (kind, width, key, msg, info, length) in seen:
            return
        seen.add((kind, width, key, msg, info, length))
        wanted.append(KdfVector(kind=kind, width=width, key=key, msg=msg, info=info,
                                want=b"", name=name, origin=origin, oracles={}, pair=pair,
                                length=length, recorded=recorded or b""))

    # RFC 5869 A.1, the case test/t_hkdf.c drives against test/vectors/hkdf/*.expected.
    want("extract", 32, SALT_13, IKM_0B, b"", "rfc5869-a1-extract", "test/vectors/hkdf",
         recorded=fx["extract1"])
    for name, length, info, okm in (
            ("rfc5869-a1-l42", 42, INFO_F0, fx["expand1"]),
            ("rfc5869-a1-l64", 64, INFO_F0, fx["expand1_64"]),
            ("rfc5869-a1-l32-noinfo", 32, b"", fx["expand1_32noinfo"])):
        want("hkdf", 32, SALT_13, IKM_0B, info, name, "test/vectors/hkdf", recorded=okm)

    # The 60 `hkdf` rows: prk in hand, L from 1 to 255 * 32, info 0, 1, 10, 100 or 300 bytes.
    # The three lengths of several kilobytes are kept once each instead of five times -- those
    # rows differ only in prk and info, and test/t_mac_kat.c still runs all sixty of them.
    long_seen: set[int] = set()
    for i, (prk, info, length, okm) in enumerate(rows, start=1):
        if length > 500:
            if length in long_seen:
                continue
            long_seen.add(length)
        want("expand", 32, prk, b"", info, f"mac-kat-expand-{i}",
             "test/vectors/mac/vectors.txt", recorded=okm, length=length)

    # RFC 5869 sec. 2 at HashLen = 64, and at 32 for the shapes the fixture set does not
    # cover: an absent salt, a salt over the block, an empty ikm, a 300-byte info, and outputs
    # of exactly one block, two blocks, three blocks and the 255-block ceiling.
    # One block, two blocks, three, and the 255-block ceiling. The ceiling is a single row:
    # 16320 okm bytes is ~100 KB of generated source, and the ceiling with a non-empty info is
    # covered at width 32 by test/vectors/mac/vectors.txt, whose 8160-byte row is recorded.
    for length, infos in ((1, (b"", INFO_F0, _ramp(300))),
                          (63, (b"", INFO_F0, _ramp(300))),
                          (64, (b"", INFO_F0, _ramp(300))),
                          (65, (b"", INFO_F0, _ramp(300))),
                          (128, (b"", INFO_F0, _ramp(300))),
                          (129, (b"", INFO_F0, _ramp(300))),
                          (1000, (b"", INFO_F0)),
                          (EXPAND_BLOCKS * 64, (b"",))):
        for info in infos:
            want("expand", 64, py_hmac(SALT_13, IKM_0B, 64), b"", info,
                 f"sha512-expand-l{length}i{len(info)}",
                 "gen_vectors.py (RFC 5869 sec. 2.3 boundaries at HashLen = 64)",
                 length=length, pair=(SALT_13, IKM_0B))
    for length in (1, 42, 80, 64, 65, 129, 1000):
        for salt, ikm, info in ((SALT_13, IKM_0B, INFO_F0), (b"", IKM_0B, b""),
                                (_ramp(129), IKM_0B, INFO_F0), (SALT_13, b"", INFO_F0)):
            want("hkdf", 64, salt, ikm, info,
                 f"sha512-hkdf-s{len(salt)}k{len(ikm)}i{len(info)}-l{length}",
                 "gen_vectors.py (RFC 5869 sec. 2 at HashLen = 64)", length=length)
    for length in (1, 42, 80, 64, 65, 129):
        for salt, ikm, info in ((SALT_13, IKM_0B, INFO_F0), (b"", IKM_0B, b""),
                                (_ramp(65), IKM_0B, INFO_F0), (SALT_13, _ramp(1000),
                                                               _ramp(300))):
            want("hkdf", 32, salt, ikm, info,
                 f"sha256-hkdf-s{len(salt)}k{len(ikm)}i{len(info)}-l{length}",
                 "gen_vectors.py (RFC 5869 sec. 2 at HashLen = 32)", length=length)
    for salt in (SALT_13, b"", _ramp(64), _ramp(65)):
        want("extract", 32, salt, IKM_0B, b"", f"sha256-extract-s{len(salt)}",
             "gen_vectors.py (RFC 5869 sec. 2.2 at HashLen = 32)")
    for salt in (SALT_13, b"", _ramp(128), _ramp(129)):
        want("extract", 64, salt, IKM_0B, b"", f"sha512-extract-s{len(salt)}",
             "gen_vectors.py (RFC 5869 sec. 2.2 at HashLen = 64)")

    # One compile per distinct key: every Extract row shares its salt's batch, and every
    # Expand row shares a driver run per prk, because that driver loops over its stdin rows.
    extracts: dict[tuple[int, bytes, bytes], bytes] = {}
    for width in (32, 64):
        # Every Extract the rows need, not only the rows of kind "extract": an end-to-end row
        # runs sec. 2.2 before sec. 2.3, so its (salt, ikm) has to be in the batch too.
        pairs = [(case.key, case.msg) for case in wanted
                 if case.kind in ("extract", "hkdf") and case.width == width]
        for (salt, ikm), mac in cc_batch_hmac(width, pairs, extract=True).items():
            extracts[(width, salt, ikm)] = mac

    def prk_of(case: KdfVector) -> bytes:
        """The key the T(i) chain runs under: the row's own prk, or Extract(salt, ikm).

        Keyed by the pair, not the salt: three rows share SALT_13 and differ only in ikm, and
        taking the batch's first answer for all of them makes every one of them derive from the
        same PRK. `openssl` is the oracle that catches it."""
        return case.key if case.kind == "expand" else extracts[(case.width, case.key, case.msg)]

    by_prk: dict[tuple[int, bytes], list[tuple[bytes, int]]] = {}
    for case in wanted:
        if case.kind in ("expand", "hkdf"):
            by_prk.setdefault((case.width, prk_of(case)), []).append((case.info, case.length))
    expands: dict[bytes, dict[tuple[bytes, int], bytes]] = {}
    for (width, prk), group in by_prk.items():
        rows = list(dict.fromkeys(group))
        expands[prk] = dict(zip(rows, cc_expand(prk, rows, width)))

    cases: list[KdfVector] = []
    for case in wanted:
        oracles: dict[str, bytes] = {}
        if case.recorded:
            oracles["driver"] = case.recorded
        if case.kind == "extract":
            c = extracts[(case.width, case.key, case.msg)]
            oracles.update(stdlib=py_hmac(case.key, case.msg, case.width), c=c,
                           openssl=openssl_hmac(case.key, case.msg, case.width))
            emitted = case.recorded or c
        else:
            prk = prk_of(case)
            std = py_hkdf_expand(prk, case.info, case.length, case.width)
            if std is None:
                sys.exit(f"error: {case.origin}: {case.name}: the Python oracle refused a row "
                         f"that asks for {case.length} bytes")
            got = expands[prk][(case.info, case.length)]
            if got is None:
                sys.exit(f"error: {case.origin}: {case.name}: the C expand refused a row that "
                         f"asks for {case.length} bytes")
            oracles.update(stdlib=std, c=got)
            salt, ikm = ((case.key, case.msg) if case.kind == "hkdf"
                         else (case.pair or (b"", b"")))
            if salt or ikm:
                oracles["openssl"] = openssl_hkdf(salt, ikm, case.info, case.length,
                                                  case.width)
            emitted = case.recorded or got
        filled = replace(case, want=emitted, oracles=oracles)
        agree(filled)
        cases.append(filled)

    notes = [
        "HKDF is RFC 5869 sec. 2: Extract = HMAC(salt, ikm) (sec. 2.2), and Expand = T(1) ++",
        "T(2) ++ ... truncated to len, where T(i) = HMAC(prk, T(i-1) ++ info ++ u8(i)) and",
        "T(0) = [] (sec. 2.3); sec. 2.3's inputs put L at (<= 255*HashLen). Of the appendix only",
        "A.1 is here -- SHA-256, the 22-octet ikm of 0x0b, 13-octet salt, 10-octet info, L=42 --",
        "as the four values test/t_hkdf.c loads: A.1's PRK and 42-octet OKM (:54, :81) and the",
        "two more that driver records under the same key at L=64 and at L=32 with no info (:93,",
        ":108). A.2 is SHA-256 with 80-octet salt, ikm and info at L=82 and A.3 the zero-length",
        "salt/info case; neither is used here. Everything not named rfc5869-a1-* is a shape this",
        "tool generated, listed by width and length in its own row comment, and checked against",
        "the oracles in the source lines above. A.4 to A.7 are SHA-1, a width this file does not",
        "carry, and the 48-byte HKDF384_* values in test/t_hkdf384.c are SHA-384 and belong to",
        "no case here.",
        "width 32: the c oracle is ntx_hkdf_extract and ntx_hkdf_expand from src/crypto, and the",
        "  mac-kat-expand rows are recorded by test/vectors/mac/vectors.txt.",
        "width 64: src/crypto has no SHA-512-width HKDF, so its c oracle is the T(i) chain in the",
        "  throwaway driver over the RFC 2104 sec. 2 probe written there. Only a row whose prk is",
        "  the Extract of a known (salt, ikm) can also be put to `openssl kdf`, which does",
        "  extract and expand together and no more; for the expand rows that pair is the A.1 one.",
        "An empty salt needs no special case: HMAC zero-pads a short key, which is RFC 5869's",
        "all-zero salt and what src/crypto/ntx_hkdf.c:9 spells out by hand.",
    ]
    return cases, notes


def expand_rejects(repo: Path) -> tuple[list[KdfVector], list[str]]:
    """The calls `expand` must refuse, and what the rest of the world says about each.

    Two kinds, with different provenance, which is why they are built separately.

    * The two `L`s. test/t_mac_kat.c already pins SHA-256's side of this -- :78 that 255 * 32 is
      answered, :79 that 255 * 32 + 1 and :80 that 0 both return -1 -- so at width 32 the compiled
      C has to refuse each row here too, and a Rattle contract that accepted either would be
      alone. At width 64 there is no C function to refuse, so the rows stand on the driver's
      ceiling and the Python chain's.
    * The two PRK lengths per width (WRONG_PRK_DELTAS), which no oracle is asked about: the C
      takes `const uint8_t prk[32]` and reads it whole, so it cannot be shown a 31-byte key at
      all, and Python would compute an answer for one. Those rows carry their provenance in the
      `origin` string rather than in an `oracles` dict.

    `agree` is not used for either kind: a refused call has no output for oracles to agree about."""
    out: list[KdfVector] = []
    for width in (32, 64):
        prk = bytes([1]) * width if width == 32 else py_hmac(SALT_13, IKM_0B, 64)
        rows = [(b"", 0), (INFO_F0, 0), (b"", EXPAND_BLOCKS * width + 1),
                (_ramp(300), EXPAND_BLOCKS * width + 1)]
        refused = cc_expand(prk, rows, width)
        for (info, length), got in zip(rows, refused):
            if got is not None:
                sys.exit(f"error: width {width}: the C expand answered L={length} with "
                         f"{len(got)} bytes; the contract being emitted says None")
            if py_hkdf_expand(prk, info, length, width) is not None:
                sys.exit(f"error: width {width}: the Python oracle accepted L={length}")
            out.append(KdfVector(kind="reject", width=width, key=prk, msg=b"", info=info,
                                 want=b"", name=f"reject-{width}-l{length}i{len(info)}",
                                 origin=("test/t_mac_kat.c:79,:80 (the HKDF-Expand limits)"
                                         if width == 32 else
                                         "RFC 5869 sec. 2.3 (no C implementation at this "
                                         "width)"),
                                 oracles={}, length=length))
        # The PRK lengths, one octet under and one over HashLen, at a `len` that is otherwise
        # accepted: the row is a refusal because of its key and nothing else. Nothing here asks
        # the C or Python about them -- see WRONG_PRK_DELTAS for why neither can answer.
        for delta in WRONG_PRK_DELTAS:
            n = width + delta
            out.append(KdfVector(
                kind="reject", width=width, key=bytes([0xa5 if n < width else 0x5a]) * n,
                msg=b"", info=INFO_F0, want=b"", name=f"reject-{width}-prk{n}",
                origin=("contract: Rattle.ntx_hkdf.specs' eqb (length prk) h clause, executed by "
                        "crates/ntx_hkdf/src/tests.rt; not C-recorded -- ntx_hkdf.h:17's "
                        "const uint8_t prk[32] has no answer for a prk of this length"),
                oracles={}, length=width))
    notes = [
        "expand returns None for three things: len past 255 * HashLen, len of 0, and a prk that is",
        "not HashLen bytes. The first two are the C's own `L == 0 || L > NTX_HKDF_MAX_OKM`",
        "(src/crypto/ntx_hkdf.c:20), which test/t_mac_kat.c:79,:80 pins at width 32; the compiled",
        "C refuses each of those four rows here as well, and refuses them in this tool's run.",
        "The prk rows are labelled contract-sourced because there is nothing to compare them to:",
        "ntx_hkdf.h:17 takes const uint8_t prk[32] and ntx_hkdf.c:24 reads all 32, so a 31-byte",
        "prk is an over-read in the C rather than a refusal, and CPython's hmac keys itself with",
        "one without complaint. What makes them true is the spec's `eqb (length prk) h` clause",
        "and the #[test] that asks for None on every row of the const. RFC 5869 sec. 2.3 asks for",
        "a PRK 'of at least HashLen octets', so refusing a longer one is this crate's own",
        "tightening: the alternative is a partial function over a C array it cannot size.",
    ]
    return out, notes


def hmac_case(label: str, key: bytes, msg: bytes, want: bytes) -> tuple[str, str]:
    body = (
        "HmacKat {\n"
        f"     key: {byte_literal(key, ' ')},\n"
        f"     msg: {byte_literal(msg, ' ')},\n"
        f"     want: {byte_literal(want, ' ')},\n"
        "    }"
    )
    return label, body


def hkdf_case(label: str, salt: bytes, ikm: bytes, info: bytes, okm: bytes) -> tuple[str, str]:
    body = (
        "HkdfKat {\n"
        f"     salt: {byte_literal(salt, ' ')},\n"
        f"     ikm: {byte_literal(ikm, ' ')},\n"
        f"     info: {byte_literal(info, ' ')},\n"
        f"     okm: {byte_literal(okm, ' ')},\n"
        "    }"
    )
    return label, body


def expand_case(label: str, prk: bytes, info: bytes, okm: bytes) -> tuple[str, str]:
    body = (
        "ExpandKat {\n"
        f"     prk: {byte_literal(prk, ' ')},\n"
        f"     info: {byte_literal(info, ' ')},\n"
        f"     okm: {byte_literal(okm, ' ')},\n"
        "    }"
    )
    return label, body


def extract_case(label: str, salt: bytes, ikm: bytes, prk: bytes) -> tuple[str, str]:
    body = (
        "ExtractKat {\n"
        f"     salt: {byte_literal(salt, ' ')},\n"
        f"     ikm: {byte_literal(ikm, ' ')},\n"
        f"     prk: {byte_literal(prk, ' ')},\n"
        "    }"
    )
    return label, body

def reject_case(label: str, prk: bytes, info: bytes, length: int) -> tuple[str, str]:
    body = (
        "Reject {\n"
        f"     prk: {byte_literal(prk, ' ')},\n"
        f"     info: {byte_literal(info, ' ')},\n"
        f"     len: {length},\n"
        "    }"
    )
    return label, body


def const_entries(text: str, const: str, struct: str, slices: list[str],
                  ints: list[str] = ()) -> list[tuple[bytes | int, ...]]:
    """The rows of one generated `pub const NAME: &[Struct] = &[ ... ];`, in file order.

    The inverse of the `*_case` renderers above, and the check's read of the emitted file.
    Slicing on the const's own name is what makes the check test the name the Rattle test
    writes: a missing or empty const is an error, not a smaller set of cases. `byte_literal`
    never nests a bracket, so one `\\[..\\]` per field name is enough and `rt_bytes` handles
    both of its forms; the struct's own declaration is skipped by the `pub ` test below."""
    m = re.search(rf"pub const {const}: &\[{struct}\] = &\[(.*?)\n\];", text, re.S)
    if not m:
        sys.exit(f"error: the generated file has no {const}: &[{struct}]")
    out: list[tuple[bytes | int, ...]] = []
    for body in re.findall(rf"\b{struct}\s*\{{([^{{}}]*)\}}", m.group(1), re.S):
        if "pub " in body:  # the `pub struct HmacKat { pub key: .. }` declaration
            continue
        row: list[bytes | int] = []
        for field in list(slices) + list(ints):
            if field in ints:
                hit = re.search(rf"\b{field}:\s*(\d+)", body)
                if not hit:
                    sys.exit(f"error: a {const} row has no {field}")
                row.append(int(hit.group(1)))
                continue
            hit = re.search(rf"\b{field}:\s*&?\[([^\]]*)\]", body, re.S)
            if not hit:
                sys.exit(f"error: a {const} row has no {field} field")
            row.append(rt_bytes(hit.group(1)))
        out.append(tuple(row))
    if not out:
        sys.exit(f"error: {const} is empty")
    return out


def extract_hmac(repo: Path) -> tuple[list[Block], list[str]]:
    cases, notes = hmac_cases(repo)
    blocks: list[Block] = []
    for width in (32, 64):
        at = [c for c in cases if c.width == width]
        if not at:
            sys.exit(f"error: no HMAC-{HMAC_NAME[width]} cases")
        blocks.append(Block(HMAC_STRUCT, "HmacKat", f"HMAC_{HMAC_NAME[width].upper()}_KATS",
                            [hmac_case(c.name, c.key, c.msg, c.want) for c in at]))
    return blocks, [
        "test/t_hmac_sha256.c",
        "test/vectors/mac/vectors.txt",
        "src/crypto/ntx_hmac.c",
        "src/crypto/ntx_sha512.c",
        "hmac/hashlib (CPython), openssl mac",
    ], notes


def extract_hkdf(repo: Path) -> tuple[list[Block], list[str]]:
    cases, notes = hkdf_cases(repo)
    rejects, rnotes = expand_rejects(repo)
    blocks: list[Block] = []
    for width in (32, 64):
        tag = HMAC_NAME[width].upper()
        end = [c for c in cases if c.width == width and c.kind == "hkdf"]
        extract = [c for c in cases if c.width == width and c.kind == "extract"]
        expand = [c for c in cases if c.width == width and c.kind == "expand"]
        refused = [c for c in rejects if c.width == width]
        if not (end and extract and expand and refused):
            sys.exit(f"error: HKDF-{tag} is missing end-to-end, extract, expand or rejection "
                     f"cases")
        blocks += [
            Block(EXTRACT_STRUCT, "ExtractKat", f"EXTRACT_{tag}_KATS",
                  [extract_case(c.name, c.key, c.msg, c.want) for c in extract]),
            Block(HKDF_STRUCT, "HkdfKat", f"HKDF_{tag}_KATS",
                  [hkdf_case(c.name, c.key, c.msg, c.info, c.want) for c in end]),
            Block(EXPAND_STRUCT, "ExpandKat", f"EXPAND_{tag}_KATS",
                  [expand_case(c.name, c.key, c.info, c.want) for c in expand]),
            Block(REJECT_STRUCT, "Reject", f"EXPAND_{tag}_REJECTS",
                  [reject_case(c.name, c.key, c.info, c.length) for c in refused]),
        ]
    return blocks, [
        "test/t_hkdf.c",
        "test/vectors/hkdf/*.expected",
        "test/vectors/mac/vectors.txt",
        "src/crypto/ntx_hkdf.c",
        "src/crypto/ntx_sha512.c",
        "hmac/hashlib (CPython), openssl kdf",
    ], notes + rnotes


def check_hmac(repo: Path, rt: Path) -> int:
    if not rt.is_file():
        sys.exit(f"error: {rt} missing -- run without --check first")
    text = rt.read_text(encoding="utf-8")
    cases, _ = hmac_cases(repo)
    fails = 0
    for width in (32, 64):
        const = f"HMAC_{HMAC_NAME[width].upper()}_KATS"
        parsed = const_entries(text, const, "HmacKat", ["key", "msg", "want"])
        at = [c for c in cases if c.width == width]
        if len(parsed) != len(at):
            print(f"FAIL {const}: {len(parsed)} rows, {len(at)} cases")
            return 1
        for got, case in zip(parsed, at):
            if got != (case.key, case.msg, case.want):
                fails += 1
                print(f"FAIL {const}/{case.name}: the file and the oracles disagree")
            if len(got[2]) != width:
                fails += 1
                print(f"FAIL {const}/{case.name}: a {len(got[2])}-byte want in a "
                      f"{width}-byte const")
    keys = {len(c.key) for c in cases if c.width == 32}
    for need in (0, 1, 20, 63, 64, 65, 80, 100, 131, 200):
        if need not in keys:
            fails += 1
            print(f"FAIL no HMAC-SHA-256 case with a {need}-byte key")
    # The message lengths that straddle each width's block, so a padding bug cannot hide in
    # the one width the other does not already cover.
    for width, need in ((32, (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000)),
                        (64, (0, 1, 127, 128, 129, 1000))):
        msgs = {len(c.msg) for c in cases if c.width == width}
        for n in need:
            if n not in msgs:
                fails += 1
                print(f"FAIL width {width}: no case with a {n}-byte message")
    print(f"{len(cases)} cases, {fails} failure(s)")
    return 1 if fails else 0


def check_hkdf(repo: Path, rt: Path) -> int:
    if not rt.is_file():
        sys.exit(f"error: {rt} missing -- run without --check first")
    text = rt.read_text(encoding="utf-8")
    cases, _ = hkdf_cases(repo)
    rejects, _ = expand_rejects(repo)
    fails = 0

    for struct, kind, slices, pick, prefix in (
            ("ExtractKat", "extract", ["salt", "ikm", "prk"],
             lambda c: (c.key, c.msg, c.want), "EXTRACT"),
            ("HkdfKat", "hkdf", ["salt", "ikm", "info", "okm"],
             lambda c: (c.key, c.msg, c.info, c.want), "HKDF"),
            ("ExpandKat", "expand", ["prk", "info", "okm"],
             lambda c: (c.key, c.info, c.want), "EXPAND")):
        for width in (32, 64):
            const = f"{prefix}_{HMAC_NAME[width].upper()}_KATS"
            parsed = const_entries(text, const, struct, slices)
            at = [c for c in cases if c.kind == kind and c.width == width]
            if len(parsed) != len(at):
                print(f"FAIL {const}: {len(parsed)} rows, {len(at)} cases")
                return 1
            for got, case in zip(parsed, at):
                if got != pick(case):
                    fails += 1
                    print(f"FAIL {const}/{case.name}: the file and the oracles disagree")
                if kind == "extract" and len(got[2]) != width:
                    fails += 1
                    print(f"FAIL {const}/{case.name}: a {len(got[2])}-byte prk for HashLen "
                          f"{width}")

    for width in (32, 64):
        const = f"EXPAND_{HMAC_NAME[width].upper()}_REJECTS"
        parsed = const_entries(text, const, "Reject", ["prk", "info"], ["len"])
        at = [c for c in rejects if c.width == width]
        if len(parsed) != len(at):
            print(f"FAIL {const}: {len(parsed)} rows, {len(at)} refusals expected")
            return 1
        for got, case in zip(parsed, at):
            if got != (case.key, case.info, case.length):
                fails += 1
                print(f"FAIL {const}/{case.name}: the file says len={got[2]}")
        lens = [c.length for c in at]
        for need in (0, EXPAND_BLOCKS * width + 1):
            if need not in lens:
                fails += 1
                print(f"FAIL {const}: nothing refuses len={need}")
        # The PRK-length refusals, looked for by length rather than by count. `prk` is a slice in
        # both languages, so a set emptied of them still has its two `len` rows and every other
        # check here stays green while the wrong-key half of the contract goes untested. These are
        # also the corpus's only rows with no oracle behind them, so they name themselves.
        prks = [len(got[0]) for got in parsed]
        for delta in WRONG_PRK_DELTAS:
            if width + delta not in prks:
                fails += 1
                print(f"FAIL {const}: nothing refuses a {width + delta}-byte prk")
        for got, case in zip(parsed, at):
            if len(got[0]) != width and not 1 <= got[2] <= EXPAND_BLOCKS * width:
                fails += 1
                print(f"FAIL {const}/{case.name}: a prk-length refusal whose len={got[2]} the "
                      f"length rule refuses too, so it proves nothing about the key")
        asked = ("src/crypto's own ntx_hkdf_expand, which answers -1" if width == 32 else
                 "the tool's T(i)-loop driver, which refuses (src/crypto has no SHA-512 HKDF)")
        print(f"{const}: {sum(1 for n in prks if n == width)} L refusals, each put to {asked}; "
              f"{sum(1 for n in prks if n != width)} contract-sourced prk refusals, put to no "
              f"one ({', '.join(f'{n}-byte prk' for n in prks if n != width)})")

    # The edges the plan asks for, by name rather than by count: an expand row at one block,
    # two blocks and the 255-block ceiling, and at least one truncated final block.
    for width in (32, 64):
        okm = [len(c.want) for c in cases if c.kind == "expand" and c.width == width]
        if 1 not in okm:
            fails += 1
            print(f"FAIL width {width}: no expand case at len=1")
        have = {(n + width - 1) // width for n in okm}
        if not {1, 2, EXPAND_BLOCKS} <= have:
            fails += 1
            print(f"FAIL width {width}: expand is not exercised at one block, two blocks and "
                  f"the ceiling (block counts seen: {sorted(have)})")
        if not any(n % width for n in okm):
            fails += 1
            print(f"FAIL width {width}: every okm is a whole number of blocks, so the "
                  f"truncation of the last one is never checked")
        salts = {len(c.key) for c in cases if c.kind == "extract" and c.width == width}
        for need in (0, 13, 129 if width == 64 else 65):
            if need not in salts:
                fails += 1
                print(f"FAIL width {width}: no extract case with a {need}-byte salt "
                      f"(salts seen: {sorted(salts)})")
    print(f"{len(cases) + len(rejects)} cases ({len(rejects)} refusals), {fails} failure(s)")
    return 1 if fails else 0


# --- bencode -------------------------------------------------------------------
#
# BEP 3's four forms, read straight off the specification text and never off
# src/proto/ntx_bencode.c: `i` digits `e`, `<len>:<len bytes>`, `l` values `e` and
# `d` (string key, value)* `e`. Every row's verdict and its whole expected value go
# through three opinions, each named for what it is:
#
#   c         the compiled C. `ntx_be_parse` from src/proto/ntx_bencode.c, driven by
#             BENCODE_DRIVER_C below: verdict, bytes consumed, a projection of the tree
#             it built, its own `ntx_be_encode` output, and the projection of
#             `ntx_be_dict_get` for each key the row asks about.
#   descent   `py_bdecode`, a recursive-descent BEP 3 decoder in this file, written from
#             the specification's clauses.
#   stack     `py_bdecode_stack`, a second decoder of the same grammar with an explicit
#             value stack instead of recursion, written separately so that the two can
#             disagree. `--check` re-derives every row with this one.
#
# `agree_bencode` is the gate: any two of the three that differ stop the tool with the
# row's bytes and all three verdicts printed. A disagreement is a bug in an oracle, never
# a row to bend.
#
# The one thing the C cannot be asked about is the node budget. `ntx_be_parse`'s sixth
# argument is `max_size`, and src/proto/ntx_bencode.c:137 uses it to bound a *declared
# string length*, not a node count; there is no C answer for "at most N values". Rows
# whose refusal comes from `max_nodes` are therefore labelled contract-sourced: the C
# accepts them, the spec refuses, and `--check` proves the refusal is the budget's doing
# by re-parsing the same bytes with the budget wide open and getting the value back.
# Two other C divergences are recorded rather than bent into rows: the C sorts dictionary
# keys while encoding (src/proto/ntx_bencode.c:310), and it accepts `-0`
# (src/proto/ntx_bencode.c:56). Neither is what this codec does, so neither is what the
# `encoded` column holds; the rows that show it say so.

BENCODE_DIR = REPO_ROOT / "src" / "proto"
BENCODE_VECTOR_DIR = REPO_ROOT / "test" / "vectors" / "bencode"

# The budgets the C driver's own calls use, so a driver row's verdict is the C's verdict
# and not an artefact of a budget this tool invented.
BENCODE_DEPTH = 32
BENCODE_NODES = 1 << 20

# `testdata` cannot name `Value`: the build graph already has `ntx_bencode` depending on
# `testdata`, so a `use` would be a cycle. The expected value is therefore a mirror of the
# shape, which `tests.rt` converts into a `Value` and hands to `decode`. A dictionary entry
# is kind `n`: its key is `bytes` and its single child is its value.
BENCODE_ROW_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct BNode { pub kind: &'static [u8], pub int: i64, pub bytes: &'static [u8],"
    " pub kids: &'static [BNode] }\n\n"
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct BGet { pub key: &'static [u8], pub encoded: &'static [u8] }\n\n"
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct BencodeKat { pub name: &'static [u8], pub input: &'static [u8],"
    " pub max_depth: usize, pub max_nodes: usize, pub accept: bool,"
    " pub want: &'static [BNode], pub sorted: bool, pub encoded: &'static [u8],"
    " pub gets: &'static [BGet], pub budget_only: bool }"
)

# The i64 window, on the magnitude with the sign already taken into account: `i64::MIN`
# is 2**63 wide and decodes, the positive 2**63 does not. specs/Lib.antt's header has the
# reasoning; the wire can never carry more than 20 digits before the range test bites.
BENCODE_MAX_DIGITS = 20
BENCODE_MAX_I64 = 2**63 - 1
BENCODE_MIN_MAGNITUDE = 2**63

I, E, L, D, COLON, MINUS, ZERO = 0x69, 0x65, 0x6C, 0x64, 0x3A, 0x2D, 0x30


@dataclass(frozen=True)
class BencodeRow:
    """One row: the bytes, the two budgets, and what the three opinions said.

    `value` is the decoded value (`None` when the row is refused), `projection` the text
    all three decoders' trees have to render to, `encoded` the canonical BEP 3 encoding
    of `value` with the dictionary order the input had -- which is what `encode` owes, and
    is not what the C's `ntx_be_encode` returns for an unsorted dict."""

    name: str
    data: bytes
    max_depth: int
    max_nodes: int
    origin: str
    value: tuple | None
    projection: str
    encoded: bytes
    sorted_: bool
    gets: tuple = ()
    budget_only: bool = False
    # A contract-sourced row is refused by the node budget alone, so its own budgets say nothing about
    # the value and `value` is empty -- yet `tests.rt`'s node-budget test decodes those very bytes again
    # at its widest budgets (`WIDE_DEPTH`/`WIDE_NODES`) and compares the width and the re-encode. `wide`
    # is the same bytes at `BENCODE_DEPTH`/`BENCODE_NODES`, which are those two numbers, and is what such
    # a row's `want`, `encoded` and `sorted` come from. Both decoders have to agree on it and consume the
    # whole buffer, or the tool stops.
    wide: tuple | None = None
    c_divergence: str = ""
    c_line: str = ""


# --- the grammar, twice -------------------------------------------------------
#
# A value is one of `("i", int)`, `("s", bytes)`, `("l", [value, ...])` and
# `("d", [(key, value), ...])`, keys being raw bytes. Both decoders answer the *front-value*
# question -- value and how many bytes it took -- and the caller applies the budgets and the
# nothing-left-over rule, which is `complete` in specs/Lib.antt: `count_nodes v <= max_nodes`,
# `count_depth v <= max_depth` and `n == length bs`.


def _digits_ok(ds: bytes) -> bool:
    """BEP 3's count: at least one digit, all of them `0`-`9`, and no leading zero unless the
    run is a lone `0` -- which is the empty string's count."""
    if not ds or any(c < ZERO or c > 0x39 for c in ds):
        return False
    return not (len(ds) > 1 and ds[0] == ZERO)


def py_bdecode(bs: bytes) -> tuple[tuple | None, int]:
    """The front value at the start of `bs`, and how many bytes it took; `(None, 0)` when
    `bs` does not begin with a value. Written from BEP 3's clauses: an integer's digits are
    optional-sign digits with no `-0`, no leading zero and no empty run, a string's count is
    digits that may not name more bytes than follow, and a container ends at the first `e`
    that its own items leave behind. Every answer is an absolute position in `bs`, which is
    what makes `n == length bs` the whole-buffer test `complete` states."""

    def value(at: int) -> tuple[tuple | None, int]:
        if at >= len(bs):
            return None, 0
        c = bs[at]
        if c == I:
            end = bs.find(E, at + 1)
            if end < 0:
                return None, 0
            ds = bs[at + 1 : end]
            neg = ds[:1] == b"-"
            mag = ds[1:] if neg else ds
            if not mag or not all(ZERO <= d <= 0x39 for d in mag) or MINUS in mag:
                return None, 0
            if len(mag) > 1 and mag[0] == ZERO:
                return None, 0
            if len(mag) > BENCODE_MAX_DIGITS:
                return None, 0
            n = int(mag)
            if neg and n == 0:
                return None, 0
            if n > (BENCODE_MIN_MAGNITUDE if neg else BENCODE_MAX_I64):
                return None, 0
            return ("i", -n if neg else n), end + 1
        if ZERO <= c <= 0x39:
            colon = bs.find(COLON, at)
            if colon < 0:
                return None, 0
            ds = bs[at:colon]
            if not _digits_ok(ds):
                return None, 0
            n = int(ds)
            data = colon + 1
            if len(bs) - data < n:
                return None, 0
            return ("s", bs[data : data + n]), data + n
        if c in (L, D):
            at += 1
            items: list = []
            entries: list = []
            while True:
                if at >= len(bs):
                    return None, 0
                if bs[at] == E:
                    return (("l", items) if c == L else ("d", entries)), at + 1
                if c == D:
                    key, at = value(at)
                    if key is None or key[0] != "s":
                        return None, 0
                    val, at = value(at)
                    if val is None:
                        return None, 0
                    entries.append((key[1], val))
                else:
                    val, at = value(at)
                    if val is None:
                        return None, 0
                    items.append(val)
        return None, 0

    return value(0)


def py_bdecode_stack(bs: bytes) -> tuple[tuple | None, int]:
    """The same grammar, read with an explicit stack instead of recursion, written from the
    specification a second time so that a slip in `py_bdecode` has somewhere to show up. One
    frame per container being read, each carrying what it has collected and, for a
    dictionary, the key that is waiting for its value: a dictionary that ends with a key
    still waiting is as malformed as one whose key is not a string."""
    stack: list[list] = []
    done: list[tuple] = []
    at = 0

    def commit(val: tuple) -> None:
        if not stack:
            done.append(val)
            return
        kind, box, waiting = stack[-1]
        if kind == "l":
            box.append(val)
        elif waiting[0] is None:
            if val[0] != "s":
                broken.append(True)
            waiting[0] = val[1]
        else:
            box.append((waiting[0], val))
            waiting[0] = None

    broken: list[bool] = []
    while not done and not broken:
        if at >= len(bs):
            break
        c = bs[at]
        if c == I:
            end = bs.find(E, at + 1)
            if end < 0:
                break
            ds = bs[at + 1 : end]
            neg = ds[:1] == b"-"
            mag = ds[1:] if neg else ds
            if not mag or not all(ZERO <= d <= 0x39 for d in mag) or MINUS in mag:
                break
            if (len(mag) > 1 and mag[0] == ZERO) or len(mag) > BENCODE_MAX_DIGITS:
                break
            n = int(mag)
            if (neg and n == 0) or n > (BENCODE_MIN_MAGNITUDE if neg else BENCODE_MAX_I64):
                break
            at = end + 1
            commit(("i", -n if neg else n))
            continue
        if ZERO <= c <= 0x39:
            colon = bs.find(COLON, at)
            if colon < 0:
                break
            ds = bs[at:colon]
            if not _digits_ok(ds):
                break
            n = int(ds)
            data = colon + 1
            if len(bs) - data < n:
                break
            at = data + n
            commit(("s", bs[data : data + n]))
            continue
        if c in (L, D):
            stack.append(["l" if c == L else "d", [], [None]])
            at += 1
            continue
        if c == E:
            if not stack:
                break
            kind, box, waiting = stack.pop()
            if waiting[0] is not None:
                break
            at += 1
            commit(("l", box) if kind == "l" else ("d", box))
            continue
        break
    if done and not stack and not broken:
        return done[0], at
    return None, 0


def py_count_nodes(v: tuple) -> int:
    """`specs.count_nodes`: one for the node itself, plus one per dict entry and its value."""
    if v[0] in ("i", "s"):
        return 1
    if v[0] == "l":
        return 1 + sum(py_count_nodes(x) for x in v[1])
    return 1 + sum(1 + py_count_nodes(val) for _, val in v[1])


def py_count_depth(v: tuple) -> int:
    """`specs.count_depth`: zero for a leaf, one more than the deepest child otherwise."""
    if v[0] in ("i", "s"):
        return 0
    kids = [x for x in v[1]] if v[0] == "l" else [val for _, val in v[1]]
    return 1 + max([py_count_depth(k) for k in kids], default=0)


def py_sorted(v: tuple) -> bool:
    """BEP 3: "The keys are ... in sorted order" -- byte order, ascending, and strict, so a
    duplicated key is not sorted. Nested containers count too."""
    if v[0] in ("i", "s"):
        return True
    if v[0] == "l":
        return all(py_sorted(x) for x in v[1])
    keys = [k for k, _ in v[1]]
    return all(a < b for a, b in zip(keys, keys[1:])) and all(
        py_sorted(val) for _, val in v[1]
    )


def py_encode(v: tuple) -> bytes:
    """BEP 3's encoding of `v`, in the order the value has -- `encode`'s promise, which is
    not the C's `ntx_be_encode` for a dictionary whose keys are out of order."""
    if v[0] == "i":
        return b"i" + str(v[1]).encode() + b"e"
    if v[0] == "s":
        return str(len(v[1])).encode() + b":" + v[1]
    if v[0] == "l":
        return b"l" + b"".join(py_encode(x) for x in v[1]) + b"e"
    return (
        b"d"
        + b"".join(py_encode(("s", k)) + py_encode(val) for k, val in v[1])
        + b"e"
    )


def bencode_gets(v: tuple) -> tuple[tuple[bytes, tuple, bytes], ...]:
    """The lookups a row's dictionary invites: one per distinct key, in the order the keys first
    appear, each with the value the first entry under that key holds. BEP 3 says nothing about a key
    appearing twice, so this is the first-match rule `ntx_be_dict_get` (src/proto/ntx_bencode.c:276)
    and `dict_get` both answer with, and it is what the row's `gets` column records."""
    if v is None or v[0] != "d":
        return ()
    out, seen = [], []
    for key, val in v[1]:
        if key not in seen:
            seen.append(key)
            out.append((key, val, py_encode(val)))
    return tuple(out)


def askable(key: bytes) -> bool:
    """`ntx_be_dict_get` takes a C string, so a key with a NUL in it, or a control byte, is one the
    driver cannot ask about. No row's keys are; the check would rather notice than pass quietly."""
    return bool(key) and all(0x21 <= k <= 0x7E for k in key)


def py_projection(v: tuple | None) -> str:
    """A value as text, so two decoders' trees can be compared without comparing Python
    objects: `i42`, `s68656c6c6f`, `l(i1 s61)`, `d(61:i1;62:s62)`. Bytes are hex, so no
    value can write a delimiter it does not mean."""
    if v is None:
        return "-"
    if v[0] == "i":
        return f"i{v[1]}"
    if v[0] == "s":
        return "s" + v[1].hex()
    if v[0] == "l":
        return "l(" + " ".join(py_projection(x) for x in v[1]) + ")"
    return "d(" + ";".join(k.hex() + ":" + py_projection(val) for k, val in v[1]) + ")"


def _complete(v: tuple | None, n: int, bs: bytes, max_depth: int, max_nodes: int) -> tuple[tuple | None, int]:
    """`specs.complete` applied to one decoder's answer: the value has to take the whole
    buffer and fit both budgets, or there is no answer for this buffer."""
    if v is None or n != len(bs):
        return None, 0
    if py_count_nodes(v) > max_nodes or py_count_depth(v) > max_depth:
        return None, n
    return v, n


def py_decodes(bs: bytes, max_depth: int, max_nodes: int) -> tuple[tuple | None, int]:
    """`specs.complete` through the recursive-descent decoder."""
    return _complete(*py_bdecode(bs), bs, max_depth, max_nodes)


def py_decodes_stack(bs: bytes, max_depth: int, max_nodes: int) -> tuple[tuple | None, int]:
    """`specs.complete` through the stack decoder."""
    return _complete(*py_bdecode_stack(bs), bs, max_depth, max_nodes)


# --- the compiled C, asked ----------------------------------------------------

BENCODE_DRIVER_C = r"""
/* Written by gen_vectors.py into a throwaway file; src/ is read-only.
 *
 * One row per stdin line: max_depth,max_nodes,hex[,hex-key]*. Prints, tab separated: the
 * verdict, the bytes ntx_be_parse consumed, a projection of the tree it built, its own
 * ntx_be_encode output, and the projection of ntx_be_dict_get for each key asked for (`-`
 * where that key is not in the top-level dictionary). Keys arrive as C strings, so a key
 * with a NUL in it is not asked about; no row's keys are. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ntx_bencode.h"

static void put_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static void proj(const ntx_be *b) {
  switch (b->t) {
    case NTX_BE_INT:
      printf("i%lld", (long long) b->i);
      break;
    case NTX_BE_STR:
      putchar('s');
      put_hex(b->sp, b->sn);
      break;
    case NTX_BE_LIST:
      fputs("l(", stdout);
      for (size_t i = 0; i < b->ne; i++) {
        if (i) putchar(' ');
        proj(b->el[i]);
      }
      putchar(')');
      break;
    case NTX_BE_DICT:
      fputs("d(", stdout);
      for (size_t i = 0; i < b->nd; i++) {
        if (i) putchar(';');
        put_hex(b->k[i]->sp, b->k[i]->sn);
        putchar(':');
        proj(b->v[i]);
      }
      putchar(')');
      break;
  }
}

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
  size_t n = 0;
  for (size_t i = 0; s[i] && s[i + 1]; i += 2) {
    if (n >= cap) break;
    char pair[3] = {s[i], s[i + 1], 0};
    out[n++] = (uint8_t) strtoul(pair, NULL, 16);
  }
  return n;
}

int main(void) {
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
  while ((len = getline(&line, &cap, stdin)) != -1) {
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
    if (len == 0) continue;
    char *fields[64];
    size_t nf = 0;
    for (char *p = strtok(line, ","); p != NULL && nf < 64; p = strtok(NULL, ",")) {
      fields[nf++] = p;
    }
    if (nf < 3) {
      printf("bad\n");
      continue;
    }
    int depth = atoi(fields[0]);
    size_t max_size = (size_t) strtoull(fields[1], NULL, 10);
    size_t want = strlen(fields[2]) / 2;
    uint8_t *buf = (uint8_t *) malloc(2 * want + 2);
    size_t n = unhex(fields[2], buf, want + 1);
    ntx_be root;
    size_t consumed = 0;
    if (ntx_be_parse(buf, n, &root, &consumed, depth, max_size) != 0) {
      printf("reject\n");
      free(buf);
      continue;
    }
    printf("ok\t%zu\t", consumed);
    proj(&root);
    putchar('\t');
    size_t ocap = 4 * n + 4096;
    uint8_t *obuf = (uint8_t *) malloc(ocap);
    size_t written = 0;
    if (ntx_be_encode(&root, obuf, ocap, &written) != 0) {
      printf("ENCERR");
    } else {
      put_hex(obuf, written);
    }
    for (size_t f = 3; f < nf; f++) {
      putchar('\t');
      uint8_t key[512];
      size_t kn = unhex(fields[f], key, sizeof key - 1);
      key[kn] = 0;
      const ntx_be *v = ntx_be_dict_get(&root, (const char *) key);
      if (v == NULL) putchar('-'); else proj(v);
    }
    putchar('\n');
    ntx_be_free(&root);
    free(obuf);
    free(buf);
  }
  free(line);
  return 0;
}
"""


BENCODE_C_MAX_SIZE = 1 << 20


def cc_bencode(rows: list[BencodeRow]) -> list[str]:
    """One driver run for every row: the C's verdict, consumption, projection, re-encode and
    dictionary lookups, as raw tab-separated lines in row order.

    The driver's third field is `ntx_be_parse`'s `max_size`, which src/proto/ntx_bencode.c:137
    spends on a declared string length -- it is not this codec's node budget, and a row asking
    for one node must not be handed `1` there or the C would refuse a four-byte string. The
    C is therefore always asked with `BENCODE_C_MAX_SIZE`; the row's own `max_nodes` is what
    the Rattle test passes."""
    lines = []
    for r in rows:
        fields = [str(r.max_depth), str(BENCODE_C_MAX_SIZE), r.data.hex()]
        for key, _ in r.gets:
            if askable(key):
                fields.append(key.hex())
        lines.append(",".join(fields))
    out = _cc_run(BENCODE_DRIVER_C, ["ntx_bencode.c"], lines, root=BENCODE_DIR)
    out = [ln for ln in out if ln.strip()]
    if len(out) != len(rows):
        sys.exit(f"error: the bencode driver answered {len(out)} rows for {len(rows)}")
    return out


def agree_bencode(row: BencodeRow, c_line: str) -> None:
    """Every source that spoke must agree, or the tool stops with the bytes and all three
    verdicts printed. A row may carry one exception, `c_divergence`, and it has to say why:
    the C's verdict is then expected to differ from the spec's -- there is no reading of
    src/proto/ntx_bencode.c:56 that makes `-0` an integer, and the C has no node budget to
    refuse one -- and the label goes stale the moment the two agree again. The two Python
    decoders never get an exception: they are both written from BEP 3 and have no excuse."""
    v, _ = py_decodes(row.data, row.max_depth, row.max_nodes)
    descent = py_projection(v) if v is not None else "-"
    sv, _ = py_decodes_stack(row.data, row.max_depth, row.max_nodes)
    stack = py_projection(sv) if sv is not None else "-"
    parts = c_line.split("\t")
    c_verdict = parts[0]
    c_said = parts[2] if c_verdict == "ok" else "-"
    # The C is only asked to agree about the *value* where it reached one; a labelled row is
    # exactly one where it never got that far, or got there by a route BEP 3 rules out.
    opinions = (("descent", descent), ("stack", stack))
    if (c_verdict == "ok") == (row.value is not None):
        opinions += (("c", c_said),)
    for label, said in opinions:
        if said != row.projection:
            sys.exit(
                f"error: {row.name} ({row.data.hex()}): {label} says {said!r}, the agreed value"
                f" is {row.projection!r}\n"
                f"  c       {c_line}\n  descent {descent}\n  stack   {stack}"
            )
    differs = (c_verdict == "ok") != (row.value is not None)
    if differs and not row.c_divergence:
        sys.exit(
            f"error: {row.name} ({row.data.hex()}): the C says {c_verdict}, the spec says"
            f" {'ok' if row.value is not None else 'reject'}, and the row explains nothing\n"
            f"  c       {c_line}\n  descent {descent}\n  stack   {stack}"
        )
    if not differs and row.c_divergence:
        sys.exit(
            f"error: {row.name} ({row.data.hex()}): labelled as a C divergence"
            f" ({row.c_divergence!r}) and yet the C now agrees with the spec ({c_line})"
        )
    if differs and row.budget_only:
        wide, _ = py_decodes(row.data, 1000, 1000000)
        if wide is None:
            sys.exit(
                f"error: {row.name} ({row.data.hex()}) is labelled contract-sourced but the spec"
                f" refuses it with every budget open, so the refusal is not the budget's"
            )
    if c_verdict == "ok" and row.value is not None:
        def first(key: bytes) -> tuple | None:
            for k, val in row.value[1]:
                if k == key:
                    return val
            return None

        asked = [(key, first(key)) for key, _ in row.gets if askable(key)]
        if len(parts) != 4 + len(asked):
            sys.exit(
                f"error: {row.name}: the driver answered for {len(asked)} lookups with"
                f" {c_line!r}"
            )
        for i, (key, val) in enumerate(asked):
            if parts[4 + i] != py_projection(val):
                sys.exit(
                    f"error: {row.name}: ntx_be_dict_get({key!r}) is {parts[4 + i]!r}, the"
                    f" decoders say {py_projection(val)!r}"
                )
        if int(parts[1]) != len(row.data):
            sys.exit(f"error: {row.name}: the C consumed {parts[1]} of {len(row.data)} bytes")
        if row.sorted_ and parts[3] != row.encoded.hex():
            sys.exit(
                f"error: {row.name}: the C's own encode is {parts[3]}, this codec's is"
                f" {row.encoded.hex()} and the keys are sorted, so they must match"
            )


# --- the rows -----------------------------------------------------------------

# The 13 fixtures the C driver reads, at the budgets its own calls use, plus the edges a
# fixture set never has: both i64 ends and the two steps past them, `-0`, a leading zero, a
# count that names bytes that are not there, a count with a `-` or a leading zero, the empty
# string, an empty key, the depth boundary, and the two rows the node budget alone refuses.
# `budget_only` marks the rows `ntx_be_parse` accepts because it has no node budget.
BENCODE_EXTRAS: list[tuple] = [
    ("i64-max", b"i9223372036854775807e", BENCODE_DEPTH, BENCODE_NODES,
     "BEP 3's integers, the largest i64", False,
     "the C's overflow guard is `(INT64_MAX - 9) / 10`, which floors to 922337203685477579 "
     "and so refuses every magnitude above 9223372036854775799, this one included "
     "(src/proto/ntx_bencode.c:79)"),
    ("i64-min", b"i-9223372036854775808e", BENCODE_DEPTH, BENCODE_NODES,
     "BEP 3's integers, the smallest i64: 2**63 wide under a sign, which is why the "
     "range test here is on the magnitude", False,
     "the C's overflow guard refuses the 19-digit magnitude before the sign is applied "
     "(src/proto/ntx_bencode.c:79), so i64::MIN is outside what it will store"),
    ("i64-overflow", b"i9223372036854775808e", BENCODE_DEPTH, BENCODE_NODES,
     "one past i64::MAX: the C reaches it by signed overflow (src/proto/ntx_bencode.c:79)",
     False),
    ("i64-underflow", b"i-9223372036854775809e", BENCODE_DEPTH, BENCODE_NODES,
     "one past i64::MIN", False),
    ("too-many-digits", b"i" + b"9" * 21 + b"e", BENCODE_DEPTH, BENCODE_NODES,
     "a digit run longer than any i64: refused before it is weighed", False),
    ("neg-zero", b"i-0e", BENCODE_DEPTH, BENCODE_NODES,
      "BEP 3: no integer carries a sign with no digit behind it and none carries a leading "
      "zero", False,
      "the C takes the sign and stores minus zero anyway (src/proto/ntx_bencode.c:56, :87)"),
    ("leading-zero", b"i07e", BENCODE_DEPTH, BENCODE_NODES,
     "BEP 3: an integer's digits have no leading zeros", False),
    ("leading-zero-two", b"i007e", BENCODE_DEPTH, BENCODE_NODES,
     "the same guard with two zeros in front: a zero is a whole digit run, never a prefix "
     "of one", False),
    ("zero", b"i0e", BENCODE_DEPTH, BENCODE_NODES, "BEP 3's integer zero", False),
    ("no-terminator", b"i42", BENCODE_DEPTH, BENCODE_NODES,
     "an integer with no `e` (BEP 3: an integer is i, digits, e)", False),
    ("int-no-digits", b"ie", BENCODE_DEPTH, BENCODE_NODES,
     "an integer with no digits at all", False),
    ("int-minus-alone", b"i-e", BENCODE_DEPTH, BENCODE_NODES,
     "a sign with no digits behind it", False),
    ("int-two-signs", b"i--1e", BENCODE_DEPTH, BENCODE_NODES,
     "a second sign, which is not a digit", False),
    ("truncated", b"4:abc", BENCODE_DEPTH, BENCODE_NODES,
     "a count that names a byte that is not there (BEP 3: len is the number of bytes that "
     "follow)", False),
    ("truncated-mid", b"l4:abc4:abcde", BENCODE_DEPTH, BENCODE_NODES,
     "the same, one string into a list", False),
    ("empty-string", b"0:", BENCODE_DEPTH, BENCODE_NODES,
     "the empty string: `0:` is the one count allowed to start with a zero", False),
    ("count-leading-zero", b"01:x", BENCODE_DEPTH, BENCODE_NODES,
     "a count with a leading zero: `0` is a whole count, never a prefix of one", False),
    ("count-minus", b"-1:x", BENCODE_DEPTH, BENCODE_NODES,
     "a count with a sign: counts are digit strings only", False),
    ("count-no-colon", b"3abc", BENCODE_DEPTH, BENCODE_NODES,
     "a count that never reaches its colon", False),
    ("empty-key", b"d0:0:e", BENCODE_DEPTH, BENCODE_NODES,
     "the empty string as a key: BEP 3 says keys are strings, not non-empty strings", False),
    ("key-not-a-string", b"dli1eei1ee", BENCODE_DEPTH, BENCODE_NODES,
     "a dictionary key that is a list (BEP 3: keys are strings)", False),
    ("dict-no-e", b"d3:foo3:barestill", BENCODE_DEPTH, BENCODE_NODES,
     "a dictionary with no `e`: the trailing bytes are not a terminator", False),
    ("depth1", b"l4:spam4:eggse", 1, BENCODE_NODES,
     "one container deep, at max_depth 1: the budget is <=, so it fits", False),
    ("depth0", b"l4:spam4:eggse", 0, BENCODE_NODES,
     "the same bytes at max_depth 0: refused, and the C refuses them too", False),
    ("trailing-nodes1", b"l4:spam4:eggse", BENCODE_DEPTH, 1,
     "contract-sourced: max_nodes 1, where the C has no node budget (its max_size bounds a "
     "declared string length only, src/proto/ntx_bencode.c:137)", True),
    ("nodes-mid", bytes.fromhex("64333a636f6c6c343a7370616d65333a666f6f6934326565"),
     BENCODE_DEPTH, 2,
     "contract-sourced: a whole dictionary in the budget's middle, refused by the node "
     "count, not by the grammar", True),
    ("string-in-list", b"l3:abc3:dege", BENCODE_DEPTH, BENCODE_NODES,
     "a string whose count names fewer bytes than follow it: legal inside a list, and the "
     "list's `e` is where the items end", False),
    ("dash-after-terminator", b"i-12e-x", BENCODE_DEPTH, BENCODE_NODES,
     "the class `occurs_in` used to over-read: a signed integer whose digit run is `[2, 4)`, "
     "with a `-` at index 5 -- one byte past the `e`. The C stops its terminator scan at the "
     "first `e` (src/proto/ntx_bencode.c:47) and weighs only `[s, e)` (:72), so the dash is "
     "invisible to the integer arm and the trailing bytes are what refuses the row; verdict "
     "from the C probe and both BEP 3 decoders, like every other row. It is here because the "
     "spec's own dash window once reached that byte and refused an integer the C takes -- see "
     "`occurs_in-window-is-a-window` in crates/ntx_bencode/proofs/Lib.antt", False),
]


def bencode_rows(repo: Path) -> list[BencodeRow]:
    """Every row, in file order: the C driver's 13 fixtures, then the edges."""
    rows: list[BencodeRow] = []
    for path in sorted(BENCODE_VECTOR_DIR.glob("*.encoded")):
        rows.append(
            BencodeRow(
                name=path.stem,
                data=path.read_bytes(),
                max_depth=BENCODE_DEPTH,
                max_nodes=BENCODE_NODES,
                origin=f"test/vectors/bencode/{path.name}",
                value=None,
                projection="",
                encoded=b"",
                sorted_=False,
                budget_only=False,
            )
        )
    for extra in BENCODE_EXTRAS:
        name, data, depth, nodes, origin, budget_only = extra[:6]
        divergence = extra[6] if len(extra) > 6 else ""
        if budget_only and not divergence:
            divergence = (
                "the C has no node budget at all: max_size bounds a declared string length"
                " only (src/proto/ntx_bencode.c:137)"
            )
        rows.append(
            BencodeRow(
                name=name,
                data=data,
                max_depth=depth,
                max_nodes=nodes,
                origin=origin,
                value=None,
                projection="",
                encoded=b"",
                sorted_=False,
                budget_only=budget_only,
                c_divergence=divergence,
            )
        )
    # The decoders first, so the C is asked about the keys the value actually has.
    for i, r in enumerate(rows):
        v, _ = py_decodes(r.data, r.max_depth, r.max_nodes)
        sv, _ = py_decodes_stack(r.data, r.max_depth, r.max_nodes)
        if (v is None) != (sv is None) or (v is not None and py_projection(v) != py_projection(sv)):
            sys.exit(f"error: {r.name}: the two decoders disagree on {r.data.hex()}\n"
                     f"  descent {py_projection(v)}\n  stack   {py_projection(sv)}")
        if v is None:
            rows[i] = replace(r, value=None, projection="-", encoded=b"", sorted_=False)
            continue
        rows[i] = replace(
            r,
            value=v,
            projection=py_projection(v),
            encoded=py_encode(v),
            sorted_=py_sorted(v),
            gets=tuple((k, e) for k, _, e in bencode_gets(v)),
        )
    lines = cc_bencode(rows)
    rows = [replace(r, c_line=line) for r, line in zip(rows, lines)]
    for r in rows:
        agree_bencode(r, r.c_line)
    # A contract-sourced row is the node budget's doing alone: its own budgets refuse it, so the row as
    # built above carries no value, and the node-budget test's second question -- the same bytes at the
    # widest budgets -- would be comparing `encode` against nothing. Those budgets are `BENCODE_DEPTH`
    # and `BENCODE_NODES`, the two numbers `tests.rt` calls `WIDE_DEPTH` and `WIDE_NODES`, so the value
    # they answer with is recorded here, from both decoders, whole buffer, or the tool stops.
    for i, r in enumerate(rows):
        if not r.budget_only:
            continue
        wide, wn = py_decodes(r.data, BENCODE_DEPTH, BENCODE_NODES)
        swide, sn = py_decodes_stack(r.data, BENCODE_DEPTH, BENCODE_NODES)
        if (wide is None or swide is None or wn != len(r.data) or sn != len(r.data)
                or py_projection(wide) != py_projection(swide)):
            sys.exit(f"error: {r.name} ({r.data.hex()}) is labelled contract-sourced, and the widest"
                     f" budgets {BENCODE_DEPTH}/{BENCODE_NODES} do not answer with one value that fills"
                     f" the buffer: descent {py_projection(wide)} took {wn},"
                     f" stack {py_projection(swide)} took {sn}")
        rows[i] = replace(r, wide=wide, encoded=py_encode(wide), sorted_=py_sorted(wide))
    return rows


# --- emitting -----------------------------------------------------------------

def bencode_node(v: tuple) -> str:
    """One `BNode`, on a line: the four kinds the codec's `Value` has, and `n` for a
    dictionary entry, whose key is `bytes` and whose single child is its value. `testdata`
    cannot name `Value` itself -- it sits under `ntx_bencode` in the build graph -- so this
    is the shape the test converts and hands to `decode`."""
    if v[0] == "i":
        return f"BNode {{ kind: {byte_literal(b'i', ' ')}, int: {v[1]}, bytes: &[], kids: &[] }}"
    if v[0] == "s":
        return f"BNode {{ kind: {byte_literal(b's', ' ')}, int: 0, bytes: {byte_literal(v[1], ' ')}, kids: &[] }}"
    if v[0] == "l":
        kids = ", ".join(bencode_node(x) for x in v[1])
        return f"BNode {{ kind: {byte_literal(b'l', ' ')}, int: 0, bytes: &[], kids: &[{kids}] }}"
    kids = ", ".join(
        "BNode { kind: %s, int: 0, bytes: %s, kids: &[%s] }"
        % (byte_literal(b"n", " "), byte_literal(k, " "), bencode_node(val))
        for k, val in v[1]
    )
    return f"BNode {{ kind: {byte_literal(b'd', ' ')}, int: 0, bytes: &[], kids: &[{kids}] }}"


def bencode_case(r: BencodeRow) -> tuple[str, str]:
    """One `BencodeKat` and the comment that names where its bytes and its verdicts came from."""
    # `want` is the value the row's own budgets answer with -- except for a contract-sourced row, whose
    # own budgets are the node budget's refusal: what that row has to say about a value is what the
    # widest budgets answer with, which is what the node-budget test decodes and re-encodes.
    shown = r.value if r.value is not None else r.wide
    want = f"&[{bencode_node(shown)}]" if shown is not None else "&[]"
    body = (
        "BencodeKat {\n"
        f"        name: {byte_literal(r.name.encode(), '        ')},\n"
        f"        input: {byte_literal(r.data, '        ')},\n"
        f"        max_depth: {r.max_depth},\n"
        f"        max_nodes: {r.max_nodes},\n"
        f"        accept: {'true' if r.value is not None else 'false'},\n"
        f"        want: {want},\n"
        f"        sorted: {'true' if r.sorted_ else 'false'},\n"
        f"        encoded: {byte_literal(r.encoded, '        ')},\n"
        "        gets: &["
        + ", ".join(
            "BGet { key: %s, encoded: %s }"
            % (byte_literal(k, " "), byte_literal(e, " ")) for k, e in r.gets
        )
        + "],\n"
        f"        budget_only: {'true' if r.budget_only else 'false'},\n"
        "    }"
    )
    label = f"{r.name} -- {r.origin} -- c {r.c_line.split(chr(9))[0]}"
    if r.budget_only:
        label += (", contract-sourced (max_nodes: the C has no node budget); want, sorted and encoded"
                  f" are the value at the widest budgets {BENCODE_DEPTH}/{BENCODE_NODES}")
    return label, body


BENCODE_SOURCES = [
    "test/vectors/bencode/*.encoded",
    "src/proto/ntx_bencode.c",
    "BEP 3 (bittorrent.org/beps/bep_0003.html)",
]

BENCODE_NOTES = [
    "one row per BEP 3 input: the verdict, the whole expected value, the key order and",
    "the encoding that must come back out. Three sources per row: ntx_be_parse compiled",
    "from src/proto/ntx_bencode.c, this tool's recursive-descent decoder, and its stack",
    "decoder; --check re-derives every row with the stack decoder and the C again.",
    "accept: false rows carry an empty want and encoded, except the contract-sourced ones the",
    "spec's node budget alone refuses: those carry the value the widest budgets answer with,",
    "which is the one the node-budget test decodes, and are labelled as such above the row.",
]


def bencode_blocks(rows: list[BencodeRow]) -> list[Block]:
    return [Block(BENCODE_ROW_STRUCT, "BencodeKat", "BENCODE_KATS",
                  [bencode_case(r) for r in rows])]


def extract_bencode(repo: Path) -> tuple[list[Block], list[str], list[str]]:
    return bencode_blocks(bencode_rows(repo)), BENCODE_SOURCES, BENCODE_NOTES


def bencode_text(rows: list[BencodeRow]) -> str:
    return emit("bencode", bencode_blocks(rows), BENCODE_SOURCES, BENCODE_NOTES)


# --- --check ------------------------------------------------------------------

def bencode_rows_from_rt(text: str) -> list[tuple]:
    """The rows of the generated `BENCODE_KATS`, read back: name, input, budgets, verdict,
    value (in the tuple grammar above), sorted and encoded. The inverse of `bencode_case`,
    which is what makes `--check` a reading of the emitted file."""
    m = re.search(r"pub const BENCODE_KATS: &\[BencodeKat\] = &\[(.*?)\n\];", text, re.S)
    if not m:
        sys.exit("error: the generated file has no BENCODE_KATS: &[BencodeKat]")
    bodies = re.findall(r"BencodeKat \{(.*?)\n    \}", m.group(1), re.S)
    if not bodies:
        sys.exit("error: BENCODE_KATS is empty")
    out = []
    for row in bodies:
        hit = re.search(r"\bname:\s*&?\[([^\]]*)\]", row, re.S)
        name = rt_bytes(hit.group(1)).decode()
        hit = re.search(r"\binput:\s*&?\[([^\]]*)\]", row, re.S)
        data = rt_bytes(hit.group(1))
        depth = int(re.search(r"\bmax_depth:\s*(\d+)", row).group(1))
        nodes = int(re.search(r"\bmax_nodes:\s*(\d+)", row).group(1))
        accept = "accept: true" in row
        sorted_ = re.search(r"\bsorted:\s*(true|false)", row).group(1) == "true"
        hit = re.search(r"\bencoded:\s*&?\[([^\]]*)\]", row, re.S)
        encoded = rt_bytes(hit.group(1))
        # The `want:` value is the only field with braces in it, and `sorted:` is the field
        # after it, so this stops at the right place however deeply the tree nests.
        hit_want = re.search(r"\bwant:\s*(.*),\s*\bsorted:", row, re.S)
        budget_only = re.search(r"\bbudget_only:\s*(true|false)", row).group(1) == "true"
        hit = re.search(r"\bgets:\s*(.*),\s*\bbudget_only:", row, re.S)
        gets = tuple(
            (
                rt_bytes(re.search(r"key:\s*&?\[([^\]]*)\]", item, re.S).group(1)),
                rt_bytes(re.search(r"encoded:\s*&?\[([^\]]*)\]", item, re.S).group(1)),
            )
            for item in _split_nodes(hit.group(1).lstrip("&[").rstrip("]"))
            if item.strip()
        )
        # A contract-sourced row is refused by its own budgets, so `accept` is false and yet its `want:`
        # is not empty: it holds the value at the widest budgets, which is the one the node-budget test
        # decodes. Read it back whenever the row carries one.
        out.append((name, data, depth, nodes, accept,
                    _read_node(hit_want.group(1)) if accept or budget_only else None, sorted_,
                    encoded, gets, budget_only))
    return out


def _read_node(text: str) -> tuple:
    """One `BNode { ... }`, possibly nested, back into the tuple grammar. A row's whole
    `want:` field is `&[node]`, so a slice around the single node is unwrapped first."""
    text = text.strip()
    if text.startswith("&["):
        inner = _split_nodes(text[len("&[") : text.rindex("]")])
        assert len(inner) == 1, inner
        text = inner[0].strip()
    kind = rt_bytes(re.search(r"kind:\s*&?\[([^\]]*)\]", text).group(1))
    if kind == b"i":
        return ("i", int(re.search(r"int:\s*(-?\d+)", text).group(1)))
    if kind == b"s":
        return ("s", rt_bytes(re.search(r"bytes:\s*&?\[([^\]]*)\]", text).group(1)))
    hit = re.search(r"kids:\s*&?\[(.*)\]\s*\}$", text, re.S)
    kids = _split_nodes(hit.group(1)) if hit and hit.group(1).strip() else []
    if kind == b"l":
        return ("l", [_read_node(k) for k in kids])
    if kind == b"n":
        key = rt_bytes(re.search(r"bytes:\s*&?\[([^\]]*)\]", text).group(1))
        return ("entry", key, _read_node(kids[0]))
    entries = []
    for k in kids:
        node = _read_node(k)
        assert node[0] == "entry", node
        entries.append((node[1], node[2]))
    return ("d", entries)


def _split_nodes(text: str) -> list[str]:
    """The comma-separated `BNode { ... }` items of a `kids: &[ ... ]`, split at the commas
    between them and not at ones inside a nested node."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == "," and depth == 0:
            if text[start:i].strip():
                out.append(text[start:i])
            start = i + 1
    if text[start:].strip():
        out.append(text[start:])
    return out


def check_bencode(repo: Path, rt: Path) -> int:
    """Re-derive every row from the stack decoder and the compiled C, and compare the whole
    generated file to the one on disk: a verdict, a value, a key order or an encoding that
    has drifted cannot survive the byte-for-byte comparison."""
    text = rt.read_text(encoding="utf-8")
    rows = bencode_rows(repo)
    fails = 0
    again = bencode_text(rows)
    if again != text:
        fails += 1
        a, b = again.splitlines(), text.splitlines()
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print(f"FAIL {rt.name} line {i + 1}:\n  on disk  {y}\n  expected {x}")
                break
        if len(a) != len(b):
            print(f"FAIL {rt.name} has {len(b)} lines, re-deriving gives {len(a)}")
    read = bencode_rows_from_rt(text)
    names = [r[0] for r in read]
    for path in sorted(BENCODE_VECTOR_DIR.glob("*.encoded")):
        if path.stem not in names:
            fails += 1
            print(f"FAIL {rt.name} is missing the C driver's row {path.stem}")
    if len(names) != len(set(names)):
        fails += 1
        print(f"FAIL {rt.name} names a row twice")
    for row, (name, data, depth, nodes, accept, want, sorted_, encoded, gets,
              budget_only) in zip(rows, read):
        v, n = py_bdecode_stack(data)
        if accept != (row.value is not None):
            fails += 1
            print(f"FAIL {name}: the file says accept={accept}, re-deriving says {row.value is not None}")
        if accept:
            if v is None or n != len(data):
                fails += 1
                print(f"FAIL {name}: the stack decoder refuses a row the file accepts")
                continue
            if py_projection(v) != py_projection(want):
                fails += 1
                print(f"FAIL {name}: the stack decoder says {py_projection(v)}, "
                      f"the file says {py_projection(want)}")
            if py_encode(v) != encoded:
                fails += 1
                print(f"FAIL {name}: the stack decoder encodes it as {py_encode(v).hex()}, "
                      f"the file says {encoded.hex()}")
            if py_sorted(v) != sorted_:
                fails += 1
                print(f"FAIL {name}: the stack decoder says sorted={py_sorted(v)}, "
                      f"the file says {sorted_}")
            if py_count_nodes(v) > nodes or py_count_depth(v) > depth:
                fails += 1
                print(f"FAIL {name}: accepted over its budgets {depth}/{nodes}")
        else:
            if v is not None and n == len(data) and py_count_nodes(v) <= nodes \
                    and py_count_depth(v) <= depth:
                fails += 1
                print(f"FAIL {name}: the file rejects it and the stack decoder accepts it")
        if gets != row.gets:
            fails += 1
            print(f"FAIL {name}: the file's lookups are {gets}, re-deriving gives {row.gets}")
        if budget_only != row.budget_only:
            fails += 1
            print(f"FAIL {name}: the file says budget_only={budget_only}, re-deriving says"
                  f" {row.budget_only}")
        if row.budget_only:
            wide, _ = py_decodes(data, 1000, 1000000)
            if wide is None:
                fails += 1
                print(f"FAIL {name}: labelled contract-sourced, but no budget accepts it")
            else:
                # And the value the row carries has to be the one the node-budget test asks for: the same
                # bytes at the two budgets `tests.rt` calls `WIDE_DEPTH` and `WIDE_NODES`, which are
                # `BENCODE_DEPTH` and `BENCODE_NODES`. That test decodes the row at its own budgets and
                # again at those, and compares the width and the re-encode, so an empty `encoded` or a
                # `sorted` from nowhere is a premise the test would fail on rather than a fact it checks.
                swide, sn = py_decodes_stack(data, BENCODE_DEPTH, BENCODE_NODES)
                if (swide is None or sn != len(data) or py_projection(swide) != py_projection(want)
                        or py_encode(swide) != encoded or py_sorted(swide) != sorted_):
                    fails += 1
                    print(f"FAIL {name}: labelled contract-sourced, and the file's want, sorted and"
                          f" encoded are not the whole-buffer value at the widest budgets"
                          f" {BENCODE_DEPTH}/{BENCODE_NODES}: {py_projection(swide)} took {sn}")
    print(f"{len(read)} rows, {fails} failure(s)")
    return 1 if fails else 0


# --- magnet -------------------------------------------------------------------
#
# BEP 9's `magnet:` URI, read off the specification text and never off
# src/proto/ntx_magnet.c. BEP 9's section "magnet URI format" is what the shapes come from: `xt` is
# mandatory, its value is `urn:btih:` + "hex encoded, for a total of 40 characters" or "the 32
# character base32 encoded info-hash", `dn` is the name, and "multiple tr entries" are allowed.
# `btmh` and the `1220` prefix are not in BEP 9 and are not in BEP 52 either -- this tool fetched
# BEP 52 and it names neither `magnet:` nor `btmh` nor `1220` -- so that shape is cited to
# docs/protocol.md and to the C's own header, and is called out as client convention below.
#
# Three opinions per row, each named for what it is:
#
#   c         the compiled C. `ntx_magnet_parse` from src/proto/ntx_magnet.c, driven by
#             MAGNET_DRIVER_C below: the verdict and a projection of the whole `ntx_magnet` it
#             filled (`v1=..;v2=..;dn=..;tr=..,..;ws=..,..`, `-` where a field was not set).
#   descent `py_magnet`, one pass over the pieces as BEP 9's prose reads, with RFC 3986's rule
#             that an escape is three characters with two hexadecimal digits and anything else
#             is not an escape at all.
#   fold    `py_magnet_fold`, a transcription of rattle/crates/ntx_magnet/specs/Lib.antt's folds
#             (`params_of`, `xt_values`, `count_v1`, `v1_first`, `tr_fold`, `parsable`), written
#             from the spec and not from the C, so the row's expected `Magnet` is the one the
#             proved `parse` owes. `--check` re-derives every row with this one and the C again.
#
# `agree_magnet` is the gate: any two that differ stop the tool with the URI's bytes and all three
# verdicts printed. The rows where the C legitimately differs are labelled, in `c_divergence`,
# with the line of C that says why: the C's `pct_decode` copies an undecodable escape through
# (src/proto/ntx_magnet.c:25-34) where RFC 3986 §2.1 has no such escape, and its
# `trackers[32][512]`/`name[512]` (src/proto/ntx_magnet.h:10-11) are buffers, not rules. Those rows
# say so above themselves in the generated file, and a label that stops being true is an error.

MAGNET_DIR = REPO_ROOT / "src" / "proto"
BEP52_DIR = REPO_ROOT / "test" / "vectors" / "bep52"

# The pinned struct's five answers, mirrored: `testdata` cannot name `Magnet` (the build graph has
# `ntx_magnet` depending on `testdata`), so the test converts this shape and compares field by
# field. `has_*` is what separates `None` from `Some([])`: `dn=` decodes to the empty name, which is
# a value, and no `dn=` at all is not. `trackers` is the one tier the C's flat list ever fills and
# `has_tier` says whether there is one, which is `trackers_of`'s `[]` versus `[ tr_values ps ]`.
MAGNET_ROW_STRUCT = (
    "#[derive(Copy, Drop, Clone)]\n"
    "pub struct MagnetKat { pub name: &'static [u8], pub uri: &'static [u8], pub accept: bool,"
    " pub has_v1: bool, pub v1: &'static [u8], pub has_v2: bool, pub v2: &'static [u8],"
    " pub has_display: bool, pub display: &'static [u8], pub has_tier: bool,"
    " pub trackers: &'static [&'static [u8]], pub webseeds: &'static [&'static [u8]],"
    " pub c_divergence: &'static [u8] }"
)

@dataclass(frozen=True)
class MagnetRow:
    """One row: the URI, and what the spec says a `Magnet` for it holds.

    `value` is `(v1, v2, display, trackers, webseeds)`, each hash and name `bytes` or `None`, the
    two lists of `bytes`; `None` for the whole tuple when the URI is refused. It comes from
    `py_magnet_fold`, the spec transcription."""

    name: str
    uri: bytes
    origin: str
    value: tuple | None
    c_line: str = ""
    c_divergence: str = ""

MAGNET_SCHEME, QUESTION, AMP, EQUALS, PERCENT, PLUS = b"magnet:", 0x3f, 0x26, 0x3d, 0x25, 0x2b
XT, DN, TR, WS, AS = b"xt", b"dn", b"tr", b"ws", b"as"
URN_BTIH, URN_BTMH = b"urn:btih:", b"urn:btmh:"

# --- the two Python opinions --------------------------------------------------

def py_hex_digit(c: int) -> int | None:
    """RFC 4648 §8's hex digits, upper and lower (BEP 9 spells the hash lower case, the C's
    `hexval` accepts both, src/proto/ntx_magnet.c:6-11)."""
    if 0x30 <= c <= 0x39:
        return c - 0x30
    if 0x61 <= c <= 0x66:
        return c - 0x61 + 10
    if 0x41 <= c <= 0x46:
        return c - 0x41 + 10
    return None

def py_b32_value(c: int) -> int | None:
    """RFC 4648 §6 Table 3, and the case-insensitivity §3.1's canonical-text rule leaves the
    decoder with (the C's `b32val` folds lower to upper, src/proto/ntx_magnet.c:13-17)."""
    if 0x61 <= c <= 0x7a:
        c = c - 0x61 + 0x41
    if 0x41 <= c <= 0x5a:
        return c - 0x41
    if 0x32 <= c <= 0x37:
        return c - 0x32 + 26
    return None

def py_percent_decode(raw: bytes) -> bytes | None:
    """RFC 3986 §2.1's pct-decoded triplets, plus `application/x-www-form-urlencoded`'s `+` for a
    space (BEP 9's own example is `dn=The%20Matrix`, and test/t_magnet.c:82 reads
    `dn=Test+Torrent%20File`). An escape is an escape exactly when two hexadecimal digits follow the
    `%` -- §2.1's production is `pct-encoded = "%" HEXDIG HEXDIG`, and §2.4 requires a percent sign
    that is data to be written `%25` -- so `%zz`, `%4` and a trailing `%` encode nothing. RFC 3986
    says nothing about a string that fails a production, so refusing it here is this reader's own
    choice. The C instead copies those three characters through (src/proto/ntx_magnet.c:25-34);
    the rows where that shows are labelled."""
    out = bytearray()
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == PERCENT:
            if i + 2 >= len(raw):
                return None
            hi, lo = py_hex_digit(raw[i + 1]), py_hex_digit(raw[i + 2])
            if hi is None or lo is None:
                return None
            out.append(hi * 16 + lo)
            i += 3
            continue
        out.append(0x20 if c == PLUS else c)
        i += 1
    return bytes(out)

def py_hex_pairs(s: bytes) -> bytes | None:
    """Two characters per octet, high nibble first; an odd length or a non-digit refuses."""
    if len(s) % 2:
        return None
    out = bytearray()
    for i in range(0, len(s), 2):
        hi, lo = py_hex_digit(s[i]), py_hex_digit(s[i + 1])
        if hi is None or lo is None:
            return None
        out.append(hi * 16 + lo)
    return bytes(out)

def py_hex40_of(s: bytes) -> bytes | None:
    """BEP 9's "hex encoded, for a total of 40 characters"."""
    return py_hex_pairs(s) if len(s) == 40 else None

def py_btmh_1220_of(s: bytes) -> bytes | None:
    """The multihash spelling docs/protocol.md gives: `12` (sha2-256) `20` (32 octets) then 64 hex
    characters. The prefix is compared case-sensitively, as the C's `memcmp` does
    (src/proto/ntx_magnet.c:74)."""
    if len(s) != 68 or s[:4] != b"1220":
        return None
    return py_hex_pairs(s[4:])

def py_base32_32_of(s: bytes) -> bytes | None:
    """BEP 9's "32 character base32 encoded info-hash": §6's alphabet, 32 characters, eight of them
    to a 40-bit group and five octets out of each group, four groups left to right. §3.2's padding is
    not in play: 20 octets is four whole 40-bit quanta, which is §6's case (1), "an integral multiple
    of 8 characters with no \"=\" padding" -- §6's cases (2)-(5), the ones that do pad, are all shorter
    than a quantum. A `=` is therefore not one of §6's 32 symbols but §3.3's character outside the
    alphabet, which §3.3 says to reject."""
    if len(s) != 32:
        return None
    acc = 0
    for c in s:
        d = py_b32_value(c)
        if d is None:
            return None
        acc = acc * 32 + d
    # The 160 bits the 32 characters name, read out eight bits at a time from the top: the same
    # twenty octets as four groups of eight characters, each group's five octets most significant
    # first, which is what specs/Lib.antt's `groups_bytes`/`groups_of` concatenate.
    return bytes((acc >> shift & 0xFF) for shift in range(152, -8, -8))

def py_xt_v1_of_value(v: bytes) -> bytes | None:
    """BEP 9's v1 value: the `urn:btih:` label optional (the C's `strncasecmp` then falls through
    to the bare hash, src/proto/ntx_magnet.c:41), 40 hex tried before 32 base 32 (:43 before :52)."""
    if v[:9].lower() == URN_BTMH:
        return None
    body = v[9:] if v[:9].lower() == URN_BTIH else v
    return py_hex40_of(body) if py_hex40_of(body) is not None else py_base32_32_of(body)

def py_xt_v2_of_value(v: bytes) -> bytes | None:
    if v[:9].lower() != URN_BTMH:
        return None
    return py_btmh_1220_of(v[9:])

def py_magnet(uri: bytes) -> tuple | None:
    """BEP 9's "magnet URI format", one pass: the scheme, then `?`, then `&`-separated parameters
    of `key=value`, `xt` required and every `xt` naming a hash, `dn`/`ws`/`as` first-wins and
    `tr` allowed to repeat. Written from the specification's sentences."""
    if len(uri) < 7 or uri[:7].lower() != MAGNET_SCHEME:
        return None
    at = uri.find(b"?", 7)
    if at < 0:
        return None
    v1: bytes | None = None
    v2: bytes | None = None
    dn: bytes | None = None
    ws: bytes | None = None
    alt: bytes | None = None
    trs: list[bytes] = []
    got_v1 = got_v2 = got_dn = got_ws = got_as = False
    for piece in uri[at + 1:].split(b"&"):
        key, sep, raw = piece.partition(b"=")
        if not sep or len(key) != 2:
            continue
        if key == XT:
            dec = py_percent_decode(raw)
            if dec is None:
                return None  # no decoded value to read a hash out of
            if dec[:9].lower() == URN_BTMH:
                if got_v2:
                    return None
                got_v2 = True
                v2 = py_btmh_1220_of(dec[9:])
                if v2 is None:
                    return None
            else:
                if got_v1:
                    return None
                got_v1 = True
                v1 = py_xt_v1_of_value(dec)
                if v1 is None:
                    return None
        elif key == DN and not got_dn:
            got_dn = True
            dn = py_percent_decode(raw)
        elif key == WS and not got_ws:
            got_ws = True
            ws = py_percent_decode(raw)
        elif key == AS and not got_as:
            got_as = True
            alt = py_percent_decode(raw)
        elif key == TR:
            dec = py_percent_decode(raw)
            if dec is not None and dec not in trs:
                trs.append(dec)
    if not got_v1 and not got_v2:
        return None
    if v1 is None and v2 is not None:
        v1 = v2[:20]  # docs/protocol.md: the announce and handshake want a 20-byte id
    seeds = [s for s in (ws, alt) if s is not None]
    return (v1, v2, dn, trs, seeds)

# --- the third opinion: the spec's own folds ---------------------------------

def py_split_amp(q: bytes) -> tuple:
    """`split_amp q [] []`: the pieces between the `&`s, empties kept, in order -- a loop over the
    same two accumulators the spec's walk carries, so `a&&b` is three pieces and `""` is one."""
    out: list[bytes] = []
    cur = bytearray()
    for c in q:
        if c == AMP:
            out.append(bytes(cur))
            cur = bytearray()
        else:
            cur.append(c)
    out.append(bytes(cur))
    return tuple(out)

def py_params_of(q: bytes) -> tuple:
    """`params_of`: the pieces between the `&`s, empties kept, each one `(key, raw)` with `raw`
    `None` when the piece had no `=` at all."""
    ps = []
    for piece in py_split_amp(q):
        at = piece.find(b"=")
        ps.append((piece, None) if at < 0 else (piece[:at], piece[at + 1:]))
    return tuple(ps)

def py_param_is(key: bytes, p: tuple) -> bool:
    return p[0] == key and p[1] is not None

def py_value_decoded(p: tuple) -> bytes | None:
    return None if p[1] is None else py_percent_decode(p[1])

def py_xt_value(p: tuple) -> bytes | None:
    return py_value_decoded(p) if py_param_is(XT, p) else None

def py_xt_values(ps: tuple) -> tuple:
    return tuple(v for v in (py_xt_value(p) for p in ps) if v is not None)

def py_xt_parses_value(v: bytes) -> bool:
    return py_xt_v1_of_value(v) is not None or py_xt_v2_of_value(v) is not None

def py_xt_ok(p: tuple) -> bool:
    if not py_param_is(XT, p):
        return True
    return py_value_decoded(p) is not None

def py_count(ps: tuple, kind: str) -> int:
    n = 0
    for p in ps:
        v = py_xt_value(p)
        if v is None:
            continue
        if kind == "v1" and v[:9].lower() != URN_BTMH:
            n += 1
        if kind == "v2" and v[:9].lower() == URN_BTMH:
            n += 1
    return n

def py_first(ps: tuple, kind: str) -> bytes | None:
    for p in ps:
        v = py_xt_value(p)
        if v is None:
            continue
        is_btmh = v[:9].lower() == URN_BTMH
        if kind == "v1" and not is_btmh:
            h = py_xt_v1_of_value(v)
            if h is not None:
                return h
        if kind == "v2" and is_btmh:
            h = py_xt_v2_of_value(v)
            if h is not None:
                return h
    return None

def py_keep_once(acc: tuple, v: bytes) -> tuple:
    return acc if v in acc else acc + (v,)

def py_tr_values(ps: tuple) -> tuple:
    acc: tuple = ()
    for p in ps:
        if not py_param_is(TR, p):
            continue
        v = py_value_decoded(p)
        if v is not None:
            acc = py_keep_once(acc, v)
    return acc

def py_first_decoded(ps: tuple, key: bytes) -> bytes | None:
    """The first parameter called `key`, first-wins even when its value will not decode -- the
    C sets its `has_name`/`has_webseed`/`has_alt_source` flag either way -- and then that raw
    value decoded, `None` when there is no such parameter or its bytes refuse."""
    for p in ps:
        if py_param_is(key, p):
            return py_value_decoded(p)
    return None

def py_good_query(ps: tuple) -> bool:
    values = py_xt_values(ps)
    xt_is_good = (all(py_xt_parses_value(v) for v in values)
                  and py_count(ps, "v1") <= 1 and py_count(ps, "v2") <= 1)
    return all(py_xt_ok(p) for p in ps) and len(values) > 0 and xt_is_good

def py_parsable(uri: bytes) -> bool:
    """`parsable`: the C's whole-buffer question -- a `magnet:` scheme, a `?`, and a query whose
    `xt`s are one hash of each kind at most. `parse` answers `None` exactly when this is false."""
    if len(uri) < 7 or uri[:7].lower() != MAGNET_SCHEME:
        return False
    rest = uri[7:]
    at = rest.find(b"?")
    if at < 0:
        return False
    return py_good_query(py_params_of(rest[at + 1:]))

def py_magnet_fold(uri: bytes) -> tuple | None:
    """`specs/Lib.antt`'s answers, spelled out: `parsable` decides the verdict and the five fields
    are `v1_of_query`, `v2_of_query`, `display_of_query`, `trackers_of_query` and
    `webseeds_of_query`. Nothing here looks at how the C walks the URI."""
    if not py_parsable(uri):
        return None
    at = uri[7:].find(b"?")
    ps = py_params_of(uri[7:][at + 1:])
    v1, v2 = py_first(ps, "v1"), py_first(ps, "v2")
    if v1 is None and v2 is not None:
        v1 = v2[:20]
    trs = list(py_tr_values(ps))
    seeds = [s for s in (py_first_decoded(ps, WS), py_first_decoded(ps, AS)) if s is not None]
    return (v1, v2, py_first_decoded(ps, DN), trs, seeds)

def py_magnet_projection(v: tuple | None) -> str:
    """One line per row, and the same line the C driver prints: `-` for a field that was not set,
    hex for one that was, comma-separated lists for the announce and web-seed lists."""
    if v is None:
        return "-"
    v1, v2, dn, trs, seeds = v
    return "v1=%s;v2=%s;dn=%s;tr=%s;ws=%s" % (
        v1.hex() if v1 is not None else "-",
        v2.hex() if v2 is not None else "-",
        dn.hex() if dn is not None else "-",
        ",".join(t.hex() for t in trs),
        ",".join(s.hex() for s in seeds),
    )

# --- the compiled C, asked ----------------------------------------------------

MAGNET_DRIVER_C = r"""
/* Written by gen_vectors.py into a throwaway file; src/ is read-only.
 *
 * One row per stdin line: the URI as hex. Prints `reject`, or `ok` and a projection of the whole
 * ntx_magnet: v1, v2 (`-` when has_v2 is 0), the name (`-` when has_name is 0), the announce list
 * in the order the C kept it, and the web seeds as [webseed] then [alt_source]. `-` never comes out
 * of put_hex, so the two opinions and the C render the same field the same way. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ntx_magnet.h"

static void put_hex(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static size_t unhex(const char *s, unsigned char *out, size_t cap) {
  size_t n = 0;
  for (size_t i = 0; s[i] && s[i + 1]; i += 2) {
    if (n >= cap) break;
    char pair[3] = {s[i], s[i + 1], 0};
    out[n++] = (unsigned char) strtoul(pair, NULL, 16);
  }
  return n;
}

int main(void) {
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
  while ((len = getline(&line, &cap, stdin)) != -1) {
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
    if (len == 0) { printf("reject\n"); continue; }
    size_t want = strlen(line) / 2;
    unsigned char *buf = (unsigned char *) malloc(2 * want + 2);
    size_t n = unhex(line, buf, want);
    buf[n] = 0;
    ntx_magnet m;
    if (ntx_magnet_parse((const char *) buf, &m) != 0) {
      printf("reject\n");
      free(buf);
      continue;
    }
    printf("ok\tv1=");
    put_hex(m.info_hash, 20);
    printf(";v2=");
    if (m.has_v2) put_hex(m.ih_v2, 32); else putchar('-');
    printf(";dn=");
    if (m.has_name) {
      for (size_t i = 0; m.name[i] != 0; i++) printf("%02x", (unsigned char) m.name[i]);
    } else putchar('-');
    printf(";tr=");
    for (int i = 0; i < m.n_trackers; i++) {
      if (i) putchar(',');
      put_hex((const unsigned char *) m.trackers[i], strlen(m.trackers[i]));
    }
    printf(";ws=");
    {
      int first = 1;
      if (m.has_webseed) {
        put_hex((const unsigned char *) m.webseed, strlen(m.webseed));
        first = 0;
      }
      if (m.has_alt_source) {
        if (!first) putchar(',');
        put_hex((const unsigned char *) m.alt_source, strlen(m.alt_source));
      }
    }
    putchar('\n');
    free(buf);
  }
  free(line);
  return 0;
}
"""

def cc_magnet(rows: list[MagnetRow]) -> list[str]:
    """One driver run for every row, as raw tab-separated lines in row order."""
    lines = [r.uri.hex() for r in rows]
    out = _cc_run(MAGNET_DRIVER_C, ["ntx_magnet.c"], lines, root=MAGNET_DIR)
    out = [ln for ln in out if ln.strip()]
    if len(out) != len(rows):
        sys.exit(f"error: the magnet driver answered {len(out)} rows for {len(rows)}")
    return out

# The C's two buffer limits, quoted once because three rows name them.
MAGNET_CAP_TRACKERS = ("the C's ntx_magnet.h:11 char trackers[32][512]: it stops at 32 announces"
                       " (src/proto/ntx_magnet.c:132) and at 511 bytes each; this spec has no cap")
MAGNET_CAP_NAME = ("the C's ntx_magnet.h:10 char name[512]: pct_decode stops at 511 bytes"
                   " (src/proto/ntx_magnet.c:23); this spec keeps the whole value")
MAGNET_PCT_LITERAL = ("the C's pct_decode copies an escape it cannot read straight through"
                      " (src/proto/ntx_magnet.c:25-34); RFC 3986 §2.1 has no such escape, so this"
                      " spec has no decoded value for that parameter")

def agree_magnet(row: MagnetRow, c_line: str) -> None:
    """The three opinions on one URI, or the tool stops with the URI's bytes and every verdict."""
    descent = py_magnet_projection(py_magnet(row.uri))
    fold = py_magnet_projection(py_magnet_fold(row.uri))
    want = py_magnet_projection(row.value)
    for label, said in (("descent", descent), ("fold", fold)):
        if said != want:
            sys.exit(
                f"error: {row.name} ({row.uri!r}): {label} says {said!r}, the agreed value is"
                f" {want!r}\n  descent {descent}\n  fold    {fold}"
            )
    parts = c_line.split("\t")
    c_said = parts[1] if parts[0] == "ok" else "-"
    differs = (parts[0] == "ok") != (row.value is not None) or c_said != want
    if differs and not row.c_divergence:
        sys.exit(
            f"error: {row.name} ({row.uri!r}): the C says {c_line!r}, the spec says {want!r}, and"
            f" the row explains nothing"
        )
    if not differs and row.c_divergence:
        sys.exit(
            f"error: {row.name} ({row.uri!r}): labelled a C divergence ({row.c_divergence!r}) and"
            f" yet the C now agrees with the spec ({c_line!r})"
        )

# --- the rows -----------------------------------------------------------------

MAGNET_HEX40 = b"a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
MAGNET_B32 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
MAGNET_BTMH = b"1220" + b"7d1eb831bb31f0ff6bf20b1e393087d6af9e6c94321e09e880df7d0a1d5d3b41"

def manifest_magnets(path: Path) -> list[tuple[str, bytes]]:
    """The `magnet:` lines of a bep52 fixture's manifest, as (key, URI): the C's own
    test/t_magnet.c reads the same two lines out of the same two files."""
    rows: list[tuple[str, bytes]] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for i, ln in enumerate(lines):
        if not ln.startswith("magnet: "):  # the URI lines start with "magnet:?"
            continue
        _, fixture, kind = ln.split()
        rows.append((f"{fixture}-{kind}", lines[i + 1].encode()))
    return rows

def magnet_rows(repo: Path) -> list[MagnetRow]:
    """Every URI this family asks about, each with where its bytes came from.

    The three fixtures are the manifests' own `magnet:` lines; the `c-*` rows are the literals
    test/t_magnet.c pins, with the line each sits on; the `b-*` rows are the cases Task 8's brief
    names -- both `xt` forms, each wrong length, a non-hex character, a bad escape, `+` as a space
    and as itself, an empty `dn=`, a repeated `xt`, an `xt` that is neither form, and the
    `btmh`-only row whose `info_hash_v1` is `trunc20` of the v2 hash."""
    rows: list[MagnetRow] = []

    def add(name: str, uri: bytes, origin: str, divergence: str = "") -> None:
        rows.append(MagnetRow(name=name, uri=uri, origin=origin,
                              value=py_magnet_fold(uri), c_divergence=divergence))

    for manifest in ("single_16k", "hybrid_ok"):
        for key, uri in manifest_magnets(BEP52_DIR / manifest / "manifest.txt"):
            add(f"fixture-{key}", uri, f"test/vectors/bep52/{manifest}/manifest.txt")

    h = MAGNET_HEX40
    b = MAGNET_B32
    m = MAGNET_BTMH
    add("c-real",
        b"magnet:?xt=urn:btih:" + h
        + b"&dn=Test+Torrent%20File"
        + b"&tr=http%3A%2F%2Ftracker.example.com%2Fannounce"
        + b"&tr=udp%3A%2F%2Ftracker2.example.com%3A6969"
        + b"&tr=http%3A%2F%2Ftracker.example.com%2Fannounce"
        + b"&ws=http%3A%2F%2Fwebseed.example.com"
        + b"&as=http%3A%2F%2Falt.example.com&kd=whatever&x=extra",
        "test/t_magnet.c:81 test_real")
    add("c-pctdecode", b"magnet:?xt=urn:btih:" + h + b"&dn=100%25+Done",
        "test/t_magnet.c:102 test_percent_decode")
    add("c-base32", b"magnet:?xt=urn:btih:" + b + b"&dn=b32", "test/t_magnet.c:110 test_base32")
    add("c-missing-xt", b"magnet:?dn=NoHash&tr=http%3A%2F%2Fx", "test/t_magnet.c:119")
    add("c-bad-xt", b"magnet:?xt=urn:btih:tooshort&dn=x", "test/t_magnet.c:120")
    cap = b"magnet:?xt=urn:btih:" + h + b"".join(
        b"&tr=http://t%d.example.com/announce" % i for i in range(40))
    add("c-tracker-cap", cap, "test/t_magnet.c:125-131 test_tracker_cap", MAGNET_CAP_TRACKERS)
    add("c-dedup",
        b"magnet:?xt=urn:btih:" + h
        + b"&tr=http%3A%2F%2Fa.example.com&tr=http%3A%2F%2Fa.example.com&tr=http%3A%2F%2Fa.example.com",
        "test/t_magnet.c:138-149 test_dedup")
    add("c-as-only", b"magnet:?xt=urn:btih:" + h + b"&as=http%3A%2F%2Falt-only.example.com%2Ffile",
        "test/t_magnet.c:152-161 test_as_only")
    add("c-btmh-bad-codec", b"magnet:?xt=urn:btmh:1200" + h + h + h[:24],
        "test/t_magnet.c:208 test_btmh_reject")
    add("c-btmh-other-codec", b"magnet:?xt=urn:btmh:1210" + h + h + h[:24],
        "test/t_magnet.c:211 test_btmh_reject")
    add("c-btmh-short", b"magnet:?xt=urn:btmh:" + h, "test/t_magnet.c:215 test_btmh_reject")
    add("c-btmh-nonhex", b"magnet:?xt=urn:btmh:1220" + h + h + b"90abcdef1234567890abcdefzz",
        "test/t_magnet.c:218 test_btmh_reject")
    add("c-btmh-dup", b"magnet:?xt=urn:btmh:" + m + b"&xt=urn:btmh:" + m,
        "test/t_magnet.c:222 test_btmh_reject")
    add("c-btih-dup", b"magnet:?xt=urn:btih:" + h + b"&xt=urn:btih:" + h,
        "test/t_magnet.c:228 test_btmh_reject")
    add("c-v1-only", b"magnet:?xt=urn:btih:" + h, "test/t_magnet.c:236 test_v1_no_v2")

    add("b-hex39", b"magnet:?xt=urn:btih:" + h[:39], "brief: 40 hex, one character short")
    add("b-hex41", b"magnet:?xt=urn:btih:" + h + b"a", "brief: 40 hex, one character too many")
    add("b-b32-31", b"magnet:?xt=urn:btih:" + b[:31], "brief: 32 base32, one character short")
    add("b-b32-33", b"magnet:?xt=urn:btih:" + b + b"A", "brief: 32 base32, one character too many")
    add("b-b32-padded", b"magnet:?xt=urn:btih:" + b[:31] + b"=",
        "brief: 20 octets is whole 40-bit quanta, so per RFC 4648 §6 case (1) there is no \"=\" "
        "padding to add and a `=` is a character outside §6's 32 symbols")
    add("b-nonhex", b"magnet:?xt=urn:btih:" + h[:19] + b"g" + h[20:],
        "brief: 40 characters, one of them not a hex digit")
    add("b-escape-xt", b"magnet:?xt=urn:btih:" + h[:37] + b"%zz",
        "brief: an xt value with an escape that is not two hex digits")
    add("b-escape-dn", b"magnet:?xt=urn:btih:" + h + b"&dn=x%zz",
        "brief: a dn with an undecodable escape", MAGNET_PCT_LITERAL)
    add("b-escape-tr", b"magnet:?xt=urn:btih:" + h + b"&tr=a%zzb",
        "brief: a tr with an undecodable escape", MAGNET_PCT_LITERAL)
    add("b-escape-tail", b"magnet:?xt=urn:btih:" + h + b"&dn=a%4",
        "brief: a trailing incomplete escape", MAGNET_PCT_LITERAL)
    add("b-plus-space", b"magnet:?xt=urn:btih:" + h + b"&dn=a+b",
        "brief: `+` is a space in application/x-www-form-urlencoded")
    add("b-plus-literal", b"magnet:?xt=urn:btih:" + h + b"&dn=a%2Bb",
        "brief: %2B is a `+` that stayed a `+`")
    add("b-empty-dn", b"magnet:?xt=urn:btih:" + h + b"&dn=",
        "brief: an empty dn is a name of zero bytes, not a missing one")
    add("b-no-equals-dn", b"magnet:?xt=urn:btih:" + h + b"&dn",
        "brief: a piece with no `=` sets no name (src/proto/ntx_magnet.c:104)")
    add("b-dup-v1-different", b"magnet:?xt=urn:btih:" + h + b"&xt=urn:btih:" + h[:39] + b"0",
        "brief: two btih values, even two different ones, is one too many")
    add("b-dup-mixed-order", b"magnet:?xt=urn:btmh:" + m + b"&xt=urn:btih:" + h
        + b"&xt=urn:btih:" + h, "brief: a second btih after a btmh")
    add("b-xt-neither", b"magnet:?xt=urn:foo:bar",
        "brief: an xt that is neither the v1 nor the v2 form")
    add("b-xt-bare-junk", b"magnet:?xt=hello", "brief: an xt with nothing recognisable in it")
    add("b-xt-empty", b"magnet:?xt=", "brief: an xt with an empty value")
    add("b-xt-no-equals", b"magnet:?xt", "brief: an xt with no `=` at all")
    add("b-bare-hex", b"magnet:?xt=" + h, "brief: BEP 9's legacy form, no urn:btih: label")
    add("b-bare-b32", b"magnet:?xt=" + b, "brief: the legacy form in base 32")
    add("b-hex-upper", b"magnet:?xt=urn:btih:" + h.upper(), "brief: hex in either case")
    add("b-b32-lower", b"magnet:?xt=urn:btih:" + b.lower(), "brief: base 32 in either case")
    add("b-urn-mixed-case", b"magnet:?xt=URN:BTMH:" + m,
        "brief: the urn label in either case (src/proto/ntx_magnet.c:111 strncasecmp)")
    add("b-hybrid", b"magnet:?xt=urn:btih:" + h + b"&xt=urn:btmh:" + m,
        "brief: both xt forms in one URI, each kind once")
    add("b-btmh-trunc20", b"magnet:?xt=urn:btmh:" + m + b"&dn=only-v2",
        "brief: btmh alone, so info_hash_v1 is trunc20 of the v2 hash (ntx_magnet.c:153)")
    add("b-btmh-no-1220", b"magnet:?xt=urn:btmh:" + h + h, "brief: 64 hex without the 1220 prefix")
    add("b-btmh-122a", b"magnet:?xt=urn:btmh:122A" + h + h + h[:24],
        "brief: the multihash prefix is compared case-sensitively (ntx_magnet.c:74 memcmp)")
    add("b-no-question", b"magnet:xt=urn:btih:" + h, "brief: no `?` is no query (ntx_magnet.c:96)")
    add("b-no-scheme", b"http://x/?xt=urn:btih:" + h, "brief: not a magnet URI")
    add("b-scheme-upper", b"MAGNET:?xt=urn:btih:" + h, "brief: the scheme in either case")
    add("b-empty-query", b"magnet:?", "brief: an empty query has no xt in it")
    add("b-empty-pieces", b"magnet:?&&xt=urn:btih:" + h + b"&&",
        "brief: empty pieces are skipped and the split still accounts for them")
    add("b-two-trackers", b"magnet:?xt=urn:btih:" + h
        + b"&tr=udp%3A%2F%2Fa.example.com%3A6969&tr=http%3A%2F%2Fb.example.com%2Fannounce",
        "brief: BEP 9's multiple tr entries")
    add("b-seed-order", b"magnet:?xt=urn:btih:" + h + b"&as=http%3A%2F%2Falt&ws=http%3A%2F%2Fws",
        "brief: ws then as, whatever order they came in")
    add("b-roundtrip", b"magnet:?xt=urn:btih:" + h
        + b"&dn=a%20b%2Fc%3Fd%23e%25f%26g&tr=http%3A%2F%2Fx%2F%3Fy%3Dz",
        "brief: every reserved byte the encoder had to escape, come back as it went in")
    add("b-lower-escape", b"magnet:?xt=urn:btih:" + h + b"&dn=a%2fb",
        "brief: an escape's hex digits in either case")
    add("b-long-dn", b"magnet:?xt=urn:btih:" + h + b"&dn=" + b"a" * 600,
        "brief: a name longer than the C's buffer", MAGNET_CAP_NAME)
    add("b-long-tr", b"magnet:?xt=urn:btih:" + h + b"&tr=" + b"u" * 600,
        "brief: an announce longer than the C's buffer", MAGNET_CAP_TRACKERS)
    add("b-question-in-scheme", b"magnet:?xt=urn:btih:" + h + b"&dn=a%3Fb",
        "brief: a `?` in a value does not start a second query")
    return rows

# --- emitting -----------------------------------------------------------------

def magnet_case(r: MagnetRow) -> tuple[str, str]:
    """One `MagnetKat` and the comment naming where its URI came from and what each opinion said."""
    v = r.value
    has_v1, v1 = (v is not None and v[0] is not None), (v[0] if v and v[0] is not None else b"")
    has_v2, v2 = (v is not None and v[1] is not None), (v[1] if v and v[1] is not None else b"")
    has_dn, dn = (v is not None and v[2] is not None), (v[2] if v and v[2] is not None else b"")
    trs = v[3] if v else []
    seeds = v[4] if v else []
    body = (
        "MagnetKat {\n"
        f"        name: {byte_literal(r.name.encode(), '        ')},\n"
        f"        uri: {byte_literal(r.uri, '        ')},\n"
        f"        accept: {'true' if v is not None else 'false'},\n"
        f"        has_v1: {'true' if has_v1 else 'false'},\n"
        f"        v1: {byte_literal(v1, '        ')},\n"
        f"        has_v2: {'true' if has_v2 else 'false'},\n"
        f"        v2: {byte_literal(v2, '        ')},\n"
        f"        has_display: {'true' if has_dn else 'false'},\n"
        f"        display: {byte_literal(dn, '        ')},\n"
        f"        has_tier: {'true' if trs else 'false'},\n"
        "        trackers: &["
        + ", ".join(byte_literal(t, " ") for t in trs) + "],\n"
        "        webseeds: &["
        + ", ".join(byte_literal(s, " ") for s in seeds) + "],\n"
        f"        c_divergence: {byte_literal(r.c_divergence.encode(), '        ')},\n"
        "    }"
    )
    label = f"{r.name} -- {r.origin} -- c {r.c_line.split(chr(9))[0]}"
    if r.c_divergence:
        label += f" -- {r.c_divergence}"
    return label, body

MAGNET_SOURCES = [
    "test/vectors/bep52/single_16k/manifest.txt",
    "test/vectors/bep52/hybrid_ok/manifest.txt",
    "test/t_magnet.c",
    "src/proto/ntx_magnet.c",
    "BEP 9 (bittorrent.org/beps/bep_0009.html), section 'magnet URI format'",
    "RFC 3986 §2.1 (pct-encoded) and §2.4 (%25 for a data percent sign); "
    "RFC 4648 §6 Table 3, with §3.2 and §3.3 for padding and non-alphabet characters",
]

MAGNET_NOTES = [
    "one row per URI: the verdict and all five fields of the Magnet the spec owes. Three sources",
    "per row: ntx_magnet_parse compiled from src/proto/ntx_magnet.c, this tool's BEP 9 reader",
    "(py_magnet), and its transcription of specs/Lib.antt's folds (py_magnet_fold); --check",
    "re-derives every row with the fold and the C again.",
    "BEP 9 gives xt in both topics, dn and tr: it defines btmh itself, as \"the multihash formatted, "
    "hex encoded full infohash for torrents in the new metadata format\". What is in no BEP is the "
    "1220 spelling and ws=/as=: BEP 52, fetched, names neither magnet nor btmh nor 1220, and BEP 9 "
    "has no 1220, ws or as. They are cited to docs/protocol.md and src/proto/ntx_magnet.c:71-74, "
    "and src/proto/ntx_magnet.h:13-14, as the client's own rules.",
    "refused rows carry accept: false and no fields at all.",
    "A row whose c_divergence is not empty is one where the C differs from the spec and says why:",
    "its pct_decode passes an undecodable escape through, and its name[512] and trackers[32][512]",
    "are buffers, not rules. The label above the row repeats it.",
]

def magnet_blocks(rows: list[MagnetRow]) -> list[Block]:
    return [Block(MAGNET_ROW_STRUCT, "MagnetKat", "MAGNET_KATS", [magnet_case(r) for r in rows])]

def extract_magnet(repo: Path) -> tuple[list[Block], list[str], list[str]]:
    rows = magnet_rows(repo)
    lines = cc_magnet(rows)
    rows = [replace(row, c_line=ln) for row, ln in zip(rows, lines)]
    for row in rows:
        agree_magnet(row, row.c_line)
    return magnet_blocks(rows), MAGNET_SOURCES, MAGNET_NOTES

def magnet_text(rows: list[MagnetRow]) -> str:
    return emit("magnet", magnet_blocks(rows), MAGNET_SOURCES, MAGNET_NOTES)

# --- --check ------------------------------------------------------------------

MAGNET_ENTRY_RE = re.compile(
    r"MagnetKat\s*\{(?P<body>.*?)\n    \}", re.S)

def magnet_rows_from_rt(text: str) -> list[tuple]:
    """The rows of the generated `MAGNET_KATS`, read back: name, URI, verdict, the five fields and
    the divergence label. The inverse of `magnet_case`, which is what makes `--check` a reading of
    the emitted file rather than of this tool's own memory."""
    m = re.search(r"pub const MAGNET_KATS: &\[MagnetKat\] = &\[(.*?)\n\];", text, re.S)
    if not m:
        sys.exit("error: no MAGNET_KATS in the generated file")
    out = []
    for found in MAGNET_ENTRY_RE.finditer(m.group(1)):
        body = found.group("body")

        def field(name: str) -> bytes:
            f = re.search(rf"{name}: &\[(.*?)\]", body, re.S)
            if not f:
                f = re.search(rf"{name}: (\[\];)", body)
                sys.exit(f"error: no {name} in a MagnetKat")
            return rt_bytes(f.group(1))

        def flag(name: str) -> bool:
            f = re.search(rf"{name}: (true|false)", body)
            if not f:
                sys.exit(f"error: no {name} in a MagnetKat")
            return f.group(1) == "true"

        def list_field(name: str) -> tuple:
            f = re.search(rf"{name}: &\[(.*?)\],\n", body, re.S)
            if not f:
                sys.exit(f"error: no {name} in a MagnetKat")
            items = re.findall(r"&\[(.*?)\]", f.group(1), re.S)
            return tuple(rt_bytes(i) for i in items)

        out.append((field("name"), field("uri"), flag("accept"), flag("has_v1"), field("v1"),
                    flag("has_v2"), field("v2"), flag("has_display"), field("display"),
                    flag("has_tier"), list_field("trackers"), list_field("webseeds"),
                    field("c_divergence")))
    if not out:
        sys.exit("error: no MagnetKat entries in the generated file")
    return out

def check_magnet(repo: Path, rt: Path) -> int:
    """Re-derive every row from the spec transcription and the compiled C, and compare the whole
    generated file to the one on disk: a verdict, a hash, a name or an announce list that has
    drifted cannot survive the byte-for-byte comparison."""
    if not rt.is_file():
        sys.exit(f"error: {rt} missing — run without --check first")
    text = rt.read_text(encoding="utf-8")
    lines = cc_magnet(magnet_rows(repo))
    rows = [replace(row, c_line=ln) for row, ln in zip(magnet_rows(repo), lines)]
    for row in rows:
        agree_magnet(row, row.c_line)
    fails = 0
    again = magnet_text(rows)
    if again != text:
        fails += 1
        a, b = again.splitlines(), text.splitlines()
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print(f"FAIL {rt.name} line {i + 1}:\n  on disk  {y}\n  expected {x}")
                break
        if len(a) != len(b):
            print(f"FAIL {rt.name} has {len(b)} lines, re-deriving gives {len(a)}")
    read = magnet_rows_from_rt(text)
    if len(read) != len(rows):
        sys.exit(f"error: {rt.name} has {len(read)} rows, this tool derives {len(rows)}")
    for row, got in zip(rows, read):
        (name, uri, accept, has_v1, v1, has_v2, v2, has_dn, dn, has_tier, trs, seeds,
         divergence) = got
        want = row.value
        if uri != row.uri:
            fails += 1
            print(f"FAIL {row.name}: the file's URI is {uri!r}, this tool says {row.uri!r}")
        if accept != (want is not None):
            fails += 1
            print(f"FAIL {row.name}: the file says accept={accept}, re-deriving says"
                  f" {want is not None}")
        if py_magnet_projection(py_magnet(uri)) != py_magnet_projection(want):
            fails += 1
            print(f"FAIL {row.name}: the BEP 9 reader says {py_magnet_projection(py_magnet(uri))},"
                  f" the file says {py_magnet_projection(want)}")
        if want is not None:
            for got, field, what in (((has_v1, v1), want[0], "info_hash_v1"),
                                     ((has_v2, v2), want[1], "info_hash_v2"),
                                     ((has_dn, dn), want[2], "display")):
                if got != (field is not None, field or b""):
                    fails += 1
                    print(f"FAIL {row.name}: the file's {what} is"
                          f" {(got[1].hex() if got[0] else 'None')}, re-deriving says"
                          f" {(field.hex() if field is not None else 'None')}")
        if trs != tuple(want[3] if want else []) or seeds != tuple(want[4] if want else []):
            fails += 1
            print(f"FAIL {row.name}: the file's announce list is {[t.hex() for t in trs]} and its"
                  f" web seeds {[s.hex() for s in seeds]}")
        if has_tier != bool(trs):
            fails += 1
            print(f"FAIL {row.name}: has_tier={has_tier} beside {len(trs)} announces")
        if divergence.decode() != row.c_divergence:
            fails += 1
            print(f"FAIL {row.name}: the file's divergence label is {divergence!r}, this tool says"
                  f" {row.c_divergence!r}")
    for manifest in ("single_16k", "hybrid_ok"):
        for key, uri in manifest_magnets(BEP52_DIR / manifest / "manifest.txt"):
            if not any(r.uri == uri for r in rows):
                fails += 1
                print(f"FAIL the fixture URI {key} is not in {rt.name}")
    print(f"{len(read)} rows, {fails} failure(s)")
    return 1 if fails else 0

FAMILIES: dict[str, Callable[[Path], Any]] = {
    "sha1": extract_sha1,
    "sha256": extract_sha256,
    "sha512": extract_sha512,
    "sha3": extract_sha3,
    "hmac": extract_hmac,
    "hkdf": extract_hkdf,
    "bencode": extract_bencode,
    "magnet": extract_magnet,
    # Tasks 9-14 add:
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
    "hmac": check_hmac,
    "hkdf": check_hkdf,
    "bencode": check_bencode,
    "magnet": check_magnet,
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
