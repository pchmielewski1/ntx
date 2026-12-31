#!/usr/bin/env python3
"""block_indent_check.py -- AnTT block structure is a BYTE property: two shape classes that
cost the ntx_torrent_meta campaign two ~22s builds each, both invisible to every other gate.

Why this exists (L37zc, 2026-12-31, controller ruling after the second burn):
  R1 BLOCK-EMPTY    `mutual` at indent d whose next non-blank line is at indent <= d is an
                    EMPTY group. The checker says, at the `mutual` keyword:
                      "error: a `mutual` block has at least one declaration"
                    (tm-dev-L37zc2.log, caret proofs/Lib.antt:6707:1).
  R2 CONT-INDENT    a continuation of an `unfolding` name list at indent <= its head's indent
                    is read as a NEW top-level declaration:
                      "error: this is neither a signature `f : A` nor a definition `f ... = e`:
                       no `:` right after `length_ok` ..."
                    (tm-dev-L37zc.log, caret proofs/Lib.antt:6661:1).
Both fires are parse-class deaths: they void the file, so the row is never reached, no model is
printed and the build is NOT a verdict -- see tools/gate_stats.py's UNRECOGNIZED-KIND bucket.

The rules are MEASURED from the accepted green file, not theorized (device 40091f4: a
self-test written from a theory of the shape certifies the bug). Over
/tmp/opencode/ntx/tm-Lib.L37zb2-built every one of the six `mutual` groups has its body at
indent 1..5 and NEVER 0 (1645->1, 5498->1, 5710->1, 5829->2 with continuations at 4, 6059->1
with continuations at 3, 6823->1); every wrapped `unfolding` has continuation-indent strictly
deeper than its head (head 2 / cont 4 at 5830, head 0 / cont 2 at 6585, head 0 / cont 4 at
1635). Two beliefs the burns falsified: that a column-0 continuation is legal inside a
`mutual` group (it is not -- 5831-5833 are indented 4), and that a blank line closes a
`mutual` group (it does not -- 5864 and 6002 are blank and the group continues at indent 2).

Usage:
  block_indent_check.py FILE...              exit 1 on any fire, fires as file:line: kind
  block_indent_check.py --selftest           the four-way on archived bytes; exit 0 only if
                                             every case matches its expected verdict

Falsifiability (--selftest is the proof, and it is a check the tool must PASS):
  (a) tm-Lib.L37zc-built   the first burn's bytes  -> MUST fire 11 (R1@6707 + col-0 conts)
  (b) tm-Lib.L37zc2-built  the second burn's bytes -> MUST fire 5  (the R1 class that killed
      a build the name-scanner had just green-lit, which is why this tool exists)
  (c) tm-Lib.L37zb2-built  the accepted green file -> MUST pass
  (d) tm-Lib.L37zc3-candidate, the repaired bytes  -> MUST pass
Archived pins live in /tmp/opencode/ntx; --selftest needs them (override with --pins DIR).
"""
import argparse
import re
import sys

NAME = r"[A-Za-z0-9_.‑'ℕ_][A-Za-z0-9_.‑'ℕ_]*"
HEAD = re.compile(r"^([\t ]*)unfolding (.+)$")
NAMELIST = re.compile(r"^[\t ]*" + NAME + r"(?:[\t ]+" + NAME + r")*[\t ]*$")
PINS = "/tmp/opencode/ntx"

# the four-way fixtures: (archived file, expected number of fires)
CASES = (
    ("tm-Lib.L37zc-built", 11, "first burn: R1@6707 + every column-0 `unfolding` continuation"),
    ("tm-Lib.L37zc2-built", 5, "second burn: R1@6707 + the four `mutual` continuations"),
    ("tm-Lib.L37zb2-built", 0, "accepted green baseline"),
    ("tm-Lib.L37zc3-candidate", 0, "repaired candidate that build 3 is gated on"),
)


def ind(line):
    return len(line) - len(line.lstrip())


def unfolding_statements(lines):
    """[(head_index, [cont_index])] -- a statement is its head plus the following physical
    lines that are pure name lists (the file writes wrapped name lists both ways)."""
    out, i = [], 0
    while i < len(lines):
        m = HEAD.match(lines[i])
        if m:
            conts, j = [], i + 1
            while j < len(lines):
                ln = lines[j]
                if ln.strip() == "" or ln.lstrip().startswith("--") or not NAMELIST.match(ln):
                    break
                conts.append(j)
                j += 1
            out.append((i, conts))
            i = j
        else:
            i += 1
    return out


def probe_lines(lines):
    """[(line_1based, kind, why)] for the two measured shape classes."""
    fires = []
    for i, ln in enumerate(lines):
        if ln.rstrip() != "mutual":
            continue
        j = i + 1
        while j < len(lines) and lines[j].strip() == "":
            j += 1
        if j >= len(lines) or ind(lines[j]) <= ind(ln):
            nxt = "end of file" if j >= len(lines) else f"indent {ind(lines[j])} {lines[j].strip()[:36]!r}"
            fires.append((i + 1, "R1 BLOCK-EMPTY",
                          f"`mutual` at indent {ind(ln)} has no body indented deeper than it; "
                          f"next non-blank line {j + 1 if j < len(lines) else '-'} is {nxt}"))
    for h, conts in unfolding_statements(lines):
        for c in conts:
            if ind(lines[c]) <= ind(lines[h]):
                fires.append((c + 1, "R2 CONT-INDENT",
                              f"continuation of the `unfolding` head at line {h + 1} "
                              f"(indent {ind(lines[h])}) sits at indent {ind(lines[c])}: the "
                              f"checker reads it as a new top-level declaration"))
    return fires


def probe(path):
    return probe_lines(open(path).read().split("\n"))


def selftest(pins):
    ok = True
    for name, want, note in CASES:
        path = f"{pins}/{name}"
        try:
            fires = probe(path)
        except OSError as e:
            print(f"[selftest {name}] MISSING {e}")
            ok = False
            continue
        got = len(fires)
        hit = got == want
        print(f"[selftest {name}] want={want} got={got} {'OK' if hit else 'WRONG'}  -- {note}")
        for k, kind, why in fires:
            print(f"    {path}:{k}: {kind} -- {why}")
        ok &= hit
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--pins", default=PINS)
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest(a.pins))
    if not a.files:
        ap.error("give a file to check, or --selftest")
    bad = False
    for p in a.files:
        for k, kind, why in probe(p):
            print(f"FIRED {p}:{k}: {kind} -- {why}")
            bad = True
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
