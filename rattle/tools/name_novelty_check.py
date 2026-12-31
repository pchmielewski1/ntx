#!/usr/bin/env python3
"""name_novelty_check.py -- a declaration name must be NOVEL in its block: the checker refuses a
second declaration of the same name with

    error: `np_files-app` is already declared in this block
      --> crates/ntx_torrent_meta/proofs/Lib.antt:6630:1

(tm-dev-L37zc3.log, 2026-12-31). Nothing else in the gate set sees this class: the file still
elaborates, other declarations still get checked, and the duplicate's failure POISONS the
pre-existing proofs that cite the name it shadowed -- that build's poison line named the
pre-existing `pub np_files-app`'s own recursive call (Lib.antt:4224) and `np_files-take-step`
(Lib.antt:4236) as citing a declaration that did not prove. A borrowed name is therefore not a
cosmetic collision: it silently transfers pre-existing green proofs onto a new statement.

Why a writer falls into it (device e5746d1, this campaign's own words): a census of the name's
usages printed hits at 4219/4222/4223/4224/4237/4309 and they were read as "a pre-existing
homonym, not this member". They were the pre-existing declaration's own signature and body.
A usage hit outside the region being written is a COLLISION SIGNAL, never noise.

RULE (measured, not theorized). Partition by declaration: a col-0 line matching
`^(pub )?NAME :` is that name's signature. A name with more than one such line is declared
twice and FIRES. The accepted green file has 287 col-0 declaration names and 0 duplicate
signatures, so the rule does not fire on the file as accepted; it fires on exactly the one
name that the checker refused. The alternative "count groups of col-0 lines starting with
NAME" was measured and REJECTED: it fires on the file's two accepted `pub ruleset` lines and
on every multi-clause declaration (289 names), so it is not the checker's class.

Usage:
  name_novelty_check.py FILE... [--pin PIN]
      exit 1 listing every duplicate name; with --pin, a duplicate whose second signature is
      on a line NEW or CHANGED against PIN is marked NEW (introduced by this edit).
  name_novelty_check.py --selftest
      the three-way on archived bytes; exit 0 only if every case matches its expected verdict.

Falsifiability (--selftest must pass, and it is a check the tool has to fail without the rule):
  (a) tm-Lib.L37zc3-built  the build-3 bytes   -> MUST fire on exactly ['np_files-app']
  (b) tm-Lib.L37zb2-built  the accepted green  -> MUST pass
  (c) tm-Lib.L37zc4-candidate the renamed bytes -> MUST pass
Archived pins live in /tmp/opencode/ntx (--pins to override).
"""
import argparse
import difflib
import re
import sys

SIG = re.compile(r"^(?:pub\s+)?([A-Za-z_][\w.\-’…]*)\s*:")
KEYWORDS = {"mod", "from", "import", "use", "mutual", "unfolding", "ruleset", "where", "instance",
            "abbrev", "unfoldable", "opaque", "data", "record", "pub", "non-pub", "let", "in"}
PINS = "/tmp/opencode/ntx"


def signatures(lines):
    """{name: [line_1based]} for every col-0 signature `NAME : ...`."""
    out = {}
    for i, ln in enumerate(lines):
        if not ln or ln[0] in " \t" or ln.lstrip().startswith("--"):
            continue
        m = SIG.match(ln)
        if m and m.group(1) not in KEYWORDS:
            out.setdefault(m.group(1), []).append(i + 1)
    return out


def changed_lines(pin, path):
    """1-based line numbers of PIN that are new or changed in the file (a name is judged NEW
    when its second signature falls in one of these regions)."""
    a = open(pin).read().split("\n")
    b = open(path).read().split("\n")
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return {j + 1 + off for _, _, j1, j2 in sm.get_opcodes() if j1 != j2 for off in range(j2 - j1)}


def check(path, pin=None):
    lines = open(path).read().split("\n")
    sig = signatures(lines)
    dup = {n: v for n, v in sig.items() if len(v) > 1}
    new = set()
    if pin and dup:
        ch = changed_lines(pin, path)
        new = {n for n, v in dup.items() if any(l in ch for l in v[1:])}
    return dup, new


def report(path, pin=None):
    dup, new = check(path, pin)
    for n in sorted(dup):
        tag = "NEW (introduced by this edit)" if n in new else "pre-existing duplicate"
        print(f"FIRED {path}: {n} declared {len(dup[n])} times at lines {dup[n]} -- {tag}")
    return dup


def selftest(pins):
    CASES = (("tm-Lib.L37zc3-built", ["np_files-app"], "the build-3 bytes the checker refused"),
             ("tm-Lib.L37zb2-built", [], "accepted green baseline"),
             ("tm-Lib.L37zc4-candidate", [], "the renamed candidate"))
    ok = True
    for name, want, note in CASES:
        p = f"{pins}/{name}"
        try:
            dup = report(p)
        except OSError as e:
            print(f"[selftest {name}] MISSING {e}")
            ok = False
            continue
        got = sorted(dup)
        hit = got == want
        print(f"[selftest {name}] want={want} got={got} {'OK' if hit else 'WRONG'}  -- {note}")
        ok &= hit
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--pin")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--pins", default=PINS)
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest(a.pins))
    if not a.files:
        ap.error("give a file to check, or --selftest")
    bad = False
    for p in a.files:
        bad |= bool(report(p, a.pin))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
