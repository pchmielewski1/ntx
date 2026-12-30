#!/usr/bin/env python3
"""Structural guard: every `let` binding in an AnTT proof must be terminated by ` in`.

`mk-dev-DB.log` lost a whole build to one missing terminator -- `let pwr : ... = refl` with no
` in`, answered as "expected `in`, found the start of a new declaration (note: a `let` goes on with
`in` and the term that uses it)" at crate line 1524 -- and a file that does not elaborate prints a
LOWER block count, which reads as progress and is not.

Two rules, both learned from this file's own text:

* the span may not be bounded by indentation. A `grind` citation list is written one name per line
  and those items are aligned at, or shallower than, the binder's own column (see the `let vo`
  binding, whose items sit at column 4 while its ` in` is 50 lines below), so "next line at the
  binder's indentation" is not the end of a binding.
* the span ends at the next construct that opens at the binder's level: another `let`, or `elim`.
  That is also exactly the shape of the defect: a `let` with no terminator is followed by its
  sibling `let`, and the checker says so ("found the start of a new declaration").

Comment lines are skipped, because this file quotes C source inside comments -- the `let slots` in a
quoted comment is not a binding -- and a line is a terminator only when the code part of it ends in
` in`, so a citation list item that happens to end with the word `in` inside a comment is ignored.
"""
import pathlib
import re
import sys

BINDER = re.compile(r"^\s+let\s+\w+")
# A declaration head sits at column 0 and is not a comment -- the only span bound that cannot be fooled by
# indentation, since citation lists are written one name per line at or shallower than the binder.
DECL_AT_ZERO = re.compile(r"^[^ \t-]")
LET_TOKEN = re.compile(r"\blet\b")
IN_TOKEN = re.compile(r"\bin\b")


def check(path):
    """Every `let` needs its `in`. Counted, not pattern-matched on the neighbouring line.

    The first version stopped a binding's span at the next `let` or `elim` at the binder's level. That is wrong
    for this tree's own style: a binding's BODY is routinely a nested `let` (torrent_meta, `let hd : … =` then
    `let step : … =` then `elim […]` and `in step x refl in` five lines down), so the rule flagged sixteen
    bindings that had elaborated for weeks. Counting is the honest version: between the binder and the next
    column-0 declaration, the number of `in` tokens must at least match the number of `let` tokens, because
    each binding -- the one under inspection and every nested one -- consumes exactly one.
    """
    lines = pathlib.Path(path).read_text(encoding="utf-8").split("\n")
    bad = []
    for i, line in enumerate(lines):
        if line.lstrip().startswith("--") or not BINDER.match(line):
            continue
        lets = ins = 0
        for j in range(i, len(lines)):
            cur = lines[j]
            if j > i and not cur.strip() == "" and not cur.lstrip().startswith("--") and DECL_AT_ZERO.match(cur):
                break  # the next declaration: nothing after it can terminate this binding
            if cur.lstrip().startswith("--"):
                continue
            code = cur.split("--")[0]
            lets += len(LET_TOKEN.findall(code))
            ins += len(IN_TOKEN.findall(code))
        if ins < lets:
            bad.append((i + 1, line.strip()[:90]))
    return bad


def main():
    files = sys.argv[1:] or ["crates/ntx_merkle/proofs/Lib.antt"]
    total = 0
    for f in files:
        # `.rt` is the Rust-like source: `let x = e;` is a statement there, not a binder awaiting `in`.
        # Running this guard over it reported 1270 "unterminated" bindings on an unmodified HEAD file,
        # which is a worse failure than silence: a worker reading that number cannot tell a defect from
        # the language. Skip it by extension and say so, so the absence of output is an explained absence.
        if not f.endswith(".antt"):
            print(f"{f}: skipped (this guard reads AnTT binders; .rt `let` statements end in `;`)")
            continue
        bad = check(f)
        print(f"{f}: unterminated `let` bindings: {len(bad)}")
        for ln, txt in bad[:10]:
            print(f"   {ln}: {txt}")
        total += len(bad)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
