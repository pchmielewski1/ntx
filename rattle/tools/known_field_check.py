#!/usr/bin/env python3
"""known_field_check.py -- every `known.<path>` used on a line NEW or CHANGED between a pinned
build and the working file must be grounded, because each row's `known` is its OWN generated
record: a field path byte-verified in one row is no claim about the next row's variant
(mk-dev-RM.log: `known.k.result`, green in `file_piece_layer-loop-k-preserved`, is
"record `file_piece_layer-known-30` has no field `k`" in `file_piece_layer-returns-clause-some`).

A path passes when ANY ground, checked against bytes by this tool, holds:
  (pin)    the same `known.<path>` appears in the SAME top-level declaration's body in the pin
           (it survived that row's elaboration when the pin was verdicted);
  (inv)    the row is a row of function `fn` (longest prefix matching an `abbrev pub fn {l} :
           fn-given` record in Invariants.antt), and the path's root is a field of that record
           -- for `loop-<v>`, a further segment must be a state name the invariant's
           `λ now.` body mentions (`now.<seg>`) or the projections `invariant`/`measure`;
  (log)    a cited dev log's "the fields that can be named here are" line names the root
           verbatim (a dump licenses the fields it lists for THAT record, nothing else);
  (extra)  a JSON map path -> {"why": str, "file": str, "line": int, "quote": str} whose quote
           the tool verifies byte-present at file:line.

Usage: known_field_check.py --pin PIN FILE [--inv Invariants.antt] [--log LOG]... [--extra G.json]
Exit 0 = every edited-region path grounded. Nonzero = paths with no ground, printed with line.
"""
import argparse
import difflib
import json
import re
import sys

def top_regions(lines):
    """Map each 0-based line index to (region_key) = the header line of its top-level block."""
    heads = [i for i, l in enumerate(lines)
             if l and not l[0].isspace() and not l.startswith("--")
             and not l.startswith("unfolding") and not l.startswith("from ")
             and not l.startswith("mod ") and not l.startswith("abbrev ")
             and not l.startswith("open ")]
    out = {}
    h = -1
    for i in range(len(lines)):
        if i in heads:
            h = i
        out[i] = h
    return out

def changed_lines(pin, file_):
    pl, fl = pin.split("\n"), file_.split("\n")
    sm = difflib.SequenceMatcher(a=pl, b=fl, autojunk=False)
    changed = set()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            changed.update(range(j1, j2))
    return changed

PATH = re.compile(r"known\.((?:[A-Za-z0-9_-]+\.?)+)")

def inv_grounds(inv_text):
    """fn -> (roots, loop_state) from `abbrev pub fn {l} : fn-given ... record { ... }` blocks."""
    grounds = {}
    for m in re.finditer(r"abbrev pub ([\w-]+) \{𝓁\} : ([\w-]+)-given", inv_text):
        fn = m.group(1)
        # the record literal follows the signature up to the matching close brace at line start
        start = inv_text.find("{", m.end())
        depth, i = 0, start
        while i < len(inv_text):
            if inv_text[i] == "{": depth += 1
            elif inv_text[i] == "}":
                depth -= 1
                if depth == 0: break
            i += 1
        blk = inv_text[start:i + 1]
        roots = set(re.findall(r"^\s*([\w-]+)\s*=", blk, re.M))
        roots |= set(re.findall(r"\b(loop-[\w-]+)\s*=", blk))
        state = {}
        for lm in re.finditer(r"(loop-[\w-]+) = λ now\.(.*?);", blk, re.S):
            state[lm.group(1)] = set(re.findall(r"now\.([\w-]+)", lm.group(2)))
        grounds[fn] = (roots, state)
    return grounds

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--pin", required=True)
    ap.add_argument("--inv", default=None)
    ap.add_argument("--log", action="append", default=[])
    ap.add_argument("--extra", default=None)
    a = ap.parse_args()

    fl = open(a.file, encoding="utf-8").read()
    pin = open(a.pin, encoding="utf-8").read()
    changed = changed_lines(pin, fl)
    lines = fl.split("\n")
    reg = top_regions(lines)
    pin_lines = pin.split("\n")
    pin_reg = top_regions(pin_lines)

    inv_text = ""
    if a.inv:
        inv_text = open(a.inv, encoding="utf-8").read()
    grounds = inv_grounds(inv_text) if inv_text else {}

    dump_fields = set()
    for lg in a.log:
        ls = open(lg, encoding="utf-8").read().split("\n")
        for k, l in enumerate(ls):
            if "fields that can be named here are" in l:
                # the field list continues on following indented list lines; take the run
                for j in range(k, min(k + 6, len(ls))):
                    if "`" not in ls[j]:
                        break
                    dump_fields |= set(re.findall(r"`([\w-]+)`", ls[j]))

    extra = {}
    if a.extra:
        extra = json.load(open(a.extra, encoding="utf-8"))

    bad = []
    checked = 0
    for i in sorted(changed):
        l = lines[i]
        if l.strip().startswith("--"):
            continue
        for path in PATH.findall(l):
            checked += 1
            root = path.split(".")[0]
            segs = path.split(".")[1:]
            # (pin): same path in the same top-level block in the pin
            key = reg[i]
            ok = False
            if key is not None and key >= 0:
                header = lines[key]
                blk, collecting = [], False
                for pl_ in pin_lines:
                    if pl_ == header:
                        collecting = True
                    elif collecting and pl_ and not pl_.startswith((" ", "\t", "-")) and not pl_.startswith("unfolding"):
                        break
                    if collecting:
                        blk.append(pl_)
                if any(("known." + path) in bl for bl in blk):
                    ok = True
            # (inv)
            if not ok and grounds:
                header = lines[key] if key is not None else ""
                mt = re.match(r"pub ([\w-]+)", header) or re.match(r"([\w-]+)\s*:", header) or re.match(r"([\w-]+) ", header)
                row = mt.group(1) if mt else ""
                fn = None
                for f_ in grounds:
                    if row.startswith(f_ + "-") or row == f_:
                        if fn is None or len(f_) > len(fn):
                            fn = f_
                if fn:
                    roots, state = grounds[fn]
                    if root in roots:
                        if not segs:
                            ok = True
                        elif segs[0] in ("invariant", "invariant.0", "invariant.1", "invariant.2", "invariant.3", "measure") and root.startswith("loop-"):
                            ok = True
                        elif root.startswith("loop-") and root in state and segs[0] in state[root]:
                            ok = True
                        elif root.startswith("loop-") and segs[0].startswith("invariant"):
                            ok = True
            # (log)
            if not ok and root in dump_fields:
                ok = True
            # (extra)
            if not ok and path in extra:
                g = extra[path]
                real = open(g["file"], encoding="utf-8").read().split("\n")[g["line"] - 1]
                if g["quote"] in real:
                    ok = True
            if not ok:
                bad.append((i + 1, path, l.strip()[:100]))
    print("== known_field_check %s: %d path use(s) in edited region, %d ungrounded" % (a.file, checked, len(bad)))
    for n, p, l in bad:
        print("  %s:%d: known.%s -- no ground  |  %s" % (a.file, n, p, l))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
