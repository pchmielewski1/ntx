#!/usr/bin/env python3
"""The measurement a proving round is allowed to report.

Why this exists, all of it learned the hard way in Task 9:
  * without `--keep_going` Bazel stops at the first failing action, so the crate's own proof report never
    prints and the only `found N errors` in the log belongs to `NAME.tests`;
  * a parse abort anywhere in a file drops every obligation after it, so the block count can fall from 34 to
    3 and look like progress. Fewer blocks is not evidence, it is unseen;
  * an unresolved `crate.needs` import errors at the import line, outside every declaration's range, so the
    whole file looks proved;
  * and the one nobody had a check for: citing a declaration whose own tactic failed makes the blocks that
    depended on it vanish, so a green count rests on an open lemma. That is what `poison` is for.

Usage:
  gate_stats.py LOG...                 report each log (blocks, kinds, parse aborts, unresolved, poison)
  gate_stats.py --diff OLD NEW         compare blocks as a multiset of (kind, unopened terms)
  gate_stats.py --crate DIR            directory whose proofs/** files the citations are read from
Exit code: 1 if any parse abort, unresolved-name error, or poison citation is found.
"""
import argparse
import collections
import pathlib
import re
import sys

KIND = re.compile(r"^error:\s*(.*)")
LOC = re.compile(r"--> (\S+?):(\d+):(\d+)")
TERMISH = re.compile(r"`([^`]*)`")
DECL_AT = re.compile(r"^\s*(?:pub\s+)?([A-Za-z0-9_.!?'\-]+)\s*(?:\{[^}]*\})?\s*(?:\([^)]*\))?\s*[:=]")

# A name the checker could not resolve. These land outside declaration ranges, so they must be counted
# separately from the proof blocks.
UNRESOLVED = re.compile(
    r"is not in scope|cannot be named from here|has no field|no such (?:module|field|item)"
    r"|not found|was not used so far|is private|unresolved"
    # Task 9 round 23: a whole class sat outside this list. `module Y has no Z that can be named from here`
    # -- the wording a failed `from ... use` in a proofs file or a crate.needs import produces -- matched
    # none of the above, so a run with two rows silently dropped printed `unresolved-name errors 0`.
    r"|has no [^`]{0,80} that can be named from here|is no child of"
    r"|crate\.needs|Rattle\.testdata"
)
PARSE = re.compile(
    r"starts at column|still open|expected token|unexpected token|parse error"
    r"|expected `\)|expected `,`|indent it past"
)


def blocks_of(text):
    """Blocks: an `error:` line plus its indented detail, cut at the first blank line."""
    out, cur = [], None
    for line in text.split("\n"):
        if line.startswith("error:"):
            if cur is not None:
                out.append(cur)
            cur = [line]
        elif cur is not None:
            if line.strip() == "":
                out.append(cur)
                cur = None
            else:
                cur.append(line)
    if cur is not None:
        out.append(cur)
    return out


def kind_of(block):
    m = KIND.match(block[0])
    head = m.group(1) if m else block[0]
    return re.sub(r"`[^`]*`", "`X`", head).strip()[:78]


def terms_of(block):
    return tuple(sorted({t for t in TERMISH.findall("\n".join(block)) if len(t) < 90}))


def failed_names(blocks, root):
    """Declaration names whose own tactic failed, read from the source at each block's `-->` location."""
    cache, names = {}, {}
    for b in blocks:
        for line in b:
            m = LOC.search(line)
            if not m:
                continue
            path, ln = m.group(1), int(m.group(2))
            p = pathlib.Path(root) / path if not path.startswith("/") else pathlib.Path(path)
            if p not in cache:
                try:
                    cache[p] = p.read_text(encoding="utf-8", errors="replace").split("\n")
                except OSError:
                    cache[p] = []
            src = cache[p]
            # The `-->` line is the tactic's start; the declaration's name is at or above it.
            for i in range(min(ln - 1, len(src) - 1), max(-1, ln - 1 - 8), -1):
                d = DECL_AT.match(src[i])
                if d and (d.group(1).endswith("-goal") is False):
                    names.setdefault(d.group(1), f"{path}:{ln}")
                    break
    return names


def citations(root):
    """Names cited by a tactic in the crate's proof files: `grind (a, b)`, `unfolding x`, `let y = z`,
    `elim z`, `rw [z]`. Comment lines are skipped: a mention in prose is not a citation."""
    out = collections.defaultdict(set)
    for p in sorted(pathlib.Path(root).rglob("*.antt")):
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
            s = line.strip()
            if s.startswith("--") or not s:
                continue
            body = s.split("--")[0]
            for m in re.finditer(r"grind(?:\s+only)?\s*\(([^)]*)\)", body):
                for part in m.group(1).split(","):
                    part = part.strip().split(".")[0].strip()
                    if part and part != "known":
                        out[part].add(f"{p.name}:{n}")
            for m in re.finditer(r"\b(?:unfolding|elim|rw|ap|induction)\s+([A-Za-z0-9_.!?'\-]+)", body):
                out[m.group(1).split(".")[0]].add(f"{p.name}:{n}")
            for m in re.finditer(r"let\s+[^\s=]+\s*(?::[^=]+)?=\s*([A-Za-z0-9_.!?'\-]+)", body):
                out[m.group(1).split(".")[0]].add(f"{p.name}:{n}")
    return out


def report(log, root):
    text = pathlib.Path(log).read_text(encoding="utf-8", errors="replace")
    bl = blocks_of(text)
    kinds = collections.Counter(kind_of(b) for b in bl)
    # Only the header counts: a refusal's detail text quotes the model, and the model says things like
    # "has no field `bogus`" about terms that are perfectly in scope.
    parse = [b[0] for b in bl if PARSE.search(b[0])]
    unres = [b[0] for b in bl if UNRESOLVED.search(b[0])]
    found = re.findall(r"found (\d+) error", text)
    failed = failed_names(bl, root)
    cited = citations(root)
    poison = {n: (where, cited[n]) for n, where in failed.items() if n in cited}
    print(f"== {log}")
    print(f"   blocks {len(bl)}   found-errors lines: {found or 'none'}")
    for k, n in kinds.most_common():
        print(f"   {n:>4}  {k}")
    print(f"   parse aborts {len(parse)}   unresolved-name errors {len(unres)}")
    for p in parse[:5]:
        print(f"     parse: {p[:150]}")
    for u in unres[:5]:
        print(f"     unresolved: {u[:150]}")
    print(f"   declarations that failed: {len(failed)}")
    if poison:
        print(f"   POISON {len(poison)}: a proof cites a declaration that did not prove")
        for n, (where, sites) in sorted(poison.items()):
            print(f"     {n}  failed at {where}  cited by {', '.join(sorted(sites)[:4])}")
    else:
        print("   poison: none (no proof cites a failing declaration)")
    bad = bool(parse) or bool(unres) or bool(poison)
    return bad, collections.Counter((kind_of(b), terms_of(b)) for b in bl)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="*")
    ap.add_argument("--crate", default=".")
    ap.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"))
    a = ap.parse_args()
    if a.diff:
        old, new = (blocks_of(pathlib.Path(p).read_text(encoding="utf-8", errors="replace")) for p in a.diff)
        ca = collections.Counter((kind_of(b), terms_of(b)) for b in old)
        cb = collections.Counter((kind_of(b), terms_of(b)) for b in new)
        print(f"{a.diff[0]}: {sum(ca.values())} blocks   {a.diff[1]}: {sum(cb.values())} blocks")
        print("IDENTICAL:", ca == cb)
        for label, d in (("closed/changed (in OLD only)", ca - cb), ("new/changed (in NEW only)", cb - ca)):
            print(f"-- {label}")
            for (k, t), n in d.items():
                print(f"   x{n} {k} | {', '.join(x[:55] for x in t[:5])}")
        return 0
    bad = False
    for log in a.logs:
        b, _ = report(log, a.crate)
        bad = bad or b
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
