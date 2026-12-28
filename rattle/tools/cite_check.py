#!/usr/bin/env python3
"""Check that every `file.ext:LINE` citation in a crate's comments still points at what the comment claims.

Why this exists. Line coordinates rot, and nothing checks them. On 2026-12-27 a Task 9 batch deleted thirty
lines from `src/lib.rt` and remapped the comment citations by hand; one landed on `src/lib.rt:1510` when
`validate`'s `ensures none` had moved to `:1520`, and it was committed as "verified". A crate whose whole
honesty mechanism is "every claim cites the C or the code" cannot carry coordinates that drift, and no proof
build will ever notice.

How it decides, and why that is narrow on purpose. A cite is checked only when the comment puts a quotation
**immediately after** the coordinate -- `(src/core/ntx_torrent.c:417, "if (strcmp(paths[i], files[j].path)
!= 0 || lens[i] != files[j].len)")`. That quotation must appear in the cited range, one line of slack each
side, with comment leaders collapsed so a re-wrapped quote still matches. Everything else is reported as
UNVERIFIED and is **not** a failure: a cite that quotes nothing makes no checkable claim, and the alternative
-- harvesting quotes from the surrounding prose -- was measured on this crate to produce thirty "mismatches"
of which twenty-nine were invented (a goal name, the words "feeds the validator", a backticked lemma two
sentences away). A gate that cries wolf gets ignored, so this one stays quiet unless it is sure.

Targets resolve against the crate directory (`src/lib.rt`, `specs/Lib.antt`, `proofs/Lib.antt`), then the
rattle root, then the repository (`src/core/ntx_torrent.c` -- the read-only C tree most cites aim at), then
the toolchain (`library/alloc/src/vec.rt`).

  cite_check.py CRATE_DIR [CRATE_DIR ...]     e.g. rattle/crates/ntx_torrent_meta
  cite_check.py --quiet CRATE_DIR             summary and failures only
  cite_check.py --self-test                   the fixture: catches a stale coordinate, ignores prose

Exit 0 = no mismatch and no dead coordinate. Exit 1 = at least one, listed with what the comment said and
what the line actually says.
"""

from __future__ import annotations

import pathlib
import re
import sys

# `py` is in the extension set for the one kind of claim a C coordinate cannot carry: which row the
# vector generator built, and what it wrote into it (`crates/ntx_merkle/src/tests.rt` cites
# `tools/gen_vectors.py` for a flip row's tampered byte). Nothing else in `crates/` cites a `.py`.
COORD = r"([A-Za-z0-9_./-]+\.(?:rt|antt|c|h|hpp|py)):(\d+)(?:-(\d+))?"
CITE = re.compile(COORD)
OPENQ = "`\x22\u201c\u201d\u2032\u00b4"
# The quotation must follow the coordinate with at most a separator between: `, "..."` or `: "..."`.
# A separator is required, so "cite then prose" cannot be mistaken for "cite then quotation", and the capture
# is non-greedy so it stops at the first closing quote -- C code inside a quotation is full of parentheses,
# and excluding them made the regex reach past the real quotation and capture unrelated prose instead.
CITED = re.compile(COORD + r"\s*[,;]\s*[" + OPENQ + r"]([^" + OPENQ + r"]{6,240}?)[" + OPENQ + r"]")

LEADER = re.compile(r"^\s*(?:--|//+|/\*+|\*+)\s?")

# The toolchain's own tree, for cites that point outside this repository.
RATTLE_ROOTS = [pathlib.Path("/home/user/Projects/rattle/rattle"),
                pathlib.Path.home() / "Projects/rattle/rattle"]


def strip_leader(line: str) -> str:
    return LEADER.sub("", line.strip()).strip()


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def norm_quote(text: str) -> str:
    """Collapse a quotation that was wrapped across comment lines, leaders and all."""
    return norm(" ".join(strip_leader(l) for l in text.split("\n")))


def resolve(cite_path: str, crate: pathlib.Path, repo: pathlib.Path):
    """(path, kind) or (None, None). kind: crate / rattle / repo / toolchain."""
    for base, kind in ((crate, "crate"), (crate.parent, "rattle"), (repo, "repo")):
        p = base / cite_path
        if p.is_file():
            return p, kind
    for root in RATTLE_ROOTS:
        if root.is_dir():
            p = root / cite_path
            if p.is_file():
                return p, "toolchain"
            hits = sorted(root.rglob(pathlib.Path(cite_path).name))
            if len(hits) == 1:
                return hits[0], "toolchain"
    hits = sorted(repo.rglob(pathlib.Path(cite_path).name))
    return (hits[0], "repo") if len(hits) == 1 else (None, None)


def comment_runs(lines: list[str]):
    """Maximal runs of comment lines, as (first_line_number, joined_text, physical_lines)."""
    run: list[tuple[int, str]] = []
    for n, line in enumerate(lines, 1):
        if LEADER.match(line) and line.strip():
            run.append((n, line))
        elif run:
            yield run[0][0], norm(" ".join(strip_leader(l) for _, l in run)), run
            run = []
    if run:
        yield run[0][0], norm(" ".join(strip_leader(l) for _, l in run)), run


def physical_line(run: list[tuple[int, str]], coordinate: str, fallback: int) -> int:
    for n, line in run:
        if coordinate in line:
            return n
    return fallback


def scan(crate: pathlib.Path, repo: pathlib.Path, quiet: bool) -> tuple[int, int, int]:
    """Returns (bad, unverified, total)."""
    cache: dict[pathlib.Path, list[str]] = {}
    bad = unverified = total = 0

    def target_lines(p: pathlib.Path) -> list[str]:
        if p not in cache:
            cache[p] = p.read_text(encoding="utf-8", errors="replace").split("\n")
        return cache[p]

    for src in sorted(list(crate.rglob("*.rt")) + list(crate.rglob("*.antt"))):
        lines = src.read_text(encoding="utf-8", errors="replace").split("\n")
        for first, joined, run in comment_runs(lines):
            seen: set[tuple[str, str, str | None]] = set()
            for m in CITED.finditer(joined):
                path, lo_s, hi_s, quote = m.group(1), m.group(2), m.group(3), m.group(4)
                seen.add((path, lo_s, hi_s))
                total += 1
                at = physical_line(run, f"{path}:{lo_s}", first)
                target, kind = resolve(path, crate, repo)
                if target is None:
                    print(f"{src}:{at}: UNRESOLVED {path}:{lo_s} -- no such file here or in the toolchain")
                    bad += 1
                    continue
                src_lines = target_lines(target)
                lo, hi = int(lo_s), int(hi_s or lo_s)
                if hi > len(src_lines):
                    print(f"{src}:{at}: DEAD COORDINATE {path}:{lo} "
                          f"({target.name} has {len(src_lines)} lines)")
                    bad += 1
                    continue
                # A single-line cite must hit that line: one line of slack there is what let a thirty-line
                # deletion pass as "verified". Ranges get a line of slack each side, for a quote that spans
                # the boundary of a multi-line expression.
                slack = 0 if hi == lo else 1
                span = norm(" ".join(strip_leader(x)
                                     for x in src_lines[max(0, lo - 1 - slack):hi + slack]))
                want = norm_quote(quote)
                if re.fullmatch(r"[A-Za-z0-9_.\-]+", want):
                    # A single word in backticks after a coordinate is a name from the citing side -- a row
                    # name, a lemma name -- not a quotation of the target. Checking it invents failures.
                    seen.add((path, lo_s, hi_s))
                    continue
                if want not in span:
                    print(f"{src}:{at}: MISMATCH {path}:{lo}-{hi} ({kind})")
                    print(f"    comment claims : {want[:118]}")
                    print(f"    the line says  : {span[:118]}")
                    bad += 1
            for m in CITE.finditer(joined):
                key = (m.group(1), m.group(2), m.group(3))
                if key in seen:
                    continue
                total += 1
                unverified += 1
                if not quiet:
                    at = physical_line(run, m.group(0), first)
                    print(f"{src}:{at}: UNVERIFIED {m.group(0)} -- quotes nothing, so nothing is checked")
    return bad, unverified, total


def self_test(repo: pathlib.Path) -> int:
    """A fixture crate. The tool must catch a stale coordinate and must not invent a failure otherwise."""
    import tempfile
    root = pathlib.Path(tempfile.mkdtemp(prefix="cite-selftest-"))
    crate = root / "rattle" / "crates" / "demo"
    (crate / "src").mkdir(parents=True)
    (crate / "src" / "lib.rt").write_text(
        "pub fn validate(x: u64) -> u64\n"
        "    ensures none { result ≡ None → acceptable x ≡ false }\n"
        "{\n    x\n}\n", encoding="utf-8")
    proofs = crate / "proofs"
    proofs.mkdir()

    def write_proofs(body: str) -> pathlib.Path:
        p = proofs / "Lib.antt"
        p.write_text(body, encoding="utf-8")
        return p

    good = write_proofs(
        "-- `validate`'s own clause (src/lib.rt:2, `ensures none { result ≡ None → acceptable x ≡ false }`) "
        "-- is the claim.\n-- A bare cite with no quotation (src/lib.rt:4) says nothing checkable.\n")
    bad_cases = []

    bad, unver, tot = scan(crate, root, quiet=True)
    if bad != 0:
        bad_cases.append(f"clean fixture reported {bad} bad (want 0)")
    if unver != 1:
        bad_cases.append(f"clean fixture reported {unver} unverified (want 1)")

    # The exact failure mode this tool was written for: the code loses a line, the cite does not move.
    shifted = crate / "src" / "lib.rt"
    shifted.write_text("// a comment added above the function\n" +
                       shifted.read_text(encoding="utf-8"), encoding="utf-8")
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 1:
        bad_cases.append(f"stale coordinate reported {bad} bad (want exactly 1)")

    # A cite into a file that does not exist at all must be named, not skipped.
    write_proofs("-- nowhere (src/lib.rt:9999, `ensures none`)\n")
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 1:
        bad_cases.append(f"dead coordinate reported {bad} bad (want exactly 1)")

    # Prose next to a cite is not evidence: this must stay quiet.
    write_proofs("-- `helper` (src/lib.rt:3) is the body, and it feeds the validator with `x`. Not a quotation.\n")
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 0:
        bad_cases.append(f"prose-only cite reported {bad} bad (want 0 -- that is the false-positive class)")

    print("self-test: " + ("FAIL\n  " + "\n  ".join(bad_cases) if bad_cases else
                           "ok -- stale coordinate caught, dead coordinate named, prose ignored, clean passes"))
    return 1 if bad_cases else 0


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    args = [a for a in argv if not a.startswith("-")]
    if "--self-test" in argv:
        return self_test(pathlib.Path.cwd())
    if not args:
        print(__doc__)
        return 2
    repo = pathlib.Path.cwd()
    while repo != repo.parent and not (repo / ".git").exists():
        repo = repo.parent
    bad = unverified = total = 0
    for a in args:
        b, u, t = scan(pathlib.Path(a), repo, quiet)
        print(f"== {a}: {t} cite(s), {b} bad, {u} unverified")
        bad, unverified, total = bad + b, unverified + u, total + t
    if bad:
        return 1
    print(f"ok: {total - unverified}/{total} cite(s) carry an adjacent quotation that matches; "
          f"{unverified} quote nothing (unchecked, which is not the same as clean)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
