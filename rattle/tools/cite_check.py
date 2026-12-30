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

import json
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
# An escaped quote (`\"`) is allowed inside, because C lines that quote a string literal are exactly the lines
# worth citing: `crates/ntx_btmsg/specs/Lib.antt` cites src/core/ntx_session_bt_hs.c:74,
# `memcpy(m + 1, "BitTorrent protocol", 19);`, and without the `\\.` alternative the capture stopped at the
# first `\"`, kept the backslash, and reported a truthful cite as a MISMATCH.
CITED = re.compile(COORD + r"\s*[,;]\s*[" + OPENQ + r"]((?:[^" + OPENQ + r"\\]|\\.){6,240}?)[" + OPENQ + r"]")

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
                # `\"` in a comment stands for the `"` the C actually has: strip the escaping backslash so the
                # comparison is against the source line, not against the comment's escaping of it.
                quote = re.sub(r"\\([" + OPENQ + r"])", r"\1", quote)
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
                if target.suffix == ".py":
                    # A `.py` coordinate pins only what our own generator wrote, never what is true, so the
                    # fidelity is in the quoted sentence and the line number is decoration. Measured twice on
                    # 2026-12-28: another crate inserting lines into `tools/gen_vectors.py` turned
                    # `crates/ntx_merkle/src/tests.rt`'s `.py` cite red -- a break in a crate nobody was
                    # editing, over a claim about a byte the generator emits. So the sentence must exist in the
                    # file; where it sits is whoever-next-edits-the-generator's business. C, headers, `.rt` and
                    # `.antt` keep the line-exact rule -- those are the authorities, and line slack there is
                    # what once let a thirty-line deletion pass as "verified".
                    whole = norm(" ".join(strip_leader(x) for x in src_lines))
                    want_py = norm_quote(quote)
                    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", want_py) and want_py not in whole:
                        print(f"{src}:{at}: MISMATCH {path}:{lo} ({kind}) -- that sentence is not in the file"
                              " anywhere, so the claim describes no generator behaviour")
                        print(f"    comment claims : {want_py[:118]}")
                        bad += 1
                    continue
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
                    # Where did it go? An insertion ABOVE a citation drifts its coordinate silently, and the
                    # repair is otherwise a manual grep per coordinate: measured 2026-12-30, an 18-line lemma
                    # inserted at `proofs/Lib.antt:483` of `ntx_merkle` put five citations red (`:1153`,
                    # `:1061`, `:1296` among them) while 321 others absorbed the shift inside tolerance. The
                    # tool already knows the sentence, so let it say where the sentence lives.
                    if want:
                        flat = [norm(strip_leader(x)) for x in src_lines]
                        hits = [i + 1 for i, t in enumerate(flat) if want in t]
                        if not hits:            # a quote can straddle a line break; try a short window
                            hits = [i + 1 for i in range(len(flat))
                                    if want in " ".join(flat[i:i + 3])]
                        if hits:
                            extra = f", also {', '.join(map(str, hits[1:4]))}" if len(hits) > 1 else ""
                            print(f"    quote lives at : {path}:{hits[0]}{extra} "
                                  f"-- {hits[0] - lo:+d} from where this cite says; repoint or drop the number")
                        else:
                            print(f"    quote in file  : nowhere in {path} -- the claim describes text that"
                                  " does not exist, so deleting the cite is the honest repair")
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

    # A quoted C line that itself contains a string literal: the escape must not break the comparison.
    (root / "rattle" / "src").mkdir(parents=True, exist_ok=True)
    (root / "rattle" / "src" / "demo.c").write_text('int main(void) {\n    puts("hello world");\n}\n',
                                                    encoding="utf-8")
    write_proofs('-- writes the greeting (src/demo.c:2, "    puts(\\"hello world\\");") on its own line.\n')
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 0:
        bad_cases.append(f"a cite quoting a C line with an escaped string literal reported {bad} bad (want 0)")
    write_proofs('-- writes the greeting (src/demo.c:2, "    puts(\\"goodbye world\\");") on its own line.\n')
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 1:
        bad_cases.append(f"a cite mis-quoting a C line with an escaped string literal reported {bad} bad (want 1)")

    # The `.py` rule, pinned: a generator cite is checked by its sentence, not by its line, because our own
    # generator is edited by every crate's work and a line number there pins nothing about the C.
    gen = root / "rattle" / "tools" / "demo_gen.py"
    gen.parent.mkdir(parents=True, exist_ok=True)
    gen.write_text("# a generator\nSENT = 'the flip row carries the honest tampered byte'\n", encoding="utf-8")
    write_proofs("-- the tampered byte (tools/demo_gen.py:999, "
                 "\"the flip row carries the honest tampered byte\") is what :106 compares.\n")
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 0:
        bad_cases.append(f"a .py cite with a drifted line but a real sentence reported {bad} bad (want 0)")
    write_proofs("-- the tampered byte (tools/demo_gen.py:2, "
                 "\"the flip row carries a byte nobody writes\") is what :106 compares.\n")
    bad, _, _ = scan(crate, root, quiet=True)
    if bad != 1:
        bad_cases.append(f"a .py cite quoting a sentence the generator never wrote reported {bad} bad (want 1)")

    # The ratchet, pinned: debt may shrink, never grow, and a ceiling that cannot be read is a stop.
    import contextlib
    import io
    base = root / "cite-baseline.json"

    def rc(counts, write=False):
        with contextlib.redirect_stdout(io.StringIO()):
            return ratchet(counts, str(base), write)

    if rc({"crates/demo": 4}, write=True) != 0:
        bad_cases.append("recording a ceiling must succeed")
    if rc({"crates/demo": 5}) == 0:
        bad_cases.append("unverified cites growing past the recorded ceiling must fail the gate")
    if rc({"crates/demo": 4}) != 0:
        bad_cases.append("sitting exactly at the ceiling must pass")
    if rc({"crates/demo": 2}) != 0:
        bad_cases.append("shrinking cite debt must pass")
    if rc({"crates/brand-new": 1}) == 0:
        bad_cases.append("a target with no recorded ceiling must fail, not be skipped")
    with contextlib.redirect_stdout(io.StringIO()):
        missing = ratchet({"crates/demo": 1}, str(root / "no-such-baseline.json"), False)
    if missing == 0:
        bad_cases.append("a missing baseline must stop with an error, never report success")

    print("self-test: " + ("FAIL\n  " + "\n  ".join(bad_cases) if bad_cases else
                           "ok -- stale coordinate caught, dead coordinate named, prose ignored, clean"
                           " passes, ratchet holds (grow fails, shrink passes, missing ceiling stops)"))
    return 1 if bad_cases else 0


def ratchet(counts, path, write):
    """Cite debt may shrink, never grow. `counts` maps a scanned target to its unverified count.

    An UNVERIFIED cite is one nobody read against the C -- 714 of them tree-wide on 2026-12-28, most of them
    in `crates/ntx_torrent_meta` (309) -- and a report that only prints the number is a backlog nobody owns.
    Recorded per target, it becomes a ceiling: a crate that adds a quote-less cite fails the gate, and a crate
    that burns debt down is told so it can lower the ceiling.

    What this deliberately does NOT do is fill the quotes in. `ntx_hash_msg` reached 0 unverified by taking
    each quotation mechanically from the C line at its own coordinate, which is honest only because a human
    read each pairing: a quotation copied from the cited line always *matches*, so automating it would turn
    714 "unchecked" rows into 714 "checked" rows without anyone comparing the claim to the code. The gate
    checks that a quote matches its coordinate, never that it is the quote the comment means.
    """
    p = pathlib.Path(path)
    if write:
        p.write_text(json.dumps({k: counts[k] for k in sorted(counts)}, indent=1, sort_keys=True) + "\n",
                     encoding="utf-8")
        print(f"ratchet: recorded {sum(counts.values())} unverified cite(s) across {len(counts)} target(s)"
              f" as the ceiling in {p}")
        return 0
    if not p.is_file():
        print(f"ratchet: no baseline at {p}. Run `python3 tools/cite_check.py … --ratchet-write` once, by"
              f" hand, having read what you are certifying. A red gate is a work item, not an ambient state.")
        return 1
    ceiling = json.loads(p.read_text(encoding="utf-8"))
    rc = 0
    for k in sorted(counts):
        was, now = ceiling.get(k), counts[k]
        if was is None:
            print(f"RATCHET {k}: new target with {now} unverified cite(s) and no recorded ceiling."
                  f" Quote its cites or add it to the baseline by hand.")
            rc = 1
        elif now > was:
            print(f"RATCHET {k}: unverified cites grew {was} -> {now} (+{now - was}). A cite that quotes"
                  f" nothing is a claim nobody read against the C. Quote it, or drop it.")
            rc = 1
        elif now < was:
            print(f"ratchet {k}: {was} -> {now}, {was - now} closed. Lower the ceiling by hand so the next"
                  f" writer cannot quietly spend it back.")
    return rc


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    # The value after `--ratchet` is a file the gate reads, not a crate to scan. Without this the tool scanned
    # its own baseline as a target of 0 cites and then refused it as "a new target with no recorded ceiling",
    # i.e. it made work for itself out of its own bookkeeping.
    args = [a for a in argv if not a.startswith("-")]
    if "--ratchet" in argv:
        i = argv.index("--ratchet") + 1
        if i >= len(argv) or argv[i].startswith("--"):
            # Measured 2026-12-30: a controller ran `cite_check.py --ratchet` with no value and got an
            # IndexError traceback out of main(). The value is a file the gate reads, not optional.
            sys.exit("usage: cite_check.py CRATE... --ratchet tools/cite-baseline.json "
                     "(the baseline path is required and resolves against CWD -- run from the rattle root, "
                     "or the scan reads 0 cites and the ratchet says `no baseline`)")
        args.remove(argv[i])
    if "--self-test" in argv:
        return self_test(pathlib.Path.cwd())
    if not args:
        print(__doc__)
        return 2
    repo = pathlib.Path.cwd()
    while repo != repo.parent and not (repo / ".git").exists():
        repo = repo.parent
    bad = unverified = total = 0
    counts = {}
    for a in args:
        b, u, t = scan(pathlib.Path(a), repo, quiet)
        print(f"== {a}: {t} cite(s), {b} bad, {u} unverified")
        counts[a] = counts.get(a, 0) + u
        bad, unverified, total = bad + b, unverified + u, total + t
    if bad:
        return 1
    print(f"ok: {total - unverified}/{total} cite(s) carry an adjacent quotation that matches; "
          f"{unverified} quote nothing (unchecked, which is not the same as clean)")
    if "--ratchet" in argv or "--ratchet-write" in argv:
        base = argv[argv.index("--ratchet") + 1] if "--ratchet" in argv else "tools/cite-baseline.json"
        return ratchet(counts, base, "--ratchet-write" in argv)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
