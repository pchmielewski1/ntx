#!/usr/bin/env python3
"""Phase gate: every name imported from `...crate.needs` must be declared in that crate's proofs/.

Why this exists (Task 9, 2026-12-25): `dir_ok-returns-goal` and `walk_into-loop-i-preserved-goal`
were imported from `crate.needs` with no declaration anywhere, and BOTH targets built silently --
the checker does not demand an inhabitant per needs name, so an undeclared obligation is simply
never checked, and a contract that looks proved is not. This script is the check the checker omits.

Run it as `make -C rattle needs`, or `python3 rattle/tools/needs_check.py [crates-dir]` from anywhere
(cwd does not matter: the default is this file's own `../crates`); exit 1 on any missing inhabitant.
It is only trustworthy if it is falsifiable. Two modes to test, both from a copy so the tree is safe:
`git archive <sha> rattle/crates | tar -x -C /tmp/x` and point it at the extracted tree to see it report
a known-missing name; and append a `crate.needs use` block whose second line is indented garbage to a
copy of some `proofs/*.antt` -- it must exit 1 with `PARSE-ABORT`, not walk past the line. The bug that
made the second mode necessary (Task 9, 2026-12-26): an obligation name containing `!` failed the old
continuation pattern, the block ended there, and the tool reported 217 names and exit 0 for a tree that
had 274, skipping this crate's whole remaining block.
"""
import re
import sys
from pathlib import Path

# Resolved from this file, not the cwd: `make -C rattle needs` runs it from rattle/, a human from the repo root.
ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "crates")

# `pub` before `from` is legal AnTT and was invisible here -- a needs-block nobody parsed is exactly the
# silence this gate exists to catch, so it is accepted rather than assumed absent.
NEEDS_START = re.compile(r"^\s*(?:pub\s+)?from\s+\S*crate\.needs\s+use\b(.*)$")
# A continuation line is indentation plus comma-separated names and nothing else. Anything else (a
# comment, a blank line, a declaration) ends the import block. Without this the parser swallowed
# prose from the comments that follow and reported every English word as a missing inhabitant.
#
# The charset is deliberately wide. An obligation name carries the spelling of the code it came from,
# `!` included (`tests-every_field_of_every_row-assert!cast-piece_length-then-eq`), and the previous
# `[\w.\-']+` rejected that line -- which ended the block *silently* and dropped every name after it:
# 217 reported where the truth was 274, with this crate's whole remainder skipped and exit 0. A gate
# that goes quiet when it cannot parse is the failure this file exists to catch, so a name is now
# anything without statement syntax, and a line that is indented like a member but is not one is an
# error rather than a terminator (see `ABORTS`).
NAME_CHARS = re.compile(r"\w")
NOT_A_NAME = re.compile(r"[:=()\[\]{}|;<>*+/%\\]")


def is_continuation(body: str) -> bool:
    """`body` is comment-stripped. True for an indented line of comma-separated names."""
    if not body.strip() or body[0] not in " \t":
        return False
    for tok in body.replace(",", " ").split():
        if tok == "as":  # `List as VList` is legal in an import list
            continue
        if NOT_A_NAME.search(tok) or not NAME_CHARS.search(tok):
            return False
    return True
DECL = re.compile(
    # The keyword and its modifier, in either order: the crates write both `pub abbrev x :` and
    # `abbrev pub x :` (proofs/Invariants/ForTests/Tests.antt:13), and a declaration this misses turns a
    # proved obligation into a reported MISSING.
    # The name uses the same alphabet as the import side, for the same reason: the checker prints
    # obligation names with `!` in them, so `pub tests-…-assert!cast-piece_length-then-eq {𝓁} : …` is a
    # declaration. A `[\w.\-']+` here misses it and turns a declared obligation into a false MISSING -- the
    # mirror of the truncation bug above, found by the implementer rather than by me (Task 9, 2026-12-26).
    r"^\s*(?:(?:pub|mutual|partial)\s+)*(?:abbrev|theorem|lemma|mod|inductive|structure|record|def)?"
    r"\s*(?:(?:pub|mutual|partial)\s+)*([A-Za-z_][^\s,;:=()\[\]{}|;<>*+/%\\]*)\s*[:=({]"
)


def strip_comment(line: str) -> str:
    """Drop an AnTT `--` line comment; these files have no string literals containing `--`."""
    cut = line.find("--")
    return line if cut < 0 else line[:cut]


def needs_names(text: str) -> tuple[set[str], list[tuple[int, str]]]:
    """The names in every `crate.needs use` block, plus the lines that aborted a block."""
    out: set[str] = set()
    aborts: list[tuple[int, str]] = []
    lines = text.splitlines()
    for i, raw in enumerate(lines):
        m = NEEDS_START.match(strip_comment(raw))
        if not m:
            continue
        chunk = m.group(1)
        j = i + 1
        while j < len(lines):
            body = strip_comment(lines[j])
            if not is_continuation(body):
                # An indented line that is not a comment, not blank and not a name list can only be a
                # member of this list that this parser refused. Say so instead of walking away: a
                # truncated block used to look exactly like a complete one.
                if body.strip() and body[0] in " \t":
                    aborts.append((j + 1, lines[j].strip()))
                break
            chunk += " " + body
            j += 1
        for tok in chunk.replace(",", " ").split():
            if tok != "as" and NAME_CHARS.search(tok) and not NOT_A_NAME.search(tok):
                out.add(tok)
    return out, aborts


def declared_names(crate: Path) -> set[str]:
    """Every name a proofs/ file gives a statement or definition to, plus record field labels."""
    names: set[str] = set()
    # rglob, not glob: the ForTests convention puts statements in proofs/Invariants/ForTests.antt and
    # proofs/Invariants/ForTests/Tests.antt, and a record down there is still an inhabitant.
    for pf in sorted((crate / "proofs").rglob("*.antt")):
        for line in pf.read_text(encoding="utf-8").splitlines():
            line = strip_comment(line)
            m = DECL.match(line)
            if m:
                names.add(m.group(1))
    return names


def main() -> int:
    bad = 0
    checked = 0
    aborted = 0
    for crate in sorted(ROOT.iterdir()):
        if not (crate / "proofs").is_dir():
            continue
        declared = declared_names(crate)
        # Same reason as in declared_names: a needs-import block can live in a nested ForTests file.
        for pf in sorted((crate / "proofs").rglob("*.antt")):
            names, aborts = needs_names(pf.read_text(encoding="utf-8"))
            for line, text in aborts:
                print(f"PARSE-ABORT {crate.name}: {pf}:{line} ends a needs block while indented: "
                      f"`{text}` -- the names from here to the end of the block were not checked")
                aborted += 1
            for name in sorted(names):
                checked += 1
                # Naming conventions, checked exactly (no fuzzy prefix matching, which would turn
                # this gate green on a name nobody declared):
                #   `X-goal`  the checker's goal record; the crate declares `X : X-goal`
                #   `X-needs` a needs record (e.g. Drop's); the crate declares `X : X-needs`
                #   `X-given` a given record; the crate declares `X-given` itself as an abbrev
                #   anything else must be declared verbatim
                for suffix in ("-goal", "-needs"):
                    if name.endswith(suffix):
                        want = name[: -len(suffix)]
                        break
                else:
                    want = name
                if want not in declared:
                    print(f"MISSING {crate.name}: {name} -> nobody declares {want}  (at {pf})")
                    bad += 1
    print(f"needs-check: {checked} needs-name(s) checked, {bad} missing inhabitant(s), "
          f"{aborted} parse abort(s)")
    return 1 if (bad or aborted) else 0


if __name__ == "__main__":
    sys.exit(main())
