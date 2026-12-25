#!/usr/bin/env python3
"""Phase gate: every name imported from `...crate.needs` must be declared in that crate's proofs/.

Why this exists (Task 9, 2026-12-25): `dir_ok-returns-goal` and `walk_into-loop-i-preserved-goal`
were imported from `crate.needs` with no declaration anywhere, and BOTH targets built silently --
the checker does not demand an inhabitant per needs name, so an undeclared obligation is simply
never checked, and a contract that looks proved is not. This script is the check the checker omits.

Run it as `make -C rattle needs`, or `python3 rattle/tools/needs_check.py [crates-dir]` from anywhere
(cwd does not matter: the default is this file's own `../crates`); exit 1 on any missing inhabitant.
It is only trustworthy if it is falsifiable: `git archive <sha> rattle/crates | tar -x -C /tmp/x`
and point it at the extracted tree to see it report a known-missing name.
"""
import re
import sys
from pathlib import Path

# Resolved from this file, not the cwd: `make -C rattle needs` runs it from rattle/, a human from the repo root.
ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "crates")

# `pub` before `from` is legal AnTT and was invisible here -- a needs-block nobody parsed is exactly the
# silence this gate exists to catch, so it is accepted rather than assumed absent.
NEEDS_START = re.compile(r"^\s*(?:pub\s+)?from\s+\S*crate\.needs\s+use\b(.*)$")
# A continuation line is only indentation, names and commas -- nothing else. Anything else (a
# comment, a blank line, a declaration) ends the import block. Without this the parser swallowed
# prose from the comments that follow and reported every English word as a missing inhabitant.
CONTINUATION = re.compile(r"^\s+[\w.\-']+(?:\s*,\s*[\w.\-']+)*,?\s*$")
NAME = re.compile(r"[\w.\-']+")
DECL = re.compile(
    # The keyword and its modifier, in either order: the crates write both `pub abbrev x :` and
    # `abbrev pub x :` (proofs/Invariants/ForTests/Tests.antt:13), and a declaration this misses turns a
    # proved obligation into a reported MISSING.
    r"^\s*(?:(?:pub|mutual|partial)\s+)*(?:abbrev|theorem|lemma|mod|inductive|structure|record|def)?"
    r"\s*(?:(?:pub|mutual|partial)\s+)*([A-Za-z_][\w.\-']*)\s*[:=({]"
)


def strip_comment(line: str) -> str:
    """Drop an AnTT `--` line comment; these files have no string literals containing `--`."""
    cut = line.find("--")
    return line if cut < 0 else line[:cut]


def needs_names(text: str) -> set[str]:
    out: set[str] = set()
    lines = text.splitlines()
    for i, raw in enumerate(lines):
        m = NEEDS_START.match(strip_comment(raw))
        if not m:
            continue
        chunk = m.group(1)
        j = i + 1
        while j < len(lines):
            body = strip_comment(lines[j])
            if not CONTINUATION.match(body):
                break
            chunk += " " + body
            j += 1
        out.update(NAME.findall(chunk))
    return out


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
    for crate in sorted(ROOT.iterdir()):
        if not (crate / "proofs").is_dir():
            continue
        declared = declared_names(crate)
        # Same reason as in declared_names: a needs-import block can live in a nested ForTests file.
        for pf in sorted((crate / "proofs").rglob("*.antt")):
            for name in sorted(needs_names(pf.read_text(encoding="utf-8"))):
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
    print(f"needs-check: {checked} needs-name(s) checked, {bad} missing inhabitant(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
