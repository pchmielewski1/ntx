#!/usr/bin/env python3
"""Phase gate: every name imported from `...crate.needs` must be declared in that crate's proofs/.

Why this exists (Task 9, 2026-12-25): `dir_ok-returns-goal` and `walk_into-loop-i-preserved-goal`
were imported from `crate.needs` with no declaration anywhere, and BOTH targets built silently --
the checker does not demand an inhabitant per needs name, so an undeclared obligation is simply
never checked, and a contract that looks proved is not. This script is the check the checker omits.

Run it as `python3 rattle/tools/needs_check.py [crates-dir]`; exit 1 on any missing inhabitant.
It is only trustworthy if it is falsifiable: `git archive <sha> rattle/crates | tar -x -C /tmp/x`
and point it at the extracted tree to see it report a known-missing name.
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "rattle/crates")

NEEDS_START = re.compile(r"^\s*from\s+\S*crate\.needs\s+use\b(.*)$")
# A continuation line is only indentation, names and commas -- nothing else. Anything else (a
# comment, a blank line, a declaration) ends the import block. Without this the parser swallowed
# prose from the comments that follow and reported every English word as a missing inhabitant.
CONTINUATION = re.compile(r"^\s+[\w.\-']+(?:\s*,\s*[\w.\-']+)*,?\s*$")
NAME = re.compile(r"[\w.\-']+")
DECL = re.compile(
    r"^\s*(?:(?:pub|mutual|partial)\s+)*(?:abbrev|theorem|lemma|mod|inductive|structure|record|def)?\s*"
    r"([A-Za-z_][\w.\-']*)\s*[:=({]"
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
    for pf in sorted((crate / "proofs").glob("*.antt")):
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
        for pf in sorted((crate / "proofs").glob("*.antt")):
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
