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

A block whose printed line is the tactic rather than the declaration (`48 | grind only (filled-up)`) used to
be attributed to no declaration at all, so `poison` could not see a green proof leaning on a lemma that had
just turned red. Those are now attributed by walking up from the caret to the declaration's column-0 head:
indentation, not a line window, is what separates a head from a tactic.

Usage:
  gate_stats.py LOG...                 report each log (blocks, kinds, parse aborts, unresolved, poison)

The failing-declaration names come from the log's own printed source lines, so that part is immune to
edits. Poison reads the citation lists out of --crate's proof files, so a poison verdict is only valid
for a log produced from the bytes now in the tree.
  gate_stats.py --diff OLD NEW         compare blocks as a multiset of (kind, unopened terms)
  gate_stats.py --crate DIR            directory whose proofs/** files the citations are read from
Exit code: 1 if any parse abort, unresolved-name error, or poison citation is found.
"""
import argparse
import collections
import pathlib
import re
import sys
import tempfile

KIND = re.compile(r"^error:\s*(.*)")
LOC = re.compile(r"--> (\S+?):(\d+):(\d+)")
TERMISH = re.compile(r"`([^`]*)`")
# Words that are tactics, not declarations. Without this list, a block whose printed line is the tactic itself
# (`2677 |   grind (known, ...)`) recorded a failing declaration called `grind`, and a proof's `let x = grind
# (known) in` recorded a citation of `grind` -- which together invented poison out of nothing.
TACTICS = {
    "grind", "omega", "unfolding", "refl", "elim", "rw", "ap", "induction", "absurd", "auto", "by", "with",
    "with_elements", "with_lists", "with_powers", "repeat", "congruence",
}

DECL_AT = re.compile(r"^\s*(?:pub\s+)?([A-Za-z0-9_.!?'\-]+)\s*(?:\{[^}]*\})?\s*(?:\([^)]*\))?\s*[:=]")

# A name the checker could not resolve. These land outside declaration ranges, so they must be counted
# separately from the proof blocks.
# The checker refuses an open obligation in a small, closed set of ways. Anything else it prints as `error:`
# is not an obligation -- it is the file failing to elaborate -- and that class SILENCES obligations. Measured
# on Task 9's j261-F1.log: one ill-typed invariant conjunct (a Nat projected as a record) took the build from
# 30 errors / 60 blocks to 25 / 50, so ten rows stopped being reported, and a reader counting `found N errors`
# would have called that progress. A falling block count is never a work measure while an unrecognized kind is
# on screen: compare multisets with --diff, or revert and re-measure.
OBLIGATION_KINDS = (
    r"^list a lemma about the terms that it did not look into",
    r"^`X` has goals that its tactic doesn" + chr(39) + "t prove",
    r"^prove a part of the goal as a lemma of its own",
    # Measured on ntx_merkle's `final.log` (md5 cd735c35dc3cdb973de3908ba7491346), where six of sixteen
    # blocks were these two phrasings and the tool called the whole build "not a work measure". Both are the
    # checker explaining why it did NOT prove an obligation -- grind ran, hit a resource limit, gave up -- so
    # they are open rows, and a build full of them is exactly the measurement a writer needs. They are not a
    # file failing to elaborate: that shows as PARSE or UNRESOLVED, which are counted separately.
    r"^`X` stopped at its own limit",
    r"^check the values shown by hand",
)

# The three-way split is the point. `is_obligation` says a row is work; the silence classes (PARSE,
# UNRESOLVED) say the build stopped reporting rows at all, which is the only thing that makes a block count
# untrustworthy; and a head that is neither is a phrasing this file has never seen -- reported, never
# silently promoted to "work" and never silently demoted to "silence", because each mistake costs the writer
# a different way (a false silence burns builds on a build that measured; a false obligation hides a
# non-elaborating file).
# A contract that does not typecheck. Measured on the first build of `ntx_btmsg`
# (`/tmp/opencode/ntx/btmsg-build-1.log`, md5 efce18a8d1e4f316f906e3f64b0b3b50): 29 of 57 blocks were these
# three phrasings, all Bool-vs-Prop or operator-precedence, and none is an obligation -- the checker never
# reached proving anything, so `rows that are open obligations: 0 of 57` is the truth there and the block count
# measures nothing. Named rather than left UNRECOGNIZED so the remaining unseen phrasings still stand out; and
# still a red build (`bad` counts them), because a contract that does not typecheck is a failure, never a
# silence. Adding a kind here never moves a block into `is_obligation`: that reads OBLIGATION_KINDS only.
TYPE_KINDS = (
    r"^expected type `X`, but this has type `X`",
    r"^expected a type, but `X` has type `X`",
    r"^`X` \(level \d+\) begins an operand here",
)


def matches_known_kind(block):
    k = kind_of(block)
    return any(re.match(pat, k) for pat in OBLIGATION_KINDS)


def is_type_error(block):
    k = kind_of(block)
    return any(re.match(pat, k) for pat in TYPE_KINDS)


def is_obligation(block):
    return matches_known_kind(block)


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


# A declaration head in AnTT starts at column 0. That is the whole discriminator: tactic lines are indented,
# so walking up from a caret to the first unindented head cannot over-attribute to whatever `pub` sat above.
# `pub(crate) fn` is as much a declaration head as `pub fn` is, so the visibility prefix has to be consumed
# with its parenthesised argument: without it the name group matched the literal word `pub` and the head
# matched on the `(` that follows it. Measured on ntx_rng's round-4 sabotage (rng14-R4SABOTAGE.log), where a
# `pub(crate) fn keep_going` contract row was counted as a failed PROOF declaration named `pub`.
VIS = re.compile(r"pub\s*\([^)]*\)\s+|pub\s+")
DECL_HEAD = re.compile(
    r"(?:(?:pub\s*\([^)]*\)|pub|mutual|partial)\s+)*(?:"
    r"abbrev\s+|theorem\s+|lemma\s+|def\s+|data\s+|record\s+|structure\s+|mod\s+)*"
    r"([A-Za-z_][^\s,;:=()\[\]{}|;<>*+/%\\]*)\s*[:=({]"
)
KEYWORDS = ("pub ", "mutual ", "partial ", "fn ", "let ", "abbrev ", "theorem ", "lemma ", "def ", "data ",
            "record ", "structure ", "mod ")
# Words that are never a declaration's name. A prefix that fails to be consumed above shows up as one of
# these, and reporting it as a failing declaration is worse than reporting nothing.
RESERVED = frozenset({"pub", "crate", "in", "mut", "fn", "let", "if", "else", "while", "return", "where",
                      "type", "impl", "instance", "use", "as", "then", "do", "of", "for", "with"})
# A declaration whose contract the checker is refusing: code, not proof. `names` (the poison input) is only
# ever proof declarations.
CODE_KINDS = frozenset({"fn", "data", "record"})


def _decl_at(path_hint, line_no, root, printed_text):
    """The declaration a caret inside its tactic body belongs to, by walking up to its column-0 head.

    Only used when the log's own printed line is the tactic (`48 | grind only (filled-up)`), which names
    nothing. `ntx_rng`'s sabotage round was exactly that shape: the failing lemma was invisible to the
    counts, so a green proof citing it would have been invisible to `poison` too.

    Refuses when the file no longer says at that line what the log printed there. Logs outlive the files they
    were built from -- `j491-VERDICT.log` and `proofs/Lib.antt` are eight lines apart today -- and guessing
    against a drifted file names whatever head happens to sit above, which is the exact failure the
    "read the log, not the file" rule was written to prevent.
    """
    # The log's paths are relative to the workspace the checker was run in, so every base that could be that
    # workspace is tried: the cwd, the tool's own tree, and every ancestor of the crate root. Measured on
    # ntx_hash_msg's round-3 verdict: run from /tmp, `root/path_hint` was `crates/…/crates/…`, the bare
    # `path_hint` hit nothing, and the tool printed `failed: 0  unattributed: 6` for a build that, run from
    # rattle/, names all six failing declarations. A reader seeing `failed: 0` next to six ownerless rows
    # would conclude the proofs passed. They had not been read.
    bases = [pathlib.Path.cwd(), pathlib.Path(__file__).resolve().parent.parent, pathlib.Path(root)]
    bases += list(pathlib.Path(root).parents)
    for base in bases:
        cand = base / path_hint
        try:
            lines = cand.read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            continue
        if line_no > len(lines) or lines[line_no - 1].strip() != printed_text.strip():
            return None
        for i in range(line_no - 1, -1, -1):
            text = lines[i]
            if not text.strip() or text[0].isspace() or text.lstrip().startswith("--"):
                continue
            m = DECL_HEAD.match(text)
            if m and m.group(1) not in TACTICS and m.group(1) not in RESERVED:
                return m.group(1)
        return None
    return None


def _strip_keywords(text):
    changed = True
    while changed:
        changed = False
        for kw in KEYWORDS:
            if text.startswith(kw):
                text = text[len(kw):]
                changed = True
        m = VIS.match(text)
        if m:
            text = text[m.end():]
            changed = True
    return text


def _leading_kind(text):
    """The last declaration keyword before the name -- `pub(crate) fn keep_going` -> `fn`.

    That keyword, not the raw prefix, decides whether a failing row is a code-side contract refusal or a
    proof declaration, so the bucket cannot depend on which visibility form the author happened to write.
    """
    kind, changed = None, True
    while changed:
        changed = False
        for kw in KEYWORDS:
            if text.startswith(kw):
                kind, text = kw.strip(), text[len(kw):]
                changed = True
        m = VIS.match(text)
        if m:
            text, changed = text[m.end():], True
    return kind


def failed_names(blocks, root="."):
    """Declaration names whose own tactic failed, read from the log itself.

    The checker prints the offending source line inside every block (`2650 | name known = grind (known)`),
    so the name is taken from there -- not from the file at the `-->` location. Reading the file was wrong:
    a comment-only commit moved the count 16 -> 15 with no tactic changed, and a wider window over-attributed
    to whatever `pub` sat above. The log's own line is immune to edits and needs no file at all -- except when
    the printed line is a bare tactic, where `_decl_at`'s column-0 walk is the only name available.

    Returns `(failing declarations, code-side summaries, names it could not attribute)`. The third is reported,
    never swallowed: an uncounted failing declaration is how a poisoned proof hid once already.
    """
    names, summaries, mute = {}, {}, {}
    printed = re.compile(r"^\s*(\d+)\s*\|\s(.*)$")
    for b in blocks:
        target, where = None, "?"
        path_hint = "?"
        for line in b:
            m = LOC.search(line)
            if m:
                target, path_hint = int(m.group(2)), m.group(1)
        if target is None:
            continue
        where = f"{path_hint}:{target}"
        for line in b:
            m = printed.match(line)
            if m and int(m.group(1)) == target:
                text = m.group(2).strip()
                head = re.split(r"[\s(:=⦃{]|→", text, 1)[0]
                if head in TACTICS:
                    name = _decl_at(path_hint, target, root, text)
                    (names if name else mute).setdefault(name or where, where)
                    break
                # A code-side summary names the function whose contract is open. Citing a function is not a
                # proof depending on an unproved lemma -- every proof cites the functions it talks about --
                # so those are counted but never fed to the poison check. The bucket is decided by the last
                # keyword before the name, so no visibility form (`pub`, `pub(crate)`, `pub(super)`) can
                # move a row between them; it used to be a prefix test, and `pub(crate) fn` matched none of
                # the listed forms and landed in `names` under the name `pub`.
                bucket = summaries if _leading_kind(text) in CODE_KINDS else names
                name = re.split(r"[\s(:=⦃{]|→", _strip_keywords(text), 1)[0]
                if (name and not name.endswith("-goal") and name not in ("where",)
                        and name not in TACTICS and name not in RESERVED):
                    bucket.setdefault(name, where)
                break
    return names, summaries, mute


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
                    if part and part != "known" and part not in TACTICS:
                        out[part].add(f"{p.name}:{n}")
            for m in re.finditer(r"\b(?:unfolding|elim|rw|ap|induction)\s+([A-Za-z0-9_.!?'\-]+)", body):
                name = m.group(1).split(".")[0]
                if name not in TACTICS:
                    out[name].add(f"{p.name}:{n}")
            for m in re.finditer(r"let\s+[^\s=]+\s*(?::[^=]+)?=\s*([A-Za-z0-9_.!?'\-]+)", body):
                name = m.group(1).split(".")[0]
                if name not in TACTICS:
                    out[name].add(f"{p.name}:{n}")
    return out


def resolve_root(root):
    """The directory whose `proofs/**` the citations are read from, or a hard stop.

    Measured on `ntx_hash_msg`'s round-3 verdict: run from outside `rattle/`, `--crate crates/ntx_hash_msg`
    resolved to nothing, `failed_names` found no file to read, and the tool printed `proof declarations that
    failed: 0   unattributed: 6` -- `0 failed` beside six ownerless rows, which a reader takes for a crate
    whose proofs all passed. Attribution walks files, so it must be told which tree, not which directory the
    human happened to be standing in. A missing root is an error, never an empty walk.
    """
    p = pathlib.Path(root)
    if p.is_dir():
        return p
    beside_tool = pathlib.Path(__file__).resolve().parent.parent / root
    if beside_tool.is_dir():
        print(f"   (--crate {root} resolved from the tool's own tree: {beside_tool})")
        return beside_tool
    sys.exit(f"error: --crate {root} is a directory in no tree I can see (not from {pathlib.Path.cwd()},"
             f" not beside this tool either). Attribution needs the crate's proofs/, so a wrong root does"
             f" not mean nothing failed -- it means nothing was read.")


def report(log, root):
    root = resolve_root(root)
    text = pathlib.Path(log).read_text(encoding="utf-8", errors="replace")
    bl = blocks_of(text)
    kinds = collections.Counter(kind_of(b) for b in bl)
    # Only the header counts: a refusal's detail text quotes the model, and the model says things like
    # "has no field `bogus`" about terms that are perfectly in scope.
    parse = [b[0] for b in bl if PARSE.search(b[0])]
    unres = [b[0] for b in bl if UNRESOLVED.search(b[0])]
    tyerr = [b[0] for b in bl if not is_obligation(b)
             and not PARSE.search(b[0]) and not UNRESOLVED.search(b[0]) and is_type_error(b)]
    elab = [b[0] for b in bl if not is_obligation(b)
            and not PARSE.search(b[0]) and not UNRESOLVED.search(b[0]) and not is_type_error(b)]
    found = re.findall(r"found (\d+) error", text)
    failed, summaries, mute = failed_names(bl, root)
    cited = citations(root)
    poison = {n: (where, cited[n]) for n, where in failed.items() if n in cited}
    print(f"== {log}")
    print(f"   blocks {len(bl)}   found-errors lines: {found or 'none'}")
    for k, n in kinds.most_common():
        print(f"   {n:>4}  {k}")
    print(f"   parse aborts {len(parse)}   unresolved-name errors {len(unres)}"
          f"   type errors in a contract {len(tyerr)}")
    if tyerr:
        print(f"   TYPE ERRORS: {len(tyerr)} blocks refuse to typecheck (Bool-vs-Prop, `expected a type`, operator"
              " precedence). No proof obligation was reached, so the block count below measures no work and this"
              " build is not a verdict. Fix the contracts before reading any number here.")
        for e in tyerr[:5]:
            print(f"     type: {e[:150]}")
    print(f"   rows that are open obligations: {sum(1 for b in bl if is_obligation(b))} of {len(bl)} blocks")
    if elab:
        print(f"   UNRECOGNIZED KIND {len(elab)}: the checker refused in a phrasing this tool has never seen"
              f" (not a parse or scope failure -- those are counted separately above), so this build's block"
              f" count is NOT a work measure until a human reads each head and either adds it to"
              f" OBLIGATION_KINDS in tools/gate_stats.py or says what it silences. A file that does not"
              f" elaborate prints a LOWER count, which reads as progress and is not.")
        for e in elab[:6]:
            print(f"     not an obligation: {e[:150]}")
    for p in parse[:5]:
        print(f"     parse: {p[:150]}")
    for u in unres[:5]:
        print(f"     unresolved: {u[:150]}")
    print(f"   proof declarations that failed: {len(failed)}   code-side summaries: {len(summaries)}"
          f"   unattributed: {len(mute)}")
    if mute:
        print("   UNATTRIBUTED: a caret sat on a bare tactic and the file at that line no longer says what the"
              " log printed there, so the declaration could not be named -- `poison` cannot see these. Rebuild"
              " the log against the current tree if this is the build you are committing.")
        for where in sorted(set(mute.values()))[:6]:
            print(f"     - {where}")
    if poison:
        print(f"   POISON {len(poison)}: a proof cites a declaration that did not prove")
        for n, (where, sites) in sorted(poison.items()):
            print(f"     {n}  failed at {where}  cited by {', '.join(sorted(sites)[:4])}")
    else:
        print("   poison: none (no proof cites a failing declaration)")
    bad = bool(parse) or bool(unres) or bool(poison) or bool(elab) or bool(tyerr) or (bool(mute) and not failed and bool(bl))
    if mute and not failed and bl:
        print(f"   ATTRIBUTION BROKEN: {len(mute)} blocks carry a refusal but ZERO declarations were named"
              f" as failing, which is not a crate whose proofs all passed -- it is this tool failing to read"
              f" the tree (--crate wrong, or the log built against files that have since moved). Do not quote"
              f" this log's numbers.")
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


def self_check():
    """The two attribution rules this tool got wrong, pinned as asserts.

    The sabotage round in `ntx_rng` printed a block whose only source line was the tactic
    (`48 | grind only (filled-up)`), and the code-side row printed `pub fn fill(...)`. The first named no
    declaration, so `poison` could not see a green proof leaning on the red lemma; the second was counted as a
    proof declaration called `fn`, because only the first keyword was stripped.
    """
    tactic_block = [
        "error: grind found no proof. It did not look into `length entry`",
        "  --> crates/x/proofs/Lib.antt:3:9",
        "   |",
        " 3 |         grind only (nothing)",
        "   |         ^^^^^^^^^^^^^^^^^^^^",
    ]
    code_block = [
        "error: `fill` has goals that its tactic doesn't prove",
        "  --> crates/x/src/lib.rt:1:1",
        "   |",
        " 1 | pub fn fill(buffer: &mut [u8]) -> Option<()>",
        "   | ^",
    ]
    # The round-4 `ntx_rng` sabotage: a contract refusal whose caret sat on a `pub(crate) fn` head. The
    # prefix test did not match that form and the keyword strip did not consume `pub(crate)`, so the row was
    # counted as a failed PROOF declaration named `pub` -- invisible to `poison` as a code row and, in a
    # green log, a phantom proof failure.
    crate_fn_block = [
        "error: `keep_going` has goals that its tactic doesn't prove",
        "  --> crates/x/src/lib.rt:2:1",
        "   |",
        " 2 | pub(crate) fn keep_going(stagnant: usize, progressed: usize, asked: usize) -> bool",
        "   | ^",
    ]
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "crates/x/proofs").mkdir(parents=True)
        (pathlib.Path(d) / "crates/x/src").mkdir(parents=True)
        (pathlib.Path(d) / "crates/x/proofs/Lib.antt").write_text(
            "lemma-thing : Type 0\nlemma-thing =\n    grind only (nothing)\n", encoding="utf-8")
        (pathlib.Path(d) / "crates/x/src/lib.rt").write_text(
            "pub fn fill(buffer: &mut [u8]) -> Option<()>\npub(crate) fn keep_going(stagnant: usize) -> bool\n",
            encoding="utf-8")
        names, summaries, mute = failed_names([tactic_block, code_block], d)
        assert set(names) == {"lemma-thing"}, f"a caret on a bare tactic must name its declaration, got {names}"
        assert set(summaries) == {"fill"}, f"`pub fn` must name the function, not `fn`, got {summaries}"
        assert mute == {}, f"a matching file must attribute, got {mute}"
        cn, cs, cm = failed_names([crate_fn_block], d)
        assert cn == {}, f"a `pub(crate) fn` contract refusal is code, not a failed proof, got {cn}"
        assert set(cs) == {"keep_going"}, f"`pub(crate) fn` must name the function, got {cs}"
        assert cm == {}, f"a `pub(crate) fn` head must attribute, got {cm}"
    # The same log against a file that has since been edited must name nothing rather than guess: line 3 no
    # longer says what the log printed there, and guessing would blame whichever head sits above.
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "crates/x/proofs").mkdir(parents=True)
        (pathlib.Path(d) / "crates/x/proofs/Lib.antt").write_text(
            "-- four comment lines were committed on top of this file\n" * 4
            + "lemma-thing : Type 0\nlemma-thing =\n    grind only (nothing)\n", encoding="utf-8")
        drifted, _, mute2 = failed_names([tactic_block], d)
    assert drifted == {}, f"a log whose file has drifted must not be guessed, got {drifted}"
    assert list(mute2) == ["crates/x/proofs/Lib.antt:3"], f"a refused name must be reported, got {mute2}"
    # Classification, measured on ntx_merkle's `final.log`: the checker's resource-limit refusals are open
    # rows. Calling them silence burned builds, because a writer rebuilds a log that already measured the work.
    splits = ["error: `grind` stopped at its own limit of splits in one case, past which no list or tree is"
              " split, so the goal may hold; prove a part of the goal as a lemma of its own",
              "  --> crates/x/proofs/Lib.antt:5:1"]
    values = ["error: check the values shown by hand: change the goal if they break it, or list a lemma that"
              " rules them out -- `grind` found no proof, and could not check either way",
              "  --> crates/x/proofs/Lib.antt:6:1"]
    unseen = ["error: the obligation is underdetermined by the ambient context", "  --> crates/x/proofs/Lib.antt:7:1"]
    for b in (splits, values):
        assert is_obligation(b), f"a resource-limit refusal is an open row, not silence: {b[0][:70]}"
    assert not is_obligation(unseen), "an unseen phrasing must be adjudicated by a human, not counted as work"
    assert not is_obligation(["error: expected type `Bool`, but this has type `Type 0`"]), \
        "a type error is a file that does not elaborate, never an obligation"
    # ...and it is now a NAMED kind, so it stops crowding out the phrasings nobody has seen (measured: 29 of 57
    # blocks in ntx_btmsg's first build). Naming it must not make it invisible: it keeps the build red.
    assert is_type_error(["error: expected type `Bool`, but this has type `Type 0`"]), \
        "Bool-vs-Prop is a type error"
    assert is_type_error(["error: `¬◌` (level 3) begins an operand here that a tighter operator takes;"
                          " parenthesize the `¬◌` application"]), "operator precedence is a type error"
    assert not is_type_error(["error: `grind` stopped at its own limit of splits in one case, past which no"
                              " list or tree is split, so the goal may hold"]), \
        "an obligation is never classified as a type error"
    # Attribution depends on the tree it is pointed at, and a wrong tree used to look like an empty one.
    try:
        resolve_root("no/such/crate-anywhere")
        raise AssertionError("a missing --crate root must stop, not walk nothing")
    except SystemExit:
        pass
    repo = pathlib.Path(__file__).resolve().parent.parent
    if (repo / "crates").is_dir():
        assert resolve_root("crates").is_dir(), "a crate root must resolve from any working directory"
    print("self-check ok")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-check":
        self_check()
    else:
        sys.exit(main())
