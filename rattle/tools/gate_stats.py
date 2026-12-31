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
Exit code: 1 unless the log certifies a CLEAN crate. It is not a progress meter -- the numbers are printed
above for that. It refuses: NO checker verdict at all (no `found N errors` line AND no action executed in the
log, i.e. a run still being written, one that died before the checker, a cached no-op, or a `.dev` trial, which
rattle/SKILL.md:20 says gives no verdict); a verdict that names any error, including rows that are only open
obligations; a log older than the file it claims to describe; a parse abort; an unresolved-name error; a type
error; a silence kind (a refusal that is not an open obligation, so the block count is not a work measure); a
checker counterexample; a failed local `let`; a citation of a declaration that did not prove; or blocks that
carry a refusal while ZERO declarations were named. The header used to promise only the first three, which let
a reader trust a log the tool had already refused; the disjunction is written out so it cannot drift again.
A clean build is often SILENT -- the checker prints `found N errors` only when it has errors -- so a log whose
actions executed and which completed successfully is a clean verdict, and `--self-check` pins both directions
of that so the rule cannot quietly become "silence is clean".
"""
import argparse
import collections
import contextlib
import io
import os
import pathlib
import re
import sys
import tempfile
import time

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
    # Proof-side, not contract-side: measured on ntx_merkle's `mk-dev-XA.log`, where a citation passed its
    # premise arguments in the wrong SLOT order (the two args had equal sorts, different statements) and the
    # checker named both spellings: the row's grind never ran, so its block measures no work and must not be
    # read as an obligation, while the build stays red. The two classes share the "never reached proving"
    # property; only the fix site differs (contract line vs application arguments).
    r"^as printed, the two types differ only where one has `X`",
    # Measured on ntx_merkle's `mk-dev-XA2.log`: a trailing comma inside a multi-line parenthesized argument
    # silently converted a 5-argument APPLICATION into a TUPLE, and the checker tried to check that tuple
    # against a premise's expected type. Same "never reached proving" property; the class is punctuation in
    # assembled citation bytes, which is exactly what a battery check must catch, not a checker round-trip.
    r"^a tuple is checked against `X`, which is not a `X` type",
)


def matches_known_kind(block):
    k = kind_of(block)
    return any(re.match(pat, k) for pat in OBLIGATION_KINDS)


# A counterexample, which is a different verdict from an open row and must never be read as one. Measured on
# `mk-dev-CI.log`, where `ntx_merkle`'s `pow2-log2-of-bit_and` printed `the hypotheses hold, and the goal
# fails, where it asks for `pow2 (log2 n) ≡ n`, at `2 ^ log2 n` = `1`, `n` = `0`, `bit_and n (n - 1)` = `0``:
# truncated subtraction lets the test pass at zero (`0 - 1 ≡ 0`) while `pow2 (log2 0) ≡ 1`, so the *statement*
# was false. `grind` could not have proved it and no citation list would; the repair is a hypothesis that rules
# the value out, paid for by the caller, with the conclusion untouched. An obligation is a proof not yet found;
# a falsified statement is a proof that cannot be found, and a build whose rows rest on one is not closer to
# done than a build with fewer rows. Named rather than left UNRECOGNIZED for that reason -- and this is not an
# addition to OBLIGATION_KINDS, which stays the sole source of "this row is work".
FALSIFIED_KINDS = (
    r"^the hypotheses hold, and the goal fails",
    r"^change the statement, or bring in a hypothesis that rules out the values shown",
)


def is_falsified(block):
    k = kind_of(block)
    return any(re.match(pat, k) for pat in FALSIFIED_KINDS)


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

    Returns `(failing declarations, code-side summaries, names it could not attribute, failed local bindings)`.
    The third is reported, never swallowed: an uncounted failing declaration is how a poisoned proof hid once
    already. The fourth is a `let` inside a tactic, and it is kept OUT of the poison input on purpose: `let`
    names are local and get reused, so on `tm-dev-FE.log` a new row's `let hs` made two ancient, unrelated
    bindings at `proofs/Lib.antt:3527` and `:3801` look like citations of a failing declaration -- a false
    poison, and poison fails the gate, so a clean build would have been refused. They are printed instead,
    because device 17 of `docs/superpowers/plans/2026-12-28-task9-close-24-errors.md` says a failed `let` can
    still strand the row that leans on it; the reading of that is procedural, not automated.
    """
    names, summaries, mute, lets = {}, {}, {}, {}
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
                if head == "let":
                    # a local binding inside a tactic: counted, never an input to `poison` (see the docstring)
                    lname = re.split(r"[\s(:=⦃{]|→", _strip_keywords(text), 1)[0]
                    lets.setdefault(lname or where, where)
                    break
                bucket = summaries if _leading_kind(text) in CODE_KINDS else names
                name = re.split(r"[\s(:=⦃{]|→", _strip_keywords(text), 1)[0]
                if (name and not name.endswith("-goal") and name not in ("where",)
                        and name not in TACTICS and name not in RESERVED):
                    bucket.setdefault(name, where)
                break
    return names, summaries, mute, lets


def logical_lines(lines):
    """Yield `(first_line_number, text)`, one per statement, joining the physical lines a statement spans.

    Measured on `mk-dev-CA.log`: `citations` used to scan line by line, and `grind\\s*\\(([^)]*)\\)` cannot see
    past the line holding the opening paren. A citation list written across three lines -- which is how every
    long list in these files is written, because they do not fit in 100 columns -- therefore disclosed only
    its first few names. A row whose bridging `let` cited a false lemma on a continuation line read as
    `poison: none`, which is the exact failure this tool exists to catch. A citation list is one statement and
    has to be read as one. Comment-only lines drop out; a trailing `--` comment is stripped before joining, so
    a `--` inside a string cannot end a statement early (there are no string literals containing `--` in these
    proof files; the first one that appears will make this wrong and the self-test below says so).
    """
    depth = 0
    buf = []
    start = 0
    for n, line in enumerate(lines, 1):
        s = line.split("--")[0].rstrip()
        if depth == 0 and not s.strip():
            continue
        if depth == 0:
            start = n
        buf.append(s)
        depth += s.count("(") - s.count(")") + s.count("[") - s.count("]") + s.count("{") - s.count("}")
        if depth <= 0:
            depth = 0
            yield start, " ".join(buf)
            buf = []
    if buf:
        yield start, " ".join(buf)


def grind_lists(body):
    """The inside of every `grind (...)` / `grind only (...)` argument list, paren-balanced.

    `[^)]*` stops at the first nested `)`, so a citation written as `f x (g y)` hid every name AFTER it in
    the same list -- the same family of failure as the line-at-a-time scanner that made `poison: none` a
    lie for wrapped lists. The scanner walks to the balanced close instead."""
    for m in re.finditer(r"\bgrind(?:\s+only)?\s*\(", body):
        i = m.end()
        depth = 1
        while i < len(body) and depth:
            c = body[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            i += 1
        yield body[m.end():i - 1]


def top_level_split(inner):
    """Split a grind list on commas that are not inside nested brackets."""
    depth = 0
    cur = []
    for c in inner:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            yield "".join(cur)
            cur = []
        else:
            cur.append(c)
    if cur:
        yield "".join(cur)


def citations(root):
    """Names cited by a tactic in the crate's proof files: `grind (a, b)`, `unfolding x`, `let y = z`,
    `elim z`, `rw [z]`. Comment lines are skipped: a mention in prose is not a citation."""
    out = collections.defaultdict(set)
    for p in sorted(pathlib.Path(root).rglob("*.antt")):
        for n, body in logical_lines(p.read_text(encoding="utf-8", errors="replace").split("\n")):
            body = body.strip()
            if not body:
                continue
            for inner in grind_lists(body):
                for part in top_level_split(inner):
                    # The head token is the name. A citation may carry arguments -- `my-lemma xs hs (f y)` --
                    # and poison matches on the bare declaration name. The old code keyed the WHOLE part
                    # (`part.split(".")[0]`), filing such a citation under "my-lemma known" or "my-lemma xs",
                    # which no failed-declaration name can ever match. Measured on `tm-dev-L24.log`: the row
                    # cited the failing `acceptable-v1-arm-count` WITH five bound arguments and the report
                    # read `poison: none` -- the tension H recorded was this tool, not the checker.
                    part = part.strip()
                    if not part:
                        continue
                    # The head token names the citation; a name right after a `(` is a nested citation term
                    # (`... (sum_go fs zero)` is built FROM sum_go, so poison must see it). Bare argument
                    # variables in between are deliberately NOT keyed -- they are variables, not constants,
                    # and keying them would turn every `x` into a fake citation site.
                    names = [part.split()[0]] + [t for t in re.findall(r"[([{]\s*([A-Za-z0-9_.!?'\-]+)", part)]
                    for head in names:
                        head = head.split(".")[0]
                        if head and head != "known" and head not in TACTICS:
                            out[head].add(f"{p.name}:{n}")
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
    false_ = [b[0] for b in bl if is_falsified(b)]
    elab = [b[0] for b in bl if not is_obligation(b)
            and not PARSE.search(b[0]) and not UNRESOLVED.search(b[0]) and not is_type_error(b)
            and not is_falsified(b)]
    found = re.findall(r"found (\d+) errors?", text)
    # A log is evidence only if the CHECKER spoke inside it. Two builds were almost certified on silence:
    # `hm-dev-E.log` carried `Build completed successfully` and no verdict line at all (a cached no-op), and
    # `tm-dev-H3.log` was read while Bazel was still writing it. In both, every counter below came out zero
    # because nothing had been seen, and zero is not the checker's answer -- it is the absence of one.
    verdict = re.search(r"^\s*found \d+ errors?\s*$", text, re.M)
    stale = []
    try:
        lm = pathlib.Path(str(log)).stat().st_mtime
    except OSError:
        lm = None
    if lm:
        for rel in sorted(set(re.findall(r"-->\s+((?:crates|src|specs)/[\w/.-]+\.(?:antt|rt))", text))):
            p = pathlib.Path(rel)
            if p.exists() and p.stat().st_mtime > lm + 1:
                stale.append(rel)
    failed, summaries, mute, lets = failed_names(bl, root)
    cited = citations(root)
    poison = {n: (where, cited[n]) for n, where in failed.items() if n in cited}
    print(f"== {log}")
    print(f"   blocks {len(bl)}   found-errors lines: {found or 'none'}")
    # Did anything actually execute, or did Bazel re-use the whole thing? `2 processes: 2 internal` is a no-op;
    # `3 processes: 83 action cache hit, 1 internal, 2 local` is a run. The difference is the whole question
    # when the checker is silent, which it is on success.
    proc = re.search(r"INFO: \d+ processes?: [^\n]*?(\d+) local", text)
    local = int(proc.group(1)) if proc else 0
    built_ok = "Build completed successfully" in text

    if not verdict:
        # Which kind of silence this is, because the three kinds need three different answers. Measured
        # 2026-12-29: `run //crates/ntx_hash_msg:ntx_hash_msg.dev` exited 0 and its log was 787 bytes of
        # `up-to-date` plus `ntx_hash_msg passes its trial. Only a build checks the rest, and gives a
        # verdict.` -- read as "hash_msg is proved", twice. rattle/SKILL.md:20 is explicit: "`bazel build`
        # exits with 0. `.dev` gives no verdict, and leaves tests to `NAME.tests.dev`".
        if re.search(r"passes its trial|Running command line: .*\.dev", text):
            print("   NOT A VERDICT: this is a `.dev` TRIAL run. The line it did print says so itself --"
                  " `… passes its trial. Only a build checks the rest, and gives a verdict.` -- and"
                  " rattle/SKILL.md:20: `.dev` gives no verdict. The trials passing is the code's own tests,"
                  " not the contracts. Run `build --keep_going //crates/<name>:<name>` and read that log.")
        elif built_ok and local >= 1:
            # The other silence: the checker ran in this log and found nothing, so it printed nothing.
            # Measured 2026-12-29 on `hm-build-K.log` -- after a content change, `2 local` actions ran, the
            # `antt:` banner appeared, `Build completed successfully`, rc 0, and not one `found N errors`
            # line. rattle/SKILL.md:20: "You are done when `bazel build` exits with 0." Refusing this would
            # make the crate unfinishable, so it is a verdict -- with the caveat stated, because an accepted
            # verdict is also what a stale cache looks like from here.
            print(f"   ACCEPTED, SILENT: no `found N errors` line because the checker had nothing to report."
                  f" {local} action(s) executed in this log and the build completed, so this is a verdict and"
                  f" not a cache re-use (a re-used action prints no `local` count at all, and is refused)."
                  f" It is a verdict about the file CONTENTS the action read: force a fresh one by changing a"
                  f" byte -- `touch` does not, Bazel hashes content -- and `ANTT_CACHE_DIR` to a new directory"
                  f" if the point is to make the kernel re-check what it has already accepted.")
        else:
            print("   NOT A VERDICT: no `found N errors` line anywhere in this log AND no action executed in it"
                  f" (local actions: {local}), so the checker never reported. The run was still being written"
                  " when it was read, died before the checker, or was a cached no-op. Every zero above is the"
                  " absence of evidence, not a proof of zero errors -- rebuild and read the new log.")
    else:
        print(f"   verdict: {verdict.group(0).strip()}")
    if stale:
        print(f"   STALE: this log predates the current text of {', '.join(stale)} -- the numbers above describe"
              " a file that has since been edited. Rebuild before quoting any of them.")
        print("   STALE detail: blame is mapped by caret against the LIVE file, so every caret below an edited"
              " line is now attributed to the wrong declaration -- `proof declarations that failed` and"
              " `unattributed` will disagree with the verdict this log actually produced (a real case:"
              " `proof declarations that failed: 7, unattributed: 0` re-read as `4` and `5` after an 11-line"
              " insertion). Quote the numbers taken while the log was fresh, and compare two logs by BLOCK BYTES"
              " (kind + first sentence + model, coordinates ignored), never by re-adjudicating an old log.")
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
    if false_:
        print(f"   FALSIFIED {len(false_)}: the checker produced a counterexample -- the hypotheses hold and the "
              "goal fails. This is NOT an open row: no citation, `unfolding` name or `only` list can prove a "
              "false statement, and a row resting on one is not progress. Add the hypothesis that rules the "
              "shown value out, paid for by the caller, and leave the conclusion alone. Then read "
              "`proof declarations that failed` before anything below it.")
        for f in collections.Counter(false_).most_common(6):
            print(f"     {f[0]}")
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
          f"   unattributed: {len(mute)}   failed local `let`s: {len(lets)}")
    if lets:
        print("   LOCAL BINDINGS FAILED: a `let` inside a tactic is not a declaration, so it is deliberately"
              " absent from `poison` -- its name is local and gets reused, and counting it made an unrelated"
              " ancient binding look like a citation of a failing declaration (`let hs`, tm-dev-FE.log). Read"
              " the rows that cite these by hand: a row whose support is a failed `let` reached no obligation.")
        for where in sorted(set(lets.values()))[:6]:
            print(f"     - {where}")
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
    # `false_` belongs in this disjunction for the reason it got its own bucket: a counterexample is the one
    # verdict a build cannot be shipped on, and pulling falsified blocks out of `elab` above must not have
    # quietly made such a log passable.
    dev_trial = bool(re.search(r"passes its trial|Running command line: .*\.dev", text))
    silent_ok = (not verdict) and built_ok and local >= 1 and not dev_trial
    # The exit code is the gate's answer, so it has to mean "ship it" and nothing else. Measured 2026-12-29:
    # `tm-build-J.log` (`verdict: found 1 error`, one open row) exited **0**, because open obligations are
    # work rather than defects and only defects were in this disjunction. A reader who runs the tool as a gate
    # cannot afford that distinction -- the numbers are printed above for anyone measuring progress.
    n_err = int(re.search(r"\d+", verdict.group(0)).group(0)) if verdict else None
    clean = silent_ok or (n_err == 0)
    print(f"   {'CLEAN' if clean else 'NOT CLEAN'}"
          + (f": {n_err} error(s) the checker named, {len(bl)} block(s)" if n_err else "")
          + (", the checker ran and reported nothing" if silent_ok else ""))
    bad = (not clean or bool(stale) or bool(parse) or bool(unres) or bool(poison)
           or bool(elab) or bool(tyerr)
           or bool(false_) or bool(lets) or (bool(mute) and not failed and bool(bl)))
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
            "lemma-thing : Type 0\nlemma-thing =\n    grind only (nothing)\n"
            "    let hs : sum_go (g ∷ fs) ≢ None =\n", encoding="utf-8")
        (pathlib.Path(d) / "crates/x/src/lib.rt").write_text(
            "pub fn fill(buffer: &mut [u8]) -> Option<()>\npub(crate) fn keep_going(stagnant: usize) -> bool\n",
            encoding="utf-8")
        # A failed `let` must NOT be poison input. Measured on `tm-dev-FE.log`: a new row's `let hs` was
        # reported as a failing declaration named `hs`, and two unrelated ancient bindings of that same local
        # name (`crates/ntx_torrent_meta/proofs/Lib.antt:3527`, `:3801`) then looked like citations of it --
        # three POISON hits, one fabricated. `let` names are local and get reused, and poison fails the gate,
        # so a false one refuses a build whose proofs all passed. They go to a fourth bucket instead.
        let_block = [
            "error: expected type `SpecFile`, but this has type `List SpecFile`",
            "  --> crates/x/proofs/Lib.antt:4:11",
            "   |",
            " 4 |     let hs : sum_go (g ∷ (elim (v1_entries xs) [ None ↦ [] | Some fs ↦ fs ])) acc ≢ None =",
            "   |           ^^",
        ]
        names, summaries, mute, lets = failed_names([tactic_block, code_block, let_block], d)
        assert set(lets) == {"hs"}, f"a failed `let` must be counted as a local binding, got {lets}"
        assert set(names) == {"lemma-thing"}, f"a caret on a bare tactic must name its declaration, got {names}"
        assert set(summaries) == {"fill"}, f"`pub fn` must name the function, not `fn`, got {summaries}"
        assert "hs" not in names, f"a failed `let` entered the poison input as {set(names)}"
        assert mute == {}, f"a matching file must attribute, got {mute}"
        cn, cs, cm, cl = failed_names([crate_fn_block], d)
        assert cn == {}, f"a `pub(crate) fn` contract refusal is code, not a failed proof, got {cn}"
        assert set(cs) == {"keep_going"}, f"`pub(crate) fn` must name the function, got {cs}"
        assert cm == {}, f"a `pub(crate) fn` head must attribute, got {cm}"
        assert cl == {}, f"a code row names no local binding, got {cl}"
    # The same log against a file that has since been edited must name nothing rather than guess: line 3 no
    # longer says what the log printed there, and guessing would blame whichever head sits above.
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "crates/x/proofs").mkdir(parents=True)
        (pathlib.Path(d) / "crates/x/proofs/Lib.antt").write_text(
            "-- four comment lines were committed on top of this file\n" * 4
            + "lemma-thing : Type 0\nlemma-thing =\n    grind only (nothing)\n", encoding="utf-8")
        drifted, _, mute2, _ = failed_names([tactic_block], d)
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
    # The citation-scanning rule, pinned. `mk-dev-CA.log` printed `poison: none` beside rows that had closed
    # on a false lemma, because the lemma's name sat on the second line of a `grind (` list and the scanner
    # read one physical line at a time -- so a long list disclosed only the names above the wrap. A citation
    # list is one statement and has to be read as one; a name in prose must still not count as a citation.
    with tempfile.TemporaryDirectory() as td:
        pathlib.Path(td, "Lib.antt").write_text(
            "pub some-row {𝓁} : some-row-goal {𝓁}\n"
            "some-row known =\n"
            "  let wq3 : x ≡ y =\n"
            "    grind (auto, wq1,\n"
            "      ceil_div-mul-exact, bz0,\n"
            "      rows_go-hidden m hs (sum_go fs zero)) in\n"
            "  -- ceil_div-mul-exact again, this time in prose only\n",
            encoding="utf-8",
        )
        got = citations(td)
        assert "ceil_div-mul-exact" in got, ("continuation-line citation lost", sorted(got))
        assert "wq1" in got and "bz0" in got, sorted(got)   # `auto` is a tactic, filtered by design
        # the two physical lines of one list are one statement: one site, the line that opens the paren
        site, = got["ceil_div-mul-exact"]
        assert site.endswith(":4"), site
        # Citations WITH arguments are citations: `rows_go-hidden m hs (sum_go fs zero)` cites both names,
        # keyed BARE. The L24 miss: keyed with the arguments (`"rows_go-hidden m"`), it could never match a
        # failed declaration, and a row leaning on a failing lemma read `poison: none`.
        assert "rows_go-hidden" in got, sorted(got)
        assert "sum_go" in got, ("name after a nested `)` was invisible to `[^)]*`", sorted(got))
        assert not any(" " in k for k in got), ("argument text leaked into a citation key", sorted(got))

    # A counterexample is not an open row. Measured on `mk-dev-CI.log`: `ntx_merkle`'s
    # `pow2-log2-of-bit_and` was false at `n ≡ 0` (truncated subtraction makes `bit_and 0 0 ≡ 0` while
    # `pow2 (log2 0) ≡ 1`) and the checker said so. Read as an obligation, a build containing it looks like
    # four more rows of work; read correctly, it is a statement that cannot be proved and the four rows
    # standing on it are not progress.
    counterexample = [
        "error: the hypotheses hold, and the goal fails, where it asks for `pow2 (log2 n) ≡ n`, at",
        "  `2 ^ log2 n` = `1`, `n` = `0`, `bit_and n (n - 1)` = `0`",
        "  --> crates/x/proofs/Lib.antt:9:1",
    ]
    assert is_falsified(counterexample) and not is_obligation(counterexample), "a counterexample read as work"
    assert not PARSE.search(counterexample[0]) and not UNRESOLVED.search(counterexample[0])
    assert not is_type_error(counterexample), counterexample[0]

    # A log the checker never spoke in is not a zero-error build. Measured twice on 2026-12-29: `hm-dev-E.log`
    # held `Build completed successfully` and no verdict line (a cached no-op) and was read as "hash_msg is
    # proved", and `tm-dev-H3.log` was read as clean while Bazel was still writing it -- in both cases every
    # counter was zero because nothing had been seen. Refusing is the only honest behaviour, and `rc=1` is what
    # stops `gate.sh` shipping it.
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        (d / "crates/x/proofs").mkdir(parents=True)
        (d / "crates/x/proofs/Lib.antt").write_text(
            "lemma-a : Type 0\nlemma-a =\n    grind\n", encoding="utf-8")
        crate = str(d / "crates/x")

        def run(name, body):
            f = d / name
            f.write_text(body, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                return report(str(f), crate)[0]

        assert run("silent.log", "INFO: Analyzed target //crates/x:x.dev\nINFO: Build completed successfully,"
                                 " 2 total actions\n"), "a log with no verdict line must be refused, not certified"
        assert run("one.log", "\n".join(tactic_block) + "\n\nfound 1 error\n"), \
            "the singular `found 1 error` is a red build, and `found (\\d+) error` alone made it look clean"
        # The gate-vs-progress confusion, measured: a log whose only fault is a row still standing. The numbers
        # are the progress measure; the exit code is the gate, and a row standing is not a gate.
        assert run("two.log", "\n".join(tactic_block) + "\n\nfound 2 errors\n"), \
            "open obligations are work, not defects -- but a crate with a row standing is not done, and a tool "\
            "used as a gate must say so"
        assert not run("clean.log", "found 0 errors\n"), "a checker-verified zero must still pass"
        # The exact shape that fooled me twice: `run :ntx_hash_msg.dev`, exit 0, cached, and the trial's own
        # line -- which says in its own words that it is not a verdict.
        assert run("dev-trial.log", "INFO: Analyzed target //crates/x:x.dev (0 packages loaded, 0 targets"
                                    " configured).\nTarget //crates/x:x.dev up-to-date:\n  bazel-bin/crates/x/x.dev\n"
                                    "INFO: Build completed successfully, 1 total action\nINFO: Running command"
                                    " line: bazel-bin/crates/x/x.dev\nx passes its trial. Only a build checks"
                                    " the rest, and gives a verdict.\n"), \
            "a `.dev` trial run is not a proof verdict (rattle/SKILL.md:20), and must be refused"
        # The two logs the silent-clean rule turns on: a real run that found nothing, and a re-used action cache
        # that found nothing because it looked at nothing. From the outside both print no `found N errors`.
        assert not run("quiet-build.log", "INFO: Analyzed target //crates/x:x (0 packages loaded).\n"
                                          "antt: memory is short, so some of the 12 jobs wait at times.\n"
                                          "INFO: 3 processes: 83 action cache hit, 1 internal, 2 local.\n"
                                          "INFO: Build completed successfully, 3 total actions\n"), \
            "a build whose checker ran and printed nothing IS the clean verdict (rattle/SKILL.md:20)"
        assert run("cached-build.log", "INFO: Analyzed target //crates/x:x (0 packages loaded).\n"
                                       "Target //crates/x:x up-to-date:\n  bazel-bin/crates/x/x\n"
                                       "INFO: 1 process: 1 internal.\n"
                                       "INFO: Build completed successfully, 1 total action\n"), \
            "a build that executed no action proved nothing, however green its last line reads"

    # A stale log must explain itself, not silently disagree with its own verdict line. Measured 2026-12-30:
    # `mk-dev-EK.log` said `proof declarations that failed: 7, unattributed: 0` when fresh, and re-read after
    # an 11-line insertion in the file it describes it said `4` and `5` -- blame is mapped by caret against the
    # LIVE file, so every caret below the edit points at the wrong declaration. An agent that trusts the
    # re-read either "discovers" three closed rows or starts chasing five phantom unattributed blocks.
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        (d / "crates/x/proofs").mkdir(parents=True)
        (d / "crates/x/proofs/Lib.antt").write_text("x" * 600 + "\n", encoding="utf-8")  # 1 line, caret 9 is gone
        out = io.StringIO()
        # The log names its file by a repo-RELATIVE path, exactly as Bazel prints it, and the staleness check
        # resolves that path against the CWD -- so this case has to run from the temporary repo it built.
        here = pathlib.Path.cwd()
        os.chdir(d)
        f = d / "old.log"
        f.write_text("--> crates/x/proofs/Lib.antt:9:4\n\n   Something that was true when this log was written\n"
                     "\nfound 1 error\n", encoding="utf-8")
        os.utime(f, (time.time() - 3600, time.time() - 3600))   # staleness is by mtime: the log must really
                                                                 # predate the file it describes
        with contextlib.redirect_stdout(out):
            report(str(f), str(d / "crates/x"))
        assert "STALE" in out.getvalue(), "a log whose file has moved must be marked stale"
        assert "STALE detail" in out.getvalue() and "BLOCK BYTES" in out.getvalue(), \
            "stale must say WHY the counters differ from the verdict and what to compare instead"
        os.chdir(here)

    print("self-check ok")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-check":
        self_check()
    else:
        sys.exit(main())
