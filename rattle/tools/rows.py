#!/usr/bin/env python3
"""Which proof rows does a checker log actually blame, and with what words.

    rows.py <log> [crate-dir]      e.g. tools/rows.py /tmp/opencode/ntx/tm-build-J.log crates/ntx_torrent_meta

`gate_stats.py` counts; this names. A log says `error: <first sentence>` then `--> file:line:col`, and the row a
blame belongs to is the nearest declaration ABOVE that line. Two bugs this tool had, both of which made me
misread a row as someone else's (an indented signature overshot the walk to the previous declaration, and the
same row is reported twice when the library and its test target are both elaborated): (1) the signature regex required the name at column 0, but a signature may be
indented (a `mutual` block's, or one wrapped for width), so the walk overshot to the previous declaration and I
named `walk_child_zero-all_files` for a blame that sat in `rows_go-all_files`; (2) the same row is reported
twice when the library and its test target are both elaborated, so duplicates are collapsed here and counted,
not printed as two findings.
"""
import re, sys, pathlib, collections

log = sys.argv[1]
crate = sys.argv[2] if len(sys.argv) > 2 else None
src_cache = {}

# A checker log prints `crates/<name>/...`, relative to the Bazel workspace, which is not where this tool is
# usually run from. An unresolved path used to read as an empty file, and the walk-up crashed on it.
ROOTS = [pathlib.Path.cwd(), pathlib.Path("/home/user/nanotorrent/rattle"),
         pathlib.Path("/home/user/nanotorrent")]


def lines_of(f):
    if f not in src_cache:
        src_cache[f] = []
        for r in ROOTS:
            p = r / f
            if p.exists():
                src_cache[f] = p.read_text(errors="replace").split("\n")
                break
    return src_cache[f]


# a declaration head: `name :`, `name {𝓁} :`, `name args =`, optionally `pub`, optionally INDENTED
DECL = re.compile(r"^\s*(?:pub\s+|private\s+)?([A-Za-z_][\w'-]*)(?:\s*\{𝓁\}|\s*\{[A-Za-z0-9_𝓁,\s]+\})?\s*[:=]")
# `name known m eq =` -- a contract row's head, which is the form that carries the obligation
KNOW = re.compile(r"^\s*([A-Za-z_][\w'-]*)\s+known\b")


STOP = {"let", "in", "if", "else", "while", "for", "return", "unfolding", "mutual", "with", "then",
        "lemma", "theorem", "abbrev", "def", "fn", "pub", "private", "where", "do", "case", "of"}


def row_of(path, ln):
    src = lines_of(path)
    if not src or ln > len(src):
        return "?", 0, f"UNREADABLE {path}:{ln}"
    for k in range(ln - 1, -1, -1):
        s = src[k]
        if s.lstrip().startswith("--"):
            continue
        m = KNOW.match(s) or DECL.match(s)
        if m and m.group(1) not in STOP:
            return m.group(1), k + 1, s.strip()[:110]
    return "?", 0, ""


# "Which row is this block about?" is not this tool's question to answer twice. gate_stats.py is the arbiter and
# it attributes by reading the source line the checker *quoted* at the coordinate, walking the file only when that
# line begins with a tactic; `mk-dev-EF.log` printed `found 9 errors` with `proof declarations that failed: 0
# unattributed: 9`, all of it bare "`grind` stopped at its own limit ..." refusals, so every row name in the list
# above was that walk's guess and not the checker's. Two tools with two notions of attribution will disagree (mine
# disagreed on first writing, on all four of EF/EG/EH/EI), so this tool asks the arbiter which coordinates came
# back ownerless and warns over exactly those.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
try:
    import gate_stats as _gs
except Exception as _e:                                    # a broken import must not blind the whole tool
    _gs = None
    print(f"   NOTE: cannot import gate_stats ({_e}), so this run cannot say whether a blame is the"
          f" checker's or a coordinate walk. Treat every row name below as a guess.")


def ownerless_coordinates(text, crate):
    """`{path:line}` for blocks gate_stats could not attribute to any declaration."""
    if _gs is None:
        return None
    try:
        root = _gs.resolve_root(crate) if crate else _gs.resolve_root(".")
        _f, _s, mute, _l = _gs.failed_names(_gs.blocks_of(text), root)
    except SystemExit:
        return None                                          # bad root: gate_stats already said why
    return {v for v in mute.values()}


MUTE = ownerless_coordinates(pathlib.Path(log).read_text(errors="replace"), crate)


text = pathlib.Path(log).read_text(errors="replace")
seen = collections.Counter()
out = []
ownerless = []
for blk in text.split("\nerror: ")[1:]:
    l = blk.split("\n")
    head = l[0].strip()
    m = None
    for x in l[1:6]:
        m = re.search(r"(\S+\.antt|\.rt):(\d+):(\d+)", x)
        if m:
            break
    if not m:
        out.append(("(no coordinate)", 0, 0, head[:150], ""))
        continue
    f, ln, col = m.group(1), int(m.group(2)), int(m.group(3))
    if crate and not f.startswith(crate):
        out.append((f"{f.split('/')[-1]} (OUTSIDE {crate})", ln, col, head[:150], ""))
        continue
    name, dl, sig = row_of(f, ln)
    seen[(name, ln, head[:60])] += 1
    if MUTE is None or f"{f}:{ln}" in MUTE:
        ownerless.append((name, f, ln))
    detail = [x.strip() for x in l[1:14]
              if any(k in x for k in ("did not look into", "stopped at its own limit", "no option changes",
                                      "steps ", "model", "may not break", "has goals"))]
    out.append((name, ln, col, head[:150], sig, detail[:3]))

for o in out:
    print(f"\n### {o[0]}  at {o[1]}:{o[2]}")
    print(f"    first sentence: {o[3]}")
    if len(o) > 4 and o[4]:
        print(f"    row head      : {o[4]}")
    for d in (o[5] if len(o) > 5 else []):
        print(f"      · {d[:200]}")
# `mk-dev-EF.log` printed `found 9 errors` with `proof declarations that failed: 0   unattributed: 9`: every
# refusal was the bare "`grind` stopped at its own limit of splits ..." form, which names a tactic and a
# coordinate and never says which row it belongs to. A list of row names printed over such a log is a
# coordinate guess, and "rows unchanged" read off it is not evidence. Say so, in the tool, every time.
if ownerless:
    uniq = sorted(set(ownerless))
    print(f"\nNOT ATTRIBUTED: {len(ownerless)} block(s), {len(uniq)} coordinate(s) where the refusal named only a"
          f" tactic and a coordinate. The row names above those are the nearest text ABOVE the coordinate --"
          f" a guess, not a blame. Row-level accounting requires `unattributed: 0` from gate_stats first.")
    for n, p, l in uniq[:6]:
        print(f"   guessed: {n}  {p}:{l}")

dup = {k: v for k, v in seen.items() if v > 1}
print(f"\nrows blamed: {len(seen)}" + (f"   reported more than once: {[(k[0], v) for k, v in dup.items()]}" if dup else ""))

if "--self-check" in sys.argv:
    # One runnable check, on the property that matters: this tool must never disagree with the arbiter about
    # which blocks are ownerless. Written because my first version called all nine of EF's coordinates guesses
    # while gate_stats named five of them attributed -- two notions of the same fact, which is how a tool
    # starts certifying a lie.
    _t = pathlib.Path(log).read_text(errors="replace")
    _n = len([1 for b in _gs.blocks_of(_t) if True]) if _gs else -1
    _f, _s, _mute, _l = _gs.failed_names(_gs.blocks_of(_t), _gs.resolve_root(crate) if crate else ".")
    _arb = len({v for v in _mute.values()})
    _mine = len(set((f, l) for _n2, f, l in ownerless)) if MUTE is not None else -1
    assert _arb == _mine, f"attribution drift: gate_stats says {_arb} ownerless coordinates, this tool says {_mine}"
    print(f"self-check ok: {len(_t.split(chr(10)))} log lines, {_n} blocks, {_arb} ownerless coordinates in both tools")
