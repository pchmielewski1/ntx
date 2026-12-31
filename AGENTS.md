# Rattle / AnTT proof work — mandatory for every agent and subagent

Any work on `rattle/crates/*/proofs/*.antt`, `rattle/crates/*/specs/*.antt`, `rattle/specs/*.antt`, or
`rattle/src/**/*.rt`: **call `skill(id: "rattle")` and `skill(id: "antt")` as your FIRST two tool calls**,
before any read, edit, or build. Also `skill(id: "rattle-env")` before running anything. This is not
optional and not "when needed": without them you do not know the tactic tables, the two kinds of ℕ,
`Definitions are shut`, `At a limit`, or the checker's refusal vocabulary, and you will burn a ~8-minute
FEX-emulated Bazel build on a lever the checker never asked for. Subagents spawned for proof work should
use `agent: "rattle-writer"`, whose prompt repeats this and requires naming the antt table each edit came
from; a report that does not is rejected. Skill sources live in `~/.agents/skills/{rattle,antt,rattle-env}`.

**The rule is enforced by a gate, not by memory (2026-12-31).** `.opencode/plugins/antt-skill-gate` refuses any edit to a
`*.antt` file and any `bz.sh` / `bazel` / `rattle theorem` invocation in a session whose context does not currently hold the
`skill(antt)` and `skill(rattle)` bodies. Measured cause, in `opencode.db`: of 45 subagent sessions that edited `.antt` files, 22
never called `skill(antt)` and 19 never called `skill(rattle)`; 31 sessions made 107 `.antt` edits after their last compaction with
no reload; the 330 compaction summaries carry the tables in none. A skill body is a one-shot tool result — compaction summarizes it
away and nothing puts it back, so a prose rule decays inside an hour. Blocked means **load both skills, then repeat the action**:
never work around the gate, and never satisfy it by quoting tables in prose (it needs the loaded-skill envelope plus a body marker).
When you send a follow-up to a writer session that has been compacted, its skill bodies are gone: put "reload `skill(antt)` and
`skill(rattle)` before anything else" in that prompt, or the gate stops it.

Builds go through `bash /tmp/opencode/ntx/bz.sh <log> build --keep_going --jobs=6 //crates/<X>:<X>` and
nothing else. `rattle/tools/acquire-lock.sh` is the ONLY implementation of the Bazel lock and
`bz.sh`/`tools/gate.sh` source it; never create, write, or remove anything at `/tmp/opencode/ntx/BAZEL.LOCK`
by hand — a hand-made file there is a denial of service on every other agent (2026-12-30). **Never edit `/tmp/opencode/ntx/bz.sh` while a build is in flight**: bash reads a running script
incrementally, so editing it under a live wrapper corrupts that build mid-stream (it printed none of the
wrapper's own verdict lines and wrote no log, 2026-12-30 17:19). Edit a copy and move it into place when the
lock is free. Verdicts come
only from `rattle/tools/gate_stats.py` and blame only from `rattle/tools/rows.py … --self-check`, run from
`rattle/tools/`, never from a copy in `/tmp`.

<!-- gitnexus:start -->
# GitNexus — Code Intelligence

This project is indexed by GitNexus as **nanotorrent** (7174 symbols, 22956 relationships, 276 execution flows).

> Folder / GitNexus / agentmemory project name: **`nanotorrent`**. GitHub remote and the CLI binary are historically called `ntx` — that is NOT the agentmemory/`repo` tag. Always use `nanotorrent` for GitNexus `repo` and agentmemory `project`. Never pass `ntx`.

> Index stale? Run `node .gitnexus/run.cjs analyze --index-only` from the project root — it auto-selects an available runner. No `.gitnexus/run.cjs` yet? Bootstrap with `npx`, `bunx`, or `pnpm dlx` — e.g. `bunx gitnexus@latest analyze` (npm 11 npx crash; #1939).

## Always Do

- **MUST run impact before editing.** Use `impact({target: "symbolName", direction: "upstream"})` or `node .gitnexus/run.cjs impact "symbolName" --direction upstream --repo .`; report callers, processes, and risk. Never substitute grep for graph analysis.
- **MUST analyze graph changes before committing.** Use `detect_changes({scope: "all"})` (MCP) or `node .gitnexus/run.cjs detect-changes --scope all --repo .` (CLI fallback). `partial: true` or `truncated: true` is not a clean check — a zero means unseen, not unaffected; re-run it. For regression review: `detect_changes({scope: "compare", base_ref: "main"})` or `node .gitnexus/run.cjs detect-changes --scope compare --base-ref "main" --repo .`.
- MUST warn on HIGH/CRITICAL `risk` pre-edit; never use `riskSharedAxes` to waive a HIGH/CRITICAL `risk` warning. Compare File/symbol: MCP File omits axes; Graph-RAG expands File.
- **MUST treat `risk: UNKNOWN` as unresolved, not as low.** An empty caller set is not evidence the symbol is unused — it can also mean the callers are not resolvable by the index (plain-object property access, dynamic dispatch, cross-language calls). `impact` pairs `UNKNOWN` with a `riskNote` saying so. Confirm with a text search before treating the symbol as safe to change or delete; do not proceed on the strength of a zero.
- **MUST use `query({search_query: "concept"})` for concepts/flows, `context({name: "symbolName"})` for a named symbol, or `impact` for blast radius, on read-only callers, dependencies, imports, or execution flow.** Graph first; text search only for empty/`UNKNOWN`/literals.
- For security review, `explain({target: "fileOrSymbol"})` lists taint findings (source→sink flows; needs `analyze --pdg`).

## Never Do

- NEVER edit a function, class, or method before MCP/CLI impact analysis.
- NEVER ignore HIGH or CRITICAL risk warnings from impact analysis, and never read `UNKNOWN` as an all-clear — it means the walk could not answer, which is the one verdict that requires confirming by other means.
- NEVER rename symbols with find-and-replace — use `rename` which understands the call graph.
- NEVER commit before MCP/CLI graph change analysis.

## Resources

| Resource | Use for |
| --- | --- |
| `gitnexus://repo/nanotorrent/context` | Codebase overview, check index freshness |
| `gitnexus://repo/nanotorrent/clusters` | All functional areas |
| `gitnexus://repo/nanotorrent/processes` | All execution flows |
| `gitnexus://repo/nanotorrent/process/{name}` | Step-by-step execution trace |

## CLI

| Task | Read this skill file |
| --- | --- |
| Understand architecture / "How does X work?" | `.claude/skills/gitnexus-exploring/SKILL.md` |
| Blast radius / "What breaks if I change X?" | `.claude/skills/gitnexus-impact-analysis/SKILL.md` |
| Trace bugs / "Why is X failing?" | `.claude/skills/gitnexus-debugging/SKILL.md` |
| Rename / extract / split / refactor | `.claude/skills/gitnexus-refactoring/SKILL.md` |
| Tools, resources, schema reference | `.claude/skills/gitnexus-guide/SKILL.md` |
| Index, status, clean, wiki CLI commands | `.claude/skills/gitnexus-cli/SKILL.md` |

<!-- gitnexus:end -->
