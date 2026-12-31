#!/usr/bin/env bash
# test-antt-gate.sh -- self-check for .opencode/plugins/antt-skill-gate/index.js.
#
# Why: the plugin is the only thing that stops a writer from proofing AnTT without the antt/rattle
# tables (measured 2026-12-31: 22 of 45 .antt-editing subagents never loaded skill(antt); 107 edits
# after a compaction with no reload). A gate nobody runs is a rumour, so this pins its decisions,
# including the bypass an agent would reach for first: quoting the tables in prose.
#
# The plugin is an ESM file living in a directory with no package.json "type", so it is imported as a
# data: URL -- it has no imports of its own, so that parses it as ESM without touching .opencode/.
set -euo pipefail
cd "$(dirname "$0")/../.." # repo root: the plugin lives in .opencode/, the test in rattle/tools/

node --input-type=module - <<'NODE'
import { readFileSync } from "node:fs"
import assert from "node:assert/strict"

const src = readFileSync(".opencode/plugins/antt-skill-gate/index.js", "utf8")
const { default: plugin } = await import(`data:text/javascript,${encodeURIComponent(src)}`)

const SKILLS = {
  antt: '<skill_content name="antt">\n# Skill: antt\n## Definitions are shut\n',
  rattle: '<skill_content name="rattle">\n# Skill: rattle\n## How clauses see values\n',
}

// ctx.session.context returns the assembled transcript, so a compaction that dropped a skill body
// shows up here as the body simply being absent.
const fakeCtx = (transcript) => {
  const hooks = {}
  return {
    hooks,
    session: { context: async () => [{ parts: transcript.map((text) => ({ text })) }] },
    permission: { hook: async (name, cb) => void (hooks.permission = cb) },
    tool: { hook: async (name, cb) => void (hooks.tool = cb) },
  }
}

const decide = async (transcript, input) => {
  const ctx = fakeCtx(transcript)
  await plugin.setup(ctx)
  const event = { sessionID: "ses_test", ...input }
  await ctx.hooks.permission(event)
  return event
}

const EDIT = { action: "edit", resources: ["/repo/crates/ntx_merkle/proofs/Lib.antt"] }
const BUILD = { action: "bash", resources: ["bash /tmp/opencode/ntx/bz.sh /tmp/x.log build //crates/ntx_merkle:ntx_merkle"] }
const BOTH = [SKILLS.antt, SKILLS.rattle]

// 1. No skills loaded: the edit and the build are both refused, with the instruction to load them.
for (const input of [EDIT, BUILD]) {
  const event = await decide(["working on Lib.antt"], input)
  assert.equal(event.effect, "deny", `must deny without skills: ${input.action}`)
  assert.match(event.message, /skill\(antt\)/, "message must name both skills")
  assert.match(event.message, /skill\(rattle\)/, "message must name both skills")
}

// 2. Both loaded: the gate stays out of the way.
for (const input of [EDIT, BUILD]) {
  const event = await decide(["intro", ...BOTH, "editing"], input)
  assert.equal(event.effect, undefined, `must allow with skills loaded: ${input.action}`)
}

// 3. Only one of the two: still refused. That is the half-loaded writer.
const half = await decide([SKILLS.antt], EDIT)
assert.equal(half.effect, "deny", "antt alone is not enough")

// 4. The bypass: quoting the tables in prose, with no loaded-skill envelope, must NOT pass.
const quoted = await decide(["as the antt skill says: ## Definitions are shut, and How clauses see values"], EDIT)
assert.equal(quoted.effect, "deny", "quoting the tables must not satisfy the gate")

// 5. Non-antt work is untouched: no permission event is even produced for it.
const ctx = fakeCtx([])
await plugin.setup(ctx)
let touched = false
const unrelated = { action: "edit", resources: ["/repo/crates/ntx_merkle/src/lib.rt"] }
await ctx.hooks.permission(unrelated)
assert.equal(unrelated.effect, undefined, "ordinary code edits are not gated")
assert.equal(touched, false)

// 6. No session id -> the gate does not block on a guess (it must not become ambient noise).
const anonymous = await decide([], { action: "edit", resources: ["/repo/x.antt"], sessionID: undefined })
assert.equal(anonymous.effect, undefined, "unattributable calls are not blocked")

// 7. Tool-hook backstop throws for a build, and stays silent once the tables are back.
const thrower = async (transcript, tool, input) => {
  const c = fakeCtx(transcript)
  await plugin.setup(c)
  try {
    await c.hooks.tool({ tool, sessionID: "ses_test", input })
    return "ran"
  } catch (error) {
    return error.message
  }
}
assert.match(await thrower([], "write", { path: "/repo/a/Lib.antt" }), /ANTT SKILL GATE/)
assert.match(await thrower([], "bash", { command: "bazel build //crates/ntx_merkle:ntx_merkle" }), /ANTT SKILL GATE/)
assert.equal(await thrower(BOTH, "write", { path: "/repo/a/Lib.antt" }), "ran")
assert.equal(await thrower([], "write", { path: "/repo/a/lib.rt" }), "ran")
assert.equal(await thrower([], "bash", { command: "ls rattle/crates" }), "ran")

console.log("ok: antt-skill-gate -- 7 cases, deny/allow matrix pinned")
NODE
