/**
 * antt-skill-gate — enforcement, not prose.
 *
 * Measured cause of the recurring failure (2026-12-31, opencode.db, project nanotorrent):
 *   - 45 subagent sessions edited a `.antt` file; 22 of them never called `skill(antt)`,
 *     19 never called `skill(rattle)`.
 *   - 31 sessions made 107 `.antt` edits after their last compaction with no skill reload.
 *   - 330 compaction summaries: the antt table marker "Definitions are shut" survives in 19,
 *     "Which tactic" in 16 — both only where the writer quoted it. A skill body is a one-shot
 *   tool result: compaction summarizes it away and nothing puts it back.
 * So the rule cannot live only in prose. This plugin puts it back mechanically, at the two
 * places where forgetting costs something: the edit, and the build.
 *
 * Pure JS, no imports: loads under both OpenCode V1 (named `server`) and V2 (`{id, setup}`).
 */

// Loaded skill bodies start with `<skill_content name="antt">`; quoting the table in a report
// must not satisfy the gate, so both the envelope and a body marker are required.
const REQUIRED = [
  { id: "antt", envelope: '<skill_content name="antt">', marker: "Definitions are shut" },
  { id: "rattle", envelope: '<skill_content name="rattle">', marker: "How clauses see values" },
]

const EDIT_TOOLS = new Set(["edit", "write", "patch", "multiedit", "apply_patch"])
const SHELL_TOOLS = new Set(["bash", "shell"])
// Only the sanctioned build wrapper and the checker: the expensive, table-dependent steps.
const BUILD_RE = /(bz\.sh|gate\.sh|\brattle\s+theorem|\bbazel\b)/

const MISSING =
  "ANTT SKILL GATE: your context has no `skill(antt)` / `skill(rattle)` body in it (compaction " +
  "drops them). Call the `skill` tool with id \"antt\" and id \"rattle\" NOW — first two calls, " +
  "nothing before them — then repeat this action. Do not guess tactic tables, the two kinds of " +
  "N, `Definitions are shut`, `At a limit`, or the checker's refusal vocabulary from memory: " +
  "that is what burned builds (AGENTS.md)."

const REMINDER =
  "ANTT SKILL GATE: the `antt` and `rattle` skill bodies are not in this conversation. Before " +
  "any edit to a `.antt` file or any build, call `skill(id: \"antt\")` and `skill(id: \"rattle\")`. " +
  "The edit and build tools refuse without them. Each of your last three `.antt` edits must cite " +
  "the antt table it came from (Definitions are shut / Which tactic / Habits to drop / Common " +
  "errors / Two kinds of N / At a limit)."

const isAnttPath = (value) => typeof value === "string" && /\.antt\b/.test(value)

const collectText = (value, out) => {
  if (typeof value === "string") out.push(value)
  else if (Array.isArray(value)) for (const item of value) collectText(item, out)
  else if (value && typeof value === "object") for (const item of Object.values(value)) collectText(item, out)
  return out
}

const pathsIn = (input) => {
  const out = []
  if (!input || typeof input !== "object") return out
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string" && (key === "path" || key === "filePath" || key === "file_path" || key === "notebook_path")) out.push(value)
    else if (key === "files" && Array.isArray(value)) for (const file of value) if (typeof file?.path === "string") out.push(file.path)
  }
  return out
}

const commandIn = (input) => (typeof input?.command === "string" ? input.command : "")

export default {
  id: "antt-skill-gate",
  async setup(ctx) {
    if (!ctx || !ctx.session) return () => {}

    const readContext = async (sessionID) => {
      try {
        if (typeof ctx.session.context === "function") return await ctx.session.context({ sessionID })
        if (typeof ctx.session.messages === "function") return await ctx.session.messages({ sessionID })
      } catch {
        return undefined
      }
      return undefined
    }

    // Skills loaded *and still present*: the source of truth is the assembled context, so a
    // compaction that summarized a skill body away flips this to false on its own.
    // Always an array. An empty array means "do not block": a call we cannot attribute, or a context
    // we cannot read, must not become an ambient denial -- a gate that fails closed on its own errors
    // is a denial of service on every writer (test-antt-gate.sh case 6 pins this).
    const missing = async (sessionID) => {
      if (!sessionID) return []
      const messages = await readContext(sessionID)
      if (!messages) return []
      const text = collectText(messages, []).join("\n")
      return REQUIRED.filter((skill) => !(text.includes(skill.envelope) && text.includes(skill.marker))).map((skill) => skill.id)
    }

    const registrations = []

    // 1. Hard gate: refuse the edit or the build until the tables are back in context.
    if (ctx.permission && typeof ctx.permission.hook === "function") {
      registrations.push(
        await ctx.permission.hook("evaluate", async (event) => {
          const wantsAntt =
            (event.action === "edit" || event.action === "write" || event.action === "patch") &&
            (event.resources ?? []).some(isAnttPath)
          const wantsBuild =
            (event.action === "bash" || event.action === "shell") &&
            (event.resources ?? []).some((resource) => BUILD_RE.test(String(resource)))
          if (!wantsAntt && !wantsBuild) return
          if ((await missing(event.sessionID)).length === 0) return
          event.effect = "deny"
          event.message = MISSING
        }),
      )
    }

    // 2. Backstop for builds that bypass permission rules, and for tool names above not matching.
    if (ctx.tool && typeof ctx.tool.hook === "function") {
      registrations.push(
        await ctx.tool.hook("execute.before", async (event) => {
          const tool = event.tool
          const wantsAntt = EDIT_TOOLS.has(tool) && pathsIn(event.input).some(isAnttPath)
          const wantsBuild = SHELL_TOOLS.has(tool) && BUILD_RE.test(commandIn(event.input))
          if (!wantsAntt && !wantsBuild) return
          const sessionID = event.sessionID ?? event.context?.sessionID ?? event.assistantMessage?.sessionID
          if ((await missing(sessionID)).length === 0) return
          throw new Error(MISSING)
        }),
      )
    }

    // 3. Put the rule back in the system prompt whenever the tables have left the conversation.
    // Runs per model call, costs nothing while the skills are loaded.
    if (ctx.session && typeof ctx.session.hook === "function") {
      registrations.push(
        await ctx.session.hook("context", async (event) => {
          if (event.kind && event.kind !== "primary") return
          const transcript = collectText(event.messages, []).join("\n")
          const proofWork = event.agent === "rattle-writer" || transcript.includes(".antt")
          if (!proofWork) return
          if ((await missing(event.sessionID)).length === 0) return
          event.system.push({ type: "text", text: REMINDER })
        }),
      )
    }

    return () => Promise.allSettled(registrations.map((registration) => registration?.dispose?.()))
  },
}
