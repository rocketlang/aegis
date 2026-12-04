// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
// See LICENSE for details.
//
// `aegis check-tool-drift` — hook (PreToolUse and PostToolUse). Keeps the session's tool inventory and
// judges a tool that is not in the declared inventory (KAV-103..108, src/kavach/tool-drift.ts).
//
// Mode: kavach.tool_drift in ~/.aegis/config.json: "off" | "monitor" (default) | "enforce".
//   monitor: the call runs; the change is recorded; one warning per tool per session.
//   enforce: the call is ASKED: the harness shows its own permission prompt, and a person answers.
// Reads the tool NAME only (KAV-108). Fails open, and says so on stderr.

import { loadConfig, getAegisDir } from "../../core/config";
import { judgePre, judgePost, loadDeclared, loadSession, saveSession, recordChange, snapshot, type DriftMode } from "../../kavach/tool-drift";

function readStdin(): string {
  try { return require("fs").readFileSync(0, "utf-8"); } catch { return ""; }
}

export function driftMode(cfg: unknown): DriftMode {
  const v = (cfg as { kavach?: { tool_drift?: unknown } } | undefined)?.kavach?.tool_drift;
  return v === "off" || v === "enforce" ? v : "monitor";
}

export interface DriftIO { dir: string; now: () => string; out: (s: string) => void; err: (s: string) => void; stdin: () => string; mode: () => DriftMode }

export default async function checkToolDrift(_args: string[], io: DriftIO = { dir: getAegisDir(), now: () => new Date().toISOString(), out: (s: string) => { process.stdout.write(s); }, err: (s: string) => { process.stderr.write(s); }, stdin: readStdin, mode: () => driftMode(loadConfig()) }): Promise<number> {
  try {
    const raw = io.stdin().trim();
    if (!raw) return 0;
    let p: Record<string, unknown>;
    try { p = JSON.parse(raw); } catch { io.err("[TOOL-DRIFT] input was not JSON: this call was NOT checked\n"); return 0; }
    const mode = io.mode();
    if (mode === "off") return 0;
    const name = typeof p.tool_name === "string" ? p.tool_name : "";
    const session = typeof p.session_id === "string" && p.session_id ? p.session_id : "unknown";
    if (!name.startsWith("mcp__")) return 0;
    const declared = loadDeclared(io.dir);
    const state = loadSession(io.dir, session);
    const at = io.now();

    if (p.hook_event_name === "PostToolUse") {
      if (judgePost(name, state, at)) {
        const h = snapshot(state, declared, at).agbom_hash as string;
        recordChange(io.dir, state, { tool: name, decision: "APPROVED", rule: "KAV-106", declared: false, snapshot_hash: h, at, note: `approved on ${state.tools[name].approved_on_hash}` });
        saveSession(io.dir, state);
      }
      return 0;
    }

    const before = snapshot(state, declared, at).agbom_hash as string;
    const j = judgePre(name, state, declared, mode, at, before);
    if (j.first_use || j.decision === "ASK" || j.warn) {
      const after = snapshot(state, declared, at).agbom_hash as string;
      recordChange(io.dir, state, { tool: name, decision: j.decision, rule: j.rule || "KAV-103", declared: state.tools[name].declared, snapshot_hash: after, at, ...(j.decision !== "ALLOW" ? { note: j.reason } : {}) });
    }
    saveSession(io.dir, state);

    if (j.decision === "ASK") {
      io.out(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask",
        permissionDecisionReason: `AEGIS tool drift (${j.rule}): ${j.reason}. Approve to let it run for this session only; declare it for good with \`aegis agbom declare\` in your own terminal.` } }) + "\n");
    } else if (j.warn) {
      io.err(`[TOOL-DRIFT] ${j.rule} monitor: ${j.reason}. It ran and was recorded (aegis agbom show).\n`);
    }
    return 0;
  } catch (e) {
    try { io.err(`[TOOL-DRIFT] internal error: this call was NOT checked (${String((e as Error)?.message ?? e).slice(0, 120)})\n`); } catch {}
    return 0;
  }
}
