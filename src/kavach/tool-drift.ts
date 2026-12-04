// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
// See LICENSE for details.
//
// Tool drift: the agent's tool inventory, as it changes during a session (OWASP ACS AgBOM, v0.1.0 shape).
//
// @rule:KAV-103 a tool's first use in a session is an inventory change: recorded as an agbom/changed event,
//               with the session's snapshot hash after it, chained to the event before it
// @rule:KAV-104 a tool outside the declared inventory is drift: with kavach.tool_drift "enforce" the call is
//               ASKED (a person answers in the harness's own prompt), never silently allowed; otherwise it
//               runs, recorded and warned once per session
// @rule:KAV-105 the declared inventory is a person's act: `aegis agbom declare` is refused as a tool call
//               (injection-detector), and the file sits in the shield's own folder (KAV-096)
// @rule:KAV-106 an approval holds for that tool in that session only, and records the snapshot hash it was
//               given on; a new session asks again
// @rule:KAV-107 a snapshot is an ACS AgBOM v0.1.0 document; agbom_hash = SHA-256 of its JCS form without
//               the hash
// @rule:KAV-108 the gate reads tool NAMES only, never a tool's input or output; it fails open and says so
//
// WHAT THIS IS NOT: it sees only calls the harness sends to the hook (its matcher decides which). A tool
// reached some other way (a shell-out, a script) is not in this inventory: the kernel layer sees that, not
// this. Declared means a person named it; it does not mean the tool is safe or does what it says.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "fs";
import { join } from "path";
import { createHash } from "crypto";

export type DriftMode = "off" | "monitor" | "enforce";
export type DriftDecision = "ALLOW" | "ASK" | "ALLOW_UNDECLARED";

export interface Declared {
  schema: "aegis-agbom-declared-v1";
  // server name (the middle of mcp__<server>__<tool>) -> the tools a person declared, or ["*"] for every tool it lists
  // endpoint and version are what the person states; the hook never sees them, so a snapshot says "unstated"
  servers: Record<string, { tools: string[]; declared_by: string; at: string; reason: string; endpoint?: string; version?: string }>;
}

// ACS requires a version (tools, servers) and an endpoint (servers). The hook sees neither: it says so rather
// than invent one (FP-018: null over a made-up value).
export const UNSTATED = "unstated";
const endpointOf = (server: string, d: Declared): string => d.servers[server]?.endpoint || `urn:aegis:unstated:mcp-server:${encodeURIComponent(server)}`;
export interface SeenTool {
  first_at: string;
  declared: boolean;
  asked_at?: string;
  asked_on_hash?: string;
  approved_at?: string;
  approved_on_hash?: string;
  warned?: boolean;
}
export interface SessionState { session: string; tools: Record<string, SeenTool>; last_chain: string }

export const EMPTY_DECLARED: Declared = { schema: "aegis-agbom-declared-v1", servers: {} };

/** mcp__<server>__<tool> -> {server, tool}; null for a harness tool (Bash, Read, ...). */
export function parseMcpName(name: string): { server: string; tool: string } | null {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return m ? { server: m[1], tool: m[2] } : null;
}

export function isDeclared(name: string, d: Declared): boolean {
  const p = parseMcpName(name);
  if (!p) return true; // harness tools are part of the harness, not discovered at runtime
  const s = d.servers[p.server];
  return !!s && (s.tools.includes("*") || s.tools.includes(p.tool));
}

/** RFC 8785 (JCS) for the values we write: objects, arrays, strings, integers, booleans, null. */
export function jcs(v: unknown): string {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isInteger(v)) throw new Error("jcs: only integers are written here");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(jcs).join(",")}]`;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(o[k])}`).join(",")}}`;
}
export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

/** The session's inventory as an ACS AgBOM v0.1.0 document (KAV-107). */
export function snapshot(state: SessionState, d: Declared, at: string, agent = { agent_id: "claude-code", name: "Claude Code session", version: "1" }): Record<string, unknown> {
  const tools = Object.keys(state.tools).filter((t) => parseMcpName(t)).sort();
  const servers = [...new Set(tools.map((t) => parseMcpName(t)!.server))].sort();
  const comps: Record<string, unknown>[] = [];
  for (const s of servers) {
    comps.push({ id: `mcp-server:${s}`, type: "mcp_server", name: s, version: d.servers[s]?.version || UNSTATED, endpoint: endpointOf(s, d), mcp_server_fields: { tools: tools.filter((t) => parseMcpName(t)!.server === s) },
      registration_provenance: { provenance_id: `reg-server-${s}`, origin: d.servers[s] ? "system" : "tool_output", source_id: d.servers[s] ? "aegis/agbom/declared.json" : "hook/PreToolUse" } });
  }
  for (const t of tools) {
    const p = parseMcpName(t)!;
    const seen = state.tools[t];
    comps.push({ id: t, type: "tool", name: p.tool, version: UNSTATED, provider: p.server, tool_fields: { capability: `mcp.${p.server}.${p.tool}` },
      registration_provenance: { provenance_id: `reg-${t}`, origin: seen.declared ? "system" : "tool_output", source_id: seen.declared ? "aegis/agbom/declared.json" : "hook/PreToolUse", derived_from: [`reg-server-${p.server}`] } });
  }
  const doc: Record<string, unknown> = { agbom_version: "0.1.0", agent: { ...agent, description: `session ${state.session}` }, components: comps, generated_at: at };
  doc.agbom_hash = sha256(jcs(doc));
  return doc;
}

export interface Judged { decision: DriftDecision; rule: string; reason: string; first_use: boolean; warn: boolean }

/** Pure: what to do with a PreToolUse call to `name`. Changes `state` (first use, asked). */
export function judgePre(name: string, state: SessionState, d: Declared, mode: DriftMode, now: string, currentHash: string): Judged {
  const declared = isDeclared(name, d);
  let seen = state.tools[name];
  const first_use = !seen;
  if (!seen) seen = state.tools[name] = { first_at: now, declared };
  seen.declared = declared;
  if (declared) return { decision: "ALLOW", rule: first_use ? "KAV-103" : "", reason: "declared", first_use, warn: false };
  if (seen.approved_at) return { decision: "ALLOW", rule: "KAV-106", reason: `approved in this session at ${seen.approved_at}`, first_use, warn: false };
  const p = parseMcpName(name)!;
  const reason = `${p.tool} (server ${p.server}) is not in the declared tool inventory`;
  if (mode === "enforce") {
    seen.asked_at = now; seen.asked_on_hash = currentHash;
    return { decision: "ASK", rule: "KAV-104", reason, first_use, warn: false };
  }
  const warn = !seen.warned;
  seen.warned = true;
  return { decision: "ALLOW_UNDECLARED", rule: "KAV-104", reason, first_use, warn };
}

/** PostToolUse: the call ran. If it was asked, the person said yes: record the approval (KAV-106). */
export function judgePost(name: string, state: SessionState, now: string): boolean {
  const seen = state.tools[name];
  if (!seen || seen.declared || seen.approved_at || !seen.asked_at) return false;
  seen.approved_at = now; seen.approved_on_hash = seen.asked_on_hash;
  return true;
}

// ── storage (the shield's own folder; every write is the hook's, never a tool call's) ──────────────

const safeSession = (s: string): string => (/^[A-Za-z0-9_-]{1,128}$/.test(s) ? s : sha256(s).slice(0, 32));
export const paths = (dir: string) => ({
  root: join(dir, "agbom"),
  declared: join(dir, "agbom", "declared.json"),
  events: join(dir, "agbom", "events.jsonl"),
  session: (s: string) => join(dir, "agbom", "sessions", `${safeSession(s)}.json`),
});

export function loadDeclared(dir: string): Declared {
  try {
    const d = JSON.parse(readFileSync(paths(dir).declared, "utf-8"));
    if (d?.schema !== "aegis-agbom-declared-v1" || typeof d.servers !== "object" || d.servers === null) return EMPTY_DECLARED;
    return d as Declared;
  } catch { return EMPTY_DECLARED; }
}
export function loadSession(dir: string, session: string): SessionState {
  try {
    const s = JSON.parse(readFileSync(paths(dir).session(session), "utf-8"));
    if (s?.session === session && s.tools && typeof s.tools === "object") return s as SessionState;
  } catch {}
  return { session, tools: {}, last_chain: "" };
}
function writePrivate(path: string, text: string): void {
  writeFileSync(path, text);
  try { chmodSync(path, 0o600); } catch {}
}
export function saveSession(dir: string, s: SessionState): void {
  mkdirSync(join(paths(dir).root, "sessions"), { recursive: true });
  writePrivate(paths(dir).session(s.session), JSON.stringify(s, null, 1));
}
export function saveDeclared(dir: string, d: Declared): void {
  mkdirSync(paths(dir).root, { recursive: true });
  writePrivate(paths(dir).declared, JSON.stringify(d, null, 1) + "\n");
}

/** Append an agbom/changed event, chained to the session's previous one (KAV-103). */
export function recordChange(dir: string, s: SessionState, ev: { tool: string; decision: string; rule: string; declared: boolean; snapshot_hash: string; at: string; note?: string }): void {
  mkdirSync(paths(dir).root, { recursive: true });
  const body = { event: "agbom/changed", session: s.session, at: ev.at, added: [{ id: ev.tool, type: "tool", origin: ev.declared ? "system" : "tool_output" }], declared: ev.declared, decision: ev.decision, rule: ev.rule, snapshot_hash: ev.snapshot_hash, prev: s.last_chain || null, ...(ev.note ? { note: ev.note } : {}) };
  const chain = sha256(jcs(body));
  const line = JSON.stringify({ ...body, chain });
  const fresh = !existsSync(paths(dir).events);
  appendFileSync(paths(dir).events, line + "\n");
  if (fresh) { try { chmodSync(paths(dir).events, 0o600); } catch {} }
  s.last_chain = chain;
}
