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
// @rule:KAV-109 a declaration made from a compiled AgBOM pins each tool's version (the hash of its definition);
//               a pinned tool stays declared only while the compiled AgBOM still holds it at that version. When
//               it changes or is removed, THAT tool alone falls back to undeclared (KAV-104); the others stand.
//               An approval lapses per tool, on what changed, not on any change to the document.
// @rule:KAV-110 when the compiled AgBOM a pin points at cannot be read, or its hash does not hold, the pin
//               cannot be checked: the tool is treated as undeclared and the reason says so (never assumed)
//
// WHAT THIS IS NOT: it sees only calls the harness sends to the hook (its matcher decides which). A tool
// reached some other way (a shell-out, a script) is not in this inventory: the kernel layer sees that, not
// this. Declared means a person named it; it does not mean the tool is safe or does what it says.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync, statSync } from "fs";
import { join } from "path";
import { createHash } from "crypto";

export type DriftMode = "off" | "monitor" | "enforce";
export type DriftDecision = "ALLOW" | "ASK" | "ALLOW_UNDECLARED";

export interface Declared {
  schema: "aegis-agbom-declared-v1";
  // server name (the middle of mcp__<server>__<tool>) -> the tools a person declared, or ["*"] for every tool it lists
  // endpoint and version are what the person states; the hook never sees them, so a snapshot says "unstated"
  servers: Record<string, DeclaredServer>;
}
export interface DeclaredServer {
  tools: string[]; declared_by: string; at: string; reason: string; endpoint?: string; version?: string;
  // KAV-109: set when declared --from-agbom. pins = tool -> version; agbom = the compiled file they came from
  pins?: Record<string, string>; agbom?: string; agbom_hash?: string;
}
/** Reads a compiled AgBOM; null when it cannot be read or parsed. Injected so the pure judge stays testable. */
export type AgbomReader = (path: string) => { components?: { id: string; type: string; version?: string }[]; agbom_hash?: string } | null;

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
  warned_reason?: string;
  asked_reason?: string;
  approved_reason?: string;
}
export interface SessionState { session: string; tools: Record<string, SeenTool>; last_chain: string }

export const EMPTY_DECLARED: Declared = { schema: "aegis-agbom-declared-v1", servers: {} };

/** mcp__<server>__<tool> -> {server, tool}; null for a harness tool (Bash, Read, ...). */
export function parseMcpName(name: string): { server: string; tool: string } | null {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return m ? { server: m[1], tool: m[2] } : null;
}

export interface Status { declared: boolean; rule: string; reason: string }

/** Is `name` declared right now? Pinned tools are checked against their compiled AgBOM (KAV-109/110). */
export function declaredStatus(name: string, d: Declared, read: AgbomReader = readAgbomFile): Status {
  const p = parseMcpName(name);
  if (!p) return { declared: true, rule: "", reason: "harness tool" }; // part of the harness, not discovered at runtime
  const s = d.servers[p.server];
  const out = `${p.tool} (server ${p.server}) is not in the declared tool inventory`;
  if (!s || !(s.tools.includes("*") || s.tools.includes(p.tool))) return { declared: false, rule: "KAV-104", reason: out };
  const pin = s.pins?.[p.tool];
  if (pin === undefined) return { declared: true, rule: "", reason: "declared" };
  const doc = s.agbom ? read(s.agbom) : null;
  if (!doc || !Array.isArray(doc.components) || !agbomHashHolds(doc)) {
    return { declared: false, rule: "KAV-110", reason: `${p.tool} (server ${p.server}) is pinned, but its compiled AgBOM ${s.agbom ?? "(none recorded)"} could not be read or its hash does not hold: the pin cannot be checked` };
  }
  const c = doc.components.find((x) => x.type === "tool" && x.id === p.tool);
  if (!c) return { declared: false, rule: "KAV-109", reason: `${p.tool} (server ${p.server}) was declared at ${pin} and is no longer in the compiled inventory` };
  if (c.version !== pin) return { declared: false, rule: "KAV-109", reason: `${p.tool} (server ${p.server}) changed since it was declared: ${pin} -> ${c.version}` };
  return { declared: true, rule: "", reason: `declared at ${pin}` };
}
export const isDeclared = (name: string, d: Declared, read: AgbomReader = readAgbomFile): boolean => declaredStatus(name, d, read).declared;

/** ACS: agbom_hash = SHA-256 of the JCS form without agbom_hash. */
export function agbomHashHolds(doc: Record<string, unknown>): boolean {
  const { agbom_hash, ...rest } = doc as Record<string, unknown>;
  try { return typeof agbom_hash === "string" && agbom_hash === sha256(jcs(rest)); } catch { return false; }
}
const agbomCache = new Map<string, ReturnType<AgbomReader>>();
export const readAgbomFile: AgbomReader = (path) => {
  let key = path;
  try { const st = statSync(path); key = `${path}|${st.mtimeMs}|${st.size}`; } catch { return null; }
  if (agbomCache.has(key)) return agbomCache.get(key)!;
  let doc: ReturnType<AgbomReader> = null;
  try { doc = JSON.parse(readFileSync(path, "utf-8")); } catch { doc = null; }
  agbomCache.set(key, doc);
  return doc;
};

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
export function judgePre(name: string, state: SessionState, d: Declared, mode: DriftMode, now: string, currentHash: string, read: AgbomReader = readAgbomFile): Judged {
  const st = declaredStatus(name, d, read);
  const declared = st.declared;
  let seen = state.tools[name];
  const first_use = !seen;
  if (!seen) seen = state.tools[name] = { first_at: now, declared };
  seen.declared = declared;
  if (declared) return { decision: "ALLOW", rule: first_use ? "KAV-103" : "", reason: "declared", first_use, warn: false };
  // KAV-106 + KAV-109: an approval covers what was asked about; if the tool has changed again since, it lapses
  if (seen.approved_at && (seen.approved_reason === undefined || seen.approved_reason === st.reason)) return { decision: "ALLOW", rule: "KAV-106", reason: `approved in this session at ${seen.approved_at}`, first_use, warn: false };
  const reason = st.reason;
  if (mode === "enforce") {
    seen.asked_at = now; seen.asked_on_hash = currentHash; seen.asked_reason = reason;
    delete seen.approved_at;
    return { decision: "ASK", rule: st.rule, reason, first_use, warn: false };
  }
  // warn once per reason: a tool that was declared earlier in the session and has since changed warns again
  const warn = seen.warned_reason !== reason;
  seen.warned = true; seen.warned_reason = reason;
  return { decision: "ALLOW_UNDECLARED", rule: st.rule, reason, first_use, warn };
}

/** PostToolUse: the call ran. If it was asked, the person said yes: record the approval (KAV-106). */
export function judgePost(name: string, state: SessionState, now: string): boolean {
  const seen = state.tools[name];
  if (!seen || seen.declared || seen.approved_at || !seen.asked_at) return false;
  seen.approved_at = now; seen.approved_on_hash = seen.asked_on_hash; seen.approved_reason = seen.asked_reason;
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
