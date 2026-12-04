// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Capt. Anil Sharma
//
// @xshieldai/agbom-writer: write and check OWASP Agent Control Standard (ACS) AgBOM v0.1.0 documents.
// Canonical JSON (RFC 8785, JCS), the agbom_hash rule, a snapshot builder and a component diff.
// No dependencies beyond node:crypto. It does not validate against the ACS schema: use the schema files
// from the ACS repository with a JSON Schema validator for that.

import { createHash } from "node:crypto";

export const AGBOM_VERSION = "0.1.0";

/** RFC 8785 canonical JSON. Keys are sorted by UTF-16 code units; numbers use the ECMAScript form, which is
 *  what RFC 8785 specifies. Throws on NaN, Infinity, undefined, functions, symbols, bigints and lone surrogates. */
export function jcs(v) {
  switch (typeof v) {
    case "string":
      if (!wellFormed(v)) throw new TypeError("jcs: string holds a lone surrogate");
      return JSON.stringify(v);
    case "number":
      if (!Number.isFinite(v)) throw new TypeError(`jcs: ${v} has no JSON form`);
      return JSON.stringify(v);
    case "boolean":
      return v ? "true" : "false";
    case "object":
      if (v === null) return "null";
      if (Array.isArray(v)) return `[${v.map((x) => jcs(x === undefined ? null : x)).join(",")}]`;
      if (typeof v.toJSON === "function") return jcs(v.toJSON());
      return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort(cmp).map((k) => `${jcs(k)}:${jcs(v[k])}`).join(",")}}`;
    default:
      throw new TypeError(`jcs: a ${typeof v} has no JSON form`);
  }
}
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0); // JS string comparison is by UTF-16 code units
function wellFormed(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { const n = s.charCodeAt(i + 1); if (!(n >= 0xdc00 && n <= 0xdfff)) return false; i++; }
    else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

export const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");

/** ACS v0.1.0: agbom_hash is the lowercase-hex SHA-256 of the JCS form of the document without agbom_hash. */
export function agbomHash(doc) {
  const { agbom_hash, ...rest } = doc;
  return sha256(jcs(rest));
}
export const withHash = (doc) => { const { agbom_hash, ...rest } = doc; return { ...rest, agbom_hash: agbomHash(rest) }; };
export const hashHolds = (doc) => typeof doc?.agbom_hash === "string" && doc.agbom_hash === agbomHash(doc);

/** Build a hashed AgBOM document. generated_at defaults to now, to the second. Component ids must be unique. */
export function snapshot({ agent, components, generatedAt }) {
  if (!agent || typeof agent.agent_id !== "string" || !agent.agent_id) throw new TypeError("snapshot: agent.agent_id is required");
  if (!Array.isArray(components)) throw new TypeError("snapshot: components must be an array");
  const ids = new Set();
  for (const c of components) {
    if (!c || typeof c.id !== "string" || !c.id) throw new TypeError("snapshot: every component needs an id");
    if (ids.has(c.id)) throw new TypeError(`snapshot: component id ${c.id} is used twice`);
    ids.add(c.id);
  }
  const at = generatedAt instanceof Date ? generatedAt : generatedAt ? new Date(generatedAt) : new Date();
  if (Number.isNaN(at.getTime())) throw new TypeError("snapshot: generatedAt is not a date");
  return withHash({ agbom_version: AGBOM_VERSION, agent, components, generated_at: at.toISOString().replace(/\.\d{3}Z$/, "Z") });
}

/** Components added, removed and changed between two documents, by id (sorted). */
export function diff(before, after) {
  const a = new Map((before?.components ?? []).map((c) => [c.id, c]));
  const b = new Map((after?.components ?? []).map((c) => [c.id, c]));
  return {
    added: [...b.keys()].filter((k) => !a.has(k)).sort(),
    removed: [...a.keys()].filter((k) => !b.has(k)).sort(),
    changed: [...b.keys()].filter((k) => a.has(k) && jcs(a.get(k)) !== jcs(b.get(k))).sort(),
  };
}

const REASONS = new Set(["component_added", "component_removed", "component_upgraded", "configuration_changed", "discovery", "user_action", "policy_action"]);

/** The ACS v0.1.0 hook payload for a new document: hooks/agbom-snapshot.json ({ agbom }) when there is no
 *  previous document, hooks/agbom-changed.json ({ diff, reason? }) after that, null when nothing changed.
 *  Empty diff lists are left out. `reason` must be one of the standard's values. */
export function changePayload(before, after, { reason, triggerStepId } = {}) {
  if (reason !== undefined && !REASONS.has(reason)) throw new TypeError(`changePayload: reason "${reason}" is not an ACS v0.1.0 value`);
  if (!before) return { hook: "agbom/snapshot", payload: { agbom: after } };
  const d = diff(before, after);
  if (!d.added.length && !d.removed.length && !d.changed.length) return null;
  const a = new Map(before.components.map((c) => [c.id, c]));
  const b = new Map(after.components.map((c) => [c.id, c]));
  const out = {};
  if (d.added.length) out.added = d.added.map((id) => b.get(id));
  if (d.removed.length) out.removed = d.removed.map((id) => ({ id, type: a.get(id).type }));
  if (d.changed.length) out.changed = d.changed.map((id) => ({ id, type: b.get(id).type, before: a.get(id), after: b.get(id) }));
  return { hook: "agbom/changed", payload: { diff: out, ...(reason ? { reason } : {}), ...(triggerStepId ? { trigger_step_id: triggerStepId } : {}) } };
}
