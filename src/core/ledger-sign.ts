// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
//
// ledger-sign — a sequenced, signed, hash-chained refusal/approval ledger (concealment rung 2).
//
// A log the agent can write is evidence against accidents, not against concealment (the point
// Shyan-Ming Perng of JieGou made in "The Log Only Keeps the Yes"). This makes an intentional edit
// or deletion DETECTABLE: every row carries a monotonic seq, the hash of the previous row, and an
// Ed25519 signature by an authority key held OFF the agent's uid (point 1 — Andrey Lazarev).
//
// What it catches: a deleted MIDDLE row (seq gap), an edited row (signature / chain break), a forged
// row (bad signature), and an unsigned ledger (reported UNVERIFIABLE, never OK).
// What it does NOT catch on-box (state it): TRUNCATION of the tail — removing the most recent rows
// leaves 1..k contiguous and chained. Detecting that needs an external high-water-mark (the off-box
// witness, rung 3): the verifier returns maxSeq so a collector that knows the true last seq catches it.

import { createHash, sign as edSign, verify as edVerify, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "crypto";

export interface LedgerPayload {
  ts: string;
  kind: string;
  gate: string;
  rule: string | null;
  session: string | null;
}
export interface SignedRow extends LedgerPayload {
  seq: number;
  prev_hash: string;
  sig: string;
}

/** The ledger authority's keypair. The private key stays with the authority (off the agent's uid). */
// Characters that change what a terminal or a reader shows without being seen: the C0 and C1 control
// characters (escape sequences, backspace, carriage return), and the invisible and direction-changing
// format characters. Through 2.17.1 a gate name, a rule or a session id went into a signed row, and from
// there into `ledger-verify` output, mail and session briefs, exactly as the asker sent it.
export const UNSEEN_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

/** A text field of a ledger row: cut to its length, and with every unseen character replaced by "?". */
export function ledgerField(v: unknown, max: number): string | null {
  return typeof v === "string" && v.length > 0 ? v.slice(0, max).replace(UNSEEN_CHARS, "?") : null;
}

/**
 * How long a row's session may be. 80 for every kind but bell-book. A bell-book session is "rows=<n> head=<64 hex>"
 * with n up to 12 digits, so up to 87 characters: at 80 a book of 100,000 rows or more lost the end of its head
 * (signed ledger seq 355, abot, 13 Dec 2026: 63 hex kept). 96 leaves room and is still a fixed bound.
 */
export function sessionMax(kind: string | null | undefined): number {
  return kind === "bell-book" ? 96 : 80;
}

/** For showing a person text an agent chose: unseen characters are written out (\\x1b), never sent to the terminal. */
export function visible(s: string): string {
  return String(s).replace(UNSEEN_CHARS, (c) => { const n = c.charCodeAt(0); return n < 256 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u${n.toString(16).padStart(4, "0")}`; });
}

export function generateLedgerKeypair(): { publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

// Deterministic bytes the signature and the chain hash both commit to — seq, prev_hash and the payload.
function canonical(seq: number, prevHash: string, p: LedgerPayload): string {
  return JSON.stringify({
    seq, prev_hash: prevHash,
    ts: p.ts, kind: p.kind, gate: p.gate, rule: p.rule ?? null, session: p.session ?? null,
  });
}

/** Hash of a row, used as the next row's prev_hash (the chain link). */
export function rowHash(r: SignedRow): string {
  return createHash("sha256").update(canonical(r.seq, r.prev_hash, r)).digest("hex");
}

/** Sign a payload at position seq, chained to prevHash, with the authority private key. */
export function signLedgerRow(payload: LedgerPayload, seq: number, prevHash: string, privateKeyPem: string | KeyObject): SignedRow {
  const key = typeof privateKeyPem === "string" ? createPrivateKey(privateKeyPem) : privateKeyPem;
  const sig = edSign(null, Buffer.from(canonical(seq, prevHash, payload), "utf8"), key).toString("base64");
  return { ...payload, seq, prev_hash: prevHash, sig };
}

/** Verify one row's Ed25519 signature over its canonical (seq, prev_hash, payload). */
export function verifyRowSig(row: SignedRow, publicKeyPem: string): boolean {
  try {
    return edVerify(null, Buffer.from(canonical(row.seq, row.prev_hash, row), "utf8"), createPublicKey(publicKeyPem), Buffer.from(row.sig, "base64"));
  } catch {
    return false;
  }
}

// ── Heartbeat (rung 3) ────────────────────────────────────────────────────────────────────────
// A signed statement by the authority of where its ledger stands: "my last seq is N, its hash is H".
// It is NOT a ledger row (the ledger would grow with nothing refused); it carries the tail so the
// witness can compare what the authority holds against what the witness received. The canonical
// bytes start with "hb" where a row's start with "seq", so one can never be passed off as the other.

export interface Heartbeat {
  source: string;
  max_seq: number;
  tail_hash: string;
  ts: string;
  sig: string;
}

function heartbeatCanonical(h: Omit<Heartbeat, "sig">): string {
  return JSON.stringify({ hb: 1, source: h.source, max_seq: h.max_seq, tail_hash: h.tail_hash, ts: h.ts });
}

export function signHeartbeat(h: Omit<Heartbeat, "sig">, privateKeyPem: string | KeyObject): Heartbeat {
  const key = typeof privateKeyPem === "string" ? createPrivateKey(privateKeyPem) : privateKeyPem;
  return { ...h, sig: edSign(null, Buffer.from(heartbeatCanonical(h), "utf8"), key).toString("base64") };
}

export function verifyHeartbeat(h: Heartbeat, publicKeyPem: string): boolean {
  try {
    if (!h || typeof h.source !== "string" || typeof h.max_seq !== "number" || typeof h.tail_hash !== "string" || typeof h.ts !== "string" || typeof h.sig !== "string") return false;
    return edVerify(null, Buffer.from(heartbeatCanonical(h), "utf8"), createPublicKey(publicKeyPem), Buffer.from(h.sig, "base64"));
  } catch {
    return false;
  }
}

// ── Receipt (the authority's answer to a gate) ────────────────────────────────────────────────
// Through 2.16.2 the authority answered a gate with a bare number, and the gate believed any reply
// that said "ok" and carried one. A socket the agent's uid controls could answer in the authority's
// place, and the local row then read as signed (reported by Andrey Lazarev, 11 October 2026).
//
// A receipt is the authority's signature over "the nonce you sent, the number I gave, the hash of
// the row I signed". The gate checks the row and the receipt against a public key it reads from a
// place the agent's uid cannot write. The nonce is the gate's own, fresh for each ask, so a genuine
// row and receipt copied from an earlier answer do not pass. The canonical bytes start with
// "receipt" where a row's start with "seq" and a heartbeat's with "hb".

export interface Receipt {
  nonce: string;
  seq: number;
  row_hash: string;
  sig: string;
}

/** A nonce is hex and nothing else, so the authority never signs a structure of the asker's choosing. */
export const isNonce = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{32,64}$/.test(v);

function receiptCanonical(r: Omit<Receipt, "sig">): string {
  return JSON.stringify({ receipt: 1, nonce: r.nonce, seq: r.seq, row_hash: r.row_hash });
}

export function signReceipt(nonce: string, row: SignedRow, privateKeyPem: string | KeyObject): Receipt {
  const key = typeof privateKeyPem === "string" ? createPrivateKey(privateKeyPem) : privateKeyPem;
  const body = { nonce, seq: row.seq, row_hash: rowHash(row) };
  return { ...body, sig: edSign(null, Buffer.from(receiptCanonical(body), "utf8"), key).toString("base64") };
}

export function verifyReceipt(r: Receipt, publicKeyPem: string): boolean {
  try {
    if (!r || !isNonce(r.nonce) || typeof r.seq !== "number" || typeof r.row_hash !== "string" || typeof r.sig !== "string") return false;
    return edVerify(null, Buffer.from(receiptCanonical(r), "utf8"), createPublicKey(publicKeyPem), Buffer.from(r.sig, "base64"));
  } catch {
    return false;
  }
}

export type LedgerVerdict =
  | { ok: true; rows: number; maxSeq: number }
  | { ok: false; kind: "gap" | "chain" | "signature" | "unverifiable"; seq: number | null; detail: string };

/**
 * Verify a ledger: contiguous seq from 1, intact prev_hash chain, every signature valid under the
 * authority public key. Returns the FIRST break found, or ok with the row count and maxSeq (a caller
 * that holds an external high-water-mark compares maxSeq to catch tail truncation — rung 3).
 */
export function verifyLedgerRows(rows: unknown[], publicKeyPem: string | null): LedgerVerdict {
  if (!Array.isArray(rows) || rows.length === 0) return { ok: true, rows: 0, maxSeq: 0 };
  if (!publicKeyPem) return { ok: false, kind: "unverifiable", seq: null, detail: "no authority public key" };
  const typed = rows.filter((r): r is SignedRow => !!r && typeof r === "object");
  if (typed.length !== rows.length || typed.some((r) => typeof r.seq !== "number" || typeof r.sig !== "string" || typeof r.prev_hash !== "string")) {
    return { ok: false, kind: "unverifiable", seq: null, detail: "unsigned or malformed rows — this ledger carries no seq/sig/chain" };
  }
  let pub: KeyObject;
  try { pub = createPublicKey(publicKeyPem); } catch { return { ok: false, kind: "unverifiable", seq: null, detail: "authority public key is not a usable Ed25519 key" }; }

  let prev = "";
  for (let i = 0; i < typed.length; i++) {
    const r = typed[i];
    const expect = i + 1;
    if (r.seq !== expect) return { ok: false, kind: "gap", seq: expect, detail: `sequence gap: expected seq ${expect}, got ${r.seq} — a row was suppressed or deleted` };
    if (r.prev_hash !== prev) return { ok: false, kind: "chain", seq: r.seq, detail: `chain break at seq ${r.seq}: prev_hash does not match the prior row` };
    let good = false;
    try { good = edVerify(null, Buffer.from(canonical(r.seq, r.prev_hash, r), "utf8"), pub, Buffer.from(r.sig, "base64")); } catch { good = false; }
    if (!good) return { ok: false, kind: "signature", seq: r.seq, detail: `bad signature at seq ${r.seq}: the row was tampered or signed by another key` };
    prev = rowHash(r);
  }
  return { ok: true, rows: typed.length, maxSeq: typed[typed.length - 1].seq };
}
