// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
//
// ledger-authority — the one writer of the signed refusal ledger (concealment rungs 2 and 3, wired).
//
// It lives inside the separate-uid approver daemon. The gates, which run as the agent's uid, do
// not hold the signing key and do not write this file: they ASK the authority to record a refusal
// over the consume socket. The authority gives the row its number, its time, its link to the row
// before and its signature, appends it to a ledger in its own store, and sends it to the witness.
//
// One process numbers the rows, so two gates refusing at the same moment cannot take the same seq.
//
// WHERE THE TRUST SITS, stated at the point of use:
//   - The CONTENT of a row (gate, rule, session) is what the gate said. The authority attests the
//     order and the time it was told, not that the gate told the truth.
//   - A gate that refuses and never asks leaves no row and no gap. Nothing here closes that; it
//     needs the refusal itself to pass through the authority.
//   - The key and the ledger are safe from the agent only when this daemon runs as an account the
//     agent cannot use. On one uid this is a signature the agent could make itself.
//   - A witness on the same host is a second copy, not a second trust domain.

import * as nodeFs from "fs";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import { join } from "path";
import {
  generateLedgerKeypair, signLedgerRow, signHeartbeat, signReceipt, rowHash, verifyLedgerRows,
  type LedgerPayload, type SignedRow, type LedgerVerdict, type Receipt, ledgerField, sessionMax,
} from "./ledger-sign";
import { sendToWitness, sendHeartbeat, witnessHighWaterMark } from "./witness-client";
import { signAnchor, utcDay, type Anchor } from "./ledger-anchor";

export interface LedgerAuthorityOptions {
  /** The store this authority owns. Key, public key and ledger live here. */
  storeDir: string;
  /** Witness base URL. Absent = no witness; status() says so, it is never implied. */
  witnessUrl?: string;
  /** The name this ledger is known by at the witness. */
  source?: string;
  /** How often the signed heartbeat goes out. Must be shorter than the witness's stall window. */
  heartbeatMs?: number;
  /** Also write the public key here, where a verifier outside the store can read it. */
  publicKeyOut?: string;
  /** File calls used to append a row. Only a test replaces them. */
  appendIo?: AppendIo;
  /** The clock rows and dated anchors are stamped from. Only a test replaces it. */
  now?: () => Date;
  log?: (line: string) => void;
}

/** The five file calls an append needs. A test hands in ones that fail part-way, as a full disk does. */
export type AppendIo = Pick<typeof nodeFs, "openSync" | "fstatSync" | "writeSync" | "ftruncateSync" | "closeSync">;

/**
 * Append one whole line to a file, or leave the file exactly as it was.
 *
 * `appendFileSync` on a full disk can write part of the line and then fail. The asker is told the row was not
 * recorded, which is true, but the fragment stays, and the next row is written straight after it on the same
 * line: that row, which WAS acknowledged, can no longer be read, and the ledger no longer verifies (found
 * 10 October 2026 by filling a disk under the authority, three runs of three). So: note the length first, and
 * on any failure cut the file back to it. If even that fails, the error says so and the caller must start the
 * next row on a new line (see LedgerAuthority.record).
 */
export function appendWholeLine(path: string, line: string, io: AppendIo = nodeFs): void {
  const data = Buffer.from(line, "utf8");
  const fd = io.openSync(path, "a", 0o600);
  let before = -1;
  try {
    before = io.fstatSync(fd).size;
    let off = 0;
    while (off < data.length) {
      const n = io.writeSync(fd, data, off, data.length - off);
      if (!(n > 0)) throw new Error("the write stopped short");
      off += n;
    }
  } catch (e) {
    const err = e as Error & { fragmentLeft?: boolean };
    if (before >= 0) {
      try { io.ftruncateSync(fd, before); }
      catch (t) { err.fragmentLeft = true; err.message += ` — and the half-written row could not be removed (${(t as Error).message})`; }
    }
    throw err;
  } finally {
    try { io.closeSync(fd); } catch { /* nothing more to do */ }
  }
}

export interface RefusalAsk {
  gate?: unknown;
  rule?: unknown;
  kind?: unknown;
  session?: unknown;
}

const clip = ledgerField;

/** The one session a bell-book row may carry: the bell book's row count and the hash of its last row. */
export const BELL_BOOK_SESSION = /^rows=[1-9][0-9]{0,11} head=[0-9a-f]{64}$/;

/**
 * The append-only books whose head may be checkpointed here: aegis Bulkhead's bell book (BLK-020), and the AEGIS
 * Control Plane core's receipt chain (ACP-T5.6: its tip lands in this ledger, which is anchored daily in the public
 * log, so a rewrite of the core's chain is detectable off-box), and abot's evidence ledger (ABOT-002, founder
 * 14 Nov 2026 "yes anchor checkpoints": each daily checkpoint's line count and last hash, so abot's observations of
 * ANKR's own capability cannot be rewritten on this host unnoticed), and the receipt chain of an mcp-forge front door
 * (gate "mcp-forge"; founder 13 Dec 2026 "yes build step 1, anchor the receipt head": the line count and the sha256 of
 * those lines, so a receipts file cut from the end or rewritten before an anchor is detectable off-box). A named list,
 * never a pattern: adding a book is a reviewed change to this line.
 */
export const BELL_BOOK_GATES: ReadonlySet<string> = new Set(["bulkhead", "acp-core", "abot", "mcp-forge"]);

/**
 * The one session a revocation row may carry: the id of the mandate a person revoked (kavach/mandate.ts,
 * revokeMandate). Who revoked it and why stay in the local revoked.jsonl beside the row's number: the key
 * signs no free text of an asker's choosing. Fits the 80-character field.
 */
export const REVOCATION_SESSION = /^mdr=[A-Za-z0-9_-]{1,64}$/;

export class LedgerAuthority {
  readonly ledgerPath: string;
  readonly publicKeyPath: string;
  readonly publicKey: string;
  readonly source: string;
  readonly witnessUrl: string | null;
  private privateKey: string;
  private rows: SignedRow[] = [];
  private startVerdict: LedgerVerdict;
  private delivered: number | null = null; // the witness's high-water-mark as far as we know
  private pumping = false;
  private timer: ReturnType<typeof setInterval> | null = null;
  private log: (line: string) => void;
  private heartbeatMs: number;
  private appendIo: AppendIo;
  private now: () => Date;
  /** false when the ledger file does not end on a whole line: the next row must start on a new one. */
  private tailClean = true;

  constructor(opts: LedgerAuthorityOptions) {
    this.log = opts.log ?? ((s) => process.stderr.write(`[aegis-ledger] ${s}\n`));
    this.source = opts.source || "aegis";
    this.witnessUrl = opts.witnessUrl || null;
    this.heartbeatMs = opts.heartbeatMs ?? 20_000;
    this.appendIo = opts.appendIo ?? nodeFs;
    this.now = opts.now ?? (() => new Date());
    if (!existsSync(opts.storeDir)) mkdirSync(opts.storeDir, { recursive: true, mode: 0o700 });

    const keyPath = join(opts.storeDir, "ledger-signing.key");
    this.publicKeyPath = join(opts.storeDir, "ledger-signing.pub");
    this.ledgerPath = join(opts.storeDir, "refusals.signed.jsonl");
    if (!existsSync(keyPath)) {
      // A ledger with rows and no key cannot be continued under a new key without saying so.
      if (existsSync(this.ledgerPath) && readFileSync(this.ledgerPath, "utf-8").trim()) {
        throw new Error(`signed ledger exists at ${this.ledgerPath} but its key ${keyPath} is missing — refusing to start a new key over it`);
      }
      const kp = generateLedgerKeypair();
      writeFileSync(keyPath, kp.privateKey, { mode: 0o600, flag: "wx" });
      writeFileSync(this.publicKeyPath, kp.publicKey, { mode: 0o644 });
      this.log(`new ledger key made; public key at ${this.publicKeyPath}`);
    }
    try { chmodSync(keyPath, 0o600); } catch { /* ownership is provisioning's job */ }
    this.privateKey = readFileSync(keyPath, "utf-8");
    this.publicKey = readFileSync(this.publicKeyPath, "utf-8");
    if (opts.publicKeyOut) {
      try { writeFileSync(opts.publicKeyOut, this.publicKey, { mode: 0o644 }); }
      catch (e) { this.log(`could not write the public key to ${opts.publicKeyOut}: ${(e as Error).message}`); }
    }

    const onDisk = existsSync(this.ledgerPath) ? readFileSync(this.ledgerPath, "utf-8") : "";
    if (onDisk && !onDisk.endsWith("\n")) {
      // A partial last line, left by a version before 2.16.1 on a full disk or by a kill during a write. It is
      // not removed (nothing in this file is ever removed by the authority); the next row starts on a new line.
      this.tailClean = false;
      this.log("the ledger file ends in a partial line — it is left as it is, and the next row will start on a new line");
    }
    const raw: unknown[] = onDisk
      ? onDisk.split("\n").filter(Boolean).map((l) => {
          try { return JSON.parse(l); } catch { return { __malformed: true }; }
        })
      : [];
    this.startVerdict = verifyLedgerRows(raw, this.publicKey);
    if (!this.startVerdict.ok) {
      // Stopping the record would hide more than it protects. Keep writing; the break stays in the
      // file for `aegis ledger-verify` and is said here and in status().
      this.log(`LEDGER DOES NOT VERIFY at start — ${this.startVerdict.detail}. New rows continue after the last numbered row.`);
    }
    this.rows = raw.filter((r): r is SignedRow => !!r && typeof (r as SignedRow).seq === "number" && typeof (r as SignedRow).sig === "string");
  }

  private tail(): { seq: number; hash: string } {
    const last = this.rows.length ? this.rows[this.rows.length - 1] : null;
    return last ? { seq: last.seq, hash: rowHash(last) } : { seq: 0, hash: "" };
  }

  /** Number, sign and append one refusal. Throws if it cannot be written — the caller reports that. */
  record(ask: RefusalAsk): SignedRow {
    const t = this.tail();
    // A bell-book row (aegis Bulkhead, BLK-020) says only "this bell book stood at row N with head H". It is
    // never a refusal, so it is held to its one shape: an asker cannot use the kind to sign free text.
    if (ask.kind === "bell-book" && (typeof ask.gate !== "string" || !BELL_BOOK_GATES.has(ask.gate) || ask.rule !== undefined && ask.rule !== null || typeof ask.session !== "string" || !BELL_BOOK_SESSION.test(ask.session))) {
      throw new Error(`a bell-book row has gate ${[...BELL_BOOK_GATES].map((g) => `"${g}"`).join(" or ")}, no rule, and session "rows=<n> head=<64 hex>"`);
    }
    // A revocation row says only "a person revoked mandate <id>, and this authority saw it at ts". Held to its
    // one shape for the same reason as a bell-book row.
    if (ask.kind === "revocation" && (ask.gate !== "mandate" || ask.rule !== undefined && ask.rule !== null || typeof ask.session !== "string" || !REVOCATION_SESSION.test(ask.session))) {
      throw new Error('a revocation row has gate "mandate", no rule, and session "mdr=<mandate id>"');
    }
    const payload: LedgerPayload = {
      ts: this.now().toISOString(),
      kind: ask.kind === "override" ? "override" : ask.kind === "bell-book" ? "bell-book" : ask.kind === "revocation" ? "revocation" : "refused",
      gate: clip(ask.gate, 80) ?? "unknown",
      rule: clip(ask.rule, 60),
      session: clip(ask.session, sessionMax(ask.kind)),
    };
    const row = signLedgerRow(payload, t.seq + 1, t.hash, this.privateKey);
    // One whole row or nothing (appendWholeLine). After a partial line that could not be removed, start on a new line.
    try {
      appendWholeLine(this.ledgerPath, (this.tailClean ? "" : "\n") + JSON.stringify(row) + "\n", this.appendIo);
      this.tailClean = true;
    } catch (e) {
      if ((e as { fragmentLeft?: boolean }).fragmentLeft) this.tailClean = false;
      throw e;
    }
    this.rows.push(row);
    void this.pump();
    return row;
  }

  /** The answer a gate can check: this row, under the nonce the gate sent (core/ledger-sign.ts, Receipt). */
  receipt(nonce: string, row: SignedRow): Receipt {
    return signReceipt(nonce, row, this.privateKey);
  }

  /**
   * A signed statement of where this ledger stands, in the leaf format of a public transparency log
   * (core/ledger-anchor.ts). The asker supplies nothing: the statement is this ledger's own tail, so
   * the key signs no bytes of anybody else's choosing. An empty ledger has nothing to anchor.
   */
  anchor(dated = false): Anchor {
    const t = this.tail();
    if (t.seq === 0) throw new Error("the ledger is empty — there is no row to anchor");
    // A dated anchor says "on this day". The day is this process's own clock: the asker chooses whether, never which.
    return signAnchor(this.source, t.seq, t.hash, this.privateKey, this.publicKey, dated ? utcDay(this.now()) : undefined);
  }

  status(): {
    rows: number; max_seq: number; public_key: string; ledger: string; source: string;
    verified_at_start: boolean; start_detail: string | null;
    witness: string | null; witness_holds: number | null;
    receipts: true; bell_book: true; revocation: true;
  } {
    return {
      rows: this.rows.length,
      max_seq: this.tail().seq,
      public_key: this.publicKey,
      ledger: this.ledgerPath,
      source: this.source,
      verified_at_start: this.startVerdict.ok,
      start_detail: this.startVerdict.ok ? null : this.startVerdict.detail,
      witness: this.witnessUrl,
      witness_holds: this.delivered,
      // This authority answers a refusal with the signed row and a receipt (since 2.16.3). An older one
      // has no such field, and a gate with a pinned key refuses its answers: `aegis ledger-pin` looks here.
      receipts: true,
      // Since 2.27.0 it signs bell-book rows as their own kind. An older one signs ANY kind but "override" as
      // a refusal, so the bulkhead asks here first and anchors nothing unless this field is true.
      bell_book: true,
      // Since this field (added after aegis 2.29.1) it signs revocation rows as their own kind. An older one would sign a
      // revocation as a REFUSAL, so revokeMandate asks here first and sends nothing unless this is true.
      revocation: true,
    };
  }

  /** Send, in order, every row the witness does not hold yet. A failure stops here and is retried. */
  async pump(): Promise<void> {
    if (!this.witnessUrl || this.pumping) return;
    this.pumping = true;
    try {
      if (this.delivered === null) this.delivered = await witnessHighWaterMark(this.witnessUrl, this.source);
      if (this.delivered === null) return;
      for (;;) {
        const next = this.rows.find((r) => r.seq === (this.delivered as number) + 1);
        if (!next) return;
        if (await sendToWitness(this.witnessUrl, this.source, next)) { this.delivered = next.seq; continue; }
        // Refused or unreachable. Ask where the witness stands; move on only if it moved.
        const held = await witnessHighWaterMark(this.witnessUrl, this.source);
        if (held !== null && held > this.delivered) { this.delivered = held; continue; }
        if (held === null) this.delivered = null;
        return;
      }
    } finally {
      this.pumping = false;
    }
  }

  /** One heartbeat: deliver what is owed, then state where this ledger stands, signed. */
  async beat(): Promise<boolean> {
    if (!this.witnessUrl) return false;
    await this.pump();
    const t = this.tail();
    const hb = signHeartbeat({ source: this.source, max_seq: t.seq, tail_hash: t.hash, ts: new Date().toISOString() }, this.privateKey);
    return sendHeartbeat(this.witnessUrl, this.source, hb);
  }

  start(): void {
    if (!this.witnessUrl) {
      this.log("no witness configured — rows are signed and chained here, and held nowhere else");
      return;
    }
    this.log(`witness ${this.witnessUrl}, source '${this.source}', heartbeat every ${this.heartbeatMs}ms`);
    void this.beat();
    this.timer = setInterval(() => { void this.beat(); }, this.heartbeatMs);
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}
