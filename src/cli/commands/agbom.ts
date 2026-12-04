// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
// See LICENSE for details.
//
// `aegis agbom show [--session ID]`            the session's tool inventory as an ACS AgBOM v0.1.0 document (KAV-107)
// `aegis agbom events [--session ID]`          the agbom/changed events, oldest first, with a chain check
// `aegis agbom declared`                       the declared inventory
// `aegis agbom declare <server> (--all | --tools a,b) --reason "..." [--endpoint URI] [--version V]`
//                                              a person's act (KAV-105): refused as a tool call by the shield
// `aegis agbom undeclare <server>`             taking a declaration away is open to anyone: it gives no power

import { readFileSync, existsSync, readdirSync } from "fs";
import { getAegisDir } from "../../core/config";
import { loadDeclared, saveDeclared, loadSession, snapshot, paths, sha256, jcs } from "../../kavach/tool-drift";
import { userInfo } from "os";

const flag = (a: string[], f: string): string | undefined => { const i = a.indexOf(f); return i >= 0 ? a[i + 1] : undefined; };

function latestSession(dir: string): string | null {
  try {
    const d = paths(dir).root + "/sessions";
    const files = readdirSync(d).filter((f) => f.endsWith(".json")).map((f) => ({ f, t: require("fs").statSync(`${d}/${f}`).mtimeMs })).sort((a, b) => b.t - a.t);
    return files[0] ? JSON.parse(readFileSync(`${d}/${files[0].f}`, "utf-8")).session : null;
  } catch { return null; }
}

export default async function agbom(args: string[], dir = getAegisDir()): Promise<number> {
  const sub = args[0];
  const say = (s: string) => process.stdout.write(s + "\n");
  if (sub === "show") {
    const s = flag(args, "--session") ?? latestSession(dir);
    if (!s) { say("no session recorded yet"); return 2; }
    say(JSON.stringify(snapshot(loadSession(dir, s), loadDeclared(dir), new Date().toISOString()), null, 1));
    return 0;
  }
  if (sub === "events") {
    const want = flag(args, "--session");
    if (!existsSync(paths(dir).events)) { say("no events yet"); return 0; }
    const last: Record<string, string> = {};
    let broken = 0;
    for (const line of readFileSync(paths(dir).events, "utf-8").split("\n").filter(Boolean)) {
      let e: Record<string, unknown>;
      try { e = JSON.parse(line); } catch { broken++; say("UNREADABLE line"); continue; }
      const { chain, ...body } = e as { chain: string } & Record<string, unknown>;
      const ok = sha256(jcs(body)) === chain && (body.prev ?? null) === (last[body.session as string] ?? null);
      if (!ok) broken++;
      last[body.session as string] = chain;
      if (want && body.session !== want) continue;
      const added = (body.added as { id: string }[])?.[0]?.id;
      say(`${body.at}  ${String(body.decision).padEnd(16)} ${String(body.rule).padEnd(8)} ${added}${ok ? "" : "  CHAIN BROKEN"}`);
    }
    say(broken ? `${broken} event(s) do not chain: the record was changed or a line was lost` : "chain holds");
    return broken ? 1 : 0;
  }
  if (sub === "declared") { say(JSON.stringify(loadDeclared(dir), null, 1)); return 0; }
  if (sub === "declare") {
    const server = args[1];
    const reason = flag(args, "--reason");
    const tools = args.includes("--all") ? ["*"] : (flag(args, "--tools") ?? "").split(",").map((t) => t.trim()).filter(Boolean);
    if (!server || server.startsWith("--") || !reason || !tools.length) {
      process.stderr.write('usage: aegis agbom declare <server> (--all | --tools a,b) --reason "..."\n'); return 2;
    }
    const d = loadDeclared(dir);
    const endpoint = flag(args, "--endpoint"), version = flag(args, "--version");
    d.servers[server] = { tools, declared_by: userInfo().username, at: new Date().toISOString(), reason, ...(endpoint ? { endpoint } : {}), ...(version ? { version } : {}) };
    saveDeclared(dir, d);
    say(`declared ${server}: ${tools.join(", ")}`);
    return 0;
  }
  if (sub === "undeclare") {
    const server = args[1];
    const d = loadDeclared(dir);
    if (!server || !d.servers[server]) { say("nothing declared under that name"); return 2; }
    delete d.servers[server];
    saveDeclared(dir, d);
    say(`undeclared ${server}`);
    return 0;
  }
  process.stderr.write("usage: aegis agbom show|events|declared|declare|undeclare (see the header of src/cli/commands/agbom.ts)\n");
  return 2;
}
