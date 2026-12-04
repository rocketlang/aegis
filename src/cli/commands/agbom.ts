// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
// See LICENSE for details.
//
// `aegis agbom show [--session ID]`            the session's tool inventory as an ACS AgBOM v0.1.0 document (KAV-107)
// `aegis agbom events [--session ID]`          the agbom/changed events, oldest first, with a chain check
// `aegis agbom declared`                       the declared inventory
// `aegis agbom declare <server> (--all | --tools a,b) --reason "..." [--endpoint URI] [--version V]`
// `aegis agbom declare <server> --from-agbom <file.acs.json> --reason "..."`  tools pinned at their compiled versions (KAV-109)
// `aegis agbom pins`                           pinned tools that still hold, and those that lapsed (exit 1 if any)
//                                              a person's act (KAV-105): refused as a tool call by the shield
// `aegis agbom undeclare <server>`             taking a declaration away is open to anyone: it gives no power

import { readFileSync, existsSync, readdirSync } from "fs";
import { getAegisDir } from "../../core/config";
import { loadDeclared, saveDeclared, loadSession, snapshot, paths, sha256, jcs, agbomHashHolds, declaredStatus } from "../../kavach/tool-drift";
import { userInfo } from "os";
import { resolve } from "path";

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
    const from = flag(args, "--from-agbom");
    if (from) {
      // KAV-109: declare exactly the tools of a compiled AgBOM, each pinned at its version
      if (!server || server.startsWith("--") || !reason) { process.stderr.write('usage: aegis agbom declare <server> --from-agbom <file.acs.json> --reason "..."\n'); return 2; }
      const path = resolve(from);
      let doc: Record<string, any>;
      try { doc = JSON.parse(readFileSync(path, "utf-8")); } catch { say(`cannot read ${path}`); return 2; }
      if (!agbomHashHolds(doc)) { say(`refused: the agbom_hash of ${path} does not hold (the file was changed after it was compiled)`); return 2; }
      const tools = (doc.components ?? []).filter((c: any) => c.type === "tool");
      if (!tools.length) { say(`refused: ${path} lists no tools`); return 2; }
      const pins: Record<string, string> = Object.fromEntries(tools.map((c: any) => [c.id, String(c.version)]));
      const srv = (doc.components ?? []).find((c: any) => c.type === "mcp_server");
      const ep = flag(args, "--endpoint") ?? (srv?.endpoint && !String(srv.endpoint).startsWith("urn:") ? srv.endpoint : undefined);
      const d = loadDeclared(dir);
      d.servers[server] = { tools: Object.keys(pins).sort(), declared_by: userInfo().username, at: new Date().toISOString(), reason, ...(ep ? { endpoint: ep } : {}),
        pins, agbom: path, agbom_hash: doc.agbom_hash };
      saveDeclared(dir, d);
      say(`declared ${server}: ${tools.length} tools pinned from ${path} (agbom_hash ${String(doc.agbom_hash).slice(0, 12)})`);
      return 0;
    }
    const tools = args.includes("--all") ? ["*"] : (flag(args, "--tools") ?? "").split(",").map((t) => t.trim()).filter(Boolean);
    if (!server || server.startsWith("--") || !reason || !tools.length) {
      process.stderr.write('usage: aegis agbom declare <server> (--all | --tools a,b | --from-agbom file) --reason "..."\n'); return 2;
    }
    const d = loadDeclared(dir);
    const endpoint = flag(args, "--endpoint"), version = flag(args, "--version");
    d.servers[server] = { tools, declared_by: userInfo().username, at: new Date().toISOString(), reason, ...(endpoint ? { endpoint } : {}), ...(version ? { version } : {}) };
    saveDeclared(dir, d);
    say(`declared ${server}: ${tools.join(", ")}`);
    return 0;
  }
  if (sub === "pins") {
    // KAV-109/110: which pinned tools still hold, and which have lapsed and why. Exit 1 when any has lapsed.
    const d = loadDeclared(dir);
    let lapsed = 0, pinned = 0;
    for (const [server, s] of Object.entries(d.servers)) {
      if (!s.pins) { say(`${server}: no pins (declared ${s.tools.includes("*") ? "with *" : `by name, ${s.tools.length} tools`})`); continue; }
      const bad = Object.keys(s.pins).map((t) => declaredStatus(`mcp__${server}__${t}`, d)).filter((x) => !x.declared);
      pinned += Object.keys(s.pins).length; lapsed += bad.length;
      say(`${server}: ${Object.keys(s.pins).length} pinned from ${s.agbom}, ${bad.length} lapsed`);
      for (const b of bad) say(`  ${b.rule}  ${b.reason}`);
    }
    if (!pinned) say("nothing is pinned");
    return lapsed ? 1 : 0;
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
  process.stderr.write("usage: aegis agbom show|events|declared|declare|undeclare|pins (see the header of src/cli/commands/agbom.ts)\n");
  return 2;
}
