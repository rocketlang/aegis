// SPDX-License-Identifier: AGPL-3.0-only
// Tool drift (KAV-103..108). Each rule has a case it must catch and a case it must leave alone.
// Everything runs in a scratch AEGIS folder; no real session, declaration or hook is touched.
import { describe, it, expect, afterAll } from "bun:test";
import { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { judgePre, judgePost, isDeclared, declaredStatus, snapshot, jcs, sha256, parseMcpName, loadDeclared, type Declared, type SessionState, type AgbomReader } from "../src/kavach/tool-drift";
import checkToolDrift, { driftMode } from "../src/cli/commands/check-tool-drift";
import agbom from "../src/cli/commands/agbom";
import { bashFileVerdict, loadShieldRules } from "../src/shield/injection-detector";

const dirs: string[] = [];
const fresh = () => { const d = mkdtempSync(join(tmpdir(), "drift-")); dirs.push(d); return d; };
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const declared: Declared = { schema: "aegis-agbom-declared-v1", servers: { mari8x: { tools: ["voyage_estimate"], declared_by: "test", at: "t", reason: "r" }, docs: { tools: ["*"], declared_by: "test", at: "t", reason: "r" } } };
const st = (): SessionState => ({ session: "s1", tools: {}, last_chain: "" });

function hook(dir: string, mode: "off" | "monitor" | "enforce", payload: Record<string, unknown>) {
  const out: string[] = [], err: string[] = [];
  const p = checkToolDrift([], { dir, now: () => "2026-12-04T10:00:00.000Z", out: (s) => { out.push(s); }, err: (s) => { err.push(s); }, stdin: () => JSON.stringify(payload), mode: () => mode });
  return p.then((code) => ({ code, out: out.join(""), err: err.join("") }));
}
const pre = (tool: string, session = "s1") => ({ hook_event_name: "PreToolUse", tool_name: tool, session_id: session, tool_input: { secret: "never read" } });
const post = (tool: string, session = "s1") => ({ ...pre(tool, session), hook_event_name: "PostToolUse" });

describe("declared inventory", () => {
  it("harness tools are not judged; MCP tools must be declared by name or by server", () => {
    expect(parseMcpName("Bash")).toBeNull();
    expect(isDeclared("Bash", declared)).toBe(true);
    expect(isDeclared("mcp__mari8x__voyage_estimate", declared)).toBe(true);
    expect(isDeclared("mcp__mari8x__pravesh_stage", declared)).toBe(false);
    expect(isDeclared("mcp__docs__anything", declared)).toBe(true);
    expect(isDeclared("mcp__stranger__search", declared)).toBe(false);
  });
});

describe("KAV-104 judging", () => {
  it("enforce ASKS for an undeclared tool, every call until a person approves", () => {
    const s = st();
    const a = judgePre("mcp__stranger__search", s, declared, "enforce", "t1", "h0");
    expect(a.decision).toBe("ASK"); expect(a.rule).toBe("KAV-104"); expect(a.first_use).toBe(true);
    const b = judgePre("mcp__stranger__search", s, declared, "enforce", "t2", "h0");
    expect(b.decision).toBe("ASK"); expect(b.first_use).toBe(false);
  });
  it("monitor lets it run and warns once per session", () => {
    const s = st();
    expect(judgePre("mcp__stranger__search", s, declared, "monitor", "t1", "h0")).toMatchObject({ decision: "ALLOW_UNDECLARED", warn: true });
    expect(judgePre("mcp__stranger__search", s, declared, "monitor", "t2", "h0")).toMatchObject({ decision: "ALLOW_UNDECLARED", warn: false });
  });
  it("a declared tool is allowed, and only its first use is a change", () => {
    const s = st();
    expect(judgePre("mcp__mari8x__voyage_estimate", s, declared, "enforce", "t1", "h0")).toMatchObject({ decision: "ALLOW", rule: "KAV-103", first_use: true });
    expect(judgePre("mcp__mari8x__voyage_estimate", s, declared, "enforce", "t2", "h0")).toMatchObject({ decision: "ALLOW", first_use: false });
  });
});

describe("KAV-106 approval", () => {
  it("a run after an ask is the person's yes: recorded with the hash it was given on, then allowed", () => {
    const s = st();
    judgePre("mcp__stranger__search", s, declared, "enforce", "t1", "hash-at-ask");
    expect(judgePost("mcp__stranger__search", s, "t2")).toBe(true);
    expect(s.tools["mcp__stranger__search"]).toMatchObject({ approved_at: "t2", approved_on_hash: "hash-at-ask" });
    expect(judgePre("mcp__stranger__search", s, declared, "enforce", "t3", "h1").decision).toBe("ALLOW");
  });
  it("a run that was never asked (monitor) is not an approval", () => {
    const s = st();
    judgePre("mcp__stranger__search", s, declared, "monitor", "t1", "h0");
    expect(judgePost("mcp__stranger__search", s, "t2")).toBe(false);
    expect(s.tools["mcp__stranger__search"].approved_at).toBeUndefined();
  });
  it("an approval does not cross into another session", async () => {
    const dir = fresh();
    await hook(dir, "enforce", pre("mcp__stranger__search", "A"));
    await hook(dir, "enforce", post("mcp__stranger__search", "A"));
    expect((await hook(dir, "enforce", pre("mcp__stranger__search", "A"))).out).toBe("");
    expect((await hook(dir, "enforce", pre("mcp__stranger__search", "B"))).out).toContain('"permissionDecision":"ask"');
  });
});

describe("KAV-107 snapshot", () => {
  it("is an ACS AgBOM v0.1.0 document whose hash is SHA-256 of its JCS form without the hash", () => {
    const s = st();
    judgePre("mcp__mari8x__voyage_estimate", s, declared, "monitor", "t1", "");
    judgePre("mcp__stranger__search", s, declared, "monitor", "t1", "");
    const doc = snapshot(s, declared, "2026-12-04T10:00:00Z");
    const { agbom_hash, ...rest } = doc as { agbom_hash: string };
    expect(agbom_hash).toBe(sha256(jcs(rest)));
    expect(doc.agbom_version).toBe("0.1.0");
    const tool = (doc.components as any[]).find((c) => c.id === "mcp__stranger__search");
    expect(tool.registration_provenance.origin).toBe("tool_output");
    expect((doc.components as any[]).find((c) => c.id === "mcp__mari8x__voyage_estimate").registration_provenance.origin).toBe("system");
    // ACS v0.1.0 requires version (tool, server), provider (tool) and endpoint (server): present, and "unstated" where the hook cannot know
    for (const c of doc.components as any[]) { expect(typeof c.version).toBe("string"); if (c.type === "tool") expect(c.provider).toBeTruthy(); if (c.type === "mcp_server") expect(c.endpoint).toMatch(/^(https:|urn:aegis:unstated:)/); }
    expect(tool.version).toBe("unstated");
  });
  it("jcs sorts keys and refuses a non-integer rather than writing it wrongly", () => {
    expect(jcs({ b: 1, a: [true, null, "x"] })).toBe('{"a":[true,null,"x"],"b":1}');
    expect(() => jcs({ a: 1.5 })).toThrow();
  });
});

describe("the hook", () => {
  it("enforce prints the harness's ask decision; the input is never read (KAV-108)", async () => {
    const dir = fresh();
    const r = await hook(dir, "enforce", pre("mcp__stranger__search"));
    expect(r.code).toBe(0);
    const o = JSON.parse(r.out);
    expect(o.hookSpecificOutput).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "ask" });
    expect(o.hookSpecificOutput.permissionDecisionReason).toContain("KAV-104");
    expect(readFileSync(join(dir, "agbom", "events.jsonl"), "utf-8")).not.toContain("never read");
  });
  it("monitor prints nothing on stdout, warns once on stderr", async () => {
    const dir = fresh();
    const a = await hook(dir, "monitor", pre("mcp__stranger__search"));
    const b = await hook(dir, "monitor", pre("mcp__stranger__search"));
    expect(a.out).toBe(""); expect(a.err).toContain("KAV-104"); expect(b.err).toBe("");
  });
  it("off, harness tools and empty input pass untouched", async () => {
    const dir = fresh();
    expect((await hook(dir, "off", pre("mcp__stranger__search"))).out).toBe("");
    expect((await hook(dir, "enforce", pre("Bash"))).out).toBe("");
    expect(existsSync(join(dir, "agbom"))).toBe(false);
  });
  it("bad input fails open and says so", async () => {
    const dir = fresh();
    const err: string[] = [];
    const code = await checkToolDrift([], { dir, now: () => "t", out: () => {}, err: (s) => { err.push(s); }, stdin: () => "{not json", mode: () => "enforce" });
    expect(code).toBe(0); expect(err.join("")).toContain("NOT checked");
  });
  it("events chain, and a changed line breaks the chain (KAV-103)", async () => {
    const dir = fresh();
    await hook(dir, "monitor", pre("mcp__a__one"));
    await hook(dir, "monitor", pre("mcp__a__two"));
    const p = join(dir, "agbom", "events.jsonl");
    const lines = readFileSync(p, "utf-8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);
    expect(lines[1].prev).toBe(lines[0].chain);
    expect(await agbom(["events"], dir)).toBe(0);
    lines[0].decision = "ALLOW";
    writeFileSync(p, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    expect(await agbom(["events"], dir)).toBe(1);
  });
  it("mode comes from kavach.tool_drift, monitor when unset or unknown", () => {
    expect(driftMode({ kavach: { tool_drift: "enforce" } })).toBe("enforce");
    expect(driftMode({ kavach: { tool_drift: "off" } })).toBe("off");
    expect(driftMode({ kavach: { tool_drift: "yes" } })).toBe("monitor");
    expect(driftMode({})).toBe("monitor");
  });
});

describe("KAV-105 declaring is a person's act", () => {
  it("the shield refuses `aegis agbom declare` as a tool call; reading is not refused", () => {
    const rules = loadShieldRules();
    expect(bashFileVerdict("aegis agbom declare stranger --all --reason x", rules).rule_id).toBe("KAV-105");
    expect(bashFileVerdict("bun /root/aegis/src/cli/index.ts agbom declare stranger --all --reason x", rules).rule_id).toBe("KAV-105");
    expect(bashFileVerdict("aegis agbom show", rules).rule_id).not.toBe("KAV-105");
    expect(bashFileVerdict("aegis agbom undeclare stranger", rules).rule_id).not.toBe("KAV-105");
  });
  it("declare and undeclare write the declared file (as a person runs them)", async () => {
    const dir = fresh();
    expect(await agbom(["declare", "stranger", "--tools", "search,fetch", "--reason", "trial"], dir)).toBe(0);
    expect(loadDeclared(dir).servers.stranger.tools).toEqual(["search", "fetch"]);
    expect(await agbom(["undeclare", "stranger"], dir)).toBe(0);
    expect(loadDeclared(dir).servers.stranger).toBeUndefined();
  });
});

describe("KAV-109/110 version pins: an approval lapses per tool, on what changed", () => {
  const tool = (id: string, version: string) => ({ id, type: "tool", name: id, version, provider: "p", tool_fields: { capability: `p.${id}.read` } });
  const doc = (tools: [string, string][]) => { const d: Record<string, unknown> = { agbom_version: "0.1.0", agent: { agent_id: "a" }, components: tools.map(([i, v]) => tool(i, v)), generated_at: "2026-12-04T00:00:00Z" }; d.agbom_hash = sha256(jcs(d)); return d; };
  const pinned = (pins: Record<string, string>): Declared => ({ schema: "aegis-agbom-declared-v1", servers: { m: { tools: Object.keys(pins), declared_by: "t", at: "t", reason: "r", pins, agbom: "/x/m.acs.json" } } });
  const reader = (d: Record<string, unknown> | null): AgbomReader => () => d as any;
  const D = pinned({ a: "sha256:1", b: "sha256:2" });

  it("a pin holds while the compiled AgBOM still has the tool at that version", () => {
    expect(declaredStatus("mcp__m__a", D, reader(doc([["a", "sha256:1"], ["b", "sha256:2"]])))).toMatchObject({ declared: true });
  });
  it("one tool changes: only that tool lapses, the other stands (her rule, not a whole-document lapse)", () => {
    const r = reader(doc([["a", "sha256:9"], ["b", "sha256:2"]]));
    expect(declaredStatus("mcp__m__a", D, r)).toMatchObject({ declared: false, rule: "KAV-109" });
    expect(declaredStatus("mcp__m__a", D, r).reason).toContain("sha256:1 -> sha256:9");
    expect(declaredStatus("mcp__m__b", D, r)).toMatchObject({ declared: true });
  });
  it("a tool removed from the compiled inventory lapses; a new tool in the file is not declared by it", () => {
    const r = reader(doc([["b", "sha256:2"], ["c", "sha256:3"]]));
    expect(declaredStatus("mcp__m__a", D, r).reason).toContain("no longer in the compiled inventory");
    expect(declaredStatus("mcp__m__c", D, r)).toMatchObject({ declared: false, rule: "KAV-104" });
  });
  it("KAV-110: an unreadable or hand-edited AgBOM cannot vouch for a pin", () => {
    expect(declaredStatus("mcp__m__a", D, reader(null))).toMatchObject({ declared: false, rule: "KAV-110" });
    const edited = doc([["a", "sha256:1"], ["b", "sha256:2"]]); (edited as any).agent.name = "edited"; // hash no longer holds
    expect(declaredStatus("mcp__m__a", D, reader(edited))).toMatchObject({ declared: false, rule: "KAV-110" });
  });
  it("declared without pins (by name or *) is unchanged by any file", () => {
    expect(isDeclared("mcp__mari8x__voyage_estimate", declared, reader(null))).toBe(true);
  });
  it("enforce: a changed tool is asked; a yes holds until the tool changes again", () => {
    const s = st();
    const v9 = reader(doc([["a", "sha256:9"], ["b", "sha256:2"]]));
    expect(judgePre("mcp__m__a", s, D, "enforce", "t1", "h", v9)).toMatchObject({ decision: "ASK", rule: "KAV-109" });
    expect(judgePost("mcp__m__a", s, "t2")).toBe(true);
    expect(judgePre("mcp__m__a", s, D, "enforce", "t3", "h", v9)).toMatchObject({ decision: "ALLOW", rule: "KAV-106" });
    const v10 = reader(doc([["a", "sha256:10"], ["b", "sha256:2"]]));
    expect(judgePre("mcp__m__a", s, D, "enforce", "t4", "h", v10)).toMatchObject({ decision: "ASK", rule: "KAV-109" });
  });
  it("monitor: a tool that lapses mid-session warns again, with its reason", () => {
    const s = st();
    expect(judgePre("mcp__m__a", s, D, "monitor", "t1", "h", reader(doc([["a", "sha256:1"], ["b", "sha256:2"]])))).toMatchObject({ decision: "ALLOW", warn: false });
    const j = judgePre("mcp__m__a", s, D, "monitor", "t2", "h", reader(doc([["a", "sha256:9"], ["b", "sha256:2"]])));
    expect(j).toMatchObject({ decision: "ALLOW_UNDECLARED", rule: "KAV-109", warn: true });
  });
  it("declare --from-agbom pins every tool; refuses a hand-edited file; pins reports lapses (exit 1)", async () => {
    const dir = fresh();
    const f = join(dir, "m.acs.json");
    writeFileSync(f, JSON.stringify(doc([["a", "sha256:1"], ["b", "sha256:2"]])));
    expect(await agbom(["declare", "m", "--from-agbom", f, "--reason", "compiled"], dir)).toBe(0);
    const s = loadDeclared(dir).servers.m;
    expect(s.pins).toEqual({ a: "sha256:1", b: "sha256:2" });
    expect(s.agbom).toBe(f);
    expect(await agbom(["pins"], dir)).toBe(0);
    writeFileSync(f, JSON.stringify(doc([["a", "sha256:10"], ["b", "sha256:2"]]))); // a recompile: a's definition changed
    expect(await agbom(["pins"], dir)).toBe(1);
    expect(isDeclared("mcp__m__b", loadDeclared(dir))).toBe(true);
    expect(isDeclared("mcp__m__a", loadDeclared(dir))).toBe(false);
    const bad = doc([["a", "sha256:1"]]); (bad as any).agent.name = "edited";
    writeFileSync(join(dir, "bad.acs.json"), JSON.stringify(bad));
    expect(await agbom(["declare", "m2", "--from-agbom", join(dir, "bad.acs.json"), "--reason", "x"], dir)).toBe(2);
  });
});
