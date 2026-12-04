// SPDX-License-Identifier: MIT
import { test } from "node:test";
import assert from "node:assert/strict";
import { jcs, sha256, agbomHash, withHash, hashHolds, snapshot, diff, changePayload } from "../src/index.mjs";

test("RFC 8785 section 3.2.2 example: byte-exact", () => {
  const input = JSON.parse('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}');
  assert.equal(jcs(input), '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}');
});

test("JCS: key order by UTF-16 code units, -0 is 0, refusals", () => {
  assert.equal(jcs({ "€": 1, "\r": 2, "😀": 3, "1": 4, a: 5 }), '{"\\r":2,"1":4,"a":5,"€":1,"😀":3}');
  assert.equal(jcs(-0), "0");
  assert.equal(jcs({ a: undefined, b: [undefined] }), '{"b":[null]}');
  for (const bad of [NaN, Infinity, 1n, () => 1, Symbol("s"), "\ud800x"]) assert.throws(() => jcs(bad), TypeError);
});

const agent = { agent_id: "demo", name: "Demo" };
const tool = (id, cap = `demo.${id}.read`) => ({ id, type: "tool", name: id, version: "1", provider: "demo", tool_fields: { capability: cap } });

test("snapshot: version, second-precision time, hash holds; a one-byte edit breaks it", () => {
  const d = snapshot({ agent, components: [tool("a")], generatedAt: "2026-12-04T12:00:00.123Z" });
  assert.equal(d.agbom_version, "0.1.0");
  assert.equal(d.generated_at, "2026-12-04T12:00:00Z");
  assert.match(d.agbom_hash, /^[0-9a-f]{64}$/);
  assert.ok(hashHolds(d));
  assert.equal(withHash(d).agbom_hash, d.agbom_hash);
  assert.equal(agbomHash(d), sha256(jcs({ agbom_version: d.agbom_version, agent, components: d.components, generated_at: d.generated_at })));
  const edited = structuredClone(d);
  edited.components[0].tool_fields.capability = "demo.a.write";
  assert.equal(hashHolds(edited), false);
  assert.throws(() => snapshot({ agent, components: [tool("a"), tool("a")] }), /used twice/);
  assert.throws(() => snapshot({ agent: {}, components: [] }), /agent_id/);
});

test("diff and the ACS change payloads", () => {
  const t0 = "2026-12-04T12:00:00Z";
  const d1 = snapshot({ agent, components: [tool("a"), tool("b")], generatedAt: t0 });
  const d2 = snapshot({ agent, components: [tool("a", "demo.a.write"), tool("c")], generatedAt: t0 });
  assert.deepEqual(diff(d1, d2), { added: ["c"], removed: ["b"], changed: ["a"] });
  assert.deepEqual(changePayload(null, d1), { hook: "agbom/snapshot", payload: { agbom: d1 } });
  const ch = changePayload(d1, d2, { reason: "component_upgraded" });
  assert.equal(ch.hook, "agbom/changed");
  assert.deepEqual(ch.payload.diff.removed, [{ id: "b", type: "tool" }]);
  assert.equal(ch.payload.diff.changed[0].before.tool_fields.capability, "demo.a.read");
  assert.equal(ch.payload.diff.added[0].id, "c");
  assert.equal(changePayload(d1, d1), null);
  assert.deepEqual(Object.keys(changePayload(d1, snapshot({ agent, components: [tool("a")], generatedAt: t0 })).payload.diff), ["removed"]);
  assert.throws(() => changePayload(d1, d2, { reason: "because" }), /not an ACS/);
});
