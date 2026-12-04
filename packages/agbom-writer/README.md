# @xshieldai/agbom-writer

Write and check [OWASP Agent Control Standard](https://github.com/GenAI-Security-Project/agent-control-standard) (ACS) AgBOM v0.1.0 documents. An AgBOM (Agent Bill of Materials) lists what an agent is built from and can reach: models, MCP servers, tools, peers, knowledge sources.

MIT. No dependencies (uses `node:crypto`). Node 18 or later.

```js
import { snapshot, hashHolds, diff, changePayload, jcs } from "@xshieldai/agbom-writer";

const before = snapshot({
  agent: { agent_id: "my-agent", name: "My agent", version: "1.0.0" },
  components: [{ id: "lookup", type: "tool", name: "lookup", version: "1", provider: "me",
                 tool_fields: { capability: "me.lookup.read" } }],
});
hashHolds(before);                       // true; any edit to the document makes it false

const after = snapshot({ agent: before.agent, components: [...before.components, /* a new tool */] });
diff(before, after);                     // { added: [...], removed: [...], changed: [...] }
changePayload(before, after, { reason: "component_added" });
// { hook: "agbom/changed", payload: { diff: { added: [...] }, reason: "component_added" } }
```

## What it does

| Function | What it gives |
|---|---|
| `jcs(value)` | RFC 8785 canonical JSON. Tested byte-exact against the RFC's own example. Refuses NaN, Infinity, bigints and lone surrogates. |
| `agbomHash(doc)`, `withHash(doc)`, `hashHolds(doc)` | The ACS rule: `agbom_hash` = lowercase-hex SHA-256 of the JCS form of the document without `agbom_hash`. |
| `snapshot({ agent, components, generatedAt })` | A hashed `agbom_version: "0.1.0"` document. Refuses duplicate component ids. |
| `diff(a, b)` | Component ids added, removed and changed. |
| `changePayload(before, after, { reason })` | The hook payload ACS defines: `agbom/snapshot` (`{ agbom }`) for the first document, `agbom/changed` (`{ diff, reason }`) after that, `null` when nothing changed. |

## What it does not do

- It does not validate a document against the ACS schema. Use the schema files from the ACS repository with a JSON Schema validator. The test suite's outputs were checked that way (document, snapshot and changed payloads: 0 errors against ACS v0.1.0).
- It does not decide what is allowed. An AgBOM says what is present; a policy says what may run.
- A hash that holds proves the document was not changed after hashing. It does not prove the document is true.

Part of the [aegis](https://github.com/rocketlang/aegis) family.
