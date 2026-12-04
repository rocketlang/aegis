#!/usr/bin/env bun
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Capt. Anil Sharma (rocketlang). All rights reserved.
// See LICENSE for details.
// AEGIS CLI — aegis status | kill | pause | resume [agent-id] | budget | check-budget | check-spawn | check-destructive | check-shield | register | close | quarantine | valve | init | bg

const command = Bun.argv[2] || "status";
const args = Bun.argv.slice(3);

// Every exit 2 from these gates is recorded in the refusal ledger (core/refusal-ledger.ts).
// anumati and tripwire keep their own ledgers and are not listed. If the ledger cannot
// load, the gate runs exactly as before — recording must never be able to switch a gate off.
const RECORDED_GATES = ["check-budget", "check-spawn", "check-destructive", "check-shield", "check-chitta"];

async function main() {
  if (RECORDED_GATES.includes(command)) {
    try {
      (await import("../core/refusal-ledger")).armRefusalLedger("aegis-" + command.slice("check-".length));
    } catch { /* unrecorded, not unguarded */ }
  }
  switch (command) {
    case "status":
      return (await import("./commands/status")).default(args);
    case "kill":
      return (await import("./commands/kill")).default(args);
    case "pause":
      return (await import("./commands/pause")).default(args, "pause");
    case "resume":
      // If an agent-id arg is given → show resume manifest (V2-050)
      // If no args → SIGCONT all paused processes
      if (args.length > 0 && !args[0].startsWith("--")) {
        return (await import("./commands/resume")).default(args);
      }
      return (await import("./commands/pause")).default(args, "resume");
    case "budget":
      return (await import("./commands/budget")).default(args);
    case "check-budget":
      return (await import("./commands/check-budget")).default(args);
    case "check-spawn":
      return (await import("./commands/check-spawn")).default(args);
    case "check-destructive":
      return (await import("./commands/check-destructive")).default(args);
    case "check-shield":
      return (await import("./commands/check-shield")).default(args);
    case "check-chitta":
      return (await import("./commands/check-chitta")).default(args);
    case "check-anumati":
      return (await import("./commands/check-anumati")).default(args);
    case "approve-destructive":
      return (await import("./commands/approve-destructive")).default(args);
    case "bulkhead":
      return (await import("../bulkhead/cli")).main(args);
    case "ledger-verify":
      return (await import("./commands/ledger-verify")).default(args);
    case "ledger-pin":
      return (await import("./commands/ledger-pin")).default(args);
    case "rules":
      return (await import("./commands/rules")).default(args);
    case "ledger-anchor":
      return (await import("./commands/ledger-anchor")).default(args);
    case "witness":
      return (await import("./commands/witness")).default(args);
    case "attest":
      return (await import("./commands/attest")).default(args);
    case "approver-daemon":
      return (await import("./commands/approver-daemon")).default(args);
    case "anumati":
      return (await import("./commands/anumati")).default(args);
    case "mandate":
      return (await import("./commands/mandate")).default(args);
    case "flow-close":
      return (await import("./commands/flow-close")).default();
    case "flow-start":
      return (await import("./commands/flow-start")).default();
    case "flow-receipts":
      return (await import("./commands/flow-receipts")).default(args);
    case "pramana":
      return (await import("./commands/pramana")).default(args);
    case "attest":
      return (await import("./commands/attest")).default(args);
    case "register":
      return (await import("./commands/register")).default(args);
    case "close":
      return (await import("./commands/close")).default(args);
    case "quarantine":
      return (await import("./commands/quarantine")).default(args);
    case "valve":
      return (await import("./commands/valve")).default(args);
    case "cost":
      return (await import("./commands/cost")).default(args);
    case "init":
      return await (await import("./commands/init")).default(args);
    case "statusline":
      return (await import("./commands/statusline")).default(args);
    case "bg":
      return (await import("./commands/bg")).default(args);
    case "redteam":
      return (await import("./commands/redteam")).default(args);
    case "anumati-review":
      return (await import("./commands/anumati-review")).default(args);
    case "check-tripwire":
      return (await import("./commands/check-tripwire")).default(args);
    case "tripwire-canary":
      return (await import("./commands/tripwire-canary")).default(args);
    case "tripwire-reconcile":
      return (await import("./commands/tripwire-reconcile")).default(args);
    case "tripwire-stage":
      return (await import("./commands/tripwire-stage")).default(args);
    case "tripwire-manifest":
      return (await import("./commands/tripwire-manifest")).default(args);
    case "tripwire-clear":
      return (await import("./commands/tripwire-clear")).default(args);
    case "tripwire-mode":
      return (await import("./commands/tripwire-mode")).default(args);
    case "publish-mandate":
      return (await import("./commands/publish-mandate")).default(args);
    case "repeat-back":
      return (await import("./commands/repeat-back")).default(args);
    case "outward-mandate":
      return (await import("./commands/outward-mandate")).default(args);
    case "outward-send":
      return (await import("./commands/outward-send")).default(args);
    case "gate-serve":
      return (await import("./commands/gate-serve")).default(args);
    case "outward-decline":
      return (await import("./commands/outward-decline")).default(args);
    case "outward-record":
      return (await import("./commands/outward-record")).default(args);
    case "touched":
      return (await import("./commands/touched")).default(args);
    case "skill-reach":
      return (await import("./commands/skill-reach")).default(args);
    case "check-tool-drift":
      return process.exit(await (await import("./commands/check-tool-drift")).default(args));
    case "agbom":
      return process.exit(await (await import("./commands/agbom")).default(args));
    case "ci-audit":
      return (await import("./commands/ci-audit")).default(args);
    case "rehearse-chain":
      return (await import("./commands/rehearse-chain")).default(args);
    case "quarterly-report":
      return (await import("./commands/quarterly-report")).default(args);
    case "help":
    case "--help":
    case "-h":
      printHelp();
      break;
    default:
      console.error(`Unknown command: ${command}`);
      printHelp();
      process.exit(1);
  }
}

function printHelp() {
  console.log(`
AEGIS — The kill-switch between your AI agents and your credit card

Usage: aegis <command> [options]

Commands:
  status          Show current spend, budget, active sessions
  kill            Kill all claude/agent processes (SIGKILL)
  kill --stop     Pause all processes (SIGSTOP, resumable)
  kill --session  Kill specific session
  pause               Pause all agent processes (SIGSTOP)
  resume              Resume paused processes (SIGCONT)
  resume <agent-id>   Show resume manifest for a force-closed agent (V2-050)
  budget show     Show budget limits
  budget set      Set budget (e.g. aegis budget set daily 50)
  check-budget    Hook: check budget before tool use (exit 0=ok, 2=block)
  check-spawn         Hook: check spawn limit before Agent tool (exit 0=ok, 2=block)
  check-destructive   Hook: block destructive Bash commands (DROP/DELETE/TRUNCATE/rm-rf)
  check-shield        Hook: LakshmanRekha injection/exfil/credential detection on Bash/Read/Write/Edit
  approve-destructive [code]  A PERSON approves one refused destructive command, once (no code: list)
  ledger-pin --from <key>     AS ROOT: pin the ledger authority's public key for every gate on this box
  skill-reach [--since 48h]   Observe: each skill's tool calls against its SKILL.needs.json (exit 1 = OUTSIDE)
  check-tool-drift            Hook (Pre+PostToolUse, matcher mcp__.*): tool inventory drift, KAV-103..108; kavach.tool_drift off|monitor|enforce
  agbom show|events|declared  The session's tool inventory (ACS AgBOM v0.1.0), its chained events, the declared inventory
  agbom declare <server> ...  A PERSON declares an MCP server's tools (refused as a tool call, KAV-105)
  rules status                Compare the installed destructive rules with this package's (exit 1 = differs)
  rules update [--dry]        A PERSON brings the installed rules up to this package's; their own are kept
  check-anumati       Hook: permissive layer — may the PLANT obey, in its current state? (exit 0=ok, 2=refuse)
  anumati [n]             Show last n refusals the permissive layer made (or would have, in shadow)
  anumati mode [m]        Show or set mode: shadow (report only) | enforce (refusals bite)
  anumati try <tool> <x>  Evaluate one action against plant state without running it
  pramana file <path>     Assurance: confirm a write by re-reading the bytes off disk
  pramana port <port>     Assurance: confirm a service by opening a fresh socket, not its exit code
  pramana commit <dir>    Assurance: confirm a commit from a fresh git process, not its stdout
  attest reference        What a launch with these declarations SHOULD measure (publish with a release)
  attest verify --launch <id>  Compare a launch against the reference; drift is named by component
  attest host             On what basis THIS host is believed honest (assumed|measured-boot|tpm-quote)
  register        Check In: create policy file, register agent in state machine
  close           Check Out: mark agent COMPLETED, write final manifest
  quarantine list         List all QUARANTINED/ORPHAN agents with violation summary
  quarantine release <id> Human-in-the-loop release from quarantine (requires --reason)
  valve list              List all gate valve records
  valve status <id>       Show valve state, perm_mask, class_mask for an agent
  valve throttle <id>     Narrow: OPEN → THROTTLED (clears SPAWN_AGENTS)
  valve crack <id>        Narrow: → CRACKED (also clears EXEC_BASH)
  valve close <id>        Narrow: → CLOSED (perm_mask = 0, soft stop)
  valve lock <id>         Narrow: → LOCKED (perm_mask = 0 + quarantine flag)
  valve open <id>         Restore THROTTLED/CRACKED → OPEN (human only)
  init            Initialize ~/.aegis/ config and database
  statusline      Single-line status for Claude Code statusLine hook
  bg list         List background agents spawned this session
  bg ack          Acknowledge all — remove Stop hook guard for this session

Dashboard:  bun run /root/aegis/src/dashboard/server.ts
Monitor:    bun run /root/aegis/src/monitor/index.ts
`);
}

main().catch((err) => {
  console.error("AEGIS error:", err.message);
  process.exit(1);
});
