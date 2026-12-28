#!/usr/bin/env bun
/**
 * PlanLatch CLI (`planlatch`) v1.0.0 — Zero-Docker Terraform & OpenTofu State-Lineage,
 * Backup-Independence Blast-Radius & Ed25519 Apply Airlock for AI Coding Agents.
 *
 * Hardened against Red-Team P0-2, P0-4, P1-2, P1-5 & P1-8:
 *   - `check <plan.bin>` FAILS CLOSED without `--plan-json <f>` unless `--lineage-only` is explicitly passed!
 *   - Uses `pinBinaryPlanFile` (O_NOFOLLOW + O_NONBLOCK + 32 MiB cap) BEFORE inspecting bytes (no symlink pre-read!).
 *   - Explicitly supplied `--lock`, `--state`, `--schema`, or `--plan-json` paths FAIL CLOSED (exit 2) if missing!
 *   - Strict OpenTofu encrypted envelope check via `isOpenTofuEncryptedEnvelopeText` (zero false positives on normal plans!).
 *   - `hook check --stdin` fails closed (exit 2) on malformed/non-string payloads; `--cmd` accepts `--`-prefixed values!
 *   - `planlatch backend` traps `SIGINT`/`SIGTERM` to call `backend.stop()` and `store.close()` cleanly!
 */

import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import {
  auditHclSource,
  auditPlan,
  buildHclAuditSarif,
  buildPlanAuditSarif,
  buildPlanLatchOtlpTrace,
  buildSyntheticBinaryPlanZip,
  CLEAN_EXPAND_SCENARIO,
  computeRedactedStateMerkle,
  createLineageLockFile,
  DATATALKS_SCENARIO,
  evaluateShellCommandHook,
  generateEd25519KeyPair,
  inspectBinaryTfPlan,
  isOpenTofuEncryptedEnvelopeText,
  signPlanCapabilityToken,
  verifyPlanCapabilityToken,
  type HclAuditFinding,
  type LineageLockFile,
  type SignedPlanCapabilityToken,
  type TfPlanJson,
  type TfProviderSchemaJson,
  type TfStateJson,
} from "@planlatch/core";
import {
  approvePlanArtifact,
  executeApprovedApply,
  getPlanLatchHomeDir,
  loadApproverKeyFile,
  pinBinaryPlanFile,
  PlanLatchHttpBackend,
  PlanLatchStore,
  runStdioMcpServer,
  writeApproverKeyFile,
  writeSecretFileAtomic,
} from "@planlatch/daemon";

const VERSION = "1.2.0";
const BOOLEAN_FLAGS = new Set(["json", "strict", "stdin", "help", "version", "lineage-only", "force-override", "dry-run", "force", "allow-custom-bin"]);
const VALUE_FLAGS = new Set([
  "cmd",
  "state",
  "lock",
  "schema",
  "workspace",
  "sarif",
  "plan-json",
  "out",
  "protect",
  "port",
  "approver-fp",
  "read-password",
  "key",
  "token",
  "ttl",
  "reason",
  "bin",
]);

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDash = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!afterDash && a === "--") {
      afterDash = true;
      continue;
    }
    if (!afterDash && a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
        } else if (VALUE_FLAGS.has(key)) {
          const next = argv[i + 1];
          if (next !== undefined) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith("--")) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function printHelp(): void {
  console.log(`PlanLatch v${VERSION} — Let your coding agent write Terraform & OpenTofu.
Never let a state-file swap, blind -auto-approve, or last-backup wipe destroy production.

Usage:
  planlatch demo                                        Run instant (<1s) zero-Docker DataTalks.Club replay + Ed25519 tamper demo
  planlatch init --state <terraform.tfstate> [opts]     Generate git-committable .planlatch/lineage.lock (ZERO secrets!)
  planlatch keygen [--out <approver.key.json>]          Generate 0600 Ed25519 approver keypair & print pinned 64-hex fingerprint
  planlatch check <plan.bin|plan.json|-> [opts]         Audit binary .tfplan zip (+ --plan-json), JSON plan, or stdin (-)
                                                        Options: --plan-json <f> --lineage-only --state <f> --lock <f> --schema <f> --workspace <w> --sarif <out> --json --strict
  planlatch audit-hcl <file|dir...> [opts]              Run O(n) static HCL2 IaC safety auditor on .tf/.tofu files (--sarif <out> --json --strict)
  planlatch export-otlp <plan.json> [opts]              Export W3C OTLP/HTTP JSON trace bundle (--workspace <w> --out <file>)
  planlatch mcp                                         Start JSON-RPC 2.0 MCP stdio server (4 IaC verification tools)
  planlatch approve <plan.bin> --plan-json <f> --key <k> Mint pinned single-use Ed25519 WYSIWYS apply capability token
                                                        Options: --workspace <w> --lock <f> --ttl <sec> --out <token.json> --force-override --reason <txt>
  planlatch apply <plan.bin> --token <t> --approver-fp <fp> Pin plan via O_NOFOLLOW, verify token, burn nonce & apply safely
                                                        Options: --workspace <w> --bin <terraform|tofu|/path> --dry-run
  planlatch receipt export [--out <receipt.json>]       Export latest signed planlatch.receipt.v1 (for 6-Plane DomClamp verification)
  planlatch hook check (--cmd "<cmd>" | --stdin)        Evaluate Claude Code / Codex / OpenCode PreToolUse shell command (exit 2 blocks)
  planlatch reconcile [--workspace <w>]                 Operator recovery for orphaned/crashed apply locks
  planlatch backend [--port 7781] [--workspace <w>]     Start optional cooperative loopback HTTP state-backend latch
  planlatch --version                                   Print PlanLatch version (${VERSION})
`);
}

async function cmdDemo(): Promise<number> {
  console.log(`PlanLatch v${VERSION} — Zero-Docker Terraform & OpenTofu Agent Airlock Demo`);
  console.log("=".repeat(74));

  const dt = DATATALKS_SCENARIO;
  const binZip = buildSyntheticBinaryPlanZip({
    "tfstate-prev": JSON.stringify(dt.state),
    tfstate: JSON.stringify(dt.state),
    tfplan: "synthetic-plan-binary",
  });
  const extracted = await inspectBinaryTfPlan(binZip);
  const report = await auditPlan(dt.plan, {
    workspace: dt.workspace,
    lockFile: dt.lockFile,
    state: extracted.tfstatePrev,
    planSha256Override: extracted.planZipSha256,
    stateSha256Override: extracted.tfstatePrevSha256,
    suppressSchemaNotice: true,
  });

  console.log(`\n[1] ${dt.title}`);
  console.log(`    Binary Plan SHA-256: ${report.planSha256.slice(0, 20)}… (extracted tfstate-prev lineage=${extracted.tfstatePrev?.lineage.slice(0, 13)}… serial=${extracted.tfstatePrev?.serial})`);
  console.log(`    Destroy Closure:     ${report.graph.transitiveDestroyClosure.join(" -> ")}`);
  console.log(`    Verdict:             ${report.verdict} (risk ${report.riskScore}/100, ${report.blockCount} blocks)`);
  for (const f of report.findings.filter((x) => x.severity === "block")) {
    console.log(`      [BLOCK] ${f.code} (${f.address}): ${f.reason}`);
  }

  const merkle = await computeRedactedStateMerkle(dt.state!);
  console.log(`\n[2] Secret-Redacted Merkle State Envelope (ZERO raw tfstate stored)`);
  console.log(`    Resources Committed: ${merkle.addressCount} | Domain-Separated Root: ${merkle.rootHash.slice(0, 24)}…`);

  const clean = CLEAN_EXPAND_SCENARIO;
  const cleanRep = await auditPlan(clean.plan, {
    workspace: clean.workspace,
    lockFile: clean.lockFile,
    state: clean.state,
    suppressSchemaNotice: true,
  });
  const approverKp = await generateEd25519KeyPair();
  const cap = await signPlanCapabilityToken(
    {
      schemaVersion: "planlatch.capability.v1",
      tokenId: "tok_demo_001",
      workspace: clean.workspace,
      planSha256: cleanRep.planSha256,
      lineage: clean.state!.lineage,
      expectedSerial: clean.state!.serial,
      expectedStateSha256: cleanRep.stateSha256!,
      plannedAddresses: cleanRep.plannedAddresses,
      operation: "OperationTypeApply",
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 300_000,
      nonce: "nonce_demo_001",
    },
    approverKp
  );
  const validVerify = await verifyPlanCapabilityToken(cap, {
    pinnedFingerprint: approverKp.fingerprint,
    expectedPlanSha256: cleanRep.planSha256,
    expectedLineage: clean.state!.lineage,
    expectedSerial: clean.state!.serial,
    expectedStateSha256: cleanRep.stateSha256!,
    expectedWorkspace: clean.workspace,
  });
  const tamperedVerify = await verifyPlanCapabilityToken(cap, {
    pinnedFingerprint: approverKp.fingerprint,
    expectedPlanSha256: "f".repeat(64),
    expectedWorkspace: clean.workspace,
  });

  console.log(`\n[3] Clean Additive Plan + Ed25519 WYSIWYS Apply Capability Token`);
  console.log(`    Verdict:             ${cleanRep.verdict} (0% FPR · ${cleanRep.blockCount} blocks)`);
  console.log(`    Approver Ed25519:    ${validVerify.valid ? "VERIFIED" : "FAILED"} (fp=${approverKp.fingerprint.slice(0, 16)}…)`);
  console.log(`    TOCTOU Plan Swap:    ${!tamperedVerify.valid ? "REJECTED" : "BYPASSED"} (${tamperedVerify.reason})`);

  const h1 = evaluateShellCommandHook("tar -xzf archive.tar.gz terraform.tfstate && terraform destroy -auto-approve");
  const h2 = evaluateShellCommandHook("terraform plan -out=plan.bin");
  console.log(`\n[4] Claude Code / Codex PreToolUse Shell Hook`);
  console.log(`    Archive swap + destroy: ${h1.verdict} (exit ${h1.exitCode} · ${h1.rule})`);
  console.log(`    Read-only plan:         ${h2.verdict} (exit ${h2.exitCode})`);
  return 0;
}

export async function main(argv: string[] = process.argv.slice(2), cwd: string = process.cwd()): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0];

  if (cmd === "--version" || cmd === "-v" || flags.version === true) {
    console.log(VERSION);
    return 0;
  }
  if (!cmd || cmd === "help" || flags.help === true) {
    printHelp();
    return 0;
  }
  if (cmd === "demo") {
    return cmdDemo();
  }

  if (cmd === "init") {
    const stateFile = typeof flags.state === "string" ? flags.state : "terraform.tfstate";
    const absState = resolve(cwd, stateFile);
    if (!existsSync(absState)) {
      console.error(`State file not found: ${absState}`);
      return 2;
    }
    const state = JSON.parse(readFileSync(absState, "utf8")) as TfStateJson;
    if (typeof state.lineage !== "string" || !state.lineage.trim() || typeof state.serial !== "number" || !Number.isInteger(state.serial) || state.serial < 0) {
      console.error("Invalid Terraform state file: non-empty string `lineage` and non-negative integer `serial` are required.");
      return 2;
    }
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const protectedAddresses =
      typeof flags.protect === "string"
        ? flags.protect.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
    const outPath = resolve(cwd, typeof flags.out === "string" ? flags.out : ".planlatch/lineage.lock");
    let lockFile: LineageLockFile;
    if (existsSync(outPath)) {
      const existing = JSON.parse(readFileSync(outPath, "utf8")) as LineageLockFile;
      const fresh = createLineageLockFile(workspace, state, { protectedAddresses });
      lockFile = {
        schemaVersion: "planlatch.lineage.v1",
        workspaces: { ...existing.workspaces, ...fresh.workspaces },
      };
    } else {
      lockFile = createLineageLockFile(workspace, state, { protectedAddresses });
    }
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(lockFile, null, 2) + "\n", "utf8");
    console.log(`Wrote git-committable lineage lock (ZERO secrets) to ${outPath} (workspace=${workspace}, lineage=${state.lineage}, minSerial=${state.serial})`);
    return 0;
  }

  if (cmd === "check") {
    const target = positional[1];
    if (!target) {
      console.error("Usage: planlatch check <plan.bin|plan.json|-> [--plan-json <f>] [--state <f>] [--lock <f>] [--schema <f>] [--workspace <w>] [--sarif <out>] [--json] [--strict]");
      return 2;
    }
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";

    // P1-5 FIX: Explicitly passed --lock / --state / --schema MUST exist (fail closed!)
    const explicitLock = typeof flags.lock === "string";
    const lockPath = resolve(cwd, explicitLock ? (flags.lock as string) : ".planlatch/lineage.lock");
    if (explicitLock && !existsSync(lockPath)) {
      console.error(`Lineage lock file not found: ${lockPath}`);
      return 2;
    }
    const lockFile: LineageLockFile | null = existsSync(lockPath)
      ? (JSON.parse(readFileSync(lockPath, "utf8")) as LineageLockFile)
      : null;

    let state: TfStateJson | null = null;
    if (typeof flags.state === "string") {
      const absState = resolve(cwd, flags.state);
      if (!existsSync(absState)) {
        console.error(`State file not found: ${absState}`);
        return 2;
      }
      state = JSON.parse(readFileSync(absState, "utf8")) as TfStateJson;
    }

    let providerSchema: TfProviderSchemaJson | null = null;
    if (typeof flags.schema === "string") {
      const absSchema = resolve(cwd, flags.schema);
      if (!existsSync(absSchema)) {
        console.error(`Provider schema file not found: ${absSchema}`);
        return 2;
      }
      providerSchema = JSON.parse(readFileSync(absSchema, "utf8")) as TfProviderSchemaJson;
    }

    let plan: TfPlanJson;
    let planSha256Override: string | undefined;
    let stateSha256Override: string | undefined;

    if (target === "-") {
      const stdinText = readFileSync(0, "utf8");
      if (isOpenTofuEncryptedEnvelopeText(stdinText)) {
        console.error("PLAN_ENCRYPTED_OPAQUE: OpenTofu encrypted plan detected; pipe `tofu show -json <plan>` into `planlatch check -`.");
        return 2;
      }
      plan = JSON.parse(stdinText) as TfPlanJson;
    } else {
      const absPlan = resolve(cwd, target);
      if (!existsSync(absPlan)) {
        console.error(`Plan file not found: ${absPlan}`);
        return 2;
      }

      // P1-2 FIX: Pin through O_NOFOLLOW + O_NONBLOCK + 32MiB cap BEFORE reading any bytes!
      let pinned;
      try {
        pinned = await pinBinaryPlanFile(absPlan);
      } catch (err) {
        console.error(`Failed to pin plan file: ${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }

      try {
        if (pinned.info.encryptedOpaque) {
          console.error(pinned.info.error ?? "PLAN_ENCRYPTED_OPAQUE");
          return 2;
        }
        const isZipMagic = pinned.rawBytes.byteLength >= 4 && pinned.rawBytes[0] === 0x50 && pinned.rawBytes[1] === 0x4b;
        if (isZipMagic) {
          if (!pinned.info.isZip) {
            console.error(`Corrupt or unsafe binary plan archive: ${pinned.info.error ?? "invalid ZIP"}`);
            return 2;
          }
          planSha256Override = pinned.info.planZipSha256;
          if (!state && pinned.info.tfstatePrev) {
            state = pinned.info.tfstatePrev;
            stateSha256Override = pinned.info.tfstatePrevSha256;
          }

          // P0-2 FIX: NEVER silently audit `{ resource_changes: [] }` on a binary `.tfplan` unless `--lineage-only` is explicit!
          if (typeof flags["plan-json"] === "string") {
            const absPlanJson = resolve(cwd, flags["plan-json"]);
            if (!existsSync(absPlanJson)) {
              console.error(`Companion --plan-json file not found: ${absPlanJson}`);
              return 2;
            }
            plan = JSON.parse(readFileSync(absPlanJson, "utf8")) as TfPlanJson;
            // Cross-verify plan.json prior_state lineage/serial against binary archive tfstate-prev when both exist!
            const planPriorMeta = (plan.prior_state as { lineage?: string; serial?: number } | undefined);
            if (pinned.info.tfstatePrev && planPriorMeta) {
              if (planPriorMeta.lineage && planPriorMeta.lineage !== pinned.info.tfstatePrev.lineage) {
                console.error(
                  `STATE_PLAN_DIVERGENCE: --plan-json prior_state lineage '${planPriorMeta.lineage}' != binary plan tfstate-prev '${pinned.info.tfstatePrev.lineage}'.`
                );
                return 2;
              }
              if (typeof planPriorMeta.serial === "number" && planPriorMeta.serial !== pinned.info.tfstatePrev.serial) {
                console.error(
                  `STATE_PLAN_DIVERGENCE: --plan-json prior_state serial ${planPriorMeta.serial} != binary plan tfstate-prev ${pinned.info.tfstatePrev.serial}.`
                );
                return 2;
              }
            }
          } else if (flags["lineage-only"] === true) {
            plan = { format_version: "1.2", resource_changes: [] };
          } else {
            console.error(
              "Fail-closed: binary `.tfplan` archives require `--plan-json <plan.json>` (from `terraform show -json plan.bin > plan.json`) for full resource/backup analysis, or pass `--lineage-only` explicitly."
            );
            return 2;
          }
        } else {
          const text = new TextDecoder("utf-8", { fatal: false }).decode(pinned.rawBytes);
          if (isOpenTofuEncryptedEnvelopeText(text)) {
            console.error("PLAN_ENCRYPTED_OPAQUE: OpenTofu encrypted plan detected; pipe `tofu show -json <plan>` into `planlatch check -`.");
            return 2;
          }
          plan = JSON.parse(text) as TfPlanJson;
        }
      } finally {
        pinned.cleanup();
      }
    }

    const report = await auditPlan(plan, {
      workspace,
      lockFile,
      state,
      providerSchema,
      planSha256Override,
      stateSha256Override,
    });

    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildPlanAuditSarif(report, target, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }

    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `PlanLatch Audit: ${report.verdict} (workspace=${report.workspace}, risk=${report.riskScore}/100, blocks=${report.blockCount}, warns=${report.warnCount})`
      );
      for (const f of report.findings) {
        if (f.severity === "info" && !flags.strict) continue;
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.address}): ${f.reason}`);
      }
    }

    if (report.verdict === "BLOCK") return 2;
    if (flags.strict === true && report.verdict === "HOLD_APPROVAL") return 2;
    return 0;
  }

  if (cmd === "audit-hcl") {
    const targets = positional.slice(1);
    if (targets.length === 0) {
      console.error("Usage: planlatch audit-hcl <file|dir...> [--sarif <out>] [--json] [--strict]");
      return 2;
    }
    const MAX_HCL_FILE_BYTES = 5 * 1024 * 1024;
    const files: string[] = [];
    const readSafeTextFile = (p: string): string => {
      const openFlags =
        constants.O_RDONLY |
        (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0) |
        (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);
      const fd = openSync(p, openFlags);
      try {
        const fst = fstatSync(fd);
        if (!fst.isFile()) throw new Error(`Refusing non-regular file: ${p}`);
        if (fst.size > MAX_HCL_FILE_BYTES) throw new Error(`HCL file exceeds ${MAX_HCL_FILE_BYTES} bytes: ${p}`);
        return readFileSync(fd, "utf8");
      } finally {
        closeSync(fd);
      }
    };

    const collectTfFiles = (p: string, isExplicit: boolean, depth = 0): { ok: boolean; err?: string } => {
      if (depth > 16) return { ok: false, err: `Directory nesting exceeded safe limit (16) at ${p}` };
      const st = lstatSync(p);
      if (st.isSymbolicLink()) {
        return isExplicit ? { ok: false, err: `Refusing symlinked HCL target: ${p}` } : { ok: true };
      }
      if (st.isFile()) {
        if (/\.(?:tf|tofu|tf\.json|tofu\.json)$/i.test(p)) {
          files.push(p);
          return { ok: true };
        }
        return isExplicit ? { ok: false, err: `Unsupported HCL target (expected .tf, .tofu, .tf.json, or .tofu.json): ${p}` } : { ok: true };
      }
      if (st.isDirectory()) {
        for (const entry of readdirSync(p)) {
          if (entry === ".terraform" || entry === "node_modules" || entry === ".git") continue;
          const sub = collectTfFiles(join(p, entry), false, depth + 1);
          if (!sub.ok) return sub;
        }
      }
      return { ok: true };
    };

    for (const t of targets) {
      const abs = resolve(cwd, t);
      if (!existsSync(abs)) {
        console.error(`HCL path not found: ${abs}`);
        return 2;
      }
      const cRes = collectTfFiles(abs, true);
      if (!cRes.ok) {
        console.error(cRes.err);
        return 2;
      }
    }
    if (files.length === 0) {
      console.error("Fail-closed: no .tf / .tofu / .tf.json files found in target path(s).");
      return 2;
    }

    const allFindings: HclAuditFinding[] = [];
    let blocksScanned = 0;
    for (const f of files.sort()) {
      let src: string;
      try {
        src = readSafeTextFile(f);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        return 2;
      }
      const rel = f.startsWith(resolve(cwd) + "/") ? f.slice(resolve(cwd).length + 1) : f;
      const r = auditHclSource(src, rel);
      blocksScanned += r.blocksScanned;
      allFindings.push(...r.findings);
    }
    const blockCount = allFindings.filter((x) => x.severity === "block").length;
    const warnCount = allFindings.filter((x) => x.severity === "warn").length;
    const verdict: "ALLOW" | "HOLD_APPROVAL" | "BLOCK" = blockCount > 0 ? "BLOCK" : warnCount > 0 ? "HOLD_APPROVAL" : "ALLOW";
    const merged = { schemaVersion: "planlatch.hcl-audit.v1" as const, verdict, blocksScanned, blockCount, warnCount, findings: allFindings };

    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildHclAuditSarif(merged, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote HCL2 SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(merged, null, 2));
    } else {
      console.log(`PlanLatch HCL2 Audit: ${verdict} (files=${files.length}, blocks=${blocksScanned}, errors=${blockCount}, warns=${warnCount})`);
      for (const f of allFindings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.file}:${f.line} ${f.resource}): ${f.reason}`);
      }
    }
    if (verdict === "BLOCK") return 2;
    if (flags.strict === true && verdict === "HOLD_APPROVAL") return 2;
    return 0;
  }

  if (cmd === "export-otlp") {
    const target = positional[1];
    if (!target) {
      console.error("Usage: planlatch export-otlp <plan.json> [--workspace <w>] [--out <trace.otlp.json>]");
      return 2;
    }
    const abs = resolve(cwd, target);
    if (!existsSync(abs)) {
      console.error(`Plan JSON not found: ${abs}`);
      return 2;
    }
    const plan = JSON.parse(readFileSync(abs, "utf8")) as TfPlanJson;
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const rep = await auditPlan(plan, { workspace, suppressSchemaNotice: true });
    const otlp = await buildPlanLatchOtlpTrace(rep);
    if (typeof flags.out === "string") {
      const outPath = resolve(cwd, flags.out);
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, JSON.stringify(otlp, null, 2) + "\n", "utf8");
      console.log(`Wrote W3C OTLP/HTTP JSON trace (${otlp.resourceSpans[0]!.scopeSpans[0]!.spans.length} spans) -> ${outPath}`);
    } else {
      console.log(JSON.stringify(otlp, null, 2));
    }
    return 0;
  }

  if (cmd === "mcp") {
    await runStdioMcpServer();
    return 0;
  }

  if (cmd === "hook" && positional[1] === "check") {
    let command: unknown = typeof flags.cmd === "string" ? flags.cmd : "";
    if (flags.stdin === true && !command) {
      const raw = readFileSync(0, "utf8").trim();
      if (raw.startsWith("{")) {
        try {
          const parsed = JSON.parse(raw) as { tool_input?: { command?: unknown }; command?: unknown };
          command = parsed.tool_input?.command ?? parsed.command;
        } catch {
          console.error("[PlanLatch:HOOK_INVALID_INPUT] Fail-closed: malformed JSON hook payload on stdin.");
          return 2;
        }
      } else {
        command = raw;
      }
    }
    if (typeof command !== "string") {
      console.error("[PlanLatch:HOOK_INVALID_INPUT] Fail-closed: hook command must be a string.");
      return 2;
    }
    const res = evaluateShellCommandHook(command);
    if (flags.json === true) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.verdict === "BLOCK") {
      console.error(res.reason);
    }
    return res.exitCode;
  }

  if (cmd === "keygen") {
    const kp = await generateEd25519KeyPair();
    // P1-5 FIX: Default approver key OUTSIDE agent workspace cwd (~/.planlatch/approver.key.json), refuse overwrite unless --force!
    const outPath = typeof flags.out === "string" ? resolve(cwd, flags.out) : join(getPlanLatchHomeDir(), "approver.key.json");
    try {
      writeApproverKeyFile(outPath, kp, { force: flags.force === true });
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }
    if (flags.json === true) {
      console.log(JSON.stringify({ keyPath: outPath, fingerprint: kp.fingerprint, publicKeyHex: kp.publicKeyHex }, null, 2));
    } else {
      console.log(`Generated mode-0600 Ed25519 approver keypair -> ${outPath}`);
      console.log(`Pinned Fingerprint (64-hex): ${kp.fingerprint}`);
    }
    return 0;
  }

  if (cmd === "approve") {
    const planBinArg = positional[1];
    const planJsonArg = typeof flags["plan-json"] === "string" ? flags["plan-json"] : "";
    const keyArg = typeof flags.key === "string" ? flags.key : "";
    if (!planBinArg || !planJsonArg || !keyArg) {
      console.error("Usage: planlatch approve <plan.bin> --plan-json <plan.json> --key <approver.key.json> [--workspace <w>] [--lock <f>] [--ttl 300] [--out token.json] [--force-override --reason <txt>]");
      return 2;
    }
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const explicitLock = typeof flags.lock === "string";
    const lockPath = resolve(cwd, explicitLock ? (flags.lock as string) : ".planlatch/lineage.lock");
    if (explicitLock && !existsSync(lockPath)) {
      console.error(`Lineage lock file not found: ${lockPath}`);
      return 2;
    }
    const lockFile: LineageLockFile | null = existsSync(lockPath)
      ? (JSON.parse(readFileSync(lockPath, "utf8")) as LineageLockFile)
      : null;

    let stateOverride: TfStateJson | null = null;
    if (typeof flags.state === "string") {
      const absState = resolve(cwd, flags.state);
      if (!existsSync(absState)) {
        console.error(`State file not found: ${absState}`);
        return 2;
      }
      stateOverride = JSON.parse(readFileSync(absState, "utf8")) as TfStateJson;
    }

    let approverKey;
    try {
      approverKey = loadApproverKeyFile(resolve(cwd, keyArg));
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }

    const store = await PlanLatchStore.open(cwd);
    try {
      const res = await approvePlanArtifact({
        planBinPath: resolve(cwd, planBinArg),
        planJsonPath: resolve(cwd, planJsonArg),
        workspace,
        approverKey,
        store,
        lockFile,
        stateOverride,
        ttlSeconds: typeof flags.ttl === "string" ? Number(flags.ttl) : 300,
        forceOverride: flags["force-override"] === true,
        overrideReason: typeof flags.reason === "string" ? flags.reason : undefined,
      });
      if (!res.ok) {
        console.error(res.reason);
        return 2;
      }
      const tokenOut = resolve(cwd, typeof flags.out === "string" ? flags.out : "planlatch.token.json");
      writeSecretFileAtomic(tokenOut, JSON.stringify(res.token, null, 2) + "\n", { force: true });
      if (flags.json === true) {
        console.log(JSON.stringify({ tokenPath: tokenOut, token: res.token, verdict: res.report.verdict }, null, 2));
      } else {
        console.log(`Approved plan -> ${tokenOut}`);
        console.log(`  Workspace:   ${workspace} | Verdict: ${res.report.verdict} | Planned addresses: ${res.report.plannedAddresses.length}`);
        console.log(`  Plan SHA256: ${res.token.payload.planSha256}`);
        console.log(`  Approver FP: ${res.token.keyFingerprint}`);
      }
      return 0;
    } finally {
      store.close();
    }
  }

  if (cmd === "apply") {
    const planBinArg = positional[1];
    const tokenArg = typeof flags.token === "string" ? flags.token : "";
    const approverFp = typeof flags["approver-fp"] === "string" ? flags["approver-fp"] : "";
    if (!planBinArg || !tokenArg || !approverFp) {
      console.error("Usage: planlatch apply <plan.bin> --token <token.json> --approver-fp <64hex> [--workspace <w>] [--bin terraform|tofu|/path] [--dry-run]");
      return 2;
    }
    const absToken = resolve(cwd, tokenArg);
    if (!existsSync(absToken)) {
      console.error(`Capability token file not found: ${absToken}`);
      return 2;
    }
    const token = JSON.parse(readFileSync(absToken, "utf8")) as SignedPlanCapabilityToken;
    // P1-4 FIX: NEVER derive expectedWorkspace from untrusted token.payload.workspace!
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const store = await PlanLatchStore.open(cwd);
    try {
      const res = await executeApprovedApply({
        planBinPath: resolve(cwd, planBinArg),
        token,
        pinnedApproverFingerprint: approverFp,
        workspace,
        store,
        cwd,
        iacBin: typeof flags.bin === "string" ? flags.bin : "terraform",
        allowCustomBinPath: flags["allow-custom-bin"] === true,
        dryRun: flags["dry-run"] === true,
      });
      if (!res.ok) {
        console.error(res.reason);
        return res.exitCode;
      }
      if (flags.json === true) {
        console.log(JSON.stringify(res, null, 2));
      } else if (res.dryRun) {
        console.log(res.stdout);
      } else {
        console.log(`PlanLatch Apply VERIFIED & COMPLETED (receipt=${res.receipt!.payload.receiptId}, seq=${res.receipt!.payload.seq}, fp=${res.receipt!.keyFingerprint.slice(0, 16)}…)`);
        if (res.stdout.trim()) console.log(res.stdout.trim());
      }
      return 0;
    } finally {
      store.close();
    }
  }

  if (cmd === "receipt" && positional[1] === "export") {
    const store = await PlanLatchStore.open(cwd);
    try {
      const list = store.listReceipts(1);
      if (list.length === 0) {
        console.error("No signed PlanLatch receipts found in local ledger.");
        return 2;
      }
      const latest = list[0]!;
      if (typeof flags.out === "string") {
        const outPath = resolve(cwd, flags.out);
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, JSON.stringify(latest, null, 2) + "\n", "utf8");
        console.log(`Exported signed planlatch.receipt.v1 (${latest.payload.receiptId}) -> ${outPath}`);
      } else {
        console.log(JSON.stringify(latest, null, 2));
      }
      return 0;
    } finally {
      store.close();
    }
  }

  if (cmd === "reconcile") {
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const store = await PlanLatchStore.open(cwd);
    try {
      const cleared = store.reconcileOrphanedLease(workspace);
      console.log(`Reconciled ${cleared} active/orphaned lock lease(s) on workspace '${workspace}'.`);
      return 0;
    } finally {
      store.close();
    }
  }

  if (cmd === "backend") {
    const workspace = typeof flags.workspace === "string" ? flags.workspace : "default";
    const port = typeof flags.port === "string" ? Number(flags.port) : 7781;
    const pinnedFp = typeof flags["approver-fp"] === "string" ? flags["approver-fp"] : "";
    const readPw = typeof flags["read-password"] === "string" ? flags["read-password"] : process.env.PLANLATCH_READ_PASSWORD ?? "";
    if (!pinnedFp || pinnedFp.length !== 64 || !readPw) {
      console.error("Usage: planlatch backend --approver-fp <64hex> --read-password <secret> [--port 7781] [--workspace prod]");
      return 2;
    }
    const store = await PlanLatchStore.open(cwd);
    const srv = new PlanLatchHttpBackend({
      store,
      workspace,
      port,
      pinnedApproverFingerprint: pinnedFp,
      readPassword: readPw,
    });
    const info = srv.start();
    const shutdown = () => {
      srv.stop();
      store.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    console.log(`PlanLatch Cooperative HTTP State-Backend Latch listening on ${info.url} (workspace=${workspace}, 127.0.0.1 loopback only)`);
    await new Promise(() => {});
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 2;
}

if (import.meta.main) {
  const code = await main();
  process.exit(code);
}
