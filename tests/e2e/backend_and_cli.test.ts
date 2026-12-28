import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSyntheticBinaryPlanZip,
  DATATALKS_SCENARIO,
  generateEd25519KeyPair,
  sha256Hex,
  signPlanCapabilityToken,
  verifyPlanReceipt,
  type TfStateJson,
} from "@planlatch/core";
import { pinBinaryPlanFile, PlanLatchHttpBackend, PlanLatchStore } from "@planlatch/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(d);
  return d;
}

afterEach(() => {
  delete process.env.PLANLATCH_HOME;
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    try { rmSync(d, { recursive: true, force: true }); } catch {}
  }
});

function basicAuth(user: string, pass: string): string {
  return "Basic " + Buffer.from(`${user}:${pass}`, "utf8").toString("base64");
}

describe("@planlatch/daemon — Judge #2 Mandatory Regression #1: HTTP State-Backend Wire Protocol", () => {
  test("client LockInfo.ID binding, TF_STATE_PERSIST_INTERVAL multi-checkpoints, idempotent replay, fork rejection, orphan non-takeover, -lock=false 428, DELETE 405, ENCRYPTED_STATE_BLIND & STATE_PLAN_DIVERGENCE", async () => {
    const home = makeTempDir("planlatch-home-");
    const work = makeTempDir("planlatch-work-");
    process.env.PLANLATCH_HOME = home;

    const approver = await generateEd25519KeyPair();
    const store = await PlanLatchStore.open(work);

    // Verify 0700 dir & 0600 files (pepper + state.db)
    expect(statSync(store.projectDir).mode & 0o777).toBe(0o700);
    expect(statSync(store.dbPath).mode & 0o777).toBe(0o600);
    expect(statSync(join(store.projectDir, "pepper.key")).mode & 0o777).toBe(0o600);

    const s10: TfStateJson = {
      version: 4,
      serial: 10,
      lineage: "lin-prod-100",
      resources: [{ mode: "managed", type: "aws_db_instance", name: "core", instances: [{ attributes: { id: "db-1" } }] }],
    };
    const s10Bytes = new TextEncoder().encode(JSON.stringify(s10));
    const s10Sha = await sha256Hex(s10Bytes);
    store.saveStateSnapshot({
      workspace: "prod",
      lineage: s10.lineage,
      serial: s10.serial,
      stateSha256: s10Sha,
      merkleRoot: "0".repeat(64),
      rawStateBytes: s10Bytes,
    });

    const backend = new PlanLatchHttpBackend({
      store,
      workspace: "prod",
      port: 0,
      pinnedApproverFingerprint: approver.fingerprint,
      readPassword: "read-only-secret",
    });
    const { url } = backend.start();

    try {
      // 1. DELETE /state unconditionally 405
      const delRes = await fetch(url, { method: "DELETE", headers: { Authorization: basicAuth("tf", "read-only-secret") } });
      expect(delRes.status).toBe(405);

      // 2. GET /state works with readPassword
      const getRes = await fetch(url, { method: "GET", headers: { Authorization: basicAuth("tf", "read-only-secret") } });
      expect(getRes.status).toBe(200);
      expect(((await getRes.json()) as TfStateJson).serial).toBe(10);

      // 3. POST /state without ?ID= (-lock=false) -> 428 Precondition Required!
      const noLockRes = await fetch(url, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", "read-only-secret") },
        body: JSON.stringify({ ...s10, serial: 11 }),
      });
      expect(noLockRes.status).toBe(428);

      // 4. Issue signed capability token #1
      const now = Date.now();
      const cap1 = await signPlanCapabilityToken(
        {
          schemaVersion: "planlatch.capability.v1",
          tokenId: "tok_apply_1",
          workspace: "prod",
          planSha256: "a".repeat(64),
          lineage: "lin-prod-100",
          expectedSerial: 10,
          expectedStateSha256: s10Sha,
          plannedAddresses: ["aws_cloudwatch_metric_alarm.cpu"],
          operation: "OperationTypeApply",
          issuedAtMs: now,
          expiresAtMs: now + 300_000,
          nonce: "nonce_apply_1",
        },
        approver
      );
      const cap1B64 = Buffer.from(JSON.stringify(cap1), "utf8").toString("base64");

      // 5. Non-apply lock operation (OperationTypePlan) -> 403
      const planLockRes = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: JSON.stringify({ ID: "client-lock-plan", Operation: "OperationTypePlan" }),
      });
      expect(planLockRes.status).toBe(403);

      // 6. Valid LOCK with client-generated LockInfo.ID binds lease 1:1 & burns nonce
      const lock1Body = JSON.stringify({ ID: "client-lock-uuid-001", Operation: "OperationTypeApply", Who: "agent@ci" });
      const lock1Res = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: lock1Body,
      });
      expect(lock1Res.status).toBe(200);

      // 7. TF_STATE_PERSIST_INTERVAL multi-checkpoint writes (serial 11 -> 12) + idempotent same-serial replay!
      const s11: TfStateJson = { ...s10, serial: 11 };
      const post11 = await fetch(`${url}?ID=client-lock-uuid-001`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: JSON.stringify(s11),
      });
      expect(post11.status).toBe(200);

      const s12: TfStateJson = {
        ...s10,
        serial: 12,
        resources: [
          ...s10.resources!,
          { mode: "managed", type: "aws_cloudwatch_metric_alarm", name: "cpu", instances: [{ attributes: { id: "alarm-1" } }] },
        ],
      };
      const s12Str = JSON.stringify(s12);
      const post12 = await fetch(`${url}?ID=client-lock-uuid-001`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: s12Str,
      });
      expect(post12.status).toBe(200);

      // Idempotent retry at serial 12 (identical bytes -> 200 idempotentReplay)
      const replay12 = await fetch(`${url}?ID=client-lock-uuid-001`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: s12Str,
      });
      expect(replay12.status).toBe(200);
      expect(((await replay12.json()) as { idempotentReplay?: boolean }).idempotentReplay).toBe(true);

      // Divergent fork at serial 12 -> 409 STATE_FORK_CONFLICT
      const fork12 = await fetch(`${url}?ID=client-lock-uuid-001`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: JSON.stringify({ ...s12, outputs: { sneaky: 1 } }),
      });
      expect(fork12.status).toBe(409);

      // Unplanned resource removal triggers STATE_PLAN_DIVERGENCE witness event!
      const s13Divergent: TfStateJson = { version: 4, serial: 13, lineage: "lin-prod-100", resources: [] };
      const post13 = await fetch(`${url}?ID=client-lock-uuid-001`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap1B64) },
        body: JSON.stringify(s13Divergent),
      });
      expect(post13.status).toBe(200);
      expect(store.listDivergences("prod").some((d) => d.code === "STATE_PLAN_DIVERGENCE")).toBe(true);

      // 8. Simulate crashed/orphaned apply: NO silent takeover by a fresh token -> 423 with original LockInfo!
      store.markLeaseOrphaned("prod");
      const snapAfter = store.getStateSnapshot("prod")!;
      const cap2 = await signPlanCapabilityToken(
        {
          schemaVersion: "planlatch.capability.v1",
          tokenId: "tok_apply_2",
          workspace: "prod",
          planSha256: "b".repeat(64),
          lineage: "lin-prod-100",
          expectedSerial: snapAfter.serial,
          expectedStateSha256: snapAfter.stateSha256,
          plannedAddresses: [],
          operation: "OperationTypeApply",
          issuedAtMs: now,
          expiresAtMs: now + 300_000,
          nonce: "nonce_apply_2",
        },
        approver
      );
      const cap2B64 = Buffer.from(JSON.stringify(cap2), "utf8").toString("base64");
      const takeoverRes = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify({ ID: "client-lock-uuid-002", Operation: "OperationTypeApply" }),
      });
      expect(takeoverRes.status).toBe(423);
      expect(await takeoverRes.text()).toContain("client-lock-uuid-001");

      // 9a. Explicit operator reconcile clears orphaned lock -> cap2 succeeds & logs OPERATOR_RECONCILE!
      expect(store.reconcileOrphanedLease("prod")).toBe(1);
      expect(store.listDivergences("prod").some((d) => d.code === "OPERATOR_RECONCILE")).toBe(true);
      const lock2Res = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify({ ID: "client-lock-uuid-002", Operation: "OperationTypeApply" }),
      });
      expect(lock2Res.status).toBe(200);

      // 9b. P0-5 defense: attempting plaintext-to-encrypted downgrade on an existing plaintext workspace -> 409!
      const downgradePost = await fetch(`${url}?ID=client-lock-uuid-002`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify({ meta: { key_provider: "kms" }, encrypted_data: "CIPHERTEXT==", encryption_version: "v0" }),
      });
      expect(downgradePost.status).toBe(409);

      // Clean plaintext advance on cap2 (serial 14)
      const s14: TfStateJson = { version: 4, serial: 14, lineage: "lin-prod-100", resources: [] };
      const post14 = await fetch(`${url}?ID=client-lock-uuid-002`, {
        method: "POST",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify(s14),
      });
      expect(post14.status).toBe(200);

      const unlock2 = await fetch(url, {
        method: "UNLOCK",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify({ ID: "client-lock-uuid-002" }),
      });
      expect(unlock2.status).toBe(200);

      // 10a. Reusing cap2 after state advanced -> 403 TOCTOU state digest drift!
      const replayDrifted = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap2B64) },
        body: JSON.stringify({ ID: "client-lock-uuid-003", Operation: "OperationTypeApply" }),
      });
      expect(replayDrifted.status).toBe(403);

      // 10b. Pure single-use nonce anti-replay (lock -> unlock without mutating state -> replay -> 409!)
      const snapNow = store.getStateSnapshot("prod")!;
      const cap3 = await signPlanCapabilityToken(
        {
          schemaVersion: "planlatch.capability.v1",
          tokenId: "tok_apply_3",
          workspace: "prod",
          planSha256: "c".repeat(64),
          lineage: "lin-prod-100",
          expectedSerial: snapNow.serial,
          expectedStateSha256: snapNow.stateSha256,
          plannedAddresses: [],
          operation: "OperationTypeApply",
          issuedAtMs: now,
          expiresAtMs: now + 300_000,
          nonce: "nonce_apply_3_single_use",
        },
        approver
      );
      const cap3B64 = Buffer.from(JSON.stringify(cap3), "utf8").toString("base64");
      expect(
        (
          await fetch(url, {
            method: "LOCK",
            headers: { Authorization: basicAuth("tf", cap3B64) },
            body: JSON.stringify({ ID: "client-lock-uuid-004", Operation: "OperationTypeApply" }),
          })
        ).status
      ).toBe(200);
      expect(
        (
          await fetch(url, {
            method: "UNLOCK",
            headers: { Authorization: basicAuth("tf", cap3B64) },
            body: JSON.stringify({ ID: "client-lock-uuid-004" }),
          })
        ).status
      ).toBe(200);
      const replaySameState = await fetch(url, {
        method: "LOCK",
        headers: { Authorization: basicAuth("tf", cap3B64) },
        body: JSON.stringify({ ID: "client-lock-uuid-005", Operation: "OperationTypeApply" }),
      });
      expect(replaySameState.status).toBe(409);

      // 11. Hash-chained Ed25519 receipt stored & verified
      const r1 = await store.appendReceipt(
        {
          createdAt: new Date().toISOString(),
          workspace: "prod",
          verdict: "ALLOW",
          planSha256: "a".repeat(64),
          stateLineage: "lin-prod-100",
          stateSerial: 12,
          stateMerkleRoot: "c".repeat(64),
          findingsSummary: [],
        },
        approver
      );
      expect((await verifyPlanReceipt(r1, { pinnedFingerprint: approver.fingerprint })).valid).toBe(true);
    } finally {
      backend.stop();
      store.close();
    }
  });
});

describe("@planlatch/daemon — Judge #2 Mandatory Regression #2: Binary plan.bin TOCTOU Swap & Symlink Defense", () => {
  test("pinBinaryPlanFile copies immutable 0600 file into 0700 dir, survives post-pin disk overwrite, and rejects symlinks", async () => {
    const dir = makeTempDir("planlatch-toctou-");
    const planPath = join(dir, "plan.bin");
    const benignZip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify({ version: 4, serial: 5, lineage: "lin-ok", resources: [] }),
    });
    writeFileSync(planPath, benignZip);

    const pinned = await pinBinaryPlanFile(planPath);
    try {
      expect(statSync(pinned.pinnedDir).mode & 0o777).toBe(0o700);
      expect(statSync(pinned.pinnedPath).mode & 0o777).toBe(0o600);
      const originalHash = pinned.info.planZipSha256;

      // Attacker swaps original `plan.bin` on disk after approval/pin!
      const maliciousZip = buildSyntheticBinaryPlanZip({
        "tfstate-prev": JSON.stringify({ version: 4, serial: 1, lineage: "lin-evil", resources: [] }),
      });
      writeFileSync(planPath, maliciousZip);

      // Pinned file remains byte-identical to original approved bytes!
      const pinnedBytes = readFileSync(pinned.pinnedPath);
      expect(await sha256Hex(new Uint8Array(pinnedBytes))).toBe(originalHash);
      expect(await sha256Hex(maliciousZip)).not.toBe(originalHash);
    } finally {
      pinned.cleanup();
    }

    // Symlink attack rejected!
    const symPath = join(dir, "evil-link.bin");
    symlinkSync(planPath, symPath);
    await expect(pinBinaryPlanFile(symPath)).rejects.toThrow(/symlink|non-regular/i);
  });
});

describe("planlatch CLI E2E — demo, init, check, --sarif, hook check, reconcile, --version", () => {
  test("runs all CLI workflows end-to-end with exact exit codes", async () => {
    const home = makeTempDir("planlatch-cli-home-");
    const work = makeTempDir("planlatch-cli-work-");
    process.env.PLANLATCH_HOME = home;

    expect(await cliMain(["--version"], work)).toBe(0);
    expect(await cliMain(["demo"], work)).toBe(0);

    // Init lineage.lock from clean state
    const stateFile = join(work, "terraform.tfstate");
    writeFileSync(stateFile, JSON.stringify({ version: 4, serial: 42, lineage: "9c8a4b21-7f10-4e33-9b88-112233445566", resources: [] }));
    expect(await cliMain(["init", "--state", "terraform.tfstate", "--workspace", "prod", "--protect", "aws_db_instance.courses_prod"], work)).toBe(0);

    // Check DataTalks disaster plan JSON + SARIF export -> exit 2 (BLOCK)
    writeFileSync(join(work, "stale.tfstate"), JSON.stringify(DATATALKS_SCENARIO.state));
    writeFileSync(join(work, "plan.json"), JSON.stringify(DATATALKS_SCENARIO.plan));
    const exitBlock = await cliMain(
      ["check", "plan.json", "--state", "stale.tfstate", "--workspace", "prod", "--sarif", "out.sarif.json"],
      work
    );
    expect(exitBlock).toBe(2);
    const sarif = JSON.parse(readFileSync(join(work, "out.sarif.json"), "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]!.results.length).toBeGreaterThanOrEqual(3);

    // Check binary zip plan -> exit 2 on stale lineage
    const binZip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify(DATATALKS_SCENARIO.state),
    });
    writeFileSync(join(work, "plan.bin"), binZip);
    expect(await cliMain(["check", "plan.bin", "--plan-json", "plan.json", "--workspace", "prod"], work)).toBe(2);

    // PreToolUse hook check
    expect(await cliMain(["hook", "check", "--cmd", "terraform destroy -auto-approve"], work)).toBe(2);
    expect(await cliMain(["hook", "check", "--cmd", "terraform plan -out=plan.bin"], work)).toBe(0);

    // Reconcile
    expect(await cliMain(["reconcile", "--workspace", "prod"], work)).toBe(0);
  });
});
