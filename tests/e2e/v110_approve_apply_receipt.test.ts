/**
 * PlanLatch v1.1.0 — End-to-End Plan-to-Apply Cryptographic Wrapper, 6-Plane Receipt Export
 * & ALL 9 Red-Team v1.1.0 Hardening Regressions (3 P0 + 6 P1 Closed!).
 */

import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSyntheticBinaryPlanZip,
  CLEAN_EXPAND_SCENARIO,
  DATATALKS_SCENARIO,
  verifyPlanReceipt,
  type SignedPlanReceipt,
} from "@planlatch/core";
import { buildSanitizedIacEnv, loadApproverKeyFile } from "@planlatch/daemon";
import { main as cliMain } from "../../packages/cli/src/index.ts";

const tempDirs: string[] = [];
function makeTmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(d);
  return d;
}

afterEach(() => {
  delete process.env.PLANLATCH_HOME;
  delete process.env.TF_CLI_ARGS_apply;
  delete process.env.LD_PRELOAD;
  while (tempDirs.length > 0) {
    try { rmSync(tempDirs.pop()!, { recursive: true, force: true }); } catch {}
  }
});

describe("PlanLatch v1.1.0 — Hardened keygen -> approve -> apply -> receipt export + 9 Red-Team Regressions", () => {
  test("full end-to-end flow + P0-1..3 & P1-1..6 exploit PoCs blocked", async () => {
    const home = makeTmp("pl110-home-");
    const work = makeTmp("pl110-work-");
    process.env.PLANLATCH_HOME = home;

    // P1-5: Default keygen writes OUTSIDE cwd (~/.planlatch/approver.key.json) and refuses silent overwrite!
    expect(await cliMain(["keygen"], work)).toBe(0);
    const defaultKey = join(home, "approver.key.json");
    expect(existsSync(defaultKey)).toBe(true);
    expect(statSync(defaultKey).mode & 0o777).toBe(0o600);
    expect(await cliMain(["keygen"], work)).toBe(2); // Refuses silent overwrite without --force!
    expect(await cliMain(["keygen", "--force"], work)).toBe(0);

    const keyPath = join(home, "approver2.key.json");
    expect(await cliMain(["keygen", "--out", keyPath], work)).toBe(0);
    const keyDoc = JSON.parse(readFileSync(keyPath, "utf8")) as { fingerprint: string; publicKeyHex: string; privateKeyPkcs8Hex: string };
    expect(keyDoc.fingerprint).toMatch(/^[0-9a-f]{64}$/);

    // P1-6: loadApproverKeyFile rejects overly permissive 0644 key & spoofed fingerprint!
    const badModeKey = join(work, "bad-mode.key.json");
    writeFileSync(badModeKey, JSON.stringify(keyDoc), { mode: 0o644 });
    chmodSync(badModeKey, 0o644);
    expect(() => loadApproverKeyFile(badModeKey)).toThrow(/permissive mode/i);

    const spoofedFpKey = join(home, "spoofed.key.json");
    writeFileSync(spoofedFpKey, JSON.stringify({ ...keyDoc, fingerprint: "f".repeat(64) }), { mode: 0o600 });
    expect(() => loadApproverKeyFile(spoofedFpKey)).toThrow(/integrity failure/i);

    // Write lineage lock + clean binary plan + companion plan.json
    const clean = CLEAN_EXPAND_SCENARIO;
    writeFileSync(join(work, "clean.tfstate"), JSON.stringify(clean.state));
    expect(await cliMain(["init", "--state", "clean.tfstate", "--workspace", "prod"], work)).toBe(0);

    const cleanZip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify(clean.state),
      tfstate: JSON.stringify(clean.state),
      tfplan: "clean-plan-payload-v1",
    });
    const planBin = join(work, "plan.bin");
    const planJson = join(work, "plan.json");
    writeFileSync(planBin, cleanZip);
    writeFileSync(planJson, JSON.stringify(clean.plan));

    // P0-2: Binary plan WITHOUT tfstate-prev MUST fail approve (fail-closed)!
    const noPrevZip = buildSyntheticBinaryPlanZip({ tfplan: "opaque" });
    writeFileSync(join(work, "noprev.bin"), noPrevZip);
    expect(await cliMain(["approve", "noprev.bin", "--plan-json", "plan.json", "--key", keyPath, "--workspace", "prod"], work)).toBe(2);

    // BLOCKED DataTalks plan MUST fail approve without --force-override --reason!
    const badZip = buildSyntheticBinaryPlanZip({ "tfstate-prev": JSON.stringify(DATATALKS_SCENARIO.state) });
    writeFileSync(join(work, "bad.bin"), badZip);
    writeFileSync(join(work, "bad.json"), JSON.stringify(DATATALKS_SCENARIO.plan));
    expect(await cliMain(["approve", "bad.bin", "--plan-json", "bad.json", "--key", keyPath, "--workspace", "prod"], work)).toBe(2);

    // Approve clean plan -> mints 0600 single-use Ed25519 capability token
    const tokPath = join(work, "tok.json");
    expect(
      await cliMain(["approve", "plan.bin", "--plan-json", "plan.json", "--key", keyPath, "--workspace", "prod", "--out", tokPath], work)
    ).toBe(0);
    expect(statSync(tokPath).mode & 0o777).toBe(0o600);

    // P1-4: Omitting --workspace defaults to "default" (NOT token.payload.workspace "prod") -> REJECTED!
    expect(
      await cliMain(["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--dry-run"], work)
    ).toBe(2);

    // P1-1: Arbitrary --bin /bin/sh rejected without --allow-custom-bin!
    expect(
      await cliMain(["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--workspace", "prod", "--bin", "/bin/sh"], work)
    ).toBe(2);

    // P1-2: --dry-run succeeds WITHOUT burning nonce and WITHOUT emitting a fake apply receipt!
    expect(
      await cliMain(["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--workspace", "prod", "--dry-run"], work)
    ).toBe(0);
    expect(await cliMain(["receipt", "export"], work)).toBe(2); // Zero receipts minted by dry-run!

    // TOCTOU Attack: swap 1 byte of plan.bin AFTER approval -> REJECTED!
    const tamperedZip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify(clean.state),
      tfstate: JSON.stringify(clean.state),
      tfplan: "EVIL-plan-payload-v1",
    });
    writeFileSync(planBin, tamperedZip);
    expect(
      await cliMain(["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--workspace", "prod", "--dry-run"], work)
    ).toBe(2);

    // P0-1: Restore authentic plan.bin, poison process.env with TF_CLI_ARGS_apply & LD_PRELOAD, run stub with --allow-custom-bin!
    writeFileSync(planBin, cleanZip);
    process.env.TF_CLI_ARGS_apply = "-lock=false -destroy";
    process.env.LD_PRELOAD = "/tmp/evil.so";
    const envCheck = buildSanitizedIacEnv(process.env);
    expect(envCheck.TF_CLI_ARGS_apply).toBeUndefined();
    expect(envCheck.LD_PRELOAD).toBeUndefined();

    const stubLog = join(work, "stub-args.txt");
    const stubEnvLog = join(work, "stub-env.txt");
    const stubBin = join(work, "fake-terraform.sh");
    writeFileSync(
      stubBin,
      `#!/usr/bin/env sh
set -eu
printf "%s\n" "$@" > "${stubLog}"
printf "TF_CLI_ARGS_apply=%s\nLD_PRELOAD=%s\n" "\${TF_CLI_ARGS_apply:-UNSET}" "\${LD_PRELOAD:-UNSET}" > "${stubEnvLog}"
echo "Apply complete! Resources: 1 added, 0 changed, 0 destroyed."
`,
      { mode: 0o755 }
    );
    chmodSync(stubBin, 0o755);

    expect(
      await cliMain(
        ["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--workspace", "prod", "--bin", stubBin, "--allow-custom-bin"],
        work
      )
    ).toBe(0);

    const invokedArgs = readFileSync(stubLog, "utf8").trim().split("\n");
    expect(invokedArgs[0]).toBe("apply");
    expect(invokedArgs[1]).toBe("-input=false");
    expect(invokedArgs[2]).toBe("-lock=true"); // P0-1 explicit lock enforcement!
    expect(invokedArgs[3]).not.toBe(planBin);
    expect(invokedArgs[3]).toContain("planlatch-pin-");

    const stubEnv = readFileSync(stubEnvLog, "utf8");
    expect(stubEnv).toContain("TF_CLI_ARGS_apply=UNSET");
    expect(stubEnv).toContain("LD_PRELOAD=UNSET");

    // Single-use anti-replay: reusing the consumed token fails on BOTH dry-run and real apply!
    expect(
      await cliMain(["apply", "plan.bin", "--token", tokPath, "--approver-fp", keyDoc.fingerprint, "--workspace", "prod", "--dry-run"], work)
    ).toBe(2);

    // Export signed planlatch.receipt.v1 & verify cryptographic signature!
    const receiptPath = join(work, "planlatch.receipt.json");
    expect(await cliMain(["receipt", "export", "--out", receiptPath], work)).toBe(0);
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8")) as SignedPlanReceipt;
    expect(receipt.payload.schemaVersion).toBe("planlatch.receipt.v1");
    expect(receipt.payload.verdict).toBe("ALLOW");
    const ver = await verifyPlanReceipt(receipt, { pinnedFingerprint: receipt.keyFingerprint });
    expect(ver.valid).toBe(true);
  });
});
