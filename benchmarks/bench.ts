#!/usr/bin/env bun
/**
 * PlanLatch v1.0.0 — Reproducible Empirical p50/p95/p99 Benchmark Suite (`bun run bench`).
 * Measures zero-Docker real-world latency & throughput across all hot paths.
 */

import {
  auditPlan,
  buildSyntheticBinaryPlanZip,
  computeRedactedStateMerkle,
  DATATALKS_SCENARIO,
  evaluateShellCommandHook,
  generateEd25519KeyPair,
  inspectBinaryTfPlan,
  signPlanCapabilityToken,
  verifyPlanCapabilityToken,
  type TfPlanJson,
  type TfStateJson,
} from "@planlatch/core";

interface BenchResult {
  name: string;
  iterations: number;
  opsPerSec: number;
  p50Us: number;
  p95Us: number;
  p99Us: number;
}

async function runBench(name: string, iterations: number, fn: () => Promise<void> | void): Promise<BenchResult> {
  for (let w = 0; w < Math.min(20, iterations); w++) await fn();
  const samplesUs: number[] = new Array(iterations);
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const s = performance.now();
    await fn();
    samplesUs[i] = (performance.now() - s) * 1000;
  }
  const totalMs = performance.now() - t0;
  samplesUs.sort((a, b) => a - b);
  const pct = (p: number) => Number(samplesUs[Math.min(samplesUs.length - 1, Math.floor(samplesUs.length * p))]!.toFixed(2));
  return {
    name,
    iterations,
    opsPerSec: Math.round((iterations / totalMs) * 1000),
    p50Us: pct(0.5),
    p95Us: pct(0.95),
    p99Us: pct(0.99),
  };
}

// Build a realistic 250-resource production Terraform plan & state
function makeLargePlan(n: number): { plan: TfPlanJson; state: TfStateJson } {
  const resources = [];
  const changes = [];
  const configRes = [];
  for (let i = 0; i < n; i++) {
    const isDb = i === 0;
    const type = isDb ? "aws_db_instance" : i % 5 === 0 ? "aws_s3_bucket" : "aws_cloudwatch_metric_alarm";
    const addr = `${type}.r_${i}`;
    resources.push({
      mode: "managed" as const,
      type,
      name: `r_${i}`,
      instances: [{ attributes: { id: `id-${i}`, password: `secret-${i}`, tags: { env: "prod" } } }],
    });
    configRes.push({
      address: addr,
      type,
      name: `r_${i}`,
      expressions: i > 0 ? { dep: { references: [`${i % 2 === 0 ? "aws_db_instance.r_0" : `aws_cloudwatch_metric_alarm.r_${i - 1}`}.id`] } } : undefined,
    });
    changes.push({
      address: addr,
      type,
      name: `r_${i}`,
      change: {
        actions: isDb ? ["delete"] : ["update"],
        before: { id: `id-${i}`, skip_final_snapshot: isDb },
        after: isDb ? null : { id: `id-${i}`, tags: { env: "prod", rev: 2 } },
      },
    });
  }
  return {
    plan: { format_version: "1.2", configuration: { root_module: { resources: configRes } }, resource_changes: changes as TfPlanJson["resource_changes"] },
    state: { version: 4, serial: 99, lineage: "bench-lineage-001", resources },
  };
}

const { plan: largePlan, state: largeState } = makeLargePlan(250);
const syntheticZip = buildSyntheticBinaryPlanZip({
  "tfstate-prev": JSON.stringify(largeState),
  tfstate: JSON.stringify(largeState),
  tfplan: "x".repeat(4096),
});
const kp = await generateEd25519KeyPair();
const sampleCap = await signPlanCapabilityToken(
  {
    schemaVersion: "planlatch.capability.v1",
    tokenId: "tok_bench",
    workspace: "prod",
    planSha256: "a".repeat(64),
    lineage: "bench-lineage-001",
    expectedSerial: 99,
    expectedStateSha256: "b".repeat(64),
    plannedAddresses: ["aws_db_instance.r_0"],
    operation: "OperationTypeApply",
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 600_000,
    nonce: "nonce_bench",
  },
  kp
);

const results: BenchResult[] = [
  await runBench("auditPlan (250-resource graph + backup-cut + lineage)", 200, async () => {
    await auditPlan(largePlan, { workspace: "prod", state: largeState, suppressSchemaNotice: true });
  }),
  await runBench("inspectBinaryTfPlan (250-resource ZIP tfstate-prev)", 300, async () => {
    await inspectBinaryTfPlan(syntheticZip);
  }),
  await runBench("computeRedactedStateMerkle (250-resource HMAC Merkle)", 200, async () => {
    await computeRedactedStateMerkle(largeState, { pepperKey: "bench-pepper" });
  }),
  await runBench("verifyPlanCapabilityToken (pinned Ed25519 WYSIWYS)", 1000, async () => {
    await verifyPlanCapabilityToken(sampleCap, { pinnedFingerprint: kp.fingerprint, expectedWorkspace: "prod" });
  }),
  await runBench("evaluateShellCommandHook (PreToolUse shell airlock)", 5000, () => {
    evaluateShellCommandHook("tar -xzf archive.tar.gz terraform.tfstate && terraform destroy -auto-approve");
  }),
  await runBench("auditPlan (DataTalks.Club replay)", 1000, async () => {
    await auditPlan(DATATALKS_SCENARIO.plan, {
      workspace: DATATALKS_SCENARIO.workspace,
      lockFile: DATATALKS_SCENARIO.lockFile,
      state: DATATALKS_SCENARIO.state,
      suppressSchemaNotice: true,
    });
  }),
];

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ runtime: `Bun ${Bun.version}`, platform: `${process.platform}/${process.arch}`, results }, null, 2));
} else {
  console.log(`PlanLatch v1.0.0 Empirical Benchmarks (Bun ${Bun.version} on ${process.platform}/${process.arch})`);
  console.log("=".repeat(92));
  for (const r of results) {
    console.log(
      `${r.name.padEnd(56)} | ${String(r.opsPerSec).padStart(8)} ops/s | p50 ${String(r.p50Us).padStart(7)} µs | p95 ${String(r.p95Us).padStart(7)} µs | p99 ${String(r.p99Us).padStart(7)} µs`
    );
  }
}
