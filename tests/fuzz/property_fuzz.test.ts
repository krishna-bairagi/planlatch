import { describe, expect, test } from "bun:test";
import {
  auditPlan,
  buildSyntheticBinaryPlanZip,
  canonicalJson,
  evaluateShellCommandHook,
  inspectBinaryTfPlan,
  redactValue,
  type TfPlanJson,
} from "@planlatch/core";

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("PlanLatch Seeded Property-Based Adversarial Fuzz Suite", () => {
  test("ZIP binary plan parser never crashes on 500 fuzzed/truncated/mutated buffers", async () => {
    const rng = mulberry32(0x504c414e);
    const validZip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify({ version: 4, serial: 1, lineage: "abc", resources: [] }),
    });

    for (let i = 0; i < 500; i++) {
      let buf: Uint8Array;
      if (i % 2 === 0) {
        // Mutate valid ZIP bytes
        buf = new Uint8Array(validZip);
        const flips = 1 + Math.floor(rng() * 8);
        for (let f = 0; f < flips; f++) {
          const idx = Math.floor(rng() * buf.length);
          buf[idx] = Math.floor(rng() * 256);
        }
        if (rng() < 0.3) {
          buf = buf.subarray(0, Math.floor(rng() * buf.length));
        }
      } else {
        const len = Math.floor(rng() * 256);
        buf = new Uint8Array(len);
        for (let j = 0; j < len; j++) buf[j] = Math.floor(rng() * 256);
      }
      const res = await inspectBinaryTfPlan(buf);
      expect(typeof res.planZipSha256).toBe("string");
      expect(res.planZipSha256.length).toBe(64);
    }
  });

  test("Secret redactor never leaks 1,000 fuzzed raw live credentials or sensitive keys", () => {
    const rng = mulberry32(0x52454441);
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const randStr = (n: number) => Array.from({ length: n }, () => chars[Math.floor(rng() * chars.length)]!).join("");

    for (let i = 0; i < 1000; i++) {
      const secret = `sk-ant-api03-${randStr(24)}`;
      const obj = {
        safe_id: `res-${i}`,
        db_password: `pw_${randStr(12)}`,
        environment: { SECRET_ENV: `env_${randStr(12)}` },
        container_definitions: JSON.stringify([{ name: "svc", api_key: `key_${randStr(12)}`, note: `tok=${secret}` }]),
        misc: `prefix ${secret} suffix`,
      };
      const out = JSON.stringify(redactValue(obj));
      expect(out).not.toContain(secret);
      expect(out).not.toContain(obj.db_password);
      expect(out).not.toContain(obj.environment.SECRET_ENV);
      expect(out).toContain(`res-${i}`);
    }
  });

  test("PreToolUse shell hook blocks 100% of fuzzed dangerous IaC commands & allows safe read-only plans", () => {
    const rng = mulberry32(0x484f4f4b);
    const tools = ["terraform", "tofu", "terragrunt"];
    const badTemplates = [
      (t: string) => `${t} destroy`,
      (t: string) => `${t} apply -auto-approve`,
      (t: string) => `${t} apply -destroy`,
      (t: string) => `${t} apply -lock=false plan.bin`,
      (t: string) => `${t} apply -replace=aws_db_instance.prod`,
      (t: string) => `TF_CLI_ARGS_apply=-auto-approve ${t} apply`,
      (t: string) => `${t} state rm aws_db_instance.prod`,
      (t: string) => `${t} force-unlock dead-beef`,
      (t: string) => `tar -xzf old.tar.gz terraform.tfstate && ${t} plan`,
    ];

    for (let i = 0; i < 500; i++) {
      const tool = tools[Math.floor(rng() * tools.length)]!;
      const tpl = badTemplates[Math.floor(rng() * badTemplates.length)]!;
      const res = evaluateShellCommandHook(tpl(tool));
      expect(res.verdict).toBe("BLOCK");
      expect(res.exitCode).toBe(2);
    }

    const safeCmds = [
      "terraform plan -out=plan.bin",
      "tofu show -json plan.bin",
      "terraform fmt -check",
      "terraform validate",
      "git status",
    ];
    for (const c of safeCmds) {
      expect(evaluateShellCommandHook(c).verdict).toBe("ALLOW");
    }
  });

  test("auditPlan & canonicalJson stay deterministic and finite on 200 fuzzed multi-resource plans", async () => {
    const rng = mulberry32(0x47524150);
    const types = ["aws_db_instance", "aws_s3_bucket", "aws_cloudwatch_metric_alarm", "aws_kms_key", "aws_lambda_function"];
    const actions: Array<Array<"create" | "update" | "delete" | "no-op">> = [["create"], ["update"], ["delete"], ["delete", "create"], ["no-op"]];

    for (let i = 0; i < 200; i++) {
      const count = 1 + Math.floor(rng() * 12);
      const plan: TfPlanJson = {
        format_version: "1.2",
        resource_changes: Array.from({ length: count }, (_, idx) => {
          const t = types[Math.floor(rng() * types.length)]!;
          const act = actions[Math.floor(rng() * actions.length)]!;
          return {
            address: `${t}.r${idx}`,
            type: t,
            name: `r${idx}`,
            change: {
              actions: act,
              before: act[0] === "create" ? null : { id: `id-${idx}`, skip_final_snapshot: rng() < 0.5 },
              after: act.includes("delete") && !act.includes("create") ? null : { id: `id-${idx}` },
            },
          };
        }),
      };
      const rep1 = await auditPlan(plan, { suppressSchemaNotice: true });
      const rep2 = await auditPlan(plan, { suppressSchemaNotice: true });
      expect(rep1.planSha256).toBe(rep2.planSha256);
      expect(rep1.verdict).toBe(rep2.verdict);
      expect(typeof canonicalJson(rep1)).toBe("string");
    }
  });
});
