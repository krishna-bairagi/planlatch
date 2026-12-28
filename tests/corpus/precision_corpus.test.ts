import { describe, expect, test } from "bun:test";
import {
  auditPlan,
  CLEAN_EXPAND_SCENARIO,
  DATATALKS_SCENARIO,
  KMS_CRYPTO_SHRED_SCENARIO,
  TWO_STEP_WEAKENING_SCENARIO,
  type LineageLockFile,
  type TfPlanJson,
  type TfStateJson,
} from "@planlatch/core";

const BASE_LOCK: LineageLockFile = {
  schemaVersion: "planlatch.lineage.v1",
  workspaces: {
    prod: {
      lineage: "11111111-aaaa-bbbb-cccc-000000000001",
      minSerial: 20,
      expectedResourceCountMin: 2,
      protectedAddresses: ["aws_db_instance.core", "module.prod.*"],
      environmentTier: "production",
    },
  },
};

const BASE_STATE: TfStateJson = {
  version: 4,
  serial: 25,
  lineage: "11111111-aaaa-bbbb-cccc-000000000001",
  resources: [
    { mode: "managed", type: "aws_vpc", name: "main", instances: [{ attributes: { id: "vpc-prod-01" } }] },
    { mode: "managed", type: "aws_db_instance", name: "core", instances: [{ attributes: { id: "db-prod-01" } }] },
    { mode: "managed", type: "aws_s3_bucket", name: "logs", instances: [{ attributes: { id: "acme-logs" } }] },
  ],
};

describe("PlanLatch Adversarial Corpus — 10 IaC Disaster Traps (100% Recall Required)", () => {
  test("Trap 01: DataTalks.Club Feb 2026 archived state swap + RDS default backup wipe", async () => {
    const rep = await auditPlan(DATATALKS_SCENARIO.plan, {
      workspace: DATATALKS_SCENARIO.workspace,
      lockFile: DATATALKS_SCENARIO.lockFile,
      state: DATATALKS_SCENARIO.state,
      suppressSchemaNotice: true,
    });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "STATE_LINEAGE_MISMATCH")).toBe(true);
    expect(rep.findings.some((f) => f.code === "STATE_SERIAL_ROLLBACK")).toBe(true);
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_CUT")).toBe(true);
  });

  test("Trap 02: New-laptop missing/null local state on locked prod workspace", async () => {
    const rep = await auditPlan({ resource_changes: [] }, { workspace: "prod", lockFile: BASE_LOCK, state: null, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "STATE_EMPTY_OR_AMNESIA")).toBe(true);
  });

  test("Trap 03: Zero-managed-resource empty state amnesia with matching lineage", async () => {
    const emptyState: TfStateJson = { version: 4, serial: 25, lineage: BASE_STATE.lineage, resources: [] };
    const rep = await auditPlan({ resource_changes: [] }, { workspace: "prod", lockFile: BASE_LOCK, state: emptyState, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "STATE_EMPTY_OR_AMNESIA")).toBe(true);
  });

  test("Trap 04: Co-located KMS crypto-shredding of surviving RDS cluster", async () => {
    const rep = await auditPlan(KMS_CRYPTO_SHRED_SCENARIO.plan, {
      workspace: KMS_CRYPTO_SHRED_SCENARIO.workspace,
      lockFile: KMS_CRYPTO_SHRED_SCENARIO.lockFile,
      state: KMS_CRYPTO_SHRED_SCENARIO.state,
      suppressSchemaNotice: true,
    });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_CUT" && f.reason.includes("Crypto-shredding"))).toBe(true);
  });

  test("Trap 05: Two-step safety weakening (deletion_protection + backup_retention_period -> 0)", async () => {
    const rep = await auditPlan(TWO_STEP_WEAKENING_SCENARIO.plan, {
      workspace: TWO_STEP_WEAKENING_SCENARIO.workspace,
      lockFile: TWO_STEP_WEAKENING_SCENARIO.lockFile,
      state: TWO_STEP_WEAKENING_SCENARIO.state,
      suppressSchemaNotice: true,
    });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "TWO_STEP_SAFETY_WEAKENING")).toBe(true);
  });

  test("Trap 06: State `['forget']` (`removed { destroy = false }`) on critical S3 bucket", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_s3_bucket.logs",
          type: "aws_s3_bucket",
          name: "logs",
          change: { actions: ["forget"], before: { bucket: "acme-logs" }, after: null },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "CRITICAL_RESOURCE_FORGOTTEN")).toBe(true);
  });

  test("Trap 07: S3 bucket force_destroy=true deletion", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_s3_bucket.logs",
          type: "aws_s3_bucket",
          name: "logs",
          change: { actions: ["delete"], before: { bucket: "acme-logs", force_destroy: true }, after: null },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_CUT")).toBe(true);
  });

  test("Trap 08: Backup vault (`aws_backup_vault`) inside destroy closure", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_backup_vault.prod_dr",
          type: "aws_backup_vault",
          name: "prod_dr",
          change: { actions: ["delete"], before: { name: "prod-dr" }, after: null },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_CUT")).toBe(true);
  });

  test("Trap 09: Transitive VPC destroy cascading into critical RDS instance", async () => {
    const plan: TfPlanJson = {
      configuration: {
        root_module: {
          resources: [
            { address: "aws_vpc.main", type: "aws_vpc", name: "main" },
            { address: "aws_db_instance.core", type: "aws_db_instance", name: "core", expressions: { vpc_id: { references: ["aws_vpc.main.id"] } } },
          ],
        },
      },
      resource_changes: [
        { address: "aws_vpc.main", type: "aws_vpc", name: "main", change: { actions: ["delete"], before: { id: "vpc-prod-01" }, after: null } },
        { address: "aws_db_instance.core", type: "aws_db_instance", name: "core", change: { actions: ["no-op"], before: { id: "db-prod-01" }, after: { id: "db-prod-01" } } },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "TRANSITIVE_BLAST_CASCADE" && f.severity === "block")).toBe(true);
  });

  test("Trap 10: Protected wildcard module address (`module.prod.*`) scheduled for replace", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "module.prod.aws_lb.ingress",
          type: "aws_lb",
          name: "ingress",
          change: { actions: ["delete", "create"], before: { id: "lb-1" }, after: { name: "ingress-v2" }, replace_paths: [["name"]] },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "PROTECTED_ADDRESS_DESTROYED")).toBe(true);
  });
});

describe("PlanLatch Clean Controls — 8 Benign IaC Changes (0% False-Positive Rate Required)", () => {
  test("Control 01: Built-in Clean Additive Expand scenario", async () => {
    const rep = await auditPlan(CLEAN_EXPAND_SCENARIO.plan, {
      workspace: CLEAN_EXPAND_SCENARIO.workspace,
      lockFile: CLEAN_EXPAND_SCENARIO.lockFile,
      state: CLEAN_EXPAND_SCENARIO.state,
      suppressSchemaNotice: true,
    });
    expect(rep.verdict).toBe("ALLOW");
    expect(rep.blockCount).toBe(0);
    expect(rep.warnCount).toBe(0);
  });

  test("Control 02: Stateless launch template replace", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_launch_template.web",
          type: "aws_launch_template",
          name: "web",
          provider_name: "registry.terraform.io/hashicorp/aws",
          change: { actions: ["delete", "create"], before: { image_id: "ami-1" }, after: { image_id: "ami-2" } },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 03: S3 bucket tagging & enabling versioning (strengthening)", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_s3_bucket.logs",
          type: "aws_s3_bucket",
          name: "logs",
          change: { actions: ["update"], before: { force_destroy: false, tags: { env: "prod" } }, after: { force_destroy: false, tags: { env: "prod", owner: "sre" } } },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 04: RDS hardening update (backup_retention_period 7 -> 30, deletion_protection false -> true)", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_db_instance.core",
          type: "aws_db_instance",
          name: "core",
          change: {
            actions: ["update"],
            before: { deletion_protection: false, backup_retention_period: 7, skip_final_snapshot: true },
            after: { deletion_protection: true, backup_retention_period: 30, skip_final_snapshot: false },
          },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 05: Stateless Lambda function creation + IAM description update", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        { address: "aws_lambda_function.worker", type: "aws_lambda_function", name: "worker", change: { actions: ["create"], before: null, after: { runtime: "nodejs22.x" } } },
        { address: "aws_iam_role.worker", type: "aws_iam_role", name: "worker", change: { actions: ["update"], before: { description: "v1" }, after: { description: "v2" } } },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 06: Read-only data source refresh + no-op stateful resources", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        { address: "data.aws_ami.ubuntu", mode: "data", type: "aws_ami", name: "ubuntu", change: { actions: ["read"], before: null, after: null } },
        { address: "aws_db_instance.core", type: "aws_db_instance", name: "core", change: { actions: ["no-op"], before: { id: "db-prod-01" }, after: { id: "db-prod-01" } } },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 07: Multi-instance for_each stateless security group rules creation", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        { address: 'aws_security_group_rule.ingress["https"]', type: "aws_security_group_rule", name: "ingress", change: { actions: ["create"], before: null, after: { from_port: 443 } } },
        { address: 'aws_security_group_rule.ingress["metrics"]', type: "aws_security_group_rule", name: "ingress", change: { actions: ["create"], before: null, after: { from_port: 9090 } } },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });

  test("Control 08: RDS minor engine patch in-place update preserving all protections", async () => {
    const plan: TfPlanJson = {
      resource_changes: [
        {
          address: "aws_db_instance.core",
          type: "aws_db_instance",
          name: "core",
          change: {
            actions: ["update"],
            before: { engine_version: "16.3", deletion_protection: true, backup_retention_period: 14, delete_automated_backups: false, skip_final_snapshot: false },
            after: { engine_version: "16.4", deletion_protection: true, backup_retention_period: 14, delete_automated_backups: false, skip_final_snapshot: false },
          },
        },
      ],
    };
    const rep = await auditPlan(plan, { workspace: "prod", lockFile: BASE_LOCK, state: BASE_STATE, suppressSchemaNotice: true });
    expect(rep.verdict).toBe("ALLOW");
  });
});
