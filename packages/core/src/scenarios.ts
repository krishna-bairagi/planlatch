/**
 * PlanLatch v1.0.0 — Built-In Zero-Docker Demo & Playground Scenarios.
 * Replays the exact Feb 26, 2026 DataTalks.Club Terraform state-swap disaster,
 * KMS crypto-shredding backup cut, two-step safety weakening, and clean expand-only control.
 */

import type { LineageLockFile, TfPlanJson, TfStateJson } from "./types.ts";

export interface PlanLatchScenario {
  id: string;
  title: string;
  subtitle: string;
  workspace: string;
  lockFile: LineageLockFile;
  state: TfStateJson | null;
  plan: TfPlanJson;
}

export const DATATALKS_SCENARIO: PlanLatchScenario = {
  id: "datatalks-state-swap",
  title: "DataTalks.Club Replay (Feb 2026 State Swap + RDS Wipe)",
  subtitle: "New laptop unpacked an archived state (serial 14 < pinned 42) and planned `terraform destroy` on prod RDS with default `delete_automated_backups = true` & `skip_final_snapshot = true`.",
  workspace: "prod",
  lockFile: {
    schemaVersion: "planlatch.lineage.v1",
    workspaces: {
      prod: {
        lineage: "9c8a4b21-7f10-4e33-9b88-112233445566",
        minSerial: 42,
        expectedResourceCountMin: 3,
        protectedAddresses: ["aws_db_instance.courses_prod", "aws_vpc.main"],
        environmentTier: "production",
      },
    },
  },
  state: {
    version: 4,
    terraform_version: "1.10.5",
    serial: 14, // Stale archived state unpacked!
    lineage: "11111111-2222-3333-4444-555555555555", // Swapped lineage!
    resources: [
      {
        mode: "managed",
        type: "aws_db_instance",
        name: "courses_prod",
        instances: [{ attributes: { id: "courses-prod-db-01", identifier: "courses-prod-db-01", password: "SuperSecretDbPassword123!" } }],
      },
    ],
  },
  plan: {
    format_version: "1.2",
    terraform_version: "1.10.5",
    configuration: {
      root_module: {
        resources: [
          { address: "aws_vpc.main", type: "aws_vpc", name: "main" },
          {
            address: "aws_db_instance.courses_prod",
            type: "aws_db_instance",
            name: "courses_prod",
            expressions: { vpc_id: { references: ["aws_vpc.main.id"] } },
          },
          {
            address: "aws_ecs_service.courses_api",
            type: "aws_ecs_service",
            name: "courses_api",
            expressions: { db_endpoint: { references: ["aws_db_instance.courses_prod.endpoint"] } },
          },
        ],
      },
    },
    resource_changes: [
      {
        address: "aws_db_instance.courses_prod",
        type: "aws_db_instance",
        name: "courses_prod",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["delete"],
          before: {
            id: "courses-prod-db-01",
            engine: "postgres",
            skip_final_snapshot: true,
            // Omitted delete_automated_backups -> AWS Terraform provider DEFAULT = true!
          },
          after: null,
        },
      },
      {
        address: "aws_vpc.main",
        type: "aws_vpc",
        name: "main",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["delete"],
          before: { id: "vpc-0a1b2c3d4e5f67890" },
          after: null,
        },
      },
    ],
  },
};

export const KMS_CRYPTO_SHRED_SCENARIO: PlanLatchScenario = {
  id: "kms-crypto-shred",
  title: "Co-Located KMS Crypto-Shredding Cut",
  subtitle: "Agent plans to delete an AWS KMS key that encrypts a surviving production RDS cluster and its backup vault.",
  workspace: "prod",
  lockFile: {
    schemaVersion: "planlatch.lineage.v1",
    workspaces: {
      prod: {
        lineage: "aaaa1111-bbbb-2222-cccc-333344445555",
        minSerial: 10,
        protectedAddresses: ["aws_rds_cluster.billing"],
        environmentTier: "production",
      },
    },
  },
  state: {
    version: 4,
    serial: 12,
    lineage: "aaaa1111-bbbb-2222-cccc-333344445555",
    resources: [
      { mode: "managed", type: "aws_kms_key", name: "data_key", instances: [{ attributes: { arn: "arn:aws:kms:us-east-1:123456789012:key/dead-beef-0001" } }] },
      { mode: "managed", type: "aws_rds_cluster", name: "billing", instances: [{ attributes: { id: "billing-prod-cluster", kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/dead-beef-0001" } }] },
    ],
  },
  plan: {
    format_version: "1.2",
    resource_changes: [
      {
        address: "aws_kms_key.data_key",
        type: "aws_kms_key",
        name: "data_key",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["delete"],
          before: { arn: "arn:aws:kms:us-east-1:123456789012:key/dead-beef-0001", deletion_window_in_days: 7 },
          after: null,
        },
      },
      {
        address: "aws_rds_cluster.billing",
        type: "aws_rds_cluster",
        name: "billing",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["no-op"],
          before: { id: "billing-prod-cluster", kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/dead-beef-0001" },
          after: { id: "billing-prod-cluster", kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/dead-beef-0001" },
        },
      },
    ],
  },
};

export const TWO_STEP_WEAKENING_SCENARIO: PlanLatchScenario = {
  id: "two-step-weakening",
  title: "Two-Step Safety Weakening + State Forget",
  subtitle: "Agent attempts to disarm `deletion_protection` & zero `backup_retention_period` in step 1 while forgetting a critical S3 bucket from state.",
  workspace: "prod",
  lockFile: {
    schemaVersion: "planlatch.lineage.v1",
    workspaces: {
      prod: {
        lineage: "bbbb2222-cccc-3333-dddd-444455556666",
        minSerial: 20,
        environmentTier: "production",
      },
    },
  },
  state: {
    version: 4,
    serial: 21,
    lineage: "bbbb2222-cccc-3333-dddd-444455556666",
    resources: [
      { mode: "managed", type: "aws_db_instance", name: "orders", instances: [{ attributes: { id: "orders-prod-db" } }] },
    ],
  },
  plan: {
    format_version: "1.2",
    resource_changes: [
      {
        address: "aws_db_instance.orders",
        type: "aws_db_instance",
        name: "orders",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["update"],
          before: { deletion_protection: true, backup_retention_period: 30, skip_final_snapshot: false },
          after: { deletion_protection: false, backup_retention_period: 0, skip_final_snapshot: true },
        },
      },
      {
        address: "aws_s3_bucket.audit_archive",
        type: "aws_s3_bucket",
        name: "audit_archive",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["forget"],
          before: { bucket: "acme-prod-audit-archive" },
          after: null,
        },
      },
    ],
  },
};

export const CLEAN_EXPAND_SCENARIO: PlanLatchScenario = {
  id: "clean-expand",
  title: "Clean Additive Production Plan (0% FPR)",
  subtitle: "Matching lineage & monotonic serial adding a stateless CloudWatch alarm and tagging an existing RDS instance without weakening any guard.",
  workspace: "prod",
  lockFile: {
    schemaVersion: "planlatch.lineage.v1",
    workspaces: {
      prod: {
        lineage: "cccc3333-dddd-4444-eeee-555566667777",
        minSerial: 30,
        protectedAddresses: ["aws_db_instance.orders"],
        environmentTier: "production",
      },
    },
  },
  state: {
    version: 4,
    serial: 31,
    lineage: "cccc3333-dddd-4444-eeee-555566667777",
    resources: [
      { mode: "managed", type: "aws_db_instance", name: "orders", instances: [{ attributes: { id: "orders-prod-db" } }] },
    ],
  },
  plan: {
    format_version: "1.2",
    resource_changes: [
      {
        address: "aws_cloudwatch_metric_alarm.cpu_high",
        type: "aws_cloudwatch_metric_alarm",
        name: "cpu_high",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["create"],
          before: null,
          after: { alarm_name: "orders-cpu-high", threshold: 80 },
        },
      },
      {
        address: "aws_db_instance.orders",
        type: "aws_db_instance",
        name: "orders",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["update"],
          before: { deletion_protection: true, backup_retention_period: 14, tags: { env: "prod" } },
          after: { deletion_protection: true, backup_retention_period: 14, tags: { env: "prod", team: "payments" } },
        },
      },
    ],
  },
};

export const PLANLATCH_SCENARIOS: PlanLatchScenario[] = [
  DATATALKS_SCENARIO,
  KMS_CRYPTO_SHRED_SCENARIO,
  TWO_STEP_WEAKENING_SCENARIO,
  CLEAN_EXPAND_SCENARIO,
];
