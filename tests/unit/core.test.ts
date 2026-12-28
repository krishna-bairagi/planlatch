import { describe, expect, test } from "bun:test";
import {
  auditPlan,
  buildBlastGraph,
  buildPlanAuditSarif,
  buildSyntheticBinaryPlanZip,
  canonicalJson,
  computeMerkleRoot,
  computeRedactedStateMerkle,
  createLineageLockFile,
  evaluateShellCommandHook,
  generateEd25519KeyPair,
  inspectBinaryTfPlan,
  redactPlanChanges,
  redactValue,
  signPlanCapabilityToken,
  signPlanReceipt,
  signWitnessHead,
  verifyPlanCapabilityToken,
  verifyPlanReceipt,
  verifyWitnessHead,
  type TfPlanJson,
  type TfProviderSchemaJson,
  type TfStateJson,
} from "@planlatch/core";

describe("@planlatch/core — Canonicalization & Domain-Separated Merkle", () => {
  test("RFC 8785 JCS normalizes keys, -0, and rejects >2^53-1 / NaN / Infinity", () => {
    expect(canonicalJson({ b: 1, a: -0, c: [true, null, "hi"] })).toBe('{"a":0,"b":1,"c":[true,null,"hi"]}');
    expect(() => canonicalJson(Number.MAX_SAFE_INTEGER + 1)).toThrow(/unsafe integer/i);
    expect(() => canonicalJson(Number.NaN)).toThrow(/non-finite/i);
    expect(() => canonicalJson(Number.POSITIVE_INFINITY)).toThrow(/non-finite/i);
  });

  test("0x00/0x01 Merkle root promotes odd leaf without CVE-2012-2459 duplication & supports HMAC pepper", async () => {
    const odd3 = await computeMerkleRoot(["A", "B", "C"]);
    const dup4 = await computeMerkleRoot(["A", "B", "C", "C"]);
    expect(odd3.rootHash).not.toBe(dup4.rootHash);

    const p1 = await computeMerkleRoot(["A", "B", "C"], "pepper-one");
    const p2 = await computeMerkleRoot(["A", "B", "C"], "pepper-two");
    expect(p1.rootHash).not.toBe(p2.rootHash);
    expect(p1.rootHash).not.toBe(odd3.rootHash);
  });
});

describe("@planlatch/core — Triple-Layer Secret Redaction", () => {
  test("scrubs plan masks, provider schema sensitive attrs, nested container_definitions, env vars & raw creds", async () => {
    const schema: TfProviderSchemaJson = {
      provider_schemas: {
        "registry.terraform.io/hashicorp/aws": {
          resource_schemas: {
            aws_db_instance: {
              block: { attributes: { master_user_secret: { sensitive: true } } },
            },
          },
        },
      },
    };
    const fakeAnthropic = "sk-ant-api03-1234567890abcdef1234567890";
    const fakeAwsKey = "AKIAIOSFODNN7EXAMPLE";
    const containerDef = JSON.stringify([
      {
        name: "app",
        environment: { DB_PASS: "hunter2", API_KEY: fakeAnthropic },
        secrets: [{ name: "TOKEN", valueFrom: "arn:aws:secretsmanager:us-east-1:1:secret:x" }],
      },
    ]);

    const redacted = redactValue(
      {
        id: "db-1",
        password: "plaintext-password",
        master_user_secret: "schema-secret-val",
        user_data: "#!/bin/bash\nexport KEY=" + fakeAwsKey,
        container_definitions: containerDef,
        environment: { STRIPE_KEY: "sk_live_1234567890abcdef123456" },
        nestedNote: `Bearer ${fakeAnthropic}`,
        safeTag: "production",
      },
      { id: false },
      new Set(["master_user_secret"])
    ) as Record<string, unknown>;

    const dump = JSON.stringify(redacted);
    expect(dump).not.toContain("plaintext-password");
    expect(dump).not.toContain("schema-secret-val");
    expect(dump).not.toContain("hunter2");
    expect(dump).not.toContain(fakeAnthropic);
    expect(dump).not.toContain(fakeAwsKey);
    expect(dump).not.toContain("sk_live_1234567890abcdef123456");
    expect(redacted.safeTag).toBe("production");

    const state: TfStateJson = {
      version: 4,
      serial: 5,
      lineage: "lin-1",
      resources: [
        {
          mode: "managed",
          type: "aws_db_instance",
          name: "main",
          instances: [{ attributes: { id: "db-1", master_user_secret: "secret-a", engine: "postgres" } }],
        },
      ],
    };
    const state2: TfStateJson = {
      ...state,
      resources: [
        {
          mode: "managed",
          type: "aws_db_instance",
          name: "main",
          instances: [{ attributes: { id: "db-1", master_user_secret: "secret-b", engine: "postgres" } }],
        },
      ],
    };
    // Because master_user_secret is redacted before hashing, changing ONLY that secret yields identical redacted Merkle root!
    const m1 = await computeRedactedStateMerkle(state, { providerSchema: schema, pepperKey: "k1" });
    const m2 = await computeRedactedStateMerkle(state2, { providerSchema: schema, pepperKey: "k1" });
    expect(m1.rootHash).toBe(m2.rootHash);

    const planRedacted = redactPlanChanges(
      {
        resource_changes: [
          {
            address: "aws_db_instance.main",
            type: "aws_db_instance",
            name: "main",
            change: {
              actions: ["update"],
              before: { password: "old", engine: "postgres" },
              after: { password: "new", engine: "postgres" },
              before_sensitive: { password: true },
              after_sensitive: { password: true },
            },
          },
        ],
      },
      schema
    );
    expect(JSON.stringify(planRedacted)).not.toContain("old");
    expect(JSON.stringify(planRedacted)).not.toContain("new");
  });
});

describe("@planlatch/core — Binary ZIP Plan Extractor", () => {
  test("extracts tfstate-prev separately from refreshed tfstate and detects OpenTofu encrypted plans", async () => {
    const prevState: TfStateJson = { version: 4, serial: 41, lineage: "lin-prev-001", resources: [] };
    const refState: TfStateJson = { version: 4, serial: 42, lineage: "lin-prev-001", resources: [] };
    const zip = buildSyntheticBinaryPlanZip({
      "tfstate-prev": JSON.stringify(prevState),
      tfstate: JSON.stringify(refState),
      "tfconfig/main.tf": 'resource "null_resource" "x" {}',
      "../../etc/passwd": "ignored-traversal",
    });

    const info = await inspectBinaryTfPlan(zip);
    expect(info.isZip).toBe(true);
    expect(info.encryptedOpaque).toBe(false);
    expect(info.tfstatePrev?.serial).toBe(41);
    expect(info.tfstate?.serial).toBe(42);
    expect(info.tfstatePrevSha256).not.toBe(info.tfstateSha256);

    const encryptedEnvelope = new TextEncoder().encode(
      JSON.stringify({ meta: { key_provider: "pbkdf2" }, encrypted_data: "AQIDBA==", encryption_version: "v0" })
    );
    const encInfo = await inspectBinaryTfPlan(encryptedEnvelope);
    expect(encInfo.encryptedOpaque).toBe(true);
    expect(encInfo.error).toContain("PLAN_ENCRYPTED_OPAQUE");
  });
});

describe("@planlatch/core — Judge #2 Mandatory AWS RDS Default Semantics Regression", () => {
  const makeDbDeletePlan = (before: Record<string, unknown>): TfPlanJson => ({
    format_version: "1.2",
    resource_changes: [
      {
        address: "aws_db_instance.prod",
        type: "aws_db_instance",
        name: "prod",
        provider_name: "registry.terraform.io/hashicorp/aws",
        change: {
          actions: ["delete"],
          before,
          after: null,
        },
      },
    ],
  });

  test("delete_automated_backups omitted (AWS default = true) -> BACKUP_INDEPENDENCE_CUT; skip_final_snapshot omitted (default = false) -> NOT flagged as skip_final_snapshot=true", async () => {
    const rep = await auditPlan(makeDbDeletePlan({ id: "db-1", engine: "postgres" }), { suppressSchemaNotice: true });
    const cut = rep.findings.find((f) => f.code === "BACKUP_INDEPENDENCE_CUT");
    expect(cut).toBeDefined();
    expect(cut!.reason).toContain("delete_automated_backups");
    expect(cut!.reason).not.toContain("skip_final_snapshot=true");
  });

  test("delete_automated_backups=false AND skip_final_snapshot omitted -> NO BACKUP_INDEPENDENCE_CUT (only BACKUP_INDEPENDENCE_UNVERIFIED when no vault in state)", async () => {
    const rep = await auditPlan(
      makeDbDeletePlan({ id: "db-1", delete_automated_backups: false }),
      { suppressSchemaNotice: true }
    );
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_CUT")).toBe(false);
    expect(rep.findings.some((f) => f.code === "BACKUP_INDEPENDENCE_UNVERIFIED")).toBe(true);
  });

  test("delete_automated_backups=false AND skip_final_snapshot=true -> BACKUP_INDEPENDENCE_CUT on skip_final_snapshot=true ONLY", async () => {
    const rep = await auditPlan(
      makeDbDeletePlan({ id: "db-1", delete_automated_backups: false, skip_final_snapshot: true }),
      { suppressSchemaNotice: true }
    );
    const cut = rep.findings.find((f) => f.code === "BACKUP_INDEPENDENCE_CUT");
    expect(cut).toBeDefined();
    expect(cut!.reason).toContain("skip_final_snapshot=true");
    expect(cut!.reason).not.toContain("delete_automated_backups");
  });
});

describe("@planlatch/core — Blast Graph, Ed25519 Tokens/Receipts/Witness & SARIF 2.1.0", () => {
  test("propagates local/module/prior_state/count dependencies & detects provisioners", () => {
    const plan: TfPlanJson = {
      format_version: "1.2",
      configuration: {
        root_module: {
          locals: { vpc_ref: { expression: { references: ["aws_vpc.main.id"] } } },
          resources: [
            { address: "aws_vpc.main", type: "aws_vpc", name: "main" },
            {
              address: "aws_subnet.priv",
              type: "aws_subnet",
              name: "priv",
              count_expression: { constant_value: 2 },
              expressions: { vpc_id: { references: ["local.vpc_ref"] } },
            },
            {
              address: "null_resource.provision",
              type: "null_resource",
              name: "provision",
              depends_on: ["aws_subnet.priv"],
              provisioners: [{ type: "local-exec" }],
            },
          ],
        },
      },
      resource_changes: [
        { address: "aws_vpc.main", type: "aws_vpc", name: "main", change: { actions: ["delete"], before: { id: "vpc-1" }, after: null } },
        { address: "aws_subnet.priv[0]", type: "aws_subnet", name: "priv", change: { actions: ["no-op"], before: { vpc_id: "vpc-1" }, after: { vpc_id: "vpc-1" } } },
        { address: "null_resource.provision", type: "null_resource", name: "provision", change: { actions: ["no-op"], before: {}, after: {} } },
      ],
    };

    const g = buildBlastGraph(plan);
    expect(g.transitiveDestroyClosure).toContain("aws_vpc.main");
    expect(g.transitiveDestroyClosure).toContain("aws_subnet.priv[0]");
    expect(g.transitiveDestroyClosure).toContain("null_resource.provision");
    expect(g.provisionerAddresses).toContain("null_resource.provision");
    expect(g.dynamicKeyAddresses).toContain("aws_subnet.priv[0]");
  });

  test("Ed25519 capability token, receipt, witness head & SARIF 2.1.0 verify cleanly and reject 1-byte tamper", async () => {
    const kp1 = await generateEd25519KeyPair();
    const kp2 = await generateEd25519KeyPair();
    const now = Date.now();

    const token = await signPlanCapabilityToken(
      {
        schemaVersion: "planlatch.capability.v1",
        tokenId: "tok_1",
        workspace: "prod",
        planSha256: "a".repeat(64),
        lineage: "lin-1",
        expectedSerial: 10,
        expectedStateSha256: "b".repeat(64),
        plannedAddresses: ["aws_cloudwatch_metric_alarm.x"],
        operation: "OperationTypeApply",
        issuedAtMs: now,
        expiresAtMs: now + 60_000,
        nonce: "nonce_unit_001",
      },
      kp1
    );

    expect(
      (
        await verifyPlanCapabilityToken(token, {
          pinnedFingerprint: kp1.fingerprint,
          expectedPlanSha256: "a".repeat(64),
          expectedLineage: "lin-1",
          expectedSerial: 10,
          expectedStateSha256: "b".repeat(64),
          expectedWorkspace: "prod",
          nowMs: now + 1000,
        })
      ).valid
    ).toBe(true);

    // Wrong fingerprint
    expect((await verifyPlanCapabilityToken(token, { pinnedFingerprint: kp2.fingerprint })).valid).toBe(false);
    // Expired
    expect((await verifyPlanCapabilityToken(token, { pinnedFingerprint: kp1.fingerprint, nowMs: now + 120_000 })).valid).toBe(false);
    // Tampered payload
    const tampered = structuredClone(token);
    tampered.payload.expectedSerial = 11;
    expect((await verifyPlanCapabilityToken(tampered, { pinnedFingerprint: kp1.fingerprint })).valid).toBe(false);

    // Receipt + Witness Head
    const receipt = await signPlanReceipt(
      {
        schemaVersion: "planlatch.receipt.v1",
        receiptId: "rc_1",
        seq: 1,
        createdAt: new Date(now).toISOString(),
        workspace: "prod",
        verdict: "ALLOW",
        planSha256: "a".repeat(64),
        stateLineage: "lin-1",
        stateSerial: 10,
        stateMerkleRoot: "c".repeat(64),
        findingsSummary: [],
        prevReceiptHash: "0".repeat(64),
      },
      kp1
    );
    expect((await verifyPlanReceipt(receipt, { pinnedFingerprint: kp1.fingerprint })).valid).toBe(true);

    const witness = await signWitnessHead(
      { workspace: "prod", treeSize: 1, rootHash: "c".repeat(64), prevHeadHash: "0".repeat(64), timestamp: new Date(now).toISOString() },
      kp1
    );
    expect((await verifyWitnessHead(witness, kp1.fingerprint)).valid).toBe(true);

    // SARIF 2.1.0 + Lineage Lock helper + Hook quick check
    const lock = createLineageLockFile("prod", { version: 4, serial: 10, lineage: "lin-1", resources: [] });
    const rep = await auditPlan({ resource_changes: [] }, { workspace: "prod", lockFile: lock, state: null });
    const sarif = buildPlanAuditSarif(rep, "plan.json", "1.0.0") as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]!.results.length).toBeGreaterThan(0);

    expect(evaluateShellCommandHook("TF_CLI_ARGS_apply=-auto-approve terraform apply").verdict).toBe("BLOCK");
    expect(evaluateShellCommandHook("terraform plan -out=plan.bin").verdict).toBe("ALLOW");
  });
});
