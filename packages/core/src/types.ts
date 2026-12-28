/**
 * PlanLatch v1.0.0 — Core Types for Terraform & OpenTofu State-Lineage,
 * Backup-Independence Blast-Radius & Ed25519 Apply Airlock.
 */

export type TfAction = "no-op" | "create" | "read" | "update" | "delete" | "forget";

export interface TfResourceChange {
  address: string;
  module_address?: string;
  mode?: "managed" | "data";
  type: string;
  name: string;
  index?: string | number;
  provider_name?: string;
  action_reason?: string;
  previous_address?: string;
  change: {
    actions: TfAction[];
    before: Record<string, unknown> | null;
    after: Record<string, unknown> | null;
    after_unknown?: Record<string, unknown> | boolean;
    before_sensitive?: Record<string, unknown> | boolean;
    after_sensitive?: Record<string, unknown> | boolean;
    replace_paths?: Array<Array<string | number>>;
  };
}

export interface TfStateResourceInstance {
  index_key?: string | number;
  attributes?: Record<string, unknown>;
  sensitive_attributes?: unknown[];
  dependencies?: string[];
}

export interface TfStateResource {
  module?: string;
  mode: "managed" | "data";
  type: string;
  name: string;
  provider?: string;
  instances?: TfStateResourceInstance[];
}

export interface TfStateJson {
  version: number;
  terraform_version?: string;
  serial: number;
  lineage: string;
  outputs?: Record<string, unknown>;
  resources?: TfStateResource[];
}

export interface TfConfigExpression {
  constant_value?: unknown;
  references?: string[];
}

export interface TfConfigResource {
  address: string;
  mode?: "managed" | "data";
  type: string;
  name: string;
  provider_config_key?: string;
  expressions?: Record<string, TfConfigExpression>;
  depends_on?: string[];
  provisioners?: Array<{ type: string; expressions?: Record<string, TfConfigExpression> }>;
  count_expression?: TfConfigExpression;
  for_each_expression?: TfConfigExpression;
}

export interface TfConfigModule {
  resources?: TfConfigResource[];
  locals?: Record<string, { expression?: TfConfigExpression }>;
  outputs?: Record<string, { expression?: TfConfigExpression }>;
  module_calls?: Record<
    string,
    {
      source?: string;
      expressions?: Record<string, TfConfigExpression>;
      module?: TfConfigModule;
    }
  >;
}

export interface TfPlanJson {
  format_version?: string;
  terraform_version?: string;
  planned_values?: {
    root_module?: {
      resources?: Array<{ address: string; type: string; name: string; values?: Record<string, unknown> }>;
      child_modules?: Array<{ address: string; resources?: Array<{ address: string; type: string; name: string; values?: Record<string, unknown> }> }>;
    };
  };
  prior_state?: {
    values?: {
      root_module?: {
        resources?: Array<{ address: string; type: string; name: string; values?: Record<string, unknown> }>;
        child_modules?: Array<{ address: string; resources?: Array<{ address: string; type: string; name: string; values?: Record<string, unknown> }> }>;
      };
    };
  };
  resource_changes?: TfResourceChange[];
  configuration?: {
    root_module?: TfConfigModule;
  };
}

export interface TfProviderSchemaJson {
  format_version?: string;
  provider_schemas?: Record<
    string,
    {
      resource_schemas?: Record<
        string,
        {
          block?: {
            attributes?: Record<string, { sensitive?: boolean; type?: unknown }>;
            block_types?: Record<string, unknown>;
          };
        }
      >;
    }
  >;
}

/** Multi-workspace git-committed `.planlatch/lineage.lock` (ZERO secrets!). */
export interface WorkspaceLineageEntry {
  lineage: string;
  minSerial: number;
  expectedResourceCountMin?: number;
  protectedAddresses?: string[];
  environmentTier?: "production" | "staging" | "development";
  updatedAt?: string;
}

export interface LineageLockFile {
  schemaVersion: "planlatch.lineage.v1";
  workspaces: Record<string, WorkspaceLineageEntry>;
}

export type PlanFindingCode =
  | "STATE_EMPTY_OR_AMNESIA"
  | "STATE_LINEAGE_MISMATCH"
  | "STATE_SERIAL_ROLLBACK"
  | "PROTECTED_ADDRESS_DESTROYED"
  | "CRITICAL_STATEFUL_DESTROY"
  | "BACKUP_INDEPENDENCE_CUT"
  | "BACKUP_INDEPENDENCE_UNVERIFIED"
  | "TWO_STEP_SAFETY_WEAKENING"
  | "CRITICAL_RESOURCE_FORGOTTEN"
  | "TRANSITIVE_BLAST_CASCADE"
  | "UNMODELED_PROVISIONER"
  | "UNMODELED_PROVIDER_SIDE_EFFECT"
  | "SCHEMA_UNAVAILABLE"
  | "OVER_APPROX_DYNAMIC_KEY"
  | "UNRESOLVED_REF"
  | "PLAN_ENCRYPTED_OPAQUE"
  | "ENCRYPTED_STATE_BLIND"
  | "STATE_PLAN_DIVERGENCE";

export type PlanVerdict = "ALLOW" | "HOLD_APPROVAL" | "BLOCK";

export interface PlanFinding {
  code: PlanFindingCode;
  severity: "block" | "warn" | "info";
  address: string;
  resourceType?: string;
  reason: string;
  remediation: string;
  cascadeClosure?: string[];
}

export interface BlastGraphEdge {
  from: string;
  to: string;
  kind: "expression_ref" | "depends_on" | "prior_state_id_ref" | "local_or_module_ref" | "backup_fault_domain";
  attribute?: string;
}

export interface BlastGraphAnalysis {
  nodes: string[];
  edges: BlastGraphEdge[];
  directDeletes: string[];
  directReplaces: string[];
  directForgets: string[];
  transitiveDestroyClosure: string[];
  provisionerAddresses: string[];
  dynamicKeyAddresses: string[];
  unresolvedRefs: Array<{ from: string; ref: string }>;
}

export interface PlanAuditReport {
  schemaVersion: "planlatch.audit.v1";
  verdict: PlanVerdict;
  riskScore: number;
  workspace: string;
  planSha256: string;
  stateLineage?: string;
  stateSerial?: number;
  stateSha256?: string;
  blockCount: number;
  warnCount: number;
  infoCount: number;
  plannedAddresses: string[];
  graph: BlastGraphAnalysis;
  findings: PlanFinding[];
  /** Informational telemetry ONLY — never a primary security gate. */
  telemetry: {
    totalResourceChanges: number;
    deleteCount: number;
    replaceCount: number;
    updateCount: number;
    createCount: number;
    forgetCount: number;
    jaccardInfoRatio?: number;
  };
}

export interface PlanCapabilityPayload {
  schemaVersion: "planlatch.capability.v1";
  tokenId: string;
  workspace: string;
  planSha256: string;
  lineage: string;
  expectedSerial: number;
  expectedStateSha256: string;
  plannedAddresses: string[];
  operation: "OperationTypeApply";
  issuedAtMs: number;
  expiresAtMs: number;
  nonce: string;
  approverNote?: string;
}

export interface SignedPlanCapabilityToken {
  payload: PlanCapabilityPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface PlanWitnessHead {
  schemaVersion: "planlatch.witness.v1";
  workspace: string;
  treeSize: number;
  rootHash: string;
  prevHeadHash: string;
  timestamp: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface PlanReceiptPayload {
  schemaVersion: "planlatch.receipt.v1";
  receiptId: string;
  seq: number;
  createdAt: string;
  workspace: string;
  verdict: PlanVerdict;
  planSha256: string;
  stateLineage: string | null;
  stateSerial: number | null;
  stateMerkleRoot: string | null;
  findingsSummary: Array<{ code: PlanFindingCode; severity: string; address: string }>;
  prevReceiptHash: string;
}

export interface SignedPlanReceipt {
  payload: PlanReceiptPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}
