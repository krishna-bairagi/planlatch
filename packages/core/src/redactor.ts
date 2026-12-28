/**
 * PlanLatch v1.0.0 — Hardened Triple-Layer Secret Redaction for Terraform State & Plans.
 *
 * Hardened against Red-Team P0-3 & P1-4:
 *   1. `before_sensitive` / `after_sensitive` boolean masks in `tfplan.json` AND `sensitive_attributes` path descriptors in `tfstate`!
 *   2. Recursive `providers schema -json` attribute & `block_types` `sensitive: true` declarations!
 *   3. AWS ECS / K8s / CodeBuild / Cloud Run `{ name, value }` arrays inside `environment`/`secrets`/`env`/`environment_variable`/`container_definitions`!
 *   4. Expanded high-risk IaC keys (`custom_data`, `metadata_startup_script`, `kubeconfig`, `client_key`, `registry_auth`, etc.),
 *      linear-time credential URI scanning (zero ReDoS!), propagated recursion depth, and `__proto__`-safe object construction.
 */

import { canonicalJson, computeMerkleRoot } from "./canonical.ts";
import type { TfPlanJson, TfProviderSchemaJson, TfStateJson } from "./types.ts";

const SENSITIVE_KEY_RE =
  /(?:password|passwd|pwd|passphrase|secret|token|api_?key|private_?key|client_?secret|client_?key|access_?key|session_?token|connection_?string|database_?url|user_?data|user_?data_?base64|custom_?data|metadata_?startup_?script|cloud_?init|kubeconfig|cluster_?ca_?certificate|credentials|auth_?header|authorization|cookie|signing_?key|master_?key|master_?auth|encryption_?key|webhook_?secret|docker_?config|registry_?auth|shared_?access_?key|account_?key|binary_?data)/i;

const ENV_ARRAY_CONTAINERS = new Set([
  "environment",
  "environments",
  "env",
  "environment_variable",
  "environment_variables",
  "secrets",
  "secure_environment_variables",
  "variables",
]);

const NESTED_JSON_KEYS_RE =
  /(?:container_definitions|task_definition|policy|assume_role_policy|inline_policy|environment|variables|template|rendered|body|document|data_json|config|spec|manifest|launch_template_data|cloud_init)/i;

const RAW_CRED_TOKEN_RE =
  /(?:sk-ant-(?:api03|admin01|oat01)-[A-Za-z0-9_-]{16,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{16,}|glpat-[A-Za-z0-9_-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9_-]{20,}|(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{16,}|(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const URI_SCHEMES = ["postgres://", "postgresql://", "mysql://", "mongodb://", "mongodb+srv://", "redis://", "rediss://", "amqp://", "amqps://"];

const REDACTED = "[REDACTED_BY_PLANLATCH]";

/** Linear-time O(n) check for embedded `scheme://user:pass@host` credentials (zero regex backtracking!). */
function hasCredentialUri(str: string): boolean {
  const lower = str.toLowerCase();
  for (const scheme of URI_SCHEMES) {
    let idx = lower.indexOf(scheme);
    while (idx !== -1) {
      const start = idx + scheme.length;
      let end = start;
      while (end < str.length) {
        const ch = str.charCodeAt(end);
        if (ch <= 32 || ch === 34 || ch === 39 || ch === 47) break; // whitespace, quote, or '/'
        end++;
      }
      const authority = str.slice(start, end);
      const atPos = authority.indexOf("@");
      const colonPos = authority.indexOf(":");
      if (atPos > 0 && colonPos > 0 && colonPos < atPos) return true;
      idx = lower.indexOf(scheme, end);
    }
  }
  return false;
}

function containsRawCredential(val: string): boolean {
  return RAW_CRED_TOKEN_RE.test(val) || hasCredentialUri(val);
}

interface SchemaBlockShape {
  attributes?: Record<string, { sensitive?: boolean; type?: unknown }>;
  block_types?: Record<string, { block?: SchemaBlockShape }>;
}

function collectBlockSensitiveAttrs(block: SchemaBlockShape | undefined, into: Set<string>, depth = 0): void {
  if (!block || depth > 12) return;
  for (const [attrName, meta] of Object.entries(block.attributes ?? {})) {
    if (meta?.sensitive === true) into.add(attrName);
  }
  for (const bt of Object.values(block.block_types ?? {})) {
    if (bt && typeof bt === "object" && "block" in bt) {
      collectBlockSensitiveAttrs(bt.block, into, depth + 1);
    }
  }
}

function collectSchemaSensitiveAttrs(providerSchema?: TfProviderSchemaJson): Map<string, Set<string>> {
  const byType = new Map<string, Set<string>>();
  if (!providerSchema?.provider_schemas) return byType;
  for (const prov of Object.values(providerSchema.provider_schemas)) {
    for (const [resType, schema] of Object.entries(prov.resource_schemas ?? {})) {
      const set = byType.get(resType) ?? new Set<string>();
      collectBlockSensitiveAttrs(schema.block as SchemaBlockShape | undefined, set);
      if (set.size > 0) byType.set(resType, set);
    }
  }
  return byType;
}

/**
 * Converts Terraform state `sensitive_attributes` path descriptors
 * (e.g., `[[{"type":"get_attr","value":"value"}], [{"type":"get_attr","value":"data"}]]`)
 * into a nested boolean mask compatible with `redactValue()`.
 */
function buildMaskFromStateSensitivePaths(sensitivePaths?: unknown[]): Record<string, unknown> {
  const root: Record<string, unknown> = Object.create(null);
  if (!Array.isArray(sensitivePaths)) return root;
  for (const path of sensitivePaths) {
    if (!Array.isArray(path) || path.length === 0) continue;
    const steps: string[] = [];
    for (const seg of path) {
      if (seg && typeof seg === "object" && "value" in seg && typeof (seg as { value?: unknown }).value === "string") {
        steps.push((seg as { value: string }).value);
      } else if (typeof seg === "string") {
        steps.push(seg);
      }
    }
    if (steps.length === 0) continue;
    let cur: Record<string, unknown> = root;
    for (let i = 0; i < steps.length - 1; i++) {
      const k = steps[i]!;
      if (k === "__proto__" || k === "constructor" || k === "prototype") break;
      if (!Object.hasOwn(cur, k) || typeof cur[k] !== "object" || cur[k] === null) {
        cur[k] = Object.create(null);
      }
      cur = cur[k] as Record<string, unknown>;
    }
    const last = steps[steps.length - 1]!;
    if (last !== "__proto__" && last !== "constructor" && last !== "prototype") {
      cur[last] = true;
    }
  }
  return root;
}

function scrubNestedJsonString(key: string, val: string, schemaSensitiveAttrs: Set<string> | undefined, depth: number): string {
  const trimmed = val.trim();
  if ((trimmed.startsWith("[") || trimmed.startsWith("{")) && NESTED_JSON_KEYS_RE.test(key)) {
    if (trimmed.length > 1_048_576) {
      // Fail closed on oversized nested JSON secret containers instead of passing through unredacted!
      return REDACTED;
    }
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const scrubbed = redactValue(parsed, false, schemaSensitiveAttrs, key, depth + 1);
      return JSON.stringify(scrubbed);
    } catch {
      // Fall through to raw credential check
    }
  }
  if (containsRawCredential(val)) return REDACTED;
  return val;
}

function isNameValuePair(obj: Record<string, unknown>): boolean {
  return typeof obj.name === "string" && (Object.hasOwn(obj, "value") || Object.hasOwn(obj, "valueFrom"));
}

export function redactValue(
  value: unknown,
  sensitiveMask: unknown = false,
  schemaSensitiveAttrs?: Set<string>,
  currentKey = "",
  depth = 0
): unknown {
  if (sensitiveMask === true) return REDACTED;
  if (value === null || value === undefined) return value;
  if (depth > 16) return "[MAX_DEPTH_REDACTED]";

  if (typeof value === "string") {
    if (SENSITIVE_KEY_RE.test(currentKey)) return REDACTED;
    return scrubNestedJsonString(currentKey, value, schemaSensitiveAttrs, depth);
  }
  if (typeof value !== "object") return value;

  if (Array.isArray(value)) {
    const maskArr = Array.isArray(sensitiveMask) ? sensitiveMask : [];
    const inEnvArray = ENV_ARRAY_CONTAINERS.has(currentKey.toLowerCase());
    return value.map((item, idx) => {
      // Handle AWS ECS / CodeBuild / K8s / Cloud Run `{ name: "...", value: "..." }` arrays!
      if (inEnvArray && item && typeof item === "object" && !Array.isArray(item) && isNameValuePair(item as Record<string, unknown>)) {
        const pair = item as Record<string, unknown>;
        const outPair: Record<string, unknown> = Object.create(null);
        for (const [pk, pv] of Object.entries(pair)) {
          if (pk === "value") {
            // Unconditionally redact env/secret array values inside container/job specs!
            outPair[pk] = REDACTED;
          } else {
            outPair[pk] = redactValue(pv, undefined, schemaSensitiveAttrs, pk, depth + 1);
          }
        }
        return outPair;
      }
      return redactValue(item, maskArr[idx], schemaSensitiveAttrs, currentKey, depth + 1);
    });
  }

  const obj = value as Record<string, unknown>;
  const maskObj =
    sensitiveMask && typeof sensitiveMask === "object" && !Array.isArray(sensitiveMask)
      ? (sensitiveMask as Record<string, unknown>)
      : undefined;
  const out: Record<string, unknown> = Object.create(null);

  for (const [k, v] of Object.entries(obj)) {
    const isSchemaSens = schemaSensitiveAttrs?.has(k) === true;
    const isMaskSens = maskObj !== undefined && Object.hasOwn(maskObj, k) && maskObj[k] === true;
    const childMask = maskObj !== undefined && Object.hasOwn(maskObj, k) ? maskObj[k] : undefined;
    const lowerK = k.toLowerCase();
    const isEnvMap = ENV_ARRAY_CONTAINERS.has(lowerK) && typeof v === "object" && v !== null && !Array.isArray(v);

    const assign = (val: unknown) => {
      Object.defineProperty(out, k, { value: val, enumerable: true, writable: true, configurable: true });
    };

    if (isSchemaSens || isMaskSens || SENSITIVE_KEY_RE.test(k) || lowerK === "connection") {
      assign(REDACTED);
    } else if (isEnvMap) {
      const envOut: Record<string, unknown> = Object.create(null);
      for (const ek of Object.keys(v as Record<string, unknown>)) {
        Object.defineProperty(envOut, ek, { value: REDACTED, enumerable: true, writable: true, configurable: true });
      }
      assign(envOut);
    } else {
      assign(redactValue(v, childMask, schemaSensitiveAttrs, k, depth + 1));
    }
  }
  return out;
}

/**
 * Computes a secret-redacted, domain-separated, keyed-HMAC Merkle root over a Terraform state's
 * managed resource addresses (honors `inst.sensitive_attributes`, provider schema & deep scrubbing!).
 */
export async function computeRedactedStateMerkle(
  state: TfStateJson,
  opts: { providerSchema?: TfProviderSchemaJson; pepperKey?: Uint8Array | string } = {}
): Promise<{ rootHash: string; addressCount: number; redactedAddresses: string[] }> {
  const schemaSens = collectSchemaSensitiveAttrs(opts.providerSchema);
  const leaves: Array<{ addr: string; leaf: string }> = [];

  for (const res of state.resources ?? []) {
    if (res.mode !== "managed") continue;
    const prefix = res.module ? `${res.module}.` : "";
    const sensSet = schemaSens.get(res.type);
    for (const inst of res.instances ?? []) {
      const idxPart =
        inst.index_key === undefined
          ? ""
          : typeof inst.index_key === "number"
            ? `[${inst.index_key}]`
            : `[${JSON.stringify(inst.index_key)}]`;
      const addr = `${prefix}${res.type}.${res.name}${idxPart}`;
      const stateMask = buildMaskFromStateSensitivePaths(inst.sensitive_attributes);
      const redactedAttrs = redactValue(inst.attributes ?? {}, stateMask, sensSet);
      leaves.push({
        addr,
        leaf: canonicalJson({ address: addr, type: res.type, attributes: redactedAttrs }),
      });
    }
  }

  leaves.sort((a, b) => a.addr.localeCompare(b.addr));
  const { rootHash } = await computeMerkleRoot(
    leaves.map((l) => l.leaf),
    opts.pepperKey
  );
  return {
    rootHash,
    addressCount: leaves.length,
    redactedAddresses: leaves.map((l) => l.addr),
  };
}

/** Produces a secret-redacted copy of `tfplan.json` safe for audit logs and display. */
export function redactPlanChanges(plan: TfPlanJson, providerSchema?: TfProviderSchemaJson): unknown[] {
  const schemaSens = collectSchemaSensitiveAttrs(providerSchema);
  return (plan.resource_changes ?? []).map((rc) => {
    const sensSet = schemaSens.get(rc.type);
    return {
      address: rc.address,
      type: rc.type,
      actions: rc.change.actions,
      before: redactValue(rc.change.before, rc.change.before_sensitive, sensSet),
      after: redactValue(rc.change.after, rc.change.after_sensitive, sensSet),
    };
  });
}
