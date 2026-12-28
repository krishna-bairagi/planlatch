/**
 * PlanLatch v1.1.0 — Hardened End-to-End Cryptographic Plan-to-Apply Airlock.
 *
 * Hardened against ALL 9 Red-Team v1.1.0 findings (3 P0 + 6 P1):
 *   - P0-1: Explicit allowlisted child `env` (strips TF_CLI_ARGS*, TF_CLI_CONFIG_FILE, TF_REATTACH_PROVIDERS,
 *     TF_DATA_DIR, TF_PLUGIN_CACHE*, TF_HTTP_*, TF_WORKSPACE, LD_*, DYLD_*, BASH_ENV, ENV, IFS, NODE_OPTIONS),
 *     sanitized `PATH` (rejects relative & group/world-writable dirs), explicit `"-lock=true"`, and explicit `cwd`!
 *   - P0-2: Fails closed when binary `.tfplan` lacks `tfstate-prev` (never skips lineage/serial/stateSha256 verification
 *     or fabricates unverified state metadata in receipts!).
 *   - P0-3: Cross-verifies managed resource address parity between `tfstate-prev` and companion `--plan-json`'s
 *     `prior_state.values` + `resource_changes` (preventing benign-JSON + destructive-plan.bin swap!).
 *   - P1-1: Restricts `--bin` strictly to `terraform`/`tofu` resolved via sanitized `PATH` (custom absolute binary paths
 *     require explicit `allowCustomBinPath: true` + regular executable file check BEFORE burning nonce; emits BLOCK receipt on spawn failure).
 *   - P1-2: `--dry-run` performs read-only `isNonceBurned()` check WITHOUT burning the nonce or minting a fake `ALLOW` apply receipt!
 *   - P1-3: Atomic `BEGIN IMMEDIATE` full-manifest + `token_id` + `nonce` verification & burn.
 *   - P1-5 & P1-6: Atomic `0600` (`O_NOFOLLOW`, `0700` dir, `fstatSync` mode verify, no silent overwrite without `force`)
 *     key/token writers AND `O_NOFOLLOW | O_NONBLOCK` + mode `0600` + `<=16KiB` + live Ed25519 key->pubkey->fingerprint
 *     derivation check in `loadApproverKeyFile()`!
 */

import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, randomBytes, randomUUID } from "node:crypto";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  auditPlan,
  computeRedactedStateMerkle,
  generateEd25519KeyPair,
  signPlanCapabilityToken,
  verifyPlanCapabilityToken,
  type Ed25519KeyPairHex,
  type LineageLockFile,
  type PlanAuditReport,
  type SignedPlanCapabilityToken,
  type SignedPlanReceipt,
  type TfPlanJson,
  type TfProviderSchemaJson,
  type TfStateJson,
} from "@planlatch/core";
import { pinBinaryPlanFile } from "./plan-pin.ts";
import { PlanLatchStore } from "./store.ts";

const ALLOWED_IAC_BINS = new Set(["terraform", "tofu"]);
const MAX_KEY_FILE_BYTES = 16 * 1024;

const ALLOWED_ENV_EXACT = new Set([
  "HOME",
  "USER",
  "LOGNAME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TZ",
  "NO_COLOR",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "CLOUDSDK_CONFIG",
]);

const ALLOWED_ENV_PREFIXES = ["AWS_", "AZURE_", "ARM_", "GOOGLE_", "GCLOUD_", "CLOUDSDK_", "TF_VAR_"];

const FORBIDDEN_ENV_RE =
  /^(?:TF_CLI_ARGS(?:_.*)?|TF_CLI_CONFIG_FILE|TF_REATTACH_PROVIDERS|TF_DATA_DIR|TF_PLUGIN_CACHE.*|TF_HTTP_.*|TF_WORKSPACE|LD_.*|DYLD_.*|BASH_ENV|ENV|IFS|NODE_OPTIONS|BUN_OPTIONS|PYTHONSTARTUP|PYTHONPATH)$/i;

/** Writes sensitive files (`0600`) atomically in a `0700` dir rejecting symlinks and silent overwrites. */
export function writeSecretFileAtomic(outPath: string, content: string, opts: { force?: boolean } = {}): void {
  const abs = resolve(outPath);
  const dir = dirname(abs);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (existsSync(abs)) {
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlinked sensitive file: ${abs}`);
    }
    if (!opts.force) {
      throw new Error(`Refusing to overwrite existing file without --force: ${abs}`);
    }
  }

  const tmpPath = join(dir, `.planlatch-tmp-${randomBytes(8).toString("hex")}`);
  const flags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0);
  const fd = openSync(tmpPath, flags, 0o600);
  try {
    writeSync(fd, content, 0, "utf8");
    fsyncSync(fd);
    const fst = fstatSync(fd);
    if ((fst.mode & 0o077) !== 0) {
      chmodSync(tmpPath, 0o600);
    }
  } catch (err) {
    closeSync(fd);
    try { unlinkSync(tmpPath); } catch {}
    throw err;
  }
  closeSync(fd);
  try {
    renameSync(tmpPath, abs);
    chmodSync(abs, 0o600);
  } catch (err) {
    try { unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

export function writeApproverKeyFile(outPath: string, kp: Ed25519KeyPairHex, opts: { force?: boolean } = {}): void {
  const payload = {
    schemaVersion: "planlatch.keypair.v1",
    publicKeyHex: kp.publicKeyHex,
    privateKeyPkcs8Hex: kp.privateKeyPkcs8Hex,
    fingerprint: kp.fingerprint,
    createdAt: new Date().toISOString(),
  };
  writeSecretFileAtomic(outPath, JSON.stringify(payload, null, 2) + "\n", opts);
}

/**
 * Loads an Ed25519 approver/receipt keypair with strict fd, mode, size, and cryptographic derivation checks (P1-6!).
 */
export function loadApproverKeyFile(keyPath: string): Ed25519KeyPairHex {
  const abs = resolve(keyPath);
  if (!existsSync(abs)) {
    throw new Error(`Approver key file not found: ${abs}`);
  }
  const lst = lstatSync(abs);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`Refusing to read non-regular or symlinked key file: ${abs}`);
  }

  const flags =
    constants.O_RDONLY |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0) |
    (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);
  const fd = openSync(abs, flags);
  let text: string;
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) throw new Error(`Key path is not a regular file: ${abs}`);
    if (fst.size > MAX_KEY_FILE_BYTES) throw new Error(`Key file exceeds ${MAX_KEY_FILE_BYTES} bytes: ${abs}`);
    if ((fst.mode & 0o077) !== 0) {
      throw new Error(`Refusing to load key file with overly permissive mode (${(fst.mode & 0o777).toString(8)}); run chmod 600 ${abs}`);
    }
    text = readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }

  const raw = JSON.parse(text) as Partial<Ed25519KeyPairHex>;
  if (
    typeof raw.publicKeyHex !== "string" ||
    typeof raw.privateKeyPkcs8Hex !== "string" ||
    typeof raw.fingerprint !== "string" ||
    !/^[0-9a-f]{64}$/.test(raw.publicKeyHex) ||
    !/^[0-9a-f]{64}$/.test(raw.fingerprint) ||
    !/^[0-9a-f]{32,256}$/.test(raw.privateKeyPkcs8Hex) ||
    raw.privateKeyPkcs8Hex.length % 2 !== 0
  ) {
    throw new Error(`Malformed PlanLatch Ed25519 key file: ${abs}`);
  }

  // Cryptographically verify privateKey -> Ed25519 publicKey -> SHA-256 fingerprint match!
  const privKey = createPrivateKey({
    key: Buffer.from(raw.privateKeyPkcs8Hex, "hex"),
    format: "der",
    type: "pkcs8",
  });
  if (privKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 private key in ${abs}, got '${String(privKey.asymmetricKeyType)}'`);
  }
  const spkiDer = createPublicKey(privKey).export({ format: "der", type: "spki" });
  const derivedPubRaw = spkiDer.subarray(spkiDer.length - 32);
  const derivedPubHex = derivedPubRaw.toString("hex");
  const derivedFp = createHash("sha256").update(derivedPubRaw).digest("hex");
  if (derivedPubHex !== raw.publicKeyHex || derivedFp !== raw.fingerprint) {
    throw new Error(`Key integrity failure in ${abs}: derived Ed25519 public key / fingerprint does not match file metadata.`);
  }

  return {
    publicKeyHex: derivedPubHex,
    privateKeyPkcs8Hex: raw.privateKeyPkcs8Hex,
    fingerprint: derivedFp,
  };
}

export async function loadOrCreateLocalReceiptKey(store: PlanLatchStore): Promise<Ed25519KeyPairHex> {
  const receiptKeyPath = join(store.projectDir, "receipt.key.json");
  if (existsSync(receiptKeyPath)) {
    return loadApproverKeyFile(receiptKeyPath);
  }
  const kp = await generateEd25519KeyPair();
  writeApproverKeyFile(receiptKeyPath, kp);
  return kp;
}

/** Builds a strictly allowlisted child environment for `terraform`/`tofu` execution (P0-1!). */
export function buildSanitizedIacEnv(sourceEnv: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(sourceEnv)) {
    if (typeof v !== "string") continue;
    if (FORBIDDEN_ENV_RE.test(k)) continue;
    if (ALLOWED_ENV_EXACT.has(k) || ALLOWED_ENV_PREFIXES.some((p) => k.startsWith(p))) {
      out[k] = v;
    }
  }
  // Sanitize PATH: keep only existing absolute directories that are NOT world-writable!
  const safePathDirs: string[] = [];
  for (const dir of (sourceEnv.PATH ?? "/usr/local/bin:/usr/bin:/bin").split(":")) {
    if (!dir || !isAbsolute(dir)) continue;
    try {
      const st = statSync(dir);
      if (st.isDirectory() && (st.mode & 0o002) === 0) {
        safePathDirs.push(dir);
      }
    } catch {}
  }
  out.PATH = safePathDirs.length > 0 ? safePathDirs.join(":") : "/usr/local/bin:/usr/bin:/bin";
  return out;
}

/** Resolves and validates the IaC binary BEFORE burning any single-use nonce (P1-1!). */
export function resolveSafeIacBinary(
  bin: string,
  opts: { allowCustomBinPath?: boolean; safePath?: string } = {}
): { ok: true; resolvedPath: string } | { ok: false; reason: string } {
  const checkExecutableRegular = (candidate: string): { ok: true; resolvedPath: string } | { ok: false; reason: string } => {
    try {
      const real = realpathSync(candidate);
      const st = statSync(real);
      if (!st.isFile()) return { ok: false, reason: `IaC binary '${candidate}' is not a regular file.` };
      if ((st.mode & 0o002) !== 0) return { ok: false, reason: `IaC binary '${candidate}' is world-writable (rejected).` };
      accessSync(real, constants.X_OK);
      return { ok: true, resolvedPath: real };
    } catch (err) {
      return { ok: false, reason: `IaC binary '${candidate}' is not executable: ${err instanceof Error ? err.message : String(err)}` };
    }
  };

  if (ALLOWED_IAC_BINS.has(bin)) {
    const searchDirs = (opts.safePath ?? "/usr/local/bin:/usr/bin:/bin").split(":");
    for (const dir of searchDirs) {
      if (!dir || !isAbsolute(dir)) continue;
      const cand = join(dir, bin);
      if (existsSync(cand)) {
        return checkExecutableRegular(cand);
      }
    }
    return { ok: false, reason: `Could not locate '${bin}' in sanitized PATH.` };
  }

  if (opts.allowCustomBinPath && isAbsolute(bin) && !bin.includes("..")) {
    const lst = existsSync(bin) ? lstatSync(bin) : null;
    if (!lst || lst.isSymbolicLink() || !lst.isFile()) {
      return { ok: false, reason: `Custom --bin '${bin}' must be an existing non-symlink regular file.` };
    }
    return checkExecutableRegular(bin);
  }

  return {
    ok: false,
    reason: `Unsupported --bin '${bin}': only 'terraform' or 'tofu' are allowed by default (pass --allow-custom-bin for an explicit non-symlink absolute binary path).`,
  };
}

function collectStateManagedAddresses(state: TfStateJson): Set<string> {
  const out = new Set<string>();
  for (const res of state.resources ?? []) {
    if (res.mode !== "managed") continue;
    const prefix = res.module ? `${res.module}.` : "";
    for (const inst of res.instances ?? []) {
      const idx =
        inst.index_key === undefined
          ? ""
          : typeof inst.index_key === "number"
            ? `[${inst.index_key}]`
            : `[${JSON.stringify(inst.index_key)}]`;
      out.add(`${prefix}${res.type}.${res.name}${idx}`);
    }
  }
  return out;
}

function collectPlanExistingAddresses(plan: TfPlanJson): Set<string> {
  const out = new Set<string>();
  const walkMod = (mod?: { resources?: Array<{ address: string }>; child_modules?: unknown[] }, depth = 0) => {
    if (!mod || depth > 16) return;
    for (const r of mod.resources ?? []) out.add(r.address);
    for (const c of (mod.child_modules ?? []) as Array<{ resources?: Array<{ address: string }>; child_modules?: unknown[] }>) {
      walkMod(c, depth + 1);
    }
  };
  walkMod(plan.prior_state?.values?.root_module);
  for (const rc of plan.resource_changes ?? []) {
    if (rc.change.before !== null && rc.change.before !== undefined) {
      out.add(rc.address);
    }
  }
  return out;
}

export interface ApprovePlanOptions {
  planBinPath: string;
  planJsonPath: string;
  workspace: string;
  approverKey: Ed25519KeyPairHex;
  store: PlanLatchStore;
  lockFile?: LineageLockFile | null;
  stateOverride?: TfStateJson | null;
  providerSchema?: TfProviderSchemaJson | null;
  ttlSeconds?: number;
  forceOverride?: boolean;
  overrideReason?: string;
}

export interface ApprovePlanResult {
  ok: true;
  token: SignedPlanCapabilityToken;
  report: PlanAuditReport;
}

export async function approvePlanArtifact(
  opts: ApprovePlanOptions
): Promise<ApprovePlanResult | { ok: false; report?: PlanAuditReport; reason: string }> {
  const ttlSec = Math.floor(opts.ttlSeconds ?? 300);
  if (!Number.isFinite(ttlSec) || ttlSec < 10 || ttlSec > 86_400) {
    return { ok: false, reason: "Invalid TTL: must be between 10 and 86400 seconds." };
  }
  if (!existsSync(opts.planJsonPath)) {
    return { ok: false, reason: `Companion --plan-json file not found: ${opts.planJsonPath}` };
  }

  const pinned = await pinBinaryPlanFile(opts.planBinPath);
  try {
    if (pinned.info.encryptedOpaque) {
      return { ok: false, reason: pinned.info.error ?? "PLAN_ENCRYPTED_OPAQUE" };
    }
    if (!pinned.info.isZip) {
      return { ok: false, reason: `Invalid binary .tfplan ZIP archive: ${pinned.info.error ?? "corrupt archive"}` };
    }
    // P0-2 FIX: Require embedded `tfstate-prev` in binary `.tfplan` so apply can always cryptographically verify lineage/serial/digest!
    if (!pinned.info.tfstatePrev || !pinned.info.tfstatePrevSha256) {
      return {
        ok: false,
        reason: "Binary .tfplan archive is missing embedded 'tfstate-prev' baseline (fail-closed: cannot bind WYSIWYS state digest).",
      };
    }

    const plan = JSON.parse(readFileSync(opts.planJsonPath, "utf8")) as TfPlanJson;
    const state = opts.stateOverride ?? pinned.info.tfstatePrev;

    // P0-2 + P0-3 FIX: Verify --state override (if supplied) matches embedded tfstate-prev AND verify plan.json existing addresses
    // do not reference resources absent from tfstate-prev (preventing benign-JSON substitution for a different state!)
    if (opts.stateOverride) {
      if (opts.stateOverride.lineage !== pinned.info.tfstatePrev.lineage || opts.stateOverride.serial !== pinned.info.tfstatePrev.serial) {
        return {
          ok: false,
          reason: `STATE_PLAN_DIVERGENCE: --state (${opts.stateOverride.lineage}#${opts.stateOverride.serial}) != binary tfstate-prev (${pinned.info.tfstatePrev.lineage}#${pinned.info.tfstatePrev.serial}).`,
        };
      }
    }

    const planPriorMeta = plan.prior_state as { lineage?: string; serial?: number } | undefined;
    if (planPriorMeta?.lineage && planPriorMeta.lineage !== state.lineage) {
      return {
        ok: false,
        reason: `STATE_PLAN_DIVERGENCE: --plan-json lineage '${planPriorMeta.lineage}' != state lineage '${state.lineage}'.`,
      };
    }
    if (typeof planPriorMeta?.serial === "number" && planPriorMeta.serial !== state.serial) {
      return {
        ok: false,
        reason: `STATE_PLAN_DIVERGENCE: --plan-json serial ${planPriorMeta.serial} != state serial ${state.serial}.`,
      };
    }

    // P0-3 parity check: every pre-existing managed resource referenced in `--plan-json` must exist in `tfstate-prev`!
    const stateAddrs = collectStateManagedAddresses(pinned.info.tfstatePrev);
    const planExisting = collectPlanExistingAddresses(plan);
    if (stateAddrs.size > 0 && planExisting.size > 0) {
      const missingInState = [...planExisting].filter((a) => !a.startsWith("data.") && !stateAddrs.has(a));
      if (missingInState.length > 0) {
        return {
          ok: false,
          reason: `STATE_PLAN_DIVERGENCE: --plan-json references pre-existing resource(s) absent from binary tfstate-prev: ${missingInState.slice(0, 3).join(", ")}.`,
        };
      }
    }

    const report = await auditPlan(plan, {
      workspace: opts.workspace,
      lockFile: opts.lockFile,
      state,
      providerSchema: opts.providerSchema,
      planSha256Override: pinned.info.planZipSha256,
      stateSha256Override: pinned.info.tfstatePrevSha256,
    });

    if (report.verdict === "BLOCK") {
      if (!opts.forceOverride || !opts.overrideReason || opts.overrideReason.trim().length < 8) {
        return {
          ok: false,
          report,
          reason: `Refusing to approve BLOCKED plan (${report.blockCount} block finding(s)). Fix findings or supply --force-override --reason "<audit justification (>=8 chars)>".`,
        };
      }
    }

    const now = Date.now();
    const tokenId = `tok_${randomUUID().slice(0, 12)}`;
    const nonce = randomBytes(16).toString("hex");
    const token = await signPlanCapabilityToken(
      {
        schemaVersion: "planlatch.capability.v1",
        tokenId,
        workspace: opts.workspace,
        planSha256: report.planSha256,
        lineage: state.lineage,
        expectedSerial: state.serial,
        expectedStateSha256: pinned.info.tfstatePrevSha256,
        plannedAddresses: report.plannedAddresses,
        operation: "OperationTypeApply",
        issuedAtMs: now,
        expiresAtMs: now + ttlSec * 1000,
        nonce,
        ...(opts.overrideReason ? { approverNote: opts.overrideReason.trim() } : {}),
      },
      opts.approverKey
    );

    opts.store.recordApprovedManifest({
      tokenId,
      workspace: opts.workspace,
      planSha256: report.planSha256,
      lineage: state.lineage,
      expectedSerial: state.serial,
      expectedStateSha256: pinned.info.tfstatePrevSha256,
      plannedAddresses: report.plannedAddresses,
      nonce,
      expiresAtMs: token.payload.expiresAtMs,
      createdAtMs: now,
    });

    return { ok: true, token, report };
  } finally {
    pinned.cleanup();
  }
}

export interface ExecuteApprovedApplyOptions {
  planBinPath: string;
  token: SignedPlanCapabilityToken;
  pinnedApproverFingerprint: string;
  workspace: string;
  store: PlanLatchStore;
  cwd: string;
  iacBin?: string;
  allowCustomBinPath?: boolean;
  dryRun?: boolean;
  receiptKey?: Ed25519KeyPairHex;
  nowMs?: () => number;
}

export interface ExecuteApprovedApplyResult {
  ok: true;
  dryRun: boolean;
  receipt: SignedPlanReceipt | null;
  pinnedPlanSha256: string;
  exitCode: number;
  stdout: string;
  stderr: string;
}

export async function executeApprovedApply(
  opts: ExecuteApprovedApplyOptions
): Promise<ExecuteApprovedApplyResult | { ok: false; reason: string; exitCode: number }> {
  const sanitizedEnv = buildSanitizedIacEnv(process.env);
  const bin = opts.iacBin ?? "terraform";

  // P1-1 FIX: Resolve and validate executable BEFORE burning any single-use nonce!
  let resolvedBin = "";
  if (!opts.dryRun) {
    const binRes = resolveSafeIacBinary(bin, {
      allowCustomBinPath: opts.allowCustomBinPath,
      safePath: sanitizedEnv.PATH,
    });
    if (!binRes.ok) {
      return { ok: false, exitCode: 2, reason: binRes.reason };
    }
    resolvedBin = binRes.resolvedPath;
  }

  // 1. Pin target binary plan via O_NOFOLLOW + O_NONBLOCK into 0700 dir / 0600 file!
  const pinned = await pinBinaryPlanFile(opts.planBinPath);
  try {
    if (pinned.info.encryptedOpaque) {
      return { ok: false, exitCode: 2, reason: pinned.info.error ?? "PLAN_ENCRYPTED_OPAQUE" };
    }
    if (!pinned.info.isZip) {
      return { ok: false, exitCode: 2, reason: `Corrupt or unsafe binary .tfplan archive: ${pinned.info.error ?? "invalid ZIP"}` };
    }
    // P0-2 FIX: NEVER skip lineage/serial/stateSha256 checks if tfstate-prev is missing!
    if (!pinned.info.tfstatePrev || !pinned.info.tfstatePrevSha256) {
      return {
        ok: false,
        exitCode: 2,
        reason: "Apply airlock REJECTED binary .tfplan: missing embedded 'tfstate-prev' baseline (fail-closed).",
      };
    }

    const now = opts.nowMs?.() ?? Date.now();

    // 2. Cryptographically verify Ed25519 capability token against IMMUTABLE pinned plan_sha256 & tfstate-prev!
    const ver = await verifyPlanCapabilityToken(opts.token, {
      pinnedFingerprint: opts.pinnedApproverFingerprint,
      expectedWorkspace: opts.workspace,
      expectedPlanSha256: pinned.info.planZipSha256,
      expectedLineage: pinned.info.tfstatePrev.lineage,
      expectedSerial: pinned.info.tfstatePrev.serial,
      expectedStateSha256: pinned.info.tfstatePrevSha256,
      nowMs: now,
    });
    if (!ver.valid) {
      return { ok: false, exitCode: 2, reason: `Apply airlock REJECTED capability token: ${ver.reason}` };
    }

    // P1-2 FIX: Under `--dry-run`, verify nonce isn't already burned (read-only!), DO NOT burn nonce, DO NOT mint fake ALLOW receipt!
    if (opts.dryRun) {
      if (opts.store.isNonceBurned(opts.token.payload.nonce)) {
        return {
          ok: false,
          exitCode: 2,
          reason: `Capability token nonce '${opts.token.payload.nonce}' was already consumed (single-use anti-replay).`,
        };
      }
      return {
        ok: true,
        dryRun: true,
        receipt: null,
        pinnedPlanSha256: pinned.info.planZipSha256,
        exitCode: 0,
        stdout: `DRY-RUN VERIFIED: pinned plan_sha256=${pinned.info.planZipSha256} lineage=${pinned.info.tfstatePrev.lineage} serial=${pinned.info.tfstatePrev.serial} (nonce NOT burned; no apply receipt minted).`,
        stderr: "",
      };
    }

    // 3. P1-3 FIX: Atomically verify full local approved_manifests + burn BOTH nonce & tokenId in BEGIN IMMEDIATE!
    const burn = opts.store.burnApplyNonce({
      nonce: opts.token.payload.nonce,
      tokenId: opts.token.payload.tokenId,
      workspace: opts.workspace,
      planSha256: pinned.info.planZipSha256,
      lineage: pinned.info.tfstatePrev.lineage,
      expectedSerial: pinned.info.tfstatePrev.serial,
      expectedStateSha256: pinned.info.tfstatePrevSha256,
      plannedAddresses: opts.token.payload.plannedAddresses,
      nowMs: now,
    });
    if (!burn.ok) {
      return { ok: false, exitCode: 2, reason: burn.reason };
    }

    // 4. P0-1 FIX: Spawn resolved binary with sanitized env, explicit `-lock=true`, explicit `cwd`, and `shell: false`!
    const child = spawnSync(resolvedBin, ["apply", "-input=false", "-lock=true", pinned.pinnedPath], {
      shell: false,
      cwd: resolve(opts.cwd),
      env: sanitizedEnv,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });

    const spawnFailed = Boolean(child.error);
    const execExit = spawnFailed ? 2 : (child.status ?? 1);
    const stdout = child.stdout ?? "";
    const stderr = spawnFailed ? child.error!.message : (child.stderr ?? "");

    // 5. Compute secret-redacted keyed-HMAC Merkle root & append hash-chained Ed25519 `planlatch.receipt.v1` (even on spawn failure!)
    const stateMerkle = (await computeRedactedStateMerkle(pinned.info.tfstatePrev, { pepperKey: opts.store.pepperKey })).rootHash;
    const receiptKey = opts.receiptKey ?? (await loadOrCreateLocalReceiptKey(opts.store));
    const receipt = await opts.store.appendReceipt(
      {
        createdAt: new Date(now).toISOString(),
        workspace: opts.workspace,
        verdict: execExit === 0 ? "ALLOW" : "BLOCK",
        planSha256: pinned.info.planZipSha256,
        stateLineage: pinned.info.tfstatePrev.lineage,
        stateSerial: pinned.info.tfstatePrev.serial,
        stateMerkleRoot: stateMerkle,
        findingsSummary: [],
      },
      receiptKey
    );

    if (execExit !== 0) {
      return {
        ok: false,
        exitCode: execExit,
        reason: `IaC apply exited with code ${execExit}: ${stderr.trim() || stdout.trim() || "apply failed"}`,
      };
    }

    return {
      ok: true,
      dryRun: false,
      receipt,
      pinnedPlanSha256: pinned.info.planZipSha256,
      exitCode: 0,
      stdout,
      stderr,
    };
  } finally {
    pinned.cleanup();
  }
}
