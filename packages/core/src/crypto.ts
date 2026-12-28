/**
 * PlanLatch v1.0.0 — Hardened Web Crypto Ed25519 WYSIWYS Apply Capability Tokens,
 * Hash-Chained Receipts (`planlatch.receipt.v1`), and Out-of-Band Witness Heads (`planlatch.witness.v1`).
 *
 * Hardened against Red-Team P1-3:
 *   - Strict finite integer `issuedAtMs` / `expiresAtMs` validation with bounded max TTL (24h) & clock skew cap (30s).
 *   - Rejects missing/empty `nonce`, `tokenId`, `workspace`, `lineage`, or malformed 64-hex digests.
 *   - Strictly validates 64-hex `pinnedFingerprint` and enforces canonical lowercase hex (no case malleability).
 */

import { bytesToHex, canonicalJson, hexToBytes, sha256Hex } from "./canonical.ts";
import type {
  PlanCapabilityPayload,
  PlanReceiptPayload,
  PlanWitnessHead,
  SignedPlanCapabilityToken,
  SignedPlanReceipt,
} from "./types.ts";

export interface Ed25519KeyPairHex {
  publicKeyHex: string;
  privateKeyPkcs8Hex: string;
  fingerprint: string;
}

const enc = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;
const MAX_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_CLOCK_SKEW_MS = 30_000;

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPairHex> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const publicKeyHex = bytesToHex(pubRaw);
  const fingerprint = await sha256Hex(pubRaw);
  return {
    publicKeyHex,
    privateKeyPkcs8Hex: bytesToHex(privPkcs8),
    fingerprint,
  };
}

async function signDomainPayload(domainPrefix: string, payload: unknown, kp: Ed25519KeyPairHex): Promise<{ payloadSha256: string; signatureHex: string }> {
  const canon = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(canon);
  const privKey = await crypto.subtle.importKey("pkcs8", hexToBytes(kp.privateKeyPkcs8Hex) as BufferSource, { name: "Ed25519" }, false, ["sign"]);
  const msg = enc.encode(`${domainPrefix}${payloadSha256}`);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privKey, msg as BufferSource));
  return { payloadSha256, signatureHex: bytesToHex(sig) };
}

async function verifyDomainPayload(
  domainPrefix: string,
  payload: unknown,
  claimedSha256: string,
  publicKeyHex: string,
  signatureHex: string,
  pinnedFingerprint?: string
): Promise<{ valid: boolean; computedFingerprint: string; reason: string }> {
  try {
    if (typeof publicKeyHex !== "string" || !HEX64_RE.test(publicKeyHex)) {
      return { valid: false, computedFingerprint: "", reason: "Invalid Ed25519 publicKeyHex (must be canonical 64 lowercase hex chars)." };
    }
    if (typeof signatureHex !== "string" || !HEX128_RE.test(signatureHex)) {
      return { valid: false, computedFingerprint: "", reason: "Invalid Ed25519 signatureHex (must be canonical 128 lowercase hex chars)." };
    }
    if (typeof claimedSha256 !== "string" || !HEX64_RE.test(claimedSha256)) {
      return { valid: false, computedFingerprint: "", reason: "Invalid payloadSha256 (must be canonical 64 lowercase hex chars)." };
    }

    const pubBytes = hexToBytes(publicKeyHex);
    const computedFingerprint = await sha256Hex(pubBytes);
    if (pinnedFingerprint !== undefined) {
      const normalizedPin = pinnedFingerprint.toLowerCase();
      if (!HEX64_RE.test(normalizedPin)) {
        return { valid: false, computedFingerprint, reason: "Fail-closed: pinnedFingerprint must be a valid 64-hex SHA-256 digest." };
      }
      if (computedFingerprint !== normalizedPin) {
        return { valid: false, computedFingerprint, reason: `Untrusted signer key fingerprint '${computedFingerprint}' != pinned '${normalizedPin}'.` };
      }
    }

    const actualSha256 = await sha256Hex(canonicalJson(payload));
    if (actualSha256 !== claimedSha256) {
      return { valid: false, computedFingerprint, reason: "Payload SHA-256 mismatch (tampered payload)." };
    }
    const pubKey = await crypto.subtle.importKey("raw", pubBytes as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("Ed25519", pubKey, hexToBytes(signatureHex) as BufferSource, enc.encode(`${domainPrefix}${actualSha256}`) as BufferSource);
    return ok
      ? { valid: true, computedFingerprint, reason: "Ed25519 signature and payload digest verified." }
      : { valid: false, computedFingerprint, reason: "Ed25519 signature verification failed." };
  } catch (err) {
    return { valid: false, computedFingerprint: "", reason: `Crypto error: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export async function signPlanCapabilityToken(
  payload: PlanCapabilityPayload,
  kp: Ed25519KeyPairHex
): Promise<SignedPlanCapabilityToken> {
  const { payloadSha256, signatureHex } = await signDomainPayload("planlatch.capability.v1:", payload, kp);
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex,
  };
}

export async function verifyPlanCapabilityToken(
  token: SignedPlanCapabilityToken,
  opts: {
    pinnedFingerprint: string;
    expectedPlanSha256?: string;
    expectedLineage?: string;
    expectedSerial?: number;
    expectedStateSha256?: string;
    expectedWorkspace?: string;
    nowMs?: number;
  }
): Promise<{ valid: boolean; reason: string }> {
  if (!opts.pinnedFingerprint || !HEX64_RE.test(opts.pinnedFingerprint.toLowerCase())) {
    return { valid: false, reason: "Fail-closed: pinned 64-hex Ed25519 approver fingerprint is required." };
  }
  if (!token || typeof token !== "object" || !token.payload || typeof token.payload !== "object") {
    return { valid: false, reason: "Malformed capability token." };
  }

  const p = token.payload;
  // Strict claim validation BEFORE trusting any binding!
  if (p.schemaVersion !== "planlatch.capability.v1") {
    return { valid: false, reason: "Unsupported capability schemaVersion." };
  }
  if (typeof p.tokenId !== "string" || p.tokenId.trim().length < 3) {
    return { valid: false, reason: "Capability token missing valid tokenId." };
  }
  if (typeof p.nonce !== "string" || p.nonce.trim().length < 4) {
    return { valid: false, reason: "Capability token missing valid anti-replay nonce." };
  }
  if (typeof p.workspace !== "string" || p.workspace.trim().length === 0) {
    return { valid: false, reason: "Capability token missing workspace." };
  }
  if (typeof p.lineage !== "string" || p.lineage.trim().length === 0) {
    return { valid: false, reason: "Capability token missing lineage." };
  }
  if (typeof p.planSha256 !== "string" || !HEX64_RE.test(p.planSha256)) {
    return { valid: false, reason: "Capability token missing valid 64-hex planSha256." };
  }
  if (typeof p.expectedStateSha256 !== "string" || !HEX64_RE.test(p.expectedStateSha256)) {
    return { valid: false, reason: "Capability token missing valid 64-hex expectedStateSha256." };
  }
  if (typeof p.expectedSerial !== "number" || !Number.isInteger(p.expectedSerial) || p.expectedSerial < 0) {
    return { valid: false, reason: "Capability token missing valid non-negative integer expectedSerial." };
  }
  if (!Array.isArray(p.plannedAddresses)) {
    return { valid: false, reason: "Capability token missing plannedAddresses array." };
  }
  if (typeof p.issuedAtMs !== "number" || !Number.isSafeInteger(p.issuedAtMs) || typeof p.expiresAtMs !== "number" || !Number.isSafeInteger(p.expiresAtMs)) {
    return { valid: false, reason: "Capability token missing finite integer issuedAtMs / expiresAtMs." };
  }
  if (p.expiresAtMs <= p.issuedAtMs || p.expiresAtMs - p.issuedAtMs > MAX_TOKEN_TTL_MS) {
    return { valid: false, reason: "Capability token TTL is invalid or exceeds 24h maximum." };
  }

  const cryptoRes = await verifyDomainPayload(
    "planlatch.capability.v1:",
    token.payload,
    token.payloadSha256,
    token.publicKeyHex,
    token.signatureHex,
    opts.pinnedFingerprint
  );
  if (!cryptoRes.valid) return { valid: false, reason: cryptoRes.reason };

  const now = opts.nowMs ?? Date.now();
  if (p.issuedAtMs > now + MAX_CLOCK_SKEW_MS) {
    return { valid: false, reason: "Capability token issuedAtMs is in the future." };
  }
  if (now > p.expiresAtMs) {
    return { valid: false, reason: `Capability token expired at ${new Date(p.expiresAtMs).toISOString()}.` };
  }
  if (p.operation !== "OperationTypeApply") {
    return { valid: false, reason: `Unsupported capability operation '${String(p.operation)}'.` };
  }
  if (opts.expectedWorkspace !== undefined && p.workspace !== opts.expectedWorkspace) {
    return { valid: false, reason: `Workspace mismatch: token '${p.workspace}' != '${opts.expectedWorkspace}'.` };
  }
  if (opts.expectedPlanSha256 !== undefined && p.planSha256 !== opts.expectedPlanSha256) {
    return { valid: false, reason: "TOCTOU plan_sha256 mismatch: binary plan changed after human approval!" };
  }
  if (opts.expectedLineage !== undefined && p.lineage !== opts.expectedLineage) {
    return { valid: false, reason: `Lineage mismatch: token '${p.lineage}' != '${opts.expectedLineage}'.` };
  }
  if (opts.expectedSerial !== undefined && p.expectedSerial !== opts.expectedSerial) {
    return { valid: false, reason: `State serial drifted since approval: token serial ${p.expectedSerial} != ${opts.expectedSerial}.` };
  }
  if (opts.expectedStateSha256 !== undefined && p.expectedStateSha256 !== opts.expectedStateSha256) {
    return { valid: false, reason: "State digest drifted since approval (TOCTOU state mismatch)!" };
  }
  return { valid: true, reason: "Verified pinned Ed25519 WYSIWYS apply capability token." };
}

export async function signPlanReceipt(payload: PlanReceiptPayload, kp: Ed25519KeyPairHex): Promise<SignedPlanReceipt> {
  const { payloadSha256, signatureHex } = await signDomainPayload("planlatch.receipt.v1:", payload, kp);
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex,
  };
}

export async function verifyPlanReceipt(
  receipt: SignedPlanReceipt,
  opts: { pinnedFingerprint?: string } = {}
): Promise<{ valid: boolean; computedFingerprint: string; reason: string }> {
  return verifyDomainPayload(
    "planlatch.receipt.v1:",
    receipt.payload,
    receipt.payloadSha256,
    receipt.publicKeyHex,
    receipt.signatureHex,
    opts.pinnedFingerprint
  );
}

export async function signWitnessHead(
  data: Omit<PlanWitnessHead, "schemaVersion" | "publicKeyHex" | "keyFingerprint" | "signatureHex">,
  kp: Ed25519KeyPairHex
): Promise<PlanWitnessHead> {
  const body = { schemaVersion: "planlatch.witness.v1" as const, ...data };
  const { signatureHex } = await signDomainPayload("planlatch.witness.v1:", body, kp);
  return {
    ...body,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex,
  };
}

export async function verifyWitnessHead(
  head: PlanWitnessHead,
  pinnedFingerprint: string
): Promise<{ valid: boolean; reason: string }> {
  if (!pinnedFingerprint || !HEX64_RE.test(pinnedFingerprint.toLowerCase())) {
    return { valid: false, reason: "Fail-closed: pinned 64-hex fingerprint required for witness head verification." };
  }
  const body = {
    schemaVersion: head.schemaVersion,
    workspace: head.workspace,
    treeSize: head.treeSize,
    rootHash: head.rootHash,
    prevHeadHash: head.prevHeadHash,
    timestamp: head.timestamp,
  };
  const claimed = await sha256Hex(canonicalJson(body));
  const res = await verifyDomainPayload("planlatch.witness.v1:", body, claimed, head.publicKeyHex, head.signatureHex, pinnedFingerprint);
  return { valid: res.valid, reason: res.reason };
}
