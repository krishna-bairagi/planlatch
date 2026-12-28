/**
 * PlanLatch v1.0.0 — Hardened Cooperative Terraform/OpenTofu HTTP State-Backend Wire Proxy (`planlatch backend`).
 *
 * Hardened against Red-Team P0-1, P0-5 & P1-1:
 *   - Full Ed25519 `verifyPlanCapabilityToken()` enforcement on `LOCK`, `POST`, `PUT`, AND `UNLOCK` (no tokenId-only bypass!).
 *   - Strict top-level JSON envelope detection (`isOpenTofuEncryptedEnvelopeText`) — prevents plaintext-to-encrypted downgrade!
 *   - Strict integer `serial >= 0` & non-empty `lineage` validation on all plaintext commits.
 *   - Atomic `commitStateSnapshotTransactional()` inside `BEGIN IMMEDIATE` (closes concurrent POST/UNLOCK races!).
 *   - Rejects burned single-use nonces on `GET /state`, returns `409` on `UNLOCK` for `ORPHANED` leases, and caps body size (32 MiB).
 */

import { timingSafeEqual } from "node:crypto";
import {
  computeRedactedStateMerkle,
  isOpenTofuEncryptedEnvelopeText,
  sha256Hex,
  verifyPlanCapabilityToken,
  type SignedPlanCapabilityToken,
  type TfStateJson,
} from "@planlatch/core";
import type { PlanLatchStore } from "./store.ts";

export interface HttpBackendOptions {
  store: PlanLatchStore;
  workspace?: string;
  port?: number;
  pinnedApproverFingerprint: string;
  readPassword: string;
  nowMs?: () => number;
}

const MAX_BODY_BYTES = 32 * 1024 * 1024;
const enc = new TextEncoder();

function constantTimeEquals(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.byteLength !== bb.byteLength) return false;
  return timingSafeEqual(ba, bb);
}

function parseBasicAuthPassword(authHeader: string | null): { username: string; password: string } | null {
  if (!authHeader || !authHeader.startsWith("Basic ")) return null;
  try {
    const decoded = Buffer.from(authHeader.slice(6).trim(), "base64").toString("utf8");
    const colon = decoded.indexOf(":");
    if (colon === -1) return null;
    const username = decoded.slice(0, colon);
    const password = decoded.slice(colon + 1);
    if (!username || !password) return null;
    return { username, password };
  } catch {
    return null;
  }
}

function parseCapabilityTokenFromPassword(password: string): SignedPlanCapabilityToken | null {
  if (password.length > 65_536) return null;
  try {
    const raw = password.trim().startsWith("{")
      ? password.trim()
      : Buffer.from(password.trim(), "base64").toString("utf8");
    const parsed = JSON.parse(raw) as Partial<SignedPlanCapabilityToken>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      !parsed.payload ||
      typeof parsed.payload !== "object" ||
      parsed.payload.schemaVersion !== "planlatch.capability.v1" ||
      typeof parsed.payload.tokenId !== "string" ||
      typeof parsed.payload.nonce !== "string" ||
      typeof parsed.payloadSha256 !== "string" ||
      typeof parsed.publicKeyHex !== "string" ||
      typeof parsed.signatureHex !== "string"
    ) {
      return null;
    }
    return parsed as SignedPlanCapabilityToken;
  } catch {
    return null;
  }
}

async function readBoundedBytes(req: Request, maxBytes: number): Promise<Uint8Array | null> {
  const cl = req.headers.get("content-length");
  if (cl && Number(cl) > maxBytes) return null;
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.byteLength > maxBytes) return null;
  return buf;
}

function extractManagedAddresses(state: TfStateJson): Set<string> {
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

export class PlanLatchHttpBackend {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private readonly opts: HttpBackendOptions;
  readonly workspace: string;

  constructor(opts: HttpBackendOptions) {
    this.opts = opts;
    this.workspace = opts.workspace ?? "default";
  }

  start(): { url: string; port: number } {
    const self = this;
    this.server = Bun.serve({
      hostname: "127.0.0.1",
      port: this.opts.port ?? 0,
      async fetch(req) {
        return self.handleRequest(req);
      },
    });
    return { url: `http://127.0.0.1:${this.server.port}/state`, port: this.server.port! };
  }

  stop(): void {
    this.server?.stop(true);
    this.server = null;
  }

  private async handleRequest(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== "/state") {
      return new Response(JSON.stringify({ error: "Not found" }), { status: 404, headers: { "Content-Type": "application/json" } });
    }

    const method = req.method.toUpperCase();
    // Hard-deny DELETE /state unconditionally!
    if (method === "DELETE") {
      return new Response(JSON.stringify({ error: "DELETE /state is forbidden by PlanLatch." }), {
        status: 405,
        headers: { "Content-Type": "application/json" },
      });
    }

    const creds = parseBasicAuthPassword(req.headers.get("authorization"));
    if (!creds) {
      return new Response(JSON.stringify({ error: "Missing HTTP Basic Auth (TF_HTTP_USERNAME / TF_HTTP_PASSWORD)." }), {
        status: 401,
        headers: { "Content-Type": "application/json", "WWW-Authenticate": 'Basic realm="PlanLatch"' },
      });
    }

    const isReadAuth = constantTimeEquals(creds.password, this.opts.readPassword);
    const capToken = isReadAuth ? null : parseCapabilityTokenFromPassword(creds.password);

    // 1. GET /state — returns current state snapshot (rejects burned nonces on capability tokens!)
    if (method === "GET") {
      if (!isReadAuth && !capToken) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401, headers: { "Content-Type": "application/json" } });
      }
      if (capToken) {
        const ver = await verifyPlanCapabilityToken(capToken, {
          pinnedFingerprint: this.opts.pinnedApproverFingerprint,
          expectedWorkspace: this.workspace,
          nowMs: this.opts.nowMs?.(),
        });
        if (!ver.valid) {
          return new Response(JSON.stringify({ error: ver.reason }), { status: 403, headers: { "Content-Type": "application/json" } });
        }
        // Reject burned capability tokens unless they own the currently ACTIVE apply lease!
        const active = this.opts.store.getActiveLease(this.workspace);
        const ownsActiveLease = active && active.status === "ACTIVE" && constantTimeEquals(active.tokenId, capToken.payload.tokenId);
        if (!ownsActiveLease && this.opts.store.isNonceBurned(capToken.payload.nonce)) {
          return new Response(JSON.stringify({ error: "Burned single-use capability token cannot read state after lease completion." }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
        }
      }
      const snap = this.opts.store.getStateSnapshot(this.workspace);
      if (!snap) return new Response(null, { status: 204 });
      return new Response(snap.rawStateBytes as BodyInit, {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    // 2. LOCK /state — requires valid pinned Ed25519 capability token & OperationTypeApply; burns nonce atomically!
    if (method === "LOCK") {
      const bodyBytes = await readBoundedBytes(req, 65_536);
      if (!bodyBytes) {
        return new Response(JSON.stringify({ error: "LOCK payload exceeds size limit." }), { status: 413, headers: { "Content-Type": "application/json" } });
      }
      const bodyText = new TextDecoder("utf-8", { fatal: false }).decode(bodyBytes);
      let lockInfo: { ID?: string; Operation?: string; Who?: string; Info?: string };
      try {
        lockInfo = JSON.parse(bodyText) as { ID?: string; Operation?: string; Who?: string; Info?: string };
      } catch {
        return new Response(JSON.stringify({ error: "Malformed LockInfo JSON." }), { status: 400, headers: { "Content-Type": "application/json" } });
      }

      const clientLockId = typeof lockInfo.ID === "string" ? lockInfo.ID.trim() : "";
      const operation = typeof lockInfo.Operation === "string" ? lockInfo.Operation.trim() : "";
      if (!clientLockId) {
        return new Response(JSON.stringify({ error: "LockInfo.ID is required." }), { status: 400, headers: { "Content-Type": "application/json" } });
      }
      if (operation !== "OperationTypeApply") {
        return new Response(
          JSON.stringify({ error: `Lock operation '${operation || "<empty>"}' denied (only authorized OperationTypeApply locks permitted).` }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        );
      }
      if (!capToken) {
        return new Response(
          JSON.stringify({ error: "Applying requires a signed Ed25519 PlanLatch capability token in TF_HTTP_PASSWORD." }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        );
      }

      const currentSnap = this.opts.store.getStateSnapshot(this.workspace);
      const ver = await verifyPlanCapabilityToken(capToken, {
        pinnedFingerprint: this.opts.pinnedApproverFingerprint,
        expectedWorkspace: this.workspace,
        expectedLineage: currentSnap && !currentSnap.encryptedBlind ? currentSnap.lineage : undefined,
        expectedSerial: currentSnap && !currentSnap.encryptedBlind ? currentSnap.serial : undefined,
        expectedStateSha256: currentSnap ? currentSnap.stateSha256 : undefined,
        nowMs: this.opts.nowMs?.(),
      });
      if (!ver.valid) {
        return new Response(JSON.stringify({ error: ver.reason }), { status: 403, headers: { "Content-Type": "application/json" } });
      }

      const manifest = this.opts.store.getApprovedManifest(capToken.payload.tokenId);
      const plannedAddresses = manifest?.plannedAddresses ?? capToken.payload.plannedAddresses;

      const lockRes = this.opts.store.acquireAuthorizedLock({
        workspace: this.workspace,
        clientLockId,
        lockInfoJson: bodyText,
        tokenId: capToken.payload.tokenId,
        nonce: capToken.payload.nonce,
        operation,
        plannedAddresses,
        expectedLineage: capToken.payload.lineage,
        expectedSerial: capToken.payload.expectedSerial,
        expectedStateSha256: capToken.payload.expectedStateSha256,
      });

      if (!lockRes.ok) {
        if (lockRes.code === "LOCKED" && lockRes.activeLockInfoJson) {
          return new Response(lockRes.activeLockInfoJson, { status: 423, headers: { "Content-Type": "application/json" } });
        }
        return new Response(JSON.stringify({ error: lockRes.reason }), {
          status: lockRes.code === "STATE_DRIFT" ? 403 : 409,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ locked: true, leaseId: lockRes.lease.leaseId }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    // 3. POST or PUT /state?ID=<clientLockId> — FULL Ed25519 verification + atomic transactional commit!
    if (method === "POST" || method === "PUT") {
      const idParams = url.searchParams.getAll("ID");
      if (idParams.length !== 1 || !idParams[0]!.trim()) {
        return new Response(
          JSON.stringify({ error: "Precondition required: POST/PUT /state without an active lock ?ID= (e.g. -lock=false) is forbidden." }),
          { status: 428, headers: { "Content-Type": "application/json" } }
        );
      }
      const clientLockId = idParams[0]!.trim();

      // P0-1 FIX: Always verify Ed25519 signature, pinned fingerprint, workspace & expiry on EVERY write!
      if (!capToken) {
        return new Response(JSON.stringify({ error: "POST/PUT /state requires a valid signed Ed25519 capability token." }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }
      const ver = await verifyPlanCapabilityToken(capToken, {
        pinnedFingerprint: this.opts.pinnedApproverFingerprint,
        expectedWorkspace: this.workspace,
        nowMs: this.opts.nowMs?.(),
      });
      if (!ver.valid) {
        return new Response(JSON.stringify({ error: ver.reason }), { status: 403, headers: { "Content-Type": "application/json" } });
      }

      const lease = this.opts.store.getActiveLease(this.workspace);
      if (!lease || lease.status !== "ACTIVE" || !constantTimeEquals(lease.clientLockId, clientLockId)) {
        return new Response(
          lease?.lockInfoJson ?? JSON.stringify({ error: "State lock mismatch or no active authorized lease." }),
          { status: 423, headers: { "Content-Type": "application/json" } }
        );
      }
      if (!constantTimeEquals(capToken.payload.tokenId, lease.tokenId)) {
        return new Response(JSON.stringify({ error: "POST/PUT /state caller token does not match active lease." }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }

      const rawBytes = await readBoundedBytes(req, MAX_BODY_BYTES);
      if (!rawBytes) {
        return new Response(JSON.stringify({ error: "State payload exceeds maximum safe size (32 MiB)." }), {
          status: 413,
          headers: { "Content-Type": "application/json" },
        });
      }
      const stateSha256 = await sha256Hex(rawBytes);
      const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);

      // P0-5 FIX: Strict top-level JSON envelope detection (no whole-body substring bypass!)
      if (isOpenTofuEncryptedEnvelopeText(text)) {
        const commitRes = this.opts.store.commitStateSnapshotTransactional({
          workspace: this.workspace,
          clientLockId,
          tokenId: capToken.payload.tokenId,
          lineage: lease.expectedLineage,
          serial: lease.lastSerial + 1,
          stateSha256,
          merkleRoot: stateSha256,
          rawStateBytes: rawBytes,
          encryptedBlind: true,
          divergence: {
            code: "ENCRYPTED_STATE_BLIND",
            detail: "Persisted OpenTofu encrypted state ciphertext; per-address Merkle & lineage inspection must run client-side.",
          },
        });
        if (!commitRes.ok) {
          return new Response(commitRes.activeLockInfoJson ?? JSON.stringify({ error: commitRes.reason }), {
            status: commitRes.status,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ committed: true, encryptedBlind: true, serial: commitRes.serial }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      let nextState: TfStateJson;
      try {
        nextState = JSON.parse(text) as TfStateJson;
      } catch {
        return new Response(JSON.stringify({ error: "Malformed Terraform state JSON." }), { status: 400, headers: { "Content-Type": "application/json" } });
      }
      if (
        !nextState ||
        typeof nextState !== "object" ||
        typeof nextState.lineage !== "string" ||
        nextState.lineage.trim().length === 0 ||
        typeof nextState.serial !== "number" ||
        !Number.isInteger(nextState.serial) ||
        nextState.serial < 0
      ) {
        return new Response(JSON.stringify({ error: "Invalid Terraform state: non-empty string lineage and non-negative integer serial required." }), {
          status: 400,
          headers: { "Content-Type": "application/json" },
        });
      }

      // Compute STATE_PLAN_DIVERGENCE against approved plannedAddresses manifest
      let divergence: { code: string; detail: string } | undefined;
      const prevSnap = this.opts.store.getStateSnapshot(this.workspace);
      if (prevSnap && !prevSnap.encryptedBlind && lease.plannedAddresses.length > 0) {
        try {
          const prevState = JSON.parse(new TextDecoder().decode(prevSnap.rawStateBytes)) as TfStateJson;
          const prevAddrs = extractManagedAddresses(prevState);
          const nextAddrs = extractManagedAddresses(nextState);
          const plannedSet = new Set(lease.plannedAddresses);
          const unplanned: string[] = [];
          for (const a of prevAddrs) {
            if (!nextAddrs.has(a) && !plannedSet.has(a)) unplanned.push(`removed:${a}`);
          }
          for (const a of nextAddrs) {
            if (!prevAddrs.has(a) && !plannedSet.has(a)) unplanned.push(`added:${a}`);
          }
          if (unplanned.length > 0) {
            divergence = {
              code: "STATE_PLAN_DIVERGENCE",
              detail: `Committed state changed unplanned resource address(es): ${unplanned.join(", ")}.`,
            };
          }
        } catch {}
      }

      const merkle = await computeRedactedStateMerkle(nextState, { pepperKey: this.opts.store.pepperKey });
      const commitRes = this.opts.store.commitStateSnapshotTransactional({
        workspace: this.workspace,
        clientLockId,
        tokenId: capToken.payload.tokenId,
        lineage: nextState.lineage,
        serial: nextState.serial,
        stateSha256,
        merkleRoot: merkle.rootHash,
        rawStateBytes: rawBytes,
        encryptedBlind: false,
        divergence,
      });

      if (!commitRes.ok) {
        return new Response(commitRes.activeLockInfoJson ?? JSON.stringify({ error: commitRes.reason }), {
          status: commitRes.status,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (commitRes.idempotentReplay) {
        return new Response(JSON.stringify({ committed: true, idempotentReplay: true, serial: commitRes.serial }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(
        JSON.stringify({ committed: true, serial: commitRes.serial, merkleRoot: merkle.rootHash }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    // 4. UNLOCK /state — FULL Ed25519 verification + ACTIVE-only check (409 on ORPHANED!)
    if (method === "UNLOCK") {
      const bodyBytes = await readBoundedBytes(req, 65_536);
      if (!bodyBytes) {
        return new Response(JSON.stringify({ error: "UNLOCK payload exceeds size limit." }), { status: 413, headers: { "Content-Type": "application/json" } });
      }
      let lockInfo: { ID?: string };
      try {
        lockInfo = JSON.parse(new TextDecoder("utf-8", { fatal: false }).decode(bodyBytes)) as { ID?: string };
      } catch {
        return new Response(JSON.stringify({ error: "Malformed UNLOCK JSON." }), { status: 400, headers: { "Content-Type": "application/json" } });
      }

      // P0-1 FIX: Always verify Ed25519 signature, pinned fingerprint, workspace & expiry on UNLOCK!
      if (!capToken) {
        return new Response(JSON.stringify({ error: "UNLOCK requires a valid signed Ed25519 capability token." }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }
      const ver = await verifyPlanCapabilityToken(capToken, {
        pinnedFingerprint: this.opts.pinnedApproverFingerprint,
        expectedWorkspace: this.workspace,
        nowMs: this.opts.nowMs?.(),
      });
      if (!ver.valid) {
        return new Response(JSON.stringify({ error: ver.reason }), { status: 403, headers: { "Content-Type": "application/json" } });
      }

      const clientLockId = typeof lockInfo.ID === "string" ? lockInfo.ID.trim() : "";
      const lease = this.opts.store.getActiveLease(this.workspace);
      if (!lease || !constantTimeEquals(lease.clientLockId, clientLockId)) {
        return new Response(JSON.stringify({ error: "UNLOCK lock ID mismatch." }), { status: 409, headers: { "Content-Type": "application/json" } });
      }
      if (lease.status !== "ACTIVE") {
        return new Response(JSON.stringify({ error: `Lease is ${lease.status}; run 'planlatch reconcile' to clear orphaned leases.` }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (!constantTimeEquals(capToken.payload.tokenId, lease.tokenId)) {
        return new Response(JSON.stringify({ error: "UNLOCK caller token does not match active lease." }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }
      const unlocked = this.opts.store.unlockLease(this.workspace, clientLockId);
      if (!unlocked) {
        return new Response(JSON.stringify({ error: "Failed to unlock lease (already changed state)." }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ unlocked: true }), { status: 200, headers: { "Content-Type": "application/json" } });
    }

    return new Response(JSON.stringify({ error: `Unsupported method ${method}` }), { status: 405, headers: { "Content-Type": "application/json" } });
  }
}
