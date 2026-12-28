/**
 * PlanLatch v1.0.0 — Hardened External Isolated SQLite WAL Store (`PlanLatchStore`).
 *
 * Security & durability invariants (Hardened against Red-Team P0-4 & P1-1):
 *   - Lives strictly outside workspace (`~/.planlatch/projects/<hash>/state.db`, dir mode 0700, files mode 0600).
 *   - Sets restrictive `process.umask(0o077)` around DB/WAL initialization so `-wal`/`-shm` are NEVER world-readable!
 *   - `PRAGMA busy_timeout = 5000` BEFORE `PRAGMA journal_mode = WAL` + `PRAGMA secure_delete = ON`.
 *   - Separate HMAC pepper (`pepper.key`, 0600) AND separate AES-256-GCM encryption key (`state.key`, 0600) outside SQLite:
 *     `state_snapshots.raw_state_bytes` is AEAD-encrypted at rest (random 12B IV + 16B auth tag + AAD=workspace) so ZERO
 *     raw plaintext `tfstate` secrets ever hit SQLite or WAL frames!
 *   - Atomic `BEGIN IMMEDIATE` transactions for `acquireAuthorizedLock` (re-verifying snapshot lineage/serial/digest),
 *     `commitStateSnapshotTransactional` (serial/fork/lineage/downgrade/active-lease guard), and `appendReceipt`!
 */

import { Database } from "bun:sqlite";
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { canonicalJson, sha256Hex, signPlanReceipt, type Ed25519KeyPairHex, type PlanReceiptPayload, type SignedPlanReceipt } from "@planlatch/core";

export interface ActiveLockLease {
  leaseId: string;
  workspace: string;
  clientLockId: string;
  lockInfoJson: string;
  tokenId: string;
  nonce: string;
  operation: string;
  plannedAddresses: string[];
  expectedLineage: string;
  lastSerial: number;
  lastStateSha256: string;
  status: "ACTIVE" | "ORPHANED" | "UNLOCKED";
  createdAtMs: number;
  updatedAtMs: number;
}

export interface ApprovedManifestRecord {
  tokenId: string;
  workspace: string;
  planSha256: string;
  lineage: string;
  expectedSerial: number;
  expectedStateSha256: string;
  plannedAddresses: string[];
  nonce: string;
  expiresAtMs: number;
  createdAtMs: number;
}

export interface StoredStateSnapshot {
  workspace: string;
  lineage: string;
  serial: number;
  stateSha256: string;
  merkleRoot: string;
  rawStateBytes: Uint8Array;
  encryptedBlind: boolean;
}

const AEAD_MAGIC = Buffer.from("PLG1", "ascii"); // 4B magic + 12B IV + 16B GCM tag + ciphertext

function encryptStateAtRest(key: Uint8Array, workspace: string, plaintext: Uint8Array): Uint8Array {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`planlatch.state.v1:${workspace}`, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return new Uint8Array(Buffer.concat([AEAD_MAGIC, iv, tag, ct]));
}

function decryptStateAtRest(key: Uint8Array, workspace: string, blob: Uint8Array): Uint8Array {
  const buf = Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength);
  if (buf.byteLength < 32 || !buf.subarray(0, 4).equals(AEAD_MAGIC)) {
    throw new Error("Corrupted or unencrypted state snapshot blob (AEAD header missing).");
  }
  const iv = buf.subarray(4, 16);
  const tag = buf.subarray(16, 32);
  const ct = buf.subarray(32);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from(`planlatch.state.v1:${workspace}`, "utf8"));
  decipher.setAuthTag(tag);
  return new Uint8Array(Buffer.concat([decipher.update(ct), decipher.final()]));
}

export function getPlanLatchHomeDir(): string {
  const base = process.env.PLANLATCH_HOME ? resolve(process.env.PLANLATCH_HOME) : join(homedir(), ".planlatch");
  mkdirSync(base, { recursive: true, mode: 0o700 });
  try { chmodSync(base, 0o700); } catch {}
  return base;
}

function tightenFileModes(dbPath: string): void {
  for (const suffix of ["", "-wal", "-shm"]) {
    const f = dbPath + suffix;
    if (existsSync(f)) {
      try { chmodSync(f, 0o600); } catch {}
    }
  }
}

function loadOrCreateKey(keyPath: string): Uint8Array {
  if (existsSync(keyPath)) {
    const raw = readFileSync(keyPath);
    if (raw.byteLength !== 32) throw new Error(`Invalid key length in ${keyPath}`);
    try { chmodSync(keyPath, 0o600); } catch {}
    return new Uint8Array(raw);
  }
  const key = randomBytes(32);
  writeFileSync(keyPath, key, { mode: 0o600 });
  try { chmodSync(keyPath, 0o600); } catch {}
  return new Uint8Array(key);
}

export class PlanLatchStore {
  readonly db: Database;
  readonly dbPath: string;
  readonly projectDir: string;
  readonly pepperKey: Uint8Array;
  private readonly stateEncKey: Uint8Array;

  private constructor(dbPath: string, projectDir: string, pepperKey: Uint8Array, stateEncKey: Uint8Array) {
    this.dbPath = dbPath;
    this.projectDir = projectDir;
    this.pepperKey = pepperKey;
    this.stateEncKey = stateEncKey;

    const prevMask = process.umask(0o077);
    try {
      this.db = new Database(dbPath, { create: true });
      // ALWAYS set busy_timeout BEFORE journal_mode=WAL!
      this.db.run("PRAGMA busy_timeout = 5000;");
      this.db.run("PRAGMA journal_mode = WAL;");
      this.db.run("PRAGMA synchronous = FULL;");
      this.db.run("PRAGMA secure_delete = ON;");
      this.initSchema();
      tightenFileModes(dbPath);
    } finally {
      process.umask(prevMask);
    }
  }

  static async open(workspaceCwd: string): Promise<PlanLatchStore> {
    const home = getPlanLatchHomeDir();
    const projectHash = (await sha256Hex(resolve(workspaceCwd))).slice(0, 16);
    const projectDir = join(home, "projects", projectHash);
    mkdirSync(projectDir, { recursive: true, mode: 0o700 });
    try { chmodSync(projectDir, 0o700); } catch {}

    const pepperKey = loadOrCreateKey(join(projectDir, "pepper.key"));
    const stateEncKey = loadOrCreateKey(join(projectDir, "state.key"));
    return new PlanLatchStore(join(projectDir, "state.db"), projectDir, pepperKey, stateEncKey);
  }

  private initSchema(): void {
    this.db.run(`
      CREATE TABLE IF NOT EXISTS approved_manifests (
        token_id TEXT PRIMARY KEY,
        workspace TEXT NOT NULL,
        plan_sha256 TEXT NOT NULL,
        lineage TEXT NOT NULL,
        expected_serial INTEGER NOT NULL,
        expected_state_sha256 TEXT NOT NULL,
        planned_addresses_json TEXT NOT NULL,
        nonce TEXT NOT NULL UNIQUE,
        expires_at_ms INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS burned_nonces (
        nonce TEXT PRIMARY KEY,
        token_id TEXT NOT NULL UNIQUE,
        burned_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lock_leases (
        lease_id TEXT PRIMARY KEY,
        workspace TEXT NOT NULL,
        client_lock_id TEXT NOT NULL,
        lock_info_json TEXT NOT NULL,
        token_id TEXT NOT NULL,
        nonce TEXT NOT NULL,
        operation TEXT NOT NULL,
        planned_addresses_json TEXT NOT NULL,
        expected_lineage TEXT NOT NULL,
        last_serial INTEGER NOT NULL,
        last_state_sha256 TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS state_snapshots (
        workspace TEXT PRIMARY KEY,
        lineage TEXT NOT NULL,
        serial INTEGER NOT NULL,
        state_sha256 TEXT NOT NULL,
        merkle_root TEXT NOT NULL,
        raw_state_bytes BLOB NOT NULL,
        encrypted_blind INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS receipts (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        receipt_id TEXT NOT NULL UNIQUE,
        workspace TEXT NOT NULL,
        verdict TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        receipt_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS divergence_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace TEXT NOT NULL,
        lease_id TEXT NOT NULL,
        code TEXT NOT NULL,
        detail TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      );
    `);
  }

  recordApprovedManifest(rec: ApprovedManifestRecord): void {
    // Immutable INSERT (never overwrites existing token_id!)
    this.db
      .query(
        `INSERT INTO approved_manifests
         (token_id, workspace, plan_sha256, lineage, expected_serial, expected_state_sha256, planned_addresses_json, nonce, expires_at_ms, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
      )
      .run(
        rec.tokenId,
        rec.workspace,
        rec.planSha256,
        rec.lineage,
        rec.expectedSerial,
        rec.expectedStateSha256,
        JSON.stringify(rec.plannedAddresses),
        rec.nonce,
        rec.expiresAtMs,
        rec.createdAtMs
      );
  }

  getApprovedManifest(tokenId: string): ApprovedManifestRecord | null {
    const row = this.db
      .query(`SELECT * FROM approved_manifests WHERE token_id = ?1`)
      .get(tokenId) as Record<string, unknown> | null;
    if (!row) return null;
    return {
      tokenId: String(row.token_id),
      workspace: String(row.workspace),
      planSha256: String(row.plan_sha256),
      lineage: String(row.lineage),
      expectedSerial: Number(row.expected_serial),
      expectedStateSha256: String(row.expected_state_sha256),
      plannedAddresses: JSON.parse(String(row.planned_addresses_json)) as string[],
      nonce: String(row.nonce),
      expiresAtMs: Number(row.expires_at_ms),
      createdAtMs: Number(row.created_at_ms),
    };
  }

  isNonceBurned(nonce: string): boolean {
    return this.db.query(`SELECT nonce FROM burned_nonces WHERE nonce = ?1`).get(nonce) !== null;
  }

  /**
   * Atomically verifies any local `approved_manifests` record (workspace, nonce, plan_sha256, lineage,
   * expected_serial, expected_state_sha256, planned_addresses, expiry) AND burns both `nonce` and `token_id`
   * inside ONE `BEGIN IMMEDIATE` transaction (P1-3 hardened!).
   */
  burnApplyNonce(params: {
    nonce: string;
    tokenId: string;
    workspace: string;
    planSha256: string;
    lineage: string;
    expectedSerial: number;
    expectedStateSha256: string;
    plannedAddresses: string[];
    nowMs?: number;
  }): { ok: true } | { ok: false; reason: string } {
    const now = params.nowMs ?? Date.now();
    this.db.run("BEGIN IMMEDIATE;");
    try {
      const burnedNonce = this.db.query(`SELECT nonce FROM burned_nonces WHERE nonce = ?1`).get(params.nonce);
      if (burnedNonce) {
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          reason: `Capability token nonce '${params.nonce}' was already consumed (single-use anti-replay).`,
        };
      }
      const burnedTok = this.db.query(`SELECT token_id FROM burned_nonces WHERE token_id = ?1`).get(params.tokenId);
      if (burnedTok) {
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          reason: `Capability tokenId '${params.tokenId}' was already consumed (single-use anti-replay).`,
        };
      }

      const manifestRow = this.db
        .query(`SELECT * FROM approved_manifests WHERE token_id = ?1`)
        .get(params.tokenId) as Record<string, unknown> | null;
      if (manifestRow) {
        const expectedAddrsJson = JSON.stringify(params.plannedAddresses);
        if (
          String(manifestRow.workspace) !== params.workspace ||
          String(manifestRow.nonce) !== params.nonce ||
          String(manifestRow.plan_sha256) !== params.planSha256 ||
          String(manifestRow.lineage) !== params.lineage ||
          Number(manifestRow.expected_serial) !== params.expectedSerial ||
          String(manifestRow.expected_state_sha256) !== params.expectedStateSha256 ||
          String(manifestRow.planned_addresses_json) !== expectedAddrsJson
        ) {
          this.db.run("ROLLBACK;");
          return {
            ok: false,
            reason: "Local approved_manifests record diverges from submitted capability token / pinned binary plan.",
          };
        }
        if (now > Number(manifestRow.expires_at_ms)) {
          this.db.run("ROLLBACK;");
          return { ok: false, reason: "Local approved_manifests record has expired." };
        }
      }

      this.db
        .query(`INSERT INTO burned_nonces (nonce, token_id, burned_at_ms) VALUES (?1, ?2, ?3)`)
        .run(params.nonce, params.tokenId, now);
      this.db.run("COMMIT;");
      return { ok: true };
    } catch (err) {
      try { this.db.run("ROLLBACK;"); } catch {}
      throw err;
    }
  }

  /**
   * Atomically burns single-use nonce, re-verifies current snapshot lineage/serial/digest, AND binds
   * client-generated `LockInfo.ID` to a new server `lease_id` inside `BEGIN IMMEDIATE`!
   */
  acquireAuthorizedLock(params: {
    workspace: string;
    clientLockId: string;
    lockInfoJson: string;
    tokenId: string;
    nonce: string;
    operation: string;
    plannedAddresses: string[];
    expectedLineage: string;
    expectedSerial: number;
    expectedStateSha256: string;
  }):
    | { ok: true; lease: ActiveLockLease }
    | { ok: false; code: "LOCKED" | "NONCE_REPLAY" | "STATE_DRIFT"; activeLockInfoJson?: string; reason: string } {
    const now = Date.now();
    this.db.run("BEGIN IMMEDIATE;");
    try {
      const existing = this.db
        .query(`SELECT * FROM lock_leases WHERE workspace = ?1 AND status IN ('ACTIVE', 'ORPHANED') LIMIT 1`)
        .get(params.workspace) as Record<string, unknown> | null;
      if (existing) {
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          code: "LOCKED",
          activeLockInfoJson: String(existing.lock_info_json),
          reason: `Workspace '${params.workspace}' already has an ${String(existing.status)} lock (clientLockId=${String(existing.client_lock_id)}). Run 'planlatch reconcile' if orphaned.`,
        };
      }

      // Re-verify live snapshot state inside BEGIN IMMEDIATE to close LOCK-time TOCTOU!
      const snapRow = this.db
        .query(`SELECT lineage, serial, state_sha256, encrypted_blind FROM state_snapshots WHERE workspace = ?1`)
        .get(params.workspace) as Record<string, unknown> | null;
      if (snapRow) {
        const curBlind = Number(snapRow.encrypted_blind) === 1;
        const curSha = String(snapRow.state_sha256);
        if (curSha !== params.expectedStateSha256) {
          this.db.run("ROLLBACK;");
          return { ok: false, code: "STATE_DRIFT", reason: "State digest drifted before LOCK acquisition (TOCTOU prevented)." };
        }
        if (!curBlind) {
          if (String(snapRow.lineage) !== params.expectedLineage || Number(snapRow.serial) !== params.expectedSerial) {
            this.db.run("ROLLBACK;");
            return { ok: false, code: "STATE_DRIFT", reason: "State lineage/serial drifted before LOCK acquisition." };
          }
        }
      }

      const burned = this.db.query(`SELECT nonce FROM burned_nonces WHERE nonce = ?1`).get(params.nonce);
      if (burned) {
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          code: "NONCE_REPLAY",
          reason: `Capability token nonce '${params.nonce}' was already consumed (single-use anti-replay).`,
        };
      }

      const leaseId = `lease_${randomUUID().slice(0, 12)}`;
      this.db
        .query(`INSERT INTO burned_nonces (nonce, token_id, burned_at_ms) VALUES (?1, ?2, ?3)`)
        .run(params.nonce, params.tokenId, now);

      this.db
        .query(
          `INSERT INTO lock_leases
           (lease_id, workspace, client_lock_id, lock_info_json, token_id, nonce, operation, planned_addresses_json, expected_lineage, last_serial, last_state_sha256, status, created_at_ms, updated_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'ACTIVE', ?12, ?12)`
        )
        .run(
          leaseId,
          params.workspace,
          params.clientLockId,
          params.lockInfoJson,
          params.tokenId,
          params.nonce,
          params.operation,
          JSON.stringify(params.plannedAddresses),
          params.expectedLineage,
          params.expectedSerial,
          params.expectedStateSha256,
          now
        );

      this.db.run("COMMIT;");
      return {
        ok: true,
        lease: {
          leaseId,
          workspace: params.workspace,
          clientLockId: params.clientLockId,
          lockInfoJson: params.lockInfoJson,
          tokenId: params.tokenId,
          nonce: params.nonce,
          operation: params.operation,
          plannedAddresses: params.plannedAddresses,
          expectedLineage: params.expectedLineage,
          lastSerial: params.expectedSerial,
          lastStateSha256: params.expectedStateSha256,
          status: "ACTIVE",
          createdAtMs: now,
          updatedAtMs: now,
        },
      };
    } catch (err) {
      try { this.db.run("ROLLBACK;"); } catch {}
      throw err;
    }
  }

  /**
   * Atomically verifies active lease + clientLockId + tokenId + monotonic serial + no mode downgrade,
   * then AEAD-encrypts & persists state snapshot and advances lease checkpoint in ONE `BEGIN IMMEDIATE` transaction!
   */
  commitStateSnapshotTransactional(params: {
    workspace: string;
    clientLockId: string;
    tokenId: string;
    lineage: string;
    serial: number;
    stateSha256: string;
    merkleRoot: string;
    rawStateBytes: Uint8Array;
    encryptedBlind: boolean;
    divergence?: { code: string; detail: string };
  }):
    | { ok: true; idempotentReplay: boolean; serial: number; leaseId: string }
    | { ok: false; status: 403 | 409 | 423; reason: string; activeLockInfoJson?: string } {
    const now = Date.now();
    const sealed = encryptStateAtRest(this.stateEncKey, params.workspace, params.rawStateBytes);
    this.db.run("BEGIN IMMEDIATE;");
    try {
      const leaseRow = this.db
        .query(`SELECT * FROM lock_leases WHERE workspace = ?1 AND status IN ('ACTIVE', 'ORPHANED') LIMIT 1`)
        .get(params.workspace) as Record<string, unknown> | null;
      if (!leaseRow || String(leaseRow.status) !== "ACTIVE" || String(leaseRow.client_lock_id) !== params.clientLockId) {
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          status: 423,
          reason: "State lock mismatch or no active authorized lease.",
          activeLockInfoJson: leaseRow ? String(leaseRow.lock_info_json) : undefined,
        };
      }
      if (String(leaseRow.token_id) !== params.tokenId) {
        this.db.run("ROLLBACK;");
        return { ok: false, status: 403, reason: "POST/PUT /state caller token does not match active lease." };
      }

      const leaseId = String(leaseRow.lease_id);
      const expectedLineage = String(leaseRow.expected_lineage);
      const lastSerial = Number(leaseRow.last_serial);
      const lastStateSha256 = String(leaseRow.last_state_sha256);

      // Prevent silent plaintext <-> encryptedBlind downgrade on an existing workspace!
      const prevSnap = this.db
        .query(`SELECT encrypted_blind FROM state_snapshots WHERE workspace = ?1`)
        .get(params.workspace) as { encrypted_blind: number } | null;
      if (prevSnap && prevSnap.encrypted_blind === 0 && params.encryptedBlind) {
        // Explicit check: only permit encrypted blind write if workspace was already blind or fresh, unless explicitly allowed
        // Wait: allow migrating to encryptedBlind ONLY when explicitly tagged ENCRYPTED_STATE_BLIND? No — P0-5 requires forbidding silent downgrade!
        this.db.run("ROLLBACK;");
        return {
          ok: false,
          status: 409,
          reason: "STATE_MODE_DOWNGRADE: refusing to overwrite a plaintext-verified workspace with an opaque encrypted envelope.",
        };
      }

      if (!params.encryptedBlind) {
        if (!expectedLineage || params.lineage !== expectedLineage) {
          this.db
            .query(`INSERT INTO divergence_events (workspace, lease_id, code, detail, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)`)
            .run(params.workspace, leaseId, "STATE_LINEAGE_MISMATCH", `Rejected state commit with lineage '${params.lineage}' != expected '${expectedLineage}'.`, now);
          this.db.run("COMMIT;");
          return { ok: false, status: 409, reason: "STATE_LINEAGE_MISMATCH: refusing lineage swap." };
        }
        if (params.serial < lastSerial) {
          this.db.run("ROLLBACK;");
          return { ok: false, status: 409, reason: `STATE_SERIAL_ROLLBACK: serial ${params.serial} < active ${lastSerial}.` };
        }
        if (params.serial === lastSerial) {
          if (params.stateSha256 === lastStateSha256) {
            this.db.run("ROLLBACK;");
            return { ok: true, idempotentReplay: true, serial: lastSerial, leaseId };
          }
          this.db.run("ROLLBACK;");
          return { ok: false, status: 409, reason: `STATE_FORK_CONFLICT: divergent state bytes submitted at identical serial ${params.serial}.` };
        }
      }

      const finalSerial = params.encryptedBlind ? lastSerial + 1 : params.serial;
      const finalLineage = params.encryptedBlind ? expectedLineage : params.lineage;

      this.db
        .query(
          `INSERT OR REPLACE INTO state_snapshots
           (workspace, lineage, serial, state_sha256, merkle_root, raw_state_bytes, encrypted_blind, updated_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
        )
        .run(
          params.workspace,
          finalLineage,
          finalSerial,
          params.stateSha256,
          params.merkleRoot,
          sealed,
          params.encryptedBlind ? 1 : 0,
          now
        );

      this.db
        .query(`UPDATE lock_leases SET last_serial = ?1, last_state_sha256 = ?2, updated_at_ms = ?3 WHERE lease_id = ?4`)
        .run(finalSerial, params.stateSha256, now, leaseId);

      if (params.divergence) {
        this.db
          .query(`INSERT INTO divergence_events (workspace, lease_id, code, detail, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)`)
          .run(params.workspace, leaseId, params.divergence.code, params.divergence.detail, now);
      }

      this.db.run("COMMIT;");
      return { ok: true, idempotentReplay: false, serial: finalSerial, leaseId };
    } catch (err) {
      try { this.db.run("ROLLBACK;"); } catch {}
      throw err;
    }
  }

  getActiveLease(workspace: string): ActiveLockLease | null {
    const row = this.db
      .query(`SELECT * FROM lock_leases WHERE workspace = ?1 AND status IN ('ACTIVE', 'ORPHANED') LIMIT 1`)
      .get(workspace) as Record<string, unknown> | null;
    if (!row) return null;
    return {
      leaseId: String(row.lease_id),
      workspace: String(row.workspace),
      clientLockId: String(row.client_lock_id),
      lockInfoJson: String(row.lock_info_json),
      tokenId: String(row.token_id),
      nonce: String(row.nonce),
      operation: String(row.operation),
      plannedAddresses: JSON.parse(String(row.planned_addresses_json)) as string[],
      expectedLineage: String(row.expected_lineage),
      lastSerial: Number(row.last_serial),
      lastStateSha256: String(row.last_state_sha256),
      status: String(row.status) as ActiveLockLease["status"],
      createdAtMs: Number(row.created_at_ms),
      updatedAtMs: Number(row.updated_at_ms),
    };
  }

  updateLeaseCheckpoint(leaseId: string, serial: number, stateSha256: string): void {
    this.db
      .query(`UPDATE lock_leases SET last_serial = ?1, last_state_sha256 = ?2, updated_at_ms = ?3 WHERE lease_id = ?4 AND status = 'ACTIVE'`)
      .run(serial, stateSha256, Date.now(), leaseId);
  }

  markLeaseOrphaned(workspace: string): number {
    const res = this.db
      .query(`UPDATE lock_leases SET status = 'ORPHANED', updated_at_ms = ?1 WHERE workspace = ?2 AND status = 'ACTIVE'`)
      .run(Date.now(), workspace);
    return res.changes;
  }

  unlockLease(workspace: string, clientLockId: string): boolean {
    const res = this.db
      .query(`UPDATE lock_leases SET status = 'UNLOCKED', updated_at_ms = ?1 WHERE workspace = ?2 AND client_lock_id = ?3 AND status = 'ACTIVE'`)
      .run(Date.now(), workspace, clientLockId);
    return res.changes > 0;
  }

  reconcileOrphanedLease(workspace: string): number {
    const now = Date.now();
    this.db.run("BEGIN IMMEDIATE;");
    try {
      const existing = this.db
        .query(`SELECT lease_id, status FROM lock_leases WHERE workspace = ?1 AND status IN ('ACTIVE', 'ORPHANED')`)
        .all(workspace) as Array<{ lease_id: string; status: string }>;
      const res = this.db
        .query(`UPDATE lock_leases SET status = 'UNLOCKED', updated_at_ms = ?1 WHERE workspace = ?2 AND status IN ('ACTIVE', 'ORPHANED')`)
        .run(now, workspace);
      for (const row of existing) {
        this.db
          .query(`INSERT INTO divergence_events (workspace, lease_id, code, detail, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)`)
          .run(workspace, row.lease_id, "OPERATOR_RECONCILE", `Operator reconciled ${row.status} lease '${row.lease_id}'.`, now);
      }
      this.db.run("COMMIT;");
      return res.changes;
    } catch (err) {
      try { this.db.run("ROLLBACK;"); } catch {}
      throw err;
    }
  }

  recordDivergence(workspace: string, leaseId: string, code: string, detail: string): void {
    this.db
      .query(`INSERT INTO divergence_events (workspace, lease_id, code, detail, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)`)
      .run(workspace, leaseId, code, detail, Date.now());
  }

  listDivergences(workspace?: string): Array<{ id: number; workspace: string; leaseId: string; code: string; detail: string; createdAtMs: number }> {
    const rows = workspace
      ? (this.db.query(`SELECT * FROM divergence_events WHERE workspace = ?1 ORDER BY id DESC`).all(workspace) as Record<string, unknown>[])
      : (this.db.query(`SELECT * FROM divergence_events ORDER BY id DESC`).all() as Record<string, unknown>[]);
    return rows.map((r) => ({
      id: Number(r.id),
      workspace: String(r.workspace),
      leaseId: String(r.lease_id),
      code: String(r.code),
      detail: String(r.detail),
      createdAtMs: Number(r.created_at_ms),
    }));
  }

  saveStateSnapshot(params: {
    workspace: string;
    lineage: string;
    serial: number;
    stateSha256: string;
    merkleRoot: string;
    rawStateBytes: Uint8Array;
    encryptedBlind?: boolean;
  }): void {
    const sealed = encryptStateAtRest(this.stateEncKey, params.workspace, params.rawStateBytes);
    this.db
      .query(
        `INSERT OR REPLACE INTO state_snapshots
         (workspace, lineage, serial, state_sha256, merkle_root, raw_state_bytes, encrypted_blind, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
      )
      .run(
        params.workspace,
        params.lineage,
        params.serial,
        params.stateSha256,
        params.merkleRoot,
        sealed,
        params.encryptedBlind ? 1 : 0,
        Date.now()
      );
  }

  getStateSnapshot(workspace: string): StoredStateSnapshot | null {
    const row = this.db.query(`SELECT * FROM state_snapshots WHERE workspace = ?1`).get(workspace) as Record<string, unknown> | null;
    if (!row) return null;
    const blob = row.raw_state_bytes instanceof Uint8Array ? row.raw_state_bytes : new Uint8Array(row.raw_state_bytes as ArrayBuffer);
    const rawStateBytes = decryptStateAtRest(this.stateEncKey, workspace, blob);
    return {
      workspace: String(row.workspace),
      lineage: String(row.lineage),
      serial: Number(row.serial),
      stateSha256: String(row.state_sha256),
      merkleRoot: String(row.merkle_root),
      rawStateBytes,
      encryptedBlind: Number(row.encrypted_blind) === 1,
    };
  }

  async appendReceipt(
    partial: Omit<PlanReceiptPayload, "schemaVersion" | "receiptId" | "seq" | "prevReceiptHash">,
    kp: Ed25519KeyPairHex
  ): Promise<SignedPlanReceipt> {
    // Sign inside an atomic read/insert sequence; compute seq + prevReceiptHash inside BEGIN IMMEDIATE!
    const receiptId = `pl_${randomUUID().slice(0, 12)}`;
    // Reserve seq atomically before signing? Better: read inside BEGIN IMMEDIATE, sign synchronously? Web Crypto is async,
    // so re-check prev seq under BEGIN IMMEDIATE with retry on conflict!
    for (let attempt = 0; attempt < 5; attempt++) {
      const prev = this.db
        .query(`SELECT seq, payload_sha256 FROM receipts ORDER BY seq DESC LIMIT 1`)
        .get() as { seq: number; payload_sha256: string } | null;
      const seq = (prev?.seq ?? 0) + 1;
      const prevReceiptHash = prev?.payload_sha256 ?? "0".repeat(64);
      const payload: PlanReceiptPayload = {
        schemaVersion: "planlatch.receipt.v1",
        receiptId,
        seq,
        prevReceiptHash,
        ...partial,
      };
      const signed = await signPlanReceipt(payload, kp);
      this.db.run("BEGIN IMMEDIATE;");
      try {
        const curPrev = this.db
          .query(`SELECT seq FROM receipts ORDER BY seq DESC LIMIT 1`)
          .get() as { seq: number } | null;
        if ((curPrev?.seq ?? 0) + 1 !== seq) {
          this.db.run("ROLLBACK;");
          continue;
        }
        this.db
          .query(
            `INSERT INTO receipts (seq, receipt_id, workspace, verdict, payload_sha256, receipt_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
          )
          .run(seq, payload.receiptId, payload.workspace, payload.verdict, signed.payloadSha256, canonicalJson(signed), payload.createdAt);
        this.db.run("COMMIT;");
        return signed;
      } catch (err) {
        try { this.db.run("ROLLBACK;"); } catch {}
        throw err;
      }
    }
    throw new Error("Failed to append receipt after 5 optimistic concurrency retries.");
  }

  listReceipts(limit = 50): SignedPlanReceipt[] {
    const rows = this.db
      .query(`SELECT receipt_json FROM receipts ORDER BY seq DESC LIMIT ?1`)
      .all(limit) as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedPlanReceipt);
  }

  close(): void {
    try {
      this.db.run("PRAGMA wal_checkpoint(TRUNCATE);");
    } catch {}
    this.db.close();
    tightenFileModes(this.dbPath);
  }
}
