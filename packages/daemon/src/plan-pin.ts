/**
 * PlanLatch v1.0.0 — Hardened TOCTOU-Proof Binary `.tfplan` File Pinning.
 *
 * Hardened against Red-Team P1-2:
 *   - Opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, then checks `fstatSync(fd).isFile()` & `size <= 32 MiB`
 *     (closes symlink-race AND FIFO-blocking DoS AND OOM DoS!).
 *   - Copies into freshly created mode-`0700` temp directory with mode-`0600` file + `fsync`.
 *   - Hooks process `exit` cleanup so unredacted `pinned.tfplan` is removed even on unexpected exit!
 */

import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectBinaryTfPlan, type ExtractedBinaryPlanInfo } from "@planlatch/core";

const MAX_PLAN_BYTES = 32 * 1024 * 1024;

export interface PinnedBinaryPlan {
  pinnedPath: string;
  pinnedDir: string;
  rawBytes: Uint8Array;
  info: ExtractedBinaryPlanInfo;
  cleanup: () => void;
}

export async function pinBinaryPlanFile(inputPath: string): Promise<PinnedBinaryPlan> {
  const st = lstatSync(inputPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to pin non-regular or symlinked plan file: ${inputPath}`);
  }

  const openFlags =
    constants.O_RDONLY |
    (typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0) |
    (typeof constants.O_NONBLOCK === "number" ? constants.O_NONBLOCK : 0);

  const fd = openSync(inputPath, openFlags);
  let bytes: Buffer;
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Refusing to pin non-regular file descriptor (FIFO/device swap detected): ${inputPath}`);
    }
    if (fst.size > MAX_PLAN_BYTES) {
      throw new Error(`Plan file exceeds maximum safe size (${MAX_PLAN_BYTES} bytes): ${inputPath}`);
    }
    bytes = readFileSync(fd);
    if (bytes.byteLength > MAX_PLAN_BYTES) {
      throw new Error(`Plan file grew past maximum safe size (${MAX_PLAN_BYTES} bytes): ${inputPath}`);
    }
  } finally {
    closeSync(fd);
  }

  const pinnedDir = mkdtempSync(join(tmpdir(), "planlatch-pin-"));
  try { chmodSync(pinnedDir, 0o700); } catch {}
  const pinnedPath = join(pinnedDir, "pinned.tfplan");
  writeFileSync(pinnedPath, bytes, { mode: 0o600 });
  const wfd = openSync(pinnedPath, constants.O_RDONLY);
  try { fsyncSync(wfd); } finally { closeSync(wfd); }

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    process.off("exit", cleanup);
    try { rmSync(pinnedDir, { recursive: true, force: true }); } catch {}
  };
  process.on("exit", cleanup);

  try {
    const rawBytes = new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const info = await inspectBinaryTfPlan(rawBytes);
    return { pinnedPath, pinnedDir, rawBytes, info, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}
