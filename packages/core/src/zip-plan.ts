/**
 * PlanLatch v1.0.0 — Zero-Dependency Hardened Binary Terraform/OpenTofu `.tfplan` ZIP Extractor.
 *
 * Security invariants (hardened against Red-Team P0-6):
 *   - Enforces archive & decompressed size caps (32 MiB) using concurrent stream drain (no write-before-read deadlock!).
 *   - Rejects duplicate Central Directory entries (prevents parser-differential ZIP shadowing against Go archive/zip!).
 *   - Validates EOCD bounds, CD signature/size integrity, LFH-vs-CD filename & compression method match,
 *     IEEE 802.3 CRC-32 checksum, STORE compSize === uncompSize, rejects encrypted/data-descriptor/ZIP64/symlink entries!
 *   - Extracts ONLY exact member names `tfstate-prev` (pre-refresh baseline) and `tfstate` in memory (never extracts `tfconfig/`).
 *   - Detects OpenTofu 1.7+ encrypted plan envelopes via strict top-level JSON key inspection (immune to whitespace/BOM/Unicode escapes).
 */

import { sha256Hex } from "./canonical.ts";
import type { TfStateJson } from "./types.ts";

const MAX_ARCHIVE_BYTES = 32 * 1024 * 1024;
const MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024;
const ZIP_EOCD_SIG = 0x06054b50;
const ZIP_CD_SIG = 0x02014b50;
const ZIP_LFH_SIG = 0x04034b50;

export interface ExtractedBinaryPlanInfo {
  isZip: boolean;
  encryptedOpaque: boolean;
  planZipSha256: string;
  members: string[];
  tfstatePrev?: TfStateJson;
  tfstatePrevSha256?: string;
  tfstate?: TfStateJson;
  tfstateSha256?: string;
  error?: string;
}

const dec = new TextDecoder("utf-8", { fatal: false });

// Standard IEEE 802.3 CRC-32 table
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** Concurrent write + bounded read to prevent Web Streams backpressure deadlock on high-ratio zip bombs. */
async function inflateRawBounded(compressed: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    try {
      await writer.write(compressed as BufferSource);
      await writer.close();
    } catch {
      // Writer aborts cleanly if reader cancels due to bomb guard
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`ZIP member exceeded safe decompression limit (${maxBytes} bytes)`);
      }
      chunks.push(value);
    }
  } finally {
    await writePromise;
  }

  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** Strict top-level JSON envelope check for OpenTofu 1.7+ encrypted plan or state files (handles BOM, whitespace, Unicode escapes). */
export function isOpenTofuEncryptedEnvelopeText(text: string): boolean {
  const stripped = text.charCodeAt(0) === 0xfeff ? text.slice(1).trim() : text.trim();
  if (!stripped.startsWith("{") || !stripped.endsWith("}")) return false;
  try {
    const parsed = JSON.parse(stripped) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
    // Standard plaintext Terraform state/plan has `version: 4` + `lineage` OR `format_version` + `resource_changes`
    const hasPlainState = typeof parsed.lineage === "string" && typeof parsed.version === "number";
    const hasPlainPlan = typeof parsed.format_version === "string" || Array.isArray(parsed.resource_changes);
    if (hasPlainState || hasPlainPlan) return false;
    const hasEncryptedData = typeof parsed.encrypted_data === "string" && parsed.encrypted_data.length > 0;
    const hasEncVersion = typeof parsed.encryption_version === "string" || typeof parsed.encryption_version === "number";
    const hasMeta = typeof parsed.meta === "object" && parsed.meta !== null;
    return (hasEncryptedData && (hasEncVersion || hasMeta)) || (hasEncVersion && hasMeta);
  } catch {
    return false;
  }
}

export async function inspectBinaryTfPlan(bytes: Uint8Array): Promise<ExtractedBinaryPlanInfo> {
  const planZipSha256 = await sha256Hex(bytes);

  if (bytes.byteLength > MAX_ARCHIVE_BYTES) {
    return {
      isZip: false,
      encryptedOpaque: false,
      planZipSha256,
      members: [],
      error: `Archive exceeds maximum safe size (${MAX_ARCHIVE_BYTES} bytes).`,
    };
  }

  // Check OpenTofu encrypted plan JSON envelope safely (only when not starting with PK magic)
  if (bytes.byteLength >= 2 && !(bytes[0] === 0x50 && bytes[1] === 0x4b)) {
    const text = dec.decode(bytes);
    if (isOpenTofuEncryptedEnvelopeText(text)) {
      return {
        isZip: false,
        encryptedOpaque: true,
        planZipSha256,
        members: [],
        error: "PLAN_ENCRYPTED_OPAQUE: OpenTofu encrypted plan detected; pipe `tofu show -json <plan>` into `planlatch check -`.",
      };
    }
    return {
      isZip: false,
      encryptedOpaque: false,
      planZipSha256,
      members: [],
      error: "Not a valid ZIP binary Terraform/OpenTofu plan archive.",
    };
  }

  if (bytes.byteLength < 22 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) {
    return {
      isZip: false,
      encryptedOpaque: false,
      planZipSha256,
      members: [],
      error: "Not a valid ZIP binary Terraform/OpenTofu plan archive.",
    };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Locate End of Central Directory (EOCD) verifying exact comment length matches EOF!
  let eocdOff = -1;
  const minOff = Math.max(0, bytes.byteLength - 65_557);
  for (let i = bytes.byteLength - 22; i >= minOff; i--) {
    if (view.getUint32(i, true) === ZIP_EOCD_SIG) {
      const commentLen = view.getUint16(i + 20, true);
      if (i + 22 + commentLen === bytes.byteLength) {
        eocdOff = i;
        break;
      }
    }
  }
  if (eocdOff === -1) {
    return { isZip: false, encryptedOpaque: false, planZipSha256, members: [], error: "Corrupt ZIP: missing or malformed EOCD." };
  }

  const totalEntries = view.getUint16(eocdOff + 10, true);
  const cdSize = view.getUint32(eocdOff + 12, true);
  const cdOffset = view.getUint32(eocdOff + 16, true);

  // Fail closed on ZIP64 sentinels or out-of-bounds Central Directory!
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    return { isZip: false, encryptedOpaque: false, planZipSha256, members: [], error: "Unsupported ZIP64 plan archive (fail-closed)." };
  }
  if (cdOffset + cdSize > eocdOff || cdOffset >= bytes.byteLength) {
    return { isZip: false, encryptedOpaque: false, planZipSha256, members: [], error: "Corrupt ZIP: central directory bounds invalid." };
  }

  const members: string[] = [];
  const seenNames = new Set<string>();
  let tfstatePrev: TfStateJson | undefined;
  let tfstatePrevSha256: string | undefined;
  let tfstate: TfStateJson | undefined;
  let tfstateSha256: string | undefined;

  let pos = cdOffset;
  const cdEnd = cdOffset + cdSize;
  for (let idx = 0; idx < totalEntries; idx++) {
    if (pos + 46 > cdEnd || view.getUint32(pos, true) !== ZIP_CD_SIG) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: "Corrupt ZIP: truncated or invalid Central Directory header.",
      };
    }

    const gpFlags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const expectedCrc = view.getUint32(pos + 16, true);
    const compSize = view.getUint32(pos + 20, true);
    const uncompSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const extAttrs = view.getUint32(pos + 38, true);
    const lfhOff = view.getUint32(pos + 42, true);

    if (pos + 46 + nameLen + extraLen + commentLen > cdEnd) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: "Corrupt ZIP: CD entry exceeds CD bounds." };
    }
    const name = dec.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    // Anti-shadowing guard: NEVER allow duplicate member names (prevents parser-differential attacks against Go archive/zip!)
    if (seenNames.has(name)) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: `ZIP shadowing rejected: duplicate member '${name}' in Central Directory.`,
      };
    }
    seenNames.add(name);
    members.push(name);

    // Extract ONLY exact member names `tfstate` and `tfstate-prev` (never extract `tfconfig/` or traversal paths!)
    if (name !== "tfstate" && name !== "tfstate-prev") continue;

    // Reject encrypted entries, data descriptors, ZIP64 fields, or Unix symlinks (mode 0120000)
    if ((gpFlags & 0x01) !== 0) {
      return { isZip: false, encryptedOpaque: true, planZipSha256, members, error: `Encrypted ZIP member '${name}' rejected.` };
    }
    if ((gpFlags & 0x08) !== 0) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Unsupported streaming data-descriptor on '${name}'.` };
    }
    if (((extAttrs >>> 16) & 0o170000) === 0o120000) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Symlink ZIP member '${name}' rejected.` };
    }
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || lfhOff === 0xffffffff) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `ZIP64 entry '${name}' rejected (fail-closed).` };
    }
    if (uncompSize > MAX_UNCOMPRESSED_BYTES || compSize > MAX_UNCOMPRESSED_BYTES) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: `ZIP bomb guard: member '${name}' exceeds ${MAX_UNCOMPRESSED_BYTES} bytes.`,
      };
    }
    if (method === 0 && compSize !== uncompSize) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Corrupt STORE entry '${name}': size mismatch.` };
    }
    if (method !== 0 && method !== 8) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Unsupported compression method ${method} on '${name}'.` };
    }

    // Strict LFH vs CD consistency verification!
    if (lfhOff + 30 > cdOffset || view.getUint32(lfhOff, true) !== ZIP_LFH_SIG) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Corrupt LFH for member '${name}'.` };
    }
    const lfhMethod = view.getUint16(lfhOff + 8, true);
    const lfhNameLen = view.getUint16(lfhOff + 26, true);
    const lfhExtraLen = view.getUint16(lfhOff + 28, true);
    const dataStart = lfhOff + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart + compSize > cdOffset) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Truncated payload for member '${name}'.` };
    }
    const lfhName = dec.decode(bytes.subarray(lfhOff + 30, lfhOff + 30 + lfhNameLen));
    if (lfhName !== name || lfhMethod !== method) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: `ZIP LFH-vs-CD differential detected on '${name}' (fail-closed).`,
      };
    }

    const rawSlice = bytes.subarray(dataStart, dataStart + compSize);
    let plainBytes: Uint8Array;
    try {
      plainBytes = method === 0 ? rawSlice : await inflateRawBounded(rawSlice, MAX_UNCOMPRESSED_BYTES);
    } catch (err) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: `Failed to inflate '${name}': ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    if (plainBytes.byteLength !== uncompSize || crc32(plainBytes) !== expectedCrc) {
      return {
        isZip: false,
        encryptedOpaque: false,
        planZipSha256,
        members,
        error: `CRC-32 or length verification failed on member '${name}'.`,
      };
    }

    const text = dec.decode(plainBytes);
    if (isOpenTofuEncryptedEnvelopeText(text)) {
      return {
        isZip: true,
        encryptedOpaque: true,
        planZipSha256,
        members,
        error: "PLAN_ENCRYPTED_OPAQUE: Embedded state inside binary plan is encrypted.",
      };
    }

    let parsed: TfStateJson;
    try {
      parsed = JSON.parse(text) as TfStateJson;
    } catch {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Malformed JSON inside ZIP member '${name}'.` };
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      typeof parsed.lineage !== "string" ||
      parsed.lineage.trim().length === 0 ||
      typeof parsed.serial !== "number" ||
      !Number.isInteger(parsed.serial) ||
      parsed.serial < 0
    ) {
      return { isZip: false, encryptedOpaque: false, planZipSha256, members, error: `Invalid Terraform state object in ZIP member '${name}'.` };
    }

    const digest = await sha256Hex(plainBytes);
    if (name === "tfstate-prev") {
      tfstatePrev = parsed;
      tfstatePrevSha256 = digest;
    } else {
      tfstate = parsed;
      tfstateSha256 = digest;
    }
  }

  return {
    isZip: true,
    encryptedOpaque: false,
    planZipSha256,
    members,
    tfstatePrev,
    tfstatePrevSha256,
    tfstate,
    tfstateSha256,
  };
}

/** Helper to construct a valid stored ZIP binary plan archive in tests and demos (zero dependencies!). */
export function buildSyntheticBinaryPlanZip(entries: Record<string, string>): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const [name, content] of Object.entries(entries)) {
    const nameBytes = enc.encode(name);
    const dataBytes = enc.encode(content);
    const crc = crc32(dataBytes);

    const lfh = new Uint8Array(30 + nameBytes.length + dataBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, ZIP_LFH_SIG, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(8, 0, true); // STORE
    lv.setUint32(14, crc, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lfh.set(nameBytes, 30);
    lfh.set(dataBytes, 30 + nameBytes.length);
    localParts.push(lfh);

    const cd = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, ZIP_CD_SIG, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(10, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
    cdParts.push(cd);

    offset += lfh.length;
  }

  const cdStart = offset;
  const cdSize = cdParts.reduce((s, b) => s + b.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, ZIP_EOCD_SIG, true);
  ev.setUint16(8, cdParts.length, true);
  ev.setUint16(10, cdParts.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdStart, true);

  const total = cdStart + cdSize + eocd.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}
