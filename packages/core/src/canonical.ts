/**
 * PlanLatch v1.0.0 — RFC 8785 JCS Canonicalization (with >2^53-1 safe-int guard),
 * SHA-256, Keyed HMAC-SHA256 & Domain-Separated Merkle Trees (`0x00` leaf / `0x01` node).
 */

const enc = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex encoding");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`RFC 8785 JCS forbids non-finite number: ${String(value)}`);
    }
    if (Number.isInteger(value) && Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new Error(`RFC 8785 JCS precision guard: unsafe integer ${String(value)}`);
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "bigint") {
    throw new Error("RFC 8785 JCS forbids raw BigInt (encode as string)");
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",") + "}";
  }
  throw new Error(`Unsupported value in canonicalJson: ${typeof value}`);
}

export async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const raw = typeof data === "string" ? enc.encode(data) : data;
  const buf = await crypto.subtle.digest("SHA-256", raw as BufferSource);
  return new Uint8Array(buf);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export async function hmacSha256Hex(keyBytes: Uint8Array | string, data: Uint8Array | string): Promise<string> {
  const rawKey = typeof keyBytes === "string" ? enc.encode(keyBytes) : keyBytes;
  const rawData = typeof data === "string" ? enc.encode(data) : data;
  const key = await crypto.subtle.importKey("raw", rawKey as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, rawData as BufferSource);
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Domain-separated Merkle root with RFC 6962 style prefixes (`0x00` leaves, `0x01` internal nodes)
 * and odd-leaf promotion (NEVER duplicates odd last leaf, preventing second-preimage odd-leaf attacks!).
 */
export async function computeMerkleRoot(leafItems: string[], pepperKey?: Uint8Array | string): Promise<{ rootHash: string; leafHashes: string[] }> {
  if (leafItems.length === 0) {
    return { rootHash: await sha256Hex(new Uint8Array([0x00])), leafHashes: [] };
  }
  const leafHashes: string[] = [];
  let level: Uint8Array[] = [];
  for (const item of leafItems) {
    const payload = enc.encode(item);
    const tagged = new Uint8Array(1 + payload.length);
    tagged[0] = 0x00;
    tagged.set(payload, 1);
    const h = pepperKey ? hexToBytes(await hmacSha256Hex(pepperKey, tagged)) : await sha256Bytes(tagged);
    leafHashes.push(bytesToHex(h));
    level.push(h);
  }

  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) {
        // Odd leaf promoted directly without duplication (prevents CVE-2012-2459 style odd-leaf second preimage!)
        next.push(level[i]!);
      } else {
        const left = level[i]!;
        const right = level[i + 1]!;
        const combined = new Uint8Array(1 + left.length + right.length);
        combined[0] = 0x01;
        combined.set(left, 1);
        combined.set(right, 1 + left.length);
        next.push(await sha256Bytes(combined));
      }
    }
    level = next;
  }

  return { rootHash: bytesToHex(level[0]!), leafHashes };
}
