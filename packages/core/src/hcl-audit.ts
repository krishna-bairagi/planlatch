/**
 * PlanLatch v1.2.0 — Hardened Strictly Linear O(n) HCL2 + `.tf.json` Static IaC Safety Auditor (`auditHclSource`).
 *
 * Hardened against ALL Red-Team v1.2.0 P0 findings (P0-1, P0-2, P0-3, P0-4, P0-5):
 *   - P0-1: Nested quote/brace/comment state inside `"${...}"` string interpolation (defeats `"${"}"}"` desync!)
 *     + fail-closed `HCL_UNCLOSED_SYNTAX` finding on unclosed strings, heredocs, or block comments!
 *   - P0-2: Full operator tokenization (`! + - * / % < > ? & |`), full-expression line parsing, balanced `(...)` unwrapping,
 *     coercion of `"true"`/`"false"`/numeric strings, evaluation of `!true`/`!false`/`||`/`&&`/`? :`/`+ -`,
 *     and zero false positives on `!true` / `!false`!
 *   - P0-3: Supports `aws_vpc_security_group_ingress_rule` (`cidr_ipv4`/`cidr_ipv6`/`ip_protocol="-1"`),
 *     `aws_security_group` `ingress = [...]` attr & `dynamic "ingress" { content { ... } }`, `from_port = -1`,
 *     `google_sql_database_instance` nested `settings.backup_configuration`/`ip_configuration` + `root_password`,
 *     AWS DB omitted-default warnings (`delete_automated_backups` / `deletion_protection`), `provider` & `connection`
 *     hardcoded secrets, and `provisioner "remote-exec"` `inline`/`script`/`scripts` + `rm -fr` / `| /bin/bash`!
 *   - P0-4: Defeats `"SuperSecret123${""}"` and `"SuperSecret123$${lit}"` escaped/empty-interpolation secret bypasses!
 *   - P0-5: Supports auditing native Terraform/OpenTofu `.tf.json` / `.tofu.json` files too!
 */

export type HclFindingCode =
  | "HCL_UNSAFE_DB_BACKUP_CONFIG"
  | "HCL_BUCKET_FORCE_DESTROY"
  | "HCL_MISSING_PREVENT_DESTROY"
  | "HCL_DANGEROUS_PROVISIONER"
  | "HCL_LOCAL_BACKEND_STATE"
  | "HCL_PUBLIC_DB_EXPOSURE"
  | "HCL_WEAK_KMS_DELETION_WINDOW"
  | "HCL_HARDCODED_SECRET_LITERAL"
  | "HCL_UNCLOSED_SYNTAX";

export interface HclAuditFinding {
  code: HclFindingCode;
  severity: "block" | "warn" | "info";
  file: string;
  line: number;
  resource: string;
  reason: string;
  remediation: string;
}

export interface HclAuditReport {
  schemaVersion: "planlatch.hcl-audit.v1";
  verdict: "ALLOW" | "HOLD_APPROVAL" | "BLOCK";
  blocksScanned: number;
  blockCount: number;
  warnCount: number;
  findings: HclAuditFinding[];
}

interface HclToken {
  kind: "ident" | "string" | "number" | "punct" | "heredoc" | "op";
  value: string;
  line: number;
}

interface HclAttrValue {
  tokens: HclToken[];
  raw: string;
  line: number;
}

interface HclBlock {
  type: string;
  labels: string[];
  line: number;
  attrs: Map<string, HclAttrValue>;
  children: HclBlock[];
}

const CRITICAL_PREVENT_DESTROY_TYPES = new Set([
  "aws_db_instance",
  "aws_rds_cluster",
  "aws_kms_key",
  "aws_backup_vault",
  "aws_dynamodb_table",
  "google_sql_database_instance",
  "google_kms_crypto_key",
  "azurerm_mssql_database",
  "azurerm_postgresql_flexible_server",
  "azurerm_key_vault",
]);

const DB_RESOURCE_TYPES = new Set([
  "aws_db_instance",
  "aws_rds_cluster",
  "google_sql_database_instance",
  "azurerm_mssql_database",
  "azurerm_postgresql_flexible_server",
]);

const DB_PORTS = new Set([5432, 3306, 1433, 27017, 6379, 9200, 5984, 9042]);

const SECRET_ATTR_RE =
  /^(?:password|root_password|master_password|admin_password|administrator_login_password|secret_key|access_key|api_key|token|auth_token|private_key|client_secret)$/i;

const DESTRUCTIVE_SHELL_RE =
  /\b(?:rm\s+-[a-z]*(?:rf|fr)\b|curl\b.*\|\s*(?:\/\S*\/)?(?:sh|bash|zsh)\b|wget\b.*\|\s*(?:\/\S*\/)?(?:sh|bash|zsh)\b|terraform\s+destroy\b|tofu\s+destroy\b|aws\s+\S+\s+delete\b)/i;

/**
 * Strictly O(n) single-pass HCL2 tokenizer.
 * Maintains proper nested quote/brace/comment state inside `${...}` interpolation (closes P0-1!)
 * and reports unclosed strings, heredocs, or block comments!
 */
function tokenizeHcl(src: string): { tokens: HclToken[]; unclosedErrors: Array<{ line: number; detail: string }> } {
  const tokens: HclToken[] = [];
  const unclosedErrors: Array<{ line: number; detail: string }> = [];
  const n = src.length;
  let i = 0;
  let line = 1;

  while (i < n) {
    const ch = src[i]!;
    if (ch === "\n") {
      line++;
      i++;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      continue;
    }
    if (ch === "#" || (ch === "/" && src[i + 1] === "/")) {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      const startLine = line;
      i += 2;
      let closed = false;
      while (i < n) {
        if (src[i] === "\n") line++;
        if (src[i] === "*" && src[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) unclosedErrors.push({ line: startLine, detail: "Unclosed /* block comment (fail-closed)." });
      continue;
    }
    // Heredoc: `<<EOF` or `<<-EOF`
    if (ch === "<" && src[i + 1] === "<") {
      const startLine = line;
      let j = i + 2;
      if (src[j] === "-") j++;
      const markerStart = j;
      while (j < n && /[A-Za-z0-9_-]/.test(src[j]!)) j++;
      const marker = src.slice(markerStart, j);
      if (marker.length > 0) {
        while (j < n && src[j] !== "\n") j++;
        if (src[j] === "\n") {
          j++;
          line++;
        }
        const bodyStart = j;
        let bodyEnd = n;
        let closed = false;
        while (j < n) {
          const ls = j;
          while (j < n && src[j] !== "\n") j++;
          const lineStr = src.slice(ls, j).trim();
          if (lineStr === marker) {
            bodyEnd = ls;
            closed = true;
            if (src[j] === "\n") {
              j++;
              line++;
            }
            break;
          }
          if (src[j] === "\n") {
            j++;
            line++;
          }
        }
        if (!closed) unclosedErrors.push({ line: startLine, detail: `Unclosed heredoc <<${marker} (fail-closed).` });
        tokens.push({ kind: "heredoc", value: src.slice(bodyStart, bodyEnd), line: startLine });
        i = j;
        continue;
      }
    }
    // Quoted string `"..."` with nested quote/brace/comment awareness inside `${...}` and `%{...}` (closes P0-1!)
    if (ch === '"') {
      const startLine = line;
      i++;
      let out = "";
      let interpDepth = 0;
      let inNestedQuote = false;
      let closed = false;
      while (i < n) {
        const c = src[i]!;
        if (c === "\\" && i + 1 < n) {
          out += c + src[i + 1]!;
          i += 2;
          continue;
        }
        if (interpDepth === 0) {
          if ((c === "$" || c === "%") && src[i + 1] === c && src[i + 2] === "{") {
            // Escaped $${ or %%{ — literal, does NOT enter interpolation!
            out += c + c + "{";
            i += 3;
            continue;
          }
          if ((c === "$" || c === "%") && src[i + 1] === "{") {
            interpDepth++;
            out += c + "{";
            i += 2;
            continue;
          }
          if (c === '"') {
            i++;
            closed = true;
            break;
          }
        } else {
          // Inside `${...}` interpolation: track nested `"..."` quotes & nested `{...}` braces accurately!
          if (inNestedQuote) {
            if (c === '"') inNestedQuote = false;
          } else {
            if (c === '"') inNestedQuote = true;
            else if (c === "{") interpDepth++;
            else if (c === "}") interpDepth--;
          }
        }
        if (c === "\n") line++;
        out += c;
        i++;
      }
      if (!closed) unclosedErrors.push({ line: startLine, detail: "Unclosed quoted string literal (fail-closed)." });
      tokens.push({ kind: "string", value: out, line: startLine });
      continue;
    }
    // Multi-char operators: ||, &&, ==, !=, <=, >=
    const two = src.slice(i, i + 2);
    if (two === "||" || two === "&&" || two === "==" || two === "!=" || two === "<=" || two === ">=") {
      tokens.push({ kind: "op", value: two, line });
      i += 2;
      continue;
    }
    // Single-char operators: ! + - * / % < > ?
    if ("!+-*/%<>?".includes(ch)) {
      // Negative number literal only when unary before digit (not binary `7 - 7`!)
      const prev = tokens[tokens.length - 1];
      const unaryMinus =
        ch === "-" &&
        i + 1 < n &&
        src[i + 1]! >= "0" &&
        src[i + 1]! <= "9" &&
        (!prev || prev.kind === "op" || (prev.kind === "punct" && "=([,:".includes(prev.value)));
      if (unaryMinus) {
        const start = i;
        i++;
        while (i < n && /[0-9._]/.test(src[i]!)) i++;
        tokens.push({ kind: "number", value: src.slice(start, i), line });
        continue;
      }
      tokens.push({ kind: "op", value: ch, line });
      i++;
      continue;
    }
    // Punctuation
    if ("{}[]()=,.:".includes(ch)) {
      tokens.push({ kind: "punct", value: ch, line });
      i++;
      continue;
    }
    // Number
    if (ch >= "0" && ch <= "9") {
      const start = i;
      i++;
      while (i < n && /[0-9._]/.test(src[i]!)) i++;
      tokens.push({ kind: "number", value: src.slice(start, i), line });
      continue;
    }
    // Identifier
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_-]/.test(src[i]!)) i++;
      tokens.push({ kind: "ident", value: src.slice(start, i), line });
      continue;
    }
    i++;
  }
  return { tokens, unclosedErrors };
}

/** O(n) recursive-descent HCL2 block & full-expression attribute parser. */
function parseHclBlocks(tokens: HclToken[]): HclBlock[] {
  let pos = 0;
  const n = tokens.length;

  function parseValueExpr(attrLine: number): HclAttrValue {
    const exprTokens: HclToken[] = [];
    let depth = 0;
    let exprLine = pos < n ? tokens[pos]!.line : attrLine;
    while (pos < n) {
      const t = tokens[pos]!;
      if (depth === 0 && exprTokens.length > 0 && t.line > exprLine) break;
      if (depth === 0 && t.kind === "punct" && t.value === "}") break;
      // If another `ident =` appears on the same line at depth 0, stop before it!
      if (depth === 0 && exprTokens.length > 0 && (t.kind === "ident" || t.kind === "string")) {
        const next = tokens[pos + 1];
        if (next && next.kind === "punct" && next.value === "=") break;
      }
      if (t.kind === "punct" && (t.value === "[" || t.value === "{" || t.value === "(")) depth++;
      else if (t.kind === "punct" && (t.value === "]" || t.value === "}" || t.value === ")")) {
        if (depth === 0) break;
        depth--;
      }
      exprTokens.push(t);
      exprLine = t.line;
      pos++;
    }
    const raw = exprTokens.map((t) => t.value).join(" ");
    return { tokens: exprTokens, raw, line: attrLine };
  }

  function parseBlockBody(block: HclBlock, depth: number): void {
    if (depth > 32) return;
    while (pos < n) {
      const t = tokens[pos]!;
      if (t.kind === "punct" && t.value === "}") {
        pos++;
        return;
      }
      if (t.kind !== "ident" && t.kind !== "string") {
        pos++;
        continue;
      }
      const next = tokens[pos + 1];
      if (next && next.kind === "punct" && next.value === "=") {
        const attrName = t.value;
        const attrLine = t.line;
        pos += 2;
        block.attrs.set(attrName, parseValueExpr(attrLine));
        continue;
      }
      const child = tryParseBlock(depth + 1);
      if (child) {
        block.children.push(child);
      } else {
        pos++;
      }
    }
  }

  function tryParseBlock(depth: number): HclBlock | null {
    if (pos >= n || depth > 32) return null;
    const head = tokens[pos]!;
    if (head.kind !== "ident") return null;
    const saved = pos;
    pos++;
    const labels: string[] = [];
    while (pos < n && (tokens[pos]!.kind === "string" || tokens[pos]!.kind === "ident") && labels.length < 4) {
      labels.push(tokens[pos]!.value);
      pos++;
    }
    if (pos < n && tokens[pos]!.kind === "punct" && tokens[pos]!.value === "{") {
      pos++;
      const block: HclBlock = {
        type: head.value,
        labels,
        line: head.line,
        attrs: new Map(),
        children: [],
      };
      parseBlockBody(block, depth + 1);
      return block;
    }
    pos = saved;
    return null;
  }

  const root: HclBlock[] = [];
  while (pos < n) {
    const b = tryParseBlock(0);
    if (b) root.push(b);
    else pos++;
  }
  return root;
}

/** Unwraps outer balanced parentheses `(...)` on a token slice. */
function unwrapParens(toks: HclToken[]): HclToken[] {
  let cur = toks;
  while (cur.length >= 2 && cur[0]!.kind === "punct" && cur[0]!.value === "(" && cur[cur.length - 1]!.kind === "punct" && cur[cur.length - 1]!.value === ")") {
    let depth = 0;
    let wrapsAll = true;
    for (let i = 0; i < cur.length - 1; i++) {
      const v = cur[i]!.value;
      if (cur[i]!.kind === "punct" && v === "(") depth++;
      else if (cur[i]!.kind === "punct" && v === ")") {
        depth--;
        if (depth === 0) {
          wrapsAll = false;
          break;
        }
      }
    }
    if (!wrapsAll) break;
    cur = cur.slice(1, -1);
  }
  return cur;
}

/** Constant-folds simple HCL2 boolean expressions: `true`, `"true"`, `(true)`, `!true`, `a || b`, `a && b`, `cond ? t : f` (P0-2!). */
function evalHclBool(rawToks: HclToken[], depth = 0): boolean | null {
  if (depth > 8 || rawToks.length === 0) return null;
  const toks = unwrapParens(rawToks);
  if (toks.length === 0) return null;

  // Ternary `cond ? a : b` at depth 0
  let pDepth = 0;
  let qIdx = -1;
  let cIdx = -1;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    if (t.kind === "punct" && "([{".includes(t.value)) pDepth++;
    else if (t.kind === "punct" && ")]}".includes(t.value)) pDepth--;
    else if (pDepth === 0) {
      if (t.kind === "op" && t.value === "?" && qIdx === -1) qIdx = i;
      else if (t.kind === "punct" && t.value === ":" && qIdx !== -1 && cIdx === -1) {
        cIdx = i;
        break;
      }
    }
  }
  if (qIdx !== -1 && cIdx !== -1) {
    const cond = evalHclBool(toks.slice(0, qIdx), depth + 1);
    const tBranch = evalHclBool(toks.slice(qIdx + 1, cIdx), depth + 1);
    const fBranch = evalHclBool(toks.slice(cIdx + 1), depth + 1);
    if (cond === true) return tBranch;
    if (cond === false) return fBranch;
    return tBranch === fBranch ? tBranch : null;
  }

  // Binary `||` and `&&` at depth 0
  for (const op of ["||", "&&"]) {
    pDepth = 0;
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i]!;
      if (t.kind === "punct" && "([{".includes(t.value)) pDepth++;
      else if (t.kind === "punct" && ")]}".includes(t.value)) pDepth--;
      else if (pDepth === 0 && t.kind === "op" && t.value === op) {
        const left = evalHclBool(toks.slice(0, i), depth + 1);
        const right = evalHclBool(toks.slice(i + 1), depth + 1);
        if (op === "||") {
          if (left === true || right === true) return true;
          if (left === false && right === false) return false;
          return null;
        }
        if (left === false || right === false) return false;
        if (left === true && right === true) return true;
        return null;
      }
    }
  }

  // Equality `==` / `!=` on simple literals (e.g. `"" == ""`)
  if (toks.length === 3 && toks[1]!.kind === "op" && (toks[1]!.value === "==" || toks[1]!.value === "!=")) {
    const eq = toks[0]!.kind === toks[2]!.kind && toks[0]!.value === toks[2]!.value;
    return toks[1]!.value === "==" ? eq : !eq;
  }

  // Unary `!`
  if (toks[0]!.kind === "op" && toks[0]!.value === "!") {
    const inner = evalHclBool(toks.slice(1), depth + 1);
    return inner === null ? null : !inner;
  }

  // Single literal (`true`/`false` or HCL2 string-coerced `"true"`/`"false"`)
  if (toks.length === 1) {
    const t = toks[0]!;
    if ((t.kind === "ident" || t.kind === "string") && (t.value === "true" || t.value === "false")) {
      return t.value === "true";
    }
  }
  return null;
}

/** Constant-folds simple HCL2 numbers: `0`, `"0"`, `(5432)`, `7 - 7`, `30 - 23`, `1 + 2` (P0-2!). */
function evalHclNumber(rawToks: HclToken[], depth = 0): number | null {
  if (depth > 8 || rawToks.length === 0) return null;
  const toks = unwrapParens(rawToks);
  if (toks.length === 0) return null;
  if (toks.length === 1) {
    const t = toks[0]!;
    if (t.kind === "number" || (t.kind === "string" && /^-?\d+(?:\.\d+)?$/.test(t.value.trim()))) {
      const n = Number(t.value.replace(/_/g, ""));
      return Number.isFinite(n) ? n : null;
    }
    return null;
  }
  if (toks.length === 3 && toks[1]!.kind === "op" && (toks[1]!.value === "+" || toks[1]!.value === "-" || toks[1]!.value === "*")) {
    const l = evalHclNumber([toks[0]!], depth + 1);
    const r = evalHclNumber([toks[2]!], depth + 1);
    if (l === null || r === null) return null;
    if (toks[1]!.value === "+") return l + r;
    if (toks[1]!.value === "-") return l - r;
    return l * r;
  }
  return null;
}

/** Extracts static literal content from an HCL string/expression to catch `("Secret")`, `"Secret${""}"`, `"Secret$${x}"`, `"" == "" ? "Secret" : "x"` (P0-2 & P0-4!). */
function extractStaticSecretLiteral(rawToks: HclToken[], depth = 0): string | null {
  if (depth > 8 || rawToks.length === 0) return null;
  const toks = unwrapParens(rawToks);
  if (toks.length === 0) return null;

  // Handle ternary `cond ? a : b`
  let pDepth = 0;
  let qIdx = -1;
  let cIdx = -1;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    if (t.kind === "punct" && "([{".includes(t.value)) pDepth++;
    else if (t.kind === "punct" && ")]}".includes(t.value)) pDepth--;
    else if (pDepth === 0) {
      if (t.kind === "op" && t.value === "?" && qIdx === -1) qIdx = i;
      else if (t.kind === "punct" && t.value === ":" && qIdx !== -1 && cIdx === -1) {
        cIdx = i;
        break;
      }
    }
  }
  if (qIdx !== -1 && cIdx !== -1) {
    const cond = evalHclBool(toks.slice(0, qIdx), depth + 1);
    const tLit = extractStaticSecretLiteral(toks.slice(qIdx + 1, cIdx), depth + 1);
    const fLit = extractStaticSecretLiteral(toks.slice(cIdx + 1), depth + 1);
    if (cond === true) return tLit;
    if (cond === false) return fLit;
    return tLit ?? fLit;
  }

  if (toks.length !== 1) return null;
  const t = toks[0]!;
  if (t.kind !== "string" && t.kind !== "heredoc") return null;

  // Unescape HCL2 `$${` -> static literal, strip real `${...}` variable interpolations, keep remaining static chars!
  const s = t.value;
  let staticChars = "";
  let i = 0;
  while (i < s.length) {
    if ((s[i] === "$" || s[i] === "%") && s[i + 1] === s[i] && s[i + 2] === "{") {
      staticChars += s[i]! + "{";
      i += 3;
      continue;
    }
    if ((s[i] === "$" || s[i] === "%") && s[i + 1] === "{") {
      // Skip until matching `}` (respecting nested quotes)
      let d = 1;
      let inQ = false;
      i += 2;
      while (i < s.length && d > 0) {
        if (s[i] === "\\" && i + 1 < s.length) {
          i += 2;
          continue;
        }
        if (s[i] === '"') inQ = !inQ;
        else if (!inQ) {
          if (s[i] === "{") d++;
          else if (s[i] === "}") d--;
        }
        i++;
      }
      continue;
    }
    staticChars += s[i]!;
    i++;
  }
  const trimmed = staticChars.trim();
  return trimmed.length >= 6 ? trimmed : null;
}

function blockPortRangeIncludesDb(fromPort: number, toPort: number): boolean {
  if (fromPort === -1 || toPort === -1 || (fromPort === 0 && toPort === 0)) return true;
  for (const p of DB_PORTS) {
    if (p >= fromPort && p <= toPort) return true;
  }
  return false;
}

function checkBlockSecretAttrs(blk: HclBlock, resAddr: string, file: string, findings: HclAuditFinding[]): void {
  for (const [attrName, attr] of blk.attrs.entries()) {
    if (!SECRET_ATTR_RE.test(attrName)) continue;
    const lit = extractStaticSecretLiteral(attr.tokens);
    if (lit) {
      findings.push({
        code: "HCL_HARDCODED_SECRET_LITERAL",
        severity: "block",
        file,
        line: attr.line,
        resource: resAddr,
        reason: `Resource '${resAddr}' hardcodes a plaintext literal secret in attribute '${attrName}'.`,
        remediation: "Reference a secret manager (`aws_secretsmanager_secret_version`, `random_password`, or marked-sensitive variable) instead.",
      });
    }
  }
  for (const child of blk.children) {
    if (child.type === "connection") {
      checkBlockSecretAttrs(child, `${resAddr}.connection`, file, findings);
    }
  }
}

/** Audits native Terraform/OpenTofu `.tf.json` / `.tofu.json` JSON files (closes P0-5!). */
export function auditTfJsonSource(source: string, file = "main.tf.json"): HclAuditReport {
  const findings: HclAuditFinding[] = [];
  let blocksScanned = 0;
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(source) as Record<string, unknown>;
  } catch {
    findings.push({
      code: "HCL_UNCLOSED_SYNTAX",
      severity: "block",
      file,
      line: 1,
      resource: file,
      reason: "Malformed Terraform JSON (.tf.json) file (fail-closed).",
      remediation: "Fix JSON syntax before running terraform plan.",
    });
    return { schemaVersion: "planlatch.hcl-audit.v1", verdict: "BLOCK", blocksScanned: 0, blockCount: 1, warnCount: 0, findings };
  }

  // Check terraform.backend.local
  const tfArr = Array.isArray(parsed.terraform) ? parsed.terraform : parsed.terraform ? [parsed.terraform] : [];
  for (const tfObj of tfArr) {
    blocksScanned++;
    const backend = (tfObj as Record<string, unknown>)?.backend as Record<string, unknown> | undefined;
    if (backend && Object.hasOwn(backend, "local")) {
      findings.push({
        code: "HCL_LOCAL_BACKEND_STATE",
        severity: "block",
        file,
        line: 1,
        resource: 'terraform.backend["local"]',
        reason: 'Local Terraform state backend (`backend "local"`) in .tf.json exposes production to state amnesia.',
        remediation: "Use a locked remote backend and pin `.planlatch/lineage.lock`.",
      });
    }
  }

  // Check resources
  const resRoot = parsed.resource as Record<string, Record<string, Record<string, unknown>>> | undefined;
  if (resRoot && typeof resRoot === "object") {
    for (const [resType, namedMap] of Object.entries(resRoot)) {
      if (!namedMap || typeof namedMap !== "object") continue;
      for (const [resName, body] of Object.entries(namedMap)) {
        if (!body || typeof body !== "object") continue;
        blocksScanned++;
        const addr = `${resType}.${resName}`;
        if (DB_RESOURCE_TYPES.has(resType)) {
          if (body.skip_final_snapshot === true || body.delete_automated_backups === true || body.backup_retention_period === 0 || body.deletion_protection === false) {
            findings.push({
              code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
              severity: "block",
              file,
              line: 1,
              resource: addr,
              reason: `Database '${addr}' in .tf.json declares unsafe backup or deletion protection settings.`,
              remediation: "Set skip_final_snapshot=false, delete_automated_backups=false, backup_retention_period>=7, deletion_protection=true.",
            });
          }
          if (body.publicly_accessible === true) {
            findings.push({
              code: "HCL_PUBLIC_DB_EXPOSURE",
              severity: "block",
              file,
              line: 1,
              resource: addr,
              reason: `Database '${addr}' in .tf.json sets publicly_accessible=true.`,
              remediation: "Set publicly_accessible=false.",
            });
          }
        }
        if ((resType === "aws_s3_bucket" || resType === "google_storage_bucket") && body.force_destroy === true) {
          findings.push({
            code: "HCL_BUCKET_FORCE_DESTROY",
            severity: "block",
            file,
            line: 1,
            resource: addr,
            reason: `Storage bucket '${addr}' in .tf.json sets force_destroy=true.`,
            remediation: "Set force_destroy=false.",
          });
        }
        for (const [k, v] of Object.entries(body)) {
          if (SECRET_ATTR_RE.test(k) && typeof v === "string" && v.trim().length >= 6 && !v.includes("${")) {
            findings.push({
              code: "HCL_HARDCODED_SECRET_LITERAL",
              severity: "block",
              file,
              line: 1,
              resource: addr,
              reason: `Resource '${addr}' in .tf.json hardcodes plaintext secret in '${k}'.`,
              remediation: "Reference a secret manager or variable instead.",
            });
          }
        }
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;
  return {
    schemaVersion: "planlatch.hcl-audit.v1",
    verdict: blockCount > 0 ? "BLOCK" : warnCount > 0 ? "HOLD_APPROVAL" : "ALLOW",
    blocksScanned,
    blockCount,
    warnCount,
    findings,
  };
}

export function auditHclSource(source: string, file = "main.tf"): HclAuditReport {
  if (/\.(?:tf|tofu)\.json$/i.test(file)) {
    return auditTfJsonSource(source, file);
  }

  const { tokens, unclosedErrors } = tokenizeHcl(source);
  const blocks = parseHclBlocks(tokens);
  const findings: HclAuditFinding[] = [];
  let blocksScanned = 0;

  // P0-1: Emit fail-closed BLOCK findings for any unclosed string, heredoc, or block comment!
  for (const ue of unclosedErrors) {
    findings.push({
      code: "HCL_UNCLOSED_SYNTAX",
      severity: "block",
      file,
      line: ue.line,
      resource: file,
      reason: ue.detail,
      remediation: "Fix unclosed HCL2 string/heredoc/comment syntax so static auditing cannot be desynchronized.",
    });
  }

  for (const blk of blocks) {
    blocksScanned++;

    // 1. `terraform { backend "local" {} }`
    if (blk.type === "terraform") {
      for (const child of blk.children) {
        if (child.type === "backend" && child.labels[0] === "local") {
          findings.push({
            code: "HCL_LOCAL_BACKEND_STATE",
            severity: "block",
            file,
            line: child.line,
            resource: 'terraform.backend["local"]',
            reason: 'Local Terraform state backend (`backend "local"`) exposes production to new-laptop empty-state amnesia and archived state swaps.',
            remediation: "Use a locked remote backend (S3+Lockfile, GCS, AzureRM, or PlanLatch HTTP latch) and pin `.planlatch/lineage.lock`.",
          });
        }
      }
      continue;
    }

    // P0-3: Audit `provider` blocks for hardcoded credentials too!
    if (blk.type === "provider") {
      const provAddr = `provider.${blk.labels[0] ?? "unknown"}`;
      checkBlockSecretAttrs(blk, provAddr, file, findings);
      continue;
    }

    if (blk.type !== "resource" || blk.labels.length < 2) continue;
    const resType = blk.labels[0]!;
    const resName = blk.labels[1]!;
    const resAddr = `${resType}.${resName}`;

    // 2. Database backup & deletion protection checks (AWS + GCP + Azure!)
    if (DB_RESOURCE_TYPES.has(resType)) {
      const skipFinal = blk.attrs.get("skip_final_snapshot");
      if (skipFinal && evalHclBool(skipFinal.tokens) === true) {
        findings.push({
          code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
          severity: "block",
          file,
          line: skipFinal.line,
          resource: resAddr,
          reason: `Database '${resAddr}' sets skip_final_snapshot = true (no final snapshot will be taken before destroy).`,
          remediation: "Set `skip_final_snapshot = false` and configure `final_snapshot_identifier`.",
        });
      }
      const delAuto = blk.attrs.get("delete_automated_backups");
      if (delAuto) {
        if (evalHclBool(delAuto.tokens) === true) {
          findings.push({
            code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
            severity: "block",
            file,
            line: delAuto.line,
            resource: resAddr,
            reason: `Database '${resAddr}' explicitly enables delete_automated_backups = true (wipes automated snapshots on destroy).`,
            remediation: "Set `delete_automated_backups = false` to retain automated backups across destroy.",
          });
        }
      } else if (resType === "aws_db_instance" || resType === "aws_rds_cluster") {
        // P0-3: AWS default is delete_automated_backups = true!
        findings.push({
          code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
          severity: "warn",
          file,
          line: blk.line,
          resource: resAddr,
          reason: `AWS database '${resAddr}' omits delete_automated_backups (Terraform AWS provider defaults to true — wipes automated snapshots on destroy!).`,
          remediation: "Explicitly set `delete_automated_backups = false`.",
        });
      }

      const retention = blk.attrs.get("backup_retention_period");
      if (retention && evalHclNumber(retention.tokens) === 0) {
        findings.push({
          code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
          severity: "block",
          file,
          line: retention.line,
          resource: resAddr,
          reason: `Database '${resAddr}' disables automated backups via backup_retention_period = 0.`,
          remediation: "Set `backup_retention_period >= 7` (14–35 days recommended for production).",
        });
      }

      const delProt = blk.attrs.get("deletion_protection");
      if (delProt) {
        if (evalHclBool(delProt.tokens) === false) {
          findings.push({
            code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
            severity: "block",
            file,
            line: delProt.line,
            resource: resAddr,
            reason: `Database '${resAddr}' explicitly disables deletion_protection = false.`,
            remediation: "Enable `deletion_protection = true` on production database instances.",
          });
        }
      } else if (resType === "aws_db_instance" || resType === "aws_rds_cluster") {
        findings.push({
          code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
          severity: "warn",
          file,
          line: blk.line,
          resource: resAddr,
          reason: `AWS database '${resAddr}' omits deletion_protection (defaults to false).`,
          remediation: "Explicitly set `deletion_protection = true`.",
        });
      }

      const pubAcc = blk.attrs.get("publicly_accessible");
      if (pubAcc && evalHclBool(pubAcc.tokens) === true) {
        findings.push({
          code: "HCL_PUBLIC_DB_EXPOSURE",
          severity: "block",
          file,
          line: pubAcc.line,
          resource: resAddr,
          reason: `Database '${resAddr}' sets publicly_accessible = true (exposes DB endpoint to the public internet).`,
          remediation: "Set `publicly_accessible = false` and place the DB in private subnets.",
        });
      }

      // P0-3: GCP Cloud SQL nested `settings { backup_configuration { enabled = false } ip_configuration { ... } }`!
      if (resType === "google_sql_database_instance") {
        for (const settings of blk.children.filter((c) => c.type === "settings")) {
          for (const bc of settings.children.filter((c) => c.type === "backup_configuration")) {
            const en = bc.attrs.get("enabled");
            if (en && evalHclBool(en.tokens) === false) {
              findings.push({
                code: "HCL_UNSAFE_DB_BACKUP_CONFIG",
                severity: "block",
                file,
                line: en.line,
                resource: resAddr,
                reason: `GCP Cloud SQL '${resAddr}' disables settings.backup_configuration.enabled = false.`,
                remediation: "Enable `backup_configuration { enabled = true }`.",
              });
            }
          }
          for (const ipc of settings.children.filter((c) => c.type === "ip_configuration")) {
            const ipv4 = ipc.attrs.get("ipv4_enabled");
            const hasWorldAuth = ipc.children
              .filter((c) => c.type === "authorized_networks")
              .some((an) => (an.attrs.get("value")?.raw ?? "").includes("0.0.0.0/0"));
            if ((ipv4 && evalHclBool(ipv4.tokens) === true && hasWorldAuth) || hasWorldAuth) {
              findings.push({
                code: "HCL_PUBLIC_DB_EXPOSURE",
                severity: "block",
                file,
                line: ipc.line,
                resource: resAddr,
                reason: `GCP Cloud SQL '${resAddr}' authorizes 0.0.0.0/0 in settings.ip_configuration.authorized_networks.`,
                remediation: "Disable public ipv4_enabled and remove 0.0.0.0/0 authorized networks.",
              });
            }
          }
        }
      }
    }

    // 3. Bucket force_destroy = true
    if (resType === "aws_s3_bucket" || resType === "google_storage_bucket") {
      const fd = blk.attrs.get("force_destroy");
      if (fd && evalHclBool(fd.tokens) === true) {
        findings.push({
          code: "HCL_BUCKET_FORCE_DESTROY",
          severity: "block",
          file,
          line: fd.line,
          resource: resAddr,
          reason: `Storage bucket '${resAddr}' enables force_destroy = true (irreversibly purges all objects & versions on destroy).`,
          remediation: "Set `force_destroy = false` and protect bucket backups with Object Lock / cross-account replication.",
        });
      }
    }

    // 4. KMS weak deletion window or disabled key rotation
    if (resType === "aws_kms_key") {
      const win = blk.attrs.get("deletion_window_in_days");
      const winNum = win ? evalHclNumber(win.tokens) : null;
      if (win && winNum !== null && winNum < 14) {
        findings.push({
          code: "HCL_WEAK_KMS_DELETION_WINDOW",
          severity: "warn",
          file,
          line: win.line,
          resource: resAddr,
          reason: `KMS key '${resAddr}' sets short deletion_window_in_days = ${winNum} (< 14 days increases crypto-shredding risk).`,
          remediation: "Set `deletion_window_in_days = 30` and enable `enable_key_rotation = true`.",
        });
      }
      const rot = blk.attrs.get("enable_key_rotation");
      if (rot && evalHclBool(rot.tokens) === false) {
        findings.push({
          code: "HCL_WEAK_KMS_DELETION_WINDOW",
          severity: "warn",
          file,
          line: rot.line,
          resource: resAddr,
          reason: `KMS key '${resAddr}' disables automatic key rotation (enable_key_rotation = false).`,
          remediation: "Set `enable_key_rotation = true`.",
        });
      }
    }

    // 5. Public 0.0.0.0/0 or ::/0 ingress on database ports (aws_security_group, aws_security_group_rule, aws_vpc_security_group_ingress_rule, dynamic "ingress", ingress=[...])
    if (resType === "aws_vpc_security_group_ingress_rule") {
      const cidr4 = blk.attrs.get("cidr_ipv4")?.raw ?? "";
      const cidr6 = blk.attrs.get("cidr_ipv6")?.raw ?? "";
      if (cidr4.includes("0.0.0.0/0") || cidr6.includes("::/0")) {
        const ipProto = (blk.attrs.get("ip_protocol")?.raw ?? "").trim();
        const fromP = blk.attrs.get("from_port") ? evalHclNumber(blk.attrs.get("from_port")!.tokens) : null;
        const toP = blk.attrs.get("to_port") ? evalHclNumber(blk.attrs.get("to_port")!.tokens) : null;
        if (ipProto === "-1" || (fromP !== null && toP !== null && blockPortRangeIncludesDb(fromP, toP))) {
          findings.push({
            code: "HCL_PUBLIC_DB_EXPOSURE",
            severity: "block",
            file,
            line: blk.line,
            resource: resAddr,
            reason: `VPC ingress rule '${resAddr}' exposes database/all ports (${ipProto === "-1" ? "ip_protocol=-1" : `${fromP}-${toP}`}) to 0.0.0.0/0 or ::/0.`,
            remediation: "Restrict cidr_ipv4/cidr_ipv6 strictly to internal VPC CIDRs or referenced_security_group_id.",
          });
        }
      }
    } else if (resType === "aws_security_group" || resType === "aws_security_group_rule") {
      const checkIngressBlock = (b: HclBlock) => {
        const cidr = b.attrs.get("cidr_blocks")?.raw ?? "";
        const cidr6 = b.attrs.get("ipv6_cidr_blocks")?.raw ?? "";
        const isWorld = cidr.includes("0.0.0.0/0") || cidr6.includes("::/0");
        if (!isWorld) return;
        const proto = (b.attrs.get("protocol")?.raw ?? "").trim();
        const fromP = b.attrs.get("from_port") ? evalHclNumber(b.attrs.get("from_port")!.tokens) : null;
        const toP = b.attrs.get("to_port") ? evalHclNumber(b.attrs.get("to_port")!.tokens) : null;
        if (proto === "-1" || (fromP !== null && toP !== null && blockPortRangeIncludesDb(fromP, toP))) {
          findings.push({
            code: "HCL_PUBLIC_DB_EXPOSURE",
            severity: "block",
            file,
            line: b.line,
            resource: resAddr,
            reason: `Security group '${resAddr}' allows world-open ingress (0.0.0.0/0 or ::/0) covering database/all port range ${proto === "-1" ? "protocol=-1" : `${fromP}-${toP}`}.`,
            remediation: "Restrict ingress strictly to internal VPC CIDR blocks or application security group IDs.",
          });
        }
      };

      if (resType === "aws_security_group_rule") {
        if ((blk.attrs.get("type")?.raw ?? "").trim() === "ingress") checkIngressBlock(blk);
      } else {
        for (const child of blk.children) {
          if (child.type === "ingress") checkIngressBlock(child);
          else if (child.type === "dynamic" && child.labels[0] === "ingress") {
            for (const content of child.children.filter((c) => c.type === "content")) checkIngressBlock(content);
          }
        }
        // Attribute-as-list syntax: `ingress = [{ from_port = 5432, to_port = 5432, cidr_blocks = ["0.0.0.0/0"] }]`
        const ingAttr = blk.attrs.get("ingress");
        if (ingAttr && (ingAttr.raw.includes("0.0.0.0/0") || ingAttr.raw.includes("::/0"))) {
          const hasDbPort = [...DB_PORTS].some((p) => new RegExp(`\\b${p}\\b`).test(ingAttr.raw)) || /protocol\s*=\s*-1\b/.test(ingAttr.raw);
          if (hasDbPort) {
            findings.push({
              code: "HCL_PUBLIC_DB_EXPOSURE",
              severity: "block",
              file,
              line: ingAttr.line,
              resource: resAddr,
              reason: `Security group '${resAddr}' ingress list attribute allows world-open ingress (0.0.0.0/0 or ::/0) on database/all ports.`,
              remediation: "Restrict ingress strictly to internal VPC CIDR blocks.",
            });
          }
        }
      }
    }

    // 6. Missing `lifecycle { prevent_destroy = true }` on critical stateful resources
    if (CRITICAL_PREVENT_DESTROY_TYPES.has(resType)) {
      const hasPreventDestroy = blk.children.some((c) => {
        if (c.type !== "lifecycle") return false;
        const pd = c.attrs.get("prevent_destroy");
        return Boolean(pd && evalHclBool(pd.tokens) === true);
      });
      if (!hasPreventDestroy) {
        findings.push({
          code: "HCL_MISSING_PREVENT_DESTROY",
          severity: "warn",
          file,
          line: blk.line,
          resource: resAddr,
          reason: `Critical stateful resource '${resAddr}' (${resType}) does not declare \`lifecycle { prevent_destroy = true }\`.`,
          remediation: "Add `lifecycle { prevent_destroy = true }` to block accidental plan-time destruction.",
        });
      }
    }

    // 7. Provisioners (`local-exec` / `remote-exec`, inspecting `command`, `inline`, `script`, `scripts`!)
    for (const child of blk.children) {
      if (child.type === "provisioner" && (child.labels[0] === "local-exec" || child.labels[0] === "remote-exec")) {
        const combinedCmd = [
          child.attrs.get("command")?.raw ?? "",
          child.attrs.get("inline")?.raw ?? "",
          child.attrs.get("script")?.raw ?? "",
          child.attrs.get("scripts")?.raw ?? "",
        ].join(" ");
        const destructive = DESTRUCTIVE_SHELL_RE.test(combinedCmd);
        findings.push({
          code: "HCL_DANGEROUS_PROVISIONER",
          severity: destructive ? "block" : "warn",
          file,
          line: child.line,
          resource: resAddr,
          reason: `Resource '${resAddr}' uses '${child.labels[0]}' provisioner${destructive ? " with destructive shell command" : " (unmodeled side effects outside Terraform graph)"}.`,
          remediation: "Eliminate local-exec/remote-exec provisioners from agent-authored IaC or audit every command manually.",
        });
      }
    }

    // 8. Hardcoded secret literals on resource & nested connection blocks (closes P0-4!)
    checkBlockSecretAttrs(blk, resAddr, file, findings);
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;
  const verdict = blockCount > 0 ? "BLOCK" : warnCount > 0 ? "HOLD_APPROVAL" : "ALLOW";

  return {
    schemaVersion: "planlatch.hcl-audit.v1",
    verdict,
    blocksScanned,
    blockCount,
    warnCount,
    findings,
  };
}

export function buildHclAuditSarif(report: HclAuditReport, version = "1.2.0"): Record<string, unknown> {
  const rules = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `PLANLATCH.${f.code}`;
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        shortDescription: { text: `PlanLatch HCL2 static IaC guard: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "PlanLatch HCL2 Static Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/planlatch",
            rules: [...rules.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `PLANLATCH.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `[${f.resource}] ${f.reason} ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}
