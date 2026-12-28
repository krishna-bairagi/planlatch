/**
 * PlanLatch v1.2.0 — Hardened Zero-Dependency JSON-RPC 2.0 MCP Server (`planlatch mcp`).
 * Hardened against Red-Team P1-2:
 *   - 4 MiB max stdio message/buffer cap (no OOM DoS!), O(n) `split("\n")` framing, and EOF flush!
 *   - Strict plain-object & field-type validation across all 4 tools (zero unhandled TypeErrors / `-32603` crashes!).
 */

import {
  auditHclSource,
  auditPlan,
  evaluateShellCommandHook,
  verifyLineageAgainstLock,
  type LineageLockFile,
  type TfPlanJson,
  type TfStateJson,
} from "@planlatch/core";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const MAX_STDIO_LINE_BYTES = 4 * 1024 * 1024;
const MAX_TOOL_PAYLOAD_CHARS = 2 * 1024 * 1024;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

function validatePlanShape(plan: unknown): string | null {
  if (!isPlainObject(plan)) return "Argument 'plan' must be a plain JSON object.";
  if (plan.resource_changes !== undefined) {
    if (!Array.isArray(plan.resource_changes)) return "plan.resource_changes must be an array.";
    for (const rc of plan.resource_changes) {
      if (!isPlainObject(rc) || typeof rc.address !== "string" || !isPlainObject(rc.change) || !Array.isArray(rc.change.actions)) {
        return "Each element of plan.resource_changes must be an object with string 'address' and object 'change.actions[]'.";
      }
    }
  }
  return null;
}

function validateStateShape(state: unknown): string | null {
  if (state === undefined || state === null) return null;
  if (!isPlainObject(state)) return "Argument 'state' must be a plain JSON object or null.";
  if (state.resources !== undefined && !Array.isArray(state.resources)) return "state.resources must be an array.";
  return null;
}

function validateLockShape(lockFile: unknown): string | null {
  if (lockFile === undefined || lockFile === null) return null;
  if (!isPlainObject(lockFile)) return "Argument 'lockFile' must be a plain JSON object.";
  if (lockFile.workspaces !== undefined && !isPlainObject(lockFile.workspaces)) return "lockFile.workspaces must be an object.";
  return null;
}

const MCP_TOOLS = [
  {
    name: "planlatch_audit_plan",
    description: "Audit a Terraform/OpenTofu plan JSON for state-lineage drift, backup-independence cuts, KMS crypto-shredding, two-step safety weakening, and transitive blast radius.",
    inputSchema: {
      type: "object",
      properties: {
        plan: { type: "object", description: "Parsed tfplan.json object" },
        state: { type: "object", description: "Optional current tfstate JSON object" },
        lockFile: { type: "object", description: "Optional .planlatch/lineage.lock object" },
        workspace: { type: "string", description: "Terraform workspace name (default: 'default')" },
      },
      required: ["plan"],
    },
  },
  {
    name: "planlatch_audit_hcl",
    description: "Run PlanLatch's O(n) static HCL2 safety auditor on raw .tf/.tofu source code before running terraform plan.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Raw HCL2 (.tf / .tofu / .tf.json) source text" },
        file: { type: "string", description: "Optional filename for SARIF/line attribution" },
      },
      required: ["source"],
    },
  },
  {
    name: "planlatch_check_hook",
    description: "Evaluate a proposed coding-agent shell command through PlanLatch's POSIX-tokenized PreToolUse IaC blunder airlock.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command string to inspect" },
      },
      required: ["command"],
    },
  },
  {
    name: "planlatch_verify_lineage",
    description: "Verify a Terraform state's lineage UUID, monotonic serial, and resource count against a git-committed .planlatch/lineage.lock.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: { type: "string" },
        lockFile: { type: "object" },
        state: { type: "object" },
      },
      required: ["workspace", "lockFile"],
    },
  },
];

export async function handleMcpJsonRpc(req: unknown): Promise<JsonRpcResponse | null> {
  if (!isPlainObject(req)) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request (must be object)." } };
  }
  const id = typeof req.id === "string" || typeof req.id === "number" ? req.id : null;
  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." } };
  }

  if (req.method === "notifications/initialized") {
    return null;
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        serverInfo: { name: "planlatch-mcp", version: "1.2.0" },
        capabilities: { tools: {} },
      },
    };
  }

  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (req.method === "tools/call") {
    const params = isPlainObject(req.params) ? req.params : {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = isPlainObject(params.arguments) ? params.arguments : {};

    try {
      const approxLen = JSON.stringify(args).length;
      if (approxLen > MAX_TOOL_PAYLOAD_CHARS) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: `Tool arguments exceed ${MAX_TOOL_PAYLOAD_CHARS} byte limit.` } };
      }

      let data: unknown;
      if (name === "planlatch_audit_plan") {
        const err = validatePlanShape(args.plan) ?? validateStateShape(args.state) ?? validateLockShape(args.lockFile);
        if (err) return { jsonrpc: "2.0", id, error: { code: -32602, message: err } };
        data = await auditPlan(args.plan as TfPlanJson, {
          workspace: typeof args.workspace === "string" ? args.workspace : "default",
          state: (args.state as TfStateJson | undefined) ?? null,
          lockFile: (args.lockFile as LineageLockFile | undefined) ?? null,
          suppressSchemaNotice: true,
        });
      } else if (name === "planlatch_audit_hcl") {
        if (typeof args.source !== "string") {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing string argument 'source'." } };
        }
        data = auditHclSource(args.source, typeof args.file === "string" ? args.file : "main.tf");
      } else if (name === "planlatch_check_hook") {
        if (typeof args.command !== "string" || args.command.length > 65_536) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Argument 'command' must be a string <= 64 KiB." } };
        }
        data = evaluateShellCommandHook(args.command);
      } else if (name === "planlatch_verify_lineage") {
        if (typeof args.workspace !== "string" || !isPlainObject(args.lockFile)) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing string 'workspace' or object 'lockFile'." } };
        }
        const err = validateLockShape(args.lockFile) ?? validateStateShape(args.state);
        if (err) return { jsonrpc: "2.0", id, error: { code: -32602, message: err } };
        data = verifyLineageAgainstLock(
          args.workspace,
          args.lockFile as unknown as LineageLockFile,
          (args.state as TfStateJson | undefined) ?? null
        );
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown MCP tool '${name}'.` } };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
}

export async function runStdioMcpServer(): Promise<void> {
  const reader = Bun.stdin.stream().getReader();
  const dec = new TextDecoder();
  let buf = "";

  const processLine = async (rawLine: string) => {
    const line = rawLine.trim();
    if (!line) return;
    let resp: JsonRpcResponse | null;
    try {
      const parsed = JSON.parse(line) as unknown;
      resp = await handleMcpJsonRpc(parsed);
    } catch {
      resp = { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } };
    }
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    if (buf.length > MAX_STDIO_LINE_BYTES) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Message exceeds 4 MiB stdio buffer limit." } }) + "\n"
      );
      buf = "";
      continue;
    }
    if (buf.includes("\n")) {
      const parts = buf.split("\n");
      buf = parts.pop() ?? "";
      for (const part of parts) {
        await processLine(part);
      }
    }
  }
  if (buf.trim().length > 0) {
    await processLine(buf);
  }
}
