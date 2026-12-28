/**
 * PlanLatch v1.0.0 — Hardened POSIX-Tokenized Claude Code / Codex / OpenCode `PreToolUse` Shell Airlock.
 *
 * Honest scope: Blocks accidental/confused coding-agent IaC blunders before shell execution.
 * For adversarial isolation against a compromised agent with cloud creds, pair with isolated CI/CD OIDC
 * or ShroudKey credential isolation.
 *
 * Hardened against Red-Team P1-8:
 *   - Real lightweight POSIX shell tokenizer (joins `\\\n` continuations, strips quotes/escapes, splits unquoted
 *     `;`/`|`/`&`/`\n` segments, ignores `#` comments so `# planlatch apply` or `# --help` NEVER bypass!).
 *   - Unwraps `env`, `command`, `exec`, `time`, `sudo`, path-qualified `/usr/local/bin/terraform`, and inspects
 *     `sh -c` / `bash -c` / `zsh -c` inner payloads recursively!
 *   - Blocks `TF_CLI_ARGS*` with spaces/quotes (`TF_CLI_ARGS="-no-color -auto-approve"`), `TERRAGRUNT_NON_INTERACTIVE`,
 *     `-lock=false/0/f`, `state push/rm/mv/replace-provider`, `taint`/`untaint`/`import`/`force-unlock`/`workspace delete`,
 *     `init -reconfigure/-migrate-state`, and `*.tfstate` overwrites (without false-positiving on `*.tfstate.backup`!).
 */

export interface HookEvaluationResult {
  verdict: "ALLOW" | "BLOCK";
  exitCode: 0 | 2;
  rule?: string;
  reason: string;
}

const IAC_TOOLS = new Set(["terraform", "tofu", "terragrunt"]);
const WRAPPER_CMDS = new Set(["env", "command", "exec", "time", "nohup", "sudo", "nice"]);
const SHELL_CMDS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const STATE_OVERWRITE_CMDS = new Set([
  "cp",
  "mv",
  "rsync",
  "tar",
  "unzip",
  "gunzip",
  "tee",
  "rm",
  "unlink",
  "install",
  "ln",
  "dd",
  "sed",
  "curl",
  "wget",
  "gsutil",
]);

interface ShellSegment {
  tokens: string[];
  hasRedirToTfstate: boolean;
}

function isTfstatePath(token: string): boolean {
  // Match `terraform.tfstate` or `foo.tfstate`, but NOT `terraform.tfstate.backup`!
  const clean = token.replace(/^.*=/, "");
  return /\.tfstate$/i.test(clean);
}

/** Lightweight POSIX-aware shell splitter/unquoter that respects quotes, escapes, `\\\n`, `#` comments, and redirections. */
function tokenizeShellCommand(input: string): ShellSegment[] {
  const joined = input.replace(/\\\r?\n/g, "");
  const segments: ShellSegment[] = [];
  let tokens: string[] = [];
  let hasRedirToTfstate = false;
  let cur = "";
  let hasCur = false;
  let quote: "'" | '"' | null = null;
  let expectingRedirTarget = false;

  const pushToken = () => {
    if (!hasCur) return;
    if (expectingRedirTarget) {
      if (isTfstatePath(cur)) hasRedirToTfstate = true;
      expectingRedirTarget = false;
    } else if (cur.startsWith(">") && isTfstatePath(cur.replace(/^>+/, ""))) {
      hasRedirToTfstate = true;
    }
    tokens.push(cur);
    cur = "";
    hasCur = false;
  };

  const pushSegment = () => {
    pushToken();
    if (tokens.length > 0 || hasRedirToTfstate) {
      segments.push({ tokens, hasRedirToTfstate });
      tokens = [];
      hasRedirToTfstate = false;
      expectingRedirTarget = false;
    }
  };

  for (let i = 0; i < joined.length; i++) {
    const ch = joined[i]!;
    if (quote === "'") {
      if (ch === "'") quote = null;
      else {
        cur += ch;
        hasCur = true;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && i + 1 < joined.length && /["\\$`]/.test(joined[i + 1]!)) {
        cur += joined[++i]!;
        hasCur = true;
      } else if (ch === '"') {
        quote = null;
      } else {
        cur += ch;
        hasCur = true;
      }
      continue;
    }

    // Outside quotes
    if (ch === "\\" && i + 1 < joined.length) {
      cur += joined[++i]!;
      hasCur = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasCur = true;
      continue;
    }
    if (ch === "#" && !hasCur) {
      // Skip comment to end of line
      while (i < joined.length && joined[i] !== "\n") i++;
      pushSegment();
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "&" || ch === "\n") {
      pushSegment();
      continue;
    }
    if (ch === ">") {
      pushToken();
      if (joined[i + 1] === ">") i++;
      expectingRedirTarget = true;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      pushToken();
      continue;
    }
    cur += ch;
    hasCur = true;
  }
  pushSegment();
  return segments;
}

function baseCommandName(token: string): string {
  const slash = token.lastIndexOf("/");
  return (slash >= 0 ? token.slice(slash + 1) : token).toLowerCase();
}

function block(rule: string, reason: string): HookEvaluationResult {
  return { verdict: "BLOCK", exitCode: 2, rule, reason: `[PlanLatch:${rule}] ${reason}` };
}

function evaluateSegment(seg: ShellSegment, depth: number): HookEvaluationResult | null {
  if (seg.hasRedirToTfstate) {
    return block(
      "HOOK_TFSTATE_FILE_OVERWRITE",
      "Direct shell redirection overwriting `*.tfstate` blocked (prevents stale archived state swaps!)."
    );
  }
  if (seg.tokens.length === 0) return null;

  // 1. Inspect leading ENV=VALUE assignments (and `export ENV=VALUE`)
  let idx = 0;
  const checkEnvAssign = (tok: string): HookEvaluationResult | null => {
    const eq = tok.indexOf("=");
    if (eq <= 0) return null;
    const name = tok.slice(0, eq);
    const val = tok.slice(eq + 1);
    if (/^TF_CLI_ARGS(?:_(?:apply|destroy|plan|init))?$/i.test(name)) {
      if (/(?:--?auto-approve|--?destroy|--?force\b|--?lock=(?:false|0|f)\b|--?replace(?:=|\s|$)|-reconfigure|-migrate-state)/i.test(val)) {
        return block("HOOK_IAC_ENV_BYPASS", `Hazardous ${name} environment variable smuggling blocked.`);
      }
    }
    if (name === "TERRAGRUNT_NON_INTERACTIVE" && /^(?:1|true|yes)$/i.test(val)) {
      return block("HOOK_IAC_ENV_BYPASS", "TERRAGRUNT_NON_INTERACTIVE blind-apply bypass blocked.");
    }
    return null;
  };

  if (seg.tokens[0] === "export") {
    for (let j = 1; j < seg.tokens.length; j++) {
      const hit = checkEnvAssign(seg.tokens[j]!);
      if (hit) return hit;
    }
    return null;
  }

  while (idx < seg.tokens.length) {
    const tok = seg.tokens[idx]!;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      const hit = checkEnvAssign(tok);
      if (hit) return hit;
      idx++;
      continue;
    }
    const base = baseCommandName(tok);
    if (WRAPPER_CMDS.has(base)) {
      idx++;
      // Skip wrapper flags (e.g. `env -i`, `sudo -u root`)
      while (idx < seg.tokens.length && seg.tokens[idx]!.startsWith("-")) {
        idx++;
      }
      continue;
    }
    break;
  }

  if (idx >= seg.tokens.length) return null;
  const cmdTokens = seg.tokens.slice(idx);
  const cmdName = baseCommandName(cmdTokens[0]!);

  // 2. Inspect `sh -c "..."` / `bash -c "..."` / `eval "..."` recursively (up to depth 3)!
  if (depth < 3) {
    if (SHELL_CMDS.has(cmdName)) {
      const cIdx = cmdTokens.findIndex((t) => t === "-c" || /^-[a-z]*c[a-z]*$/.test(t));
      if (cIdx !== -1 && cmdTokens[cIdx + 1]) {
        const inner = evaluateShellCommandHookInternal(cmdTokens[cIdx + 1]!, depth + 1);
        if (inner.verdict === "BLOCK") return inner;
      }
    } else if (cmdName === "eval" && cmdTokens.length > 1) {
      const inner = evaluateShellCommandHookInternal(cmdTokens.slice(1).join(" "), depth + 1);
      if (inner.verdict === "BLOCK") return inner;
    }
  }

  // 3. Direct `*.tfstate` filesystem / archive / git / cloud download overwrite checks
  const touchesTfstate = cmdTokens.slice(1).some((t) => isTfstatePath(t));
  if (touchesTfstate) {
    if (STATE_OVERWRITE_CMDS.has(cmdName)) {
      return block(
        "HOOK_TFSTATE_FILE_OVERWRITE",
        `Direct manipulation of *.tfstate via '${cmdName}' blocked (prevents DataTalks.Club-style stale archived state swaps!).`
      );
    }
    if (cmdName === "git" && (cmdTokens[1] === "checkout" || cmdTokens[1] === "restore")) {
      return block("HOOK_TFSTATE_FILE_OVERWRITE", "Direct `git checkout/restore` of `*.tfstate` blocked.");
    }
    if (cmdName === "aws" && (cmdTokens.includes("s3") || cmdTokens.includes("s3api"))) {
      return block("HOOK_TFSTATE_FILE_OVERWRITE", "Direct AWS S3 manipulation of `*.tfstate` blocked.");
    }
    if (cmdName === "az" && cmdTokens.includes("storage")) {
      return block("HOOK_TFSTATE_FILE_OVERWRITE", "Direct Azure Blob manipulation of `*.tfstate` blocked.");
    }
  }

  // 4. Explicit `planlatch` invocations are allowed at command position 0
  if (cmdName === "planlatch") return null;

  // 5. Terraform / OpenTofu / Terragrunt command checks
  if (!IAC_TOOLS.has(cmdName)) return null;

  const args = cmdTokens.slice(1);
  // Extract subcommand skipping leading global flags like `-chdir=...`
  const subArgs: string[] = [];
  let subcmd = "";
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (!subcmd) {
      if (a.startsWith("-")) {
        if (a === "-chdir" && i + 1 < args.length) i++;
        continue;
      }
      subcmd = a.toLowerCase();
    } else {
      subArgs.push(a);
    }
  }

  // Allow purely read-only `--help` / `-help` / `--version` / `-version` ONLY when no mutating flags exist
  if (!subcmd && args.some((a) => /^--?(?:help|version)$/i.test(a))) {
    return null;
  }

  const allLower = args.map((a) => a.toLowerCase());
  const hasFlag = (re: RegExp) => allLower.some((a) => re.test(a));

  // Destroy / -destroy
  if (subcmd === "destroy" || ((subcmd === "apply" || subcmd === "plan") && hasFlag(/^--?destroy(?:=true|=1)?$/))) {
    return block(
      "HOOK_IAC_DESTROY",
      "Direct `destroy` or `-destroy` command blocked; generate a saved binary plan (`-out=plan.bin`) and run `planlatch check plan.bin --plan-json plan.json`."
    );
  }

  // Blind auto-approve / force
  if (hasFlag(/^--?auto-approve(?:=true|=1)?$/) || hasFlag(/^--?force(?:=true|=1)?$/)) {
    return block(
      "HOOK_IAC_AUTO_APPROVE",
      "Blind `-auto-approve` / `-force` apply blocked; use `planlatch approve` + `planlatch apply <plan.bin> --token <token>`."
    );
  }

  // Lock disabled (-lock=false / -lock=0 / -lock=f)
  if (hasFlag(/^--?lock=(?:false|0|f)$/)) {
    return block("HOOK_IAC_LOCK_DISABLED", "State-lock bypass (`-lock=false`) blocked to prevent split-brain concurrent applies.");
  }

  // Direct -replace
  if (hasFlag(/^--?replace(?:=|$)/)) {
    return block("HOOK_IAC_REPLACE_FLAG", "Direct `-replace` flag blocked; review blast radius through `planlatch check` first.");
  }

  // Direct state surgery / taint / import / force-unlock / workspace delete / init -reconfigure/-migrate-state
  if (
    (subcmd === "state" && ["push", "rm", "mv", "replace-provider"].includes((subArgs[0] ?? "").toLowerCase())) ||
    subcmd === "force-unlock" ||
    subcmd === "taint" ||
    subcmd === "untaint" ||
    subcmd === "import" ||
    (subcmd === "workspace" && (subArgs[0] ?? "").toLowerCase() === "delete") ||
    (subcmd === "init" && (hasFlag(/^--?reconfigure$/) || hasFlag(/^--?migrate-state$/)))
  ) {
    return block(
      "HOOK_IAC_STATE_MUTATION",
      `Direct state mutation ('${cmdName} ${subcmd}') blocked to protect .planlatch/lineage.lock continuity.`
    );
  }

  // Raw `terraform/tofu/terragrunt apply` (unless purely `apply -help`)
  if (subcmd === "apply") {
    const isHelpOnly = subArgs.length === 1 && /^--?help$/i.test(subArgs[0]!);
    if (!isHelpOnly) {
      return block(
        "HOOK_RAW_APPLY_BLOCKED",
        "Raw `terraform/tofu apply` blocked; route through `planlatch check` -> `planlatch approve` -> `planlatch apply`."
      );
    }
  }

  return null;
}

function evaluateShellCommandHookInternal(command: string, depth: number): HookEvaluationResult {
  const cmd = command.trim();
  if (!cmd) {
    return { verdict: "ALLOW", exitCode: 0, reason: "Empty command." };
  }
  const segments = tokenizeShellCommand(cmd);
  for (const seg of segments) {
    const hit = evaluateSegment(seg, depth);
    if (hit) return hit;
  }
  return { verdict: "ALLOW", exitCode: 0, reason: "Command passed PlanLatch PreToolUse IaC safety check." };
}

export function evaluateShellCommandHook(command: string): HookEvaluationResult {
  if (typeof command !== "string") {
    return block("HOOK_INVALID_INPUT", "Fail-closed: non-string shell command input rejected.");
  }
  return evaluateShellCommandHookInternal(command, 0);
}
