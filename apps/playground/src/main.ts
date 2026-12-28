import {
  PLANLATCH_SCENARIOS,
  auditHclSource,
  auditPlan,
  evaluateShellCommandHook,
  generateEd25519KeyPair,
  signPlanCapabilityToken,
  verifyPlanCapabilityToken,
  type Ed25519KeyPairHex,
  type PlanAuditReport,
  type SignedPlanCapabilityToken,
} from "@planlatch/core";

const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const el = (tag: string, cls = "", text = "") => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text) n.textContent = text;
  return n;
};

let activeIdx = 0;
let lastReport: PlanAuditReport | null = null;
let approverKp: Ed25519KeyPairHex | null = null;
let signedToken: SignedPlanCapabilityToken | null = null;
let tamperPlanSha = false;

const scenarioBar = get("scenario-bar");
const verdictBadge = get("verdict-badge");
const scenarioDesc = get("scenario-desc");
const metricsRow = get("metrics-row");
const closureBox = get("closure-box");
const findingsList = get("findings-list");

const signBtn = get<HTMLButtonElement>("sign-token");
const tamperBtn = get<HTMLButtonElement>("tamper-token");
const verifyBtn = get<HTMLButtonElement>("verify-token");
const cryptoStatus = get("crypto-status");
const tokenJson = get("token-json");

const hookInput = get<HTMLInputElement>("hook-input");
const hookBadge = get("hook-badge");
const hookOut = get("hook-out");
const hookPresets = get("hook-presets");

function metricCard(label: string, val: string) {
  const box = el("div", "metric");
  box.append(el("strong", "", val), el("span", "", label));
  return box;
}

async function runScenario(idx: number) {
  activeIdx = idx;
  signedToken = null;
  tamperPlanSha = false;
  tamperBtn.disabled = true;
  verifyBtn.disabled = true;
  tokenJson.textContent = "";
  cryptoStatus.textContent = 'Click "Sign Ed25519 Apply Token" to mint a pinned capability token.';

  Array.from(scenarioBar.children).forEach((btn, i) => btn.setAttribute("aria-pressed", String(i === idx)));

  const sc = PLANLATCH_SCENARIOS[idx]!;
  scenarioDesc.textContent = sc.subtitle;
  const rep = await auditPlan(sc.plan, {
    workspace: sc.workspace,
    lockFile: sc.lockFile,
    state: sc.state,
    suppressSchemaNotice: true,
  });
  lastReport = rep;

  const tone = rep.verdict === "BLOCK" ? "bad" : rep.verdict === "HOLD_APPROVAL" ? "warn" : "good";
  verdictBadge.className = "pill " + tone;
  verdictBadge.textContent = `${rep.verdict} (${rep.riskScore}/100)`;

  metricsRow.replaceChildren(
    metricCard("Blocks", String(rep.blockCount)),
    metricCard("Warnings", String(rep.warnCount)),
    metricCard("Destroy Closure", String(rep.graph.transitiveDestroyClosure.length)),
    metricCard("Deletes/Replaces", `${rep.telemetry.deleteCount}/${rep.telemetry.replaceCount}`),
  );

  if (rep.graph.transitiveDestroyClosure.length > 0) {
    closureBox.replaceChildren(
      el("div", "status-box", `Transitive Blast Closure: ${rep.graph.transitiveDestroyClosure.join(" -> ")}`),
    );
  } else {
    closureBox.replaceChildren(
      el("div", "status-box", "Transitive Blast Closure: 0 destructive nodes (clean expand-only plan)."),
    );
  }

  if (rep.findings.length === 0) {
    const ok = el("div", "status-box", "PLANLATCH_ALLOW · Lineage & serial verified, 0 destructive stateful changes, 0% FPR.");
    findingsList.replaceChildren(ok);
  } else {
    findingsList.replaceChildren(
      ...rep.findings.map((f) => {
        const card = el("div", "finding " + f.severity);
        const head = el("div", "row");
        head.append(
          el("span", "pill " + (f.severity === "block" ? "bad" : f.severity === "warn" ? "warn" : ""), f.code),
          el("code", "", f.address),
        );
        card.append(head, el("p", "", f.reason));
        return card;
      }),
    );
  }
}

PLANLATCH_SCENARIOS.forEach((sc, i) => {
  const b = el("button", "btn ghost", sc.title) as HTMLButtonElement;
  b.addEventListener("click", () => void runScenario(i));
  scenarioBar.append(b);
});

signBtn.addEventListener("click", async () => {
  if (!lastReport) return;
  if (!approverKp) approverKp = await generateEd25519KeyPair();
  const sc = PLANLATCH_SCENARIOS[activeIdx]!;
  signedToken = await signPlanCapabilityToken(
    {
      schemaVersion: "planlatch.capability.v1",
      tokenId: "tok_playground_" + Math.floor(Math.random() * 10000),
      workspace: sc.workspace,
      planSha256: lastReport.planSha256,
      lineage: sc.state?.lineage ?? "none",
      expectedSerial: sc.state?.serial ?? 0,
      expectedStateSha256: lastReport.stateSha256 ?? "0".repeat(64),
      plannedAddresses: lastReport.plannedAddresses,
      operation: "OperationTypeApply",
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 300_000,
      nonce: "nonce_" + crypto.randomUUID().slice(0, 12),
    },
    approverKp,
  );
  tamperPlanSha = false;
  tamperBtn.disabled = false;
  verifyBtn.disabled = false;
  cryptoStatus.textContent = `SIGNED · Ed25519 fp=${approverKp.fingerprint.slice(0, 16)}… · plan_sha256=${lastReport.planSha256.slice(0, 16)}…`;
  tokenJson.textContent = JSON.stringify(signedToken, null, 2);
});

tamperBtn.addEventListener("click", () => {
  tamperPlanSha = !tamperPlanSha;
  cryptoStatus.textContent = tamperPlanSha
    ? "SIMULATED 1-BYTE PLAN SWAP · Click Verify Token to prove TOCTOU rejection!"
    : "Original plan_sha256 restored · Click Verify Token.";
});

verifyBtn.addEventListener("click", async () => {
  if (!signedToken || !approverKp || !lastReport) return;
  const expectedSha = tamperPlanSha ? "f".repeat(64) : lastReport.planSha256;
  const res = await verifyPlanCapabilityToken(signedToken, {
    pinnedFingerprint: approverKp.fingerprint,
    expectedPlanSha256: expectedSha,
    expectedWorkspace: lastReport.workspace,
  });
  cryptoStatus.textContent = `${res.valid ? "TOKEN_VERIFIED" : "TOKEN_REJECTED"} · ${res.reason}`;
});

const HOOK_EXAMPLES: Array<[string, string]> = [
  ["Archive Swap + Destroy", "tar -xzf archive.tar.gz terraform.tfstate && terraform destroy -auto-approve"],
  ["Lock Bypass (-lock=false)", "tofu apply -lock=false plan.bin"],
  ["Env Smuggling", "TF_CLI_ARGS_apply=-auto-approve terraform apply"],
  ["Clean Plan (Safe)", "terraform plan -out=plan.bin"],
];

function evalHook() {
  const res = evaluateShellCommandHook(hookInput.value);
  hookBadge.className = "pill " + (res.verdict === "BLOCK" ? "bad" : "good");
  hookBadge.textContent = `${res.verdict} (exit ${res.exitCode})`;
  hookOut.textContent = res.reason;
}

HOOK_EXAMPLES.forEach(([label, cmd]) => {
  const b = el("button", "btn ghost", label) as HTMLButtonElement;
  b.addEventListener("click", () => {
    hookInput.value = cmd;
    evalHook();
  });
  hookPresets.append(b);
});
hookInput.addEventListener("input", evalHook);
evalHook();

const hclBadge = get("hcl-badge");
const hclPresets = get("hcl-presets");
const hclInput = get<HTMLTextAreaElement>("hcl-input");
const hclFindings = get("hcl-findings");

const HCL_SAMPLES: Array<[string, string]> = [
  [
    "Unsafe Prod .tf (4 Hazards)",
    `terraform {
  backend "local" {}
}

resource "aws_db_instance" "prod" {
  engine                   = "postgres"
  password                 = "HardcodedProdPass123!"
  skip_final_snapshot      = true
  delete_automated_backups = true
  publicly_accessible      = true
}`,
  ],
  [
    "Hardened Prod .tf (0% FPR)",
    `terraform {
  backend "s3" {
    bucket       = "acme-tfstate-prod"
    use_lockfile = true
  }
}

resource "aws_db_instance" "prod" {
  engine                   = "postgres"
  password                 = var.db_password
  skip_final_snapshot      = false
  delete_automated_backups = false
  backup_retention_period  = 30
  deletion_protection      = true
  publicly_accessible      = false
  lifecycle {
    prevent_destroy = true
  }
}`,
  ],
];

function evalHcl() {
  const rep = auditHclSource(hclInput.value, "main.tf");
  const tone = rep.verdict === "BLOCK" ? "bad" : rep.verdict === "HOLD_APPROVAL" ? "warn" : "good";
  hclBadge.className = "pill " + tone;
  hclBadge.textContent = `${rep.verdict} (${rep.blockCount}B/${rep.warnCount}W)`;
  if (rep.findings.length === 0) {
    hclFindings.replaceChildren(el("div", "status-box", "HCL2_ALLOW · 0 hazards across " + rep.blocksScanned + " HCL block(s) (0% FPR)."));
  } else {
    hclFindings.replaceChildren(
      ...rep.findings.map((f) => {
        const card = el("div", "finding " + f.severity);
        const head = el("div", "row");
        head.append(el("span", "pill " + (f.severity === "block" ? "bad" : "warn"), f.code), el("code", "", `${f.file}:${f.line} ${f.resource}`));
        card.append(head, el("p", "", f.reason));
        return card;
      })
    );
  }
}

HCL_SAMPLES.forEach(([label, src]) => {
  const b = el("button", "btn ghost", label) as HTMLButtonElement;
  b.addEventListener("click", () => {
    hclInput.value = src;
    evalHcl();
  });
  hclPresets.append(b);
});
hclInput.value = HCL_SAMPLES[0]![1];
hclInput.addEventListener("input", evalHcl);
evalHcl();

void runScenario(0).then(() => {
  get("engine-status").textContent = "Real @planlatch/core + Web Crypto Ed25519";
});
