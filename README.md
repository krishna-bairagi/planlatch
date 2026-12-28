# PlanLatch

**Let your coding agent write Terraform & OpenTofu. Never let a state-file swap, blind `-auto-approve`, or last-backup wipe destroy production.**

[![CI](https://github.com/krishna-bairagi/planlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/krishna-bairagi/planlatch/actions/workflows/ci.yml)
[![Release & SLSA Provenance](https://github.com/krishna-bairagi/planlatch/actions/workflows/release.yml/badge.svg)](https://github.com/krishna-bairagi/planlatch/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Interactive Zero-Mock Browser Playground (100% Real `@planlatch/core` + Web Crypto Ed25519 in your browser tab):**  
> **https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app**

---

## Why PlanLatch Exists

On February 26, 2026, an autonomous coding agent running Terraform for DataTalks.Club unpacked an archived stale state file on a fresh laptop, planned a destructive teardown against production AWS RDS with Terraform's default `delete_automated_backups = true` and `skip_final_snapshot = true`, and wiped production databases and automated snapshots in a single apply.

**PlanLatch** is a zero-Docker, zero-dependency-core Terraform & OpenTofu **State-Lineage, Backup-Independence Blast-Radius & Ed25519 Plan-to-Apply Airlock**:

1. **Multi-Workspace `.planlatch/lineage.lock` (Git-Committed, ZERO Secrets):** Pins each workspace's `lineage` UUID, monotonic `minSerial`, `expectedResourceCountMin`, and `protectedAddresses` (including `moved` `previous_address` and indexed instances). Catches new-laptop empty-state amnesia, archived state rollbacks, and cross-workspace state swaps before `apply` ever runs.
2. **Real `tfplan.json` Blast-Radius & Fault-Domain Backup-Independence Verifier:** Walks `configuration` expression references, `depends_on`, `local.*`/`module.*`/`data.*` chains, `count`/`for_each` lifting, and `prior_state` defining ARN/ID edges. Enforces exact cloud provider defaults (`aws_db_instance.delete_automated_backups` defaults to `true`, `skip_final_snapshot` defaults to `false`), detects co-located KMS crypto-shredding of surviving stores/backups, two-step safety weakening (`deletion_protection: true -> false`, `backup_retention_period` drops, S3 versioning suspension, DynamoDB PITR disable), and `removed { lifecycle { destroy = false } }` (`["forget"]`).
3. **TOCTOU-Proof Binary `.tfplan` ZIP Inspector & Ed25519 WYSIWYS Capability Tokens:** Pins binary `.tfplan` archives via `O_NOFOLLOW | O_NONBLOCK` into a mode-`0700` directory (`0600` file), verifies CRC-32 + anti-shadowing CD/LFH consistency, extracts `tfstate-prev` (pre-refresh baseline matching `terraform state pull`), and binds single-use pinned Ed25519 capability tokens to `(plan_sha256, lineage, expected_serial, expected_state_sha256, planned_addresses)`.
4. **Optional Cooperative Loopback HTTP State-Backend Latch (`planlatch backend`):** Real `127.0.0.1` Terraform/OpenTofu HTTP backend wire proxy supporting `TF_HTTP_PASSWORD` Basic Auth, client `LockInfo.ID` 1:1 lease binding, atomic `BEGIN IMMEDIATE` single-use nonce burn, `TF_STATE_PERSIST_INTERVAL` multi-checkpoint commits + idempotent replay + `409 STATE_FORK_CONFLICT`, non-heartbeat orphan-apply non-takeover (`planlatch reconcile`), default-deny `POST`/`PUT` without `?ID=` (`428`), unconditional `DELETE` `405`, AES-256-GCM encrypted state storage at rest (`0600` external `state.key`), and post-apply `STATE_PLAN_DIVERGENCE` + `ENCRYPTED_STATE_BLIND` receipts.
5. **POSIX-Tokenized `PreToolUse` Shell Blunder Airlock:** Blocks `terraform/tofu/terragrunt destroy`, `-auto-approve`, `-lock=false`, `-replace=`, `TF_CLI_ARGS*` smuggling, `state push/rm/mv/replace-provider`, `taint`/`import`/`force-unlock`, `init -reconfigure/-migrate-state`, and direct `*.tfstate` overwrites across Claude Code, Codex, and OpenCode.

---

## 30-Second Quick Start (Zero Docker)

```sh
# Install standalone SHA-256 verified CLI bundle
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/planlatch/main/install.sh | sh

# 1. Run instant (<1s) DataTalks.Club state-swap replay + Ed25519 tamper demo
planlatch demo

# 2. Pin your production workspace lineage in Git (ZERO secrets written!)
terraform state pull > /tmp/current.tfstate
planlatch init --state /tmp/current.tfstate --workspace prod --protect aws_db_instance.core,aws_vpc.main
rm /tmp/current.tfstate

# 3. Audit a saved binary plan + JSON plan & export SARIF 2.1.0 for GitHub Code Scanning
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
planlatch check plan.bin --plan-json plan.json --workspace prod --sarif planlatch.sarif

# 4. Generate an isolated Ed25519 approver keypair (~/.planlatch/approver.key.json), approve, apply & export a 6-Plane receipt
planlatch keygen
planlatch approve plan.bin --plan-json plan.json --key ~/.planlatch/approver.key.json --workspace prod --out tok.json
planlatch apply plan.bin --token tok.json --approver-fp <64-hex-fingerprint> --workspace prod
planlatch receipt export --out planlatch.receipt.json
```

---

## Why Not Existing Tools?

| Capability | OPA / Conftest / Checkov | Atlantis / Spacelift / TFC | Cloud IAM / SCPs | **PlanLatch** |
|---|---|---|---|---|
| **Local coding-agent `PreToolUse` + binary `.tfplan` airlock** | Static Rego/HCL rules only; no shell hook or binary plan pinning | Requires hosted/self-hosted PR server; blind to local agent runs | Cannot distinguish approved plan from accidental `terraform destroy` | **POSIX-tokenized hook + `O_NOFOLLOW` binary `.tfplan` pin + `tfstate-prev` extraction** |
| **State-lineage & monotonic serial amnesia fence** | No `.planlatch/lineage.lock` continuity tracking | Backend-dependent; does not guard local/archived state swaps | No awareness of Terraform `lineage` UUID or `serial` rollback | **Git-committed `.planlatch/lineage.lock` catches empty-state amnesia & stale archive swaps** |
| **Fault-domain backup-independence & KMS crypto-shredding** | Must hand-author custom Rego per provider default | No cross-resource backup/KMS fault-domain cut analysis | Enforces per-API denials, not plan-wide backup cut or 2-step weakening | **Built-in AWS/GCP/Azure defaults (`delete_automated_backups !== false`), KMS crypto-shred & 2-step weakening** |
| **Cryptographic WYSIWYS plan-to-apply token + HTTP backend latch** | No Ed25519 plan-to-apply capability binding | Proprietary server-side apply lock | No plan SHA-256 or `planned_addresses` state-divergence proof | **Pinned Ed25519 single-use capability tokens + loopback HTTP state latch + hash-chained receipts** |

---

## Claude Code / Codex / OpenCode `PreToolUse` Hook

Add to `.claude/settings.json` (blocks accidental IaC blunders with exit code `2` before shell execution):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "planlatch hook check --stdin"
          }
        ]
      }
    ]
  }
}
```

> **Honest Security Boundary:** A local `PreToolUse` shell hook is a **blunder guard** against accidental/confused agents. Against a *compromised* agent with raw cloud credentials in the same shell, pair PlanLatch with an isolated CI/CD runner (GitHub Action + OIDC) or [ShroudKey](https://github.com/krishna-bairagi/shroudkey) credential isolation. Similarly, `planlatch backend` enforces token/lineage/serial/lock continuity on the state wire and detects post-apply `STATE_PLAN_DIVERGENCE`, while binary `.tfplan` substitution defense requires running `planlatch check` + apply in an isolated runner. OpenTofu client-side encrypted state envelopes are persisted honestly and tagged `ENCRYPTED_STATE_BLIND` (per-address Merkle inspection runs client-side).

---

## GitHub Actions CI + SARIF 2.1.0 Code Scanning

```yaml
- name: PlanLatch Terraform/OpenTofu Airlock
  uses: krishna-bairagi/planlatch@v1.0.0
  with:
    plan: plan.bin
    plan-json: plan.json
    workspace: prod
    lock: .planlatch/lineage.lock
    sarif: planlatch.sarif
    strict: "true"

- name: Upload PlanLatch SARIF
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: planlatch.sarif
```

---

## Reproducible Empirical Benchmarks (`bun run bench`)

Measured locally on **Bun 1.5.0 (`darwin/arm64`)** — run `bun run bench` or `bun run bench -- --json` to reproduce:

| Workload | Throughput | p50 | p95 | p99 |
|---|---:|---:|---:|---:|
| `auditPlan` (250-resource graph + backup-cut + lineage) | **537 ops/s** | 1.84 ms | 2.21 ms | 2.42 ms |
| `inspectBinaryTfPlan` (250-resource ZIP `tfstate-prev` + CRC-32 + anti-shadowing) | **1,556 ops/s** | 616 µs | 949 µs | 1.08 ms |
| `computeRedactedStateMerkle` (250-resource keyed-HMAC Merkle) | **144 ops/s** | 6.90 ms | 8.04 ms | 8.63 ms |
| `verifyPlanCapabilityToken` (pinned Ed25519 WYSIWYS) | **13,582 ops/s** | 70.6 µs | 85.1 µs | 103.0 µs |
| `evaluateShellCommandHook` (POSIX-tokenized `PreToolUse` airlock) | **483,615 ops/s** | 1.58 µs | 3.54 µs | 5.79 µs |
| `auditPlan` (DataTalks.Club Feb 2026 replay) | **18,837 ops/s** | 48.2 µs | 72.9 µs | 105.3 µs |

---

## Pre-Release Security Verification

- **52/52 deterministic tests passing (`6,890+` assertions)** across unit, adversarial precision corpus (**10 IaC disaster traps @ 100% recall + 8 clean prod controls @ 0% FPR**), O(n) HCL2 + `.tf.json` static auditor, W3C OTLP exporter, JSON-RPC 2.0 MCP server, loopback HTTP state-backend E2E, binary `.tfplan` TOCTOU pinning, `keygen`/`approve`/`apply`/`receipt export` E2E, seeded Mulberry32 property fuzzer, and **31 independent Staff Red-Team audit regressions (14 P0s + 17 P1s closed across v1.0.0–v1.2.0)**.
- **Zero external runtime dependencies** in `@planlatch/core` and zero-mock browser playground.
- **SLSA Build Provenance** signed GitHub Release artifacts + SHA-256 verified `install.sh`.

---

## Part of the 6-Layer Autonomous Agent Safety Stack

PlanLatch serves as **Plane 6 (Infrastructure / IaC Airlock)** alongside five complementary zero-Docker open-source verification planes:

| Plane | Project | Boundary Protected | Live Playground |
|---|---|---|---|
| **Plane 1** | [ShroudKey](https://github.com/krishna-bairagi/shroudkey) | Credentials, SSRF & Egress Airlock | [shroudkey-playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 2** | [AlibiLock](https://github.com/krishna-bairagi/alibilock) | Agent Transcript & Supply-Chain Evidence | [alibilock-playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 3** | [RowLatch](https://github.com/krishna-bairagi/rowlatch) | PostgreSQL / SQLite DDL & SQL Mutation Airlock | [rowlatch-playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 4** | [IdemSeal](https://github.com/krishna-bairagi/idemseal) | Outbound Payment / Webhook Idempotency & Budget Airlock | [idemseal-playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 5** | [DomClamp](https://github.com/krishna-bairagi/domclamp) | Browser DOM, WebMCP & Cross-Plane Receipt Verifier | [domclamp-playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 6** | **PlanLatch** (this repo) | Terraform & OpenTofu State-Lineage, Backup-Cut & Apply Airlock | [planlatch-playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| **Plane 7** | [RefLatch](https://github.com/krishna-bairagi/reflatch) | npm / PyPI / Git Outbound Release & Artifact Airlock | [reflatch-playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |

## License

Apache-2.0 — see [LICENSE](LICENSE).
