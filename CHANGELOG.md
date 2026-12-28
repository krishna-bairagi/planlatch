# Changelog

## v1.2.0 — O(n) HCL2 Static IaC Auditor, W3C OTLP Exporter, MCP Server & 3rd Red-Team Hardening (2026-12-28)

### Added
- **Strictly Linear O(n) HCL2 + `.tf.json` Static IaC Safety Auditor (`auditHclSource` + `buildHclAuditSarif` + `planlatch audit-hcl --sarif`):** Audits raw `.tf`, `.tofu`, `.tf.json`, and `.tofu.json` source before `terraform plan` runs — catching local state backends, unsafe DB backup/deletion settings & omitted AWS defaults, `force_destroy`, weak KMS deletion windows, public DB exposure (`aws_vpc_security_group_ingress_rule`, `aws_security_group`, `dynamic "ingress"`, GCP Cloud SQL), dangerous `local-exec`/`remote-exec` provisioners, hardcoded secrets (on resources, `provider`, and `connection` blocks), and missing `lifecycle { prevent_destroy = true }` at 0% FPR (audits 2,000 blocks in ~7ms!).
- **W3C OTLP/HTTP JSON Trace Exporter (`buildPlanLatchOtlpTrace` + `planlatch export-otlp`):** Completes OpenTelemetry trace observability across all 6 Flagships.
- **Zero-Dependency JSON-RPC 2.0 MCP Server (`planlatch mcp`):** Exposes `planlatch_audit_plan`, `planlatch_audit_hcl`, `planlatch_check_hook`, and `planlatch_verify_lineage` natively over stdio for Claude Code, Cursor, Codex, and Windsurf.
- **GitHub Action HCL2 Wiring (`action.yml`) & Live Playground HCL2 Tab:** Wired `hcl-path`/`hcl-sarif` into `action.yml` and added the live browser HCL2 Static IaC Auditor panel to `planlatch-playground`.

### Security Hardening (3rd Independent Staff Red-Team Audit — 8/8 Findings Closed: 5 P0 + 3 P1)
- Closed `P0-1` (nested quotes inside `${...}` interpolation & fail-closed unclosed syntax), `P0-2` (full operator lexing + expression folding + `!true`/`!false` 0% FPR), `P0-3` (modern `aws_vpc_security_group_ingress_rule`, `dynamic "ingress"`, GCP Cloud SQL nested blocks, AWS omitted defaults, `provider` secrets, `remote-exec` `inline`), `P0-4` (escaped `$${` & empty `${""}` secret bypasses), `P0-5` (`.tf.json` support + 0-file fail-closed + `O_NOFOLLOW` 5 MiB cap), `P1-1` (`action.yml` fail-closed `--lock` + `--frozen-lockfile`), `P1-2` (MCP 4 MiB stdio buffer cap + strict plain-object/array validation), and `P1-3` (OTLP `NaN`/`Infinity` guard & parent span enclosure).

## v1.1.0 — Hardened Cryptographic Plan-to-Apply Wrapper & 6-Plane Receipt Export (2026-12-28)

### Added
- **End-to-End Plan-to-Apply CLI Airlock (`planlatch keygen`, `approve`, `apply`, `receipt export`):**
  - `planlatch keygen` writes a mode-`0600` Ed25519 approver keypair outside the agent workspace (`~/.planlatch/approver.key.json`) with `--force` overwrite guard.
  - `planlatch approve` pins binary `.tfplan` via `O_NOFOLLOW | O_NONBLOCK`, cross-verifies `tfstate-prev` resource parity against `--plan-json`, refuses `BLOCK` plans unless `--force-override --reason "..."` is supplied, mints a single-use Ed25519 WYSIWYS capability token (`0600` atomic write), and persists an immutable `approved_manifests` record.
  - `planlatch apply` pins the target binary `.tfplan`, verifies the pinned Ed25519 token against `(plan_sha256, lineage, serial, state_sha256)`, atomically verifies the full manifest and burns both `nonce` and `token_id` in `BEGIN IMMEDIATE`, executes validated `terraform`/`tofu` with an allowlisted scrubbed `env` + explicit `"-lock=true"` + `shell: false`, and appends a hash-chained `planlatch.receipt.v1`.
  - `planlatch receipt export` exports the latest signed `planlatch.receipt.v1` ready for native Plane 6 verification in [DomClamp v2.1.0](https://github.com/krishna-bairagi/domclamp).

### Security Hardening (2nd Independent Red-Team Audit — 9/9 Findings Closed: 3 P0 + 6 P1)
- Closed `P0-1` (allowlisted child `env` scrubbing `TF_CLI_ARGS*`/`TF_CLI_CONFIG_FILE`/`TF_REATTACH_PROVIDERS`/`LD_*`/`DYLD_*` + explicit `-lock=true` + explicit `cwd`), `P0-2` (fail closed on missing `tfstate-prev`), `P0-3` (`tfstate-prev` managed-resource parity check against `--plan-json`), `P1-1` (sanitized `PATH` & allowlisted `--bin` resolved before burning nonce), `P1-2` (read-only `--dry-run` that never burns nonces or mints fake `ALLOW` receipts), `P1-3` (`UNIQUE(token_id)` + full manifest validation in `BEGIN IMMEDIATE`), `P1-4` (never default `--workspace` from untrusted token payload), `P1-5` (approver key outside `cwd` + atomic `0600` temp+rename), and `P1-6` (`O_NOFOLLOW | O_NONBLOCK` + mode `0600` + live Ed25519 private->public->fingerprint derivation in `loadApproverKeyFile`).

## v1.0.0 — General Availability (2026-12-28)

### Core & Protocol Engine (`@planlatch/core`)
- Multi-workspace git-committable `.planlatch/lineage.lock` verifier catching empty/truncated-state amnesia, lineage UUID swaps, monotonic serial rollbacks, `moved` `previous_address`, indexed instances, and wildcard protected patterns.
- Real `tfplan.json` blast-radius graph engine walking `configuration` expression refs, nested expression blocks, `depends_on`, `local.*`/`module.*`/`data.*` propagation, `count`/`for_each` lifting, and non-inverting `prior_state` defining ARN/ID edges.
- Fault-domain backup-independence cut verifier enforcing exact AWS/GCP/Azure defaults (`aws_db_instance.delete_automated_backups !== false`, `skip_final_snapshot === true`), co-located KMS crypto-shredding detection (including nested encryption blocks), `["forget"]` detection, and two-step safety weakening (`deletion_protection`, `backup_retention_period`, `aws_s3_bucket_versioning`, DynamoDB PITR, KMS key rotation).
- Hardened zero-dependency binary `.tfplan` ZIP inspector extracting `tfstate-prev` (pre-refresh baseline) and `tfstate` in memory with CRC-32 verification, duplicate-CD anti-shadowing, LFH-vs-CD consistency checks, concurrent bounded `deflate-raw` bomb protection, and OpenTofu encrypted envelope (`PLAN_ENCRYPTED_OPAQUE`) detection.
- Triple-layer secret redactor (`before_sensitive`/`after_sensitive`, `tfstate.sensitive_attributes`, recursive `providers schema -json` `block_types`, ECS/K8s/CodeBuild `{name, value}` env arrays, linear-time URI credential scanning) + RFC 8785 JCS + `0x00`/`0x01` odd-leaf-safe keyed-HMAC Merkle trees.
- Web Crypto Ed25519 WYSIWYS capability tokens (`planlatch.capability.v1`), hash-chained receipts (`planlatch.receipt.v1`), and witness heads (`planlatch.witness.v1`).
- POSIX-tokenized `PreToolUse` shell airlock for Claude Code, Codex, and OpenCode.
- SARIF 2.1.0 exporter for GitHub Code Scanning.

### Daemon, Pinning & CLI (`@planlatch/daemon`, `planlatch`)
- Loopback `127.0.0.1` cooperative Terraform/OpenTofu HTTP state-backend wire proxy (`planlatch backend`) with full Ed25519 capability verification on `LOCK`/`POST`/`PUT`/`UNLOCK`, `TF_HTTP_PASSWORD` Basic Auth, client `LockInfo.ID` 1:1 lease binding, atomic `BEGIN IMMEDIATE` nonce burn & transactional state commits, `TF_STATE_PERSIST_INTERVAL` checkpoints + idempotent replay + `409 STATE_FORK_CONFLICT`, orphan-apply non-takeover (`planlatch reconcile`), `DELETE` `405`, `-lock=false` `428`, AES-256-GCM encrypted state storage at rest (`0600` external `state.key`), and `STATE_PLAN_DIVERGENCE` / `ENCRYPTED_STATE_BLIND` logging.
- TOCTOU-proof `O_NOFOLLOW | O_NONBLOCK` binary `.tfplan` pinning (`0700` dir / `0600` file + `fsync` + exit cleanup).
- Interactive zero-mock browser playground with strict CSP & zero `innerHTML`.

### Pre-Release Independent Staff Red-Team Audit Hardening (14 Findings Closed Before GA)
- Closed all **6 P0** and **8 P1** findings with dedicated exploit PoC regression tests (`tests/regression/redteam_hardening.test.ts`): full Ed25519 signature verification on `POST`/`PUT`/`UNLOCK`, fail-closed `check <plan.bin>` without `--plan-json`, ECS/K8s `{name,value}` + `tfstate.sensitive_attributes` redaction, AES-256-GCM state encryption at rest + `umask(0o077)` WAL protection, strict top-level OpenTofu encrypted envelope check preventing plaintext downgrade, ZIP anti-shadowing & CRC-32 validation, transactional `BEGIN IMMEDIATE` state commits, and full POSIX shell hook tokenizer.
