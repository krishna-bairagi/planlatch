# Changelog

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
