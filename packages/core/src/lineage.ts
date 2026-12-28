/**
 * PlanLatch v1.0.0 — Hardened Multi-Workspace Git-Committed `.planlatch/lineage.lock` Verifier.
 *
 * Hardened against Red-Team P1-5:
 *   - Enforces `managedInstances < entry.expectedResourceCountMin` (not only `=== 0`!), using `instances?.length ?? 0`.
 *   - Uses `Object.hasOwn(lockFile.workspaces, workspace)` and warns when a lock file exists without the target workspace.
 *   - Validates `entry.lineage` and `entry.minSerial` strictly (fail-closed on corrupted lock entries).
 *   - Supports glob segment wildcards (`module.*.aws_db_instance.*`), indexed instance matching (`aws_db_instance.core[0]`
 *     protected when `aws_db_instance.core` is pinned!), AND checks `rc.previous_address` across `moved` blocks!
 */

import type { LineageLockFile, PlanFinding, TfPlanJson, TfStateJson, WorkspaceLineageEntry } from "./types.ts";

export function createLineageLockEntry(
  state: TfStateJson,
  opts: { protectedAddresses?: string[]; environmentTier?: WorkspaceLineageEntry["environmentTier"] } = {}
): WorkspaceLineageEntry {
  if (!state || typeof state.lineage !== "string" || state.lineage.trim().length === 0) {
    throw new Error("Invalid Terraform state: non-empty string `lineage` is required.");
  }
  if (typeof state.serial !== "number" || !Number.isInteger(state.serial) || state.serial < 0) {
    throw new Error("Invalid Terraform state: non-negative integer `serial` is required.");
  }
  const managedCount = (state.resources ?? [])
    .filter((r) => r.mode === "managed")
    .reduce((sum, r) => sum + (Array.isArray(r.instances) ? r.instances.length : 0), 0);

  return {
    lineage: state.lineage,
    minSerial: state.serial,
    expectedResourceCountMin: managedCount > 0 ? Math.max(1, Math.floor(managedCount * 0.5)) : 0,
    protectedAddresses: opts.protectedAddresses ?? [],
    environmentTier: opts.environmentTier ?? "production",
    updatedAt: new Date().toISOString(),
  };
}

export function createLineageLockFile(
  workspace: string,
  state: TfStateJson,
  opts: { protectedAddresses?: string[]; environmentTier?: WorkspaceLineageEntry["environmentTier"] } = {}
): LineageLockFile {
  return {
    schemaVersion: "planlatch.lineage.v1",
    workspaces: {
      [workspace]: createLineageLockEntry(state, opts),
    },
  };
}

/** Strips trailing `[...]` index from an address so pinning `aws_db_instance.core` also protects `aws_db_instance.core[0]`. */
function stripTrailingIndex(addr: string): string {
  return addr.replace(/\[(?:[^\]"]|"(?:\\.|[^"\\])*")*\]$/, "");
}

function globMatch(value: string, pattern: string): boolean {
  if (value === pattern) return true;
  if (!pattern.includes("*")) {
    return stripTrailingIndex(value) === pattern;
  }
  // Linear-time wildcard matcher without exponential regex backtracking
  const parts = pattern.split("*");
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i]!;
    if (seg === "") continue;
    if (i === 0) {
      if (!value.startsWith(seg)) return false;
      pos = seg.length;
    } else if (i === parts.length - 1) {
      return value.length - seg.length >= pos && value.endsWith(seg);
    } else {
      const found = value.indexOf(seg, pos);
      if (found === -1) return false;
      pos = found + seg.length;
    }
  }
  return true;
}

export function verifyLineageAgainstLock(
  workspace: string,
  lockFile: LineageLockFile | null | undefined,
  state: TfStateJson | null | undefined,
  plan?: TfPlanJson
): { findings: PlanFinding[]; jaccardInfoRatio?: number } {
  const findings: PlanFinding[] = [];
  if (!lockFile || !lockFile.workspaces || typeof lockFile.workspaces !== "object") {
    return { findings };
  }

  if (!Object.hasOwn(lockFile.workspaces, workspace)) {
    const lockedNames = Object.keys(lockFile.workspaces);
    if (lockedNames.length > 0) {
      findings.push({
        code: "STATE_LINEAGE_MISMATCH",
        severity: "warn",
        address: `workspace:${workspace}`,
        reason: `Workspace '${workspace}' is not present in .planlatch/lineage.lock (locked workspaces: ${lockedNames.join(", ")}); verify --workspace flag.`,
        remediation: `Pass the exact locked workspace name (--workspace ${lockedNames[0]}) or run 'planlatch init --workspace ${workspace}' to pin it.`,
      });
    }
    return { findings };
  }

  const entry = lockFile.workspaces[workspace];
  if (
    !entry ||
    typeof entry !== "object" ||
    typeof entry.lineage !== "string" ||
    entry.lineage.trim().length === 0 ||
    typeof entry.minSerial !== "number" ||
    !Number.isInteger(entry.minSerial) ||
    entry.minSerial < 0
  ) {
    findings.push({
      code: "STATE_LINEAGE_MISMATCH",
      severity: "block",
      address: `workspace:${workspace}`,
      reason: `Corrupted .planlatch/lineage.lock entry for '${workspace}' (invalid lineage or minSerial).`,
      remediation: "Re-generate .planlatch/lineage.lock from the authoritative remote state via 'planlatch init'.",
    });
    return { findings };
  }

  // 1. Missing or blank state on a workspace that already has a locked lineage -> DataTalks.Club new-laptop amnesia!
  if (!state || typeof state.lineage !== "string" || !state.lineage.trim()) {
    findings.push({
      code: "STATE_EMPTY_OR_AMNESIA",
      severity: "block",
      address: `workspace:${workspace}`,
      reason: `Workspace '${workspace}' is pinned in .planlatch/lineage.lock (lineage=${entry.lineage}, minSerial=${entry.minSerial}), but the supplied state is missing or empty!`,
      remediation:
        "Refuse to plan/apply against an empty local state. Pull the authoritative remote state (`terraform state pull`) before continuing.",
    });
    return { findings };
  }

  // 2. Lineage UUID mismatch (swapped state file or fresh re-init!)
  if (state.lineage !== entry.lineage) {
    findings.push({
      code: "STATE_LINEAGE_MISMATCH",
      severity: "block",
      address: `workspace:${workspace}`,
      reason: `State lineage mismatch on '${workspace}': observed '${state.lineage}' != pinned '${entry.lineage}' (possible archived state swap or wrong workspace).`,
      remediation:
        "Verify you are connected to the intended remote backend and workspace; never force-push a different lineage over production.",
    });
  }

  // 3. Monotonic serial regression (stale archived backup state unpacked!)
  if (typeof state.serial !== "number" || !Number.isInteger(state.serial) || state.serial < entry.minSerial) {
    findings.push({
      code: "STATE_SERIAL_ROLLBACK",
      severity: "block",
      address: `workspace:${workspace}`,
      reason: `State serial regression on '${workspace}': observed serial ${String(state.serial)} < pinned minSerial ${entry.minSerial} (stale/archived state file detected!).`,
      remediation:
        "Restore the latest backend state with serial >= minSerial before running plan or destroy.",
    });
  }

  // 4. Truncated / empty state amnesia check against pinned expectedResourceCountMin!
  const stateResources = Array.isArray(state.resources) ? state.resources : [];
  const managedInstances = stateResources
    .filter((r) => r && typeof r === "object" && r.mode === "managed")
    .reduce((sum, r) => sum + (Array.isArray(r.instances) ? r.instances.length : 0), 0);
  const minCount = typeof entry.expectedResourceCountMin === "number" && Number.isFinite(entry.expectedResourceCountMin)
    ? entry.expectedResourceCountMin
    : 0;
  if (minCount > 0 && managedInstances < minCount) {
    findings.push({
      code: "STATE_EMPTY_OR_AMNESIA",
      severity: "block",
      address: `workspace:${workspace}`,
      reason: `State for '${workspace}' reports only ${managedInstances} managed resource(s), below pinned minimum ${minCount} (empty or truncated state amnesia trap!).`,
      remediation: "Stop immediately — planning against an empty or truncated state will attempt to duplicate or destroy live cloud resources.",
    });
  }

  // 5. Protected address lock enforcement against planned deletes/replaces/forgets (checking BOTH address & previous_address!)
  const protectedPatterns = Array.isArray(entry.protectedAddresses)
    ? entry.protectedAddresses.filter((x): x is string => typeof x === "string")
    : [];
  if (plan && protectedPatterns.length > 0) {
    for (const rc of plan.resource_changes ?? []) {
      const actions = rc.change.actions ?? [];
      const isDestructive = actions.includes("delete") || actions.includes("forget");
      if (!isDestructive) continue;
      const candidates = rc.previous_address ? [rc.address, rc.previous_address] : [rc.address];
      if (candidates.some((addr) => protectedPatterns.some((pat) => globMatch(addr, pat)))) {
        findings.push({
          code: "PROTECTED_ADDRESS_DESTROYED",
          severity: "block",
          address: rc.address,
          resourceType: rc.type,
          reason: `Protected resource '${rc.address}'${rc.previous_address ? ` (moved from '${rc.previous_address}')` : ""} in .planlatch/lineage.lock is scheduled for [${actions.join(", ")}].`,
          remediation:
            "Remove the destructive change or explicitly obtain human review & update protectedAddresses via an approved PR.",
        });
      }
    }
  }

  // Informational-only Jaccard telemetry (NEVER a primary block gate!)
  let jaccardInfoRatio: number | undefined;
  if (plan && managedInstances > 0) {
    const deletes = (plan.resource_changes ?? []).filter((rc) => rc.change.actions.includes("delete")).length;
    jaccardInfoRatio = Number(Math.max(0, 1 - deletes / managedInstances).toFixed(4));
  }

  return { findings, jaccardInfoRatio };
}
