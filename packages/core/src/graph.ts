/**
 * PlanLatch v1.0.0 — Hardened Real `tfplan.json` Blast-Radius Graph Engine.
 *
 * Hardened against Red-Team P1-7:
 *   - Eliminates child-module double-prefixing on `local.*` and `module.*` output propagation.
 *   - Cycle-safe `visited` set in `resolveAndConnect` (prevents stack overflow on cyclic locals).
 *   - Quote/bracket-aware HCL address splitter (handles `aws_subnet.priv["a.b"].id` and indexed modules `module.app["a"].aws_db.x`).
 *   - Recursive `child_modules` traversal in `prior_state` (arbitrary depth).
 *   - Resolves `data.*` references and walks nested configuration expression blocks recursively!
 *   - Restricts `prior_state` `idToOwner` strictly to defining identifiers (`id`, `arn`, `db_instance_identifier`, `cluster_identifier`)
 *     with collision skipping so consumer attributes (`vpc_id`, `key_id`, `bucket`) NEVER invert edges!
 *   - O(V + E) BFS using head-index queue & `Set` deduplication.
 */

import type { BlastGraphAnalysis, BlastGraphEdge, TfConfigExpression, TfConfigModule, TfPlanJson } from "./types.ts";

interface PriorModuleNode {
  address?: string;
  resources?: Array<{ address: string; type: string; name: string; values?: Record<string, unknown> }>;
  child_modules?: PriorModuleNode[];
}

/** Splits an HCL reference path on `.` while respecting quoted keys inside `[...]`. */
function splitHclSegments(ref: string): string[] {
  const segs: string[] = [];
  let cur = "";
  let bracketDepth = 0;
  let inQuote = false;
  let escaped = false;
  for (let i = 0; i < ref.length; i++) {
    const ch = ref[i]!;
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuote) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuote = !inQuote;
      cur += ch;
      continue;
    }
    if (!inQuote) {
      if (ch === "[") bracketDepth++;
      else if (ch === "]" && bracketDepth > 0) bracketDepth--;
      else if (ch === "." && bracketDepth === 0) {
        segs.push(cur);
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.length > 0) segs.push(cur);
  return segs;
}

/** Strips `[...]` index keys from EVERY module/resource segment to compute the static config address. */
export function stripAllIndices(addr: string): string {
  return splitHclSegments(addr)
    .map((s) => s.replace(/\[.*\]$/, ""))
    .join(".");
}

function normalizeRefTarget(ref: string, modulePrefix: string): string | null {
  const clean = ref.trim();
  if (!clean) return null;
  if (clean.startsWith("var.") || clean.startsWith("path.") || clean.startsWith("terraform.") || clean.startsWith("each.") || clean.startsWith("count.")) {
    return null;
  }
  const parts = splitHclSegments(clean);
  if (parts.length < 2) return null;

  // `data.<type>.<name>[.attr...]`
  if (parts[0] === "data") {
    if (parts.length < 3) return null;
    const base = `data.${parts[1]}.${parts[2]}`;
    return modulePrefix ? `${modulePrefix}.${base}` : base;
  }
  // `local.<name>` or `module.<call>.<output>`
  if (parts[0] === "local" || parts[0] === "module") {
    return clean;
  }
  // Managed resource `<type>.<name>[.attr...]`
  const base = `${parts[0]}.${parts[1]}`;
  return modulePrefix ? `${modulePrefix}.${base}` : base;
}

function collectPriorResources(plan: TfPlanJson): Array<{ address: string; type: string; values: Record<string, unknown> }> {
  const out: Array<{ address: string; type: string; values: Record<string, unknown> }> = [];
  const walk = (mod?: PriorModuleNode, depth = 0) => {
    if (!mod || depth > 16) return;
    for (const r of mod.resources ?? []) {
      out.push({ address: r.address, type: r.type, values: r.values ?? {} });
    }
    for (const child of mod.child_modules ?? []) {
      walk(child, depth + 1);
    }
  };
  walk(plan.prior_state?.values?.root_module as PriorModuleNode | undefined);
  return out;
}

/** Recursively collects all `references: string[]` from arbitrarily nested Terraform `expressions` objects/arrays. */
function collectExpressionRefs(expr: unknown, into: Array<{ attr: string; ref: string }>, attrName = "", depth = 0): void {
  if (!expr || typeof expr !== "object" || depth > 12) return;
  if (Array.isArray(expr)) {
    for (const item of expr) collectExpressionRefs(item, into, attrName, depth + 1);
    return;
  }
  const obj = expr as Record<string, unknown>;
  if (Array.isArray(obj.references)) {
    for (const r of obj.references) {
      if (typeof r === "string") into.push({ attr: attrName, ref: r });
    }
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k === "references" || k === "constant_value") continue;
    if (v && typeof v === "object") {
      collectExpressionRefs(v, into, attrName || k, depth + 1);
    }
  }
}

export function buildBlastGraph(plan: TfPlanJson): BlastGraphAnalysis {
  const nodesSet = new Set<string>();
  const directDeletes: string[] = [];
  const directReplaces: string[] = [];
  const directForgets: string[] = [];
  const provisionerAddresses: string[] = [];
  const dynamicKeySet = new Set<string>();
  const unresolvedRefs: Array<{ from: string; ref: string }> = [];

  // Map static config addresses (and exact indexed addresses) -> concrete runtime addresses
  const staticToInstances = new Map<string, Set<string>>();
  const addInstance = (addr: string) => {
    nodesSet.add(addr);
    const staticAddr = stripAllIndices(addr);
    let set = staticToInstances.get(staticAddr);
    if (!set) {
      set = new Set<string>();
      staticToInstances.set(staticAddr, set);
    }
    set.add(addr);
    if (addr !== staticAddr) {
      let exact = staticToInstances.get(addr);
      if (!exact) {
        exact = new Set<string>();
        staticToInstances.set(addr, exact);
      }
      exact.add(addr);
    }
  };

  for (const rc of plan.resource_changes ?? []) {
    addInstance(rc.address);
    const acts = rc.change.actions ?? [];
    const hasDel = acts.includes("delete");
    const hasCreate = acts.includes("create");
    if (hasDel && hasCreate) directReplaces.push(rc.address);
    else if (hasDel) directDeletes.push(rc.address);
    if (acts.includes("forget")) directForgets.push(rc.address);
  }

  const priorResources = collectPriorResources(plan);
  for (const pr of priorResources) {
    addInstance(pr.address);
  }

  // Adjacency: `target -> Set<dependent>` (destroying `target` impacts `dependent`)
  const dependentsOf = new Map<string, Set<string>>();
  const edges: BlastGraphEdge[] = [];
  const edgeSeen = new Set<string>();

  const addEdge = (from: string, to: string, kind: BlastGraphEdge["kind"], attribute?: string) => {
    if (from === to) return;
    nodesSet.add(from);
    nodesSet.add(to);
    const key = `${from}|${to}|${kind}`;
    if (edgeSeen.has(key)) return;
    edgeSeen.add(key);
    edges.push({ from, to, kind, attribute });
    let deps = dependentsOf.get(to);
    if (!deps) {
      deps = new Set<string>();
      dependentsOf.set(to, deps);
    }
    deps.add(from);
  };

  // Track locals and module outputs as RAW (unprefixed) references paired with their declaring module prefix!
  const localRefs = new Map<string, { refs: string[]; modulePrefix: string }>();
  const modOutputRefs = new Map<string, { refs: string[]; modulePrefix: string }>();

  const indexModuleMaps = (mod: TfConfigModule | undefined, modulePrefix: string, depth = 0) => {
    if (!mod || depth > 12) return;
    for (const [lname, ldef] of Object.entries(mod.locals ?? {})) {
      const key = modulePrefix ? `${modulePrefix}.local.${lname}` : `local.${lname}`;
      const collected: Array<{ attr: string; ref: string }> = [];
      collectExpressionRefs(ldef.expression, collected);
      localRefs.set(key, { refs: collected.map((c) => c.ref), modulePrefix });
    }
    for (const [callName, callDef] of Object.entries(mod.module_calls ?? {})) {
      const childPrefix = modulePrefix ? `${modulePrefix}.module.${callName}` : `module.${callName}`;
      for (const [outName, outDef] of Object.entries(callDef.module?.outputs ?? {})) {
        const outKey = `${childPrefix}.${outName}`;
        const collected: Array<{ attr: string; ref: string }> = [];
        collectExpressionRefs(outDef.expression, collected);
        modOutputRefs.set(outKey, { refs: collected.map((c) => c.ref), modulePrefix: childPrefix });
      }
      indexModuleMaps(callDef.module, childPrefix, depth + 1);
    }
  };
  indexModuleMaps(plan.configuration?.root_module, "");

  const resolveTargets = (rawRef: string, modulePrefix: string, visited: Set<string>): Array<{ target: string; viaIndirect: boolean }> => {
    const clean = rawRef.trim();
    const visitKey = `${modulePrefix}::${clean}`;
    if (visited.has(visitKey)) return [];
    visited.add(visitKey);

    if (clean.startsWith("local.")) {
      const parts = splitHclSegments(clean);
      const localName = parts[1];
      if (!localName) return [];
      const key = modulePrefix ? `${modulePrefix}.local.${localName}` : `local.${localName}`;
      const entry = localRefs.get(key);
      if (!entry) return [];
      const out: Array<{ target: string; viaIndirect: boolean }> = [];
      for (const r of entry.refs) {
        for (const t of resolveTargets(r, entry.modulePrefix, visited)) {
          out.push({ target: t.target, viaIndirect: true });
        }
      }
      return out;
    }

    if (clean.startsWith("module.")) {
      const parts = splitHclSegments(clean);
      if (parts.length >= 3) {
        const callStatic = parts[1]!.replace(/\[.*\]$/, "");
        const outName = parts[2]!;
        const outKey = modulePrefix ? `${modulePrefix}.module.${callStatic}.${outName}` : `module.${callStatic}.${outName}`;
        const entry = modOutputRefs.get(outKey);
        if (entry) {
          const out: Array<{ target: string; viaIndirect: boolean }> = [];
          for (const r of entry.refs) {
            for (const t of resolveTargets(r, entry.modulePrefix, visited)) {
              out.push({ target: t.target, viaIndirect: true });
            }
          }
          return out;
        }
      }
      return [];
    }

    const norm = normalizeRefTarget(clean, modulePrefix);
    return norm ? [{ target: norm, viaIndirect: false }] : [];
  };

  const walkConfig = (mod: TfConfigModule | undefined, modulePrefix: string, depth = 0) => {
    if (!mod || depth > 12) return;
    for (const res of mod.resources ?? []) {
      const fullStatic = modulePrefix ? `${modulePrefix}.${res.address}` : res.address;
      const fromSet = staticToInstances.get(fullStatic);
      const fromInstances = fromSet ? [...fromSet] : [fullStatic];

      if (res.provisioners && res.provisioners.length > 0) {
        for (const inst of fromInstances) provisionerAddresses.push(inst);
      }
      if (res.count_expression || res.for_each_expression) {
        for (const inst of fromInstances) dynamicKeySet.add(inst);
      }

      const connectRef = (ref: string, kind: BlastGraphEdge["kind"], attr?: string) => {
        const resolved = resolveTargets(ref, modulePrefix, new Set<string>());
        if (resolved.length === 0) {
          if (!ref.startsWith("var.") && !ref.startsWith("path.") && !ref.startsWith("terraform.") && !ref.startsWith("each.") && !ref.startsWith("count.")) {
            unresolvedRefs.push({ from: fullStatic, ref });
          }
          return;
        }
        for (const item of resolved) {
          const exactMatches = staticToInstances.get(item.target);
          const strippedMatches = staticToInstances.get(stripAllIndices(item.target));
          const toInstances = exactMatches ? [...exactMatches] : strippedMatches ? [...strippedMatches] : [item.target];
          const edgeKind: BlastGraphEdge["kind"] = item.viaIndirect ? "local_or_module_ref" : kind;
          // Bound worst-case count-to-count Cartesian fanout safely
          if (fromInstances.length * toInstances.length > 1000) {
            addEdge(fromInstances[0]!, toInstances[0]!, edgeKind, attr);
          } else {
            for (const f of fromInstances) {
              for (const t of toInstances) {
                addEdge(f, t, edgeKind, attr);
              }
            }
          }
        }
      };

      const exprRefs: Array<{ attr: string; ref: string }> = [];
      collectExpressionRefs(res.expressions as Record<string, TfConfigExpression> | undefined, exprRefs);
      for (const { attr, ref } of exprRefs) {
        connectRef(ref, "expression_ref", attr);
      }

      for (const dep of res.depends_on ?? []) {
        connectRef(dep, "depends_on");
      }
    }

    for (const [callName, callDef] of Object.entries(mod.module_calls ?? {})) {
      const childPrefix = modulePrefix ? `${modulePrefix}.module.${callName}` : `module.${callName}`;
      walkConfig(callDef.module, childPrefix, depth + 1);
    }
  };
  walkConfig(plan.configuration?.root_module, "");

  // 2. Prior-state ARN/ID cross-reference matching: ONLY index defining identity keys & skip collisions!
  const DEFINING_ID_KEYS = ["id", "arn", "db_instance_identifier", "cluster_identifier"];
  const idToOwner = new Map<string, string | null>();
  for (const pr of priorResources) {
    for (const key of DEFINING_ID_KEYS) {
      const v = pr.values[key];
      if (typeof v === "string" && v.length >= 12) {
        if (!idToOwner.has(v)) idToOwner.set(v, pr.address);
        else if (idToOwner.get(v) !== pr.address) idToOwner.set(v, null); // Ambiguous owner -> skip!
      }
    }
  }
  const REF_KEYS = ["vpc_id", "subnet_id", "kms_key_id", "kms_key_arn", "kms_master_key_id", "kms_key_name", "key_vault_key_id", "bucket", "role", "db_subnet_group_name"];
  for (const pr of priorResources) {
    for (const k of REF_KEYS) {
      const v = pr.values[k];
      if (typeof v === "string") {
        const owner = idToOwner.get(v);
        if (owner && owner !== pr.address) {
          addEdge(pr.address, owner, "prior_state_id_ref", k);
        }
      }
    }
  }

  // 3. O(V + E) BFS transitive closure from all direct deletes + replaces
  const closure = new Set<string>([...directDeletes, ...directReplaces]);
  const queue = [...closure];
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++]!;
    const deps = dependentsOf.get(cur);
    if (!deps) continue;
    for (const dep of deps) {
      if (!closure.has(dep)) {
        closure.add(dep);
        queue.push(dep);
      }
    }
  }

  return {
    nodes: [...nodesSet].sort(),
    edges,
    directDeletes: [...new Set(directDeletes)].sort(),
    directReplaces: [...new Set(directReplaces)].sort(),
    directForgets: [...new Set(directForgets)].sort(),
    transitiveDestroyClosure: [...closure].sort(),
    provisionerAddresses: [...new Set(provisionerAddresses)].sort(),
    dynamicKeyAddresses: [...dynamicKeySet].sort(),
    unresolvedRefs,
  };
}
