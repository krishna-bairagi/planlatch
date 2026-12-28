/**
 * PlanLatch v1.0.0 — OASIS SARIF 2.1.0 Code Scanning Report Builder.
 */

import type { PlanAuditReport } from "./types.ts";

export function buildPlanAuditSarif(
  report: PlanAuditReport,
  artifactUri = "tfplan.json",
  version = "1.0.0"
): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `PLANLATCH.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `PlanLatch IaC safety invariant: ${f.code}` },
        defaultConfiguration: {
          level: f.severity === "block" ? "error" : f.severity === "warn" ? "warning" : "note",
        },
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
            name: "PlanLatch IaC Airlock",
            version,
            informationUri: "https://github.com/krishna-bairagi/planlatch",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `PLANLATCH.${f.code}`,
          level: f.severity === "block" ? "error" : f.severity === "warn" ? "warning" : "note",
          message: { text: `[${f.address}] ${f.reason} ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
              },
            },
          ],
        })),
      },
    ],
  };
}
