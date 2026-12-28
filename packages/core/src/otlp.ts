/**
 * PlanLatch v1.2.0 — Hardened W3C OpenTelemetry OTLP/HTTP JSON Trace Exporter (`buildPlanLatchOtlpTrace`).
 * Hardened against Red-Team P1-3: rejects/falls back on NaN/Infinity `timestampMs` and guarantees
 * parent root span `endTimeUnixNano` always encloses all child finding spans!
 */

import { sha256Hex } from "./canonical.ts";
import type { PlanAuditReport } from "./types.ts";

export interface PlanLatchOtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Array<{ key: string; value: { stringValue?: string; intValue?: string; boolValue?: boolean } }>;
  status: { code: 0 | 1 | 2; message?: string };
}

export interface PlanLatchOtlpExportRequest {
  resourceSpans: Array<{
    resource: { attributes: Array<{ key: string; value: { stringValue?: string } }> };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: PlanLatchOtlpSpan[];
    }>;
  }>;
}

export async function buildPlanLatchOtlpTrace(
  report: PlanAuditReport,
  opts: { serviceName?: string; timestampMs?: number } = {}
): Promise<PlanLatchOtlpExportRequest> {
  const rawTs = opts.timestampMs;
  const baseMs = typeof rawTs === "number" && Number.isFinite(rawTs) ? Math.max(0, Math.floor(rawTs)) : Math.max(0, Math.floor(Date.now()));
  const rootDurationMs = Math.max(5, report.findings.length + 2);
  const traceId = (await sha256Hex(`planlatch.trace.v1:${report.workspace}:${report.planSha256}`)).slice(0, 32);
  const rootSpanId = (await sha256Hex(`planlatch.root:${traceId}`)).slice(0, 16);

  const spans: PlanLatchOtlpSpan[] = [
    {
      traceId,
      spanId: rootSpanId,
      name: "planlatch.audit_plan",
      kind: 1,
      startTimeUnixNano: (BigInt(baseMs) * 1_000_000n).toString(),
      endTimeUnixNano: ((BigInt(baseMs) + BigInt(rootDurationMs)) * 1_000_000n).toString(),
      attributes: [
        { key: "planlatch.workspace", value: { stringValue: report.workspace } },
        { key: "planlatch.verdict", value: { stringValue: report.verdict } },
        { key: "planlatch.risk_score", value: { intValue: String(report.riskScore) } },
        { key: "planlatch.plan_sha256", value: { stringValue: report.planSha256 } },
        { key: "planlatch.block_count", value: { intValue: String(report.blockCount) } },
        { key: "planlatch.destroy_closure_size", value: { intValue: String(report.graph.transitiveDestroyClosure.length) } },
      ],
      status: report.verdict === "ALLOW" ? { code: 1 } : { code: 2, message: `${report.verdict} (${report.blockCount} blocks)` },
    },
  ];

  for (let i = 0; i < report.findings.length; i++) {
    const f = report.findings[i]!;
    const spanId = (await sha256Hex(`planlatch.finding:${traceId}:${i}:${f.code}:${f.address}`)).slice(0, 16);
    spans.push({
      traceId,
      spanId,
      parentSpanId: rootSpanId,
      name: `planlatch.finding.${f.code}`,
      kind: 3,
      startTimeUnixNano: ((BigInt(baseMs) + BigInt(i + 1)) * 1_000_000n).toString(),
      endTimeUnixNano: ((BigInt(baseMs) + BigInt(i + 2)) * 1_000_000n).toString(),
      attributes: [
        { key: "planlatch.code", value: { stringValue: f.code } },
        { key: "planlatch.severity", value: { stringValue: f.severity } },
        { key: "planlatch.address", value: { stringValue: f.address } },
      ],
      status: f.severity === "block" ? { code: 2, message: f.reason } : { code: 1 },
    });
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: opts.serviceName ?? "planlatch-iac-airlock" } },
            { key: "service.version", value: { stringValue: "1.2.0" } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@planlatch/core", version: "1.2.0" },
            spans,
          },
        ],
      },
    ],
  };
}
