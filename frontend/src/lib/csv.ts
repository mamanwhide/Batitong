import type { Vulnerability } from "@/types";

/** Quote a CSV field if it contains a comma, quote, or newline. */
function csvField(value: unknown): string {
  const s = value === null || value === undefined ? "" : String(value);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

const COLUMNS: { header: string; pick: (v: Vulnerability) => unknown }[] = [
  { header: "id", pick: (v) => v.id },
  { header: "title", pick: (v) => v.title },
  { header: "severity", pick: (v) => v.severity },
  { header: "status", pick: (v) => v.status },
  { header: "category", pick: (v) => v.category },
  { header: "cvss_score", pick: (v) => v.cvss_score },
  { header: "cve", pick: (v) => v.cve },
  { header: "endpoint", pick: (v) => v.endpoint },
  { header: "agent", pick: (v) => v.discovered_by_agent },
  { header: "campaign_id", pick: (v) => v.campaign_id },
  { header: "discovered_at", pick: (v) => v.discovered_at },
];

/** Serialize findings to a CSV string (with header row). */
export function findingsToCsv(findings: Vulnerability[]): string {
  const head = COLUMNS.map((c) => c.header).join(",");
  const rows = findings.map((v) =>
    COLUMNS.map((c) => csvField(c.pick(v))).join(","),
  );
  return [head, ...rows].join("\r\n");
}

/** Trigger a client-side download of CSV content. */
export function downloadCsv(filename: string, csv: string): void {
  // Prepend a BOM so Excel detects UTF-8.
  const blob = new Blob(["\ufeff", csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
