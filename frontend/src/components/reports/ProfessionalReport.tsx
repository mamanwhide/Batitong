import { Fragment, useMemo } from "react";
import type { Campaign, InfraNode, Severity, Vulnerability } from "@/types";
import { renderMarkdown } from "@/lib/markdown";
import { formatDate, formatDuration } from "@/lib/format";
import { artifactUrl, isImageArtifact } from "@/lib/artifacts";

/* ===========================================================================
 * Batitong — Professional Penetration Test Report
 *
 * A print-optimised, white-background client deliverable generated from the
 * structured campaign data (campaign meta + findings + infrastructure). The
 * on-screen view renders a centred "paper" sheet; "Export PDF" prints only the
 * `.btng-report` region (see the `@media print` block in index.css).
 *
 * Visual language: white paper, Batitong crimson brand accents adapted for
 * legibility on white, severity-coloured header bars.
 * ========================================================================= */

interface ProfessionalReportProps {
  campaign: Campaign;
  findings: Vulnerability[];
  infra: InfraNode[];
}

/* Severity palette adapted for a white background (the dark HUD neons would be
 * unreadable on paper). Order mirrors the dashboard severity ranking. */
const SEV_META: Record<
  Severity,
  { label: string; bg: string; soft: string; ink: string }
> = {
  critical: { label: "Critical", bg: "#b11226", soft: "#fbe9ec", ink: "#7a0c1a" },
  high: { label: "High", bg: "#c2410c", soft: "#fdeee4", ink: "#8a2c08" },
  medium: { label: "Medium", bg: "#b8860b", soft: "#fbf3e0", ink: "#7a5a08" },
  low: { label: "Low", bg: "#1f8a4c", soft: "#e7f6ec", ink: "#15693a" },
  info: { label: "Info", bg: "#51606e", soft: "#eef1f4", ink: "#3a4651" },
};

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function sevMeta(sev: string | undefined) {
  return SEV_META[(sev as Severity) ?? "info"] ?? SEV_META.info;
}

/* Most-severe severity across a set of items (lower SEV_ORDER index = more
 * severe) — used to label an attack chain by its peak step. */
function maxSeverity(items: { severity: string }[]): Severity {
  let best: Severity = "info";
  let bestIdx = SEV_ORDER.length;
  for (const it of items) {
    const idx = SEV_ORDER.indexOf(it.severity as Severity);
    const i = idx < 0 ? SEV_ORDER.length - 1 : idx;
    if (i < bestIdx) {
      bestIdx = i;
      best = SEV_ORDER[i];
    }
  }
  return best;
}

/* One technique observed during the engagement + the finding(s) that used it. */
interface MitreTechnique {
  id: string;
  name: string;
  findings: Vulnerability[];
}

/* MITRE ATT&CK Enterprise tactics in kill-chain order + a compact technique→
 * tactic lookup covering what a web / infra / cloud / AD engagement emits.
 * Sub-techniques (e.g. T1505.003) resolve via their base ID; unmapped IDs fall
 * into "Other Techniques" so nothing is dropped from the matrix. */
const MITRE_TACTIC_ORDER = [
  "Reconnaissance", "Initial Access", "Execution", "Persistence",
  "Privilege Escalation", "Defense Evasion", "Credential Access",
  "Discovery", "Lateral Movement", "Collection", "Command & Control",
  "Exfiltration", "Impact",
];

const TECHNIQUE_TACTIC: Record<string, string> = {
  T1595: "Reconnaissance", T1592: "Reconnaissance", T1590: "Reconnaissance",
  T1589: "Reconnaissance", T1596: "Reconnaissance", T1597: "Reconnaissance",
  T1190: "Initial Access", T1133: "Initial Access", T1078: "Initial Access",
  T1566: "Initial Access", T1199: "Initial Access", T1189: "Initial Access",
  T1059: "Execution", T1203: "Execution", T1204: "Execution", T1569: "Execution",
  T1505: "Persistence", T1136: "Persistence", T1098: "Persistence",
  T1547: "Persistence", T1543: "Persistence", T1053: "Persistence",
  T1068: "Privilege Escalation", T1548: "Privilege Escalation",
  T1134: "Privilege Escalation", T1484: "Privilege Escalation",
  T1211: "Defense Evasion", T1070: "Defense Evasion", T1027: "Defense Evasion",
  T1218: "Defense Evasion", T1600: "Defense Evasion",
  T1110: "Credential Access", T1212: "Credential Access",
  T1552: "Credential Access", T1555: "Credential Access",
  T1040: "Credential Access", T1557: "Credential Access", T1539: "Credential Access",
  T1087: "Discovery", T1046: "Discovery", T1083: "Discovery", T1082: "Discovery",
  T1018: "Discovery", T1069: "Discovery", T1518: "Discovery", T1526: "Discovery",
  T1021: "Lateral Movement", T1210: "Lateral Movement", T1080: "Lateral Movement",
  T1550: "Lateral Movement", T1563: "Lateral Movement",
  T1213: "Collection", T1005: "Collection", T1119: "Collection",
  T1530: "Collection", T1114: "Collection",
  T1071: "Command & Control", T1105: "Command & Control", T1090: "Command & Control",
  T1567: "Exfiltration", T1041: "Exfiltration", T1048: "Exfiltration",
  T1486: "Impact", T1499: "Impact", T1498: "Impact", T1565: "Impact", T1531: "Impact",
};

/* Engagement mode drives the report's framing, tone and which sections render —
 * ONE adaptive deliverable, not three templates (mirrors the mode-as-parameter
 * principle used across the platform). */
type ReportMode = "pentest" | "redteam" | "bugbounty";

const MODE_META: Record<ReportMode, {
  label: string;
  coverLine1: string;
  coverLine2: string;
  approach: string;
  remediationTitle: string;
  remediationNoteShort: string;
  showKillChain: boolean;
  showPostEx: boolean;
  showMitre: boolean;
  impactFirst: boolean;
}> = {
  pentest: {
    label: "Penetration Test",
    coverLine1: "Penetration Test",
    coverLine2: "Report of Findings",
    approach:
      "Batitong conducted an authorised penetration test against the target " +
      "environment following the stated methodology. The engagement combined " +
      "automated reconnaissance, service enumeration, vulnerability " +
      "identification, and manual exploitation to determine the real-world risk " +
      "posed by exposed assets. Each finding is assessed for likelihood and " +
      "business impact and accompanied by a concrete remediation recommendation.",
    remediationTitle: "Remediation Summary",
    remediationNoteShort: "Critical and High: remediate immediately",
    showKillChain: false, showPostEx: false, showMitre: false, impactFirst: false,
  },
  redteam: {
    label: "Red Team Engagement",
    coverLine1: "Red Team Engagement",
    coverLine2: "Report of Findings",
    approach:
      "Batitong conducted an authorised red team engagement emulating a real " +
      "adversary against the target environment. Beyond identifying weaknesses, " +
      "the operation chained initial access into privilege escalation, lateral " +
      "movement, and objective-focused post-exploitation, using canary/marker " +
      "data only, to demonstrate end-to-end business impact and to surface " +
      "detection and response opportunities. Findings are presented as an attack " +
      "narrative with remediation and detection guidance.",
    remediationTitle: "Remediation & Detection Recommendations",
    remediationNoteShort: "Critical and High: remediate and build detections now",
    showKillChain: true, showPostEx: true, showMitre: true, impactFirst: false,
  },
  bugbounty: {
    label: "Bug Bounty Assessment",
    coverLine1: "Bug Bounty",
    coverLine2: "Assessment of Findings",
    approach:
      "Batitong conducted an authorised bug bounty assessment against the target " +
      "environment, prioritising the single highest-impact exploitable chain. " +
      "Each reported issue is proven with a working proof-of-concept and " +
      "reproduction steps, scored with CVSS 3.1, and presented impact-first.",
    remediationTitle: "Remediation Summary",
    remediationNoteShort: "Critical and High: remediate immediately",
    showKillChain: true, showPostEx: false, showMitre: false, impactFirst: true,
  },
};

function modeMeta(mode: string | undefined) {
  const m = String(mode ?? "pentest").toLowerCase().replace(/[-\s]/g, "_");
  const key: ReportMode =
    m.startsWith("red") ? "redteam"
      : m.startsWith("bug") || m === "bb" ? "bugbounty"
        : "pentest";
  return MODE_META[key];
}

/* --- endpoint parsing (host / port / scheme) for "Affected Asset" rows --- */
const DEFAULT_PORTS: Record<string, number> = {
  http: 80, https: 443, ws: 80, wss: 443, ssh: 22, ftp: 21, ftps: 990,
  smtp: 25, telnet: 23, rdp: 3389, ldap: 389, ldaps: 636, mysql: 3306,
  postgres: 5432, postgresql: 5432, redis: 6379, mongodb: 27017,
};

function parseEndpoint(ep: string | undefined): {
  host: string; port: number | null; scheme: string;
} {
  if (!ep) return { host: "", port: null, scheme: "" };
  let rest = ep.trim();
  let scheme = "";
  const m = rest.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (m) { scheme = m[1].toLowerCase(); rest = rest.slice(m[0].length); }
  rest = rest.split(/[/?#]/)[0];
  if (rest.includes("@")) rest = rest.slice(rest.lastIndexOf("@") + 1);
  let host = rest;
  let port: number | null = null;
  const v6 = rest.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (v6) {
    host = v6[1];
    port = v6[2] ? Number(v6[2]) : null;
  } else {
    const idx = rest.lastIndexOf(":");
    if (idx > -1 && /^\d+$/.test(rest.slice(idx + 1))) {
      host = rest.slice(0, idx);
      port = Number(rest.slice(idx + 1));
    }
  }
  if (port == null && scheme && DEFAULT_PORTS[scheme] != null) {
    port = DEFAULT_PORTS[scheme];
  }
  return { host, port, scheme };
}

function affectedAsset(f: Vulnerability, fallbackHost: string): string {
  const { host, port } = parseEndpoint(f.endpoint);
  const h = host || fallbackHost;
  if (port) return `${h}:${port}`;
  return h || "n/a";
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="btng-field">
      <span className="btng-field-k">{label}</span>
      <span className="btng-field-v">{value || "n/a"}</span>
    </div>
  );
}

function Prose({ text }: { text?: string }) {
  if (!text || !text.trim()) {
    return <p className="btng-muted">Not documented by the assessing agent.</p>;
  }
  return (
    <div
      className="btng-prose"
      // Sanitised via DOMPurify in renderMarkdown.
      dangerouslySetInnerHTML={{ __html: renderMarkdown(text) }}
    />
  );
}

export function ProfessionalReport({
  campaign,
  findings,
  infra,
}: ProfessionalReportProps) {
  const sorted = useMemo(
    () =>
      [...findings].sort(
        (a, b) =>
          SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) ||
          (b.cvss_score ?? 0) - (a.cvss_score ?? 0),
      ),
    [findings],
  );

  const counts = useMemo(() => {
    const c: Record<Severity, number> = {
      critical: 0, high: 0, medium: 0, low: 0, info: 0,
    };
    for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [findings]);

  /* Distinct host:port services from the infrastructure graph (Appendix B). */
  const assets = useMemo(() => {
    const seen = new Map<string, { host: string; port?: number; service?: string; tech?: string }>();
    for (const n of infra) {
      if (n.node_type === "service" || n.node_type === "application" || n.node_type === "host") {
        const host = n.host || n.ip || campaign.target_host;
        const key = `${host}|${n.port ?? ""}|${n.service ?? n.label}`;
        if (!seen.has(key)) {
          seen.set(key, {
            host,
            port: n.port,
            service: n.service || n.label,
            tech: n.technology,
          });
        }
      }
    }
    // Fall back to services derived from finding endpoints when infra is sparse.
    if (seen.size === 0) {
      for (const f of findings) {
        const { host, port, scheme } = parseEndpoint(f.endpoint);
        const h = host || campaign.target_host;
        const key = `${h}|${port ?? ""}|${scheme}`;
        if (!seen.has(key) && (port || scheme)) {
          seen.set(key, { host: h, port: port ?? undefined, service: scheme || "service" });
        }
      }
    }
    return [...seen.values()].sort(
      (a, b) => (a.port ?? 0) - (b.port ?? 0),
    );
  }, [infra, findings, campaign.target_host]);

  /* Mode-adaptive framing + derived sections (reused across the render). */
  const mm = useMemo(() => modeMeta(campaign.engagement_mode), [campaign.engagement_mode]);

  const chains = useMemo(() => {
    const map = new Map<string, { name: string; steps: Vulnerability[] }>();
    for (const f of findings) {
      const cid = f.chain?.id;
      if (!cid) continue;
      if (!map.has(cid)) map.set(cid, { name: f.chain?.name || cid, steps: [] });
      map.get(cid)!.steps.push(f);
    }
    return [...map.values()].map((c) => {
      const steps = [...c.steps].sort(
        (a, b) => (a.chain?.step ?? 0) - (b.chain?.step ?? 0),
      );
      return { name: c.name, steps, severity: maxSeverity(steps) };
    });
  }, [findings]);

  const postEx = useMemo(
    () => findings.filter((f) => {
      const s = String(f.status);
      return s === "post_exploited" || s === "cleaned_up";
    }),
    [findings],
  );

  const mitre = useMemo(() => {
    const map = new Map<string, MitreTechnique>();
    for (const f of findings) {
      const id = f.mitre_attack_id;
      if (!id) continue;
      if (!map.has(id)) map.set(id, { id, name: f.mitre_attack_name || "", findings: [] });
      const e = map.get(id)!;
      if (!e.name && f.mitre_attack_name) e.name = f.mitre_attack_name;
      e.findings.push(f);
    }
    return [...map.values()];
  }, [findings]);

  /* Group observed techniques by ATT&CK tactic (kill-chain order). */
  const mitreByTactic = useMemo(() => {
    const groups = new Map<string, MitreTechnique[]>();
    for (const t of mitre) {
      const base = t.id.split(".")[0].toUpperCase();
      const tactic = TECHNIQUE_TACTIC[base] || "Other Techniques";
      if (!groups.has(tactic)) groups.set(tactic, []);
      groups.get(tactic)!.push(t);
    }
    return [...MITRE_TACTIC_ORDER, "Other Techniques"]
      .filter((tac) => groups.has(tac))
      .map((tac) => ({ tactic: tac, techniques: groups.get(tac)! }));
  }, [mitre]);

  /* Bug-bounty impact-first hero: strongest finding + its chain (if any). */
  const topFinding = mm.impactFirst && sorted.length > 0 ? sorted[0] : null;
  const topChain = topFinding
    ? chains.find((c) => c.steps.some((s) => s.id === topFinding.id))
    : undefined;

  const overall = sevMeta(
    campaign.overall_risk === "none" ? "info" : campaign.overall_risk,
  );
  const docRef = `BTNG-${campaign.id.replace(/^camp_/, "").toUpperCase()}`;
  const reportDate = formatDate(campaign.created_at);

  /* Remediation roadmap buckets. */
  const shortTerm = sorted.filter((f) => f.severity === "critical" || f.severity === "high");
  const mediumTerm = sorted.filter((f) => f.severity === "medium");
  const longTerm = sorted.filter((f) => f.severity === "low" || f.severity === "info");

  return (
    <div className="btng-report">
      {/* ====================== COVER ====================== */}
      <section className="btng-cover btng-page">
        <div className="btng-cover-top">
          <div className="btng-brand">
            <span className="btng-brand-mark">▣</span>
            <span className="btng-brand-name">BATITONG</span>
          </div>
          <div className="btng-brand-sub">Autonomous Offensive Security</div>
        </div>

        <div className="btng-cover-mid">
          <div className="btng-cover-kicker">Confidential</div>
          <h1 className="btng-cover-title">{mm.coverLine1}<br />{mm.coverLine2}</h1>
          <div className="btng-cover-target">{campaign.target_host || campaign.target_ip}</div>
          <div
            className="btng-cover-risk"
            style={{ backgroundColor: overall.bg }}
          >
            Overall Risk · {overall.label}
          </div>
        </div>

        <div className="btng-cover-foot">
          <div><span>Prepared by</span>Batitong Security</div>
          <div><span>Document Ref</span>{docRef}</div>
          <div><span>Report Date</span>{reportDate}</div>
          <div><span>Classification</span>Confidential</div>
        </div>
      </section>

      {/* ============== STATEMENT OF CONFIDENTIALITY ============== */}
      <section className="btng-section">
        <h2 className="btng-h2">Statement of Confidentiality</h2>
        <p>
          This document contains the results of a security assessment performed
          by <strong>Batitong</strong> for {campaign.target_host || campaign.target_ip}.
          It includes sensitive information about identified vulnerabilities,
          affected assets, and the methods used to exploit them. The information
          herein is intended solely for the recipient organisation.
        </p>
        <p>
          © {new Date().getFullYear()} Batitong. No part of this document may be
          reproduced, distributed, or disclosed, in whole or in part, to any
          third party without the explicit prior written authorisation of
          Batitong. Handle and store this report in accordance with its
          <strong> Confidential</strong> classification.
        </p>

        <h2 className="btng-h2">Document Control</h2>
        <table className="btng-table">
          <tbody>
            <tr><th>Target</th><td>{campaign.target_host || "n/a"}</td><th>IP Address</th><td>{campaign.target_ip || "n/a"}</td></tr>
            <tr><th>Document Ref</th><td>{docRef}</td><th>Campaign ID</th><td className="btng-mono">{campaign.id}</td></tr>
            <tr><th>Methodology</th><td colSpan={3}>{campaign.methodology || "n/a"}</td></tr>
            <tr><th>Engagement</th><td>{mm.label}</td><th>Exploitation Ceiling</th><td className="btng-cap">{(campaign.roe?.exploitation_ceiling || "n/a").replace(/_/g, " ")}</td></tr>
            <tr><th>Assessment Window</th><td>{formatDuration(campaign.duration_seconds)}</td><th>Report Date</th><td>{reportDate}</td></tr>
            <tr><th>Overall Risk</th><td><SevPill sev={campaign.overall_risk === "none" ? "info" : campaign.overall_risk} /></td><th>Classification</th><td>Confidential</td></tr>
          </tbody>
        </table>
      </section>

      {/* ================= EXECUTIVE SUMMARY ================= */}
      <section className="btng-section">
        <h2 className="btng-h2">Executive Summary</h2>
        <h3 className="btng-h3">Approach</h3>
        <p>{mm.approach}</p>

        <h3 className="btng-h3">Assessment Overview</h3>
        <Prose text={campaign.executive_summary} />

        <h3 className="btng-h3">Scope</h3>
        <table className="btng-table">
          <thead>
            <tr><th>Asset</th><th>Address</th><th>Exposed Services</th></tr>
          </thead>
          <tbody>
            <tr>
              <td>{campaign.target_host || "n/a"}</td>
              <td className="btng-mono">{campaign.target_ip || "n/a"}</td>
              <td>
                {assets.length
                  ? assets.map((a) => (a.port ? `${a.service} :${a.port}` : a.service)).join(", ")
                  : "n/a"}
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      {/* ================= ASSESSMENT SUMMARY ================= */}
      <section className="btng-section">
        <h2 className="btng-h2">Assessment Summary</h2>

        <h3 className="btng-h3">Severity Summary</h3>
        <div className="btng-sevgrid">
          {SEV_ORDER.map((s) => (
            <div key={s} className="btng-sevcard" style={{ borderTopColor: SEV_META[s].bg }}>
              <div className="btng-sevcard-n" style={{ color: SEV_META[s].ink }}>{counts[s]}</div>
              <div className="btng-sevcard-l">{SEV_META[s].label}</div>
            </div>
          ))}
          <div className="btng-sevcard btng-sevcard-total">
            <div className="btng-sevcard-n">{findings.length}</div>
            <div className="btng-sevcard-l">Total</div>
          </div>
        </div>

        {topFinding && (
          <div className="btng-hero" style={{ borderLeftColor: sevMeta(topFinding.severity).bg }}>
            <span className="btng-hero-tag" style={{ backgroundColor: sevMeta(topFinding.severity).bg }}>
              Primary Impact · {sevMeta(topFinding.severity).label}
            </span>
            <h3 className="btng-hero-title">{topFinding.title}</h3>
            <div className="btng-hero-meta">
              {topFinding.cvss_score != null && (
                <span className="btng-mono">CVSS {topFinding.cvss_score.toFixed(1)}</span>
              )}
              <span className="btng-mono">
                {affectedAsset(topFinding, campaign.target_host || campaign.target_ip)}
              </span>
              {topFinding.mitre_attack_id && (
                <span className="btng-mono">{topFinding.mitre_attack_id}</span>
              )}
            </div>
            <p className="btng-hero-impact">
              {(topFinding.evidence_explanation || topFinding.description || "").trim().slice(0, 320)
                || "Highest-impact exploitable issue identified for this engagement."}
            </p>
            {topChain && topChain.steps.length > 1 && (
              <p className="btng-hero-chain">
                <strong>Exploit chain:</strong>{" "}
                {topChain.steps.map((s) => s.title).join(" → ")}
              </p>
            )}
          </div>
        )}
        <h3 className="btng-h3">Findings List</h3>
        <table className="btng-table">
          <thead>
            <tr><th style={{ width: "3rem" }}>#</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>Status</th></tr>
          </thead>
          <tbody>
            {sorted.map((f, i) => (
              <tr key={f.id}>
                <td className="btng-mono">{i + 1}</td>
                <td>{f.title}</td>
                <td><SevPill sev={f.severity} /></td>
                <td className="btng-mono">{f.cvss_score != null ? f.cvss_score.toFixed(1) : "n/a"}</td>
                <td className="btng-cap">{(f.status || "").replace(/_/g, " ")}</td>
              </tr>
            ))}
            {sorted.length === 0 && (
              <tr><td colSpan={5} className="btng-muted">No findings recorded for this engagement.</td></tr>
            )}
          </tbody>
        </table>

        {campaign.coverage && (campaign.coverage.planes_discovered?.length ||
          campaign.coverage.complete != null) ? (
          <>
            <h3 className="btng-h3">Assessment Coverage &amp; Completeness</h3>
            <table className="btng-table">
              <tbody>
                <tr>
                  <th>Attack-surface planes discovered</th>
                  <td>{campaign.coverage.planes_discovered?.length
                    ? campaign.coverage.planes_discovered.join(", ") : "n/a"}</td>
                </tr>
                <tr>
                  <th>Planes examined</th>
                  <td>
                    {campaign.coverage.planes_examined?.length
                      ? campaign.coverage.planes_examined.join(", ") : "n/a"}
                    {typeof campaign.coverage.coverage_pct === "number"
                      ? ` (${campaign.coverage.coverage_pct}% of discovered planes; breadth only)` : ""}
                  </td>
                </tr>
                {!!campaign.coverage.breadth_gaps?.length && (
                  <tr>
                    <th>Breadth gaps (discovered, not examined)</th>
                    <td className="btng-mono">{campaign.coverage.breadth_gaps.join(", ")}</td>
                  </tr>
                )}
                {!!campaign.coverage.memory_breadth_gaps?.length && (
                  <tr>
                    <th>Memory gaps (proven in prior runs)</th>
                    <td className="btng-mono">{campaign.coverage.memory_breadth_gaps.join(", ")}</td>
                  </tr>
                )}
                {!!campaign.coverage.memory_finding_gaps?.length && (
                  <tr>
                    <th>Prior high/critical findings not re-verified</th>
                    <td>
                      {campaign.coverage.memory_finding_gaps
                        .map((g) =>
                          [g.severity ? `[${g.severity}]` : "", g.title, g.endpoint,
                            g.prior_status ? `prior: ${g.prior_status}` : "",
                            g.current_status ? `now: ${g.current_status}` : "",
                            g.missing_recipe].filter(Boolean).join(" — "),
                        )
                        .filter(Boolean)
                        .join("; ")}
                    </td>
                  </tr>
                )}
                {!!campaign.coverage.depth_gaps?.length && (
                  <tr>
                    <th>Depth gaps (confirmed, below ceiling)</th>
                    <td>{campaign.coverage.depth_gaps.map((d) => d.title).filter(Boolean).join("; ")}</td>
                  </tr>
                )}
                {!!campaign.coverage.chain_gaps?.length && (
                  <tr>
                    <th>Chain gaps (primitives not composed)</th>
                    <td>{campaign.coverage.chain_gaps.map((d) => d.title).filter(Boolean).join("; ")}</td>
                  </tr>
                )}
                {!!campaign.coverage.exploitation_gaps?.length && (
                  <tr>
                    <th>Exploitation gaps (CVE / exploitable not driven to PoC)</th>
                    <td>
                      {campaign.coverage.exploitation_gaps
                        .map((d) => (d.cve ? `${d.title} [${d.cve}]` : d.title))
                        .filter(Boolean)
                        .join("; ")}
                    </td>
                  </tr>
                )}
                <tr>
                  <th>Completeness verdict</th>
                  <td><strong>{campaign.coverage.complete ? "COMPLETE" : "INCOMPLETE: gaps above"}</strong></td>
                </tr>
              </tbody>
            </table>
          </>
        ) : null}
      </section>

      {/* ============ ATTACK NARRATIVE / KILL CHAIN (red-team + bug-bounty) ============ */}
      {mm.showKillChain && chains.length > 0 && (
        <section className="btng-section">
          <h2 className="btng-h2">Attack Narrative &amp; Kill Chain</h2>
          <p className="btng-muted">
            How individual weaknesses were combined into end-to-end attack paths,
            escalating overall impact.
          </p>
          {chains.map((c, i) => (
            <div key={i} className="btng-chain">
              <div className="btng-chain-head">
                <span className="btng-chain-title">Chain {i + 1}: {c.name}</span>
                <span className="btng-chain-badges">
                  <SevPill sev={c.severity} />
                  <span className="btng-cap">{c.steps.length} steps</span>
                </span>
              </div>
              <ol className="btng-chain-steps">
                {c.steps.map((s, si) => (
                  <li key={s.id} className="btng-chain-step">
                    <span
                      className="btng-chain-node"
                      style={{ backgroundColor: sevMeta(s.severity).bg }}
                    >
                      {si + 1}
                    </span>
                    <div className="btng-chain-body">
                      <div className="btng-chain-step-title">
                        {s.title} <SevPill sev={s.severity} />
                      </div>
                      <div className="btng-chain-step-meta">
                        <span className="btng-cap">{(s.status || "").replace(/_/g, " ")}</span>
                        {" · "}
                        <span className="btng-mono">
                          {affectedAsset(s, campaign.target_host || campaign.target_ip)}
                        </span>
                        {s.mitre_attack_id && (
                          <>
                            {" · "}
                            <span className="btng-mono">{s.mitre_attack_id}</span>
                          </>
                        )}
                      </div>
                      {(s.evidence_explanation || s.description) && (
                        <p className="btng-chain-step-note">
                          {(s.evidence_explanation || s.description || "").trim().slice(0, 180)}
                        </p>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </section>
      )}

      {/* ============ POST-EXPLOITATION & EVIDENCE (red-team) ============ */}
      {mm.showPostEx && postEx.length > 0 && (
        <section className="btng-section">
          <h2 className="btng-h2">Post-Exploitation &amp; Collected Evidence</h2>
          <p className="btng-muted">
            Performed under red-team Rules of Engagement, canary/marker data only,
            no real user PII was exfiltrated.
          </p>
          <table className="btng-table">
            <thead>
              <tr><th style={{ width: "3rem" }}>#</th><th>Action / Finding</th><th>Status</th><th>Evidence</th></tr>
            </thead>
            <tbody>
              {postEx.map((f, i) => (
                <tr key={f.id}>
                  <td className="btng-mono">{i + 1}</td>
                  <td>{f.title}</td>
                  <td className="btng-cap">{(f.status || "").replace(/_/g, " ")}</td>
                  <td>
                    {f.evidence_extracted_data?.trim()
                      ? f.evidence_extracted_data.trim().slice(0, 140)
                      : f.evidence_screenshots?.length
                        ? `${f.evidence_screenshots.length} artifact(s)`
                        : "n/a"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* ============ MITRE ATT&CK COVERAGE (red-team) ============ */}
      {mm.showMitre && mitre.length > 0 && (
        <section className="btng-section">
          <h2 className="btng-h2">MITRE ATT&amp;CK Coverage</h2>
          <p className="btng-muted">
            Techniques observed during the engagement, grouped by ATT&amp;CK
            tactic and mapped to the finding(s) that exercised them.
          </p>
          <table className="btng-table btng-mitre-table">
            <thead>
              <tr>
                <th style={{ width: "7rem" }}>Technique</th><th>Name</th><th>Observed in</th>
              </tr>
            </thead>
            <tbody>
              {mitreByTactic.map((g) => (
                <Fragment key={g.tactic}>
                  <tr className="btng-mitre-tactic-row">
                    <th colSpan={3}>{g.tactic}</th>
                  </tr>
                  {g.techniques.map((t) => (
                    <tr key={t.id}>
                      <td className="btng-mono">
                        <a href={`https://attack.mitre.org/techniques/${t.id.replace(/\./g, "/")}/`}>{t.id}</a>
                      </td>
                      <td>{t.name || "n/a"}</td>
                      <td>
                        {t.findings.map((f, fi) => (
                          <Fragment key={f.id}>
                            {fi > 0 && "; "}
                            <SevPill sev={f.severity} /> {f.title}
                          </Fragment>
                        ))}
                      </td>
                    </tr>
                  ))}
                </Fragment>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* ================= REMEDIATION SUMMARY ================= */}
      <section className="btng-section">
        <h2 className="btng-h2">{mm.remediationTitle}</h2>
        <RemBucket title="Short Term" note={mm.remediationNoteShort} items={shortTerm} />
        <RemBucket title="Medium Term" note="Medium: schedule into the next cycle" items={mediumTerm} />
        <RemBucket title="Long Term" note="Low and Informational: hardening and hygiene" items={longTerm} />
      </section>

      {/* ================= TECHNICAL FINDINGS ================= */}
      <section className="btng-section">
        <h2 className="btng-h2">Technical Findings Details</h2>
        {sorted.map((f, i) => (
          <FindingCard
            key={f.id}
            index={i + 1}
            finding={f}
            asset={affectedAsset(f, campaign.target_host || campaign.target_ip)}
          />
        ))}
      </section>

      {/* ================= APPENDICES ================= */}
      <section className="btng-section">
        <h2 className="btng-h2">Appendix A · Finding Severity Definitions</h2>
        <table className="btng-table">
          <thead><tr><th>Severity</th><th>Definition</th></tr></thead>
          <tbody>
            <tr><td><SevPill sev="critical" /></td><td>Immediate threat. Trivially exploitable, leads to full compromise of the asset or sensitive data. Remediate without delay.</td></tr>
            <tr><td><SevPill sev="high" /></td><td>Serious weakness that an attacker can leverage to gain significant access or impact with moderate effort.</td></tr>
            <tr><td><SevPill sev="medium" /></td><td>Notable issue that contributes to a larger attack chain or requires specific conditions to exploit.</td></tr>
            <tr><td><SevPill sev="low" /></td><td>Minor weakness with limited direct impact; should be addressed as part of routine hardening.</td></tr>
            <tr><td><SevPill sev="info" /></td><td>Informational observation. No direct security impact but useful for situational awareness.</td></tr>
          </tbody>
        </table>

        <h2 className="btng-h2">Appendix B · Asset &amp; Service Inventory</h2>
        <table className="btng-table">
          <thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Technology</th></tr></thead>
          <tbody>
            {assets.map((a, i) => (
              <tr key={i}>
                <td className="btng-mono">{a.host}</td>
                <td className="btng-mono">{a.port ?? "n/a"}</td>
                <td>{a.service || "n/a"}</td>
                <td>{a.tech || "n/a"}</td>
              </tr>
            ))}
            {assets.length === 0 && (
              <tr><td colSpan={4} className="btng-muted">No infrastructure detail recorded.</td></tr>
            )}
          </tbody>
        </table>
      </section>

      <div className="btng-end">- CONFIDENTIAL - COPYRIGHT [©] Batitong - All rights reserved -</div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */

function SevPill({ sev }: { sev: string }) {
  const m = sevMeta(sev);
  return (
    <span className="btng-pill" style={{ backgroundColor: m.bg }}>
      {m.label}
    </span>
  );
}

function RemBucket({
  title, note, items,
}: { title: string; note: string; items: Vulnerability[] }) {
  return (
    <div className="btng-rem">
      <div className="btng-rem-head">
        <span className="btng-rem-title">{title}</span>
        <span className="btng-rem-note">{note}</span>
      </div>
      {items.length ? (
        <ul className="btng-rem-list">
          {items.map((f) => (
            <li key={f.id}>
              <SevPill sev={f.severity} /> {f.title}
            </li>
          ))}
        </ul>
      ) : (
        <p className="btng-muted">No items in this tier.</p>
      )}
    </div>
  );
}

function FindingCard({
  index, finding: f, asset,
}: { index: number; finding: Vulnerability; asset: string }) {
  const m = sevMeta(f.severity);
  const hasEvidence =
    (f.evidence_commands && f.evidence_commands.length > 0) ||
    (f.evidence_payloads && f.evidence_payloads.length > 0) ||
    !!(f.evidence_logs && f.evidence_logs.trim()) ||
    !!(f.evidence_explanation && f.evidence_explanation.trim()) ||
    !!(f.evidence_extracted_data && f.evidence_extracted_data.trim()) ||
    !!(f.evidence_screenshots && f.evidence_screenshots.length > 0) ||
    !!(f.raw_request && f.raw_request.trim()) ||
    !!(f.raw_response && f.raw_response.trim());

  return (
    <article className="btng-finding">
      <header className="btng-finding-head" style={{ backgroundColor: m.bg }}>
        <span className="btng-finding-no">{String(index).padStart(2, "0")}</span>
        <span className="btng-finding-title">{f.title}</span>
        <span className="btng-finding-sev">{m.label}</span>
      </header>

      <div className="btng-meta" style={{ background: m.soft }}>
        <Field label="CVSS 3.1" value={f.cvss_score != null ? f.cvss_score.toFixed(1) : "n/a"} />
        <Field label="Category" value={f.category} />
        <Field label="Status" value={<span className="btng-cap">{(f.status || "").replace(/_/g, " ")}</span>} />
        {f.potential_severity && (
          <Field
            label="Potential Severity"
            value={<span className="btng-cap">{f.potential_severity}: proof required</span>}
          />
        )}
        <Field label="Affected Asset" value={<span className="btng-mono">{asset}</span>} />
        <Field label="CVE" value={f.cve} />
        <Field label="MITRE ATT&CK" value={f.mitre_attack_id ? `${f.mitre_attack_id}${f.mitre_attack_name ? ` · ${f.mitre_attack_name}` : ""}` : ""} />
        <Field label="ISO 27001" value={f.iso27001_control} />
        <Field label="Discovered By" value={f.discovered_by_agent} />
      </div>
      {f.cvss_vector && (
        <div className="btng-vector"><span>CVSS Vector</span> <code>{f.cvss_vector}</code></div>
      )}

      {f.qualification?.gate_warnings && f.qualification.gate_warnings.length > 0 && (
        <div className="btng-gate">
          <span className="btng-gate-k">Verification &amp; Severity Adjustments</span>
          <p>
            Claimed <code>{f.qualification.claimed_status}</code> → recorded{" "}
            <code>{f.qualification.final_status || f.status}</code>.{" "}
            {f.qualification.gate_warnings.join(" ")}
          </p>
        </div>
      )}

      <FBlock title="Description / Root Cause"><Prose text={f.description} /></FBlock>

      <FBlock title="Evidence">
        {hasEvidence ? (
          <div className="btng-ev">
            {f.evidence_explanation && f.evidence_explanation.trim() && (
              <Prose text={f.evidence_explanation} />
            )}
            {f.evidence_commands && f.evidence_commands.length > 0 && (
              <>
                <div className="btng-ev-k">Commands</div>
                <pre className="btng-pre">{f.evidence_commands.join("\n")}</pre>
              </>
            )}
            {f.evidence_payloads && f.evidence_payloads.length > 0 && (
              <>
                <div className="btng-ev-k">Payloads</div>
                <pre className="btng-pre">{f.evidence_payloads.join("\n")}</pre>
              </>
            )}
            {f.raw_request && f.raw_request.trim() && (
              <>
                <div className="btng-ev-k">Request</div>
                <pre className="btng-pre">{f.raw_request}</pre>
              </>
            )}
            {f.raw_response && f.raw_response.trim() && (
              <>
                <div className="btng-ev-k">Response</div>
                <pre className="btng-pre">{f.raw_response}</pre>
              </>
            )}
            {f.evidence_logs && f.evidence_logs.trim() && (
              <>
                <div className="btng-ev-k">Output / Logs</div>
                <pre className="btng-pre">{f.evidence_logs}</pre>
              </>
            )}
            {f.evidence_extracted_data && f.evidence_extracted_data.trim() && (
              <>
                <div className="btng-ev-k">Extracted Data</div>
                <pre className="btng-pre">{f.evidence_extracted_data}</pre>
              </>
            )}
            {f.evidence_screenshots && f.evidence_screenshots.length > 0 && (
              <>
                <div className="btng-ev-k">Screenshots / Artifacts</div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", marginTop: "0.35rem" }}>
                  {f.evidence_screenshots.map((src, i) =>
                    isImageArtifact(src) ? (
                      <a key={`${src}-${i}`} href={artifactUrl(src)} target="_blank" rel="noreferrer">
                        <img
                          src={artifactUrl(src)}
                          alt={`Evidence ${i + 1}`}
                          loading="lazy"
                          style={{ maxWidth: "340px", maxHeight: "230px", border: "1px solid #d5dbe1", borderRadius: 4 }}
                        />
                      </a>
                    ) : (
                      <a key={`${src}-${i}`} className="btng-mono" href={artifactUrl(src)} target="_blank" rel="noreferrer">
                        {src}
                      </a>
                    ),
                  )}
                </div>
              </>
            )}
          </div>
        ) : (
          <p className="btng-muted">
            No raw artifacts were captured for this finding. Evidence is derived
            from the finding metadata above (tested asset {asset}, confirmation
            status “{(f.status || "").replace(/_/g, " ")}”).
          </p>
        )}
      </FBlock>

      <FBlock title="Remediation"><Prose text={f.remediation} /></FBlock>

      {(f.cve || f.mitre_attack_id) && (
        <FBlock title="References">
          <ul className="btng-refs">
            {f.cve && (
              <li>
                <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve)}`}>
                  NVD · {f.cve}
                </a>
              </li>
            )}
            {f.mitre_attack_id && (
              <li>
                <a href={`https://attack.mitre.org/techniques/${encodeURIComponent(f.mitre_attack_id.replace(/\./g, "/"))}/`}>
                  MITRE ATT&amp;CK · {f.mitre_attack_id}
                </a>
              </li>
            )}
          </ul>
        </FBlock>
      )}
    </article>
  );
}

function FBlock({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="btng-fblock">
      <h4 className="btng-fblock-h">{title}</h4>
      {children}
    </div>
  );
}
