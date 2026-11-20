import { useMemo } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { ExternalLink, X } from "lucide-react";
import type { Vulnerability } from "@/types";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { StatusBadge } from "@/components/ui/StatusBadge";
import { Badge } from "@/components/ui/Badge";
import { CopyButton } from "@/components/ui/CopyButton";
import { Collapsible, CodeBlock } from "@/components/ui/Collapsible";
import { normalizeSeverity } from "@/lib/severity";
import { formatDate } from "@/lib/format";
import { renderMarkdown } from "@/lib/markdown";
import { artifactUrl, isImageArtifact } from "@/lib/artifacts";

interface FindingDrawerProps {
  finding: Vulnerability | null;
  onClose: () => void;
}

/**
 * Right-aligned slide-in detail panel for a single finding.
 * Built on Radix Dialog → focus trap, Esc-to-close, scroll lock for free.
 */
export function FindingDrawer({ finding, onClose }: FindingDrawerProps) {
  const open = finding !== null;

  return (
    <Dialog.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="hud-overlay fixed inset-0 z-40 bg-black/60" />
        <Dialog.Content
          className="hud-drawer fixed right-0 top-0 z-50 flex h-full w-full max-w-[520px] flex-col border-l border-border bg-surface shadow-hud focus:outline-none"
          aria-describedby={undefined}
        >
          {finding && <DrawerBody finding={finding} />}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function DrawerBody({ finding: v }: { finding: Vulnerability }) {
  const sev = normalizeSeverity(v.severity);
  const descHtml = useMemo(
    () => (v.description ? renderMarkdown(v.description) : ""),
    [v.description],
  );
  const remediationHtml = useMemo(
    () => (v.remediation ? renderMarkdown(v.remediation) : ""),
    [v.remediation],
  );

  const snippet = buildSnippet(v);

  return (
    <>
      {/* Header */}
      <header
        className="shrink-0 border-b border-border px-5 py-4"
        style={{ borderLeft: `3px solid var(--sev-${sev})` }}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={sev} />
            <StatusBadge status={v.status} kind="finding" dot />
          </div>
          <Dialog.Close
            className="flex h-8 w-8 items-center justify-center rounded-md border border-border text-text-sec transition-colors hover:border-text-muted hover:text-text-primary"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </Dialog.Close>
        </div>
        <Dialog.Title className="mt-3 font-display text-lg uppercase leading-snug tracking-wide text-text-primary">
          {v.title}
        </Dialog.Title>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {typeof v.cvss_score === "number" && (
            <Badge color="var(--amber)">CVSS {v.cvss_score.toFixed(1)}</Badge>
          )}
          {v.cve && (
            <a
              href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve)}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1"
            >
              <Badge color="var(--cyan)">
                {v.cve} <ExternalLink className="ml-0.5 inline h-3 w-3" />
              </Badge>
            </a>
          )}
          {v.category && <Badge color="var(--text-muted)">{v.category}</Badge>}
        </div>
      </header>

      {/* Scrollable body */}
      <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
        {/* Metadata grid */}
        <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 text-sm">
          <Meta k="Endpoint" v={v.endpoint} mono />
          <Meta k="Agent" v={v.discovered_by_agent} />
          <Meta k="Discovered" v={formatDate(v.discovered_at)} />
          {v.mitre_attack_id && (
            <Meta
              k="MITRE"
              v={`${v.mitre_attack_id}${v.mitre_attack_name ? ` · ${v.mitre_attack_name}` : ""}`}
            />
          )}
          {v.iso27001_control && <Meta k="ISO 27001" v={v.iso27001_control} mono />}
          {v.cvss_vector && <Meta k="Vector" v={v.cvss_vector} mono />}
          {v.chain?.id && (
            <Meta
              k="Attack Chain"
              v={`${v.chain.name || v.chain.id}${v.chain.step ? ` · step ${v.chain.step}` : ""}`}
            />
          )}
          {v.potential_severity && (
            <Meta
              k="Potential"
              v={`${v.potential_severity.toUpperCase()}: capped pending proof`}
            />
          )}
          {v.hygiene && <Meta k="Class" v="Hardening / hygiene (public-by-design)" />}
        </dl>

        {v.qualification?.gate_warnings && v.qualification.gate_warnings.length > 0 && (
          <div className="rounded border border-amber/40 bg-amber/5 px-3 py-2 text-xs text-text-sec">
            <span className="font-semibold text-amber">Verification gate:</span>{" "}
            claimed <code>{v.qualification.claimed_status}</code> → recorded{" "}
            <code>{v.qualification.final_status || v.status}</code>.{" "}
            {v.qualification.gate_warnings.join(" ")}
          </div>
        )}

        {descHtml && (
          <Section title="DESCRIPTION">
            <div
              className="report-prose text-sm"
              dangerouslySetInnerHTML={{ __html: descHtml }}
            />
          </Section>
        )}

        {/* Evidence */}
        {(() => {
          const hasEvidence =
            !!v.evidence_explanation ||
            !!v.evidence_commands?.length ||
            !!v.evidence_logs ||
            !!v.evidence_payloads?.length ||
            !!v.evidence_extracted_data ||
            !!v.evidence_screenshots?.length ||
            !!v.raw_request ||
            !!v.raw_response;

          return (
            <Section title="EVIDENCE">
              {hasEvidence ? (
                <div className="space-y-2">
              {v.evidence_explanation && (
                <p className="text-sm leading-relaxed text-text-sec">
                  {v.evidence_explanation}
                </p>
              )}
              {v.evidence_commands && v.evidence_commands.length > 0 && (
                <Collapsible
                  title="Commands Used"
                  action={
                    <CopyButton value={v.evidence_commands.join("\n")} />
                  }
                >
                  <CodeBlock>{v.evidence_commands.join("\n")}</CodeBlock>
                </Collapsible>
              )}
              {v.evidence_payloads && v.evidence_payloads.length > 0 && (
                <Collapsible
                  title="Payloads"
                  action={<CopyButton value={v.evidence_payloads.join("\n")} />}
                >
                  <CodeBlock>{v.evidence_payloads.join("\n")}</CodeBlock>
                </Collapsible>
              )}
              {v.evidence_logs && (
                <Collapsible title="Exploit Log">
                  <CodeBlock>{v.evidence_logs}</CodeBlock>
                </Collapsible>
              )}
              {v.evidence_extracted_data && (
                <Collapsible
                  title="Extracted Data"
                  action={<CopyButton value={v.evidence_extracted_data} />}
                >
                  <CodeBlock>{v.evidence_extracted_data}</CodeBlock>
                </Collapsible>
              )}
              {v.raw_request && (
                <Collapsible
                  title="Raw Request"
                  action={<CopyButton value={v.raw_request} />}
                >
                  <CodeBlock>{v.raw_request}</CodeBlock>
                </Collapsible>
              )}
              {v.raw_response && (
                <Collapsible title="Raw Response">
                  <CodeBlock>{v.raw_response}</CodeBlock>
                </Collapsible>
              )}
              {v.evidence_screenshots && v.evidence_screenshots.length > 0 && (
                <Collapsible title={`Screenshots (${v.evidence_screenshots.length})`}>
                  <ul className="space-y-2">
                    {v.evidence_screenshots.map((src, i) => (
                      <li key={`${src}-${i}`}>
                        {isImageArtifact(src) ? (
                          <a href={artifactUrl(src)} target="_blank" rel="noreferrer">
                            <img
                              src={artifactUrl(src)}
                              alt={`Screenshot ${i + 1}`}
                              loading="lazy"
                              className="max-h-56 rounded border border-border"
                            />
                          </a>
                        ) : (
                          <a
                            href={artifactUrl(src)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 break-all font-mono text-xs text-cyan hover:underline"
                          >
                            <ExternalLink className="h-3 w-3 shrink-0" />
                            {src}
                          </a>
                        )}
                      </li>
                    ))}
                  </ul>
                </Collapsible>
              )}
                </div>
              ) : (
                <div className="space-y-2">
                  <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 text-sm">
                    <Meta k="Tested at" v={v.endpoint} mono />
                    <Meta k="Vector" v={v.category} />
                    <Meta
                      k="Confirmation"
                      v={v.status ? v.status.replace(/_/g, " ") : undefined}
                    />
                    <Meta k="Found by" v={v.discovered_by_agent} />
                    {typeof v.cvss_score === "number" && (
                      <Meta k="CVSS" v={v.cvss_score.toFixed(1)} mono />
                    )}
                  </dl>
                  <p className="border-t border-border pt-2 font-mono text-[0.6875rem] leading-relaxed text-text-muted">
                    No raw artifacts (commands, payloads, request/response, or
                    screenshots) were captured by the agent for this finding. The
                    context above is derived from the finding metadata. Newer
                    campaigns capture full evidence automatically.
                  </p>
                </div>
              )}
            </Section>
          );
        })()}

        {remediationHtml && (
          <Section title="REMEDIATION">
            <div
              className="report-prose text-sm"
              dangerouslySetInnerHTML={{ __html: remediationHtml }}
            />
          </Section>
        )}
      </div>

      {/* Footer actions */}
      <footer className="shrink-0 border-t border-border px-5 py-3">
        <CopyButton value={snippet} label="Copy snippet" />
      </footer>
    </>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="hud-label mb-2 border-b border-border pb-1.5">{title}</h3>
      {children}
    </section>
  );
}

function Meta({ k, v, mono }: { k: string; v?: string; mono?: boolean }) {
  if (!v) return null;
  return (
    <>
      <dt className="hud-label pt-0.5">{k}</dt>
      <dd
        className={
          mono
            ? "break-all font-mono text-xs text-text-primary"
            : "text-text-primary"
        }
      >
        {v}
      </dd>
    </>
  );
}

function buildSnippet(v: Vulnerability): string {
  const lines = [
    `## [${normalizeSeverity(v.severity).toUpperCase()}] ${v.title}`,
    "",
    `- **Status:** ${v.status}`,
    v.cvss_score ? `- **CVSS:** ${v.cvss_score}` : "",
    v.cve ? `- **CVE:** ${v.cve}` : "",
    v.endpoint ? `- **Endpoint:** ${v.endpoint}` : "",
    v.discovered_by_agent ? `- **Agent:** ${v.discovered_by_agent}` : "",
    v.mitre_attack_id
      ? `- **MITRE:** ${v.mitre_attack_id}${v.mitre_attack_name ? ` (${v.mitre_attack_name})` : ""}`
      : "",
    "",
    v.description ?? "",
    "",
    v.remediation ? `### Remediation\n${v.remediation}` : "",
  ];
  return lines.filter((l) => l !== "").join("\n");
}
