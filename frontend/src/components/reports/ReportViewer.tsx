import { useMemo } from "react";
import { Link } from "react-router-dom";
import { Printer, FileDown } from "lucide-react";
import { Panel } from "@/components/ui/Panel";
import { CopyButton } from "@/components/ui/CopyButton";
import { renderMarkdown } from "@/lib/markdown";
import { artifactUrl } from "@/lib/artifacts";
import { formatDate } from "@/lib/format";

interface ReportViewerProps {
  filename: string;
  content: string;
  createdAt: string;
  /** Owning campaign — when known, enables the professional PDF export. */
  campaignId?: string;
}

/**
 * Renders a markdown report in HUD typography with export controls.
 *
 * - Markdown is sanitized via DOMPurify in `renderMarkdown` before insertion.
 * - When the owning campaign is known, "Professional PDF" links to the
 *   structured, client-ready report (`/campaigns/:id/report`). Otherwise an
 *   "Export PDF" fallback prints the plain markdown via the browser dialog.
 * - "Copy Markdown" copies the raw source.
 */
export function ReportViewer({
  filename,
  content,
  createdAt,
  campaignId,
}: ReportViewerProps) {
  const html = useMemo(() => {
    const raw = renderMarkdown(content);
    // Embedded evidence screenshots use `/api/v1/artifacts/...` paths. Resolve
    // them through artifactUrl so they get the configured API base + auth token
    // and actually load inside the authenticated dashboard viewer.
    return raw.replace(
      /(src|href)="(\/api\/v1\/artifacts\/[^"]+)"/g,
      (_m, attr, url) => `${attr}="${artifactUrl(url)}"`,
    );
  }, [content]);

  return (
    <Panel
      label={filename}
      className="report-print"
      action={
        <span className="print-hidden flex items-center gap-2">
          <span className="hud-label">{formatDate(createdAt)}</span>
          <CopyButton value={content} label="Copy MD" />
          {campaignId ? (
            <Link
              to={`/campaigns/${campaignId}/report`}
              className="inline-flex items-center gap-1.5 border border-cyan/60 bg-cyan/10 px-2.5 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-cyan transition-colors hover:bg-cyan/20"
            >
              <FileDown className="h-3.5 w-3.5" />
              Professional PDF
            </Link>
          ) : (
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 border border-border px-2.5 py-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-sec transition-colors hover:border-text-muted hover:text-text-primary"
            >
              <Printer className="h-3.5 w-3.5" />
              Export PDF
            </button>
          )}
        </span>
      }
    >
      <div className="print-hidden mx-6 mt-4 border border-amber/30 bg-amber/5 px-3 py-2 text-xs text-text-sec">
        <span className="font-semibold text-amber">Archival snapshot.</span>{" "}
        This is the markdown report captured when the campaign was finalized.{" "}
        {campaignId ? (
          <>
            The authoritative, always-current deliverable is the{" "}
            <Link to={`/campaigns/${campaignId}/report`} className="text-cyan underline">
              structured report
            </Link>
            .
          </>
        ) : (
          "The structured report is available from the owning campaign."
        )}
      </div>
      <article
        className="report-prose px-6 py-6"
        // Sanitized via DOMPurify in renderMarkdown.
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </Panel>
  );
}
