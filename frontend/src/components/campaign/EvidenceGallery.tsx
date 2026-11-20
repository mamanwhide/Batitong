import {
  CheckCircle2, Download, DownloadCloud, Eye, FileText, Hash, KeyRound, Link2,
  Loader2, Lock, Mail, Server, ShieldAlert, Terminal, XCircle,
  type LucideIcon,
} from "lucide-react";
import type {
  AccessItem, EvidenceArtifact, ExecutedCommand, LootCategory, LootItem,
} from "@/types";
import { artifactUrl, artifactViewUrl, isTextArtifact } from "@/lib/artifacts";
import { formatBytes, formatRelative } from "@/lib/format";
import { normalizeSeverity } from "@/lib/severity";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { CopyButton } from "@/components/ui/CopyButton";
import { EmptyState } from "@/components/ui/States";

/** Inline evidence extracted by an agent (redacted proof / exfiltration string)
 *  that lives on the finding rather than as a served file. */
export interface ExtractedEvidence {
  finding_id: string;
  finding_title: string;
  severity: string;
  status?: string;
  category?: string;
  data: string;
}

interface EvidenceGalleryProps {
  artifacts: EvidenceArtifact[];
  /** Inline extracted-data / exfiltration proof pulled from the findings. */
  extracted?: ExtractedEvidence[];
  /** Structured, categorized loot parsed from the evidence (server-side). */
  loot?: LootCategory[];
  /** Obtained footholds (compromise state) — credentials/tokens/shells used. */
  access?: AccessItem[];
  /** Executed commands / scripts that backed the findings. */
  commands?: ExecutedCommand[];
  /** Open the finding that an item belongs to (reuses the drawer). */
  onOpenFinding?: (findingId: string) => void;
  /** Pull an extracted file (from the container) or a remotely-exposed target file
   *  (via its finding) into evidence. */
  onRetrieveFile?: (path: string, findingId?: string) => void;
  /** In-container path currently being retrieved (shows a spinner on it). */
  retrievingPath?: string | null;
}

/**
 * Per-campaign evidence view. Surfaces BOTH forms of collected evidence:
 *  1. served file artifacts (screenshots, redacted dumps) via dashboard_save_artifact, and
 *  2. inline extracted-data / exfiltration proof recorded on the findings themselves.
 * Each item is cross-linked to its source finding. Read-only.
 */
export function EvidenceGallery({
  artifacts,
  extracted = [],
  loot = [],
  access = [],
  commands = [],
  onOpenFinding,
  onRetrieveFile,
  retrievingPath,
}: EvidenceGalleryProps) {
  if (
    !artifacts.length && !extracted.length && !loot.length &&
    !access.length && !commands.length
  ) {
    return (
      <EmptyState
        title="NO EVIDENCE COLLECTED"
        message="Screenshots, redacted dumps and extracted-data / exfiltration proof captured by the agents appear here. Under Rules of Engagement only canary / marker data is collected — never bulk PII."
        icon={<ShieldAlert className="h-8 w-8" />}
      />
    );
  }

  const lootTotal = loot.reduce((n, c) => n + c.count, 0);

  return (
    <div className="space-y-1">
      {access.length > 0 && (
        <section>
          <SectionHeader label="Access & Compromise State" count={access.length} />
          <div className="grid grid-cols-1 gap-3 p-4 lg:grid-cols-2">
            {access.map((a) => (
              <AccessCard key={a.id} item={a} onOpenFinding={onOpenFinding} />
            ))}
          </div>
        </section>
      )}

      {loot.length > 0 && (
        <section>
          <SectionHeader label="Exfiltrated Loot" count={lootTotal} />
          <div className="grid grid-cols-1 gap-3 p-4 lg:grid-cols-2">
            {loot.map((cat) => (
              <LootCard
                key={cat.category}
                cat={cat}
                onOpenFinding={onOpenFinding}
                onRetrieveFile={onRetrieveFile}
                retrievingPath={retrievingPath}
              />
            ))}
          </div>
        </section>
      )}

      {commands.length > 0 && (
        <section>
          <SectionHeader label="Executed Commands & Scripts" count={commands.length} />
          <div className="grid grid-cols-1 gap-3 p-4">
            {commands.map((cmd, i) => (
              <CommandCard key={i} item={cmd} onOpenFinding={onOpenFinding} />
            ))}
          </div>
        </section>
      )}

      {artifacts.length > 0 && (
        <section>
          <SectionHeader label="Collected Artifacts" count={artifacts.length} />
          <div className="grid grid-cols-1 gap-4 p-4 sm:grid-cols-2 lg:grid-cols-3">
            {artifacts.map((a) => (
              <EvidenceCard key={a.filename} artifact={a} onOpenFinding={onOpenFinding} />
            ))}
          </div>
        </section>
      )}

      {extracted.length > 0 && (
        <section>
          <SectionHeader label="Extracted Data & Exfiltration" count={extracted.length} />
          <div className="grid grid-cols-1 gap-3 p-4 lg:grid-cols-2">
            {extracted.map((e) => (
              <ExtractedCard key={e.finding_id} item={e} onOpenFinding={onOpenFinding} />
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function SectionHeader({ label, count }: { label: string; count: number }) {
  return (
    <div className="flex items-center gap-2 border-b border-border bg-surface px-4 py-2">
      <span className="hud-label">{label}</span>
      <span className="font-mono text-[0.625rem] text-text-muted">({count})</span>
    </div>
  );
}

function EvidenceCard({
  artifact,
  onOpenFinding,
}: {
  artifact: EvidenceArtifact;
  onOpenFinding?: (findingId: string) => void;
}) {
  const href = artifactUrl(artifact.url);
  const isText = !artifact.is_image && isTextArtifact(artifact.content_type);
  const viewHref = isText ? artifactViewUrl(artifact.url) : href;
  const openHref = artifact.is_image ? href : viewHref;

  return (
    <figure className="flex flex-col overflow-hidden rounded-hud border border-border bg-surface">
      <a
        href={openHref}
        target="_blank"
        rel="noreferrer"
        className="block aspect-video overflow-hidden bg-term-bg"
        title={artifact.is_image ? "Open full size" : isText ? "View contents" : "Download"}
      >
        {artifact.is_image ? (
          <img
            src={href}
            alt={artifact.finding_title || artifact.filename}
            loading="lazy"
            className="h-full w-full object-cover transition-transform hover:scale-105"
          />
        ) : (
          <span className="flex h-full w-full items-center justify-center text-text-muted">
            <FileText className="h-10 w-10" />
          </span>
        )}
      </a>

      <figcaption className="flex flex-1 flex-col gap-2 p-3">
        <div className="flex items-center justify-between gap-2">
          <span
            className="truncate font-mono text-xs text-text-sec"
            title={artifact.filename}
          >
            {artifact.filename}
          </span>
          <span className="shrink-0 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
            {formatBytes(artifact.bytes)}
          </span>
        </div>

        {artifact.finding_title ? (
          <button
            type="button"
            onClick={() => onOpenFinding?.(artifact.finding_id)}
            className="flex items-center gap-2 text-left text-xs text-text-sec transition-colors hover:text-cyan"
            title="Open finding"
          >
            {artifact.severity && (
              <SeverityBadge severity={normalizeSeverity(artifact.severity)} />
            )}
            <span className="truncate">{artifact.finding_title}</span>
          </button>
        ) : (
          <span className="text-xs text-text-muted">Unlinked artifact</span>
        )}

        <div className="mt-auto flex items-center justify-between gap-2 pt-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
          <span>{formatRelative(artifact.modified_at)}</span>
          <div className="flex items-center gap-3">
            {isText && (
              <a
                href={viewHref}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-1 transition-colors hover:text-cyan"
              >
                <Eye className="h-3 w-3" /> View
              </a>
            )}
            <a
              href={href}
              download={artifact.filename}
              className="flex items-center gap-1 transition-colors hover:text-cyan"
            >
              <Download className="h-3 w-3" /> Download
            </a>
          </div>
        </div>
      </figcaption>
    </figure>
  );
}

const MAX_PREVIEW = 1200;

function ExtractedCard({
  item,
  onOpenFinding,
}: {
  item: ExtractedEvidence;
  onOpenFinding?: (findingId: string) => void;
}) {
  const data = item.data.trim();
  const truncated = data.length > MAX_PREVIEW;
  const preview = truncated ? data.slice(0, MAX_PREVIEW) : data;

  return (
    <figure className="flex flex-col overflow-hidden rounded-hud border border-border bg-surface">
      <button
        type="button"
        onClick={() => onOpenFinding?.(item.finding_id)}
        className="flex items-center gap-2 border-b border-border px-3 py-2 text-left transition-colors hover:text-cyan"
        title="Open finding"
      >
        {item.severity && <SeverityBadge severity={normalizeSeverity(item.severity)} />}
        <span className="flex-1 truncate text-xs text-text-sec">{item.finding_title}</span>
        {item.status && (
          <span className="shrink-0 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
            {item.status.replace(/_/g, " ")}
          </span>
        )}
      </button>
      <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words px-3 py-2 font-mono text-[0.7rem] leading-relaxed text-text-primary">
        {preview}
        {truncated && (
          <span className="text-text-muted">
            {"\n\n… truncated — open the finding for the full record."}
          </span>
        )}
      </pre>
    </figure>
  );
}

const LOOT_ICON: Record<string, LucideIcon> = {
  credentials: KeyRound,
  emails: Mail,
  secrets: ShieldAlert,
  hashes: Hash,
  files: FileText,
  urls: Link2,
  hosts: Server,
};

function LootCard({
  cat,
  onOpenFinding,
  onRetrieveFile,
  retrievingPath,
}: {
  cat: LootCategory;
  onOpenFinding?: (findingId: string) => void;
  onRetrieveFile?: (path: string, findingId?: string) => void;
  retrievingPath?: string | null;
}) {
  const Icon = LOOT_ICON[cat.category] ?? FileText;
  const isFiles = cat.category === "files";
  return (
    <div className="flex flex-col rounded-hud border border-border bg-surface">
      <div className="flex items-center gap-2 border-b border-border px-3 py-2">
        <Icon className="h-4 w-4 text-cyan" />
        <span className="hud-label flex-1">{cat.label}</span>
        <span className="font-mono text-[0.625rem] text-text-muted">{cat.count}</span>
        <CopyButton value={cat.items.map((i) => i.value).join("\n")} label="Copy" />
      </div>
      <ul className="max-h-56 divide-y divide-border/40 overflow-auto">
        {cat.items.map((it, i) =>
          isFiles ? (
            <FileLootRow
              key={i}
              item={it}
              onOpenFinding={onOpenFinding}
              onRetrieveFile={onRetrieveFile}
              retrieving={!!retrievingPath && (it.path ?? it.value) === retrievingPath}
            />
          ) : (
            <li key={i} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <code
                className="min-w-0 flex-1 truncate font-mono text-[0.7rem] text-text-primary"
                title={it.value}
              >
                {it.value}
              </code>
              {it.finding_id && (
                <button
                  type="button"
                  onClick={() => onOpenFinding?.(it.finding_id)}
                  title={`Open finding: ${it.finding_title}`}
                  className="shrink-0"
                >
                  <SeverityBadge severity={normalizeSeverity(it.severity)} />
                </button>
              )}
            </li>
          ),
        )}
      </ul>
    </div>
  );
}

/** One 'Files & Data' loot entry: the in-container path, plus inline View +
 *  Download when the bytes are already in the store (a matching saved
 *  artifact), otherwise a 'Retrieve from container' action that pulls the file
 *  out of the toolbox container so its contents render here. */
function FileLootRow({
  item,
  onOpenFinding,
  onRetrieveFile,
  retrieving,
}: {
  item: LootItem;
  onOpenFinding?: (findingId: string) => void;
  onRetrieveFile?: (path: string, findingId?: string) => void;
  retrieving?: boolean;
}) {
  const path = item.path ?? item.value;
  const hasBytes = !!item.url;
  const canView = hasBytes && (item.is_image || isTextArtifact(item.content_type));
  const viewHref = item.is_image ? artifactUrl(item.url) : artifactViewUrl(item.url);
  // A file exposed on the TARGET (not saved locally) — fetchable from its URL.
  const remote = !hasBytes && !!item.source_url;

  return (
    <li className="flex flex-col gap-1 px-3 py-1.5">
      <div className="flex items-center gap-2">
        <code
          className="min-w-0 flex-1 truncate font-mono text-[0.7rem] text-text-primary"
          title={path}
        >
          {path}
        </code>
        {item.finding_id && (
          <button
            type="button"
            onClick={() => onOpenFinding?.(item.finding_id)}
            title={`Open finding: ${item.finding_title}`}
            className="shrink-0"
          >
            <SeverityBadge severity={normalizeSeverity(item.severity)} />
          </button>
        )}
      </div>
      <div className="flex items-center gap-3 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
        {hasBytes ? (
          <>
            {canView && (
              <a
                href={viewHref}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-1 transition-colors hover:text-cyan"
              >
                <Eye className="h-3 w-3" /> View
              </a>
            )}
            <a
              href={artifactUrl(item.url)}
              download={item.filename}
              className="flex items-center gap-1 transition-colors hover:text-cyan"
            >
              <Download className="h-3 w-3" /> Download
            </a>
            {typeof item.bytes === "number" && (
              <span className="text-text-muted/70">{formatBytes(item.bytes)}</span>
            )}
          </>
        ) : (
          <>
            {onRetrieveFile && (
              <button
                type="button"
                disabled={retrieving}
                onClick={() => onRetrieveFile(path, item.finding_id)}
                className="flex items-center gap-1 transition-colors hover:text-cyan disabled:opacity-50"
                title={
                  remote
                    ? `Fetch ${path} from the target into evidence`
                    : "Pull this file out of the toolbox container into evidence"
                }
              >
                {retrieving ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <DownloadCloud className="h-3 w-3" />
                )}
                {retrieving
                  ? remote
                    ? "Fetching…"
                    : "Retrieving…"
                  : remote
                    ? "Fetch from target"
                    : "Retrieve from container"}
              </button>
            )}
            {remote && item.source_url && (
              <a
                href={item.source_url}
                target="_blank"
                rel="noreferrer"
                className="flex items-center gap-1 transition-colors hover:text-cyan"
                title={item.source_url}
              >
                <Link2 className="h-3 w-3" /> On target
              </a>
            )}
          </>
        )}
      </div>
    </li>
  );
}

const ACCESS_ICON: Record<string, LucideIcon> = {
  credential: KeyRound, api_key: KeyRound, key: KeyRound, secret: Lock,
  token: KeyRound, session: KeyRound, cookie: KeyRound, hash: Hash,
  shell: Terminal, rce: Terminal, host: Server, service_account: KeyRound,
  url: Link2, endpoint: Link2,
};

/** One obtained foothold from the compromise-state store: what worked, what it
 *  grants, and how it was obtained. Cross-linked to the proving finding. */
function AccessCard({
  item,
  onOpenFinding,
}: {
  item: AccessItem;
  onOpenFinding?: (findingId: string) => void;
}) {
  const Icon = ACCESS_ICON[item.kind] ?? KeyRound;
  return (
    <div className="flex flex-col rounded-hud border border-border bg-surface">
      <div className="flex items-center gap-2 border-b border-border px-3 py-2">
        <Icon className="h-4 w-4 text-cyan" />
        <span className="hud-label flex-1">{item.kind.replace(/_/g, " ")}</span>
        {item.privilege && (
          <span className="font-mono text-[0.625rem] uppercase tracking-widest text-cyan">
            {item.privilege}
          </span>
        )}
        {item.times_seen > 1 && (
          <span className="font-mono text-[0.625rem] text-text-muted">
            ×{item.times_seen}
          </span>
        )}
        <CopyButton value={item.value} label="Copy" />
      </div>
      <div className="flex flex-col gap-1.5 px-3 py-2">
        <code
          className="break-all font-mono text-[0.7rem] text-text-primary"
          title={item.value}
        >
          {item.value}
        </code>
        {item.usable_for && (
          <p className="text-[0.7rem] text-text-sec">
            <span className="text-text-muted">Grants: </span>
            {item.usable_for}
          </p>
        )}
        {item.obtained_from && (
          <p className="text-[0.7rem] text-text-sec">
            <span className="text-text-muted">Obtained from: </span>
            {item.obtained_from}
          </p>
        )}
        {item.scope && (
          <p className="text-[0.7rem] text-text-sec">
            <span className="text-text-muted">Scope: </span>
            {item.scope}
          </p>
        )}
      </div>
      {item.finding_id && (
        <button
          type="button"
          onClick={() => onOpenFinding?.(item.finding_id)}
          className="flex items-center gap-2 border-t border-border px-3 py-1.5 text-left text-xs text-text-sec transition-colors hover:text-cyan"
          title="Open finding"
        >
          {item.severity && (
            <SeverityBadge severity={normalizeSeverity(item.severity)} />
          )}
          <span className="truncate">{item.finding_title}</span>
        </button>
      )}
    </div>
  );
}

/** One executed command / script that backed a finding, with a short output
 *  preview and a ran / unverified indicator. */
function CommandCard({
  item,
  onOpenFinding,
}: {
  item: ExecutedCommand;
  onOpenFinding?: (findingId: string) => void;
}) {
  return (
    <figure className="flex flex-col overflow-hidden rounded-hud border border-border bg-surface">
      <div className="flex items-center gap-2 border-b border-border px-3 py-2">
        <Terminal className="h-4 w-4 text-cyan" />
        {item.ran_ok ? (
          <CheckCircle2 className="h-3.5 w-3.5 text-cyan" />
        ) : (
          <XCircle className="h-3.5 w-3.5 text-text-muted" />
        )}
        <span className="flex-1 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
          {item.ran_ok ? "ran" : "unverified"}
        </span>
        <CopyButton value={item.command} label="Copy" />
      </div>
      <pre className="overflow-auto whitespace-pre-wrap break-all bg-term-bg px-3 py-2 font-mono text-[0.7rem] leading-relaxed text-text-primary">
        <span className="text-cyan">$ </span>
        {item.command}
      </pre>
      {item.output && (
        <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-words border-t border-border/40 px-3 py-2 font-mono text-[0.65rem] leading-relaxed text-text-muted">
          {item.output}
        </pre>
      )}
      {item.finding_title && (
        <button
          type="button"
          onClick={() => onOpenFinding?.(item.finding_id)}
          className="flex items-center gap-2 border-t border-border px-3 py-1.5 text-left text-xs text-text-sec transition-colors hover:text-cyan"
          title="Open finding"
        >
          {item.severity && (
            <SeverityBadge severity={normalizeSeverity(item.severity)} />
          )}
          <span className="truncate">{item.finding_title}</span>
        </button>
      )}
    </figure>
  );
}
