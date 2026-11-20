/**
 * MobileFileAnalysis — upload an APK / IPA / AAB artifact and hand it straight
 * to opencode for a full static + reverse-engineering assessment.
 *
 * Flow:
 *   1) pick a file  → POST /mobile/upload (multipart, streamed + hashed)
 *   2) choose mode / model / notes
 *   3) "Start deep analysis" → POST /mobile/analyze → spawns the mobile agent,
 *      which decompiles (jadx/apktool) and reverses the app inside the batitong
 *      toolbox, mining secrets, endpoints, exported components & native libs.
 *
 * On launch the parent receives the launch handle so the live console can
 * stream the agent's output (same terminal used by a normal launch).
 */
import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { FileArchive, Loader2, ScanSearch, Upload, X } from "lucide-react";
import { mobileApi } from "@/api/mobile";
import { modelsApi } from "@/api/system";
import { ApiError } from "@/api/client";
import { Button } from "@/components/ui/Button";
import { useNotifications } from "@/store/notifications";
import type { MobileUpload, MobileAnalyzeResponse } from "@/types";

const ACCEPT = ".apk,.aab,.apks,.xapk,.ipa";
const inputClass =
  "h-10 w-full rounded-lg border border-border bg-bg px-3 font-mono text-sm text-text-primary " +
  "placeholder:text-text-muted focus:border-cyan focus:outline-none";

function formatBytes(n: number): string {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
}

interface Props {
  /** Called when an analysis is launched, so the page can stream its console. */
  onLaunched?: (r: MobileAnalyzeResponse) => void;
}

export function MobileFileAnalysis({ onLaunched }: Props) {
  const pushNote = useNotifications((s) => s.push);
  const fileRef = useRef<HTMLInputElement>(null);

  const [file, setFile] = useState<File | null>(null);
  const [upload, setUpload] = useState<MobileUpload | null>(null);
  const [mode, setMode] = useState<"pentest" | "redteam" | "bugbounty">("pentest");
  const [model, setModel] = useState("");
  const [notes, setNotes] = useState("");
  const [models, setModels] = useState<string[]>([]);

  useEffect(() => {
    let alive = true;
    modelsApi
      .list()
      .then((r) => alive && setModels(r.models ?? []))
      .catch(() => alive && setModels([]));
    return () => {
      alive = false;
    };
  }, []);

  // Prior uploads — lets the operator re-analyze an artifact from a past session.
  const priorQuery = useQuery({
    queryKey: ["mobile-uploads"],
    queryFn: () => mobileApi.uploads(),
    staleTime: 30_000,
  });

  const uploadMut = useMutation({
    mutationFn: (f: File) => mobileApi.uploadFile(f),
    onSuccess: (rec) => {
      setUpload(rec);
      priorQuery.refetch();
      pushNote({
        kind: "success",
        title: "Artifact uploaded",
        message: `${rec.filename} (${formatBytes(rec.size)}) ready to analyze.`,
      });
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : "Upload failed";
      pushNote({ kind: "error", title: "Upload failed", message });
    },
  });

  const analyzeMut = useMutation({
    mutationFn: () =>
      mobileApi.analyze({
        upload_id: upload!.upload_id,
        mode,
        model: model || undefined,
        notes: notes.trim() || undefined,
      }),
    onSuccess: (r) => {
      pushNote({
        kind: "success",
        title: "Analysis launched",
        message: r.message,
      });
      onLaunched?.(r);
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : "Launch failed";
      pushNote({ kind: "error", title: "Analysis failed", message });
    },
  });

  const onPick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0] ?? null;
    setFile(f);
    setUpload(null);
  };

  const clearFile = () => {
    setFile(null);
    setUpload(null);
    if (fileRef.current) fileRef.current.value = "";
  };

  const busy = uploadMut.isPending || analyzeMut.isPending;

  return (
    <div className="flex flex-col gap-4 rounded-hud border border-border bg-surface p-4">
      <div className="flex items-center gap-2">
        <FileArchive className="h-4 w-4 text-cyan" />
        <h3 className="font-display text-xs font-bold uppercase tracking-widest text-text-primary">
          Analyze APK / IPA File
        </h3>
      </div>

      <p className="text-xs leading-relaxed text-text-muted">
        Upload an Android or iOS app artifact. opencode decompiles and reverses
        it with the <span className="text-text-sec">android-offsec</span> +{" "}
        <span className="text-text-sec">apk-redteam-pipeline</span> knowledge
        base — mining secrets, endpoints, exported components and native libs —
        then reports findings to a new campaign.
      </p>

      {/* File picker */}
      <div>
        <label className="hud-label mb-1.5 block">Artifact file</label>
        <div className="flex items-center gap-2">
          <input
            ref={fileRef}
            type="file"
            accept={ACCEPT}
            onChange={onPick}
            disabled={busy}
            className="block w-full cursor-pointer rounded-lg border border-border bg-bg text-xs text-text-sec file:mr-3 file:cursor-pointer file:border-0 file:border-r file:border-border file:bg-surface-alt file:px-3 file:py-2 file:font-display file:text-xs file:uppercase file:tracking-wider file:text-text-primary hover:file:bg-surface"
          />
          {file && (
            <button
              type="button"
              onClick={clearFile}
              disabled={busy}
              className="shrink-0 rounded-md border border-border p-2 text-text-muted hover:text-red"
              title="Clear"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
        <p className="mt-1 text-[0.7rem] text-text-muted">
          Accepted: .apk .aab .apks .xapk .ipa — up to 700 MB.
        </p>
      </div>

      {/* Selected file + upload action */}
      {file && !upload && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-bg px-3 py-2">
          <span className="truncate font-mono text-xs text-text-sec" title={file.name}>
            {file.name}{" "}
            <span className="text-text-muted">({formatBytes(file.size)})</span>
          </span>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => uploadMut.mutate(file)}
            disabled={busy}
          >
            {uploadMut.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Upload className="h-4 w-4" />
            )}
            Upload
          </Button>
        </div>
      )}

      {/* Prior uploads (re-analyze) */}
      {!upload && (priorQuery.data?.length ?? 0) > 0 && (
        <div>
          <label className="hud-label mb-1.5 block" htmlFor="prior-upload">
            …or re-use a previous upload
          </label>
          <select
            id="prior-upload"
            className={inputClass}
            defaultValue=""
            disabled={busy}
            onChange={(e) => {
              const rec = priorQuery.data?.find((u) => u.upload_id === e.target.value);
              if (rec) {
                setUpload(rec);
                setFile(null);
                if (fileRef.current) fileRef.current.value = "";
              }
            }}
          >
            <option value="">select a prior artifact…</option>
            {priorQuery.data?.map((u) => (
              <option key={u.upload_id} value={u.upload_id}>
                {u.filename} · {u.platform} · {formatBytes(u.size)}
              </option>
            ))}
          </select>
        </div>
      )}

      {/* Uploaded record */}
      {upload && (
        <div className="rounded-lg border border-green/40 bg-green/5 px-3 py-2">
          <div className="flex items-center justify-between gap-2">
            <span className="truncate font-mono text-xs text-text-primary" title={upload.filename}>
              {upload.filename}
            </span>
            <span className="shrink-0 rounded border border-border px-1.5 py-0.5 font-display text-[0.65rem] uppercase tracking-wider text-cyan">
              {upload.platform}
            </span>
          </div>
          <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[0.7rem] text-text-muted">
            <span>{formatBytes(upload.size)}</span>
            <span title={upload.sha256}>sha256 {upload.sha256.slice(0, 16)}…</span>
          </div>
        </div>
      )}

      {/* Analysis config */}
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="hud-label mb-1.5 block" htmlFor="mobile-mode">
            Engagement mode
          </label>
          <select
            id="mobile-mode"
            className={inputClass}
            value={mode}
            disabled={busy}
            onChange={(e) => setMode(e.target.value as typeof mode)}
          >
            <option value="pentest">Pentest</option>
            <option value="redteam">Red Team</option>
            <option value="bugbounty">Bug Bounty</option>
          </select>
        </div>
        <div>
          <label className="hud-label mb-1.5 block" htmlFor="mobile-model">
            Model
          </label>
          <select
            id="mobile-model"
            className={inputClass}
            value={model}
            disabled={busy}
            onChange={(e) => setModel(e.target.value)}
          >
            <option value="">default</option>
            {models.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div>
        <label className="hud-label mb-1.5 block" htmlFor="mobile-notes">
          Notes for the agent (optional)
        </label>
        <textarea
          id="mobile-notes"
          value={notes}
          disabled={busy}
          onChange={(e) => setNotes(e.target.value)}
          rows={2}
          maxLength={2000}
          placeholder="e.g. focus on auth token handling and the payments SDK"
          className="w-full resize-y rounded-lg border border-border bg-bg px-3 py-2 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none"
        />
      </div>

      <Button
        variant="primary"
        onClick={() => analyzeMut.mutate()}
        disabled={busy || !upload}
      >
        {analyzeMut.isPending ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : (
          <ScanSearch className="h-4 w-4" />
        )}
        Start deep analysis
      </Button>
    </div>
  );
}
