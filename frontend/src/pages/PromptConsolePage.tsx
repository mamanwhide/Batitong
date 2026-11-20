import { Suspense, lazy, useEffect, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowRight, SendHorizonal, Terminal, ShieldCheck } from "lucide-react";
import { modelsApi, promptApi, type PromptResponse } from "@/api/system";
import { subscribeLaunchTerminal } from "@/api/terminal";
import { ApiError } from "@/api/client";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { Button } from "@/components/ui/Button";
import { LoadingState } from "@/components/ui/States";
import { useHealth } from "@/hooks/useHealth";
import { useNotifications } from "@/store/notifications";

// xterm is heavy — load the terminal only once a prompt produces output.
const TerminalPanel = lazy(() =>
  import("@/components/campaign/TerminalPanel").then((m) => ({
    default: m.TerminalPanel,
  })),
);

const MAX_PROMPT = 8000;

/**
 * Free-form operator prompt console — web parity with the TUI prompt box.
 *
 * The prompt text is sent to POST /prompt, which hands it to the opencode
 * worker as a single argv element (no host shell interpolation), so the text
 * can never inject OS commands. Live stdout streams back over the launch
 * terminal WebSocket.
 */
export function PromptConsolePage() {
  const [prompt, setPrompt] = useState("");
  const [result, setResult] = useState<PromptResponse | null>(null);
  const pushNote = useNotifications((s) => s.push);
  const health = useHealth();

  // LLM model picker (parity with Launch) — pick an available model to dodge
  // rate limits on the default. Empty = orchestrator default.
  const [model, setModel] = useState<string>("");
  const [models, setModels] = useState<string[]>([]);
  const [defaultModel, setDefaultModel] = useState<string>("");
  useEffect(() => {
    let alive = true;
    modelsApi
      .list()
      .then((r) => {
        if (!alive) return;
        setModels(r.models ?? []);
        setDefaultModel(r.default ?? "");
      })
      .catch(() => alive && setModels([]));
    return () => {
      alive = false;
    };
  }, []);

  const available = health.data?.launch_script_available ?? true;

  const mutation = useMutation({
    mutationFn: (vars: { text: string; model: string }) =>
      promptApi.run(vars.text, vars.model),
    onSuccess: (data) => {
      setResult(data);
      pushNote({
        kind: "success",
        title: "Prompt dispatched",
        message: data.message,
      });
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : "Dispatch failed";
      pushNote({ kind: "error", title: "Prompt failed", message });
    },
  });

  const trimmed = prompt.trim();
  const tooLong = prompt.length > MAX_PROMPT;
  const canSend = available && trimmed.length > 0 && !tooLong && !mutation.isPending;

  function submit() {
    if (!canSend) return;
    setResult(null);
    mutation.mutate({ text: prompt, model });
  }

  return (
    <div>
      <PageHeader
        title="Prompt Console"
        subtitle="Send a free-form instruction to the opencode worker"
        actions={
          result && (
            <Link to="/campaigns">
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-cyan/60 bg-cyan/10 px-3 py-2 font-display text-xs uppercase tracking-wider text-cyan transition-colors hover:bg-cyan/20">
                View Campaigns <ArrowRight className="h-4 w-4" />
              </span>
            </Link>
          )
        }
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel label="OPERATOR PROMPT">
          <div className="space-y-3 p-4">
            <textarea
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") submit();
              }}
              disabled={!available || mutation.isPending}
              placeholder={
                "e.g. TARGET: example.com — focus on the login flow and enumerate the API surface, then report findings to the dashboard."
              }
              rows={12}
              spellCheck={false}
              className="w-full resize-y rounded-lg border border-border bg-bg p-3 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none disabled:opacity-50"
            />

            <div className="flex items-center justify-between gap-3">
              <select
                value={model}
                onChange={(e) => setModel(e.target.value)}
                disabled={!available || mutation.isPending}
                title="LLM model"
                className="h-9 max-w-[16rem] rounded-lg border border-border bg-bg px-2 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none disabled:opacity-50"
              >
                <option value="">
                  {defaultModel ? `default — adaptive · ${defaultModel}` : "default model"}
                </option>
                {models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
              <span
                className={
                  tooLong
                    ? "font-mono text-xs text-red"
                    : "font-mono text-xs text-text-muted"
                }
              >
                {prompt.length} / {MAX_PROMPT}
              </span>
              <Button
                variant="primary"
                size="md"
                onClick={submit}
                disabled={!canSend}
              >
                <SendHorizonal className="h-4 w-4" />
                {mutation.isPending ? "Dispatching…" : "Dispatch"}
              </Button>
            </div>

            {!available && (
              <p className="font-mono text-xs text-red">
                Launch script unavailable on the API host — cannot dispatch.
              </p>
            )}

            <p className="flex items-start gap-2 border-t border-border pt-3 font-mono text-[0.6875rem] leading-relaxed text-text-muted">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-green" />
              <span>
                The prompt is passed to the worker as a single argument — it
                cannot inject host shell commands. The worker runs inside the
                isolated <span className="text-text-sec">opencode</span>{" "}
                container. Press{" "}
                <kbd className="rounded border border-border px-1">Ctrl/⌘ + Enter</kbd>{" "}
                to dispatch.
              </span>
            </p>
          </div>
        </Panel>

        <div className="h-[32rem]">
          {result ? (
            <Suspense
              fallback={
                <div className="flex h-full items-center justify-center rounded-hud border border-border bg-term-bg">
                  <LoadingState label="LOADING TERMINAL" />
                </div>
              }
            >
              <TerminalPanel
                streamKey={result.launch_id}
                active
                connect={(h) => subscribeLaunchTerminal(result.launch_id, h)}
                title="WORKER OUTPUT"
                endedMessage="── worker finished ──"
                bannerSubtitle={`PROMPT · ${result.prompt
                  .replace(/\s+/g, " ")
                  .slice(0, 48)}${result.prompt.length > 48 ? "…" : ""}`}
              />
            </Suspense>
          ) : (
            <Panel label="WORKER OUTPUT" className="h-full">
              <div className="flex h-full items-center justify-center gap-2 bg-term-bg text-text-muted">
                <Terminal className="h-4 w-4" />
                <span className="font-mono text-xs">Awaiting prompt…</span>
              </div>
            </Panel>
          )}
        </div>
      </div>
    </div>
  );
}
