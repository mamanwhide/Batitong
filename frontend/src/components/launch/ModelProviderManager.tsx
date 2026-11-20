import { useEffect, useState } from "react";
import { KeyRound, Plus, Trash2, ChevronDown, ChevronRight } from "lucide-react";
import {
  modelProvidersApi,
  type ModelProviderInfo,
} from "@/api/system";
import { ApiError } from "@/api/client";
import { Button } from "@/components/ui/Button";
import { useNotifications } from "@/store/notifications";

const inputClass =
  "h-9 w-full rounded-lg border border-border bg-bg px-2 font-mono text-xs text-text-primary " +
  "placeholder:text-text-muted focus:border-cyan focus:outline-none";

/** Show only the host of a provider base URL (e.g. api.deepseek.com). */
function providerHost(baseURL: string): string {
  try {
    return new URL(baseURL).host;
  } catch {
    return baseURL;
  }
}

/**
 * Bring-your-own-key model provider manager. Lets the operator connect a paid
 * OpenAI-compatible API (OpenRouter, OpenAI, DeepSeek, Together, Groq, …). The
 * API key is stored server-side (owner-only file) and never returned. Saving a
 * provider makes its models selectable in the Model dropdowns.
 */
export function ModelProviderManager({ onChange }: { onChange?: () => void }) {
  const [open, setOpen] = useState(false);
  const [providers, setProviders] = useState<ModelProviderInfo[]>([]);
  const [busy, setBusy] = useState(false);
  const pushNote = useNotifications((s) => s.push);

  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [baseURL, setBaseURL] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [models, setModels] = useState("");

  function reload() {
    modelProvidersApi
      .list()
      .then((r) => setProviders(r.providers ?? []))
      .catch(() => setProviders([]));
  }

  useEffect(() => {
    if (open) reload();
  }, [open]);

  async function save() {
    const modelList = models
      .split(/[,\n]/)
      .map((m) => m.trim())
      .filter(Boolean);
    if (!id.trim() || !baseURL.trim() || modelList.length === 0) {
      pushNote({
        kind: "error",
        title: "Missing fields",
        message: "Provider id, base URL and at least one model are required.",
      });
      return;
    }
    setBusy(true);
    try {
      await modelProvidersApi.upsert({
        id: id.trim(),
        name: name.trim() || undefined,
        baseURL: baseURL.trim(),
        apiKey: apiKey.trim() || undefined,
        models: modelList,
      });
      pushNote({ kind: "success", title: "Provider saved", message: `${id} connected` });
      setId("");
      setName("");
      setBaseURL("");
      setApiKey("");
      setModels("");
      reload();
      onChange?.();
    } catch (err) {
      const message = err instanceof ApiError ? err.message : "Save failed";
      pushNote({ kind: "error", title: "Save failed", message });
    } finally {
      setBusy(false);
    }
  }

  async function remove(pid: string) {
    setBusy(true);
    try {
      await modelProvidersApi.remove(pid);
      pushNote({ kind: "success", title: "Provider removed", message: pid });
      reload();
      onChange?.();
    } catch (err) {
      const message = err instanceof ApiError ? err.message : "Delete failed";
      pushNote({ kind: "error", title: "Delete failed", message });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-hud border border-border">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-2 font-display text-xs uppercase tracking-wider text-text-sec hover:text-text-primary"
      >
        {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        <KeyRound className="h-4 w-4 text-cyan" />
        Model Providers (bring your own API key)
        {providers.length > 0 && (
          <span className="ml-auto font-mono text-[0.65rem] text-text-muted">
            {providers.length} connected
          </span>
        )}
      </button>

      {open && (
        <div className="space-y-4 border-t border-border p-3">
          {providers.length > 0 && (
            <ul className="space-y-1">
              {providers.map((p) => (
                <li
                  key={p.id}
                  className="rounded-md border border-border bg-bg px-2 py-1.5 font-mono text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="text-cyan">{p.id}</span>
                    {p.name && p.name !== p.id && (
                      <span className="text-text-muted">{p.name}</span>
                    )}
                    <span
                      className={`flex items-center gap-1 ${
                        p.hasApiKey ? "text-green" : "text-amber"
                      }`}
                      title={p.hasApiKey ? "API key stored (owner-only)" : "No API key set"}
                    >
                      <KeyRound className="h-3 w-3" />
                      {p.hasApiKey ? "key set" : "no key"}
                    </span>
                    <button
                      type="button"
                      onClick={() => remove(p.id)}
                      disabled={busy}
                      className="ml-auto flex items-center gap-1 text-red hover:opacity-80 disabled:opacity-50"
                      title="Delete this provider and its stored API key"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span className="text-[0.65rem] uppercase tracking-wider">delete key</span>
                    </button>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1 text-[0.7rem] text-text-muted">
                    <span title={p.baseURL}>{providerHost(p.baseURL)}</span>
                    {p.models.map((m) => (
                      <span
                        key={m}
                        className="rounded border border-border px-1 py-0.5 text-text-sec"
                        title={`${p.id}/${m}`}
                      >
                        {m}
                      </span>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          )}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              className={inputClass}
              placeholder="provider id (e.g. openrouter)"
              value={id}
              onChange={(e) => setId(e.target.value)}
            />
            <input
              className={inputClass}
              placeholder="display name (optional)"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <input
              className={`${inputClass} sm:col-span-2`}
              placeholder="base URL (e.g. https://openrouter.ai/api/v1)"
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
            />
            <input
              className={`${inputClass} sm:col-span-2`}
              type="password"
              placeholder="API key (stored server-side, never shown again)"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              autoComplete="off"
            />
            <input
              className={`${inputClass} sm:col-span-2`}
              placeholder="models, comma-separated (e.g. deepseek/deepseek-chat, openai/gpt-4o-mini)"
              value={models}
              onChange={(e) => setModels(e.target.value)}
            />
          </div>

          <div className="flex items-center justify-between gap-2">
            <p className="font-mono text-[0.65rem] leading-relaxed text-text-muted">
              OpenAI-compatible endpoint. Models become selectable as{" "}
              <span className="text-text-sec">providerId/model</span>.
            </p>
            <Button variant="ghost" size="sm" onClick={save} disabled={busy}>
              <Plus className="h-4 w-4" />
              {busy ? "Saving…" : "Connect"}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
