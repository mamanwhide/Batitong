import { useEffect, useState } from "react";
import { RefreshCw, RotateCcw, Save, Plus, Trash2, Activity } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useHealth } from "@/hooks/useHealth";
import {
  toolboxApi,
  mcpIntegrationsApi,
  proxySettingsApi,
  type McpIntegrationServer,
  type McpIntegrationStatusServer,
  type AgentInfo,
  type ProxyRoutingMode,
  type ProxySettingsInput,
  type VerifiedProxyEntry,
} from "@/api/system";
import { useCapabilityCatalog } from "@/hooks/useCapabilities";
import { useSettings, DEFAULT_API_BASE } from "@/store/settings";
import { useNotifications } from "@/store/notifications";
import { PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Switch } from "@/components/ui/Switch";
import { Tabs } from "@/components/ui/Tabs";
import { LoadingState, EmptyState } from "@/components/ui/States";
import { InfoRow } from "@/components/ui/InfoRow";
import { cn } from "@/lib/cn";
import { formatRelative } from "@/lib/format";

const POLL_OPTIONS = [
  { label: "5 seconds", value: 5_000 },
  { label: "10 seconds", value: 10_000 },
  { label: "30 seconds", value: 30_000 },
  { label: "60 seconds", value: 60_000 },
];

export function SettingsPage() {
  return (
    <div>
      <PageHeader title="Settings" subtitle="System status & configuration" />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <HealthDashboard />
        <ApiConfig />
        <Preferences />
        <CapabilitiesPanel />
        <ToolboxReadinessPanel />
        <ProxyChainPanel />
        <McpIntegrationsPanel />
        <About />
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ Health */

function HealthDashboard() {
  const { data, isLoading, isFetching, isError, refetch, dataUpdatedAt } =
    useHealth();

  return (
    <Panel
      label="HEALTH DASHBOARD"
      action={
        <Button
          variant="ghost"
          size="sm"
          onClick={() => refetch()}
          disabled={isFetching}
          aria-label="Refresh health"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isFetching && "animate-spin")} />
          {isFetching ? "Refreshing" : "Refresh"}
        </Button>
      }
    >
      {isLoading ? (
        <LoadingState />
      ) : (
        <div className="space-y-4 p-4">
          <dl className="space-y-2 text-sm">
            <InfoRow
              label="API Health"
              value={
                <Badge
                  color={!isError && data?.healthy ? "var(--green)" : "var(--red)"}
                  dot
                >
                  {!isError && data?.healthy ? "ONLINE" : "OFFLINE"}
                </Badge>
              }
            />
            <InfoRow
              label="Data Directory"
              value={
                <Badge color={data?.data_dir_exists ? "var(--green)" : "var(--amber)"}>
                  {data?.data_dir_exists ? "FOUND" : "MISSING"}
                </Badge>
              }
            />
            <InfoRow
              label="Launch Script"
              value={
                <Badge
                  color={data?.launch_script_available ? "var(--green)" : "var(--amber)"}
                >
                  {data?.launch_script_available ? "AVAILABLE" : "MISSING"}
                </Badge>
              }
            />
          </dl>

          <div className="hud-divider" />

          <div className="grid grid-cols-3 gap-2 text-center">
            <Count label="Projects" value={data?.counts.projects} />
            <Count label="Targets" value={data?.counts.targets} />
            <Count label="Campaigns" value={data?.counts.campaigns} />
          </div>

          <p className="font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
            Last checked{" "}
            {dataUpdatedAt ? formatRelative(new Date(dataUpdatedAt).toISOString()) : "—"}
          </p>
        </div>
      )}
    </Panel>
  );
}

function Count({ label, value }: { label: string; value?: number }) {
  return (
    <div className="rounded-hud border border-border bg-surface-alt py-3">
      <p className="font-display text-2xl font-black text-text-primary">
        {value ?? "—"}
      </p>
      <p className="hud-label">{label}</p>
    </div>
  );
}

/* --------------------------------------------------------------- API config */

function ApiConfig() {
  const apiBaseUrl = useSettings((s) => s.apiBaseUrl);
  const setApiBaseUrl = useSettings((s) => s.setApiBaseUrl);
  const push = useNotifications((s) => s.push);

  const [draft, setDraft] = useState(apiBaseUrl);
  useEffect(() => setDraft(apiBaseUrl), [apiBaseUrl]);

  const dirty = draft.trim().replace(/\/+$/, "") !== apiBaseUrl;
  const effective = (apiBaseUrl || DEFAULT_API_BASE);

  function save() {
    setApiBaseUrl(draft);
    push({ kind: "success", title: "API base saved", message: draft || DEFAULT_API_BASE });
  }
  function reset() {
    setApiBaseUrl("");
    push({ kind: "info", title: "API base reset to default" });
  }

  return (
    <Panel label="API CONFIGURATION">
      <div className="space-y-4 p-4">
        <div>
          <label
            htmlFor="api-base"
            className="hud-label mb-1.5 block"
          >
            API Base URL
          </label>
          <input
            id="api-base"
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={DEFAULT_API_BASE}
            spellCheck={false}
            className="h-10 w-full rounded-lg border border-border bg-bg px-3 font-mono text-sm text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none"
          />
          <p className="mt-1.5 text-xs text-text-muted">
            Leave blank to use the proxied default. Effective base:{" "}
            <span className="font-mono text-text-sec">{effective}</span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button variant="primary" size="sm" onClick={save} disabled={!dirty}>
            <Save className="h-3.5 w-3.5" />
            Save
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={reset}
            disabled={!apiBaseUrl}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset to default
          </Button>
        </div>
      </div>
    </Panel>
  );
}

/* -------------------------------------------------------------- Preferences */

function Preferences() {
  const notifyFindings = useSettings((s) => s.notifyFindings);
  const setNotifyFindings = useSettings((s) => s.setNotifyFindings);
  const pollIntervalMs = useSettings((s) => s.pollIntervalMs);
  const setPollIntervalMs = useSettings((s) => s.setPollIntervalMs);

  return (
    <Panel label="PREFERENCES">
      <div className="space-y-5 p-4">
        <Switch
          id="pref-notify"
          checked={notifyFindings}
          onChange={setNotifyFindings}
          label="New-finding notifications"
          description="Raise an alert when the AI agents discover a new finding."
        />

        <div className="hud-divider" />

        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <label
              htmlFor="pref-poll"
              className="block font-display text-sm uppercase tracking-wide text-text-primary"
            >
              Poll interval
            </label>
            <p className="mt-0.5 text-xs text-text-muted">
              How often live data and findings refresh.
            </p>
          </div>
          <select
            id="pref-poll"
            value={pollIntervalMs}
            onChange={(e) => setPollIntervalMs(Number(e.target.value))}
            disabled={!notifyFindings}
            className="h-9 rounded-lg border border-border bg-bg px-2 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none disabled:opacity-40"
          >
            {POLL_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </div>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------- Capabilities */

type CapTab = "tools" | "agents" | "skills";

const MCP_INPUT_CLS =
  "mt-1 w-full rounded border border-border bg-term-bg px-2 py-1.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none";

const MCP_BLANK: McpIntegrationServer = {
  id: "",
  label: "",
  transport: "remote",
  url: "",
  command: "",
  enabled: true,
  scope: "",
  notes: "",
};

const MCP_BURP_PRESET: McpIntegrationServer = {
  id: "burp",
  label: "Burp Suite",
  transport: "remote",
  url: "http://host.docker.internal:9876/sse",
  command: "",
  enabled: true,
  scope: "",
  notes: "PortSwigger “MCP Server” extension (SSE). Scope-constrained DAST via the burp-dynamic-analysis skill.",
};

function McpIntegrationsPanel() {
  const pushNote = useNotifications((s) => s.push);
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["mcp-integrations"],
    queryFn: mcpIntegrationsApi.get,
    staleTime: 60_000,
  });

  const [servers, setServers] = useState<McpIntegrationServer[]>([]);
  const [saving, setSaving] = useState(false);
  const [applying, setApplying] = useState(false);

  const {
    data: status,
    refetch: refetchStatus,
    isFetching: statusFetching,
  } = useQuery({
    queryKey: ["mcp-integrations-status"],
    queryFn: mcpIntegrationsApi.status,
    staleTime: 15_000,
    refetchOnWindowFocus: false,
  });

  const statusById = new Map<string, McpIntegrationStatusServer>(
    (status?.servers ?? []).map((s) => [s.id, s]),
  );

  useEffect(() => {
    if (data?.servers) setServers(data.servers);
  }, [data]);

  const patch = (i: number, p: Partial<McpIntegrationServer>) =>
    setServers((prev) => prev.map((s, idx) => (idx === i ? { ...s, ...p } : s)));
  const removeAt = (i: number) =>
    setServers((prev) => prev.filter((_, idx) => idx !== i));
  const add = (preset?: McpIntegrationServer) =>
    setServers((prev) => [
      ...prev,
      preset ? { ...preset } : { ...MCP_BLANK, id: `mcp-${prev.length + 1}` },
    ]);

  async function save() {
    setSaving(true);
    try {
      await mcpIntegrationsApi.save({ servers });
      pushNote({
        kind: "success",
        title: "MCP integrations saved",
        message: "Click Apply to restart opencode and load them.",
      });
      refetch();
    } catch (e) {
      pushNote({
        kind: "error",
        title: "Save failed",
        message: e instanceof Error ? e.message : "Could not save integrations.",
      });
    } finally {
      setSaving(false);
    }
  }

  async function apply() {
    setApplying(true);
    try {
      await mcpIntegrationsApi.apply();
      pushNote({
        kind: "success",
        title: "Applying…",
        message: "opencode is restarting; re-checking connection status…",
      });
      // opencode needs a few seconds to come back up before its config and MCP
      // links are live — re-probe status after a short grace period.
      window.setTimeout(() => refetchStatus(), 7_000);
    } catch (e) {
      pushNote({
        kind: "error",
        title: "Apply failed",
        message: e instanceof Error ? e.message : "Could not restart opencode.",
      });
    } finally {
      setApplying(false);
    }
  }

  return (
    <Panel
      label="MCP INTEGRATIONS"
      className="lg:col-span-2"
      action={
        <Button
          variant="ghost"
          size="sm"
          onClick={() => refetch()}
          aria-label="Reload MCP integrations"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Reload
        </Button>
      }
    >
      {isLoading ? (
        <LoadingState />
      ) : isError ? (
        <div className="p-4">
          <EmptyState title="Unavailable" message="Could not load MCP integrations." />
        </div>
      ) : (
        <div className="space-y-4 p-4">
          <p className="text-xs text-text-muted">
            Connect any number of external MCP servers so opencode agents can use their
            tools. <span className="font-mono">remote</span> = SSE/HTTP URL,{" "}
            <span className="font-mono">local</span> = a command run inside opencode. Each
            enabled server is wired into every agent on{" "}
            <span className="font-semibold text-text-primary">Apply</span>.
          </p>

          <div className="flex flex-wrap gap-2">
            <Button variant="ghost" size="sm" onClick={() => add(MCP_BURP_PRESET)}>
              <Plus className="h-3.5 w-3.5" />
              Burp preset
            </Button>
            <Button variant="ghost" size="sm" onClick={() => add()}>
              <Plus className="h-3.5 w-3.5" />
              Add MCP server
            </Button>
          </div>

          {servers.length === 0 ? (
            <EmptyState
              title="No MCP servers"
              message="Add one above (e.g. the Burp preset) to extend the agents."
            />
          ) : (
            <div className="space-y-3">
              {servers.map((s, i) => (
                <div
                  key={i}
                  className="space-y-2 rounded border border-border bg-surface p-3"
                >
                  <div className="flex items-center gap-2">
                    <input
                      value={s.label}
                      onChange={(e) => patch(i, { label: e.target.value })}
                      placeholder="Label (e.g. Burp Suite)"
                      className={cn(MCP_INPUT_CLS, "mt-0 flex-1")}
                    />
                    <Switch
                      id={`mcp-en-${i}`}
                      checked={s.enabled}
                      onChange={(v) => patch(i, { enabled: v })}
                      label="On"
                    />
                    <button
                      type="button"
                      onClick={() => removeAt(i)}
                      aria-label="Remove MCP server"
                      className="rounded border border-border p-1.5 text-text-muted hover:border-red/40 hover:text-red"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>

                  <McpConnectionStatus
                    status={statusById.get(s.id.trim().toLowerCase())}
                    enabled={s.enabled}
                    opencodeRunning={status?.opencode_running ?? null}
                  />

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <label className="block">
                      <span className="hud-label">ID (slug)</span>
                      <input
                        value={s.id}
                        onChange={(e) => patch(i, { id: e.target.value })}
                        placeholder="burp"
                        className={MCP_INPUT_CLS}
                        spellCheck={false}
                      />
                    </label>
                    <label className="block">
                      <span className="hud-label">Transport</span>
                      <select
                        value={s.transport}
                        onChange={(e) =>
                          patch(i, {
                            transport: e.target.value as "remote" | "local",
                          })
                        }
                        className={cn(MCP_INPUT_CLS, "cursor-pointer")}
                      >
                        <option value="remote">remote (URL)</option>
                        <option value="local">local (command)</option>
                      </select>
                    </label>
                  </div>

                  {s.transport === "remote" ? (
                    <label className="block">
                      <span className="hud-label">MCP URL (SSE / HTTP)</span>
                      <input
                        value={s.url}
                        onChange={(e) => patch(i, { url: e.target.value })}
                        placeholder="http://host.docker.internal:9876/sse"
                        className={MCP_INPUT_CLS}
                        spellCheck={false}
                      />
                    </label>
                  ) : (
                    <label className="block">
                      <span className="hud-label">Command</span>
                      <input
                        value={s.command}
                        onChange={(e) => patch(i, { command: e.target.value })}
                        placeholder="/usr/local/bin/my-mcp --flag"
                        className={MCP_INPUT_CLS}
                        spellCheck={false}
                      />
                    </label>
                  )}

                  <label className="block">
                    <span className="hud-label">Scope (optional)</span>
                    <textarea
                      value={s.scope}
                      onChange={(e) => patch(i, { scope: e.target.value })}
                      rows={2}
                      placeholder="in-scope hosts/URLs the agent constrains this MCP to"
                      className={cn(MCP_INPUT_CLS, "resize-y")}
                      spellCheck={false}
                    />
                  </label>
                  {s.notes && (
                    <p className="text-[10px] leading-relaxed text-text-muted">
                      {s.notes}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button size="sm" onClick={save} disabled={saving}>
              <Save className="h-3.5 w-3.5" />
              {saving ? "Saving…" : "Save"}
            </Button>
            <Button variant="ghost" size="sm" onClick={apply} disabled={applying}>
              <RotateCcw className={cn("h-3.5 w-3.5", applying && "animate-spin")} />
              {applying ? "Applying…" : "Apply (restart opencode)"}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => refetchStatus()}
              disabled={statusFetching}
              title="Probe each enabled server from inside opencode to confirm it is loaded and reachable"
            >
              <Activity className={cn("h-3.5 w-3.5", statusFetching && "animate-pulse")} />
              {statusFetching ? "Testing…" : "Test connections"}
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

/**
 * Per-server connection badge. Answers the operator's core question — "is this
 * MCP (e.g. Burp) actually wired into the running agent and reachable?" — using
 * the live status probed from inside the opencode container:
 *   green  = loaded in the running agent AND reachable (or local cmd resolves)
 *   red    = loaded but the URL/command does not respond (Burp not running, etc.)
 *   amber  = saved but not loaded yet — needs Apply (or opencode is down)
 *   muted  = disabled, or not yet probed
 */
function McpConnectionStatus({
  status,
  enabled,
  opencodeRunning,
}: {
  status?: McpIntegrationStatusServer;
  enabled: boolean;
  opencodeRunning: boolean | null;
}) {
  let color = "var(--text-muted)";
  let label = "Not tested";
  let detail = 'Save + Apply, then "Test connections".';

  if (!enabled) {
    color = "var(--text-muted)";
    label = "Disabled";
    detail = "Enable, Save, then Apply to load into the agent.";
  } else if (!status) {
    if (opencodeRunning === false) {
      color = "var(--amber)";
      label = "opencode down";
      detail = "Click Apply to (re)start the agent runtime.";
    } else {
      color = "var(--text-muted)";
      label = "Not tested";
      detail = 'Click "Test connections" to probe this server.';
    }
  } else if (!status.loaded) {
    color = "var(--amber)";
    label = "Not loaded";
    detail = status.detail || "Saved but not in the running agent — click Apply.";
  } else if (status.reachable === true) {
    color = "var(--green)";
    label = "Connected";
    detail = status.detail || "Loaded in agent and reachable.";
  } else if (status.reachable === false) {
    color = "var(--red)";
    label = "Unreachable";
    detail = status.detail || "Loaded, but the endpoint does not respond.";
  } else {
    color = "var(--green)";
    label = "Loaded";
    detail = status.detail || "Wired into the running agent.";
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Badge color={color} dot>
        {label}
      </Badge>
      <span className="text-[10px] leading-relaxed text-text-muted">{detail}</span>
    </div>
  );
}

function ToolboxReadinessPanel() {
  const { data, isLoading, isError, isFetching, refetch } = useQuery({
    queryKey: ["toolbox-readiness"],
    queryFn: toolboxApi.readiness,
    staleTime: 30_000,
  });

  const cats = data ? Object.entries(data.categories) : [];
  const pct =
    data && data.total_count ? (data.installed_count / data.total_count) * 100 : 0;

  return (
    <Panel
      label="TOOLBOX READINESS"
      className="lg:col-span-2"
      action={
        <Button
          variant="ghost"
          size="sm"
          onClick={() => refetch()}
          disabled={isFetching}
          aria-label="Refresh toolbox readiness"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isFetching && "animate-spin")} />
          {isFetching ? "Refreshing" : "Refresh"}
        </Button>
      }
    >
      {isLoading ? (
        <LoadingState />
      ) : isError || !data ? (
        <div className="p-4">
          <EmptyState
            title="Unavailable"
            message="Could not query the toolbox container."
          />
        </div>
      ) : (
        <div className="space-y-4 p-4">
          <div className="flex items-center justify-between">
            <span className="hud-label">Offsec skill toolchain</span>
            <span
              className={cn(
                "font-mono text-xs",
                data.reachable ? "text-text-primary" : "text-red",
              )}
            >
              {data.reachable
                ? `${data.installed_count}/${data.total_count} tools ready`
                : "toolbox unreachable"}
            </span>
          </div>
          {data.reachable && (
            <div className="h-1.5 w-full overflow-hidden rounded bg-border">
              <div className="h-full bg-cyan" style={{ width: `${pct}%` }} />
            </div>
          )}

          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {cats.map(([name, c]) => {
              const status = c.external
                ? "external"
                : c.ready
                  ? "ready"
                  : "partial";
              const pill =
                status === "ready"
                  ? "bg-green-500/10 text-green-400 border-green-500/30"
                  : status === "partial"
                    ? "bg-yellow-500/10 text-yellow-400 border-yellow-500/30"
                    : "border-border text-text-muted";
              const label =
                status === "ready"
                  ? "READY"
                  : status === "partial"
                    ? "PARTIAL"
                    : "EXTERNAL";
              return (
                <div
                  key={name}
                  className="rounded border border-border bg-surface p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-xs font-semibold uppercase tracking-wide text-text-primary">
                      {name.replace(/-/g, " ")}
                    </span>
                    <span
                      className={cn(
                        "inline-flex shrink-0 items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase",
                        pill,
                      )}
                    >
                      {label} · {c.installed.length}/
                      {c.installed.length + c.missing.length}
                    </span>
                  </div>
                  {c.missing.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {c.missing.map((t) => (
                        <span
                          key={t}
                          className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-text-muted line-through"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  )}
                  {!c.ready && (
                    <p className="mt-1.5 font-mono text-[10px] leading-relaxed text-text-muted">
                      {c.enable}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </Panel>
  );
}

function mcpLiveDot(
  enabled: boolean,
  st: McpIntegrationStatusServer | undefined,
  opencodeRunning: boolean | null,
): { color: string; title: string } {
  if (!enabled) return { color: "var(--text-muted)", title: "Disabled in config" };
  if (!st) {
    return opencodeRunning === false
      ? { color: "var(--amber)", title: "opencode down — Apply to (re)start the runtime" }
      : { color: "var(--text-muted)", title: "Not probed yet" };
  }
  if (!st.loaded)
    return {
      color: "var(--amber)",
      title: st.detail || "Configured but not loaded — click Apply",
    };
  if (st.reachable === true)
    return { color: "var(--green)", title: st.detail || "Connected — reachable" };
  if (st.reachable === false)
    return { color: "var(--red)", title: st.detail || "Enabled but not reachable" };
  return { color: "var(--green)", title: st.detail || "Loaded in the running agent" };
}

function CapabilitiesPanel() {
  const [tab, setTab] = useState<CapTab>("tools");
  const { data, isLoading, isError, isFetching, refetch } = useCapabilityCatalog();

  const { data: mcpStatus } = useQuery({
    queryKey: ["mcp-integrations-status"],
    queryFn: mcpIntegrationsApi.status,
    staleTime: 15_000,
    refetchOnWindowFocus: false,
  });
  const mcpStatusById = new Map<string, McpIntegrationStatusServer>(
    (mcpStatus?.servers ?? []).map((s) => [s.id.trim().toLowerCase(), s]),
  );

  const tools = data?.mcp_tools ?? [];
  const agents = data?.agents ?? [];
  const skills = data?.skills ?? [];
  const servers = data?.mcp_servers ?? [];
  const orchestrators = agents.filter((a) => a.role === "primary");
  const specialists = agents.filter((a) => a.role !== "primary");

  return (
    <Panel
      label="CAPABILITIES"
      className="lg:col-span-2"
      action={
        <Button
          variant="ghost"
          size="sm"
          onClick={() => refetch()}
          disabled={isFetching}
          aria-label="Refresh capabilities"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isFetching && "animate-spin")} />
          {isFetching ? "Refreshing" : "Refresh"}
        </Button>
      }
    >
      {isLoading ? (
        <LoadingState />
      ) : isError ? (
        <div className="p-4">
          <EmptyState title="Unavailable" message="Could not load the capability catalog." />
        </div>
      ) : (
        <div className="space-y-4 p-4">
          {servers.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="hud-label">MCP Servers</span>
              {servers.map((s) => {
                const st = mcpStatusById.get(s.name.trim().toLowerCase());
                const { color, title } = mcpLiveDot(
                  s.enabled,
                  st,
                  mcpStatus?.opencode_running ?? null,
                );
                return (
                  <span key={s.name} title={title}>
                    <Badge color={color} dot>
                      {s.name}
                    </Badge>
                  </span>
                );
              })}
            </div>
          )}

          <Tabs
            value={tab}
            onChange={(v) => setTab(v as CapTab)}
            tabs={[
              { value: "tools", label: "MCP Tools", hint: String(tools.length) },
              { value: "agents", label: "Agents", hint: String(agents.length) },
              { value: "skills", label: "Skills", hint: String(skills.length) },
            ]}
          />

          {tab === "tools" &&
            (tools.length === 0 ? (
              <EmptyState title="No tools" message="No MCP tools were detected." />
            ) : (
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {tools.map((t) => (
                  <CapCard key={t.name} title={t.name} description={t.description} mono />
                ))}
              </div>
            ))}

          {tab === "agents" &&
            (agents.length === 0 ? (
              <EmptyState title="No agents" message="No agents are configured." />
            ) : (
              <div className="space-y-4">
                <AgentGroup
                  label="Orchestrators"
                  hint="One per engagement mode (Pentest / Red Team / Bug Bounty) — this is what you actually select on the Launch page."
                  agents={orchestrators}
                />
                <AgentGroup
                  label="Specialists (auto-dispatched)"
                  hint="The orchestrator spawns these automatically based on the target's technology / focus — you never pick them directly."
                  agents={specialists}
                />
              </div>
            ))}

          {tab === "skills" &&
            (skills.length === 0 ? (
              <EmptyState title="No skills" message="No skills were detected." />
            ) : (
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {skills.map((s) => (
                  <CapCard key={s.name} title={s.title} description={s.description} footer={s.name} mono />
                ))}
              </div>
            ))}

          <p className="font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
            Read-only catalog — managed via project configuration. MCP dots show live
            reachability (green = connected · red = unreachable · amber = not loaded).
          </p>
        </div>
      )}
    </Panel>
  );
}

function AgentGroup({
  label,
  hint,
  agents,
}: {
  label: string;
  hint: string;
  agents: AgentInfo[];
}) {
  if (agents.length === 0) return null;
  return (
    <div className="space-y-2">
      <div className="flex items-baseline gap-2">
        <span className="hud-label">{label}</span>
        <span className="font-mono text-[10px] text-text-muted">{agents.length}</span>
      </div>
      <p className="text-[10px] leading-relaxed text-text-muted">{hint}</p>
      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
        {agents.map((a) => (
          <CapCard
            key={a.name}
            title={a.name}
            description={a.description}
            footer={a.model}
            mono
          />
        ))}
      </div>
    </div>
  );
}

function CapCard({
  title,
  description,
  badge,
  badgeColor,
  footer,
  mono,
}: {
  title: string;
  description?: string;
  badge?: string;
  badgeColor?: string;
  footer?: string;
  mono?: boolean;
}) {
  return (
    <div className="rounded-hud border border-border bg-surface-alt p-3">
      <div className="flex items-center justify-between gap-2">
        <p className={cn("truncate text-sm text-text-primary", mono && "font-mono")}>
          {title}
        </p>
        {badge && <Badge color={badgeColor ?? "var(--text-muted)"}>{badge}</Badge>}
      </div>
      {description && (
        <p className="mt-1 line-clamp-3 text-xs text-text-sec">{description}</p>
      )}
      {footer && (
        <p className="mt-1.5 font-mono text-[0.625rem] uppercase tracking-widest text-text-muted">
          {footer}
        </p>
      )}
    </div>
  );
}

/* ------------------------------------------------------- E5 Proxy Chain */

const PROXY_MODE_OPTIONS: { value: ProxyRoutingMode; label: string; hint: string }[] = [
  {
    value: "direct_first",
    label: "Direct-First (Failover on 429)",
    hint: "Uses native host egress first for zero latency; automatically switches to verified usable proxies when OpenCode hits HTTP 429 quota limits.",
  },
  {
    value: "proxy_chain",
    label: "Proxy Chain First",
    hint: "Routes OpenCode LLM traffic through the verified usable proxy list from turn 0, rotating across verified exits on 429 or stall.",
  },
  {
    value: "off",
    label: "Disabled (Direct Only)",
    hint: "Never routes OpenCode LLM traffic through proxies.",
  },
];

function canaryMeta(p: VerifiedProxyEntry): { label: string; color: string } {
  const status = p.canary_status ?? "unchecked";
  if (status === "ok") return { label: "CANARY OK", color: "var(--green)" };
  if (status === "degraded") return { label: "L2 OK / L3 FAIL", color: "var(--amber)" };
  if (status === "failed") return { label: "CANARY FAIL", color: "var(--red)" };
  return { label: "UNCHECKED", color: "var(--text-muted)" };
}

function ProxyChainPanel() {
  const pushNote = useNotifications((s) => s.push);
  const [canaryPoll, setCanaryPoll] = useState(false);
  const { data, isLoading, isFetching, refetch } = useQuery({
    queryKey: ["proxy-settings"],
    queryFn: proxySettingsApi.get,
    refetchInterval: (q) =>
      q.state.data?.refreshing || canaryPoll ? 2_500 : false,
    refetchOnWindowFocus: false,
  });

  const [mode, setMode] = useState<ProxyRoutingMode>("direct_first");
  const [autoPublic, setAutoPublic] = useState(true);
  const [customDraft, setCustomDraft] = useState("");
  const [sticky, setSticky] = useState(false);
  const [requireCanary, setRequireCanary] = useState(false);
  const [stickyTtlMin, setStickyTtlMin] = useState(30);
  const [dirty, setDirty] = useState(false);
  // Policy fields are only sent when the operator actually touched them. This
  // preserves tri-state env inheritance when they only change, say, the mode.
  const [policyDirty, setPolicyDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [triggering, setTriggering] = useState(false);
  const [canaryBusy, setCanaryBusy] = useState(false);

  useEffect(() => {
    if (!data || dirty) return;
    setMode(data.mode);
    setAutoPublic(data.auto_public_sources);
    setCustomDraft(data.custom_proxies ?? "");
    setSticky(Boolean(data.policy?.sticky_effective));
    setRequireCanary(Boolean(data.policy?.require_canary_effective));
    setStickyTtlMin(
      Math.max(1, Math.round((data.policy?.sticky_ttl_ms ?? 1_800_000) / 60_000)),
    );
    setPolicyDirty(false);
  }, [data, dirty]);

  // Single place for the payload so Save/Refresh never drift. Policy fields are
  // omitted unless explicitly edited, leaving env/default inheritance intact.
  async function persistDraft() {
    const payload: ProxySettingsInput = {
      mode,
      auto_public_sources: autoPublic,
      custom_proxies: customDraft,
    };
    if (policyDirty) {
      payload.sticky = sticky;
      payload.sticky_ttl_ms = Math.max(1, Math.round(stickyTtlMin)) * 60_000;
      payload.require_canary = requireCanary;
    }
    await proxySettingsApi.save(payload);
    setDirty(false);
    setPolicyDirty(false);
  }

  async function saveConfig() {
    setSaving(true);
    try {
      await persistDraft();
      await refetch();
      pushNote({
        kind: "success",
        title: "Proxy chain saved",
        message: "Policy saved. Refresh Pool verifies L1; Test Canary verifies L2/L3.",
      });
    } catch (e) {
      pushNote({
        kind: "error",
        title: "Save failed",
        message: e instanceof Error ? e.message : "Could not save proxy settings.",
      });
    } finally {
      setSaving(false);
    }
  }

  async function runRefreshWorker() {
    setTriggering(true);
    try {
      if (dirty) await persistDraft();
      await proxySettingsApi.refresh(false);
      await refetch();
      pushNote({
        kind: "info",
        title: "Proxy verification worker started",
        message: "Testing HTTP CONNECT + X.509 TLS + OpenCode Zen API reachability…",
      });
    } catch (e) {
      pushNote({
        kind: "error",
        title: "Refresh failed",
        message: e instanceof Error ? e.message : "Could not start proxy worker.",
      });
    } finally {
      setTriggering(false);
    }
  }

  async function runCanary() {
    setCanaryBusy(true);
    setCanaryPoll(true);
    try {
      if (dirty) await persistDraft();
      await proxySettingsApi.canary();
      pushNote({
        kind: "info",
        title: "Active canary requested",
        message:
          "Broker is running L2 POST+SSE (and L3 when due). Status refreshes automatically.",
      });
      window.setTimeout(() => void refetch(), 4_000);
      window.setTimeout(() => void refetch(), 15_000);
      window.setTimeout(() => {
        setCanaryPoll(false);
        void refetch();
      }, 60_000);
    } catch (e) {
      setCanaryPoll(false);
      pushNote({
        kind: "error",
        title: "Canary request failed",
        message: e instanceof Error ? e.message : "Could not request canary.",
      });
    } finally {
      setCanaryBusy(false);
    }
  }

  const refreshing = Boolean(data?.refreshing || triggering);
  const totalCand = data?.total_candidates ?? 0;
  const checked = data?.checked_progress ?? 0;
  const pct = totalCand > 0 ? Math.min(100, Math.round((checked / totalCand) * 100)) : 0;
  const modeHint = PROXY_MODE_OPTIONS.find((o) => o.value === mode)?.hint ?? "";

  return (
    <Panel
      label="LLM EGRESS PROXY CHAIN (E5)"
      className="lg:col-span-2"
      action={
        <Button
          variant="ghost"
          size="sm"
          onClick={runRefreshWorker}
          disabled={refreshing}
          aria-label="Refresh usable proxy pool"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} />
          {refreshing ? "Checking Proxies…" : "Refresh Pool"}
        </Button>
      }
    >
      {isLoading && !data ? (
        <LoadingState />
      ) : (
        <div className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Badge color={data?.direct_healthy ? "var(--green)" : "var(--amber)"} dot>
                {data?.direct_healthy
                  ? "DIRECT READY"
                  : `DIRECT COOLDOWN (${data?.direct_cooldown_remaining_s ?? 0}s)`}
              </Badge>
              <Badge
                color={(data?.healthy_proxy_count ?? 0) > 0 ? "var(--cyan)" : "var(--text-muted)"}
              >
                {data?.healthy_proxy_count ?? 0}/{data?.verified_count ?? 0} ROUTABLE PROXIES
              </Badge>
              <Badge
                color={(data?.canary_healthy_count ?? 0) > 0 ? "var(--green)" : "var(--text-muted)"}
                dot
              >
                CANARY {data?.canary_healthy_count ?? 0}/{data?.canary_checked_count ?? 0} PASS
              </Badge>
              {(data?.account_cooldown_remaining_s ?? 0) > 0 && (
                <Badge color="var(--red)" dot>
                  ACCOUNT COOLDOWN {data?.account_cooldown_remaining_s}s
                </Badge>
              )}
              <Badge color="var(--text-muted)">
                SCHEMA {data?.schema ?? "v?"}
              </Badge>
              <span className="font-mono text-[10px] uppercase tracking-widest text-text-muted">
                Scoped to opencode only · Toolbox isolated
              </span>
            </div>
            <span className="font-mono text-[10px] uppercase tracking-widest text-text-muted">
              {data?.last_checked_at
                ? `Last checked ${formatRelative(data.last_checked_at)}`
                : "Not checked yet — click Refresh Pool"}
              {data?.canary_last_cycle_at
                ? ` · canary ${formatRelative(data.canary_last_cycle_at)}`
                : " · canary never"}
              {isFetching && !refreshing ? " · syncing" : ""}
            </span>
          </div>

          {refreshing && (
            <div className="space-y-1.5 rounded border border-cyan/30 bg-cyan/5 p-3">
              <div className="flex items-center justify-between font-mono text-xs text-cyan">
                <span className="inline-flex items-center gap-1.5">
                  <Activity className="h-3.5 w-3.5 animate-pulse" />
                  Worker verifying HTTP CONNECT + X.509 TLS + Zen API…
                </span>
                <span>
                  {checked}/{totalCand || "…"} ({pct}%)
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded bg-border">
                <div
                  className="h-full bg-cyan transition-all"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px] uppercase tracking-widest text-text-muted">
            <span>
              canary last{" "}
              {data?.canary_last_cycle_at
                ? formatRelative(data.canary_last_cycle_at)
                : "never"}{" "}
              ({data?.canary_last_trigger ?? "—"})
            </span>
            <span>canary age {data?.canary_age_s ?? "—"}s</span>
            <span>runtime {data?.runtime_state_age_s ?? "—"}s</span>
            <span>
              sticky {data?.policy?.sticky_effective ? "on" : "off"} (
              {data?.policy?.sticky_source ?? "default"})
            </span>
            <span>
              require canary{" "}
              {data?.policy?.require_canary_effective ? "on" : "off"}
            </span>
          </div>

          {data &&
            (data.verified_count ?? 0) > 0 &&
            (data.canary_healthy_count ?? 0) === 0 && (
              <p className="rounded border border-amber/30 bg-amber/5 p-2 text-xs text-amber">
                No verified exit has passed the L2 canary yet. In strict mode,
                routing falls back to DIRECT. Add a dedicated proxy and run Test
                Canary.
              </p>
            )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="space-y-3">
              <div>
                <label htmlFor="proxy-mode" className="hud-label mb-1.5 block">
                  Egress Routing Mode
                </label>
                <select
                  id="proxy-mode"
                  value={mode}
                  onChange={(e) => {
                    setMode(e.target.value as ProxyRoutingMode);
                    setDirty(true);
                  }}
                  className="h-10 w-full rounded-lg border border-border bg-bg px-3 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none"
                >
                  {PROXY_MODE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <p className="mt-1.5 text-xs text-text-muted">{modeHint}</p>
              </div>

              <Switch
                id="proxy-auto-public"
                checked={autoPublic}
                onChange={(val) => {
                  setAutoPublic(val);
                  setDirty(true);
                }}
                label="Include public HTTP CONNECT feeds"
                description="Harvest and strictly TLS-verify public HTTP CONNECT candidates on Refresh (MITM & Cloudflare-blocked exits rejected)."
              />

              <Switch
                id="proxy-sticky"
                checked={sticky}
                onChange={(val) => {
                  setSticky(val);
                  setDirty(true);
                  setPolicyDirty(true);
                }}
                label="Sticky per campaign"
                description="Keep one verified exit for a campaign. Off = rotate per request. Saving the form writes an explicit file policy that overrides env."
              />

              <Switch
                id="proxy-require-canary"
                checked={requireCanary}
                onChange={(val) => {
                  setRequireCanary(val);
                  setDirty(true);
                  setPolicyDirty(true);
                }}
                label="Require active canary (strict)"
                description="Only exits that passed the L2 POST+SSE canary are eligible. Off keeps newly added proxies eligible until their first canary."
              />

              <div>
                <label htmlFor="proxy-sticky-ttl" className="hud-label mb-1.5 block">
                  Sticky TTL (minutes)
                </label>
                <input
                  id="proxy-sticky-ttl"
                  type="number"
                  min={1}
                  max={1440}
                  value={stickyTtlMin}
                  onChange={(e) => {
                    const next = Number(e.target.value);
                    setStickyTtlMin(
                      Number.isFinite(next) && next > 0 ? next : 1,
                    );
                    setDirty(true);
                    setPolicyDirty(true);
                  }}
                  className="h-10 w-full rounded-lg border border-border bg-bg px-3 font-mono text-xs text-text-primary focus:border-cyan focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="proxy-custom-list" className="hud-label mb-1.5 block">
                Custom Proxy List (optional, one per line)
              </label>
              <textarea
                id="proxy-custom-list"
                rows={4}
                value={customDraft}
                onChange={(e) => {
                  setCustomDraft(e.target.value);
                  setDirty(true);
                }}
                placeholder={"http://203.0.113.10:8080\n198.51.100.24:3128\nsocks5h://127.0.0.1:1080"}
                spellCheck={false}
                className="w-full rounded-lg border border-border bg-bg p-2.5 font-mono text-xs text-text-primary placeholder:text-text-muted focus:border-cyan focus:outline-none"
              />
              <p className="mt-1 text-[11px] text-text-muted">
                Custom proxies are prioritized ahead of public pool exits once verified.
              </p>
              <p className="mt-2 text-[11px] text-text-muted">
                Policy:{" "}
                <span className="font-mono">HTTP CONNECT only</span> · provider
                matrix: <span className="font-mono">opencode/* → broker</span>,{" "}
                <span className="font-mono">* → direct</span>.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              size="sm"
              onClick={saveConfig}
              disabled={saving || !dirty}
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? "Saving…" : "Save Config"}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={runRefreshWorker}
              disabled={refreshing}
            >
              <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} />
              {refreshing ? "Worker Running…" : "Save & Check Usable Proxies"}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={runCanary}
              disabled={canaryBusy || canaryPoll}
            >
              <Activity
                className={cn(
                  "h-3.5 w-3.5",
                  (canaryBusy || canaryPoll) && "animate-pulse",
                )}
              />
              {canaryBusy || canaryPoll ? "Canary Running…" : "Test Canary"}
            </Button>
          </div>

          <p className="text-[11px] text-text-muted">
            Test flow: <span className="font-mono">Refresh Pool</span> (L1) →{" "}
            <span className="font-mono">Test Canary</span> (L2/L3) → launch a campaign.
            Strict mode only uses L2-proven exits.
          </p>

          {data?.last_error && (
            <p className="font-mono text-xs text-red">Worker error: {data.last_error}</p>
          )}

          <div className="hud-divider" />

          <div className="space-y-2">
            <span className="hud-label">
              Verified Proxy Pool ({data?.proxies.length ?? 0})
            </span>
            {!data?.proxies.length ? (
              <p className="text-xs text-text-muted">
                No verified usable proxies cached yet. Click{" "}
                <span className="font-mono text-text-primary">Refresh Pool</span> to run
                the L1 verification worker, then{" "}
                <span className="font-mono text-text-primary">Test Canary</span> for
                L2/L3.
              </p>
            ) : (
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {data.proxies.map((p) => {
                  const cm = canaryMeta(p);
                  return (
                    <div
                      key={`${p.id}-${p.url}`}
                      className="flex items-start justify-between gap-2 rounded border border-border bg-surface-alt px-3 py-2"
                    >
                      <div className="min-w-0 space-y-1">
                        <p className="truncate font-mono text-xs text-text-primary">
                          {p.url}
                        </p>
                        <p className="font-mono text-[10px] uppercase tracking-widest text-text-muted">
                          {p.source} ·{" "}
                          {p.rtt_ms > 0 ? `${p.rtt_ms} ms` : "operator"}
                          {p.exit_ip ? ` · exit ${p.exit_ip}` : ""}
                          {typeof p.canary_ttfb_ms === "number"
                            ? ` · ttfb ${p.canary_ttfb_ms} ms`
                            : ""}
                          {typeof p.canary_score === "number"
                            ? ` · score ${p.canary_score}`
                            : ""}
                        </p>
                        <div className="flex flex-wrap items-center gap-1">
                          <Badge color={cm.color} dot>
                            {cm.label}
                          </Badge>
                          {p.canary_quarantined && (
                            <Badge color="var(--red)">
                              QUARANTINE {p.canary_quarantine_remaining_s ?? 0}s
                            </Badge>
                          )}
                          {p.ip_verified === false && (
                            <Badge color="var(--amber)">IP UNVERIFIED</Badge>
                          )}
                        </div>
                      </div>
                      <Badge
                        className="shrink-0"
                        color={p.healthy ? "var(--green)" : "var(--amber)"}
                        dot
                      >
                        {p.healthy
                          ? "ROUTABLE"
                          : `COOLDOWN ${p.cooldown_remaining_s}s`}
                      </Badge>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </Panel>
  );
}

/* -------------------------------------------------------------------- About */

function About() {
  return (
    <Panel label="ABOUT" className="lg:col-span-2">
      <div className="space-y-1 p-4 text-sm text-text-sec">
        <p className="font-display text-lg uppercase tracking-widest text-text-primary">
          BATITONG
        </p>
        <p>Proof-Gated Reliability Scaffold (PGRS) autonomous offensive-security console.</p>
        <p className="font-mono text-xs text-text-muted">
          Web Console v1.0.0 · OpenCode v1.18.35
        </p>
      </div>
    </Panel>
  );
}