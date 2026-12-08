import { api } from "./client";
import type { HealthStatus, Project, Target, KnowledgeGraphData, ModelRoutingData } from "@/types";

export const systemApi = {
  health: () => api.get<HealthStatus>("/health"),
  projects: () => api.get<Project[]>("/projects"),
  targets: () => api.get<Target[]>("/targets"),
};

export const knowledgeGraphApi = {
  get: () => api.get<KnowledgeGraphData>("/knowledge-graph"),
};

export const modelRoutingApi = {
  get: () => api.get<ModelRoutingData>("/model-routing"),
};

export interface ModelList {
  models: string[];
  default: string;
}

export const modelsApi = {
  list: () => api.get<ModelList>("/models"),
};

/** One learned/high-yield focus surfaced to the operator (self-improvement loop). */
export interface FocusIntelRec {
  token: string;
  occurrences: number;
  kind: "attack" | "tech";
  skill: string | null;
}

/** Operator-facing projection of what the platform has LEARNED, for the Launch form:
 * per-token yield (validated-lesson occurrences) to badge chips, plus recommended
 * learned focuses and the skills field-matured from past runs. */
export interface FocusIntel {
  mode: string;
  surface: string;
  yield: Record<string, number>;
  recommended: FocusIntelRec[];
  matured_skills: string[];
  generated_at: string;
}

export const focusIntelApi = {
  get: (mode: string, surface: string) =>
    api.get<FocusIntel>(
      `/focus-intel?mode=${encodeURIComponent(mode)}&surface=${encodeURIComponent(surface)}`,
    ),
};

/** A launch chip a skill SELF-REGISTERS via its SKILL.md frontmatter. */
export interface CapabilityChip {
  axis: "tech" | "attack";
  label: string;
  value: string;
  modes: string[];
  surfaces: string[];
  skill: string;
}

export interface CapabilityRegistry {
  chips: CapabilityChip[];
  aliases: Record<string, string>;
  count: number;
}

export const capabilityRegistryApi = {
  get: async () => {
    const registry = await api.get<CapabilityRegistry>("/capabilities");
    if (!registry || !Array.isArray(registry.chips) || registry.chips.some(
      (chip) => !chip || !["tech", "attack"].includes(chip.axis)
        || typeof chip.value !== "string" || typeof chip.label !== "string"
        || !Array.isArray(chip.modes) || !Array.isArray(chip.surfaces)
        || !chip.modes.every((mode) => typeof mode === "string")
        || !chip.surfaces.every((surface) => typeof surface === "string"),
    )) {
      throw new Error("Dynamic focus registry unavailable in the capabilities response.");
    }
    return registry;
  },
};

export interface ModelProviderInfo {
  id: string;
  name: string;
  baseURL: string;
  models: string[];
  hasApiKey: boolean;
}

export interface ModelProviderInput {
  id: string;
  name?: string;
  baseURL: string;
  apiKey?: string;
  models: string[];
}

export const modelProvidersApi = {
  list: () => api.get<{ providers: ModelProviderInfo[] }>("/model-providers"),
  upsert: (p: ModelProviderInput) =>
    api.post<{ status: string; provider: ModelProviderInfo }>("/model-providers", p),
  remove: (id: string) =>
    api.delete<{ status: string; id: string }>(`/model-providers/${encodeURIComponent(id)}`),
};

export interface LaunchRequest {
  target: string;
  flags?: Record<string, string>;
}

export interface LaunchResponse {
  status: string;
  launch_id: string;
  pid: number;
  prompt: string;
  message: string;
}

export const launchApi = {
  launch: (req: LaunchRequest) =>
    api.post<LaunchResponse>("/launch", req),
};

export interface PromptResponse {
  status: string;
  launch_id: string;
  pid: number;
  prompt: string;
  message: string;
}

export const promptApi = {
  run: (prompt: string, model?: string) =>
    api.post<PromptResponse>("/prompt", { prompt, model: model || undefined }),
};

export interface McpServer {
  name: string;
  type: string;
  command: string;
  enabled: boolean;
}

export interface McpTool {
  name: string;
  description: string;
}

export interface AgentInfo {
  name: string;
  model: string;
  role: string;
  mcp: string[];
  description: string;
  file: string;
}

export interface SkillInfo {
  name: string;
  title: string;
  description: string;
}

export interface Capabilities {
  mcp_servers: McpServer[];
  mcp_tools: McpTool[];
  agents: AgentInfo[];
  skills: SkillInfo[];
}

export const capabilitiesApi = {
  get: async () => {
    const catalog = await api.get<Capabilities>("/settings/capabilities");
    // A missing/malformed inventory is unknown, not a successful empty inventory.
    if (!catalog || !Array.isArray(catalog.skills) || catalog.skills.some(
      (skill) => !skill || typeof skill.name !== "string" || typeof skill.description !== "string",
    )) {
      throw new Error("Skill inventory unavailable in the capabilities response.");
    }
    return catalog;
  },
};

export interface ToolboxCategory {
  installed: string[];
  missing: string[];
  enable: string;
  ready: boolean;
  external: boolean;
}

export interface ToolboxReadiness {
  reachable: boolean;
  summary: string;
  installed_count: number;
  total_count: number;
  categories: Record<string, ToolboxCategory>;
}

export const toolboxApi = {
  readiness: () => api.get<ToolboxReadiness>("/toolbox/readiness"),
};

export interface McpIntegrationServer {
  id: string;
  label: string;
  transport: "remote" | "local";
  url: string;
  command: string;
  enabled: boolean;
  scope: string;
  notes: string;
}

export interface McpIntegrations {
  servers: McpIntegrationServer[];
}

export interface McpIntegrationStatusServer {
  id: string;
  label: string;
  transport: "remote" | "local";
  enabled: boolean;
  url: string;
  command: string;
  loaded: boolean;
  reachable: boolean | null;
  detail: string;
}

export interface McpIntegrationStatus {
  opencode_running: boolean;
  servers: McpIntegrationStatusServer[];
}

export const mcpIntegrationsApi = {
  get: () => api.get<McpIntegrations>("/settings/mcp-integrations"),
  save: (body: McpIntegrations) =>
    api.post<{ status: string; integrations: McpIntegrations; note: string }>(
      "/settings/mcp-integrations",
      body,
    ),
  apply: () =>
    api.post<{ status: string; message: string }>(
      "/settings/mcp-integrations/apply",
    ),
  status: () =>
    api.get<McpIntegrationStatus>("/settings/mcp-integrations/status"),
};

export type ProxyRoutingMode = "direct_first" | "proxy_chain" | "off";

export type CanaryStatus = "unchecked" | "ok" | "degraded" | "failed";

export interface VerifiedProxyEntry {
  id: number;
  url: string;
  rtt_ms: number;
  source: string;
  healthy: boolean;
  cooldown_remaining_s: number;
  runtime_cooldown_remaining_s?: number;
  failures: number;
  verified_at: string | null;
  exit_ip?: string | null;
  ip_verified?: boolean;
  canary_ok?: boolean | null;
  canary_l3_ok?: boolean | null;
  canary_status?: CanaryStatus;
  canary_ttfb_ms?: number | null;
  canary_score?: number | null;
  canary_checked_at?: string | null;
  canary_quarantined?: boolean;
  canary_quarantine_remaining_s?: number;
}

export interface ProxyPolicy {
  sticky: boolean | null;
  sticky_effective: boolean;
  sticky_source: string;
  sticky_ttl_ms: number;
  sticky_ttl_source: string;
  require_canary: boolean | null;
  require_canary_effective: boolean;
  require_canary_source: string;
  allowed_schemes: string[];
  provider_matrix: Record<string, string>;
}

export interface ProxyPoolSnapshot {
  mode: ProxyRoutingMode;
  version?: number;
  schema?: string;
  policy?: ProxyPolicy;
  strategy: string;
  auto_public_sources: boolean;
  custom_proxies: string;
  custom_count: number;
  direct_healthy: boolean;
  direct_cooldown_remaining_s: number;
  runtime_state_age_s?: number | null;
  account_cooldown_remaining_s?: number;
  canary_age_s?: number | null;
  canary_last_cycle_at?: string | null;
  canary_last_trigger?: string | null;
  canary_checked_count?: number;
  canary_healthy_count?: number;
  refreshing: boolean;
  checked_progress: number;
  total_candidates: number;
  verified_count: number;
  healthy_proxy_count: number;
  last_checked_at: string | null;
  last_refresh_age_s: number | null;
  last_error: string;
  proxies: VerifiedProxyEntry[];
}

export interface ProxySettingsInput {
  mode?: ProxyRoutingMode;
  auto_public_sources?: boolean;
  custom_proxies?: string;
  sticky?: boolean;
  sticky_ttl_ms?: number;
  require_canary?: boolean;
}

export const proxySettingsApi = {
  get: () => api.get<ProxyPoolSnapshot>("/settings/proxies"),
  save: (body: ProxySettingsInput) =>
    api.post<ProxyPoolSnapshot>("/settings/proxies", body),
  refresh: (wait = false) =>
    api.post<ProxyPoolSnapshot>(`/settings/proxies/refresh${wait ? "?wait=true" : ""}`),
  canary: () =>
    api.post<{ requested: boolean }>("/settings/proxies/canary"),
};
