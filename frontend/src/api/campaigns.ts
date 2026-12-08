import { api, qs } from "./client";
import type {
  AccessItem,
  Campaign,
  CampaignLoot,
  EvidenceArtifact,
  ExecutedCommand,
  InfraNode,
  Paged,
  Vulnerability,
} from "@/types";

export interface VulnFilter {
  severity?: string;
  status?: string;
  category?: string;
  agent?: string;
  limit?: number;
  offset?: number;
  [key: string]: string | number | undefined;
}

export interface ContinueResponse {
  status: string;
  launch_id: string;
  pid: number;
  prompt: string;
  campaign_id: string;
  message: string;
}

export interface DeleteResponse {
  status: string;
  campaign_id: string;
  removed: Record<string, boolean>;
}

/** Durable retest job (docs/campaign-runtime.md). */
export interface RuntimeJob {
  id: string;
  campaign_id: string;
  target: string;
  mode: string;
  prompt: string;
  model: string;
  reason: string;
  status: "pending" | "running" | "done" | "failed" | "cancelled";
  created_at: string;
  next_run_at?: string;
  interval_seconds: number;
  max_runs: number;
  runs: number;
  attempts: number;
  last_launch_id: string;
  last_run_at: string;
  last_error: string;
  last_admission: string;
  deduplicated?: boolean;
}

export interface ScheduleRetestRequest {
  delay_seconds?: number;
  interval_seconds?: number;
  max_runs?: number;
  reason?: string;
}

export interface RuntimeAdmission {
  ready: boolean;
  reason: string;
  retry_after_s: number;
}

export interface ScheduleRetestResponse {
  status: string;
  campaign_id: string;
  target: string;
  engagement_mode: string;
  focus_restored: number;
  model: string;
  job: RuntimeJob;
  admission: RuntimeAdmission;
}

export interface CampaignSchedule {
  campaign_id: string;
  jobs: RuntimeJob[];
}

/** Phase 2A blackboard (facts / intents / hints). */
export interface BlackboardFact {
  id: string;
  kind: string;
  key: string;
  value: Record<string, unknown>;
  source: string;
  confidence: "suspected" | "confirmed";
  created_at: string;
  updated_at: string;
  projected?: boolean;
}

export interface BlackboardLease {
  owner: string;
  generation: number;
  expires_at: string;
}

export interface BlackboardIntent {
  id: string;
  title: string;
  objective: string;
  plane: string;
  specialist: string;
  priority: number;
  status: "proposed" | "claimed" | "running" | "done" | "blocked" | "abandoned";
  depends_on: string[];
  evidence_gap: string;
  lease: BlackboardLease;
  created_at: string;
  updated_at: string;
  finished_at: string;
  outcome: string;
  result_fact_id: string;
}

export interface BlackboardHint {
  id: string;
  text: string;
  source: string;
  created_at: string;
}

export interface BlackboardSnapshot {
  campaign_id: string;
  version: number;
  updated_at: string;
  counts: {
    facts: number;
    facts_explicit: number;
    facts_projected: number;
    facts_by_kind: Record<string, number>;
    intents: number;
    intents_by_status: Record<string, number>;
    open_intents: number;
    hints: number;
    expired_leases: number;
  };
  open_intents: BlackboardIntent[];
  intents: BlackboardIntent[];
  facts: BlackboardFact[];
  hints: BlackboardHint[];
  lease_warnings: Array<{ intent_id: string; owner: string; expired_at: string }>;
  dispatch_audit: {
    allowed: number;
    denied: number;
    events: Array<{
      ts: string;
      decision: string;
      reason: string;
      subagent: string;
      intent: string;
      owner: string;
      generation: number;
    }>;
  };
  next_actions: Array<{
    intent_id: string;
    title: string;
    priority: number;
    specialist: string;
    status: string;
  }>;
}

/** Result of pulling an in-container file (or a remote target file) into the store. */
export interface RetrievedArtifact {
  status: string;
  filename: string;
  url: string;
  content_type: string;
  is_image: boolean;
  bytes: number;
  source_path?: string;
  source_url?: string;
}

export const campaignsApi = {
  list: () => api.get<Campaign[]>("/campaigns"),

  get: (id: string) => api.get<Campaign>(`/campaigns/${id}`),

  vulnerabilities: (id: string, filter: VulnFilter = {}) =>
    api.get<Paged<Vulnerability>>(
      `/campaigns/${id}/vulnerabilities${qs(filter)}`,
    ),

  infrastructure: (id: string) =>
    api.get<InfraNode[]>(`/campaigns/${id}/infrastructure`),

  artifacts: (id: string) =>
    api.get<EvidenceArtifact[]>(`/campaigns/${id}/artifacts`),

  loot: (id: string) => api.get<CampaignLoot>(`/campaigns/${id}/loot`),

  /** Pull a file an agent extracted inside the toolbox container — or a remotely
   *  exposed file discovered on the target (via its finding) — into the store. */
  retrieveArtifact: (id: string, path: string, findingId?: string) =>
    api.post<RetrievedArtifact>(`/campaigns/${id}/artifacts/retrieve`, {
      path,
      finding_id: findingId || undefined,
    }),

  access: (id: string) => api.get<AccessItem[]>(`/campaigns/${id}/access`),

  commands: (id: string) =>
    api.get<ExecutedCommand[]>(`/campaigns/${id}/commands`),

  stop: (id: string) => api.post<Campaign>(`/campaigns/${id}/stop`),

  resume: (id: string) =>
    api.post<ContinueResponse>(`/campaigns/${id}/continue`),

  /** Durable retest scheduling (Phase 1 campaign runtime). */
  scheduleRetest: (id: string, req: ScheduleRetestRequest = {}) =>
    api.post<ScheduleRetestResponse>(`/campaigns/${id}/schedule`, req),

  schedule: (id: string) =>
    api.get<CampaignSchedule>(`/campaigns/${id}/schedule`),

  blackboard: (id: string) =>
    api.get<BlackboardSnapshot>(`/campaigns/${id}/blackboard`),

  cancelRuntimeJob: (jobId: string) =>
    api.delete<{ status: string; job: RuntimeJob }>(`/runtime/jobs/${jobId}`),

  remove: (id: string) => api.delete<DeleteResponse>(`/campaigns/${id}`),
};
