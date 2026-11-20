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

  remove: (id: string) => api.delete<DeleteResponse>(`/campaigns/${id}`),
};
