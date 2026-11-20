import { api, qs } from "./client";
import type { FindingsSummary, Paged, Vulnerability } from "@/types";

export interface FindingFilter {
  campaign_id?: string;
  severity?: string;
  status?: string;
  category?: string;
  agent?: string;
  limit?: number;
  offset?: number;
  [key: string]: string | number | undefined;
}

export const findingsApi = {
  list: (filter: FindingFilter = {}) =>
    api.get<Paged<Vulnerability>>(`/findings${qs(filter)}`),

  summary: (campaignId?: string) =>
    api.get<FindingsSummary>(`/findings/summary${qs({ campaign_id: campaignId })}`),

  get: (id: string) => api.get<Vulnerability>(`/findings/${id}`),
};
