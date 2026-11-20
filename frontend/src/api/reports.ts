import { api } from "./client";
import type { ReportContent, ReportSummary } from "@/types";

export const reportsApi = {
  list: () => api.get<ReportSummary[]>("/reports"),
  get: (filename: string) =>
    api.get<ReportContent>(`/reports/${encodeURIComponent(filename)}`),
};
