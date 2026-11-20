import type { CampaignStatus, FindingStatus } from "@/types";

/** Finding status → HUD color + label. */
export const FINDING_STATUS_META: Record<
  FindingStatus,
  { color: string; label: string }
> = {
  cleaned_up: { color: "var(--red)", label: "CLEANED UP" },
  post_exploited: { color: "var(--red)", label: "POST-EXPLOITED" },
  exploited: { color: "var(--red)", label: "EXPLOITED" },
  confirmed: { color: "var(--amber)", label: "CONFIRMED" },
  suspected: { color: "var(--text-muted)", label: "SUSPECTED" },
  unconfirmed: { color: "var(--text-muted)", label: "UNCONFIRMED" },
};

/** Campaign status → HUD color + label. */
export const CAMPAIGN_STATUS_META: Record<
  CampaignStatus,
  { color: string; label: string }
> = {
  live: { color: "var(--green)", label: "LIVE" },
  completed: { color: "var(--text-muted)", label: "COMPLETED" },
  partial: { color: "var(--amber)", label: "PARTIAL" },
  stopped: { color: "var(--text-muted)", label: "STOPPED" },
  failed: { color: "var(--red)", label: "FAILED" },
};

export const FINDING_STATUSES: FindingStatus[] = [
  "post_exploited",
  "exploited",
  "confirmed",
  "suspected",
  "cleaned_up",
];

export const CAMPAIGN_STATUSES: CampaignStatus[] = [
  "live",
  "completed",
  "partial",
  "stopped",
  "failed",
];

export function findingStatusMeta(status: string) {
  return (
    FINDING_STATUS_META[status as FindingStatus] ?? {
      color: "var(--text-muted)",
      label: (status || "unknown").toUpperCase(),
    }
  );
}

export function campaignStatusMeta(status: string) {
  return (
    CAMPAIGN_STATUS_META[status as CampaignStatus] ?? {
      color: "var(--text-muted)",
      label: (status || "unknown").toUpperCase(),
    }
  );
}
