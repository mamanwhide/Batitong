import { API_BASE } from "./client";
import { getApiBase } from "@/store/settings";
import { getAuthToken } from "@/store/auth";
import type { Campaign, InfraNode, Vulnerability } from "@/types";

export type CampaignStreamEvent =
  | { type: "connected"; campaignId: string }
  | { type: "finding"; finding: Vulnerability }
  | { type: "infra_node"; node: InfraNode }
  | { type: "status_update"; campaign: Campaign }
  | { type: "done"; status: string };

/**
 * Subscribe to a campaign's live SSE stream.
 * Returns an unsubscribe function that closes the connection.
 */
export function subscribeCampaignStream(
  campaignId: string,
  onEvent: (event: CampaignStreamEvent) => void,
  onError?: (err: Event) => void,
): () => void {
  const base = getApiBase() || API_BASE;
  const token = getAuthToken();
  const qs = token ? `?token=${encodeURIComponent(token)}` : "";
  const source = new EventSource(`${base}/campaigns/${encodeURIComponent(campaignId)}/stream${qs}`);

  source.addEventListener("connected", () => {
    onEvent({ type: "connected", campaignId });
  });

  source.addEventListener("finding", (e) => {
    onEvent({ type: "finding", finding: JSON.parse((e as MessageEvent).data) });
  });

  source.addEventListener("infra_node", (e) => {
    onEvent({ type: "infra_node", node: JSON.parse((e as MessageEvent).data) });
  });

  source.addEventListener("status_update", (e) => {
    onEvent({
      type: "status_update",
      campaign: JSON.parse((e as MessageEvent).data),
    });
  });

  source.addEventListener("done", (e) => {
    onEvent({ type: "done", status: JSON.parse((e as MessageEvent).data).status });
    source.close();
  });

  source.onerror = (err) => {
    onError?.(err);
  };

  return () => source.close();
}
