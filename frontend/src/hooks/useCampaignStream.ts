import { useEffect, useRef, useState } from "react";
import {
  subscribeCampaignStream,
  type CampaignStreamEvent,
} from "@/api/sse";

export type StreamConnection = "connecting" | "open" | "closed" | "error";

/**
 * Subscribe to a campaign's live SSE stream and surface a connection state.
 * The caller provides an event handler; the hook owns the lifecycle.
 */
export function useCampaignStream(
  campaignId: string | undefined,
  onEvent: (event: CampaignStreamEvent) => void,
  enabled = true,
): StreamConnection {
  const [connection, setConnection] = useState<StreamConnection>("closed");
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!campaignId || !enabled) {
      setConnection("closed");
      return;
    }

    setConnection("connecting");
    const unsubscribe = subscribeCampaignStream(
      campaignId,
      (event) => {
        if (event.type === "connected") setConnection("open");
        if (event.type === "done") setConnection("closed");
        handlerRef.current(event);
      },
      () => setConnection("error"),
    );

    return () => {
      unsubscribe();
      setConnection("closed");
    };
  }, [campaignId, enabled]);

  return connection;
}
