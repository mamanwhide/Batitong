import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { findingsApi } from "@/api/findings";
import { useNotifications, type NotificationKind } from "@/store/notifications";
import { useSettings } from "@/store/settings";
import { normalizeSeverity, SEVERITY_LABEL } from "@/lib/severity";
import type { Severity, Vulnerability } from "@/types";

const KIND_BY_SEVERITY: Record<Severity, NotificationKind> = {
  critical: "error",
  high: "warning",
  medium: "info",
  low: "info",
  info: "info",
};

/**
 * Polls the global findings feed and raises a notification whenever a new
 * finding appears — so operators see fresh discoveries while on any page.
 * The first poll seeds the "seen" set silently (no notification storm on load).
 */
export function useFindingsNotifier(): void {
  const notifyFindings = useSettings((s) => s.notifyFindings);
  const pollIntervalMs = useSettings((s) => s.pollIntervalMs);
  const push = useNotifications((s) => s.push);

  const seen = useRef<Set<string> | null>(null);

  const { data } = useQuery({
    queryKey: ["findings", "notifier"],
    queryFn: () => findingsApi.list({ limit: 30 }),
    refetchInterval: notifyFindings ? pollIntervalMs : false,
    enabled: notifyFindings,
  });

  useEffect(() => {
    if (!notifyFindings || !data) return;
    const items = data.items;

    // First successful load → seed silently.
    if (seen.current === null) {
      seen.current = new Set(items.map((f) => f.id));
      return;
    }

    const fresh: Vulnerability[] = items.filter((f) => !seen.current!.has(f.id));
    for (const f of fresh) seen.current.add(f.id);

    // Newest-first; announce in chronological order (oldest of the batch first).
    for (const f of fresh.reverse()) {
      const sev = normalizeSeverity(f.severity);
      push({
        kind: KIND_BY_SEVERITY[sev],
        title: `${SEVERITY_LABEL[sev]} — ${f.title}`,
        message: f.endpoint || f.category || undefined,
      });
    }
  }, [data, notifyFindings, push]);

  // Reset the seed when the watcher is turned off so re-enabling re-seeds.
  useEffect(() => {
    if (!notifyFindings) seen.current = null;
  }, [notifyFindings]);
}
