import { useNotifications } from "@/store/notifications";

/**
 * Screen-reader announcer. Mirrors the newest notification into a polite
 * aria-live region so findings raised while on any page are announced.
 */
export function LiveAnnouncer() {
  const latest = useNotifications((s) => s.items[0]);

  return (
    <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
      {latest ? `${latest.title}${latest.message ? `. ${latest.message}` : ""}` : ""}
    </div>
  );
}
