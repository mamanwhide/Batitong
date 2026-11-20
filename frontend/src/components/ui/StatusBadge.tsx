import { Badge } from "./Badge";
import { campaignStatusMeta, findingStatusMeta } from "@/lib/status";

interface StatusBadgeProps {
  status: string;
  kind: "finding" | "campaign";
  dot?: boolean;
}

/**
 * Color-coded pill for finding or campaign status.
 * Conveys state by color AND text label (never color alone).
 */
export function StatusBadge({ status, kind, dot }: StatusBadgeProps) {
  const meta =
    kind === "campaign" ? campaignStatusMeta(status) : findingStatusMeta(status);
  return (
    <Badge color={meta.color} dot={dot}>
      {meta.label}
    </Badge>
  );
}
