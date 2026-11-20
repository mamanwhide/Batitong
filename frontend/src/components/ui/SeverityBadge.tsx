import type { Severity } from "@/types";
import { SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/severity";
import { Badge } from "./Badge";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge color={SEVERITY_COLOR[severity]} dot>
      {SEVERITY_LABEL[severity]}
    </Badge>
  );
}
