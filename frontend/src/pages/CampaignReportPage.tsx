import { useQuery } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { Printer } from "lucide-react";
import { campaignsApi } from "@/api/campaigns";
import { ProfessionalReport } from "@/components/reports/ProfessionalReport";
import { LoadingState, ErrorState } from "@/components/ui/States";
import { BackLink } from "@/components/ui/BackLink";
import { Button } from "@/components/ui/Button";

/**
 * Print-ready professional penetration-test report for a single campaign.
 *
 * Builds the HTB-style deliverable from structured data (campaign meta +
 * findings + infrastructure) and offers "Export PDF" which triggers the
 * browser print dialog. Only the `.btng-report` region prints (see index.css).
 */
export function CampaignReportPage() {
  const { id = "" } = useParams();

  const campaignQuery = useQuery({
    queryKey: ["campaign", id],
    queryFn: () => campaignsApi.get(id),
    enabled: !!id,
  });

  const vulnsQuery = useQuery({
    queryKey: ["campaign", id, "vulnerabilities", "report"],
    queryFn: () => campaignsApi.vulnerabilities(id, { limit: 500 }),
    enabled: !!id,
  });

  const infraQuery = useQuery({
    queryKey: ["campaign", id, "infrastructure"],
    queryFn: () => campaignsApi.infrastructure(id),
    enabled: !!id,
  });

  const loading =
    campaignQuery.isLoading || vulnsQuery.isLoading || infraQuery.isLoading;

  return (
    <div>
      <div className="btng-print-hidden mb-4 flex items-center justify-between">
        <BackLink to={`/campaigns/${id}`} label="Campaign" />
        <Button
          variant="primary"
          size="sm"
          onClick={() => window.print()}
          disabled={loading || campaignQuery.isError}
        >
          <Printer className="h-4 w-4" />
          Export PDF
        </Button>
      </div>

      {loading ? (
        <LoadingState label="BUILDING REPORT" />
      ) : campaignQuery.isError || !campaignQuery.data ? (
        <ErrorState message="Campaign not found or unreadable." />
      ) : (
        <div className="btng-report-stage">
          <ProfessionalReport
            campaign={campaignQuery.data}
            findings={vulnsQuery.data?.items ?? []}
            infra={infraQuery.data ?? []}
          />
        </div>
      )}
    </div>
  );
}
