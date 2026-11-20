import { useQuery } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import { reportsApi } from "@/api/reports";
import { campaignsApi } from "@/api/campaigns";
import { LoadingState, ErrorState } from "@/components/ui/States";
import { BackLink } from "@/components/ui/BackLink";
import { ReportViewer } from "@/components/reports/ReportViewer";

export function ReportViewPage() {
  const { filename = "" } = useParams();

  const { data, isLoading, isError } = useQuery({
    queryKey: ["report", filename],
    queryFn: () => reportsApi.get(filename),
    enabled: !!filename,
  });

  // Resolve the owning campaign so the markdown viewer can offer the
  // professional PDF export (single, unified flow: .md → Professional PDF).
  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: () => campaignsApi.list(),
  });
  const campaignId = campaignsQuery.data?.find(
    (c) => !!c.report_path && c.report_path.split("/").pop() === filename,
  )?.id;

  return (
    <div>
      <BackLink to="/reports" label="Reports" className="print-hidden" />

      {isLoading ? (
        <LoadingState label="LOADING REPORT" />
      ) : isError || !data ? (
        <ErrorState message="Report not found or unreadable." />
      ) : (
        <ReportViewer
          filename={data.filename}
          content={data.content}
          createdAt={data.created_at}
          campaignId={campaignId}
        />
      )}
    </div>
  );
}
