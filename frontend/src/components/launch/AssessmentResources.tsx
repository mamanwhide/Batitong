import { Link } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { useCapabilityCatalog } from "@/hooks/useCapabilities";
import { assessmentResources } from "@/lib/launchCapabilities";

/** File discovery only: this component never changes focus or dispatches a skill. */
export function AssessmentResources() {
  const { data, isPending, isError, isFetching, isPaused, refetch } = useCapabilityCatalog();
  const resources = data && !isError ? assessmentResources(data.skills) : [];
  const discovered = resources.filter((resource) => resource.skill).length;
  const status = isPaused
    ? "Waiting for connection"
    : isPending
      ? "Loading resource inventory…"
      : isError
        ? "Resource inventory unavailable"
        : isFetching
          ? "Refreshing resource inventory…"
          : `${discovered} of ${resources.length} guides discovered`;

  return (
    <details className="rounded-hud border border-border bg-surface">
      <summary className="cursor-pointer rounded-hud p-3 text-sm text-text-primary focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan">
        <span className="font-display">Assessment resource coverage</span>
        <span role="status" className="ml-2 inline-block text-xs text-text-sec">{status}</span>
      </summary>
      <div className="space-y-3 border-t border-border p-3">
        <p className="text-xs text-text-sec">
          Read-only IATT guide inventory from Settings. Discovered means an installed
          skill file was reported by the API, not loaded or executed in an assessment.
          Descriptions indicate reference domains, not verified target coverage or readiness.
        </p>
        {isError && (
          <p role="alert" className="text-sm text-amber">
            Could not retrieve the skill inventory. Resource installation is unknown; retry or check Settings.
          </p>
        )}
        {!isPending && !isError && (
          <>
            {discovered === 0 && (
              <p className="text-sm text-text-sec">No IATT guides were discovered in this API inventory.</p>
            )}
            <ul aria-label="IATT assessment guides" className="grid gap-2 sm:grid-cols-2">
              {resources.map(({ id, skill }) => (
                <li key={id} className="min-w-0 rounded border border-border p-3">
                  <h3 className="break-words font-mono text-xs text-text-primary">{id}</h3>
                  <p className="mt-1 text-xs text-text-sec">
                    {skill ? "Discovered in installed inventory" : "Not discovered in API inventory"}
                  </p>
                  <p className="mt-2 whitespace-pre-wrap break-words text-xs text-text-sec">
                    {skill
                      ? skill.description.trim() || "No description provided by the API."
                      : "Domain description unavailable; check installed skills in Settings."}
                  </p>
                </li>
              ))}
            </ul>
          </>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={isFetching || isPaused}
            onClick={() => void refetch()}
          >
            {isFetching ? "Checking resources…" : isError ? "Retry resource inventory" : "Refresh resource inventory"}
          </Button>
          <Link to="/settings" className="rounded text-xs text-cyan underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyan">
            View installed skills in Settings
          </Link>
        </div>
      </div>
    </details>
  );
}