import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { cn } from "@/lib/cn";

interface BackLinkProps {
  /** Destination route. */
  to: string;
  /** Visible label (also the accessible name). */
  label: string;
  className?: string;
}

/** Consistent "← Section" breadcrumb used at the top of detail/sub views. */
export function BackLink({ to, label, className }: BackLinkProps) {
  return (
    <Link
      to={to}
      className={cn(
        "mb-4 inline-flex items-center gap-1.5 font-mono text-xs uppercase tracking-widest text-text-muted hover:text-text-primary",
        className,
      )}
    >
      <ArrowLeft className="h-3.5 w-3.5" /> {label}
    </Link>
  );
}
