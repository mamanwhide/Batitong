import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface StateProps {
  title: string;
  message?: string;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
}

/** Empty / error / no-data state block. */
export function EmptyState({ title, message, icon, action, className }: StateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-3 px-6 py-16 text-center",
        className,
      )}
    >
      {icon && <div className="text-text-muted">{icon}</div>}
      <p className="hud-heading text-sm text-text-sec">{title}</p>
      {message && <p className="max-w-sm text-sm text-text-muted">{message}</p>}
      {action}
    </div>
  );
}

/** Indeterminate loading block. */
export function LoadingState({ label = "LOADING" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-3 px-6 py-16">
      <span className="h-2 w-2 animate-pulse-live rounded-full bg-cyan" />
      <span className="hud-label">{label}</span>
    </div>
  );
}

/** Error block. */
export function ErrorState({ message }: { message?: string }) {
  return (
    <EmptyState
      title="SIGNAL LOST"
      message={message ?? "The backend did not respond. Check that the API is running."}
      className="text-red"
    />
  );
}
