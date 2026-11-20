import { useState, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import { cn } from "@/lib/cn";

interface CollapsibleProps {
  title: string;
  children: ReactNode;
  defaultOpen?: boolean;
  /** Optional right-aligned header content (e.g. a CopyButton). */
  action?: ReactNode;
}

/** Accessible disclosure section used for evidence blocks. */
export function Collapsible({
  title,
  children,
  defaultOpen = false,
  action,
}: CollapsibleProps) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <div className="overflow-hidden rounded-hud border border-border">
      <div className="flex items-center">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          className="flex flex-1 items-center gap-2 bg-surface-alt px-3 py-2 text-left transition-colors hover:bg-surface"
        >
          <ChevronRight
            className={cn(
              "h-4 w-4 shrink-0 text-text-muted transition-transform",
              open && "rotate-90",
            )}
          />
          <span className="hud-label">{title}</span>
        </button>
        {action && <div className="bg-surface-alt px-2">{action}</div>}
      </div>
      {open && <div className="border-t border-border">{children}</div>}
    </div>
  );
}

/** Monospace code block for evidence / raw request-response. Text only — no HTML. */
export function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="max-h-80 overflow-auto bg-term-bg p-3 font-mono text-xs leading-relaxed text-term-green">
      {children}
    </pre>
  );
}
