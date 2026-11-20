import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface BadgeProps {
  children: ReactNode;
  className?: string;
  color?: string;
  dot?: boolean;
}

/** Small uppercased mono tag. `color` is a CSS color (var or hex). */
export function Badge({ children, className, color, dot }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[0.625rem] uppercase tracking-widest",
        className,
      )}
      style={
        color
          ? { color, borderColor: color, backgroundColor: `${color}14` }
          : undefined
      }
    >
      {dot && (
        <span
          className="h-1.5 w-1.5 rounded-full"
          style={{ backgroundColor: color ?? "currentColor" }}
        />
      )}
      {children}
    </span>
  );
}
