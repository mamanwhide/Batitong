import { useEffect } from "react";
import { useCommandPalette } from "@/store/command-palette";

/**
 * Registers global keyboard shortcuts.
 * - Cmd+K / Ctrl+K  toggle the command palette (works while typing too)
 */
export function useGlobalShortcuts(): void {
  const toggle = useCommandPalette((s) => s.toggle);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const key = e.key.toLowerCase();
      if (key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        toggle();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [toggle]);
}
