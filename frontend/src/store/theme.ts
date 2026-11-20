import { create } from "zustand";

/**
 * Day / Night theme. The whole app is themed through CSS custom properties
 * (see src/index.css), so switching modes is just flipping the `data-theme`
 * attribute on <html>. The choice is persisted and applied before first paint
 * by an inline boot script in index.html to avoid a flash of the wrong theme.
 */

export type Theme = "dark" | "light";

const KEY = "batitong.theme";

function readTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

function apply(theme: Theme): void {
  const root = document.documentElement;
  root.setAttribute("data-theme", theme);
  // Keep Tailwind's class-based dark variants in sync (future-proofing).
  root.classList.toggle("dark", theme === "dark");
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute("content", theme);
}

function write(theme: Theme): void {
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    /* storage unavailable (private mode) — keep in-memory only */
  }
}

interface ThemeState {
  theme: Theme;
  setTheme: (theme: Theme) => void;
  toggle: () => void;
}

export const useTheme = create<ThemeState>((set, get) => ({
  theme: readTheme(),
  setTheme: (theme) => {
    apply(theme);
    write(theme);
    set({ theme });
  },
  toggle: () => {
    const next: Theme = get().theme === "dark" ? "light" : "dark";
    apply(next);
    write(next);
    set({ theme: next });
  },
}));
