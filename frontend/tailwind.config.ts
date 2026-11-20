import type { Config } from "tailwindcss";

/**
 * Batitong — industrial-scifi-hud theme (dark-only).
 * Colors are bound to CSS custom properties (see src/index.css) so we keep a
 * single source of truth and can theme at runtime if ever needed.
 */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        bg: "var(--bg)",
        surface: "var(--surface)",
        "surface-alt": "var(--surface-alt)",
        border: "var(--border)",
        "text-primary": "var(--text-primary)",
        "text-sec": "var(--text-sec)",
        "text-muted": "var(--text-muted)",
        cyan: "var(--cyan)",
        amber: "var(--amber)",
        green: "var(--green)",
        red: "var(--red)",
        magenta: "var(--magenta)",
        "term-bg": "var(--term-bg)",
        "term-green": "var(--term-green)",
        // severity
        "sev-critical": "var(--sev-critical)",
        "sev-high": "var(--sev-high)",
        "sev-medium": "var(--sev-medium)",
        "sev-low": "var(--sev-low)",
        "sev-info": "var(--sev-info)",
      },
      fontFamily: {
        display: ["Montserrat", "Inter", "sans-serif"],
        body: ["Inter", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', '"IBM Plex Mono"', "monospace"],
      },
      borderRadius: {
        none: "0px",
        hud: "var(--hud-radius)",
      },
      maxWidth: {
        shell: "100%",
      },
      boxShadow: {
        hud: "0 1px 2px rgba(16,24,40,0.04), 0 1px 3px rgba(16,24,40,0.06)",
        card: "0 1px 2px rgba(16,24,40,0.05), 0 4px 12px -4px rgba(16,24,40,0.10)",
        "glow-cyan": "0 0 0 3px color-mix(in srgb, var(--cyan) 22%, transparent)",
        "glow-amber": "0 0 0 3px color-mix(in srgb, var(--amber) 22%, transparent)",
      },
      keyframes: {
        "pulse-live": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.35" },
        },
        scanline: {
          "0%": { transform: "translateY(-100%)" },
          "100%": { transform: "translateY(100%)" },
        },
      },
      animation: {
        "pulse-live": "pulse-live 1.4s ease-in-out infinite",
        scanline: "scanline 6s linear infinite",
      },
    },
  },
  plugins: [],
} satisfies Config;
