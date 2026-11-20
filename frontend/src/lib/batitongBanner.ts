/**
 * Batitong TUI banner — the ASCII "BATITONG" logo (from conf/tui/logo.tsx) as an
 * ANSI string, so the live console boots into the Batitong TUI before streaming
 * the agent's output. Colors follow the TUI's own style (conf/tui/ui.ts):
 * "BATI" dim, "TONG" bright-cyan bold.
 */

// The two halves of the block logo (BATI | TONG), copied verbatim from
// conf/tui/logo.tsx so the web console matches the native TUI.
const LOGO_LEFT = [
  "██████╗  █████╗ ████████╗██╗",
  "██╔══██╗██╔══██╗╚══██╔══╝██║",
  "██████╔╝███████║   ██║   ██║",
  "██╔══██╗██╔══██║   ██║   ██║",
  "██████╔╝██║  ██║   ██║   ██║",
  "╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝",
];
const LOGO_RIGHT = [
  "████████╗ ██████╗ ███╗   ██╗ ██████╗ ",
  "╚══██╔══╝██╔═══██╗████╗  ██║██╔════╝ ",
  "   ██║   ██║   ██║██╔██╗ ██║██║  ███╗",
  "   ██║   ██║   ██║██║╚██╗██║██║   ██║",
  "   ██║   ╚██████╔╝██║ ╚████║╚██████╔╝",
  "   ╚═╝    ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ",
];

// Matrix-terminal palette — green (BATI) + electric-blue (TONG), bridged by cyan.
// Deliberately NO gray: all cool greens/blues that harmonize on the black console.
const GREEN = "\x1b[1m\x1b[38;2;51;255;98m"; // matrix green, bold (BATI)
const BLUE = "\x1b[1m\x1b[38;2;61;158;255m"; // electric blue, bold (TONG)
const CYAN = "\x1b[38;2;0;229;255m"; // cyan — the bridge between green & blue
const SOFT = "\x1b[38;2;92;200;150m"; // soft green — secondary text
const SUBT = "\x1b[38;2;120;200;230m"; // soft blue — context line
const RULE = "\x1b[38;2;28;86;82m"; // dim teal rule (not gray)
const RESET = "\x1b[0m";

/**
 * Build the Batitong boot banner as an ANSI string (CRLF-terminated lines so it
 * renders identically whether or not the terminal converts EOL).
 *
 * @param subtitle optional context line (e.g. the target host). Intentionally
 *   NOT the engagement mode — Batitong is a broad offensive-security platform
 *   (pentest / red team / bug bounty / recon / mobile), not a pentest-only tool.
 */
export function batitongBanner(subtitle?: string): string {
  const lines: string[] = [""];
  for (let i = 0; i < LOGO_LEFT.length; i++) {
    lines.push(`  ${GREEN}${LOGO_LEFT[i]}${RESET} ${BLUE}${LOGO_RIGHT[i]}${RESET}`);
  }
  lines.push("");
  lines.push(`  ${CYAN}Autonomous Offensive-Security Orchestrator${RESET}`);
  lines.push(`  ${SOFT}pentest · red team · bug bounty · recon · mobile${RESET}`);
  if (subtitle && subtitle.trim()) {
    lines.push(`  ${SUBT}${subtitle.trim()}${RESET}`);
  }
  lines.push(`  ${GREEN}▸${RESET} ${SOFT}live console attached — booting agent runtime…${RESET}`);
  lines.push(`  ${RULE}${"─".repeat(56)}${RESET}`);
  lines.push("");
  return lines.join("\r\n") + "\r\n";
}
