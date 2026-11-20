/**
 * Keyboard "skip to content" link. Visually hidden until focused, then it
 * appears top-left so keyboard users can jump past the nav into main content.
 */
export function SkipLink() {
  return (
    <a
      href="#main-content"
      className="sr-only z-[80] rounded-lg border border-cyan bg-surface px-4 py-2 font-display text-sm uppercase tracking-wider text-cyan focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
    >
      Skip to content
    </a>
  );
}
