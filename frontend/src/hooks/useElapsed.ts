import { useEffect, useState } from "react";

/**
 * Live-ticking elapsed seconds since `startIso`.
 *
 * - When `running` is true, re-computes every second (wall-clock based, so it
 *   stays accurate even if a timer tick is dropped while the tab is backgrounded).
 * - When `running` is false, returns the frozen elapsed value without scheduling
 *   any interval — completed campaigns don't burn a timer.
 */
export function useElapsed(
  startIso: string | undefined,
  running: boolean,
): number {
  const start = startIso ? new Date(startIso).getTime() : NaN;
  const valid = !Number.isNaN(start);

  const compute = () => (valid ? Math.max(0, (Date.now() - start) / 1000) : 0);
  const [elapsed, setElapsed] = useState(compute);

  useEffect(() => {
    if (!running || !valid) {
      setElapsed(compute());
      return;
    }
    setElapsed(compute());
    const id = window.setInterval(() => setElapsed(compute()), 1000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running, valid, start]);

  return elapsed;
}
