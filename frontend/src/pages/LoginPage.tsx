import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Lock, ShieldCheck } from "lucide-react";
import { authApi } from "@/api/auth";
import { ApiError } from "@/api/client";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";

const inputClass =
  "h-11 w-full rounded-lg border border-border bg-bg px-3 font-mono text-sm text-text-primary " +
  "placeholder:text-text-muted focus:border-cyan focus:outline-none";

export function LoginPage() {
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  // If no gate is configured, or a token already exists, skip straight in.
  const status = useQuery({
    queryKey: ["auth-status"],
    queryFn: authApi.status,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (status.data && !status.data.auth_required) {
      navigate("/", { replace: true });
    } else if (status.data?.auth_required && authApi.isAuthenticated()) {
      navigate("/", { replace: true });
    }
  }, [status.data, navigate]);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!password || pending) return;
    setPending(true);
    setError(null);
    try {
      await authApi.login(password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 401
          ? "Incorrect password."
          : "Login failed. Is the API reachable?",
      );
      setPassword("");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex min-h-screen w-full items-center justify-center bg-bg px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center gap-2 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-cyan/60 bg-cyan/10 text-cyan">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="font-display text-lg uppercase tracking-[0.25em] text-text-primary">
            Batitong
          </h1>
          <p className="font-mono text-xs text-text-muted">
            Autonomous Offensive Security Platform
          </p>
        </div>

        <Panel label="AUTHENTICATION">
          <form onSubmit={onSubmit} className="space-y-4 p-5">
            <div>
              <label htmlFor="password" className="hud-label mb-1.5 block">
                Password
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted" />
                <input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className={inputClass + " pl-9"}
                  autoComplete="current-password"
                  autoFocus
                  spellCheck={false}
                  aria-invalid={!!error}
                  aria-describedby={error ? "login-err" : undefined}
                />
              </div>
              {error && (
                <p id="login-err" className="mt-2 font-mono text-xs text-red">
                  {error}
                </p>
              )}
            </div>

            <Button
              type="submit"
              variant="primary"
              className="w-full"
              disabled={!password || pending}
            >
              {pending ? "Authenticating…" : "Enter Dashboard"}
            </Button>
          </form>
        </Panel>
      </div>
    </div>
  );
}
