import { Navigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { authApi } from "@/api/auth";
import { AppShell } from "@/components/layout/AppShell";
import { LoadingState } from "@/components/ui/States";

/**
 * Route guard for the dashboard. Fetches whether the backend requires a
 * password; if it does and no valid token is stored, redirects to /login.
 * When auth is disabled server-side, it renders straight through.
 */
export function RequireAuth() {
  const status = useQuery({
    queryKey: ["auth-status"],
    queryFn: authApi.status,
    staleTime: 60_000,
    retry: 1,
  });

  if (status.isLoading) {
    return (
      <div className="flex h-screen w-full items-center justify-center bg-bg">
        <LoadingState label="AUTHENTICATING" />
      </div>
    );
  }

  const authRequired = status.data?.auth_required ?? false;
  if (authRequired && !authApi.isAuthenticated()) {
    return <Navigate to="/login" replace />;
  }

  return <AppShell />;
}
