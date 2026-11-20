import { api } from "./client";
import { setAuthToken, clearAuthToken, getAuthToken } from "@/store/auth";

export interface AuthStatus {
  auth_required: boolean;
}

export interface LoginResponse {
  token: string;
}

export const authApi = {
  /** Whether the backend requires a password (public — no token needed). */
  status: () => api.get<AuthStatus>("/auth/status"),

  /** Exchange the shared password for a bearer token and persist it. */
  async login(password: string): Promise<void> {
    const res = await api.post<LoginResponse>("/auth/login", { password });
    setAuthToken(res.token);
  },

  logout(): void {
    clearAuthToken();
  },

  isAuthenticated(): boolean {
    return getAuthToken().length > 0;
  },
};
