import { useQuery } from "@tanstack/react-query";
import { systemApi } from "@/api/system";

/** Polls backend health every 15s. */
export function useHealth() {
  return useQuery({
    queryKey: ["health"],
    queryFn: systemApi.health,
    refetchInterval: 15_000,
    staleTime: 10_000,
  });
}
