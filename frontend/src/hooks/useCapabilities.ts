import { useQuery } from "@tanstack/react-query";
import { capabilitiesApi, capabilityRegistryApi } from "@/api/system";
import { DEFAULT_API_BASE, useSettings } from "@/store/settings";

export function useCapabilityCatalog() {
  const base = useSettings((s) => s.apiBaseUrl) || DEFAULT_API_BASE;
  return useQuery({
    queryKey: ["capabilities", base],
    queryFn: capabilitiesApi.get,
    staleTime: 60_000,
    retry: false,
  });
}

export function useCapabilityRegistry() {
  const base = useSettings((s) => s.apiBaseUrl) || DEFAULT_API_BASE;
  return useQuery({
    queryKey: ["capability-registry", base],
    queryFn: capabilityRegistryApi.get,
    staleTime: 60_000,
    retry: false,
  });
}