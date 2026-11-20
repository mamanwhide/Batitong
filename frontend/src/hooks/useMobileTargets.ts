/**
 * useMobileTargets — enumerates the candidate targets for a mobile assessment
 * from whatever adb currently reports, grouped PER DEVICE: each connected
 * device plus the third-party app packages installed on it.
 *
 * Feeds the Launch form's target picker / <datalist> so the operator can pick a
 * real device and browse only that device's apps instead of typing blind.
 */
import { useQuery } from "@tanstack/react-query";
import { mobileApi } from "@/api/mobile";

export interface MobileDeviceTargets {
  serial: string;
  model: string;
  packages: string[];
}

export function useMobileTargets(enabled: boolean) {
  return useQuery<MobileDeviceTargets[]>({
    queryKey: ["mobile-targets"],
    enabled,
    refetchInterval: enabled ? 15000 : false,
    retry: false,
    queryFn: async () => {
      const devices = await mobileApi.devices();
      const connected = devices.filter(
        (d) => d.state === "device" && !d.error,
      );

      // Pull installed packages from every connected device in parallel.
      const pkgLists = await Promise.all(
        connected.map((d) =>
          mobileApi
            .packages(d.serial)
            .then((r) => r.packages ?? [])
            .catch(() => [] as string[]),
        ),
      );

      return connected.map((d, i) => ({
        serial: d.serial,
        model: d.model || "device",
        packages: pkgLists[i] ?? [],
      }));
    },
  });
}
