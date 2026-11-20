/**
 * MobileLaunchSurface — APK/IPA deep analysis + live device mirror, shown in
 * the Launch page's right column when the Pentest / Bug Bounty surface is set
 * to "Mobile".
 *
 * The live device mirror is factored into MobileDeviceMirror so the same panel
 * can also appear on a live Android campaign's detail page.
 */
import { MobileFileAnalysis } from "@/components/mobile/MobileFileAnalysis";
import { MobileDeviceMirror } from "@/components/mobile/MobileDeviceMirror";
import type { MobileAnalyzeResponse } from "@/types";

interface Props {
  /** Bubbles the launch handle up so the page console can stream the analysis. */
  onAnalysisLaunched?: (r: MobileAnalyzeResponse) => void;
}

export function MobileLaunchSurface({ onAnalysisLaunched }: Props) {
  return (
    <div className="flex flex-col gap-4">
      <MobileFileAnalysis onLaunched={onAnalysisLaunched} />
      <MobileDeviceMirror />
    </div>
  );
}
