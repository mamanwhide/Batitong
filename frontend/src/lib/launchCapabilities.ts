import type { CapabilityChip, SkillInfo } from "@/api/system";

export const ASSESSMENT_RESOURCE_IDS = [
  "internal-all-the-things",
  "azure-token-access",
  "iatt-methodology",
  "iatt-redteam-controls",
  "iatt-cloud-review",
  "iatt-platform-review",
  "iatt-directory-review",
] as const;

/** Expected IDs identify the guides, not their installation or runtime state. */
export function assessmentResources(skills: SkillInfo[]) {
  const byName = new Map(skills.map((skill) => [skill.name, skill]));
  return ASSESSMENT_RESOURCE_IDS.map((id) => ({ id, skill: byName.get(id) }));
}

export const normToken = (value: string) =>
  value.toLowerCase().replace(/[^a-z0-9]/g, "");

interface FocusOption {
  label: string;
  value: string;
}

/** The backend returns all chips. Empty mode/surface arrays mean unrestricted. */
export function mergeCapabilityChips(
  base: { tech: FocusOption[]; attack: string[] },
  chips: CapabilityChip[],
  mode: string,
  surface: string,
) {
  const tech = [...base.tech];
  const attack = [...base.attack];
  const techValues = new Set(tech.map((t) => normToken(t.value)));
  const attackValues = new Set(attack.map(normToken));
  for (const chip of chips) {
    if (chip.modes.length && !chip.modes.includes(mode)) continue;
    if (chip.surfaces.length && !chip.surfaces.includes(surface)) continue;
    const values = chip.axis === "tech" ? techValues : attackValues;
    const value = normToken(chip.value);
    if (values.has(value)) continue;
    values.add(value);
    if (chip.axis === "tech") tech.push({ label: chip.label, value: chip.value });
    else attack.push(chip.value);
  }
  return { tech, attack };
}