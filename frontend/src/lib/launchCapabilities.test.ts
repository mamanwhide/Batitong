import { describe, expect, it } from "vitest";
import type { CapabilityChip } from "@/api/system";
import { ASSESSMENT_RESOURCE_IDS, assessmentResources, mergeCapabilityChips } from "./launchCapabilities";

const chip = (overrides: Partial<CapabilityChip> = {}): CapabilityChip => ({
  axis: "tech", label: "Extra", value: "extra", modes: [], surfaces: [], skill: "extra-guide", ...overrides,
});

describe("assessment resource discovery", () => {
  it("identifies exactly seven resources without manufacturing installation or descriptions", () => {
    const resources = assessmentResources([
      { name: "iatt-cloud-review", title: "Cloud", description: "API-supplied domains" },
      { name: "unrelated-skill", title: "Other", description: "Not IATT" },
    ]);
    expect(resources.map((r) => r.id)).toEqual(ASSESSMENT_RESOURCE_IDS);
    expect(resources).toHaveLength(7);
    expect(resources.filter((r) => r.skill)).toHaveLength(1);
    expect(resources.find((r) => r.id === "iatt-cloud-review")?.skill?.description).toBe("API-supplied domains");
    expect(assessmentResources([]).every((r) => r.skill === undefined)).toBe(true);
  });
});

describe("backend chip contract", () => {
  const base = { tech: [{ label: "GraphQL", value: "graphql" }], attack: ["source-leak"] };

  it.each(["pentest", "bugbounty", "redteam"])("treats empty filters as unrestricted in %s", (mode) => {
    for (const surface of ["web", "api", "mobile"]) {
      expect(mergeCapabilityChips(base, [chip()], mode, surface).tech).toHaveLength(2);
    }
  });

  it("requires both mode and surface to match and keeps axes separate", () => {
    const chips = [chip({ modes: ["bugbounty"], surfaces: ["api"] }), chip({ axis: "attack", value: "review", modes: ["redteam"] })];
    expect(mergeCapabilityChips(base, chips, "bugbounty", "api").tech).toHaveLength(2);
    expect(mergeCapabilityChips(base, chips, "pentest", "api")).toEqual(base);
    expect(mergeCapabilityChips(base, chips, "bugbounty", "web")).toEqual(base);
    expect(mergeCapabilityChips(base, chips, "redteam", "web").attack).toEqual(["source-leak", "review"]);
  });

  it("deduplicates normalized built-in and dynamic values per axis, without mutating inputs", () => {
    const chips = [
      chip({ value: "Graph-QL" }), chip({ value: "Extra" }), chip({ value: "ex-tra" }),
      chip({ axis: "attack", value: "SOURCE_LEAK" }), chip({ axis: "attack", value: "extra" }),
    ];
    expect(mergeCapabilityChips(base, chips, "pentest", "web")).toEqual({
      tech: [...base.tech, { label: "Extra", value: "Extra" }], attack: ["source-leak", "extra"],
    });
    expect(base.tech).toHaveLength(1);
    expect(chips).toHaveLength(5);
  });

  it("accepts an empty successful registry", () => {
    expect(mergeCapabilityChips(base, [], "pentest", "web")).toEqual(base);
  });
});