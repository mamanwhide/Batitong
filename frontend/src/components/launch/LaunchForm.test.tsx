import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LaunchForm } from "./LaunchForm";
import { AssessmentResources } from "./AssessmentResources";
import { ASSESSMENT_RESOURCE_IDS } from "@/lib/launchCapabilities";
import { useSettings } from "@/store/settings";
import type { CapabilityChip, FocusIntelRec, SkillInfo } from "@/api/system";

// Unrelated providers/device widgets are excluded. API queries and form logic are real.
vi.mock("./ModelProviderManager", () => ({ ModelProviderManager: () => null }));
vi.mock("@/hooks/useMobileTargets", () => ({ useMobileTargets: () => ({ data: [], isLoading: false }) }));

const descriptions = [
  "Android, source analysis, AD, AWS/Azure/IBM and assessment reference routing.",
  "Azure/Entra access tokens, MSAL caches, Graph versus ARM audiences and token hygiene.",
  "Android APK, bug hunting, asset discovery and source-to-sink review.",
  "Windows/Linux privilege boundaries, telemetry, segmentation and C2 control review only.",
  "AWS IAM, Azure/Entra authorization, IBM Cloud, Object Storage and databases.",
  "Docker, Kubernetes RBAC, MSSQL, CI/CD, GitHub Actions and build trust boundaries.",
  "Active Directory ACL/ACE, AD CS, ESC1 prerequisites and network discovery evidence.",
];
const guides: SkillInfo[] = ASSESSMENT_RESOURCE_IDS.map((name, index) => ({
  name, title: name, description: descriptions[index],
}));
const extra: CapabilityChip = {
  axis: "tech", label: "Dynamic reference tech", value: "extra-tech", skill: "extra-skill", modes: [], surfaces: [],
};
const catalog = (skills: SkillInfo[] = guides) => ({ skills, agents: [], mcp_tools: [], mcp_servers: [] });
const registry = (chips: CapabilityChip[] = []) => ({ chips, aliases: {}, count: chips.length });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
let catalogResponse: () => Promise<Response>;
let registryResponse: () => Promise<Response>;
let recommendations: FocusIntelRec[];
let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;
const clients: QueryClient[] = [];

function renderUI(form = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  clients.push(client);
  const onLaunch = vi.fn();
  const view = render(
    <QueryClientProvider client={client}>
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        {form ? <LaunchForm onLaunch={onLaunch} pending={false} /> : <AssessmentResources />}
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...view, client, onLaunch, user: userEvent.setup() };
}

async function expandResources(user: ReturnType<typeof userEvent.setup>) {
  const summary = screen.getByText("Assessment resource coverage").closest("summary")!;
  await user.click(summary);
  return summary.closest("details")!;
}

beforeEach(() => {
  useSettings.getState().setApiBaseUrl("");
  catalogResponse = async () => json(catalog());
  registryResponse = async () => json(registry());
  recommendations = [];
  fetchMock = vi.fn<typeof fetch>(async (input, init) => {
    if (init?.method && init.method !== "GET") throw new Error("Tests must not launch campaigns or mutate the server");
    const path = new URL(String(input), "http://localhost").pathname;
    if (path.endsWith("/settings/capabilities")) return catalogResponse();
    if (path.endsWith("/capabilities")) return registryResponse();
    if (path.endsWith("/models")) return json({ models: [], default: "" });
    if (path.endsWith("/focus-intel")) return json({ yield: {}, recommended: recommendations, matured_skills: [] });
    throw new Error(`Unexpected API request: ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  clients.splice(0).forEach((client) => client.clear());
  vi.unstubAllGlobals();
});

describe("read-only assessment resources", () => {
  it("is natively collapsible, uses actual API descriptions and never selects or launches resources", async () => {
    const { user, onLaunch, container } = renderUI(true);
    await screen.findByText("7 of 7 guides discovered");
    const details = screen.getByText("Assessment resource coverage").closest("details")!;
    expect(details).not.toHaveAttribute("open");
    const preview = container.querySelector("pre")!.textContent;
    const summary = details.querySelector("summary")!;
    // jsdom does not implement native summary keyboard activation; check that
    // behavior in a browser rather than adding a competing custom key handler.
    await user.click(summary);
    expect(details).toHaveAttribute("open");
    expect(within(details).getAllByRole("listitem")).toHaveLength(7);
    for (const description of descriptions) expect(within(details).getByText(description)).toBeVisible();
    expect(within(details).getByText(/not loaded or executed/)).toBeVisible();
    expect(within(details).queryByRole("checkbox")).not.toBeInTheDocument();
    expect(within(details).queryByRole("radio")).not.toBeInTheDocument();
    expect(within(details).getByRole("link", { name: /Settings/ })).toHaveAttribute("href", "/settings");
    await user.click(within(details).getByRole("button", { name: "Refresh resource inventory" }));
    await screen.findByText("7 of 7 guides discovered");
    expect(container.querySelector("pre")!.textContent).toBe(preview);
    expect(onLaunch).not.toHaveBeenCalled();
    expect(fetchMock.mock.calls.every(([, init]) => !init?.method || init.method === "GET")).toBe(true);
    await user.click(summary);
    expect(details).not.toHaveAttribute("open");
  });

  it("shows loading without claiming installation before the API returns", async () => {
    let resolve!: (response: Response) => void;
    catalogResponse = () => new Promise((done) => { resolve = done; });
    const { user } = renderUI();
    const details = await expandResources(user);
    expect(screen.getByRole("status")).toHaveTextContent("Loading resource inventory");
    expect(within(details).queryByRole("list")).not.toBeInTheDocument();
    await act(async () => resolve(json(catalog())));
    await screen.findByText("7 of 7 guides discovered");
  });

  it.each([{ skills: [] }, { skills: [guides[4]] }])("handles empty or partial successful inventories without pretend coverage", async ({ skills }) => {
    catalogResponse = async () => json(catalog(skills));
    const { user } = renderUI();
    const details = await expandResources(user);
    await screen.findByText(`${skills.length} of 7 guides discovered`);
    expect(within(details).getAllByText("Not discovered in API inventory")).toHaveLength(7 - skills.length);
    expect(within(details).queryByRole("alert")).not.toBeInTheDocument();
    expect(within(details).queryByText(descriptions[1])).not.toBeInTheDocument();
  });

  it("renders missing descriptions and HTML-like text safely, ignoring unrelated skills", async () => {
    catalogResponse = async () => json(catalog([
      { ...guides[0], description: " " },
      { ...guides[1], description: '<img src=x onerror="alert(1)">Plain reference text' },
      { name: "other", title: "Other", description: "Unrelated reference" },
    ]));
    const { user } = renderUI();
    const details = await expandResources(user);
    await screen.findByText("2 of 7 guides discovered");
    expect(within(details).getByText("No description provided by the API.")).toBeVisible();
    expect(within(details).getByText(/<img src=x/)).toBeVisible();
    expect(details.querySelector("img")).toBeNull();
    expect(within(details).queryByText("Unrelated reference")).not.toBeInTheDocument();
  });

  it.each(["http", "network", "malformed"])("shows unknown installation with retry on %s failure", async (failure) => {
    catalogResponse = async () => {
      if (failure === "network") throw new TypeError("Network unavailable");
      return failure === "http" ? json({ detail: "Unavailable" }, 503) : json({});
    };
    const { user } = renderUI();
    const details = await expandResources(user);
    expect(await within(details).findByRole("alert")).toHaveTextContent("Resource installation is unknown");
    expect(within(details).queryByRole("list")).not.toBeInTheDocument();
    catalogResponse = async () => json(catalog());
    await user.click(within(details).getByRole("button", { name: "Retry resource inventory" }));
    await screen.findByText("7 of 7 guides discovered");
    expect(within(details).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("does not present stale installation claims after a failed refresh", async () => {
    const { user } = renderUI();
    const details = await expandResources(user);
    await screen.findByText("7 of 7 guides discovered");
    catalogResponse = async () => json({}, 503);
    await user.click(within(details).getByRole("button", { name: "Refresh resource inventory" }));
    await within(details).findByRole("alert");
    expect(within(details).queryByRole("list")).not.toBeInTheDocument();
    expect(screen.queryByText("7 of 7 guides discovered")).not.toBeInTheDocument();
  });

  it("does not reuse another API base's inventory", async () => {
    renderUI();
    await screen.findByText("7 of 7 guides discovered");
    catalogResponse = async () => json(catalog([]));
    act(() => useSettings.getState().setApiBaseUrl("http://other-api.test/api/v1"));
    await screen.findByText("0 of 7 guides discovered");
    expect(fetchMock.mock.calls.some(([url]) => String(url).startsWith("http://other-api.test/"))).toBe(true);
  });
});

describe("dynamic focus registry", () => {
  it.each(["http", "network", "malformed"])("reports %s failure independently of resources and retries without submitting", async (failure) => {
    registryResponse = async () => {
      if (failure === "network") throw new TypeError("Offline");
      return failure === "http" ? json({}, 500) : json({ chips: [{ value: "bad" }] });
    };
    const { user, onLaunch } = renderUI(true);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not retrieve dynamic focus options");
    await screen.findByText("7 of 7 guides discovered");
    expect(screen.getByRole("checkbox", { name: "WordPress" })).toBeVisible();
    registryResponse = async () => json(registry([extra]));
    await user.click(screen.getByRole("button", { name: "Retry dynamic focus options" }));
    expect(await screen.findByRole("checkbox", { name: extra.label })).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(onLaunch).not.toHaveBeenCalled();
  });

  it("reports loading, then treats an empty successful registry as valid", async () => {
    let resolve!: (response: Response) => void;
    registryResponse = () => new Promise((done) => { resolve = done; });
    renderUI(true);
    expect(screen.getByText("Loading dynamic focus options…")).toBeVisible();
    await act(async () => resolve(json(registry())));
    await waitFor(() => expect(screen.queryByText("Loading dynamic focus options…")).not.toBeInTheDocument());
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry dynamic focus options" })).not.toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "WordPress" })).toBeVisible();
  });

  it("labels previously retrieved chips stale if background refresh fails", async () => {
    registryResponse = async () => json(registry([extra]));
    const { client } = renderUI(true);
    await screen.findByRole("checkbox", { name: extra.label });
    registryResponse = async () => json({}, 500);
    await act(async () => { await client.invalidateQueries({ queryKey: ["capability-registry"] }); });
    expect(await screen.findByRole("alert")).toHaveTextContent("may be stale");
    expect(screen.getByRole("checkbox", { name: extra.label })).toBeVisible();
  });
});

describe("mode/surface and recommendation regression", () => {
  it("filters locally, preserves eligible dynamic selections and prunes ineligible ones", async () => {
    const apiOnly = { ...extra, label: "API-only tech", value: "extra-api", surfaces: ["api"], modes: ["pentest", "bugbounty"] };
    const redteamOnly = { ...extra, label: "Red-team web tech", value: "extra-redteam", modes: ["redteam"], surfaces: ["web"] };
    registryResponse = async () => json(registry([extra, apiOnly, redteamOnly]));
    const { user, container } = renderUI(true);
    await user.click(await screen.findByRole("checkbox", { name: extra.label }));
    await user.click(screen.getByRole("checkbox", { name: "WordPress" }));
    await user.click(screen.getByRole("radio", { name: "API" }));
    expect(screen.getByRole("checkbox", { name: extra.label })).toHaveAttribute("aria-checked", "true");
    expect(screen.queryByRole("checkbox", { name: "WordPress" })).not.toBeInTheDocument();
    expect(container.querySelector("pre")).not.toHaveTextContent("wordpress");
    await user.click(screen.getByRole("checkbox", { name: apiOnly.label }));
    await user.click(screen.getByRole("radio", { name: "Bug Bounty (Scoped)" }));
    expect(screen.getByRole("checkbox", { name: apiOnly.label })).toHaveAttribute("aria-checked", "true");
    await user.click(screen.getByRole("radio", { name: "Red Team" }));
    expect(screen.getByRole("checkbox", { name: extra.label })).toHaveAttribute("aria-checked", "true");
    expect(screen.getByRole("checkbox", { name: redteamOnly.label })).toBeVisible();
    expect(screen.queryByRole("checkbox", { name: apiOnly.label })).not.toBeInTheDocument();
    expect(container.querySelector("pre")).not.toHaveTextContent("extra-api");
    expect(container.querySelector("pre")).not.toHaveTextContent("SURFACE");
    await user.click(screen.getByRole("radio", { name: "Pentest" }));
    expect(screen.getByRole("checkbox", { name: apiOnly.label })).toHaveAttribute("aria-checked", "false");
    await user.click(screen.getByRole("radio", { name: "Mobile" }));
    expect(screen.getByRole("checkbox", { name: "Android APK" })).toBeVisible();
    expect(container.querySelector("pre")).toHaveTextContent('SURFACE="mobile"');
    expect(container.querySelector("pre")).toHaveTextContent('FOCUS="mobile,extra-tech"');
    expect(fetchMock.mock.calls.filter(([url]) => String(url).endsWith("/capabilities") && !String(url).includes("/settings/"))).toHaveLength(1);
  });

  it("keeps learned recommendations outside the chip registry selectable and excludes existing chips only", async () => {
    recommendations = [
      { token: "source-leak", kind: "attack", occurrences: 12, skill: "hunt-source-leak" },
      { token: "learned-review", kind: "attack", occurrences: 7, skill: null },
    ];
    const { user, container } = renderUI(true);
    const recommended = await screen.findByRole("group", { name: /Recommended Focus/ });
    expect(within(recommended).queryByRole("checkbox", { name: /source-leak/ })).not.toBeInTheDocument();
    await user.click(within(recommended).getByRole("checkbox", { name: /learned-review/ }));
    expect(container.querySelector("pre")).toHaveTextContent('FOCUS="learned-review"');
    await user.click(screen.getByRole("radio", { name: "API" }));
    await waitFor(() => expect(within(recommended).getByRole("checkbox", { name: /source-leak/ })).toBeVisible());
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes("focus-intel?mode=pentest&surface=api"))).toBe(true);
  });
});