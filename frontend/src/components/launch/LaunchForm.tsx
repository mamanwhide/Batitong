import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Rocket } from "lucide-react";
import { modelsApi, focusIntelApi, type FocusIntel, type LaunchRequest } from "@/api/system";
import { AssessmentResources } from "@/components/launch/AssessmentResources";
import { useCapabilityRegistry } from "@/hooks/useCapabilities";
import { mergeCapabilityChips, normToken } from "@/lib/launchCapabilities";
import { ModelProviderManager } from "@/components/launch/ModelProviderManager";
import { MobileTargetPicker } from "@/components/launch/MobileTargetPicker";
import { Button } from "@/components/ui/Button";
import { CopyButton } from "@/components/ui/CopyButton";
import { useMobileTargets } from "@/hooks/useMobileTargets";
import { buildLaunchRequest, buildPrompt, isValidTarget } from "@/lib/launch";

interface LaunchFormProps {
  onLaunch: (req: LaunchRequest) => void;
  pending: boolean;
  /** When false, the launch surface is disabled (e.g. CLI unavailable). */
  enabled?: boolean;
  disabledReason?: string;
  /** Notifies the page when the assessment surface changes (web/mobile/api). */
  onSurfaceChange?: (surface: "web" | "mobile" | "api") => void;
}

type Category = "pentest" | "redteam" | "bugbounty";

interface FocusOption {
  label: string;
  value: string;
}

/**
 * Web / application technology stacks — the penetration-testing scale. Each
 * maps to an orchestrated sub-agent (see batitong-settings/agents). Selecting
 * these biases the FOCUS flag toward the matching specialized engine.
 */
const TECH_PENTEST: FocusOption[] = [
  { label: "WordPress", value: "wordpress" },
  { label: "Drupal", value: "drupal" },
  { label: "Joomla", value: "joomla" },
  { label: "Magento", value: "magento" },
  { label: "PrestaShop", value: "prestashop" },
  { label: "Moodle", value: "moodle" },
  { label: "PHP", value: "php" },
  { label: "Laravel", value: "laravel" },
  { label: "Flask", value: "python-flask" },
  { label: "Ruby / Rails", value: "ruby-on-rails" },
  { label: "Spring Boot", value: "springboot" },
  { label: "ASP.NET", value: "aspnet" },
  { label: "Node / Express", value: "nodejs" },
  { label: "NestJS", value: "nest" },
  { label: "Angular", value: "angular" },
  { label: "GraphQL", value: "graphql" },
  { label: "API / REST", value: "api" },
  { label: "AI / LLM Target", value: "ai-llm" },
];

/**
 * Red-team / offensive-security TARGET PLANES — full-scope, infra-first (not
 * web-only). Each maps to a specialized sub-agent and/or attack skill so the
 * orchestrator engages the whole target surface, not just the web tier.
 */
const TECH_REDTEAM: FocusOption[] = [
  { label: "Active Directory", value: "active-directory" },
  { label: "Identity / SSO (Entra·Okta·ADFS·M365)", value: "identity-sso" },
  { label: "Google Workspace (GWS)", value: "gws" },
  { label: "Network / Infrastructure", value: "infrastructure" },
  { label: "VPN / Remote-Access Appliance", value: "vpn-appliance" },
  { label: "Cloud (AWS·GCP·Azure·Alibaba)", value: "cloud" },
  { label: "Kubernetes / Containers", value: "kubernetes" },
  { label: "OpenShift", value: "openshift" },
  { label: "VMware / vCenter", value: "vmware-vcenter" },
  { label: "Mail / Exchange / SharePoint", value: "mail-sharepoint" },
  { label: "CI/CD & Supply Chain", value: "cicd-supplychain" },
  { label: "Client-Side / Phishing", value: "client-side" },
  { label: "Web / Application", value: "web-app" },
  { label: "Mobile / APK", value: "mobile-apk" },
  { label: "Binary / Native (pwn + RE)", value: "binary-exploitation" },
  { label: "Firmware / IoT / Embedded", value: "firmware-iot" },
  { label: "Wireless / RF (Wi-Fi·BLE·RFID)", value: "wireless" },
  { label: "Container / Sandbox Escape", value: "container-escape" },
];

/**
 * Web/app vulnerability classes — penetration-testing / bug-bounty scale. Each
 * value maps to a dedicated hunt-* skill (or web-* engine), so selecting it
 * makes the orchestrator load that technique's battle-tested playbook.
 */
const ATTACK_PENTEST: string[] = [
  // Injection & code execution
  "sqli",
  "nosqli",
  "ldap-injection",
  "command-injection",
  "ssti",
  "xxe",
  "lfi",
  "rce",
  "deserialization",
  // Client-side
  "xss",
  "dom-clobbering",
  "csrf",
  "cors",
  "open-redirect",
  "clickjacking",
  "prototype-pollution",
  // Access control & auth
  "idor",
  "auth-bypass",
  "mass-assignment",
  "jwt",
  "oauth",
  "saml",
  "session",
  "mfa-bypass",
  "ato",
  "brute-force",
  "privilege-escalation",
  // Server-side & protocol
  "ssrf",
  "http-smuggling",
  "cache-poisoning",
  "host-header",
  "websocket",
  "file-upload",
  "race-condition",
  "grpc",
  // API & business logic
  "business-logic",
  "api-docs",
  "sspp",
  "graphql",
  "prompt-injection",
  // Exposure & recon
  "source-leak",
  "subdomain-takeover",
  "tls-dns",
];

/**
 * Red-team / offensive attack techniques — mapped to the ATT&CK kill chain
 * (initial access -> privesc -> credential access -> lateral -> objectives),
 * spanning infra + identity + cloud, not just web bugs.
 */
const ATTACK_REDTEAM: string[] = [
  // Initial access
  "exploit-public-facing",
  "vpn-appliance-cve",
  "deserialization",
  "rce",
  "password-spray",
  "phishing",
  "valid-accounts",
  "ssrf-to-internal",
  // Privilege escalation
  "privilege-escalation",
  "kerberoasting",
  "asrep-roasting",
  "dcsync",
  // Credential access
  "credential-access",
  "pass-the-hash",
  "pass-the-ticket",
  "cloud-iam-abuse",
  // Lateral movement
  "lateral-movement",
  "smb-relay",
  // Binary / firmware / RF / offline
  "memory-corruption",
  "reverse-engineering",
  "firmware-extraction",
  "wifi-cracking",
  "hash-cracking",
  "container-escape",
  // Defense evasion / persistence
  "bypass",
  "defense-evasion",
  "persistence",
  // Objectives
  "exfiltration",
  "c2",
  "domain-takeover",
  "cloud-takeover",
];

/**
 * Mobile assessment technology stacks — maps to the `mobile` agent + the
 * android-offsec / apk-redteam-pipeline skills. Selecting these biases the
 * orchestrator toward the mobile offsec engine (adb / frida / jadx / apktool).
 */
const TECH_MOBILE: FocusOption[] = [
  { label: "Android APK", value: "android-apk" },
  { label: "iOS IPA (static)", value: "ios-ipa" },
  { label: "React Native", value: "react-native" },
  { label: "Flutter", value: "flutter" },
  { label: "Cordova / Ionic", value: "hybrid-webview" },
  { label: "Xamarin / MAUI", value: "xamarin" },
];

/**
 * Mobile attack techniques — each maps to a mobile hunt playbook (static +
 * dynamic instrumentation via Frida/Objection, traffic intercept, storage).
 */
const ATTACK_MOBILE: string[] = [
  "static-analysis",
  "dynamic-instrumentation",
  "insecure-storage",
  "hardcoded-secrets",
  "ssl-pinning-bypass",
  "exported-components",
  "deeplink-hijack",
  "webview-injection",
  "root-detection-bypass",
  "frida-instrumentation",
  "traffic-intercept",
  "cleartext-traffic",
  "backup-extraction",
  "biometric-bypass",
];

/**
 * API assessment surface — REST / GraphQL / gRPC / SOAP / WebSocket. Maps to the
 * api-testing + graphql-pentest + hunt-api-misconfig skills.
 */
const TECH_API: FocusOption[] = [
  { label: "REST", value: "api" },
  { label: "GraphQL", value: "graphql" },
  { label: "gRPC", value: "grpc" },
  { label: "SOAP / XML", value: "soap" },
  { label: "WebSocket", value: "websocket" },
];

const ATTACK_API: string[] = [
  "bola-idor",
  "broken-auth",
  "mass-assignment",
  "jwt",
  "oauth",
  "rate-limit",
  "graphql-introspection",
  "api-docs",
  "ssrf",
  "injection",
  "excessive-data-exposure",
];

/**
 * Category → available focus chips. Pentest and Bug Bounty share the web/app
 * scale; Red Team surfaces AD / client-side / post-exploitation options.
 */
const CATEGORY_CONFIG: Record<
  Category,
  { label: string; tech: FocusOption[]; attack: string[] }
> = {
  pentest: { label: "Pentest", tech: TECH_PENTEST, attack: ATTACK_PENTEST },
  redteam: { label: "Red Team", tech: TECH_REDTEAM, attack: ATTACK_REDTEAM },
  bugbounty: { label: "Bug Bounty (Scoped)", tech: TECH_PENTEST, attack: ATTACK_PENTEST },
};

const CATEGORY_ORDER: Category[] = ["pentest", "redteam", "bugbounty"];

/**
 * Assessment surface sub-selector — shown for Pentest & Bug Bounty. Splits the
 * engagement into Web / Mobile / API so the chip sets, skills, and dispatched
 * agent all adapt. Red Team uses its own infra-first target planes instead.
 */
type Surface = "web" | "mobile" | "api";

const SURFACE_CONFIG: Record<
  Surface,
  { label: string; tech: FocusOption[]; attack: string[] }
> = {
  web: { label: "Web / App", tech: TECH_PENTEST, attack: ATTACK_PENTEST },
  mobile: { label: "Mobile", tech: TECH_MOBILE, attack: ATTACK_MOBILE },
  api: { label: "API", tech: TECH_API, attack: ATTACK_API },
};

const SURFACE_ORDER: Surface[] = ["web", "mobile", "api"];

const NOISE_OPTIONS = ["stealth", "low", "moderate"] as const;
const FORMAT_OPTIONS = ["standard", "h1", "bugcrowd", "custom"] as const;
const SEVERITY_OPTIONS = ["", "critical", "high", "medium", "low"] as const;

type Noise = (typeof NOISE_OPTIONS)[number];
type Format = (typeof FORMAT_OPTIONS)[number];
type Severity = (typeof SEVERITY_OPTIONS)[number];

const inputClass =
  "h-10 w-full rounded-lg border border-border bg-bg px-3 font-mono text-sm text-text-primary " +
  "placeholder:text-text-muted focus:border-cyan focus:outline-none";

/**
 * TARGET syntax builder with a live CLI preview.
 *
 * Builds the `TARGET: … KEY="value"` prompt the backend assembles, mirroring
 * the CLI flag reference so operators see exactly what will run before they
 * initiate. Flag names match the orchestrator's parser (PROGRAM, TARGETS, OUT,
 * FOCUS, PATHS, EXCLUDE, CREDS, NOISE, SEVERITY, FORMAT).
 */
export function LaunchForm({
  onLaunch,
  pending,
  enabled = true,
  disabledReason,
  onSurfaceChange,
}: LaunchFormProps) {
  const [target, setTarget] = useState("");
  const [category, setCategory] = useState<Category>("pentest");
  const [surface, setSurface] = useState<Surface>("web");

  const [techFocus, setTechFocus] = useState<string[]>([]);
  const [attackFocus, setAttackFocus] = useState<string[]>([]);
  const [noise, setNoise] = useState<Noise>("low");
  const [format, setFormat] = useState<Format>("standard");
  const [severity, setSeverity] = useState<Severity>("");

  // LLM model selection — lets the operator pick an available opencode model
  // (e.g. a free one) to dodge rate limits on the default. Empty = server default.
  const [model, setModel] = useState<string>("");
  const [models, setModels] = useState<string[]>([]);
  // The model the adaptive orchestrator will pick when none is chosen (empty value),
  // so the "default" option can name it instead of being opaque.
  const [defaultModel, setDefaultModel] = useState<string>("");
  const loadModels = () =>
    modelsApi
      .list()
      .then((r) => {
        setModels(r.models ?? []);
        setDefaultModel(r.default ?? "");
      })
      .catch(() => {
        setModels([]);
        setDefaultModel("");
      });
  useEffect(() => {
    let alive = true;
    modelsApi
      .list()
      .then((r) => {
        if (alive) {
          setModels(r.models ?? []);
          setDefaultModel(r.default ?? "");
        }
      })
      .catch(() => {
        if (alive) {
          setModels([]);
          setDefaultModel("");
        }
      });
    return () => {
      alive = false;
    };
  }, []);

  // The backend currently returns global yield/recommendations and echoes the
  // requested mode/surface. Preserve the request context for future filtering.
  const [focusIntel, setFocusIntel] = useState<FocusIntel | null>(null);
  useEffect(() => {
    let alive = true;
    const surf =
      category === "pentest" || category === "bugbounty" ? surface : "web";
    focusIntelApi
      .get(category, surf)
      .then((r) => {
        if (alive) setFocusIntel(r);
      })
      .catch(() => {
        if (alive) setFocusIntel(null);
      });
    return () => {
      alive = false;
    };
  }, [category, surface]);

  // All chips are returned by the backend; filter locally on every render.
  // An empty successful registry is valid, not a discovery error.
  const registry = useCapabilityRegistry();
  const capChips = registry.data?.chips ?? [];

  // Bug-bounty scope fields.
  const [program, setProgram] = useState("");
  const [targets, setTargets] = useState("");
  const [out, setOut] = useState("");
  const [exclude, setExclude] = useState("");
  const [creds, setCreds] = useState("");
  // Single-host lock: assess ONLY the exact TARGET host, never other subdomains.
  const [scopeHost, setScopeHost] = useState(false);
  // Operator-known endpoints a crawler may miss (PATHS flag) — probed directly + deep.
  const [paths, setPaths] = useState("");

  // Pentest & Bug Bounty expose the Web / Mobile / API surface sub-selector;
  // Red Team uses its own infra-first target planes instead.
  const supportsSurface = category === "pentest" || category === "bugbounty";

  // When a surface applies, its chip set overrides the category default so the
  // technology + attack options adapt to Web vs Mobile vs API.
  const activeTech = supportsSurface
    ? SURFACE_CONFIG[surface].tech
    : CATEGORY_CONFIG[category].tech;
  const activeAttack = supportsSurface
    ? SURFACE_CONFIG[surface].attack
    : CATEGORY_CONFIG[category].attack;

  // Map a focus/lesson token the same way the backend does (alnum-only) so a chip
  // value lines up with the learned-yield store ('source-leak' == 'sourceleak').
  const compactOcc = (n: number) =>
    n >= 1000 ? `${Math.round(n / 100) / 10}k` : `${n}`;
  const yieldMap = focusIntel?.yield ?? {};
  const yieldFor = (v: string): number | undefined => yieldMap[normToken(v)];
  // Skill-self-registered chips (capability registry) merged in additively for the
  // current mode/surface — a NEW capability appears here from ONE frontmatter block,
  // no hardcoded-chip edit. Deduped against the built-in chips by normalized value.
  const surfaceForCaps = supportsSurface ? surface : "web";
  const { tech: techChips, attack: attackChips } = mergeCapabilityChips(
    { tech: activeTech, attack: activeAttack }, capChips, category, surfaceForCaps,
  );
  const activeChipValues = new Set([
    ...techChips.map((t) => normToken(t.value)),
    ...attackChips.map(normToken),
  ]);
  const recommendedFocus = (focusIntel?.recommended ?? [])
    .filter((r) => !activeChipValues.has(normToken(r.token)))
    .slice(0, 8);

  // Notify the page so it can reveal the mobile device mirror alongside the form.
  useEffect(() => {
    onSurfaceChange?.(supportsSurface ? surface : "web");
  }, [surface, supportsSurface, onSurfaceChange]);

  // Switching category prunes any selections that no longer exist in the new
  // category's chip set, so a stale FOCUS value can never leak across scopes.
  function selectCategory(next: Category) {
    if (next === category) return;
    const nextSupportsSurface = next === "pentest" || next === "bugbounty";
    const src = mergeCapabilityChips(
      nextSupportsSurface ? SURFACE_CONFIG[surface] : CATEGORY_CONFIG[next],
      capChips, next, nextSupportsSurface ? surface : "web",
    );
    const tech = new Set(src.tech.map((t) => t.value));
    const attack = new Set(src.attack);
    setTechFocus((prev) => prev.filter((v) => tech.has(v)));
    setAttackFocus((prev) => prev.filter((v) => attack.has(v)));
    setCategory(next);
  }

  // Switching surface prunes selections that don't exist in the new surface set.
  function selectSurface(next: Surface) {
    if (next === surface) return;
    const src = mergeCapabilityChips(SURFACE_CONFIG[next], capChips, category, next);
    const tech = new Set(src.tech.map((t) => t.value));
    const attack = new Set(src.attack);
    setTechFocus((prev) => prev.filter((v) => tech.has(v)));
    setAttackFocus((prev) => prev.filter((v) => attack.has(v)));
    setSurface(next);
  }

  const flags = useMemo<Record<string, string>>(() => {
    const f: Record<string, string> = {};

    // Engagement mode drives the server-side exploitation ceiling / RoE.
    f.MODE = category;

    // Assessment surface (web/mobile/api) routes the orchestrator to the right
    // agent + skills. Mobile injects the `mobile` routing token so the mobile
    // offsec agent (adb/frida/jadx) is dispatched; API injects `api`.
    const focus = [...techFocus, ...attackFocus];
    if (supportsSurface && surface !== "web") {
      f.SURFACE = surface;
      const routeToken = surface === "mobile" ? "mobile" : "api";
      if (!focus.includes(routeToken)) focus.unshift(routeToken);
    }
    if (focus.length) f.FOCUS = focus.join(",");
    if (model) f.MODEL = model; // opencode run --model (server routes it)
    if (noise !== "low") f.NOISE = noise; // low is the orchestrator default
    if (format !== "standard") f.FORMAT = format;
    if (severity) f.SEVERITY = severity;

    // Operator-seeded known endpoints (any mode) — the orchestrator probes each
    // directly and explores deeply even when crawling misses them.
    if (paths) f.PATHS = paths;

    // Single-host lock: keep the engagement on the exact TARGET host only
    // (no subdomain enumeration / pivoting). Not meaningful for the mobile surface.
    if (supportsSurface && surface !== "mobile" && scopeHost) f.SCOPE = "host";

    if (category === "bugbounty") {
      if (program) f.PROGRAM = program;
      if (targets) f.TARGETS = targets;
      if (out) f.OUT = out;
      if (exclude) f.EXCLUDE = exclude;
      if (creds) f.CREDS = creds;
    }
    return f;
  }, [techFocus, attackFocus, model, noise, format, severity, category, surface, supportsSurface, program, targets, out, exclude, creds, scopeHost, paths]);

  const targetTrimmed = target.trim();
  const valid = isValidTarget(target);

  // The target field means different things per surface: a web host/CIDR, an
  // API base/endpoint, or — for mobile offsec — an app package name, a device
  // serial, or an on-device APK path. Adapt the hint + error accordingly.
  const activeSurface: Surface = supportsSurface ? surface : "web";
  const targetPlaceholder =
    activeSurface === "mobile"
      ? "com.target.app  ·  RRCY906G6HF (serial)  ·  /sdcard/app.apk"
      : activeSurface === "api"
        ? "api.example.com  ·  https://api.example.com/graphql"
        : "example.com  |  10.0.0.5  |  10.0.0.0/24";
  const targetError =
    activeSurface === "mobile"
      ? "Enter an app package (com.x.y), a device serial, or a host."
      : "Invalid target — hostname, IPv4, or CIDR only.";

  // For the Mobile surface, autocomplete the target from live adb data:
  // connected device serials + installed third-party app packages.
  const mobileTargets = useMobileTargets(activeSurface === "mobile");
  const preview = useMemo(
    () => `> ./batitong.sh "${buildPrompt(targetTrimmed || "<target>", flags)}"`,
    [targetTrimmed, flags],
  );

  function toggle(list: string[], setList: (v: string[]) => void, value: string) {
    setList(list.includes(value) ? list.filter((v) => v !== value) : [...list, value]);
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!valid || !enabled || pending) return;
    onLaunch(buildLaunchRequest(target, flags));
  }

  return (
    <form onSubmit={onSubmit} className="space-y-6 p-5">
      <Field label="Target" htmlFor="target" required>
        <input
          id="target"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={targetPlaceholder}
          list={activeSurface === "mobile" ? "mobile-targets" : undefined}
          className={inputClass}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={target.length > 0 && !valid}
          aria-describedby={target.length > 0 && !valid ? "target-err" : undefined}
        />
        {activeSurface === "mobile" && (
          <datalist id="mobile-targets">
            {(mobileTargets.data ?? []).flatMap((d) => [
              <option key={`dev:${d.serial}`} value={d.serial}>
                {d.model} — serial
              </option>,
              ...d.packages.map((p) => (
                <option key={`${d.serial}:${p}`} value={p}>
                  {`app on ${d.model}`}
                </option>
              )),
            ])}
          </datalist>
        )}
        {target.length > 0 && !valid && (
          <p id="target-err" className="mt-1 font-mono text-xs text-red">
            {targetError}
          </p>
        )}
        {activeSurface === "mobile" && (
          <MobileTargetPicker
            devices={mobileTargets.data ?? []}
            value={target}
            onPick={setTarget}
            loading={mobileTargets.isLoading}
          />
        )}
      </Field>

      <fieldset>
        <legend className="hud-label mb-2">Engagement Category</legend>
        <div role="radiogroup" className="flex gap-2">
          {CATEGORY_ORDER.map((c) => (
            <ModeOption
              key={c}
              label={CATEGORY_CONFIG[c].label}
              checked={category === c}
              onSelect={() => selectCategory(c)}
            />
          ))}
        </div>
      </fieldset>

      {supportsSurface && (
        <fieldset>
          <legend className="hud-label mb-2">Assessment Surface</legend>
          <div role="radiogroup" className="flex gap-2">
            {SURFACE_ORDER.map((s) => (
              <ModeOption
                key={s}
                label={SURFACE_CONFIG[s].label}
                checked={surface === s}
                onSelect={() => selectSurface(s)}
              />
            ))}
          </div>
          <p className="mt-2 font-mono text-xs text-text-muted">
            {surface === "web" && "Web / application tier — HTTP crawl, injection, auth, client-side."}
            {surface === "mobile" && "Mobile offsec — APK/IPA static + Frida dynamic. Connect a device in the mirror panel."}
            {surface === "api" && "API tier — REST / GraphQL / gRPC, BOLA/IDOR, mass-assignment, JWT."}
          </p>
        </fieldset>
      )}

      <AssessmentResources />

      <div aria-label="Dynamic focus chip discovery">
        {(registry.isPending || registry.isFetching || registry.isPaused) && (
          <p role="status" className="text-xs text-text-sec">
            {registry.isPaused ? "Dynamic focus discovery is waiting for a connection." : "Loading dynamic focus options…"}
          </p>
        )}
        {registry.isError && (
          <div className="space-y-2 rounded border border-amber/40 p-3">
            <p role="alert" className="text-xs text-amber">
              Could not retrieve dynamic focus options. Built-in options remain available.
              {registry.data && " Previously retrieved dynamic options are shown and may be stale."}
            </p>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={registry.isFetching || registry.isPaused}
              onClick={() => void registry.refetch()}
            >
              Retry dynamic focus options
            </Button>
          </div>
        )}
      </div>

      <fieldset>
        <legend className="hud-label mb-2">Technology Focus (optional)</legend>
        <div className="flex flex-wrap gap-2">
          {techChips.map((t) => {
            const occ = yieldFor(t.value);
            return (
              <Chip
                key={t.value}
                label={t.label}
                hint={occ ? `${compactOcc(occ)}×` : undefined}
                checked={techFocus.includes(t.value)}
                onToggle={() => toggle(techFocus, setTechFocus, t.value)}
              />
            );
          })}
        </div>
      </fieldset>

      <fieldset>
        <legend className="hud-label mb-2">Attack Focus (optional)</legend>
        <div className="flex flex-wrap gap-2">
          {attackChips.map((v) => {
            const occ = yieldFor(v);
            return (
              <Chip
                key={v}
                label={v}
                hint={occ ? `${compactOcc(occ)}×` : undefined}
                checked={attackFocus.includes(v)}
                onToggle={() => toggle(attackFocus, setAttackFocus, v)}
              />
            );
          })}
        </div>
      </fieldset>

      {recommendedFocus.length > 0 && (
        <fieldset>
          <legend className="hud-label mb-2">
            Recommended Focus{" "}
            <span className="font-normal text-text-muted">
              — learned high-yield across past runs
            </span>
          </legend>
          <div className="flex flex-wrap gap-2">
            {recommendedFocus.map((r) => {
              const list = r.kind === "attack" ? attackFocus : techFocus;
              const setList =
                r.kind === "attack" ? setAttackFocus : setTechFocus;
              return (
                <Chip
                  key={`${r.kind}:${r.token}`}
                  label={r.token}
                  hint={`${compactOcc(r.occurrences)}×`}
                  checked={list.includes(r.token)}
                  onToggle={() => toggle(list, setList, r.token)}
                />
              );
            })}
          </div>
          <p className="mt-2 text-[11px] text-text-muted">
            Focuses the platform found high-yield across past engagements
            (validated-lesson occurrences). Selecting one loads its field-matured
            skill as a prior for this launch.
          </p>
        </fieldset>
      )}

      <Field label="Model" htmlFor="model">
        <select
          id="model"
          value={model}
          onChange={(e) => setModel(e.target.value)}
          className={inputClass}
        >
          <option value="">
            {defaultModel
              ? `default — adaptive · ${defaultModel}`
              : "default (orchestrator model)"}
          </option>
          {models.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>
      </Field>

      <ModelProviderManager onChange={loadModels} />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Field label="Noise" htmlFor="noise">
          <select
            id="noise"
            value={noise}
            onChange={(e) => setNoise(e.target.value as Noise)}
            className={inputClass}
          >
            {NOISE_OPTIONS.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Report Format" htmlFor="format">
          <select
            id="format"
            value={format}
            onChange={(e) => setFormat(e.target.value as Format)}
            className={inputClass}
          >
            {FORMAT_OPTIONS.map((fmt) => (
              <option key={fmt} value={fmt}>
                {fmt}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Max Severity" htmlFor="severity">
          <select
            id="severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity)}
            className={inputClass}
          >
            {SEVERITY_OPTIONS.map((s) => (
              <option key={s || "default"} value={s}>
                {s || "default"}
              </option>
            ))}
          </select>
        </Field>
      </div>

      {supportsSurface && surface !== "mobile" && (
        <label
          htmlFor="scope-host"
          className="flex cursor-pointer items-start gap-3 rounded-hud border border-border bg-surface p-3"
        >
          <input
            id="scope-host"
            type="checkbox"
            checked={scopeHost}
            onChange={(e) => setScopeHost(e.target.checked)}
            className="mt-0.5 h-4 w-4 accent-cyan"
          />
          <span className="flex flex-col gap-0.5">
            <span className="hud-label text-text-primary">
              Single-host lock (SCOPE=host)
            </span>
            <span className="text-xs text-text-muted">
              Assess ONLY this exact host — never enumerate or pivot to other
              subdomains. Goes deep on one host: paths, params, endpoints, APIs,
              auth &amp; business logic.
            </span>
          </span>
        </label>
      )}

      {activeSurface !== "mobile" && (
        <Field label="Known Paths / Endpoints (optional)" htmlFor="paths">
          <input
            id="paths"
            value={paths}
            onChange={(e) => setPaths(e.target.value)}
            placeholder="/e_receipt,/e_receipt/download,/api/v2/receipt-download"
            className={inputClass}
            autoComplete="off"
          />
          <p className="mt-1 text-xs text-text-muted">
            Endpoints you already know exist that a crawler may miss — the agent
            probes each directly and explores it deeply (PATHS flag).
          </p>
        </Field>
      )}

      {category === "bugbounty" && (
        <div className="space-y-4 border-l-2 border-amber/40 pl-4">
          <Field label="Program" htmlFor="program">
            <input
              id="program"
              value={program}
              onChange={(e) => setProgram(e.target.value)}
              placeholder="acme-corp"
              className={inputClass}
              autoComplete="off"
            />
          </Field>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="In-Scope Targets" htmlFor="targets">
              <input
                id="targets"
                value={targets}
                onChange={(e) => setTargets(e.target.value)}
                placeholder="*.acme.com,API:https://api.acme.com"
                className={inputClass}
                autoComplete="off"
              />
            </Field>
            <Field label="Out of Scope" htmlFor="out">
              <input
                id="out"
                value={out}
                onChange={(e) => setOut(e.target.value)}
                placeholder="payments.acme.com,10.0.0.0/8"
                className={inputClass}
                autoComplete="off"
              />
            </Field>
          </div>
          <Field label="Exclude (attacks / CWE)" htmlFor="exclude">
            <input
              id="exclude"
              value={exclude}
              onChange={(e) => setExclude(e.target.value)}
              placeholder="H1,clickjacking,self-xss"
              className={inputClass}
              autoComplete="off"
            />
          </Field>
          <Field label="Credentials (optional)" htmlFor="creds">
            <input
              id="creds"
              value={creds}
              onChange={(e) => setCreds(e.target.value)}
              placeholder="user:bob@test.com:P@ss1"
              className={inputClass}
              autoComplete="off"
            />
          </Field>
        </div>
      )}

      <div>
        <div className="mb-1.5 flex items-center justify-between">
          <span className="hud-label">CLI Preview</span>
          <CopyButton value={preview.replace(/^> /, "")} label="Copy" />
        </div>
        <pre
          aria-live="polite"
          className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-term-bg p-3 font-mono text-xs text-term-green"
        >
          {preview}
        </pre>
      </div>

      {!enabled && disabledReason && (
        <p className="font-mono text-xs text-amber">{disabledReason}</p>
      )}

      <Button
        type="submit"
        variant="primary"
        disabled={!valid || !enabled || pending}
      >
        <Rocket className="h-4 w-4" />
        {pending ? "Initiating…" : "Initiate Campaign"}
      </Button>
    </form>
  );
}

function Field({
  label,
  htmlFor,
  required,
  children,
}: {
  label: string;
  htmlFor: string;
  required?: boolean;
  children: ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="hud-label mb-1.5 block">
        {label}
        {required && <span className="text-cyan"> *</span>}
      </label>
      {children}
    </div>
  );
}

function ModeOption({
  label,
  checked,
  onSelect,
}: {
  label: string;
  checked: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      onClick={onSelect}
      className={
        "flex-1 border px-3 py-2 font-display text-xs uppercase tracking-wider transition-colors " +
        (checked
          ? "border-cyan bg-cyan/10 text-cyan"
          : "border-border text-text-sec hover:border-text-muted hover:text-text-primary")
      }
    >
      {label}
    </button>
  );
}

function Chip({
  label,
  checked,
  onToggle,
  hint,
}: {
  label: string;
  checked: boolean;
  onToggle: () => void;
  hint?: string;
}) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      onClick={onToggle}
      className={
        "border px-2.5 py-1 font-mono text-xs transition-colors " +
        (checked
          ? "border-cyan bg-cyan/10 text-cyan"
          : "border-border text-text-sec hover:border-text-muted hover:text-text-primary")
      }
    >
      {label}
      {hint ? (
        <span
          className="ml-1 rounded-sm bg-cyan/20 px-1 text-[10px] text-cyan"
          title={`learned yield: ${hint} across past runs`}
        >
          {hint}
        </span>
      ) : null}
    </button>
  );
}
