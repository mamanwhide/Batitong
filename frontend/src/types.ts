/**
 * Shared API types — mirror the shapes returned by mcp/api/http_server.py.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type CampaignStatus = "live" | "completed" | "failed" | "partial" | "stopped";
export type EngagementMode = "pentest" | "redteam" | "bugbounty";
/**
 * Finding lifecycle (lowest → highest). `unconfirmed` is a legacy alias for
 * `suspected` kept for backward compatibility with older records.
 */
export type FindingStatus =
  | "suspected"
  | "confirmed"
  | "exploited"
  | "post_exploited"
  | "cleaned_up"
  | "unconfirmed";

export interface Project {
  id: string;
  name: string;
  description?: string;
  created_at?: string;
  target_id?: string;
  tags?: string[];
}

export interface Target {
  id: string;
  project_id: string;
  host: string;
  ip: string;
  ports?: number[];
  technologies?: string[];
  os?: string;
  status?: string;
  risk_level?: string;
  first_seen?: string;
  last_seen?: string;
}

export interface CampaignStats {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  exploited: number;
  confirmed: number;
  suspected: number;
  post_exploited: number;
  cleaned_up: number;
  unconfirmed: number;
}

export interface RulesOfEngagement {
  engagement_mode?: string;
  exploitation_ceiling?: string;
  post_exploitation_allowed?: boolean;
  data_exfiltration_allowed?: boolean;
  require_canary_data?: boolean;
  require_cleanup?: boolean;
  require_audit_log?: boolean;
  destructive_actions?: string;
  notes?: string;
}

export interface FindingChain {
  id: string;
  name?: string;
  step?: number;
  parent?: string;
}

export interface FindingQualification {
  claimed_status?: string;
  final_status?: string;
  engagement_mode?: string;
  gate_warnings?: string[];
  verified_at?: string;
}

export interface CoverageDepthGap {
  id?: string;
  title?: string;
  category?: string;
  status?: string;
  cve?: string;
}

export interface CoverageFindingGap {
  title?: string;
  severity?: string;
  category?: string;
  endpoint?: string;
  prior_status?: string;
  current_status?: string;
  recipe_replayed?: boolean;
  missing_recipe?: string;
  prior_campaigns?: string[];
}

export interface CampaignCoverage {
  planes_discovered?: string[];
  planes_examined?: string[];
  breadth_gaps?: string[];
  memory_breadth_gaps?: string[];
  memory_finding_gaps?: CoverageFindingGap[];
  depth_gaps?: CoverageDepthGap[];
  chain_gaps?: CoverageDepthGap[];
  exploitation_gaps?: CoverageDepthGap[];
  coverage_pct?: number;
  complete?: boolean;
  engagement_mode?: string;
  exploitation_ceiling?: string;
}

/** A served evidence artifact (screenshot / redacted dump) for a campaign,
 *  cross-linked to the finding that references it. */
export interface EvidenceArtifact {
  filename: string;
  url: string;
  content_type: string;
  is_image: boolean;
  bytes: number;
  modified_at: string;
  finding_id: string;
  finding_title: string;
  severity: string;
}

/** One structured, de-duplicated exfiltration item parsed from a finding's
 *  evidence (an email, credential, secret, hash, file, URL or host). */
export interface LootItem {
  value: string;
  finding_id: string;
  finding_title: string;
  severity: string;
  /** Files & Data loot only: the raw in-container path recorded in evidence. */
  path?: string;
  /** Set when a saved artifact matches the file basename — view/download bytes. */
  url?: string;
  filename?: string;
  content_type?: string;
  is_image?: boolean;
  bytes?: number;
  /** Target URL of a remotely-exposed file (derived from its finding) — open or fetch. */
  source_url?: string;
}

export interface LootCategory {
  category: string;
  label: string;
  count: number;
  items: LootItem[];
}

export interface CampaignLoot {
  categories: LootCategory[];
  total: number;
}

/** An OBTAINED foothold from the compromise-state store (record_access): a
 *  credential / token / session / shell / host / key an agent actually used,
 *  plus what it grants and how far it reached. Cross-linked to its finding. */
export interface AccessItem {
  id: string;
  kind: string;
  value: string;
  obtained_from: string;
  scope: string;
  usable_for: string;
  privilege: string;
  times_seen: number;
  updated_at: string;
  finding_id: string;
  finding_title: string;
  severity: string;
}

/** An executed command / script that backed a finding — a reproducible proof
 *  step an agent ran (with a short output preview). */
export interface ExecutedCommand {
  command: string;
  output: string;
  ran_ok: boolean;
  finding_id: string;
  finding_title: string;
  severity: string;
  status: string;
}

export interface Campaign {
  id: string;
  project_id: string;
  target_id: string;
  session_id: string;
  status: CampaignStatus;
  raw_status: string;
  methodology: string;
  created_at: string;
  duration_seconds: number;
  overall_risk: string;
  target_host: string;
  target_ip: string;
  engagement_mode?: EngagementMode | string;
  roe?: RulesOfEngagement;
  stats: CampaignStats;
  open_vulns: number;
  report_path: string;
  executive_summary: string;
  coverage?: CampaignCoverage;
}

export interface Vulnerability {
  id: string;
  campaign_id: string;
  title: string;
  severity: Severity;
  cvss_score?: number;
  cvss_vector?: string;
  category?: string;
  status: FindingStatus;
  description?: string;
  endpoint?: string;
  discovered_by_agent?: string;
  remediation?: string;
  evidence_commands?: string[];
  evidence_logs?: string;
  evidence_explanation?: string;
  evidence_payloads?: string[];
  evidence_screenshots?: string[];
  evidence_extracted_data?: string;
  cve?: string;
  mitre_attack_id?: string;
  mitre_attack_name?: string;
  iso27001_control?: string;
  raw_request?: string;
  raw_response?: string;
  discovered_at?: string;
  node_id?: string;
  chain?: FindingChain;
  qualification?: FindingQualification;
  /** Severity the finding WOULD carry if its claimed impact were proven — set
   *  by the server's proof-gate when a Critical claim is capped pending proof. */
  potential_severity?: Severity;
  /** Server flag: public-by-design / hardening-hygiene issue floored to low. */
  hygiene?: boolean;
}

export type InfraNodeType =
  | "target"
  | "host"
  | "service"
  | "application"
  | "technology"
  | "plugin"
  | "theme"
  | "endpoint"
  | "tool_exposed"
  | "file_exposed"
  | "service_internal"
  | "os";

export interface InfraNode {
  id: string;
  node_type: InfraNodeType;
  label: string;
  host?: string;
  ip?: string;
  port?: number;
  protocol?: string;
  service?: string;
  technology?: string;
  version?: string;
  risk_level?: string;
  parent_node_id?: string;
  vulnerability_ids?: string[];
  campaign_id: string;
}

export interface ReportSummary {
  filename: string;
  size_bytes: number;
  created_at: string;
}

/** Server-side aggregate over all findings (or one campaign) for the analytics
 *  band — not capped by page size. */
export interface FindingsSummary {
  total: number;
  severity: Record<Severity, number>;
  status: Record<string, number>;
  posture: Record<Severity, { open: number; exploited: number }>;
  categories: { key: string; count: number }[];
  agents: { key: string; count: number }[];
  avg_cvss: number;
  hosts: number;
  exploited: number;
}

export interface ReportContent {
  filename: string;
  content: string;
  created_at: string;
}

export interface HealthStatus {
  healthy: boolean;
  data_dir_exists: boolean;
  launch_script_available: boolean;
  counts: {
    projects: number;
    targets: number;
    campaigns: number;
  };
}

export interface Paged<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

// ---------------------------------------------------------------------------
// Mobile Offsec — ADB device bridge types
// ---------------------------------------------------------------------------

export type DeviceState = "device" | "offline" | "unauthorized" | "no permissions" | string;

export interface AdbDevice {
  serial: string;
  state: DeviceState;
  model: string;
  product: string;
  transport: string;
  /** null = not yet checked; true/false = result of `adb shell id` uid=0 check */
  rooted: boolean | null;
  /** null = not yet checked; true = frida-server process detected */
  frida_ready: boolean | null;
  /** Error string if adb itself failed (e.g. not installed in container) */
  error?: string;
  hint?: string;
}

export type MobileInputType = "tap" | "swipe" | "keyevent" | "text";

export interface MobileInputRequest {
  type: MobileInputType;
  x?: number;
  y?: number;
  x2?: number;
  y2?: number;
  duration?: number;
  keycode?: number;
  text?: string;
}

// ---------------------------------------------------------------------------
// Mobile Offsec — uploaded APK/IPA artifact analysis
// ---------------------------------------------------------------------------

/** Record returned after uploading an app artifact (POST /mobile/upload). */
export interface MobileUpload {
  upload_id: string;
  filename: string;
  original_filename: string;
  platform: "android" | "ios";
  size: number;
  sha256: string;
  uploaded_at: string;
  /** Path the agent uses inside the batitong toolbox (e.g. /uploads/<id>/app.apk) */
  container_path: string;
}

/** Response from launching an analysis of an uploaded artifact. */
export interface MobileAnalyzeResponse {
  status: string;
  launch_id: string;
  pid: number;
  prompt: string;
  upload_id: string;
  message: string;
}

// ---------------------------------------------------------------------------
// Knowledge graph (Mission Control) — agents / skills / tools / learned lessons
// ---------------------------------------------------------------------------

export type KgNodeType =
  | "core"
  | "mode"
  | "agent"
  | "skill"
  | "tool"
  | "mcp"
  | "lesson";

export interface KgNode {
  id: string;
  type: KgNodeType;
  label: string;
  group?: string;
  meta?: Record<string, unknown>;
}

export interface KgEdge {
  source: string;
  target: string;
  kind: string;
}

export interface KgStats {
  modes: number;
  agents: number;
  skills: number;
  synthesized_skills: number;
  learned_skills: number;
  tools: number;
  mcp_servers: number;
  lessons: number;
  lessons_validated: number;
  lessons_by_scope: Record<string, number>;
  nodes: number;
  edges: number;
}

export interface KnowledgeGraphData {
  nodes: KgNode[];
  edges: KgEdge[];
  stats: KgStats;
}

export interface ModelRoutingEntry {
  model: string;
  score: number;
  eff_score?: number;
  reliability?: number;
  recency?: number;
  confidence?: number;
  failures?: number;
  routed?: boolean;
  runs: number;
  findings: number;
  confirmed_plus: number;
  exploited_plus: number;
  last_used: string;
}

export interface ModelRoutingData {
  scopes: Record<string, ModelRoutingEntry[]>;
  min_runs_to_route: number;
}
