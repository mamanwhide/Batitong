import { useCallback, useMemo } from "react";
import ReactFlow, {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MiniMap,
  Position,
  type Edge,
  type Node,
  type NodeMouseHandler,
  type NodeProps,
} from "reactflow";
import "reactflow/dist/style.css";
import type { InfraNode, InfraNodeType, Severity, Vulnerability } from "@/types";
import { EmptyState } from "@/components/ui/States";
import { normalizeSeverity } from "@/lib/severity";
import { Network } from "lucide-react";

interface InfraGraphProps {
  nodes: InfraNode[];
  /** Findings attached to the graph as severity-colored nodes. */
  findings?: Vulnerability[];
  /** Animate edges for live campaigns (disabled under reduced-motion). */
  animated?: boolean;
  /** Open a finding when its node is clicked. */
  onSelectFinding?: (finding: Vulnerability) => void;
}

const TYPE_COLOR: Record<string, string> = {
  target: "var(--cyan)",
  host: "var(--cyan)",
  os: "var(--amber)",
  service: "var(--text-sec)",
  service_internal: "var(--amber)",
  application: "var(--green)",
  technology: "var(--green)",
  plugin: "var(--green)",
  theme: "var(--green)",
  endpoint: "var(--text-sec)",
  tool_exposed: "var(--red)",
  file_exposed: "var(--red)",
};

const TYPE_LABEL: Record<string, string> = {
  target: "TARGET",
  host: "HOST",
  os: "OS",
  service: "SERVICE",
  service_internal: "INTERNAL SVC",
  application: "APP",
  technology: "TECH",
  plugin: "PLUGIN",
  theme: "THEME",
  endpoint: "ENDPOINT",
  tool_exposed: "EXPOSED TOOL",
  file_exposed: "EXPOSED FILE",
};

const SEV_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  info: "var(--sev-info)",
};

const SEV_HEX: Record<Severity, string> = {
  critical: "#ff4256",
  high: "#ff8a3d",
  medium: "#ffc53d",
  low: "#34d17f",
  info: "#98a1af",
};

const TYPE_HEX: Record<string, string> = {
  target: "#ff4256",
  host: "#ff4256",
  os: "#ffab2e",
  service: "#8fa3b3",
  application: "#34d17f",
  technology: "#34d17f",
};

function colorForType(type: string): string {
  return TYPE_COLOR[type] ?? "var(--text-sec)";
}

/** Custom chamfered HUD node, colored + labelled by node type. */
function InfraFlowNode({ data }: NodeProps<{ node: InfraNode; vulnCount: number }>) {
  const n = data.node;
  const type = (n.node_type || "service") as InfraNodeType;
  const color = colorForType(type);

  const sub =
    n.node_type === "service" || n.node_type === "service_internal"
      ? [n.port && `:${n.port}`, n.protocol, n.technology || n.service]
          .filter(Boolean)
          .join(" ")
      : n.node_type === "technology" ||
          n.node_type === "plugin" ||
          n.node_type === "theme" ||
          n.node_type === "application"
        ? [n.technology || n.service, n.version].filter(Boolean).join(" ")
        : n.host || n.ip || "";

  return (
    <div
      className="hud-panel min-w-[150px] max-w-[230px] px-3 py-2"
      style={{ borderColor: color }}
    >
      <Handle type="target" position={Position.Top} className="!bg-border" />
      <div className="flex items-center justify-between gap-2">
        <span
          className="block font-mono text-[0.5625rem] uppercase tracking-widest"
          style={{ color }}
        >
          {TYPE_LABEL[type] ?? "NODE"}
        </span>
        {data.vulnCount > 0 && (
          <span
            className="shrink-0 rounded-sm px-1 font-mono text-[0.5625rem] font-bold text-bg"
            style={{ background: "var(--amber)" }}
            title={`${data.vulnCount} finding(s) attached`}
          >
            {data.vulnCount}
          </span>
        )}
      </div>
      <span className="block truncate font-display text-xs uppercase tracking-wide text-text-primary">
        {n.label || "—"}
      </span>
      {sub && (
        <span className="block truncate font-mono text-[0.625rem] text-text-muted">
          {sub}
        </span>
      )}
      <Handle type="source" position={Position.Bottom} className="!bg-border" />
    </div>
  );
}

/** Finding node — severity-colored, opens the finding drawer on click. */
function FindingFlowNode({ data }: NodeProps<{ finding: Vulnerability; sev: Severity }>) {
  const v = data.finding;
  const color = SEV_COLOR[data.sev];
  return (
    <div
      className="hud-panel min-w-[150px] max-w-[230px] cursor-pointer px-3 py-2 transition-shadow hover:shadow-hud"
      style={{ borderColor: color }}
    >
      <Handle type="target" position={Position.Top} className="!bg-border" />
      <span
        className="block font-mono text-[0.5625rem] font-bold uppercase tracking-widest"
        style={{ color }}
      >
        {data.sev}
      </span>
      <span className="block truncate font-display text-xs uppercase tracking-wide text-text-primary">
        {v.title || "—"}
      </span>
      {v.endpoint && (
        <span className="block truncate font-mono text-[0.625rem] text-text-muted">
          {v.endpoint}
        </span>
      )}
    </div>
  );
}

const nodeTypes = { infra: InfraFlowNode, finding: FindingFlowNode };

const DEFAULT_PORTS: Record<string, number> = {
  http: 80,
  https: 443,
  ws: 80,
  wss: 443,
  ssh: 22,
  ftp: 21,
  ftps: 990,
  smtp: 25,
  telnet: 23,
  rdp: 3389,
  ldap: 389,
  ldaps: 636,
  mysql: 3306,
  postgres: 5432,
  postgresql: 5432,
  redis: 6379,
  mongodb: 27017,
};

interface ParsedEndpoint {
  host?: string;
  port?: number;
  scheme?: string;
}

/** Split a finding endpoint like `http://10.0.0.1:8787/x` into host/port/scheme. */
function parseEndpoint(ep?: string): ParsedEndpoint {
  if (!ep) return {};
  let s = ep.trim();
  let scheme: string | undefined;
  const m = s.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (m) {
    scheme = m[1].toLowerCase();
    s = s.slice(m[0].length);
  }
  s = s.split(/[/?#]/)[0] ?? s; // drop path / query / fragment
  const at = s.lastIndexOf("@");
  if (at >= 0) s = s.slice(at + 1); // drop userinfo

  let host = s;
  let port: number | undefined;
  if (s.startsWith("[")) {
    // IPv6 literal: [::1]:8080
    const idx = s.indexOf("]");
    if (idx >= 0) {
      host = s.slice(0, idx + 1);
      const rest = s.slice(idx + 1);
      if (rest.startsWith(":") && /^\d+$/.test(rest.slice(1))) port = Number(rest.slice(1));
    }
  } else {
    const ci = s.lastIndexOf(":");
    if (ci >= 0 && /^\d+$/.test(s.slice(ci + 1))) {
      host = s.slice(0, ci);
      port = Number(s.slice(ci + 1));
    }
  }
  if (port === undefined && scheme && DEFAULT_PORTS[scheme] !== undefined) {
    port = DEFAULT_PORTS[scheme];
  }
  return { host: host || undefined, port, scheme };
}

function serviceLabel(p: ParsedEndpoint): string {
  const proto = p.scheme ? p.scheme.toUpperCase() : "SERVICE";
  return p.port !== undefined ? `${proto} :${p.port}` : proto;
}

/**
 * Build the network jejaring shown by the graph.
 *
 * Real infra nodes (target/host/service/app pushed by the agent) are kept as-is.
 * When a finding is not explicitly linked to a node (``node_id`` empty — the
 * common case), we derive the chain target → host → service:port from the
 * finding's ``endpoint`` and synthesize the missing host/service nodes, so
 * findings group under the service they were found on instead of hanging
 * straight off the target.
 */
function deriveNetwork(
  nodes: InfraNode[],
  findings: Vulnerability[],
): { nodes: InfraNode[]; attach: Map<string, string> } {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const attach = new Map<string, string>(); // findingId -> infra node id
  const campaignId = nodes[0]?.campaign_id ?? findings[0]?.campaign_id ?? "";

  let rootNode =
    nodes.find((n) => n.node_type === "target") ??
    nodes.find((n) => !n.parent_node_id || !byId.has(n.parent_node_id));

  const synth: InfraNode[] = [];

  // No infra at all but we have findings → synthesize a root target.
  if (!rootNode && findings.length) {
    const hostCount = new Map<string, number>();
    for (const f of findings) {
      const { host } = parseEndpoint(f.endpoint);
      if (host) hostCount.set(host, (hostCount.get(host) ?? 0) + 1);
    }
    const topHost = [...hostCount.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
    rootNode = {
      id: "synthetic:target",
      node_type: "target",
      label: topHost ?? "TARGET",
      campaign_id: campaignId,
    };
    synth.push(rootNode);
  }

  const rootId = rootNode?.id;
  const rootLabel = (rootNode?.label || "").toLowerCase();
  const hostNodeByName = new Map<string, string>();
  const serviceNodeByKey = new Map<string, string>();

  // Pre-seed maps from real nodes so we reuse rather than duplicate them.
  for (const n of nodes) {
    if (n.node_type === "host") {
      const key = (n.host || n.ip || n.label || "").toLowerCase();
      if (key) hostNodeByName.set(key, n.id);
    } else if (
      n.node_type === "service" ||
      n.node_type === "service_internal" ||
      n.node_type === "application"
    ) {
      const hk = (n.host || n.ip || "").toLowerCase();
      if (n.port !== undefined) serviceNodeByKey.set(`${hk}|${n.port}`, n.id);
    }
  }

  for (const f of findings) {
    // 1. Explicit agent-provided link always wins.
    if (f.node_id && byId.has(f.node_id)) {
      attach.set(f.id, f.node_id);
      continue;
    }

    const parsed = parseEndpoint(f.endpoint);

    // 2. No usable endpoint → hang off the root.
    if (!parsed.host && parsed.port === undefined && !parsed.scheme) {
      if (rootId) attach.set(f.id, rootId);
      continue;
    }

    // 3. Resolve / create the host tier (skip when host === target).
    let hostId = rootId;
    const hostKey = (parsed.host || "").toLowerCase();
    if (parsed.host && hostKey !== rootLabel) {
      const existing = hostNodeByName.get(hostKey);
      if (existing) {
        hostId = existing;
      } else {
        const id = `synthetic:host:${hostKey}`;
        synth.push({
          id,
          node_type: "host",
          label: parsed.host,
          host: parsed.host,
          parent_node_id: rootId,
          campaign_id: campaignId,
        });
        hostNodeByName.set(hostKey, id);
        hostId = id;
      }
    }

    // 4. Resolve / create the service tier (grouped by host + port).
    const svcKey = `${hostKey}|${parsed.port ?? parsed.scheme ?? "svc"}`;
    let svcId = serviceNodeByKey.get(svcKey);
    if (!svcId) {
      svcId = `synthetic:svc:${svcKey}`;
      synth.push({
        id: svcId,
        node_type: "service",
        label: serviceLabel(parsed),
        host: parsed.host,
        port: parsed.port,
        protocol: parsed.scheme,
        service: parsed.scheme,
        parent_node_id: hostId,
        campaign_id: campaignId,
      });
      serviceNodeByKey.set(svcKey, svcId);
    }
    attach.set(f.id, svcId);
  }

  return { nodes: [...nodes, ...synth], attach };
}

/**
 * Tidy top-down tree layout (parents centered over their children) covering
 * both infra nodes and finding leaves. Returns x/y positions keyed by node id
 * (findings keyed as ``finding:<id>``).
 */
function layoutTree(
  graphNodes: InfraNode[],
  findings: Vulnerability[],
  attach: Map<string, string>,
): Map<string, { x: number; y: number }> {
  const COL = 240;
  const ROW = 150;
  const byId = new Map(graphNodes.map((n) => [n.id, n]));
  const children = new Map<string, string[]>();
  const roots: string[] = [];

  const addChild = (parent: string, child: string) => {
    const arr = children.get(parent);
    if (arr) arr.push(child);
    else children.set(parent, [child]);
  };

  for (const n of graphNodes) {
    const p = n.parent_node_id && byId.has(n.parent_node_id) ? n.parent_node_id : null;
    if (p) addChild(p, n.id);
    else roots.push(n.id);
  }
  for (const f of findings) {
    const p = attach.get(f.id);
    if (p) addChild(p, `finding:${f.id}`);
    else roots.push(`finding:${f.id}`);
  }

  const pos = new Map<string, { x: number; y: number }>();
  const visited = new Set<string>();
  let leaf = 0;

  const dfs = (id: string, depth: number): number => {
    if (visited.has(id)) return pos.get(id)?.x ?? 0;
    visited.add(id);
    const kids = children.get(id) ?? [];
    let x: number;
    if (kids.length === 0) {
      x = leaf * COL;
      leaf += 1;
    } else {
      const xs = kids.map((k) => dfs(k, depth + 1));
      x = (Math.min(...xs) + Math.max(...xs)) / 2;
    }
    pos.set(id, { x, y: depth * ROW });
    return x;
  };

  roots.forEach((r) => dfs(r, 0));
  return pos;
}

/**
 * Infrastructure topology + findings rendered with React Flow.
 *
 * Infra nodes are laid out in tiers by parent-chain depth. Findings are drawn
 * in a tier below, each linked to the infra node it was discovered on
 * (``finding.node_id``) — or to the root target when no node link exists — so
 * the graph shows the relationship between recon components and findings.
 */
export function InfraGraph({
  nodes,
  findings = [],
  animated,
  onSelectFinding,
}: InfraGraphProps) {
  const reducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

  const { flowNodes, flowEdges } = useMemo(() => {
    // Derive the network (synthesize host/service tiers from endpoints).
    const { nodes: graphNodes, attach } = deriveNetwork(nodes, findings);
    const byId = new Map(graphNodes.map((n) => [n.id, n]));
    const pos = layoutTree(graphNodes, findings, attach);

    // Count findings attached to each infra node (for the node badge).
    const vulnCountByNode = new Map<string, number>();
    for (const f of findings) {
      const nid = attach.get(f.id);
      if (nid) vulnCountByNode.set(nid, (vulnCountByNode.get(nid) ?? 0) + 1);
    }

    const flowNodes: Node[] = graphNodes.map((n) => ({
      id: n.id,
      type: "infra",
      position: pos.get(n.id) ?? { x: 0, y: 0 },
      data: { node: n, vulnCount: vulnCountByNode.get(n.id) ?? 0 },
      draggable: true,
    }));

    const flowEdges: Edge[] = [];
    for (const n of graphNodes) {
      if (n.parent_node_id && byId.has(n.parent_node_id)) {
        const synthetic = n.id.startsWith("synthetic:");
        flowEdges.push({
          id: `${n.parent_node_id}->${n.id}`,
          source: n.parent_node_id,
          target: n.id,
          animated: !!animated && !reducedMotion,
          style: {
            stroke: "var(--border)",
            strokeWidth: 1.5,
            ...(synthetic ? { strokeDasharray: "2 4" } : {}),
          },
        });
      }
    }

    findings.forEach((f) => {
      const sev = normalizeSeverity(f.severity) as Severity;
      const fid = `finding:${f.id}`;
      flowNodes.push({
        id: fid,
        type: "finding",
        position: pos.get(fid) ?? { x: 0, y: 0 },
        data: { finding: f, sev },
        draggable: true,
      });
      const parentId = attach.get(f.id);
      if (parentId) {
        flowEdges.push({
          id: `${parentId}->${fid}`,
          source: parentId,
          target: fid,
          animated: !!animated && !reducedMotion,
          style: { stroke: SEV_COLOR[sev], strokeWidth: 1.5, strokeDasharray: "4 3" },
        });
      }
    });

    return { flowNodes, flowEdges };
  }, [nodes, findings, animated, reducedMotion]);

  const onNodeClick = useCallback<NodeMouseHandler>(
    (_event, node) => {
      if (node.type === "finding" && onSelectFinding) {
        onSelectFinding((node.data as { finding: Vulnerability }).finding);
      }
    },
    [onSelectFinding],
  );

  if (nodes.length === 0 && findings.length === 0) {
    return (
      <EmptyState
        icon={<Network className="h-8 w-8" />}
        title="NO INFRASTRUCTURE"
        message="Discovered hosts, services, technologies, and findings will map here."
      />
    );
  }

  return (
    <div className="h-[560px] w-full">
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        nodeTypes={nodeTypes}
        onNodeClick={onNodeClick}
        fitView
        proOptions={{ hideAttribution: true }}
        minZoom={0.2}
        maxZoom={1.5}
        nodesConnectable={false}
        nodesDraggable
        elementsSelectable
      >
        <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#9aa1aa" />
        <Controls className="!border-border" showInteractive={false} />
        <MiniMap
          pannable
          zoomable
          maskColor="rgba(5, 9, 13, 0.7)"
          style={{ background: "var(--surface-alt)", border: "1px solid var(--border)" }}
          nodeColor={(node) => {
            if (node.type === "finding") {
              const sev = (node.data?.sev ?? "info") as Severity;
              return SEV_HEX[sev] ?? "#98a1af";
            }
            const t = (node.data?.node?.node_type ?? "service") as string;
            return TYPE_HEX[t] ?? "#98a1af";
          }}
        />
      </ReactFlow>
    </div>
  );
}

export default InfraGraph;
