/**
 * KnowledgeGraphPanel — a live, force-directed knowledge graph of the platform's
 * REAL capabilities: the orchestrator core, the 3 engagement-mode orchestrators,
 * every specialist agent, every SKILL.md skill, the batitong MCP toolbox + its
 * tools, extra MCP servers (e.g. Burp), and — highlighted in magenta — the
 * LESSONS the platform mines from its own runs (the self-improvement loopback).
 *
 * Two render modes on one canvas (no graph library, dependency-free):
 *   - 2D: pan / zoom / drag-node.
 *   - 3D: a true perspective projection with orbit-drag + gentle auto-rotate and
 *         depth-scaled size / glow / opacity for real depth.
 *
 * LIVE: polls every 30 s (and on window focus). When skills change or new
 * lessons are mined, the graph updates INCREMENTALLY — existing nodes keep their
 * position and new nodes grow in near their neighbours, so you can watch the
 * knowledge base expand instead of a jarring re-layout.
 */
import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { useQuery } from "@tanstack/react-query";
import { Brain, Crosshair, Orbit, RefreshCw, Sparkles, Sprout } from "lucide-react";
import { knowledgeGraphApi } from "@/api/system";
import { LoadingState, ErrorState } from "@/components/ui/States";
import type { KgNode, KgNodeType, KnowledgeGraphData } from "@/types";

// ---------------------------------------------------------------------------
// Visual language
// ---------------------------------------------------------------------------
interface TypeStyle {
  color: string;
  r: number;
  glow: number;
  label: string;
}
const TYPE_STYLE: Record<KgNodeType, TypeStyle> = {
  core: { color: "#eef2f6", r: 15, glow: 2.8, label: "Core" },
  mode: { color: "#ff9a3d", r: 11, glow: 2.3, label: "Modes" },
  agent: { color: "#ff4256", r: 8, glow: 2.1, label: "Agents" },
  mcp: { color: "#a486e0", r: 9.5, glow: 2.3, label: "MCP" },
  skill: { color: "#8fa3b3", r: 5.5, glow: 1.9, label: "Skills" },
  tool: { color: "#59b0c4", r: 4.5, glow: 1.7, label: "Tools" },
  lesson: { color: "#ff6fae", r: 4.5, glow: 2.2, label: "Learned" },
};
const TYPE_ORDER: KgNodeType[] = [
  "core",
  "mode",
  "agent",
  "skill",
  "tool",
  "mcp",
  "lesson",
];

const EDGE_LEN: Record<string, number> = {
  mode: 64,
  dispatch: 96,
  "uses-skill": 74,
  "has-tool": 40,
  "uses-mcp": 58,
  mcp: 74,
  learned: 44,
};
const SEED_RING: Record<KgNodeType, number> = {
  core: 0,
  mode: 120,
  mcp: 150,
  agent: 250,
  tool: 320,
  skill: 430,
  lesson: 540,
};
const CAM_DIST = 1500; // 3D camera distance

function hexToRgba(hex: string, a: number): string {
  const h = hex.replace("#", "");
  const n = parseInt(
    h.length === 3
      ? h
          .split("")
          .map((c) => c + c)
          .join("")
      : h,
    16,
  );
  return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

function glowSprite(color: string): HTMLCanvasElement {
  const s = 64;
  const c = document.createElement("canvas");
  c.width = c.height = s;
  const g = c.getContext("2d")!;
  const grd = g.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
  grd.addColorStop(0, hexToRgba(color, 0.95));
  grd.addColorStop(0.35, hexToRgba(color, 0.3));
  grd.addColorStop(1, hexToRgba(color, 0));
  g.fillStyle = grd;
  g.fillRect(0, 0, s, s);
  return c;
}

type Mode = "2d" | "3d";

interface SimNode {
  id: string;
  node: KgNode;
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
  vz: number;
  r: number;
  color: string;
  type: KgNodeType;
  deg: number;
  phase: number;
  synthesized: boolean;
  learned: boolean;
  // transient per-frame projection
  sx: number;
  sy: number;
  pk: number; // perspective size factor (1 in 2D)
  near: number; // 0..1 depth brightness (1 in 2D)
}
interface SimEdge {
  s: SimNode;
  t: SimNode;
  kind: string;
  len: number;
}

export function KnowledgeGraphPanel() {
  const query = useQuery({
    queryKey: ["knowledge-graph"],
    queryFn: knowledgeGraphApi.get,
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
    staleTime: 15_000,
  });

  const [hidden, setHidden] = useState<Set<KgNodeType>>(new Set());
  const hiddenRef = useRef(hidden);
  hiddenRef.current = hidden;
  const [mode, setMode] = useState<Mode>("2d");
  const modeRef = useRef<Mode>(mode);

  const toggleType = (t: KgNodeType) =>
    setHidden((prev) => {
      const next = new Set(prev);
      if (next.has(t)) {
        next.delete(t);
      } else {
        next.add(t);
      }
      return next;
    });

  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const simNodesRef = useRef<SimNode[]>([]);
  const simEdgesRef = useRef<SimEdge[]>([]);
  const adjRef = useRef<Map<string, Set<string>>>(new Map());
  const posRef = useRef<Map<string, { x: number; y: number; z: number }>>(
    new Map(),
  );
  const viewRef = useRef({ scale: 0.6, ox: 0, oy: 0 });
  const camRef = useRef({ yaw: 0.7, pitch: 0.48, zoom: 1, ox: 0, oy: 0 });
  const alphaRef = useRef(1);
  const hoverRef = useRef<SimNode | null>(null);
  const dragRef = useRef<SimNode | null>(null);
  const panRef = useRef<{ x: number; y: number } | null>(null);
  const orbitRef = useRef<{ x: number; y: number } | null>(null);
  const idleRef = useRef(0);
  const mouseRef = useRef({ x: 0, y: 0 });
  const spritesRef = useRef<Map<string, HTMLCanvasElement>>(new Map());
  const rafRef = useRef<number>(0);
  const fittedRef = useRef(false);

  const data: KnowledgeGraphData | undefined = query.data;
  const signature = useMemo(
    () =>
      data
        ? `${data.nodes.length}:${data.edges.length}:${data.stats.lessons}`
        : "",
    [data],
  );

  // Frame the whole graph for the current mode.
  const resetView = useCallback(() => {
    const nodes = simNodesRef.current;
    const canvas = canvasRef.current;
    if (!nodes.length || !canvas) return;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    const vis = nodes.filter((n) => !hiddenRef.current.has(n.type));
    if (!vis.length) return;
    if (modeRef.current === "3d") {
      let maxR = 1;
      for (const n of vis) maxR = Math.max(maxR, Math.hypot(n.x, n.y, n.z));
      const cam = camRef.current;
      cam.yaw = 0.7;
      cam.pitch = 0.48;
      cam.ox = 0;
      cam.oy = 0;
      cam.zoom = Math.max(0.4, Math.min(2.2, (Math.min(w, h) * 0.42) / maxR));
    } else {
      let minX = Infinity,
        minY = Infinity,
        maxX = -Infinity,
        maxY = -Infinity;
      for (const n of vis) {
        minX = Math.min(minX, n.x);
        minY = Math.min(minY, n.y);
        maxX = Math.max(maxX, n.x);
        maxY = Math.max(maxY, n.y);
      }
      const pad = 60;
      const scale = Math.min(
        (w - pad * 2) / Math.max(80, maxX - minX),
        (h - pad * 2) / Math.max(80, maxY - minY),
        2.4,
      );
      const v = viewRef.current;
      v.scale = Math.max(0.3, scale);
      v.ox = w / 2 - ((minX + maxX) / 2) * v.scale;
      v.oy = h / 2 - ((minY + maxY) / 2) * v.scale;
    }
  }, []);

  // Build / incrementally update the simulation when the graph changes.
  useEffect(() => {
    if (!data) return;
    const sprites = spritesRef.current;
    for (const t of TYPE_ORDER)
      if (!sprites.has(t)) sprites.set(t, glowSprite(TYPE_STYLE[t].color));

    const prevPos = posRef.current;
    const isUpdate = prevPos.size > 0;
    const is3d = modeRef.current === "3d";

    const deg = new Map<string, number>();
    for (const e of data.edges) {
      deg.set(e.source, (deg.get(e.source) ?? 0) + 1);
      deg.set(e.target, (deg.get(e.target) ?? 0) + 1);
    }

    const byId = new Map<string, SimNode>();
    const sim: SimNode[] = data.nodes.map((node) => {
      const st = TYPE_STYLE[node.type];
      const d = deg.get(node.id) ?? 1;
      const s: SimNode = {
        id: node.id,
        node,
        x: 0,
        y: 0,
        z: 0,
        vx: 0,
        vy: 0,
        vz: 0,
        r: st.r + Math.min(7, Math.sqrt(d) * 1.3),
        color: st.color,
        type: node.type,
        deg: d,
        phase: Math.random() * Math.PI * 2,
        synthesized: node.type === "skill" && !!(node.meta as Record<string, unknown> | undefined)?.synthesized,
        learned: node.type === "skill" && !!(node.meta as Record<string, unknown> | undefined)?.learned,
        sx: 0,
        sy: 0,
        pk: 1,
        near: 1,
      };
      byId.set(node.id, s);
      return s;
    });

    // edges + adjacency
    const edges: SimEdge[] = [];
    const adj = new Map<string, Set<string>>();
    for (const e of data.edges) {
      const s = byId.get(e.source);
      const t = byId.get(e.target);
      if (!s || !t) continue;
      edges.push({ s, t, kind: e.kind, len: EDGE_LEN[e.kind] ?? 70 });
      if (!adj.has(e.source)) adj.set(e.source, new Set());
      if (!adj.has(e.target)) adj.set(e.target, new Set());
      adj.get(e.source)!.add(e.target);
      adj.get(e.target)!.add(e.source);
    }

    // positions: reuse prior for existing nodes, seed new ones near a neighbour
    for (const s of sim) {
      const prev = prevPos.get(s.id);
      if (prev) {
        s.x = prev.x;
        s.y = prev.y;
        s.z = prev.z;
        continue;
      }
      let seeded = false;
      const nbrs = adj.get(s.id);
      if (nbrs) {
        for (const nb of nbrs) {
          const p = prevPos.get(nb);
          if (p) {
            s.x = p.x + (Math.random() - 0.5) * 70;
            s.y = p.y + (Math.random() - 0.5) * 70;
            s.z = is3d ? p.z + (Math.random() - 0.5) * 70 : 0;
            seeded = true;
            break;
          }
        }
      }
      if (!seeded) {
        const ring = SEED_RING[s.type] ?? 400;
        const a = Math.random() * Math.PI * 2;
        const b = Math.random() * Math.PI - Math.PI / 2;
        s.x = Math.cos(a) * ring + (Math.random() - 0.5) * 60;
        s.y = Math.sin(a) * ring + (Math.random() - 0.5) * 60;
        s.z = is3d ? Math.sin(b) * ring * 0.6 : 0;
      }
    }
    const core = byId.get("core:batitong");
    if (core && !prevPos.has(core.id)) {
      core.x = 0;
      core.y = 0;
      core.z = 0;
    }

    simNodesRef.current = sim;
    simEdgesRef.current = edges;
    adjRef.current = adj;
    // gentle re-heat for updates (existing layout preserved), full for first build
    alphaRef.current = isUpdate ? 0.45 : 1;
    if (!isUpdate) fittedRef.current = false;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);

  // React to 2D/3D toggle.
  useEffect(() => {
    modeRef.current = mode;
    const nodes = simNodesRef.current;
    if (mode === "3d" && nodes.length) {
      const flat = nodes.every((n) => Math.abs(n.z) < 1);
      if (flat)
        for (const n of nodes) {
          n.z = (Math.random() - 0.5) * (SEED_RING[n.type] ?? 300) * 0.7;
          n.vz = 0;
        }
    }
    alphaRef.current = Math.max(alphaRef.current, 0.7);
    fittedRef.current = false;
    resetView();
  }, [mode, resetView]);

  // Simulation + render loop.
  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext("2d")!;

    const resize = () => {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const w = container.clientWidth;
      const h = container.clientHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (fittedRef.current) resetView();
      else {
        viewRef.current.ox = w / 2;
        viewRef.current.oy = h / 2;
      }
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(container);

    const step = () => {
      const nodes = simNodesRef.current;
      const edges = simEdgesRef.current;
      const a = alphaRef.current;
      if (a < 0.02) return;
      const use3 = modeRef.current === "3d";
      for (let i = 0; i < nodes.length; i++) {
        const n1 = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const n2 = nodes[j];
          let dx = n1.x - n2.x;
          let dy = n1.y - n2.y;
          const dz = use3 ? n1.z - n2.z : 0;
          let d2 = dx * dx + dy * dy + dz * dz;
          if (d2 < 0.01) {
            dx = Math.random() - 0.5;
            dy = Math.random() - 0.5;
            d2 = 1;
          }
          const d = Math.sqrt(d2);
          const f = (2100 * a) / d2 / d;
          n1.vx += dx * f;
          n1.vy += dy * f;
          n2.vx -= dx * f;
          n2.vy -= dy * f;
          if (use3) {
            n1.vz += dz * f;
            n2.vz -= dz * f;
          }
        }
      }
      for (const e of edges) {
        const dx = e.t.x - e.s.x;
        const dy = e.t.y - e.s.y;
        const dz = use3 ? e.t.z - e.s.z : 0;
        const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
        const f = (d - e.len) * 0.045 * a;
        const fx = (dx / d) * f;
        const fy = (dy / d) * f;
        e.s.vx += fx;
        e.s.vy += fy;
        e.t.vx -= fx;
        e.t.vy -= fy;
        if (use3) {
          const fz = (dz / d) * f;
          e.s.vz += fz;
          e.t.vz -= fz;
        }
      }
      for (const n of nodes) {
        if (n === dragRef.current) {
          n.vx = n.vy = n.vz = 0;
          continue;
        }
        n.vx += -n.x * 0.018 * a;
        n.vy += -n.y * 0.018 * a;
        n.vx *= 0.84;
        n.vy *= 0.84;
        n.x += n.vx;
        n.y += n.vy;
        if (use3) {
          n.vz += -n.z * 0.018 * a;
          n.vz *= 0.84;
          n.z += n.vz;
        } else {
          n.vz += -n.z * 0.2; // flatten toward the plane
          n.vz *= 0.8;
          n.z += n.vz;
        }
      }
      alphaRef.current = a * 0.986;
      if (alphaRef.current < 0.02 && !fittedRef.current) {
        fittedRef.current = true;
        resetView();
      }
    };

    const project = () => {
      const nodes = simNodesRef.current;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (modeRef.current === "3d") {
        const cam = camRef.current;
        const cy = Math.cos(cam.yaw);
        const sy = Math.sin(cam.yaw);
        const cp = Math.cos(cam.pitch);
        const sp = Math.sin(cam.pitch);
        const cx = w / 2 + cam.ox;
        const cyc = h / 2 + cam.oy;
        for (const n of nodes) {
          const x1 = n.x * cy + n.z * sy;
          const z1 = -n.x * sy + n.z * cy;
          const y2 = n.y * cp - z1 * sp;
          const z2 = n.y * sp + z1 * cp;
          const persp = CAM_DIST / (CAM_DIST - z2);
          n.pk = Math.max(0.5, Math.min(1.9, persp));
          n.sx = cx + x1 * persp * cam.zoom;
          n.sy = cyc + y2 * persp * cam.zoom;
          n.near = Math.max(0, Math.min(1, (persp - 0.5) / 1.4));
        }
      } else {
        const v = viewRef.current;
        for (const n of nodes) {
          n.sx = n.x * v.scale + v.ox;
          n.sy = n.y * v.scale + v.oy;
          n.pk = 1;
          n.near = 1;
        }
      }
    };

    const draw = (t: number) => {
      const nodes = simNodesRef.current;
      const edges = simEdgesRef.current;
      const hide = hiddenRef.current;
      const hover = hoverRef.current;
      const adj = adjRef.current;
      const is3d = modeRef.current === "3d";
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      ctx.clearRect(0, 0, w, h);
      const hoverNbrs = hover ? adj.get(hover.id) : null;

      // edges
      ctx.lineWidth = 1;
      for (const e of edges) {
        if (hide.has(e.s.type) || hide.has(e.t.type)) continue;
        const isHot = hover && (e.s.id === hover.id || e.t.id === hover.id);
        const learned = e.kind === "learned";
        let col: string;
        let a: number;
        if (isHot) {
          col = learned ? "#ff6fae" : e.t.color;
          a = 0.85;
        } else if (hover) {
          col = "#3a434c";
          a = 0.05;
        } else if (learned) {
          col = "#ff6fae";
          a = 0.14;
        } else if (e.kind === "uses-skill") {
          col = "#8fa3b3";
          a = 0.08;
        } else if (e.kind === "dispatch" || e.kind === "mode") {
          col = "#ff9a3d";
          a = 0.1;
        } else {
          col = "#5b6b78";
          a = 0.08;
        }
        if (is3d && !isHot) a *= 0.4 + 0.6 * Math.min(e.s.near, e.t.near);
        ctx.strokeStyle = hexToRgba(col, a);
        if (learned) ctx.setLineDash([2, 3]);
        ctx.beginPath();
        ctx.moveTo(e.s.sx, e.s.sy);
        ctx.lineTo(e.t.sx, e.t.sy);
        ctx.stroke();
        if (learned) ctx.setLineDash([]);
      }

      // nodes — depth-sorted (far first) in 3D
      const order = is3d ? [...nodes].sort((p, q) => p.near - q.near) : nodes;
      const zoom3d = camRef.current.zoom;
      const bigLabels = is3d ? zoom3d > 1.4 : viewRef.current.scale > 1.35;
      const zoomLabels = is3d ? zoom3d > 1.9 : viewRef.current.scale > 1.9;
      for (const n of order) {
        if (hide.has(n.type)) continue;
        const px = n.sx;
        const py = n.sy;
        if (px < -50 || px > w + 50 || py < -50 || py > h + 50) continue;
        const dim = hover && n.id !== hover.id && !hoverNbrs?.has(n.id);
        const pulse =
          n.type === "lesson" || n.synthesized
            ? 1 + 0.28 * Math.sin(t / 520 + n.phase)
            : 1;
        const r = n.r * (is3d ? n.pk : 1);
        const nearA = is3d ? 0.35 + 0.65 * n.near : 1;
        // auto-grown skills glow a warm rose so the learning is visible.
        const nodeColor = n.synthesized ? "#ffb3c0" : n.color;
        const sprite = spritesRef.current.get(n.type);
        if (sprite) {
          const g = r * TYPE_STYLE[n.type].glow * pulse;
          ctx.globalAlpha = (dim ? 0.18 : 1) * nearA;
          ctx.drawImage(sprite, px - g, py - g, g * 2, g * 2);
          ctx.globalAlpha = 1;
        }
        ctx.beginPath();
        ctx.arc(px, py, Math.max(1, r * 0.55), 0, Math.PI * 2);
        ctx.fillStyle = dim
          ? hexToRgba(nodeColor, 0.35 * nearA)
          : hexToRgba(nodeColor, nearA);
        ctx.fill();
        // ring on self-improved skills: bright mint = synthesized, green = enriched.
        if (!dim && (n.synthesized || n.learned)) {
          ctx.beginPath();
          ctx.arc(px, py, r * 0.95 + 1, 0, Math.PI * 2);
          ctx.lineWidth = 1;
          ctx.strokeStyle = hexToRgba(
            n.synthesized ? "#ffb3c0" : "#8fa3b3",
            n.synthesized ? 0.9 : 0.5,
          );
          ctx.stroke();
        }
        if (n.type === "core" || (hover && hover.id === n.id)) {
          ctx.lineWidth = 1.5;
          ctx.strokeStyle = hexToRgba("#ffffff", 0.85);
          ctx.stroke();
        }
        const isHub =
          n.type === "core" || n.type === "mode" || n.type === "mcp";
        const wantLabel =
          !dim &&
          (isHub ||
            (hover && (hover.id === n.id || hoverNbrs?.has(n.id))) ||
            (bigLabels && n.type === "agent") ||
            (zoomLabels && n.type !== "tool"));
        if (wantLabel) {
          const fs = isHub ? 11 : 9.5;
          ctx.font = `${n.type === "core" ? 700 : 500} ${fs}px ui-monospace, monospace`;
          ctx.textAlign = "center";
          ctx.textBaseline = "top";
          const label =
            n.node.label.length > 22
              ? n.node.label.slice(0, 21) + "…"
              : n.node.label;
          ctx.fillStyle = "rgba(5,9,13,0.72)";
          const tw = ctx.measureText(label).width;
          ctx.fillRect(px - tw / 2 - 3, py + r + 2, tw + 6, fs + 4);
          ctx.fillStyle =
            hover && hover.id === n.id ? "#eef2f6" : hexToRgba(n.color, 0.92);
          ctx.fillText(label, px, py + r + 4);
        }
      }

      if (hover) drawTooltip(ctx, hover, w, h);
    };

    const drawTooltip = (
      c: CanvasRenderingContext2D,
      n: SimNode,
      w: number,
      h: number,
    ) => {
      const m = mouseRef.current;
      const meta = (n.node.meta ?? {}) as Record<string, unknown>;
      const lines: string[] = [];
      lines.push(`${TYPE_STYLE[n.type].label.toUpperCase()} · ${n.node.label}`);
      if (n.type === "lesson") {
        lines.push(
          `scope: ${meta.scope} · ${String(meta.confidence ?? "")} · seen ${
            meta.occurrences ?? ""
          }×`,
        );
        if (meta.technique) lines.push(String(meta.technique).slice(0, 46));
      } else {
        const d = String(meta.description ?? "");
        if (d) {
          lines.push(d.slice(0, 52) + (d.length > 52 ? "…" : ""));
          if (d.length > 52)
            lines.push(d.slice(52, 104) + (d.length > 104 ? "…" : ""));
        }
        if (n.synthesized) lines.push("⤷ auto-synthesized from field findings");
        else if (n.learned) lines.push("⤷ enriched with field-learned patterns");
        if (n.type === "mode" || n.type === "agent")
          lines.push(`${n.deg} connections`);
      }
      c.font = "10px ui-monospace, monospace";
      let tw = 0;
      for (const l of lines) tw = Math.max(tw, c.measureText(l).width);
      const pad = 8;
      const bw = tw + pad * 2;
      const bh = lines.length * 14 + pad * 1.5;
      let bx = m.x + 14;
      let by = m.y + 14;
      if (bx + bw > w) bx = m.x - bw - 14;
      if (by + bh > h) by = m.y - bh - 14;
      c.fillStyle = "rgba(8,16,22,0.94)";
      c.strokeStyle = hexToRgba(n.color, 0.6);
      c.lineWidth = 1;
      roundRect(c, bx, by, bw, bh, 5);
      c.fill();
      c.stroke();
      c.textAlign = "left";
      c.textBaseline = "top";
      lines.forEach((l, i) => {
        c.fillStyle = i === 0 ? n.color : "#9db8c2";
        c.font = `${i === 0 ? 600 : 400} 10px ui-monospace, monospace`;
        c.fillText(l, bx + pad, by + pad * 0.75 + i * 14);
      });
    };

    const loop = (t: number) => {
      // auto-rotate in 3D when idle
      if (
        modeRef.current === "3d" &&
        !orbitRef.current &&
        !hoverRef.current &&
        Date.now() - idleRef.current > 2500
      ) {
        camRef.current.yaw += 0.0016;
      }
      step();
      project();
      draw(t);
      rafRef.current = requestAnimationFrame(loop);
    };
    rafRef.current = requestAnimationFrame(loop);

    // ---- interaction ----
    const pick = (cx: number, cy: number): SimNode | null => {
      const hide = hiddenRef.current;
      const is3d = modeRef.current === "3d";
      let best: SimNode | null = null;
      let bestD = Infinity;
      for (const n of simNodesRef.current) {
        if (hide.has(n.type)) continue;
        const dx = cx - n.sx;
        const dy = cy - n.sy;
        const d = dx * dx + dy * dy;
        const rad = n.r * (is3d ? n.pk : 1) + 6;
        if (d < rad * rad && d < bestD) {
          bestD = d;
          best = n;
        }
      }
      return best;
    };
    const rect = () => canvas.getBoundingClientRect();
    const onMove = (ev: MouseEvent) => {
      const r = rect();
      const cx = ev.clientX - r.left;
      const cy = ev.clientY - r.top;
      mouseRef.current = { x: cx, y: cy };
      if (dragRef.current && modeRef.current === "2d") {
        const v = viewRef.current;
        dragRef.current.x = (cx - v.ox) / v.scale;
        dragRef.current.y = (cy - v.oy) / v.scale;
        alphaRef.current = Math.max(alphaRef.current, 0.35);
      } else if (orbitRef.current) {
        const cam = camRef.current;
        cam.yaw += (cx - orbitRef.current.x) * 0.006;
        cam.pitch = Math.max(
          -1.45,
          Math.min(1.45, cam.pitch + (cy - orbitRef.current.y) * 0.006),
        );
        orbitRef.current = { x: cx, y: cy };
        idleRef.current = Date.now();
      } else if (panRef.current) {
        const v = viewRef.current;
        v.ox += cx - panRef.current.x;
        v.oy += cy - panRef.current.y;
        panRef.current = { x: cx, y: cy };
      } else {
        hoverRef.current = pick(cx, cy);
        canvas.style.cursor = hoverRef.current ? "pointer" : "grab";
      }
    };
    const onDown = (ev: MouseEvent) => {
      const r = rect();
      const cx = ev.clientX - r.left;
      const cy = ev.clientY - r.top;
      idleRef.current = Date.now();
      if (modeRef.current === "3d") {
        orbitRef.current = { x: cx, y: cy };
        canvas.style.cursor = "grabbing";
        return;
      }
      const hit = pick(cx, cy);
      if (hit) dragRef.current = hit;
      else panRef.current = { x: cx, y: cy };
      canvas.style.cursor = "grabbing";
    };
    const onUp = () => {
      dragRef.current = null;
      panRef.current = null;
      orbitRef.current = null;
      idleRef.current = Date.now();
      canvas.style.cursor = "grab";
    };
    const onLeave = () => {
      hoverRef.current = null;
      dragRef.current = null;
      panRef.current = null;
      orbitRef.current = null;
    };
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      idleRef.current = Date.now();
      const r = rect();
      const cx = ev.clientX - r.left;
      const cy = ev.clientY - r.top;
      const f = Math.exp(-ev.deltaY * 0.0012);
      if (modeRef.current === "3d") {
        camRef.current.zoom = Math.max(
          0.3,
          Math.min(3.5, camRef.current.zoom * f),
        );
      } else {
        const v = viewRef.current;
        const wx = (cx - v.ox) / v.scale;
        const wy = (cy - v.oy) / v.scale;
        v.scale = Math.max(0.3, Math.min(3.5, v.scale * f));
        v.ox = cx - wx * v.scale;
        v.oy = cy - wy * v.scale;
      }
    };
    canvas.addEventListener("mousemove", onMove);
    canvas.addEventListener("mousedown", onDown);
    window.addEventListener("mouseup", onUp);
    canvas.addEventListener("mouseleave", onLeave);
    canvas.addEventListener("wheel", onWheel, { passive: false });

    return () => {
      cancelAnimationFrame(rafRef.current);
      ro.disconnect();
      canvas.removeEventListener("mousemove", onMove);
      canvas.removeEventListener("mousedown", onDown);
      window.removeEventListener("mouseup", onUp);
      canvas.removeEventListener("mouseleave", onLeave);
      canvas.removeEventListener("wheel", onWheel);
    };
  }, [resetView]);

  // Keep the position cache fresh so the next update reuses the latest layout.
  useEffect(() => {
    const id = window.setInterval(() => {
      const m = posRef.current;
      for (const n of simNodesRef.current)
        m.set(n.id, { x: n.x, y: n.y, z: n.z });
    }, 1500);
    return () => window.clearInterval(id);
  }, []);

  const stats = data?.stats;

  return (
    <div className="flex flex-col rounded-hud border border-border bg-surface">
      {/* header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
        <div className="flex items-center gap-2">
          <Brain className="h-4 w-4 text-cyan" />
          <h3 className="font-display text-xs font-bold uppercase tracking-widest text-text-primary">
            Knowledge Graph
          </h3>
          {stats && (
            <span className="ml-1 inline-flex items-center gap-1 rounded-full border border-magenta/40 bg-magenta/10 px-2 py-0.5 font-mono text-[0.65rem] text-magenta">
              <Sparkles className="h-3 w-3" />
              {stats.lessons} learned · {stats.lessons_validated} validated
            </span>
          )}
          {stats && stats.synthesized_skills > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-full border border-green/40 bg-green/10 px-2 py-0.5 font-mono text-[0.65rem] text-green"
              title="Skills Batitong grew from its own findings"
            >
              <Sprout className="h-3 w-3" />
              {stats.synthesized_skills} grown
            </span>
          )}
        </div>
        <div className="flex items-center gap-3">
          {stats && (
            <span className="hidden font-mono text-[0.65rem] text-text-muted md:inline">
              {stats.agents + stats.modes} agents · {stats.skills} skills ·{" "}
              {stats.tools} tools
            </span>
          )}
          {/* 2D / 3D toggle */}
          <div className="flex overflow-hidden rounded-lg border border-border">
            {(["2d", "3d"] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className={`px-2 py-1 font-mono text-[0.65rem] uppercase tracking-wide transition-colors ${
                  mode === m
                    ? "bg-cyan/15 text-cyan"
                    : "text-text-muted hover:text-text-sec"
                }`}
              >
                {m === "3d" && <Orbit className="mr-1 inline h-3 w-3" />}
                {m}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => resetView()}
            title="Fit to view"
            className="rounded-md border border-border p-1.5 text-text-muted transition-colors hover:border-cyan hover:text-cyan"
          >
            <Crosshair className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => query.refetch()}
            title="Refresh"
            className="rounded-md border border-border p-1.5 text-text-muted transition-colors hover:border-cyan hover:text-cyan"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${query.isFetching ? "animate-spin" : ""}`}
            />
          </button>
        </div>
      </div>

      {/* canvas */}
      <div
        ref={containerRef}
        className="relative h-[440px] w-full overflow-hidden rounded-b-hud bg-[#14161a]"
        style={{
          backgroundImage:
            "radial-gradient(circle at 50% 45%, rgba(222,26,52,0.06), transparent 60%)",
        }}
      >
        {/* canvas is always mounted so its ref is stable; states overlay it */}
        <canvas ref={canvasRef} className="h-full w-full" />
        {query.isLoading && (
          <div className="absolute inset-0 flex items-center justify-center bg-[#14161a]">
            <LoadingState label="MAPPING KNOWLEDGE" />
          </div>
        )}
        {query.isError && (
          <div className="absolute inset-0 flex items-center justify-center bg-[#14161a]">
            <ErrorState />
          </div>
        )}
        <div className="pointer-events-none absolute bottom-2 right-3 font-mono text-[0.6rem] text-text-muted/70">
          {mode === "3d"
            ? "scroll: zoom · drag: orbit · hover: inspect"
            : "scroll: zoom · drag: pan/move · hover: inspect"}
        </div>
      </div>

      {/* legend */}
      <div className="flex flex-wrap items-center gap-2 border-t border-border px-4 py-2.5">
        {TYPE_ORDER.map((t) => {
          const off = hidden.has(t);
          const count = data?.nodes.filter((n) => n.type === t).length ?? 0;
          if (!count) return null;
          return (
            <button
              key={t}
              type="button"
              onClick={() => toggleType(t)}
              className={`inline-flex items-center gap-1.5 border px-2 py-1 font-mono text-[0.65rem] uppercase tracking-wide transition-all ${
                off
                  ? "border-border/50 text-text-muted opacity-40"
                  : "border-border text-text-sec hover:border-text-muted"
              }`}
            >
              <span
                className="h-2.5 w-2.5 rounded-full"
                style={{
                  background: TYPE_STYLE[t].color,
                  boxShadow: off ? "none" : `0 0 6px ${TYPE_STYLE[t].color}`,
                }}
              />
              {TYPE_STYLE[t].label}
              <span className="text-text-muted">{count}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
function roundRect(
  c: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  c.beginPath();
  c.moveTo(x + r, y);
  c.arcTo(x + w, y, x + w, y + h, r);
  c.arcTo(x + w, y + h, x, y + h, r);
  c.arcTo(x, y + h, x, y, r);
  c.arcTo(x, y, x + w, y, r);
  c.closePath();
}
