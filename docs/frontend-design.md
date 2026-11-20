# Batitong — Frontend Web Design Specification

> **Status:** Pre-implementation design document  
> **Target surface:** Web (desktop-first, responsive down to 1280px)  
> **Process depth:** Full - Architecture → IA → UX Flows → Visual System → Component Model → API Contract

---

## 1. Product Judgment

### 1.1 Context

Batitong is an autonomous AI penetration testing platform operated by **security professionals** (pentesters, DevSecOps engineers, red teamers). The existing interface is entirely CLI-based (`./batitong.sh "TARGET: ..."`) with a TUI (terminal UI via OpenCode) for session monitoring. The backend exposes structured data through JSON flat-file storage (`data/`) and a live-push module that writes findings in real time as the AI agent discovers them.

The web frontend replaces nothing — it wraps and visualizes what the CLI and AI already produce, and provides an alternative launch surface that doesn't require terminal access.

### 1.2 Users

| Persona | Primary Job | Pain With CLI Only |
|---|---|---|
| **Operator** (senior pentester) | Launch campaigns, monitor live findings, triage severity | Can't monitor multiple campaigns simultaneously; findings buried in terminal scroll |
| **Analyst** (junior) | Read reports, drill findings, cross-reference CVEs | No structured view; reports are raw Markdown files |
| **Team Lead** | Track project/target status, export deliverables | No overview without reading every JSON file manually |

### 1.3 Business Goal

Enable any team member to launch, monitor, triage, and export a pentest engagement without ever opening a terminal — while keeping the AI/MCP backend unchanged.

### 1.4 Success Metrics

- Launch a pentest from the web UI in ≤ 3 clicks
- All live findings visible within ≤ 2 seconds of the AI pushing them
- Zero data loss: frontend reads existing `data/` files, writes nothing to them
- Keyboard-navigable — operators stay on keyboard

---

## 2. Theme Decision

### 2.1 Selected Theme: `industrial-scifi-hud`

**Rationale:** The `use_cases` list for this theme explicitly names *"technical simulation platforms, hardware monitoring dashboards, control rooms"* — Batitong is exactly a security operations control room. The mood (precise, tactical, futuristic, alert) maps directly to the operator persona's mental model during a live pentest.

| Theme property | Value | Application |
|---|---|---|
| Primary mode | Dark | Dark-only UI; no light toggle needed for this tool |
| Background | `#05090d` | App shell, sidebar |
| Surface | `#0c141b` | Cards, panels |
| Surface alt | `#12202a` | Input fields, hover rows |
| Accent (cyan) | `#00e5ff` | Primary interactive, live indicators, links |
| Accent secondary (amber) | `#ffb000` | Warnings, medium severity, focus rings |
| Accent tertiary (green) | `#39ff8a` | Success, low severity, tool available |
| Error (red) | `#ff3b46` | Critical/high severity, errors |
| Text primary | `#cfe8ee` | Body text |
| Text secondary | `#7fa6b3` | Labels, metadata |
| Text muted | `#4a6470` | Timestamps, disabled |
| Border | `#1c3c48` | Panel separators, input borders |
| Radius | `0px` (chamfered via `clip-path`) | All interactive components |
| Font display | `Orbitron, Rajdhani` | Page titles, section headers |
| Font body | `Rajdhani, Inter` | Labels, descriptions, buttons |
| Font mono | `Share Tech Mono` + `IBM Plex Mono` | Command output, findings, code, CVE IDs |
| Grid | 12-col, 12px gutter, 1600px max | Dashboard layout |
| Density | Dense | Operational tool — information density is a feature |

### 2.2 Secondary Influence: `monospace-crt-terminal`

Terminal output panels (live command stream, tool stdout) use `IBM Plex Mono` with phosphor-green text (`#33ff33`) on pure black (`#000000`) to distinguish "raw machine output" from "structured analysis UI". This contrast is intentional and reinforces the mental model: HUD frame = Batitong, green terminal = the AI's tool execution.

### 2.3 Rejected Themes

| Theme | Reason |
|---|---|
| `claymorphism` | Soft/casual — incompatible with professional security tooling |
| `monospace-crt-terminal` | Too retro; low contrast; hard to build data-dense dashboards |
| `liquid-glassmorphism` | Translucent blur obscures dense tabular data |
| `swiss-grid` | Appropriate but too minimal; lacks urgency signals for live operations |

---

## 3. Architecture — System Context

```
┌────────────────────────────────────────────────────────────────────┐
│                        BROWSER (React SPA)                         │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────┐ ┌────────────┐   │
│  │  Dashboard   │ │  Campaigns   │ │  Findings  │ │  Reports   │   │
│  │  Launch      │ │  Live Feed   │ │  Infra     │ │  Settings  │   │
│  └──────┬───────┘ └──────┬───────┘ └─────┬──────┘ └─────┬──────┘   │
│         │                │               │               │         │
│         └────────────────┴───────────────┴───────────────┘         │
│                          HTTP REST + SSE                           │
└──────────────────────────────┬─────────────────────────────────────┘
                                │
              ┌─────────────────▼─────────────────┐
              │   Batitong API Server (FastAPI)   │
              │   Port: 8888 (new, to build)      │
              │  ┌─────────────────────────────┐  │
              │  │  REST: /api/v1/*            │  │
              │  │  SSE:  /api/v1/*/stream     │  │
              │  │  WS:   /api/v1/launch/ws    │  │
              │  └──────────────┬──────────────┘  │
              │                 │ file I/O        │
              └─────────────────┼─────────────────┘
                                │
              ┌─────────────────▼─────────────────┐
              │   JSON Storage  (data/)            │
              │   projects.json                    │
              │   targets.json                     │
              │   campaigns/*.json                 │
              │   vulnerabilities/*.json           │
              │   infrastructure/*.json            │
              │   reports/*.md                     │
              └─────────────────┬─────────────────┘
                                │ reads
              ┌─────────────────▼─────────────────┐
              │   Batitong MCP Server (Python)     │
              │   + Batitong Container (Docker)    │
              │   + AI Agent (OpenCode/LLM)        │
              └───────────────────────────────────┘
```

### 3.1 Architecture Style: Layered SPA + Thin API Gateway

- **Frontend**: Single Page Application (React + Vite). No SSR — this is a local-network ops tool, not a public website. Bundle size and SEO are not concerns.
- **API layer**: A thin FastAPI server (`mcp/api/server.py`, new file) that wraps the existing `json_storage.py` and `live_push.py` modules. This server is stateless relative to campaigns — it only reads/watches files.
- **Data ownership**: All data lives in `data/` files written by the MCP server. The API never writes to campaign/vulnerability/infra data. It can only write launch commands (initiate a new session).
- **Real-time**: SSE (Server-Sent Events) for live campaign monitoring. The API server watches the campaign's vulnerability and infrastructure JSON files with `watchfiles` and pushes diffs to connected clients. No WebSocket for data — only for the terminal stream output.

### 3.2 Functional Component View

| Component | Responsibility | Provided Interface | Required Interface |
|---|---|---|---|
| **React SPA** | Render all pages, manage routing, poll/stream data | Browser URL, user interaction | REST + SSE API |
| **API Gateway (FastAPI)** | Serve JSON storage over HTTP, provide SSE, proxy launch | `GET /api/v1/*`, `SSE /stream`, `WS /launch/ws` | `json_storage.py`, shell exec |
| **JSON Storage** | Persist all campaign data as flat files | Python module API (`load_*`, `save_*`) | Filesystem `data/` |
| **MCP Server** | Execute tools via Docker, push findings | MCP tool protocol | Docker exec, `json_storage.py`, `live_push.py` |
| **Batitong Container** | Run security tools in isolation | Docker exec | Network, tool binaries |
| **AI Agent (OpenCode)** | Orchestrate multi-agent pentest | MCP tool calls | MCP server |

### 3.3 Information View (Data Models)

```
Project {
  id: string            // proj_XXXX
  name: string
  created_at: ISO8601
  description?: string
}

Target {
  id: string            // tgt_XXXX
  project_id: string
  host: string          // e.g. "example.com"
  ip: string
  created_at: ISO8601
}

Campaign {
  id: string            // camp_XXXX
  project_id: string
  target_id: string
  session_id: string    // 8-char hex (MCP session)
  status: "live" | "completed" | "failed"
  methodology: string
  created_at: ISO8601
  completed_at?: ISO8601
  open_vulns: number    // computed
}

Vulnerability {
  id: string
  campaign_id: string
  title: string
  severity: "critical" | "high" | "medium" | "low" | "info"
  cvss_score: number
  category: string      // remote_code_execution, xss_stored, sql_injection, etc.
  status: "exploited" | "confirmed" | "unconfirmed"
  description: string
  endpoint: string
  discovered_by_agent: string
  remediation: string
  evidence_commands?: string
  evidence_logs?: string
  evidence_explanation: string
  cve?: string
  cvss_vector?: string
  mitre_attack_id?: string
  mitre_attack_name?: string
  iso27001_control?: string
  raw_request?: string
  raw_response?: string
  discovered_at: ISO8601
}

InfraNode {
  id: string
  node_type: "target" | "os" | "service" | "technology"
  label: string
  host?: string
  ip?: string
  port?: number
  protocol?: string
  service?: string
  version?: string
  parent_node_id?: string
  campaign_id: string
}

Report {
  filename: string
  campaign_id?: string
  created_at: ISO8601
  size_bytes: number
  content: string       // Markdown
}
```

---

## 4. Information Architecture

```
/ (Dashboard)
├── /campaigns
│   └── /campaigns/:id
│       ├── /campaigns/:id/findings
│       └── /campaigns/:id/infrastructure
├── /findings               ← global findings across all campaigns
├── /reports
│   └── /reports/:filename
├── /launch                 ← CLI-equivalent launcher
└── /settings
```

### 4.1 Navigation Structure

- **Sidebar (persistent left, collapsible to icon rail)**
  - Brand logo + "BATITONG" wordmark
  - `MISSION CONTROL` (Dashboard)
  - `CAMPAIGNS`
  - `FINDINGS`
  - `REPORTS`
  - `LAUNCH` ← primary CTA, always visible
  - Divider
  - `SETTINGS`
  - System health indicator (bottom of sidebar)

- **Top bar**: Active campaign badge + live indicator, global search (campaigns/findings), notification bell (new findings while on other pages)

---

## 5. User Flows

### Flow 1: Launch a New Pentest (Primary Flow)

```
User → /launch
  → Fill in "TARGET: example.com" + optional flags
  → (Optional) select existing project or create new
  → Click [INITIATE CAMPAIGN]
  → API POST /api/v1/launch
      → spawns batitong.sh via subprocess
      → creates campaign record
  → Redirect → /campaigns/:new_id (live view)
  → SSE stream connects automatically
  → Findings appear in real time
```

**States**: Empty (no input), filled (valid target), submitting (loading), error (invalid target / container offline), success (redirect with live banner).

### Flow 2: Monitor Active Campaign

```
/campaigns/:id (Live Campaign View)
  → Top banner: "LIVE" pulsing indicator + target + elapsed time
  → Left: Live terminal stream (Xterm.js, raw AI tool output)
  → Right: Findings feed (newest first, severity badge)
  → Below: Infrastructure tab + Timeline tab
  → SSE keeps findings and infra nodes updated in real time
  → On campaign completion: banner changes to "COMPLETED", elapsed → duration
```

### Flow 3: Triage Findings

```
/findings (Global) or /campaigns/:id/findings
  → Table: title | severity | category | status | target | agent | discovered
  → Filter bar: severity (multi-select pill) | status | category | campaign | agent
  → Click row → drawer/modal: full finding detail
      → Description, Evidence (collapsible code blocks), Raw Request/Response
      → MITRE ATT&CK mapping, ISO27001 control
      → CVE badge with NVD link (if present)
      → Copy as report snippet button
```

### Flow 4: Read and Export Report

```
/reports
  → List of .md report files, sorted newest first
  → Click → /reports/:filename
  → Markdown rendered in HUD-styled panel (headers as Rajdhani, code as Share Tech Mono)
  → [EXPORT PDF] button → browser print dialog (CSS @media print)
  → [COPY MARKDOWN] button
```

### Flow 5: System Health Check

```
/settings (or health widget always visible in sidebar footer)
  → Docker container status (running / stopped)
  → Essential tools: naabu   nuclei   httpx   subfinder 
  → Optional tools: ffuf / sqlmap / kubectl / etc.
  → Disk usage bar
  → API server uptime
```

---

## 6. Page Designs

### 6.1 Dashboard — Mission Control (`/`)

**Layout: F-pattern scan, 12-col grid**

```
┌──────────────────────────────────────────────────────────────┐
│ SIDEBAR │  MISSION CONTROL                        [LAUNCH +]  │
│         ├──────────────────────────────────────────────────── │
│         │ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌────────┐ │
│         │ │ CRITICAL │ │  ACTIVE  │ │ CAMPAIGNS│ │ TOOLS  │ │
│         │ │  VULNS   │ │CAMPAIGNS │ │  TOTAL   │ │HEALTHY │ │
│         │ │    07    │ │    02    │ │    14    │ │ 12/14  │ │
│         │ └──────────┘ └──────────┘ └──────────┘ └────────┘ │
│         │                                                      │
│         │ ┌───────────────────────────────┐ ┌──────────────┐ │
│         │ │  RECENT CAMPAIGNS             │ │  SEVERITY    │ │
│         │ │  [table: name/target/status/  │ │  BREAKDOWN   │ │
│         │ │   findings/date]              │ │  [donut]     │ │
│         │ └───────────────────────────────┘ └──────────────┘ │
│         │                                                      │
│         │ ┌───────────────────────────────────────────────┐  │
│         │ │  RECENT FINDINGS (last 20, newest first)      │  │
│         │ │  [row: CRIT] CVE-2025-1234 · example.com ...  │  │
│         │ └───────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
```

**Stat cards**: Chamfered HUD panels with amber left-border for critical count, cyan for active, neutral for totals. Each card has a label in `Rajdhani` uppercase, value in `Orbitron` bold, and a subtle bracket decoration in the corners (`::before`/`::after` CSS).

**Adaptive-layer panels**: Below the campaign and findings blocks, the dashboard surfaces
the platform's self-improvement layer. A **Knowledge Graph** panel visualizes the
lessons-to-skills cycle (mined lessons, synthesized skills, and their evidence links). A
**Model Routing** panel ranks the available free models per technology plane by their
historical outcomes (runs, findings, and how far they were driven), with the routed model
marked. Both are read-only and poll the read-only API.

### 6.2 Campaign Detail — Live View (`/campaigns/:id`)

**Layout: Split-panel, 8-col main + 4-col sidebar**

```
┌────────────────────────────────────────────────────────────────┐
│ ● LIVE  TARGET: 192.168.1.50  |  ELAPSED: 00:14:32  [ABORT]   │
├──────────────────────────────────┬─────────────────────────────│
│  TERMINAL STREAM                 │  LIVE FINDINGS              │
│  (Xterm.js, green-on-black,      │  ┌────────────────────────┐│
│   overflow: scroll, 8-col wide   │  │ CRIT  SQL Injection     ││
│   panel)                         │  │      /api/user?id=      ││
│                                  │  ├────────────────────────┤│
│  $ nuclei -u 192.168.1.50 ...    │  │ HIGH  Exposed .env      ││
│  [INF] Templates loaded: 5847    │  │      /.env              ││
│  [INF] Targets loaded: 1         │  ├────────────────────────┤│
│  [HIGH] wp-config exposed...     │  │ MED   CORS Miscfg       ││
│  [CRIT] SQL injection...         │  │      /api/*             ││
│                                  │  └────────────────────────┘│
│                                  │  [view all findings →]      │
├──────────────────────────────────┴─────────────────────────────│
│  [FINDINGS] [INFRASTRUCTURE] [TIMELINE]  ← tabs               │
│  (tab content below)                                            │
└────────────────────────────────────────────────────────────────┘
```

- **LIVE badge**: Pulsing cyan dot (`animation: pulse 1.5s infinite`), amber amber during WARNING state
- **ABORT button**: Only for active campaigns; confirmation modal required
- **Terminal**: Xterm.js, `Share Tech Mono`, `#33ff33` on `#000000`, auto-scrolls to bottom, toggle auto-scroll

### 6.3 Findings Table (`/findings` or tab)

```
┌──────────────────────────────────────────────────────────────┐
│ FINDINGS  (47 total)                         [EXPORT CSV]    │
│ ─────────────────────────────────────────────────────────── │
│ [ALL ▾] [SEVERITY ▾] [STATUS ▾] [CATEGORY ▾] [AGENT ▾]     │
│ ─────────────────────────────────────────────────────────── │
│ ■ CRIT  SQL Injection      /api/user  exploited   sqlmap     │
│ ■ HIGH  Exposed .env       /.env      confirmed   pentest    │
│ ■ HIGH  XSS Stored         /comment   confirmed   nodejs     │
│ ■ MED   CORS Misconfig     /api/*     unconfirmed headless   │
│ ■ LOW   Missing HSTS       *          unconfirmed pentest    │
│ ─────────────────────────────────────────────────────────── │
│ Showing 1–20 of 47    [< 1 2 3 >]                           │
└──────────────────────────────────────────────────────────────┘
```

**Severity colors** (left border + badge background):
- `CRITICAL`: `#ff3b46` (red)
- `HIGH`: `#ffb000` (amber)
- `MEDIUM`: `#00e5ff` (cyan)
- `LOW`: `#39ff8a` (green)
- `INFO`: `#4a6470` (muted)

**Finding Detail Drawer** (right panel, 480px, slides in):
```
┌──────────────────────────────────────────────────────┐
│ ■ CRITICAL — SQL Injection                    [×]    │
│ CVE-2025-XXXX  CVSS: 9.8  |  exploited               │
│ ──────────────────────────────────────────────────── │
│ ENDPOINT      /api/user?id=1'                        │
│ AGENT         sqlmap                                 │
│ DISCOVERED    2026-06-20 14:22:07 UTC                │
│ MITRE         T1190 — Exploit Public-Facing App      │
│ ISO27001      A.14.2.8                               │
│ ──────────────────────────────────────────────────── │
│ DESCRIPTION                                          │
│ [markdown rendered]                                  │
│ ──────────────────────────────────────────────────── │
│ EVIDENCE                                             │
│ ▼ Commands Used              ▼ Raw Request           │
│ ▼ Raw Response               ▼ Exploit Log           │
│ [collapsible code blocks, Share Tech Mono]           │
│ ──────────────────────────────────────────────────── │
│ REMEDIATION                                          │
│ [markdown rendered]                                  │
│ ──────────────────────────────────────────────────── │
│ [COPY SNIPPET] [VIEW IN REPORT →]                    │
└──────────────────────────────────────────────────────┘
```

### 6.4 Infrastructure View (`/campaigns/:id/infrastructure`)

**React Flow canvas** (dark background `#05090d`, chamfered node cards):

```
Node types:
  ◈ target     → cyan border, host/IP label
  ◈ os         → amber border, OS string
  ◈ service    → muted border, port/protocol/service
  ◈ technology → green border, name + version

Edges: directed, `#1c3c48` color, 1px, animated for live campaigns
```

Controls: zoom, fit-view, minimap (bottom right), export as PNG.

### 6.5 Launch Panel (`/launch`)

```
┌──────────────────────────────────────────────────────────────┐
│  INITIATE CAMPAIGN                                           │
│ ──────────────────────────────────────────────────────────── │
│  TARGET                                                      │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  example.com                                         │   │
│  └──────────────────────────────────────────────────────┘   │
│                                                              │
│  MODE          ○ Quick Pentest  ○ Bug Bounty (Scoped)        │
│                                                              │
│  ── BUG BOUNTY FLAGS (optional) ──────────────────────────  │
│  PROGRAM       [________________]                            │
│  SCOPE         [________________]   OOS [________________]  │
│  PLATFORM      [H1 ▾]                                       │
│                                                              │
│  PROJECT       [Create New ▾]  or  [Select existing ▾]      │
│                                                              │
│  ── PREVIEW ─────────────────────────────────────────────── │
│  > ./batitong.sh "TARGET: example.com"                      │
│  [COPY] [INITIATE CAMPAIGN ▶]                               │
│ ──────────────────────────────────────────────────────────── │
│   Container health: ● batitong (running)  ● tools (12/14)  │
└──────────────────────────────────────────────────────────────┘
```

**Input validation**: Target field validated with URL/IP/CIDR regex, error shown inline. Container health required before submit is enabled.

### 6.6 Reports (`/reports`)

```
┌──────────────────────────────────────────────────────────────┐
│ REPORTS  (6 files)                                           │
│ ──────────────────────────────────────────────────────────── │
│ [campaign_camp_abc1_20260620.md]  14.2 KB  Jun 20 15:04     │
│ [pentest_report_example_com.md]   22.1 KB  Jun 19 09:30     │
│ ...                                                          │
└──────────────────────────────────────────────────────────────┘
```

Report detail: Markdown rendered with HUD typography overrides (`h1`→Orbitron, body→Rajdhani, code→Share Tech Mono, severity keyword highlighting via CSS), print-ready `@media print` stylesheet, [EXPORT PDF] triggers `window.print()`.

---

## 7. Component Inventory

### 7.1 Layout Components

| Component | Type | Notes |
|---|---|---|
| `AppShell` | Layout | Sidebar + TopBar + main content area |
| `Sidebar` | Navigation | Collapsible icon rail on narrow screens |
| `TopBar` | Navigation | Global search, active campaign indicator, notifications |
| `PageHeader` | Layout | Page title + breadcrumb + primary action |
| `HudPanel` | Container | Base chamfered panel with optional bracket decoration |
| `HudPanelTitle` | Typography | Uppercase Rajdhani 600, cyan underline |
| `SplitLayout` | Layout | Two-column panel split (configurable ratio) |

### 7.2 Data Display Components

| Component | State Coverage | Notes |
|---|---|---|
| `StatCard` | default, loading, error | Big number + label + optional trend |
| `SeverityBadge` | critical/high/medium/low/info | Left-border color + mono label |
| `StatusBadge` | exploited/confirmed/unconfirmed/live/completed | Color-coded pill |
| `FindingsTable` | loading, empty, populated, error | Sortable, filterable, paginated |
| `FindingDrawer` | loading, populated | Radix Dialog, right-aligned |
| `InfraGraph` | loading, empty, populated | React Flow canvas |
| `TerminalPanel` | connecting, live, disconnected | Xterm.js wrapper |
| `LiveFindingsFeed` | empty, loading, live | SSE-driven, newest-first |
| `SeverityDonut` | empty, populated | Recharts PieChart |
| `CampaignRow` | live, completed, failed | Table row variant |
| `ReportViewer` | loading, populated | Markdown with HUD styles |
| `HealthIndicator` | healthy, degraded, offline | Sidebar footer widget |

### 7.3 Interactive Components

| Component | Behavior | Accessibility |
|---|---|---|
| `LaunchForm` | Controlled form, preview generation, submit | ARIA live region for preview, error messages |
| `FilterBar` | Multi-select pill filters, clear all | `role=group`, keyboard navigable |
| `CommandPalette` | `K` global search (campaigns/findings) | `role=dialog`, focus trap, Esc to close |
| `NotificationBell` | Popover with unread findings | `aria-live=polite` for new findings |
| `ConfirmModal` | Abort campaign confirmation | Focus trap, Esc to cancel |
| `CopyButton` | Copy to clipboard with success flash | `aria-label` updated on success |
| `ExportButton` | CSV / print trigger | Visual + text label |

### 7.4 Component State Matrix

Every interactive component handles:
- `default` — resting state
- `hover` — `#12202a` background, cyan border
- `focus` — amber `#ffb000` 2px outline (keyboard)
- `active` — pressed brightness reduction
- `loading` — skeleton shimmer (`#1c3c48` → `#12202a` animation)
- `empty` — centered muted placeholder with icon
- `error` — red border, inline error message
- `success` — green flash (copy, launch confirmation)
- `disabled` — muted text, no pointer events

---

## 8. API Contract (New: `mcp/api/http_server.py`)

A new FastAPI application to create alongside the existing MCP Python server.

### Base URL
```
http://localhost:8888/api/v1
```

### Endpoints

#### Health & System
```
GET  /health
     → { container_running, tools_available, disk_usage, healthy }

GET  /session
     → { session_id }
```

#### Projects & Targets
```
GET  /projects
     → Project[]

GET  /targets
     → Target[]
```

#### Campaigns
```
GET  /campaigns
     → Campaign[]  (sorted newest first, with open_vulns count)

GET  /campaigns/:id
     → Campaign (full)

GET  /campaigns/:id/vulnerabilities
     ?severity=critical,high   (optional filter)
     ?status=confirmed,exploited
     ?limit=50&offset=0
     → { items: Vulnerability[], total: int }

GET  /campaigns/:id/infrastructure
     → InfraNode[]

GET  /campaigns/:id/stream
     → SSE stream: { event: "finding" | "infra_node" | "status_update", data: JSON }
     (server watches vulnerabilities/{id}.json and infrastructure/{id}.json with watchfiles,
      sends diffs as SSE events every 500ms)
```

#### Findings (Global)
```
GET  /findings
     ?campaign_id=...
     ?severity=critical,high,medium,low,info
     ?status=exploited,confirmed,unconfirmed
     ?category=...
     ?agent=...
     ?limit=50&offset=0
     ?sort=discovered_at:desc
     → { items: Vulnerability[], total: int }

GET  /findings/:id
     → Vulnerability (full)
```

#### Reports
```
GET  /reports
     → { filename, size_bytes, created_at }[]

GET  /reports/:filename
     → { filename, content: string (markdown), created_at }
```

#### Launch
```
POST /launch
     Body: { target: string, flags?: Record<string, string> }
     → { campaign_id, session_id, status: "starting" }
     (spawns subprocess: ./batitong.sh "TARGET: {target} {flags...}")

WS   /launch/:campaign_id/stream
     → Raw tool output stream (WebSocket, for terminal panel)
```

### CORS Configuration
Allow `http://localhost:5173` (Vite dev) and `http://localhost:8080` (production build).

---

## 9. Frontend Stack

### Technology Decisions

| Decision | Choice | Rationale |
|---|---|---|
| **Framework** | React 18 + TypeScript | React ecosystem breadth; existing TUI uses React patterns; TypeScript for data model safety |
| **Build tool** | Vite 5 | Fast HMR, minimal config, ideal for local tooling |
| **Routing** | React Router v6 | SPA with deep links, loader/action patterns for data fetching |
| **Data fetching** | TanStack Query v5 | Polling, SSE integration, cache invalidation, optimistic updates |
| **Client state** | Zustand | Minimal footprint; used for: active campaign ID, filter state, notification queue |
| **Styling** | Tailwind CSS + CSS custom properties | `industrial-scifi-hud` tokens mapped to `tailwind.config.ts`; chamfer clip-paths in CSS modules for complex shapes |
| **Component primitives** | Radix UI | Accessible dialog, dropdown menu, tabs, tooltip, select — no visual opinion, full token control |
| **Charts** | Recharts | Lightweight, composable, dark-mode friendly via prop theming |
| **Graph** | React Flow | Infrastructure topology; open source, highly customizable node/edge rendering |
| **Terminal** | Xterm.js + `@xterm/addon-fit` | De-facto standard for browser terminal; used by VS Code itself |
| **Markdown** | `marked` + `DOMPurify` | Report rendering; DOMPurify required to prevent XSS from rendered report content |
| **Real-time** | Browser `EventSource` API (SSE) | Simpler than WS for read-only live data; works over HTTP/1.1 |
| **Icons** | `lucide-react` | Consistent sharp icon set; tree-shakeable; matches HUD aesthetic |

### Directory Structure

```
frontend/
├── public/
│   └── batitong-logo.svg
├── src/
│   ├── api/                    # API client layer
│   │   ├── client.ts           # Axios/fetch base, base URL config
│   │   ├── campaigns.ts        # Campaign endpoints
│   │   ├── findings.ts         # Findings endpoints
│   │   ├── reports.ts          # Reports endpoints
│   │   ├── health.ts           # Health endpoint
│   │   └── sse.ts              # SSE hook wrapper
│   ├── components/
│   │   ├── layout/             # AppShell, Sidebar, TopBar, PageHeader
│   │   ├── hud/                # HudPanel, HudPanelTitle, StatCard
│   │   ├── findings/           # FindingsTable, FindingDrawer, SeverityBadge
│   │   ├── campaign/           # CampaignRow, LiveFindingsFeed, TerminalPanel
│   │   ├── infra/              # InfraGraph, node types
│   │   ├── launch/             # LaunchForm, FlagBuilder
│   │   ├── reports/            # ReportViewer
│   │   └── ui/                 # Primitives: Button, Input, Badge, Modal, Tabs
│   ├── pages/
│   │   ├── Dashboard.tsx
│   │   ├── Campaigns.tsx
│   │   ├── CampaignDetail.tsx
│   │   ├── Findings.tsx
│   │   ├── Reports.tsx
│   │   ├── ReportView.tsx
│   │   ├── Launch.tsx
│   │   └── Settings.tsx
│   ├── store/                  # Zustand stores
│   │   ├── notifications.ts
│   │   ├── filters.ts
│   │   └── active-campaign.ts
│   ├── hooks/                  # useCampaignStream, useHealth, useCommandPalette
│   ├── lib/
│   │   ├── theme.ts            # CSS variable constants from industrial-scifi-hud
│   │   ├── severity.ts         # Color/label mapping
│   │   └── format.ts           # Date, duration, CVSS formatting
│   ├── router.tsx
│   ├── App.tsx
│   └── main.tsx
├── tailwind.config.ts
├── vite.config.ts
├── tsconfig.json
└── package.json
```

### Tailwind Token Mapping (`tailwind.config.ts`)

```typescript
// industrial-scifi-hud tokens
colors: {
  hud: {
    bg:         '#05090d',
    surface:    '#0c141b',
    surfaceAlt: '#12202a',
    border:     '#1c3c48',
    textPrimary:'#cfe8ee',
    textSec:    '#7fa6b3',
    textMuted:  '#4a6470',
    cyan:       '#00e5ff',
    amber:      '#ffb000',
    green:      '#39ff8a',
    red:        '#ff3b46',
    // terminal
    termBg:     '#000000',
    termGreen:  '#33ff33',
  },
  severity: {
    critical:   '#ff3b46',
    high:       '#ffb000',
    medium:     '#00e5ff',
    low:        '#39ff8a',
    info:       '#4a6470',
  }
},
fontFamily: {
  display: ['Orbitron', 'Rajdhani', 'sans-serif'],
  body:    ['Rajdhani', 'Inter', 'sans-serif'],
  mono:    ['Share Tech Mono', 'IBM Plex Mono', 'ui-monospace', 'monospace'],
},
```

---

## 10. Responsive Behavior

The tool is **desktop-first** (operators use large monitors). Minimum supported width: **1280px**.

| Breakpoint | Layout Change |
|---|---|
| `≥ 1600px` | Full 12-col grid, sidebar expanded (240px), split panels at 8/4 |
| `1280–1599px` | Sidebar collapses to icon rail (56px), split panels at 7/5 |
| `< 1280px` | Not officially supported; sidebar becomes hamburger, panels stack vertically |

The sidebar collapses to an icon rail automatically below 1600px — this is the expected behavior during a pentest when operators have terminal + browser side by side.

---

## 11. Accessibility

| Requirement | Implementation |
|---|---|
| Keyboard navigation | Tab order follows visual reading order; all interactive elements reachable |
| Focus indicators | Amber `#ffb000` 2px outline on all focusable elements (overrides browser default) |
| Color-only signals | Severity conveyed by color AND text label AND icon shape |
| Screen reader names | All icon-only buttons have `aria-label`; live findings feed uses `aria-live="polite"` |
| Modal focus traps | Radix Dialog handles focus trap and Esc key |
| Reduced motion | `@media (prefers-reduced-motion: reduce)` disables pulse animation, terminal scan effects |
| Target sizes | Minimum 36×36px for all interactive elements |
| Contrast ratio | Text on surface: `#cfe8ee` on `#0c141b` = ~11:1 (AAA) |

---

## 12. Security Constraints

| Risk | Mitigation |
|---|---|
| XSS via rendered Markdown in reports | All markdown output sanitized with DOMPurify before `dangerouslySetInnerHTML` |
| XSS via evidence/raw request display | Evidence code blocks rendered as `<pre><code>` with text content only, not innerHTML |
| CSRF on POST /launch | API server requires `Content-Type: application/json`; CORS restricted to localhost |
| Arbitrary command injection via launch form | Target validated client-side (URL/IP/CIDR regex) AND server-side before shell execution |
| Sensitive data exposure | API server binds to `127.0.0.1:8888` only — not accessible outside localhost |
| Path traversal in report filename | Server validates `filename` param contains only `[a-zA-Z0-9._-]` before file read |

---

## 13. Implementation Phases

### Phase 1 — Foundation (Week 1)
- [ ] `mcp/api/http_server.py`: FastAPI server with health, campaigns, findings, reports endpoints
- [ ] Vite + React + TypeScript scaffold in `frontend/`
- [ ] Tailwind config with HUD tokens
- [ ] `AppShell`, `Sidebar`, `TopBar` layout components
- [ ] React Router setup with all page stubs
- [ ] TanStack Query setup with API client

### Phase 2 — Dashboard + Campaigns (Week 2)
- [ ] `Dashboard` page: StatCards, RecentCampaigns table, SeverityDonut, RecentFindings feed
- [ ] `Campaigns` list page with status filters
- [ ] `CampaignDetail` page: static view for completed campaigns
- [ ] `FindingsTable` with severity/status filters + FindingDrawer

### Phase 3 — Live Monitoring (Week 3)
- [ ] SSE endpoint in API server (`/campaigns/:id/stream`, watchfiles)
- [ ] `TerminalPanel` (Xterm.js) with WebSocket output stream
- [ ] `LiveFindingsFeed` with SSE integration
- [ ] Live badge + elapsed timer
- [ ] `InfraGraph` (React Flow) for infrastructure topology

### Phase 4 — Launch + Reports (Week 4)
- [ ] `LaunchForm` with TARGET syntax builder and CLI preview
- [ ] `POST /launch` API endpoint (subprocess spawn)
- [ ] WebSocket stream for terminal output during launch
- [ ] `ReportViewer` with styled Markdown rendering
- [ ] Export CSV for findings, print PDF for reports

### Phase 5 — Polish (Week 5)
- [ ] `CommandPalette` (K) global search
- [ ] Notification system for new findings
- [ ] `Settings` page (health dashboard, API URL config)
- [ ] Keyboard navigation audit
- [ ] Accessibility audit (color contrast, ARIA, focus order)
- [ ] Performance review (bundle size, query cache tuning)

---

## 14. Residual Risks & Open Questions

| Risk | Impact | Mitigation |
|---|---|---|
| `watchfiles` latency on slow disks | SSE delay > 2s SLA | Fallback to 1-second polling if watchfiles not available |
| Xterm.js bundle size (~800KB) | Slower initial load | Lazy-load TerminalPanel component only on campaign detail page |
| React Flow with 50+ infra nodes | Canvas performance | Enable virtualization; limit to visible nodes in large campaigns |
| API server port conflict (8888) | Launch failure | Make port configurable via `BATITONG_API_PORT` env var |
| Cross-platform subprocess spawn (Windows) | Shell exec fails | API server documents Linux/macOS support; `batitong.sh` is bash-only by design |
| Report filenames with special chars | Path issues | Enforce slug validation on write (MCP side) and on read (API side) |

---

## 15. Deliverable Checklist (Pre-Implementation Gate)

- [x] Users, primary task, and measurable outcome named
- [x] Theme selected with rationale referencing `use_cases`, `mood`, and `avoid_when`
- [x] Token mapping documented (colors, fonts, spacing, radius)
- [x] All pages listed with IA and user flows
- [x] Component inventory with state matrix
- [x] API contract defined (all endpoints, request/response shape)
- [x] Tech stack decided with trade-off rationale
- [x] Responsive behavior defined
- [x] Accessibility requirements listed
- [x] Security constraints addressed (XSS, injection, CORS)
- [x] Implementation phased with clear milestones
- [x] Residual risks named

---

*Design document authored: 2026-06-20*  
*Ready for Phase 1 implementation upon approval*
