# Batitong Web Console

React + TypeScript single-page app for the **Batitong** autonomous pentest
platform. It consumes the JSON-storage HTTP gateway (`mcp/api/http_server.py`)
and renders an industrial-sci-fi HUD over campaigns, findings, infrastructure,
and reports.

## Stack

- React 18 + TypeScript + Vite 5
- React Router v6 · TanStack Query v5 · Zustand
- Tailwind CSS (HUD design tokens) + CSS custom properties
- lucide-react · marked + DOMPurify (sanitized report rendering)
- EventSource (SSE) for live campaign streaming

## Prerequisites

- Node.js 20+ and npm 9+
- The Batitong API gateway running on `127.0.0.1:8888`

## Run the API gateway

From the repo root:

```bash
cd mcp
pip install -r requirements.txt
python3 -m uvicorn api.http_server:app --host 127.0.0.1 --port 8888 --reload
```

Environment variables:

| Variable             | Default     | Purpose                       |
| -------------------- | ----------- | ----------------------------- |
| `BATITONG_API_HOST`  | `127.0.0.1` | Bind host (keep on localhost) |
| `BATITONG_API_PORT`  | `8888`      | Bind port                     |

## Run the frontend (dev)

```bash
cd frontend
npm install
npm run dev
```

The dev server runs on `http://localhost:5173` and proxies `/api` to the
gateway at `127.0.0.1:8888` (see `vite.config.ts`).

## Build for production

```bash
npm run build      # type-check + bundle to dist/
npm run preview    # preview the production build
```

Serve `dist/` from the same origin as the API gateway (or behind a reverse
proxy) so that `/api/v1/*` resolves without CORS.

## Scripts

| Command             | Description                          |
| ------------------- | ------------------------------------ |
| `npm run dev`       | Start Vite dev server                |
| `npm run build`     | Type-check (`tsc -b`) + Vite build   |
| `npm run preview`   | Preview the production bundle        |
| `npm run lint`      | ESLint (zero-warning policy)         |
| `npm run typecheck` | Type-check without emitting          |

## Project layout

```
frontend/
├── public/batitong-logo.svg
├── src/
│   ├── api/          # HTTP client + endpoint modules + SSE
│   ├── components/   # layout/, ui/ (HUD primitives)
│   ├── hooks/        # useHealth, useCampaignStream
│   ├── lib/          # theme tokens, severity, format, markdown
│   ├── pages/        # Dashboard, Campaigns, Findings, Reports, Launch, Settings
│   ├── store/        # Zustand stores (notifications, ui)
│   ├── App.tsx · router.tsx · main.tsx · index.css · types.ts
└── tailwind.config.ts · vite.config.ts · tsconfig.json
```

## Security notes

- The API gateway binds to `127.0.0.1` only — never expose it publicly.
- Report markdown is sanitized with DOMPurify before rendering.
- Report filenames and launch targets are validated server-side against
  strict allow-list regexes (path-traversal / command-injection defense).
