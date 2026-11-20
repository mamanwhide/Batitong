import { createBrowserRouter } from "react-router-dom";
import { lazy } from "react";
import { RequireAuth } from "@/components/auth/RequireAuth";

// Lazy-load pages so each route is its own chunk — keeps the initial bundle
// small and defers heavy deps (Recharts, React Flow, Xterm) until needed.
const DashboardPage = lazy(() =>
  import("@/pages/DashboardPage").then((m) => ({ default: m.DashboardPage })),
);
const CampaignsPage = lazy(() =>
  import("@/pages/CampaignsPage").then((m) => ({ default: m.CampaignsPage })),
);
const CampaignDetailPage = lazy(() =>
  import("@/pages/CampaignDetailPage").then((m) => ({ default: m.CampaignDetailPage })),
);
const CampaignReportPage = lazy(() =>
  import("@/pages/CampaignReportPage").then((m) => ({ default: m.CampaignReportPage })),
);
const FindingsPage = lazy(() =>
  import("@/pages/FindingsPage").then((m) => ({ default: m.FindingsPage })),
);
const ReportsPage = lazy(() =>
  import("@/pages/ReportsPage").then((m) => ({ default: m.ReportsPage })),
);
const ReportViewPage = lazy(() =>
  import("@/pages/ReportViewPage").then((m) => ({ default: m.ReportViewPage })),
);
const LaunchPage = lazy(() =>
  import("@/pages/LaunchPage").then((m) => ({ default: m.LaunchPage })),
);
const PromptConsolePage = lazy(() =>
  import("@/pages/PromptConsolePage").then((m) => ({
    default: m.PromptConsolePage,
  })),
);
const SettingsPage = lazy(() =>
  import("@/pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const LoginPage = lazy(() =>
  import("@/pages/LoginPage").then((m) => ({ default: m.LoginPage })),
);
const NotFoundPage = lazy(() =>
  import("@/pages/NotFoundPage").then((m) => ({ default: m.NotFoundPage })),
);

export const router = createBrowserRouter([
  {
    path: "/login",
    element: <LoginPage />,
  },
  {
    path: "/",
    element: <RequireAuth />,
    children: [
      { index: true, element: <DashboardPage /> },
      { path: "campaigns", element: <CampaignsPage /> },
      { path: "campaigns/:id", element: <CampaignDetailPage /> },
      { path: "campaigns/:id/report", element: <CampaignReportPage /> },
      { path: "findings", element: <FindingsPage /> },
      { path: "reports", element: <ReportsPage /> },
      { path: "reports/:filename", element: <ReportViewPage /> },
      { path: "launch", element: <LaunchPage /> },
      { path: "prompt", element: <PromptConsolePage /> },
      { path: "settings", element: <SettingsPage /> },
      { path: "*", element: <NotFoundPage /> },
    ],
  },
]);
