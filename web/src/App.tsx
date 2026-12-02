import { lazy, Suspense } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { AppShell } from "@/components/layout/app-shell";
import { Spinner } from "@/components/ui/spinner";
import { AuthProvider, useAuth } from "@/context/auth-context";

const SetupPage = lazy(() =>
  import("@/pages/setup-page").then((m) => ({ default: m.SetupPage })),
);
const LoginPage = lazy(() =>
  import("@/pages/login-page").then((m) => ({ default: m.LoginPage })),
);
const OverviewPage = lazy(() =>
  import("@/pages/overview-page").then((m) => ({ default: m.OverviewPage })),
);
const WizardPage = lazy(() =>
  import("@/pages/wizard-page").then((m) => ({ default: m.WizardPage })),
);
const MachinesPage = lazy(() =>
  import("@/pages/machines-page").then((m) => ({ default: m.MachinesPage })),
);
const CertificatesPage = lazy(() =>
  import("@/pages/certificates-page").then((m) => ({ default: m.CertificatesPage })),
);
const NginxPage = lazy(() =>
  import("@/pages/nginx-page").then((m) => ({ default: m.NginxPage })),
);
const InboundsPage = lazy(() =>
  import("@/pages/inbounds-page").then((m) => ({ default: m.InboundsPage })),
);
const RoutesPage = lazy(() =>
  import("@/pages/routes-page").then((m) => ({ default: m.RoutesPage })),
);
const OutboundsPage = lazy(() =>
  import("@/pages/outbounds-page").then((m) => ({ default: m.OutboundsPage })),
);
const PlansPage = lazy(() =>
  import("@/pages/plans-page").then((m) => ({ default: m.PlansPage })),
);
const GroupsPage = lazy(() =>
  import("@/pages/groups-page").then((m) => ({ default: m.GroupsPage })),
);
const UsersPage = lazy(() =>
  import("@/pages/users-page").then((m) => ({ default: m.UsersPage })),
);
const TrafficLogsPage = lazy(() =>
  import("@/pages/traffic-logs-page").then((m) => ({ default: m.TrafficLogsPage })),
);
const AlertsPage = lazy(() =>
  import("@/pages/alerts-page").then((m) => ({ default: m.AlertsPage })),
);

function PageFallback() {
  return (
    <div className="flex min-h-48 items-center justify-center gap-2 text-sm text-muted-foreground">
      <Spinner />
      <span>正在加载页面...</span>
    </div>
  );
}

function TunnelsRedirect() {
  const location = useLocation();
  const params = new URLSearchParams(location.search);
  const tab = params.get("tab");
  if (tab === "routes") {
    params.delete("tab");
    const qs = params.toString();
    return <Navigate to={`/routes${qs ? `?${qs}` : ""}`} replace />;
  }
  const qs = params.toString();
  return <Navigate to={`/outbounds${qs ? `?${qs}` : ""}`} replace />;
}

function AdminRoutes() {
  const { state } = useAuth();

  if (state.status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner />
        <span>正在连接 EdgeLink 控制平面...</span>
      </div>
    );
  }

  if (state.status === "setup") {
    return (
      <Suspense fallback={<PageFallback />}>
        <Routes>
          <Route path="/setup" element={<SetupPage />} />
          <Route path="*" element={<Navigate to="/setup" replace />} />
        </Routes>
      </Suspense>
    );
  }

  if (state.status === "unauthenticated") {
    return (
      <Suspense fallback={<PageFallback />}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="*" element={<Navigate to="/login" replace />} />
        </Routes>
      </Suspense>
    );
  }

  return (
    <Suspense fallback={<PageFallback />}>
      <Routes>
        <Route element={<AppShell />}>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/wizard" element={<WizardPage />} />
          <Route path="/machines" element={<MachinesPage />} />
          <Route path="/certificates" element={<CertificatesPage />} />
          <Route path="/nginx" element={<NginxPage />} />
          <Route path="/inbounds" element={<InboundsPage />} />
          <Route path="/routes" element={<RoutesPage />} />
          <Route path="/outbounds" element={<OutboundsPage />} />
          <Route path="/tunnels" element={<TunnelsRedirect />} />
          <Route path="/nodes-groups" element={<Navigate to="/inbounds" replace />} />
          <Route path="/plans" element={<PlansPage />} />
          <Route path="/users" element={<UsersPage />} />
          <Route path="/groups" element={<GroupsPage />} />
          <Route path="/traffic" element={<TrafficLogsPage />} />
          <Route path="/alerts" element={<AlertsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}

export function App() {
  return (
    <AuthProvider>
      <AdminRoutes />
    </AuthProvider>
  );
}

export default App;
