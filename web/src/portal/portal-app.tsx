import { Navigate, Route, Routes } from "react-router-dom";
import { Spinner } from "@/components/ui/spinner";
import { PortalAuthProvider, usePortalAuth } from "@/portal/portal-auth-context";
import { PortalAuthPage } from "@/portal/portal-auth-page";
import { PortalDashboardPage } from "@/portal/portal-dashboard-page";

function PortalRoutes() {
  const { state } = usePortalAuth();

  if (state.status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner />
        <span>正在加载用户自助前台...</span>
      </div>
    );
  }

  if (state.status === "unauthenticated") {
    return (
      <Routes>
        <Route path="/" element={<PortalAuthPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route path="/" element={<PortalDashboardPage />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function PortalApp() {
  return (
    <PortalAuthProvider>
      <PortalRoutes />
    </PortalAuthProvider>
  );
}

export default PortalApp;
