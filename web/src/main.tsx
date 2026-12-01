import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter } from "react-router-dom";
import { Spinner } from "@/components/ui/spinner";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import "./index.css";

const AdminApp = lazy(() => import("@/App"));
const PortalApp = lazy(() => import("@/portal/portal-app"));

function detectPortalMode(): boolean {
  if (typeof window !== "undefined") {
    if (
      (window as Window & { __EDGELINK_APP_MODE__?: string })
        .__EDGELINK_APP_MODE__ === "portal"
    ) {
      return true;
    }
    const meta = document
      .querySelector('meta[name="edgelink-app-mode"]')
      ?.getAttribute("content");
    if (meta === "portal") {
      return true;
    }
  }
  return (import.meta.env?.VITE_APP_MODE as string | undefined) === "portal";
}

function BootFallback() {
  return (
    <div className="flex min-h-screen items-center justify-center gap-2 text-sm text-muted-foreground">
      <Spinner />
      <span>正在加载 EdgeLink...</span>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <HashRouter>
      <TooltipProvider>
        <Suspense fallback={<BootFallback />}>
          {detectPortalMode() ? <PortalApp /> : <AdminApp />}
        </Suspense>
        <Toaster position="top-right" richColors />
      </TooltipProvider>
    </HashRouter>
  </StrictMode>,
);
