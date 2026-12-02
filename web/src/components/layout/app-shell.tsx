import type { ComponentType } from "react";
import { Link, Outlet, useLocation } from "react-router-dom";
import {
  ActivityIcon,
  BellRingIcon,
  GlobeIcon,
  LayersIcon,
  LayoutDashboardIcon,
  LogOutIcon,
  PackageIcon,
  RadioIcon,
  RouteIcon,
  ServerIcon,
  ShieldCheckIcon,
  ShieldIcon,
  SplitIcon,
  UsersIcon,
  UsersRoundIcon,
  WandSparklesIcon,
} from "lucide-react";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
} from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import { useAuth } from "@/context/auth-context";
import { getAdminBasePath } from "@/lib/admin-path";

interface NavItem {
  path: string;
  label: string;
  icon: ComponentType;
}

interface NavSection {
  label: string;
  items: NavItem[];
}

const NAV_SECTIONS: NavSection[] = [
  {
    label: "总览",
    items: [
      { path: "/", label: "概览", icon: LayoutDashboardIcon },
      { path: "/wizard", label: "一键上线向导", icon: WandSparklesIcon },
    ],
  },
  {
    label: "基础设施",
    items: [
      { path: "/machines", label: "边缘服务器", icon: ServerIcon },
      { path: "/certificates", label: "证书与域名", icon: ShieldCheckIcon },
      { path: "/nginx", label: "Nginx 反代与 SNI", icon: GlobeIcon },
    ],
  },
  {
    label: "代理与订阅",
    items: [
      { path: "/inbounds", label: "入站", icon: RadioIcon },
      { path: "/routes", label: "路由列表", icon: RouteIcon },
      { path: "/outbounds", label: "出站", icon: SplitIcon },
    ],
  },
  {
    label: "用户与观测",
    items: [
      { path: "/plans", label: "套餐与前台", icon: PackageIcon },
      { path: "/users", label: "用户管理", icon: UsersIcon },
      { path: "/groups", label: "用户组", icon: UsersRoundIcon },
      { path: "/traffic", label: "流量审计", icon: ActivityIcon },
      { path: "/alerts", label: "监控与告警", icon: BellRingIcon },
    ],
  },
];

const ALL_NAV_ITEMS: NavItem[] = NAV_SECTIONS.flatMap((s) => s.items);

export function AppShell() {
  const location = useLocation();
  const { state, actions } = useAuth();
  const currentNav =
    ALL_NAV_ITEMS.find((item) =>
      item.path === "/" ? location.pathname === "/" : location.pathname.startsWith(item.path),
    ) ?? ALL_NAV_ITEMS[0];

  return (
    <SidebarProvider>
      <Sidebar>
        <SidebarHeader>
          <div className="flex items-center gap-2 px-2 py-1.5">
            <div className="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <ShieldIcon />
            </div>
            <div className="flex min-w-0 flex-col">
              <span className="truncate text-sm font-semibold">EdgeLink</span>
              <span className="truncate text-xs text-muted-foreground">中心节点控制台</span>
            </div>
          </div>
        </SidebarHeader>
        <Separator />
        <SidebarContent>
          {NAV_SECTIONS.map((section) => (
            <SidebarGroup key={section.label}>
              <SidebarGroupLabel>{section.label}</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {section.items.map((item) => {
                    const Icon = item.icon;
                    const active =
                      item.path === "/"
                        ? location.pathname === "/"
                        : location.pathname.startsWith(item.path);
                    return (
                      <SidebarMenuItem key={item.path}>
                        <SidebarMenuButton
                          isActive={active}
                          tooltip={item.label}
                          render={<Link to={item.path} />}
                        >
                          <Icon />
                          <span>{item.label}</span>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          ))}
        </SidebarContent>
        <SidebarFooter>
          <div className="flex flex-col gap-2 p-2">
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <LayersIcon />
              <span className="truncate">入口: {getAdminBasePath()}</span>
            </div>
            <Button variant="outline" size="sm" onClick={() => void actions.logout()}>
              <LogOutIcon data-icon="inline-start" />
              退出登录 {state.username ? `(${state.username})` : ""}
            </Button>
          </div>
        </SidebarFooter>
      </Sidebar>

      <SidebarInset>
        <header className="flex h-14 shrink-0 items-center gap-2 border-b px-4">
          <SidebarTrigger />
          <Separator orientation="vertical" className="h-4" />
          <Breadcrumb>
            <BreadcrumbList>
              <BreadcrumbItem>
                <BreadcrumbPage>{currentNav.label}</BreadcrumbPage>
              </BreadcrumbItem>
            </BreadcrumbList>
          </Breadcrumb>
        </header>
        <main className="flex flex-1 flex-col gap-6 p-6">
          <Outlet />
        </main>
      </SidebarInset>
    </SidebarProvider>
  );
}
