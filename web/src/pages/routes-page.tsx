import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RouteIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import {
  buildMachineOutboundSelectItems,
  RouteRuleDialog,
} from "@/components/tunnels/route-rule-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api-client";
import { safeJsonParse } from "@/lib/format";
import { summarizeRouteMatchJSON } from "@/lib/phase3-helpers";
import type {
  ChainPresetsResponse,
  Inbound,
  Machine,
  Outbound,
  ReverseTunnel,
  RouteRule,
} from "@/types/api";

function extractMatchInboundTags(rawJson: string): string[] {
  const obj = safeJsonParse<Record<string, unknown>>(rawJson || "{}", {});
  const raw = obj.inbound;
  if (Array.isArray(raw)) {
    return raw
      .filter((item): item is string => typeof item === "string")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (typeof raw === "string" && raw.trim()) {
    return [raw.trim()];
  }
  return [];
}

function summarizeNonInboundMatch(rawJson: string): string {
  const obj = safeJsonParse<Record<string, unknown> | null>(rawJson || "{}", null);
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return summarizeRouteMatchJSON(rawJson);
  }
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k !== "inbound") {
      rest[k] = v;
    }
  }
  if (Object.keys(rest).length === 0) {
    return Object.keys(obj).length > 0 ? "" : "全部流量 (兜底匹配)";
  }
  return summarizeRouteMatchJSON(JSON.stringify(rest));
}

export function RoutesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [machineFilter, setMachineFilter] = useState(
    () => searchParams.get("machine") || "all",
  );
  const [loading, setLoading] = useState(true);

  const [machines, setMachines] = useState<Machine[]>([]);
  const [inbounds, setInbounds] = useState<Inbound[]>([]);
  const [outbounds, setOutbounds] = useState<Outbound[]>([]);
  const [tunnels, setTunnels] = useState<ReverseTunnel[]>([]);
  const [routeRules, setRouteRules] = useState<RouteRule[]>([]);
  const [presets, setPresets] = useState<ChainPresetsResponse | null>(null);

  const [pendingRuleIds, setPendingRuleIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<RouteRule | null>(null);
  const [deletingRule, setDeletingRule] = useState<RouteRule | null>(null);
  const [ruleDeletePending, setRuleDeletePending] = useState(false);

  useEffect(() => {
    const paramMachine = searchParams.get("machine") || "all";
    setMachineFilter(paramMachine);
  }, [searchParams]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [mList, inbList, outList, ruleList, tunList, presetRes] =
        await Promise.all([
          api.machines.list(),
          api.inbounds.list(),
          api.outbounds.list(),
          api.routeRules.list(),
          api.reverseTunnels.list(),
          api.chains.presets().catch(() => null),
        ]);
      setMachines(mList);
      setInbounds(inbList);
      setOutbounds(outList);
      setRouteRules(ruleList);
      setTunnels(tunList);
      setPresets(presetRes);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载路由列表失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
  );

  const filterItems = useMemo(
    () => [
      { label: "全部边缘服务器", value: "all" },
      ...machines.map((m) => ({ label: m.name, value: m.id })),
    ],
    [machines],
  );

  const filteredRouteRules = useMemo(() => {
    const base =
      machineFilter === "all"
        ? routeRules
        : routeRules.filter((r) => r.machine_id === machineFilter);
    return base.slice().sort((a, b) => {
      if (a.priority !== b.priority) {
        return a.priority - b.priority;
      }
      if (a.created_at !== b.created_at) {
        return a.created_at < b.created_at ? -1 : 1;
      }
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
  }, [routeRules, machineFilter]);

  const handleMachineFilterChange = (nextVal: string | null) => {
    const next = nextVal || "all";
    setMachineFilter(next);
    const nextParams = new URLSearchParams(searchParams);
    if (next === "all") {
      nextParams.delete("machine");
    } else {
      nextParams.set("machine", next);
    }
    setSearchParams(nextParams, { replace: true });
  };

  const withRulePending = async (
    ruleId: string,
    fn: () => Promise<void>,
  ) => {
    setPendingRuleIds((prev) => {
      const next = new Set(prev);
      next.add(ruleId);
      return next;
    });
    try {
      await fn();
    } finally {
      setPendingRuleIds((prev) => {
        const next = new Set(prev);
        next.delete(ruleId);
        return next;
      });
    }
  };

  const handleToggleRule = async (rule: RouteRule, nextEnabled: boolean) => {
    await withRulePending(rule.id, async () => {
      try {
        await api.routeRules.update(rule.id, { enabled: nextEnabled });
        toast.success(`路由规则已${nextEnabled ? "启用" : "停用"}`);
        await loadAll();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "更新路由规则状态失败");
      }
    });
  };

  const handleQuickSwitchOutbound = async (
    rule: RouteRule,
    nextOutboundTag: string,
  ) => {
    if (!nextOutboundTag || nextOutboundTag === rule.outbound_tag) {
      return;
    }
    await withRulePending(rule.id, async () => {
      try {
        await api.routeRules.update(rule.id, { outbound_tag: nextOutboundTag });
        toast.success(`已将规则目标出站切换为 ${nextOutboundTag}`);
        await loadAll();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "切换目标出站失败");
      }
    });
  };

  const handleDeleteRule = async () => {
    if (!deletingRule) {
      return;
    }
    setRuleDeletePending(true);
    try {
      await api.routeRules.delete(deletingRule.id);
      toast.success("路由规则已删除");
      setDeletingRule(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除路由规则失败");
    } finally {
      setRuleDeletePending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">路由列表</h1>
          <p className="text-sm text-muted-foreground">
            管理各边缘服务器的流量分发规则，支持按入站、规则集、域名或端口导向目标出站。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Select
            items={filterItems}
            value={machineFilter}
            onValueChange={handleMachineFilterChange}
          >
            <SelectTrigger size="sm" className="w-48">
              <SelectValue placeholder="按边缘服务器筛选" />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {filterItems.map((item) => (
                  <SelectItem key={item.value} value={item.value}>
                    {item.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>

          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>

          <Button
            size="sm"
            onClick={() => {
              setEditingRule(null);
              setRuleDialogOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            添加规则
          </Button>
        </div>
      </div>

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
          <Skeleton className="h-48 w-full rounded-xl" />
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {/* Pinned #0 Built-in Sniff Card */}
          <Card className="border-dashed bg-muted/20">
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <Badge variant="secondary" className="font-mono">
                    #0
                  </Badge>
                  <Badge variant="outline">系统内置</Badge>
                </div>
                <ShieldCheckIcon className="size-4 text-muted-foreground" />
              </div>
              <CardTitle className="pt-1 text-base">
                域名嗅探 (sniff)
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-1 flex-col justify-between gap-3 text-xs text-muted-foreground">
              <p className="leading-relaxed">
                中心节点在编译下发配置时自动注入首条域名嗅探规则，用于跨机转发保留目标域名，并确保最终 DNS 在落地边缘服务器本机解析。
              </p>
              <div className="rounded-md border border-dashed bg-background/70 px-2.5 py-1.5 font-mono text-[11px]">
                action: &quot;sniff&quot; · 自动注入 · 只读
              </div>
            </CardContent>
          </Card>

          {filteredRouteRules.map((rule) => {
            const machine = machineMap.get(rule.machine_id);
            const matchedInboundTags = extractMatchInboundTags(rule.match_json);
            const restSummary = summarizeNonInboundMatch(rule.match_json);
            const isPending = pendingRuleIds.has(rule.id);
            const outboundItems = buildMachineOutboundSelectItems({
              machineId: rule.machine_id,
              outbounds,
              reverseTunnels: tunnels,
              machines,
              inbounds,
              currentValue: rule.outbound_tag,
            });

            return (
              <Card
                key={rule.id}
                className={rule.enabled ? "" : "opacity-75"}
              >
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="outline" className="font-mono">
                        #{rule.priority}
                      </Badge>
                      <Badge variant="secondary">
                        {machine?.name || rule.machine_id}
                      </Badge>
                    </div>
                    <Switch
                      size="sm"
                      checked={rule.enabled}
                      disabled={isPending}
                      aria-label="切换路由规则状态"
                      onCheckedChange={(checked) =>
                        void handleToggleRule(rule, Boolean(checked))
                      }
                    />
                  </div>
                </CardHeader>

                <CardContent className="flex flex-1 flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <span className="text-[11px] font-medium text-muted-foreground">
                      匹配条件
                    </span>
                    {matchedInboundTags.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {matchedInboundTags.map((tag) => (
                          <Badge
                            key={`${rule.id}-inb-${tag}`}
                            variant="secondary"
                            className="font-mono text-[11px]"
                          >
                            入站: {tag}
                          </Badge>
                        ))}
                      </div>
                    ) : null}
                    {restSummary ? (
                      <p className="line-clamp-2 text-xs text-muted-foreground">
                        {restSummary}
                      </p>
                    ) : null}
                  </div>

                  <div className="flex flex-col gap-1.5">
                    <span className="text-[11px] font-medium text-muted-foreground">
                      目标出站
                    </span>
                    <Select
                      items={outboundItems}
                      value={rule.outbound_tag}
                      disabled={isPending}
                      onValueChange={(nextTag) => {
                        if (nextTag) {
                          void handleQuickSwitchOutbound(rule, nextTag);
                        }
                      }}
                    >
                      <SelectTrigger size="sm" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {outboundItems.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </div>
                </CardContent>

                <CardFooter className="flex items-center justify-end gap-2 border-t pt-3">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setEditingRule(rule);
                      setRuleDialogOpen(true);
                    }}
                  >
                    <PencilIcon data-icon="inline-start" />
                    编辑
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => setDeletingRule(rule)}
                  >
                    <Trash2Icon data-icon="inline-start" />
                    删除
                  </Button>
                </CardFooter>
              </Card>
            );
          })}

          {filteredRouteRules.length === 0 ? (
            <Card className="md:col-span-1 xl:col-span-2">
              <CardContent className="flex h-full items-center justify-center py-6">
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <RouteIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无自定义路由规则</EmptyTitle>
                    <EmptyDescription>
                      创建规则即可将指定入站、域名或规则集流量导向本机直出、无公网回连出站或其它代理出口。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingRule(null);
                        setRuleDialogOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      添加规则
                    </Button>
                  </EmptyContent>
                </Empty>
              </CardContent>
            </Card>
          ) : null}
        </div>
      )}

      <RouteRuleDialog
        open={ruleDialogOpen}
        onOpenChange={setRuleDialogOpen}
        machines={machines}
        inbounds={inbounds}
        outbounds={outbounds}
        reverseTunnels={tunnels}
        presets={presets}
        editing={editingRule}
        defaultMachineId={machineFilter === "all" ? undefined : machineFilter}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deletingRule !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingRule(null);
          }
        }}
        title="删除路由规则"
        description="确认删除该条路由规则吗？删除后对应流量将按后续规则或默认直连处理。"
        confirmLabel="确认删除"
        pending={ruleDeletePending}
        onConfirm={handleDeleteRule}
      />
    </div>
  );
}
