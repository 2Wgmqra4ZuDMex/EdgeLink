import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  BellRingIcon,
  InfoIcon,
  MailIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldAlertIcon,
  Trash2Icon,
  WebhookIcon,
} from "lucide-react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api-client";
import { formatBytes, formatDateTime, safeJsonParse } from "@/lib/format";
import {
  ALERT_CHANNEL_TYPE_LABELS,
  ALL_ALERT_EVENT_LABELS,
  PHASE3_ALERT_EVENT_TYPES,
  formatAlertDeliveryStatus,
  formatAlertSeverity,
  getAlertEventLabel,
  hasAlertChannelSecret,
  parseAlertRuleThreshold,
  summarizeAlertChannelTarget,
  validateAndBuildAlertChannelPayload,
  validateAndBuildAlertRuleThresholdJSON,
} from "@/lib/phase3-helpers";
import type {
  AlertChannelType,
  AlertChannelView,
  AlertEvent,
  AlertRule,
  AlertRuleThreshold,
  Machine,
} from "@/types/api";

interface HeaderRow {
  id: string;
  key: string;
  value: string;
}

function makeHeaderRow(key = "", value = ""): HeaderRow {
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    key,
    value,
  };
}

const CHANNEL_TYPE_ITEMS: { label: string; value: AlertChannelType }[] = [
  { label: "Telegram 机器人", value: "telegram" },
  { label: "通用 Webhook", value: "webhook" },
  { label: "邮件 (SMTP)", value: "smtp" },
];

const SMTP_TLS_MODE_ITEMS = [
  { label: "STARTTLS (推荐，常见 587 端口)", value: "starttls" },
  { label: "隐式 TLS/SSL (常见 465 端口)", value: "tls" },
  { label: "自动协商 (auto)", value: "auto" },
  { label: "明文无加密 (none，仅内网中继)", value: "none" },
];

const EVENT_LIMIT_ITEMS = [
  { label: "最近 100 条", value: "100" },
  { label: "最近 300 条", value: "300" },
  { label: "最近 500 条", value: "500" },
  { label: "最近 1000 条", value: "1000" },
];

const EVENT_STATUS_FILTER_ITEMS = [
  { label: "全部投递状态", value: "all" },
  { label: "已发送 (sent)", value: "sent" },
  { label: "发送失败 (failed)", value: "failed" },
  { label: "待发送 (pending)", value: "pending" },
];

const EVENT_SEVERITY_FILTER_ITEMS = [
  { label: "全部告警级别", value: "all" },
  { label: "严重 (critical)", value: "critical" },
  { label: "警告 (warning)", value: "warning" },
  { label: "通知 (info)", value: "info" },
];

function summarizeRuleThreshold(rule: AlertRule): string {
  const parsed = safeJsonParse<AlertRuleThreshold>(rule.threshold_json, {});
  const parts: string[] = [];
  const cd = parsed.cooldown_sec && parsed.cooldown_sec > 0 ? parsed.cooldown_sec : 300;
  parts.push(`冷却 ${cd}s`);
  if (rule.event_type === "traffic.anomaly") {
    if (parsed.window_bytes_threshold && parsed.window_bytes_threshold > 0) {
      parts.push(`窗口上限 ${formatBytes(parsed.window_bytes_threshold)}`);
    }
    if (parsed.baseline_multiplier && parsed.baseline_multiplier > 0) {
      parts.push(`基线 ${parsed.baseline_multiplier}x`);
    }
    if (parsed.min_anomaly_bytes && parsed.min_anomaly_bytes > 0) {
      parts.push(`底线 ${formatBytes(parsed.min_anomaly_bytes)}`);
    }
  }
  return parts.join(" · ");
}

export function AlertsPage() {
  const [activeTab, setActiveTab] = useState<"channels" | "rules" | "events">("channels");
  const [channels, setChannels] = useState<AlertChannelView[]>([]);
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [events, setEvents] = useState<AlertEvent[]>([]);
  const [machines, setMachines] = useState<Machine[]>([]);
  const [loading, setLoading] = useState(true);
  const [eventsLoading, setEventsLoading] = useState(false);

  // Per-row action states
  const [testingChannelId, setTestingChannelId] = useState<string | null>(null);
  const [togglingChannelId, setTogglingChannelId] = useState<string | null>(null);
  const [togglingRuleId, setTogglingRuleId] = useState<string | null>(null);

  // Delete dialogs
  const [deletingChannel, setDeletingChannel] = useState<AlertChannelView | null>(null);
  const [deletingRule, setDeletingRule] = useState<AlertRule | null>(null);
  const [deletePending, setDeletePending] = useState(false);

  // Channel form dialog
  const [channelDialogOpen, setChannelDialogOpen] = useState(false);
  const [editingChannel, setEditingChannel] = useState<AlertChannelView | null>(null);
  const [chName, setChName] = useState("");
  const [chType, setChType] = useState<AlertChannelType>("telegram");
  const [chEnabled, setChEnabled] = useState(true);
  const [tgBotToken, setTgBotToken] = useState("");
  const [tgChatId, setTgChatId] = useState("");
  const [tgApiBaseUrl, setTgApiBaseUrl] = useState("");
  const [whUrl, setWhUrl] = useState("");
  const [whHmacSecret, setWhHmacSecret] = useState("");
  const [whBearerToken, setWhBearerToken] = useState("");
  const [whTimeoutSec, setWhTimeoutSec] = useState("10");
  const [whHeaders, setWhHeaders] = useState<HeaderRow[]>([]);
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpUsername, setSmtpUsername] = useState("");
  const [smtpPassword, setSmtpPassword] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTo, setSmtpTo] = useState("");
  const [smtpTlsMode, setSmtpTlsMode] = useState("starttls");
  const [channelSaving, setChannelSaving] = useState(false);

  // Rule form dialog
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null);
  const [ruleName, setRuleName] = useState("");
  const [ruleEventType, setRuleEventType] = useState<string>("node.offline");
  const [ruleChannelIds, setRuleChannelIds] = useState<string[]>([]);
  const [ruleCooldownSec, setRuleCooldownSec] = useState("300");
  const [ruleWindowBytes, setRuleWindowBytes] = useState("");
  const [ruleBaselineMult, setRuleBaselineMult] = useState("");
  const [ruleMinSamples, setRuleMinSamples] = useState("");
  const [ruleMinAnomalyBytes, setRuleMinAnomalyBytes] = useState("");
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleSaving, setRuleSaving] = useState(false);

  // Events filtering
  const [eventLimit, setEventLimit] = useState("100");
  const eventLimitRef = useRef(eventLimit);
  useEffect(() => {
    eventLimitRef.current = eventLimit;
  }, [eventLimit]);
  const [eventTypeFilter, setEventTypeFilter] = useState("all");
  const [eventStatusFilter, setEventStatusFilter] = useState("all");
  const [eventSeverityFilter, setEventSeverityFilter] = useState("all");
  const [eventSearch, setEventSearch] = useState("");

  const loadAll = useCallback(async (limitOverride?: number) => {
    const limitNum = limitOverride ?? (Number(eventLimitRef.current) || 100);
    setLoading(true);
    try {
      const [chList, ruleList, evtList, machineList] = await Promise.all([
        api.alerts.channels.list(),
        api.alerts.rules.list(),
        api.alerts.events.list(limitNum),
        api.machines.list(),
      ]);
      setChannels(chList);
      setRules(ruleList);
      setEvents(evtList);
      setMachines(machineList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "加载监控与告警数据失败");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadEventsOnly = useCallback(async (limitNum: number) => {
    setEventsLoading(true);
    try {
      const evtList = await api.alerts.events.list(limitNum);
      setEvents(evtList);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "刷新告警记录失败");
    } finally {
      setEventsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(100);
  }, [loadAll]);

  const channelMap = useMemo(
    () => new Map(channels.map((ch) => [ch.id, ch])),
    [channels],
  );

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
  );

  const ruleEventTypeItems = useMemo(() => {
    const items = PHASE3_ALERT_EVENT_TYPES.map((item) => ({
      label: `${item.label} (${item.value})`,
      value: item.value as string,
    }));
    if (
      ruleEventType &&
      !items.some((item) => item.value === ruleEventType)
    ) {
      items.push({
        label: `${getAlertEventLabel(ruleEventType)} (${ruleEventType})`,
        value: ruleEventType,
      });
    }
    return items;
  }, [ruleEventType]);

  const eventTypeFilterItems = useMemo(
    () => [
      { label: "全部事件类型", value: "all" },
      ...Object.entries(ALL_ALERT_EVENT_LABELS).map(([val, label]) => ({
        label: `${label} (${val})`,
        value: val,
      })),
    ],
    [],
  );

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return events.filter((evt) => {
      if (eventTypeFilter !== "all" && evt.event_type !== eventTypeFilter) {
        return false;
      }
      if (eventStatusFilter !== "all" && evt.delivery_status !== eventStatusFilter) {
        return false;
      }
      if (eventSeverityFilter !== "all" && evt.severity !== eventSeverityFilter) {
        return false;
      }
      if (q) {
        const machineName = evt.machine_id
          ? (machineMap.get(evt.machine_id)?.name ?? "")
          : "";
        const haystack = [
          evt.title,
          evt.message,
          evt.delivery_error,
          evt.machine_id ?? "",
          machineName,
          evt.event_type,
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) {
          return false;
        }
      }
      return true;
    });
  }, [
    events,
    eventTypeFilter,
    eventStatusFilter,
    eventSeverityFilter,
    eventSearch,
    machineMap,
  ]);

  const openCreateChannel = () => {
    setEditingChannel(null);
    setChName("");
    setChType("telegram");
    setChEnabled(true);
    setTgBotToken("");
    setTgChatId("");
    setTgApiBaseUrl("");
    setWhUrl("");
    setWhHmacSecret("");
    setWhBearerToken("");
    setWhTimeoutSec("10");
    setWhHeaders([]);
    setSmtpHost("");
    setSmtpPort("587");
    setSmtpUsername("");
    setSmtpPassword("");
    setSmtpFrom("");
    setSmtpTo("");
    setSmtpTlsMode("starttls");
    setChannelDialogOpen(true);
  };

  const openEditChannel = (ch: AlertChannelView) => {
    const cfg = ch.config ?? {};
    const str = (k: string) => (typeof cfg[k] === "string" ? cfg[k] : "");
    setEditingChannel(ch);
    setChName(ch.name);
    setChType((ch.type as AlertChannelType) || "telegram");
    setChEnabled(ch.enabled);

    // Leave secret fields blank on edit so untouched secrets stay preserved server-side
    setTgBotToken("");
    setTgChatId(str("chat_id"));
    setTgApiBaseUrl(str("api_base_url"));

    setWhUrl(str("url"));
    setWhHmacSecret("");
    setWhBearerToken("");
    setWhTimeoutSec(
      typeof cfg.timeout_sec === "number" && cfg.timeout_sec > 0
        ? String(cfg.timeout_sec)
        : "10",
    );
    const hdrs =
      typeof cfg.headers === "object" && cfg.headers !== null && !Array.isArray(cfg.headers)
        ? Object.entries(cfg.headers as Record<string, unknown>).map(([k, v]) =>
            makeHeaderRow(k, typeof v === "string" ? v : String(v ?? "")),
          )
        : [];
    setWhHeaders(hdrs);

    setSmtpHost(str("host"));
    setSmtpPort(cfg.port !== undefined ? String(cfg.port) : "587");
    setSmtpUsername(str("username"));
    setSmtpPassword("");
    setSmtpFrom(str("from"));
    const toList = Array.isArray(cfg.to)
      ? cfg.to.filter((item): item is string => typeof item === "string").join(", ")
      : str("to");
    setSmtpTo(toList);
    setSmtpTlsMode(str("tls_mode") || "starttls");

    setChannelDialogOpen(true);
  };

  const handleSaveChannel = async (e: FormEvent) => {
    e.preventDefault();
    const res = validateAndBuildAlertChannelPayload({
      isEdit: editingChannel !== null,
      existingChannel: editingChannel,
      name: chName,
      type: chType,
      enabled: chEnabled,
      bot_token: tgBotToken,
      chat_id: tgChatId,
      api_base_url: tgApiBaseUrl,
      url: whUrl,
      hmac_secret: whHmacSecret,
      bearer_token: whBearerToken,
      timeout_sec: whTimeoutSec,
      header_rows: whHeaders,
      smtp_host: smtpHost,
      smtp_port: smtpPort,
      smtp_username: smtpUsername,
      smtp_password: smtpPassword,
      smtp_from: smtpFrom,
      smtp_to: smtpTo,
      smtp_tls_mode: smtpTlsMode,
    });
    if (res.error || !res.payload) {
      toast.error(res.error || "渠道参数校验失败");
      return;
    }

    setChannelSaving(true);
    try {
      if (editingChannel) {
        await api.alerts.channels.update(editingChannel.id, res.payload);
        toast.success(`告警渠道「${res.payload.name}」已更新`);
      } else {
        await api.alerts.channels.create(res.payload);
        toast.success(`告警渠道「${res.payload.name}」已创建`);
      }
      setChannelDialogOpen(false);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存告警渠道失败");
    } finally {
      setChannelSaving(false);
    }
  };

  const handleTestChannel = async (ch: AlertChannelView) => {
    setTestingChannelId(ch.id);
    try {
      await api.alerts.channels.test(ch.id);
      toast.success(`渠道「${ch.name}」测试通知发送成功`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "测试通知发送失败");
    } finally {
      setTestingChannelId(null);
    }
  };

  const handleToggleChannelEnabled = async (ch: AlertChannelView, next: boolean) => {
    setTogglingChannelId(ch.id);
    try {
      await api.alerts.channels.update(ch.id, { enabled: next });
      toast.success(next ? `已启用渠道「${ch.name}」` : `已停用渠道「${ch.name}」`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新渠道状态失败");
    } finally {
      setTogglingChannelId(null);
    }
  };

  const handleDeleteChannel = async () => {
    if (!deletingChannel) {
      return;
    }
    setDeletePending(true);
    try {
      await api.alerts.channels.delete(deletingChannel.id);
      toast.success(`告警渠道「${deletingChannel.name}」已删除`);
      setDeletingChannel(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除告警渠道失败");
    } finally {
      setDeletePending(false);
    }
  };

  const openCreateRule = () => {
    setEditingRule(null);
    setRuleName("");
    setRuleEventType("node.offline");
    setRuleChannelIds(channels.length > 0 ? [channels[0].id] : []);
    setRuleCooldownSec("300");
    setRuleWindowBytes("");
    setRuleBaselineMult("");
    setRuleMinSamples("");
    setRuleMinAnomalyBytes("");
    setRuleEnabled(true);
    setRuleDialogOpen(true);
  };

  const openEditRule = (rule: AlertRule) => {
    const th = parseAlertRuleThreshold(rule.threshold_json);
    setEditingRule(rule);
    setRuleName(rule.name);
    setRuleEventType(rule.event_type);
    setRuleChannelIds([...rule.channel_ids]);
    setRuleCooldownSec(th.cooldown_sec);
    setRuleWindowBytes(th.window_bytes_threshold);
    setRuleBaselineMult(th.baseline_multiplier);
    setRuleMinSamples(th.min_baseline_samples);
    setRuleMinAnomalyBytes(th.min_anomaly_bytes);
    setRuleEnabled(rule.enabled);
    setRuleDialogOpen(true);
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim()) {
      toast.error("请填写告警规则名称");
      return;
    }
    if (ruleChannelIds.length === 0) {
      toast.error("请至少选择一个推送渠道");
      return;
    }
    const thRes = validateAndBuildAlertRuleThresholdJSON(ruleEventType, {
      cooldown_sec: ruleCooldownSec,
      window_bytes_threshold: ruleWindowBytes,
      baseline_multiplier: ruleBaselineMult,
      min_baseline_samples: ruleMinSamples,
      min_anomaly_bytes: ruleMinAnomalyBytes,
    });
    if (thRes.error || !thRes.threshold_json) {
      toast.error(thRes.error || "规则阈值配置无效");
      return;
    }

    setRuleSaving(true);
    try {
      const payload = {
        name: ruleName.trim(),
        event_type: ruleEventType,
        channel_ids: ruleChannelIds,
        threshold_json: thRes.threshold_json,
        enabled: ruleEnabled,
      };
      if (editingRule) {
        await api.alerts.rules.update(editingRule.id, payload);
        toast.success(`告警规则「${payload.name}」已更新`);
      } else {
        await api.alerts.rules.create(payload);
        toast.success(`告警规则「${payload.name}」已创建`);
      }
      setRuleDialogOpen(false);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存告警规则失败");
    } finally {
      setRuleSaving(false);
    }
  };

  const handleToggleRuleEnabled = async (rule: AlertRule, next: boolean) => {
    setTogglingRuleId(rule.id);
    try {
      await api.alerts.rules.update(rule.id, { enabled: next });
      toast.success(next ? `已启用规则「${rule.name}」` : `已停用规则「${rule.name}」`);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "更新规则状态失败");
    } finally {
      setTogglingRuleId(null);
    }
  };

  const handleDeleteRule = async () => {
    if (!deletingRule) {
      return;
    }
    setDeletePending(true);
    try {
      await api.alerts.rules.delete(deletingRule.id);
      toast.success(`告警规则「${deletingRule.name}」已删除`);
      setDeletingRule(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除告警规则失败");
    } finally {
      setDeletePending(false);
    }
  };

  const selectedEventMeta = PHASE3_ALERT_EVENT_TYPES.find(
    (item) => item.value === ruleEventType,
  );

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">监控与告警</h1>
          <p className="text-sm text-muted-foreground">
            配置中心服务器通知渠道（Telegram / Webhook / SMTP）、异常触发规则与冷却去重策略，并审计历史告警投递记录。
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadAll()}>
            <RefreshCwIcon data-icon="inline-start" />
            刷新
          </Button>
          {activeTab === "rules" ? (
            <Button size="sm" onClick={openCreateRule}>
              <PlusIcon data-icon="inline-start" />
              新增告警规则
            </Button>
          ) : (
            <Button size="sm" onClick={openCreateChannel}>
              <PlusIcon data-icon="inline-start" />
              新增告警渠道
            </Button>
          )}
        </div>
      </div>

      <Alert>
        <InfoIcon />
        <AlertTitle>加密保护与防抖去重机制</AlertTitle>
        <AlertDescription>
          所有渠道密钥均由中心服务器使用 AES-256-GCM 加密落库且接口永久脱敏。边缘服务器离线内置 15 秒瞬断宽限期，同一事件触发后按规则冷却时间（默认 300 秒）自动去重。
        </AlertDescription>
      </Alert>

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          if (v === "channels" || v === "rules" || v === "events") {
            setActiveTab(v);
          }
        }}
      >
        <TabsList>
          <TabsTrigger value="channels">告警渠道 ({channels.length})</TabsTrigger>
          <TabsTrigger value="rules">告警规则 ({rules.length})</TabsTrigger>
          <TabsTrigger value="events">告警记录 ({events.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="channels" className="pt-4">
          <Card>
            <CardHeader>
              <CardTitle>告警通知渠道</CardTitle>
              <CardDescription>
                支持 Telegram 机器人、自定义 HTTP Webhook（HMAC-SHA256 签名 / Bearer）以及 SMTP 邮件通知。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : channels.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <BellRingIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无告警渠道</EmptyTitle>
                    <EmptyDescription>
                      先添加一个 Telegram、Webhook 或 SMTP 邮件渠道，再为边缘服务器和证书事件配置推送规则。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button size="sm" onClick={openCreateChannel}>
                      <PlusIcon data-icon="inline-start" />
                      新增告警渠道
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>渠道名称</TableHead>
                      <TableHead>类型</TableHead>
                      <TableHead>目标摘要</TableHead>
                      <TableHead>已保护密钥</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {channels.map((ch) => (
                      <TableRow key={ch.id}>
                        <TableCell className="font-medium">{ch.name}</TableCell>
                        <TableCell>
                          <Badge variant="outline">
                            {ch.type === "webhook" ? (
                              <WebhookIcon data-icon="inline-start" />
                            ) : ch.type === "smtp" ? (
                              <MailIcon data-icon="inline-start" />
                            ) : (
                              <BellRingIcon data-icon="inline-start" />
                            )}
                            {ALERT_CHANNEL_TYPE_LABELS[ch.type as AlertChannelType] ??
                              ch.type}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-xs truncate font-mono text-xs text-muted-foreground">
                          {summarizeAlertChannelTarget(ch)}
                        </TableCell>
                        <TableCell>
                          {ch.secret_keys && ch.secret_keys.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {ch.secret_keys.map((key) => (
                                <Badge key={key} variant="secondary" className="font-mono text-xs">
                                  {key}
                                </Badge>
                              ))}
                            </div>
                          ) : (
                            <span className="text-xs text-muted-foreground">无</span>
                          )}
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={ch.enabled}
                            disabled={togglingChannelId === ch.id}
                            aria-label={`启用或停用 ${ch.name}`}
                            onCheckedChange={(c) =>
                              void handleToggleChannelEnabled(ch, Boolean(c))
                            }
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex flex-wrap items-center justify-end gap-1.5">
                            <Button
                              variant="outline"
                              size="xs"
                              disabled={testingChannelId === ch.id}
                              onClick={() => void handleTestChannel(ch)}
                            >
                              {testingChannelId === ch.id ? (
                                <Spinner data-icon="inline-start" />
                              ) : (
                                <SendIcon data-icon="inline-start" />
                              )}
                              发送测试通知
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑 ${ch.name}`}
                              onClick={() => openEditChannel(ch)}
                            >
                              <PencilIcon />
                            </Button>
                            <Button
                              variant="destructive"
                              size="icon-xs"
                              aria-label={`删除 ${ch.name}`}
                              onClick={() => setDeletingChannel(ch)}
                            >
                              <Trash2Icon />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="rules" className="pt-4">
          <Card>
            <CardHeader>
              <CardTitle>告警规则</CardTitle>
              <CardDescription>
                将边缘服务器上下线、流量超限/异常突增、证书续签状态和 Agent 升级事件路由到一个或多个通知渠道。
              </CardDescription>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : rules.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ShieldAlertIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无告警规则</EmptyTitle>
                    <EmptyDescription>
                      创建告警规则即可在边缘服务器离线、流量异常或证书续签异常时自动发送通知。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button size="sm" onClick={openCreateRule}>
                      <PlusIcon data-icon="inline-start" />
                      新增告警规则
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>规则名称</TableHead>
                      <TableHead>监听事件</TableHead>
                      <TableHead>冷却与阈值</TableHead>
                      <TableHead>推送渠道</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => (
                      <TableRow key={rule.id}>
                        <TableCell className="font-medium">{rule.name}</TableCell>
                        <TableCell>
                          <div className="flex flex-col gap-0.5">
                            <span>{getAlertEventLabel(rule.event_type)}</span>
                            <span className="font-mono text-xs text-muted-foreground">
                              {rule.event_type}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {summarizeRuleThreshold(rule)}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {rule.channel_ids.map((cid) => (
                              <Badge key={cid} variant="secondary">
                                {channelMap.get(cid)?.name ?? cid}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Switch
                            checked={rule.enabled}
                            disabled={togglingRuleId === rule.id}
                            aria-label={`启用或停用规则 ${rule.name}`}
                            onCheckedChange={(c) =>
                              void handleToggleRuleEnabled(rule, Boolean(c))
                            }
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑规则 ${rule.name}`}
                              onClick={() => openEditRule(rule)}
                            >
                              <PencilIcon />
                            </Button>
                            <Button
                              variant="destructive"
                              size="icon-xs"
                              aria-label={`删除规则 ${rule.name}`}
                              onClick={() => setDeletingRule(rule)}
                            >
                              <Trash2Icon />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="events" className="pt-4">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle>告警投递记录</CardTitle>
                  <CardDescription>
                    共加载 {events.length} 条记录，当前筛选显示 {filteredEvents.length} 条。
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    items={EVENT_LIMIT_ITEMS}
                    value={eventLimit}
                    onValueChange={(v) => {
                      const next = v ?? "100";
                      eventLimitRef.current = next;
                      setEventLimit(next);
                      void loadEventsOnly(Number(next) || 100);
                    }}
                  >
                    <SelectTrigger className="w-36">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {EVENT_LIMIT_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>

                  <Button
                    variant="outline"
                    size="sm"
                    disabled={eventsLoading}
                    onClick={() => void loadEventsOnly(Number(eventLimit) || 100)}
                  >
                    {eventsLoading ? (
                      <Spinner data-icon="inline-start" />
                    ) : (
                      <RefreshCwIcon data-icon="inline-start" />
                    )}
                    刷新记录
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="grid gap-3 md:grid-cols-4">
                <Select
                  items={eventTypeFilterItems}
                  value={eventTypeFilter}
                  onValueChange={(v) => setEventTypeFilter(v ?? "all")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {eventTypeFilterItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                <Select
                  items={EVENT_STATUS_FILTER_ITEMS}
                  value={eventStatusFilter}
                  onValueChange={(v) => setEventStatusFilter(v ?? "all")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {EVENT_STATUS_FILTER_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                <Select
                  items={EVENT_SEVERITY_FILTER_ITEMS}
                  value={eventSeverityFilter}
                  onValueChange={(v) => setEventSeverityFilter(v ?? "all")}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {EVENT_SEVERITY_FILTER_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>

                <Input
                  value={eventSearch}
                  onChange={(e) => setEventSearch(e.target.value)}
                  placeholder="搜索边缘服务器名称、标题或错误信息..."
                />
              </div>

              {loading || eventsLoading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : filteredEvents.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <BellRingIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无匹配的告警记录</EmptyTitle>
                    <EmptyDescription>
                      当配置好的告警规则被触发并尝试投递时，执行结果与失败详情会在此显示。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>时间</TableHead>
                      <TableHead>级别 / 事件</TableHead>
                      <TableHead>关联对象</TableHead>
                      <TableHead>告警详情</TableHead>
                      <TableHead>投递状态</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredEvents.map((evt) => {
                      const sev = formatAlertSeverity(evt.severity);
                      const deliv = formatAlertDeliveryStatus(evt.delivery_status);
                      const machineName = evt.machine_id
                        ? (machineMap.get(evt.machine_id)?.name ?? evt.machine_id)
                        : null;
                      return (
                        <TableRow key={evt.id}>
                          <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                            {formatDateTime(evt.created_at)}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex items-center gap-1.5">
                                <Badge variant={sev.variant}>{sev.label}</Badge>
                                <span className="text-xs font-medium">
                                  {getAlertEventLabel(evt.event_type)}
                                </span>
                              </div>
                              <span className="font-mono text-xs text-muted-foreground">
                                {evt.event_type}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className="text-xs">
                            {machineName ? (
                              <Badge variant="outline">{machineName}</Badge>
                            ) : evt.certificate_id ? (
                              <Badge variant="outline" className="font-mono">
                                证书 {evt.certificate_id.slice(0, 8)}
                              </Badge>
                            ) : (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell className="max-w-md">
                            <div className="flex flex-col gap-0.5">
                              <span className="font-medium">{evt.title}</span>
                              <span className="text-xs whitespace-pre-wrap text-muted-foreground">
                                {evt.message}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className="max-w-xs">
                            <div className="flex flex-col gap-1">
                              <Badge variant={deliv.variant}>{deliv.label}</Badge>
                              {evt.delivery_error ? (
                                <span className="font-mono text-xs break-all text-destructive">
                                  {evt.delivery_error}
                                </span>
                              ) : null}
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Channel Create / Edit Dialog */}
      <Dialog open={channelDialogOpen} onOpenChange={setChannelDialogOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingChannel ? "编辑告警渠道" : "新增告警渠道"}
            </DialogTitle>
            <DialogDescription>
              所有密钥字段由中心服务器加密存储；编辑已有渠道时密钥输入框留空将自动保留原值。
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleSaveChannel(e)} className="flex flex-col gap-4">
            {editingChannel &&
            editingChannel.secret_keys &&
            editingChannel.secret_keys.length > 0 ? (
              <Alert>
                <InfoIcon />
                <AlertDescription className="flex flex-wrap items-center gap-1.5 text-xs">
                  <span>已加密保存密钥：</span>
                  {editingChannel.secret_keys.map((key) => (
                    <Badge key={key} variant="secondary" className="font-mono">
                      {key}
                    </Badge>
                  ))}
                  <span>（留空对应输入框即可保持不变）</span>
                </AlertDescription>
              </Alert>
            ) : null}

            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="alert-ch-name">渠道名称</FieldLabel>
                <Input
                  id="alert-ch-name"
                  value={chName}
                  onChange={(e) => setChName(e.target.value)}
                  placeholder="例如：运维 Telegram 群组 / 飞书 Webhook"
                  required
                />
              </Field>

              <Field>
                <FieldLabel htmlFor="alert-ch-type">通知方式</FieldLabel>
                <Select
                  items={CHANNEL_TYPE_ITEMS}
                  value={chType}
                  onValueChange={(v) =>
                    setChType((v as AlertChannelType) || "telegram")
                  }
                >
                  <SelectTrigger id="alert-ch-type" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {CHANNEL_TYPE_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              {chType === "telegram" ? (
                <>
                  <Field>
                    <FieldLabel htmlFor="tg-token">Bot Token</FieldLabel>
                    <Input
                      id="tg-token"
                      type="password"
                      value={tgBotToken}
                      onChange={(e) => setTgBotToken(e.target.value)}
                      placeholder={
                        editingChannel &&
                        hasAlertChannelSecret(editingChannel, "bot_token")
                          ? "已配置，留空保持原密钥"
                          : "123456789:AAH..."
                      }
                    />
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="tg-chat">Chat ID</FieldLabel>
                    <Input
                      id="tg-chat"
                      value={tgChatId}
                      onChange={(e) => setTgChatId(e.target.value)}
                      placeholder="-1001234567890"
                    />
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="tg-api-base">
                      自定义 API Base URL（可选，反代地址）
                    </FieldLabel>
                    <Input
                      id="tg-api-base"
                      value={tgApiBaseUrl}
                      onChange={(e) => setTgApiBaseUrl(e.target.value)}
                      placeholder="留空默认 https://api.telegram.org"
                    />
                  </Field>
                </>
              ) : null}

              {chType === "webhook" ? (
                <>
                  <Field>
                    <FieldLabel htmlFor="wh-alert-url">Webhook URL</FieldLabel>
                    <Input
                      id="wh-alert-url"
                      value={whUrl}
                      onChange={(e) => setWhUrl(e.target.value)}
                      placeholder="https://hooks.example.com/edgelink-alerts"
                    />
                  </Field>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="wh-hmac">HMAC-SHA256 密钥（可选）</FieldLabel>
                      <Input
                        id="wh-hmac"
                        type="password"
                        value={whHmacSecret}
                        onChange={(e) => setWhHmacSecret(e.target.value)}
                        placeholder={
                          editingChannel &&
                          hasAlertChannelSecret(editingChannel, "hmac_secret")
                            ? "已配置，留空保持原密钥"
                            : "签名请求头 X-EdgeLink-Signature"
                        }
                      />
                    </Field>

                    <Field>
                      <FieldLabel htmlFor="wh-bearer">Bearer Token（可选）</FieldLabel>
                      <Input
                        id="wh-bearer"
                        type="password"
                        value={whBearerToken}
                        onChange={(e) => setWhBearerToken(e.target.value)}
                        placeholder={
                          editingChannel &&
                          hasAlertChannelSecret(editingChannel, "bearer_token")
                            ? "已配置，留空保持原密钥"
                            : "自动注入 Authorization 头"
                        }
                      />
                    </Field>
                  </div>

                  <Field>
                    <FieldLabel htmlFor="wh-timeout">请求超时（秒，0–60）</FieldLabel>
                    <Input
                      id="wh-timeout"
                      type="number"
                      min={0}
                      max={60}
                      value={whTimeoutSec}
                      onChange={(e) => setWhTimeoutSec(e.target.value)}
                    />
                    <FieldDescription>填写 0 或留空时中心服务器默认使用 10 秒。</FieldDescription>
                  </Field>

                  <div className="flex flex-col gap-2 rounded-lg border p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium">自定义请求头（可选）</span>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() =>
                          setWhHeaders((prev) => [...prev, makeHeaderRow()])
                        }
                      >
                        <PlusIcon data-icon="inline-start" />
                        添加请求头
                      </Button>
                    </div>
                    {whHeaders.length === 0 ? (
                      <p className="text-xs text-muted-foreground">
                        暂无自定义请求头，可按需添加 X-Custom-* 头部。
                      </p>
                    ) : (
                      whHeaders.map((row) => (
                        <div key={row.id} className="flex items-center gap-2">
                          <Input
                            value={row.key}
                            onChange={(e) =>
                              setWhHeaders((prev) =>
                                prev.map((r) =>
                                  r.id === row.id ? { ...r, key: e.target.value } : r,
                                ),
                              )
                            }
                            placeholder="Header Name"
                          />
                          <Input
                            value={row.value}
                            onChange={(e) =>
                              setWhHeaders((prev) =>
                                prev.map((r) =>
                                  r.id === row.id ? { ...r, value: e.target.value } : r,
                                ),
                              )
                            }
                            placeholder="Header Value"
                          />
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label="移除请求头"
                            onClick={() =>
                              setWhHeaders((prev) =>
                                prev.filter((r) => r.id !== row.id),
                              )
                            }
                          >
                            <Trash2Icon />
                          </Button>
                        </div>
                      ))
                    )}
                  </div>
                </>
              ) : null}

              {chType === "smtp" ? (
                <>
                  <div className="grid gap-4 sm:grid-cols-3">
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor="smtp-host">SMTP 服务器</FieldLabel>
                      <Input
                        id="smtp-host"
                        value={smtpHost}
                        onChange={(e) => setSmtpHost(e.target.value)}
                        placeholder="smtp.exmail.qq.com"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="smtp-port">端口</FieldLabel>
                      <Input
                        id="smtp-port"
                        type="number"
                        min={1}
                        max={65535}
                        value={smtpPort}
                        onChange={(e) => setSmtpPort(e.target.value)}
                        placeholder="587"
                      />
                    </Field>
                  </div>

                  <Field>
                    <FieldLabel htmlFor="smtp-tls">TLS 加密模式</FieldLabel>
                    <Select
                      items={SMTP_TLS_MODE_ITEMS}
                      value={smtpTlsMode}
                      onValueChange={(v) => setSmtpTlsMode(v ?? "starttls")}
                    >
                      <SelectTrigger id="smtp-tls" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent alignItemWithTrigger={false}>
                        <SelectGroup>
                          {SMTP_TLS_MODE_ITEMS.map((item) => (
                            <SelectItem key={item.value} value={item.value}>
                              {item.label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  </Field>

                  <div className="grid gap-4 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="smtp-user">SMTP 用户名（可选）</FieldLabel>
                      <Input
                        id="smtp-user"
                        value={smtpUsername}
                        onChange={(e) => setSmtpUsername(e.target.value)}
                        placeholder="ops@example.com"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="smtp-pass">SMTP 密码 / 授权码（可选）</FieldLabel>
                      <Input
                        id="smtp-pass"
                        type="password"
                        value={smtpPassword}
                        onChange={(e) => setSmtpPassword(e.target.value)}
                        placeholder={
                          editingChannel &&
                          hasAlertChannelSecret(editingChannel, "password")
                            ? "已配置，留空保持原密钥"
                            : "SMTP 密码或授权码"
                        }
                      />
                    </Field>
                  </div>

                  <Field>
                    <FieldLabel htmlFor="smtp-from">发件人邮箱 (From)</FieldLabel>
                    <Input
                      id="smtp-from"
                      value={smtpFrom}
                      onChange={(e) => setSmtpFrom(e.target.value)}
                      placeholder="alerts@example.com"
                    />
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="smtp-to">收件人列表（逗号或换行分隔）</FieldLabel>
                    <Textarea
                      id="smtp-to"
                      rows={2}
                      value={smtpTo}
                      onChange={(e) => setSmtpTo(e.target.value)}
                      placeholder="admin@example.com, oncall@example.com"
                    />
                  </Field>
                </>
              ) : null}

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="alert-ch-enabled">启用此渠道</FieldLabel>
                  <FieldDescription>
                    停用后规则不会向该渠道发送通知，但保留渠道配置。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="alert-ch-enabled"
                  checked={chEnabled}
                  onCheckedChange={(c) => setChEnabled(Boolean(c))}
                />
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={channelSaving}
                onClick={() => setChannelDialogOpen(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={channelSaving}>
                {channelSaving ? <Spinner data-icon="inline-start" /> : null}
                {editingChannel ? "保存修改" : "创建渠道"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Rule Create / Edit Dialog */}
      <Dialog open={ruleDialogOpen} onOpenChange={setRuleDialogOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>
              {editingRule ? "编辑告警规则" : "新增告警规则"}
            </DialogTitle>
            <DialogDescription>
              选择监控事件、去重冷却时间和关联推送渠道。
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleSaveRule(e)} className="flex flex-col gap-4">
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="rule-name">规则名称</FieldLabel>
                <Input
                  id="rule-name"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="例如：边缘服务器离线告警"
                  required
                />
              </Field>

              <Field>
                <FieldLabel htmlFor="rule-event">监控事件类型</FieldLabel>
                <Select
                  items={ruleEventTypeItems}
                  value={ruleEventType}
                  onValueChange={(v) => setRuleEventType(v ?? "node.offline")}
                >
                  <SelectTrigger id="rule-event" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {ruleEventTypeItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                {selectedEventMeta ? (
                  <FieldDescription>{selectedEventMeta.description}</FieldDescription>
                ) : null}
              </Field>

              <Field>
                <FieldLabel htmlFor="rule-cooldown">冷却去重时间（秒）</FieldLabel>
                <Input
                  id="rule-cooldown"
                  type="number"
                  min={1}
                  value={ruleCooldownSec}
                  onChange={(e) => setRuleCooldownSec(e.target.value)}
                  placeholder="300"
                />
                <FieldDescription>
                  同一事件目标在冷却时间内不会重复触发推送，默认 300 秒。
                </FieldDescription>
              </Field>

              {ruleEventType === "traffic.anomaly" ? (
                <div className="flex flex-col gap-3 rounded-lg border p-3">
                  <span className="text-sm font-medium">
                    流量异常突增阈值（traffic.anomaly）
                  </span>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="rule-win-bytes">
                        单窗口流量上限（字节，可选）
                      </FieldLabel>
                      <Input
                        id="rule-win-bytes"
                        type="number"
                        min={0}
                        value={ruleWindowBytes}
                        onChange={(e) => setRuleWindowBytes(e.target.value)}
                        placeholder="例如 1073741824 (1GB)"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="rule-mult">
                        基线倍数（可选）
                      </FieldLabel>
                      <Input
                        id="rule-mult"
                        type="number"
                        step="0.1"
                        min={0}
                        value={ruleBaselineMult}
                        onChange={(e) => setRuleBaselineMult(e.target.value)}
                        placeholder="例如 3.0"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="rule-samples">
                        最小基线样本数（可选）
                      </FieldLabel>
                      <Input
                        id="rule-samples"
                        type="number"
                        min={0}
                        value={ruleMinSamples}
                        onChange={(e) => setRuleMinSamples(e.target.value)}
                        placeholder="默认 3"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="rule-min-bytes">
                        异常最低触发字节（可选）
                      </FieldLabel>
                      <Input
                        id="rule-min-bytes"
                        type="number"
                        min={0}
                        value={ruleMinAnomalyBytes}
                        onChange={(e) => setRuleMinAnomalyBytes(e.target.value)}
                        placeholder="例如 104857600 (100MB)"
                      />
                    </Field>
                  </div>
                </div>
              ) : null}

              <div className="flex flex-col gap-2 rounded-lg border p-3">
                <span className="text-sm font-medium">推送通知渠道（至少选 1 个）</span>
                {channels.length === 0 ? (
                  <p className="text-xs text-destructive">
                    当前尚未创建任何告警渠道，请先在「告警渠道」标签页创建一个渠道。
                  </p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {channels.map((ch) => {
                      const checked = ruleChannelIds.includes(ch.id);
                      return (
                        <label
                          key={ch.id}
                          className="flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                        >
                          <div className="flex items-center gap-2">
                            <Checkbox
                              checked={checked}
                              onCheckedChange={(c) => {
                                if (c) {
                                  setRuleChannelIds((prev) =>
                                    prev.includes(ch.id) ? prev : [...prev, ch.id],
                                  );
                                } else {
                                  setRuleChannelIds((prev) =>
                                    prev.filter((id) => id !== ch.id),
                                  );
                                }
                              }}
                            />
                            <span>{ch.name}</span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <Badge variant="outline">
                              {ALERT_CHANNEL_TYPE_LABELS[ch.type as AlertChannelType] ??
                                ch.type}
                            </Badge>
                            {!ch.enabled ? (
                              <Badge variant="secondary">已停用</Badge>
                            ) : null}
                          </div>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="rule-enabled">启用此规则</FieldLabel>
                  <FieldDescription>
                    停用后不会评估和推送该规则关联的告警事件。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="rule-enabled"
                  checked={ruleEnabled}
                  onCheckedChange={(c) => setRuleEnabled(Boolean(c))}
                />
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={ruleSaving}
                onClick={() => setRuleDialogOpen(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={ruleSaving || channels.length === 0}>
                {ruleSaving ? <Spinner data-icon="inline-start" /> : null}
                {editingRule ? "保存修改" : "创建规则"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={deletingChannel !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingChannel(null);
          }
        }}
        title="删除告警渠道"
        description={`确认删除告警渠道「${deletingChannel?.name ?? ""}」吗？删除后关联规则将无法向其发送通知。`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDeleteChannel}
      />

      <ConfirmDialog
        open={deletingRule !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingRule(null);
          }
        }}
        title="删除告警规则"
        description={`确认删除告警规则「${deletingRule?.name ?? ""}」吗？`}
        confirmLabel="确认删除"
        pending={deletePending}
        onConfirm={handleDeleteRule}
      />
    </div>
  );
}
