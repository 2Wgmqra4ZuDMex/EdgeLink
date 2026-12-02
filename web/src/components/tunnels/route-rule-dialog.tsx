import { useEffect, useMemo, useState, type FormEvent } from "react";
import { SlidersHorizontalIcon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { findReverseTunnelForOutbound } from "@/lib/phase2-helpers";
import {
  BUILTIN_ROUTE_PRESET_FALLBACK,
  BUILTIN_RULE_SET_FALLBACK,
  buildRouteRuleMatchObject,
  isOutboundTrueDirect,
  parseRouteRuleMatchObject,
  RESERVED_OUTBOUND_TAGS,
  validateRouteRuleMatchForm,
  validateRouteRuleMatchJSON,
  type RouteRuleMatchFormState,
} from "@/lib/phase3-helpers";
import { api } from "@/lib/api-client";
import type {
  ChainPresetsResponse,
  Inbound,
  Machine,
  Outbound,
  ReverseTunnel,
  RouteRule,
} from "@/types/api";

export function formatShortOutboundProto(protocol: string): string {
  const normalized = protocol.trim().toLowerCase();
  switch (normalized) {
    case "hysteria2":
      return "HY2";
    case "vless":
      return "VLESS";
    case "trojan":
      return "Trojan";
    case "shadowsocks":
      return "SS";
    default:
      return normalized ? normalized.toUpperCase() : "隧道";
  }
}

export function buildMachineOutboundSelectItems(params: {
  machineId: string;
  outbounds: readonly Outbound[];
  reverseTunnels?: readonly ReverseTunnel[];
  machines: readonly Machine[];
  inbounds: readonly Inbound[];
  currentValue?: string;
}): { label: string; value: string }[] {
  const {
    machineId,
    outbounds,
    reverseTunnels = [],
    machines,
    inbounds,
    currentValue,
  } = params;

  const items: { label: string; value: string }[] = [
    { label: "本机直出 (direct)", value: "direct" },
  ];
  const seenValues = new Set<string>(["direct", "block", "reject"]);

  for (const out of outbounds) {
    if (out.machine_id !== machineId) {
      continue;
    }
    const cleanTag = out.tag.trim();
    if (!cleanTag || seenValues.has(cleanTag.toLowerCase())) {
      continue;
    }
    seenValues.add(cleanTag.toLowerCase());

    const matchedTunnel = findReverseTunnelForOutbound(out, reverseTunnels);
    if (matchedTunnel) {
      const targetMachine = machines.find(
        (m) => m.id === matchedTunnel.target_machine_id,
      );
      const targetInbound = inbounds.find(
        (i) => i.id === matchedTunnel.target_inbound_id,
      );
      const proto =
        out.type === "direct"
          ? targetInbound?.protocol ?? "隧道"
          : out.type;
      items.push({
        label: `${cleanTag} (落地：${targetMachine?.name || matchedTunnel.target_machine_id} · ${formatShortOutboundProto(proto)})`,
        value: cleanTag,
      });
    } else {
      items.push({
        label: `${cleanTag} (${out.type})`,
        value: cleanTag,
      });
    }
  }

  items.push({ label: "阻断 (block)", value: "block" });
  items.push({ label: "拒绝 (reject)", value: "reject" });

  const trimmedCur = currentValue?.trim();
  if (
    trimmedCur &&
    !items.some((item) => item.value === trimmedCur)
  ) {
    items.push({
      label: `${trimmedCur} (当前)`,
      value: trimmedCur,
    });
  }

  return items;
}

const STRING_ARRAY_MATCH_KEYS = [
  "inbound",
  "rule_set",
  "domain_suffix",
  "domain",
  "ip_cidr",
] as const;

export function normalizeRouteRuleMatchJson(rawJson?: string | null): string {
  const trimmed = (rawJson ?? "").trim();
  if (!trimmed || trimmed === "{}") {
    return "{}";
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return trimmed;
    }
    const obj = { ...(parsed as Record<string, unknown>) };
    let changed = false;
    for (const key of STRING_ARRAY_MATCH_KEYS) {
      const val = obj[key];
      if (typeof val === "string") {
        const clean = val.trim();
        obj[key] = clean ? [clean] : [];
        changed = true;
      }
    }
    if (typeof obj.port === "number" && Number.isInteger(obj.port)) {
      obj.port = [obj.port];
      changed = true;
    }
    return changed ? JSON.stringify(obj) : trimmed;
  } catch {
    return trimmed;
  }
}

export interface RouteRuleDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machines: Machine[];
  inbounds: Inbound[];
  outbounds: Outbound[];
  reverseTunnels?: ReverseTunnel[];
  presets: ChainPresetsResponse | null;
  editing?: RouteRule | null;
  defaultMachineId?: string;
  onSaved: () => void | Promise<void>;
}

export function RouteRuleDialog({
  open,
  onOpenChange,
  machines,
  inbounds,
  outbounds,
  reverseTunnels = [],
  presets,
  editing = null,
  defaultMachineId,
  onSaved,
}: RouteRuleDialogProps) {
  const isEdit = editing !== null;

  const [machineId, setMachineId] = useState("");
  const [priority, setPriority] = useState("100");
  const [outboundTag, setOutboundTag] = useState("direct");
  const [matchForm, setMatchForm] = useState<RouteRuleMatchFormState>(() =>
    parseRouteRuleMatchObject("{}"),
  );
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  // On-demand rule section toggles ("规则选项")
  const [showInbound, setShowInbound] = useState(true);
  const [showRuleSet, setShowRuleSet] = useState(false);
  const [showDomainIp, setShowDomainIp] = useState(false);
  const [showPort, setShowPort] = useState(false);
  const [showPriority, setShowPriority] = useState(false);
  const [showRawJson, setShowRawJson] = useState(false);

  const ruleSetCatalog = useMemo(
    () => presets?.rule_sets ?? BUILTIN_RULE_SET_FALLBACK,
    [presets],
  );

  const ruleSetQuickPresets = useMemo(
    () =>
      (presets?.route_presets ?? BUILTIN_ROUTE_PRESET_FALLBACK).filter(
        (p) => (p.default_rule_sets?.length ?? 0) > 0,
      ),
    [presets],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (editing) {
      setMachineId(editing.machine_id);
      setPriority(String(editing.priority));
      setOutboundTag(editing.outbound_tag);
      setEnabled(editing.enabled);
      const inbTags = inbounds
        .filter((i) => i.machine_id === editing.machine_id)
        .map((i) => i.tag);
      const rawTrimmed = (editing.match_json ?? "").trim() || "{}";
      const parsedForm = parseRouteRuleMatchObject(
        normalizeRouteRuleMatchJson(editing.match_json),
        inbTags,
      );
      setMatchForm({
        ...parsedForm,
        raw_match_json: rawTrimmed,
      });

      setShowInbound(
        parsedForm.inbound_tags.length > 0 ||
          parsedForm.extra_inbound_raw.trim() !== "",
      );
      setShowRuleSet(
        parsedForm.rule_set.length > 0 ||
          parsedForm.extra_rule_set_raw.trim() !== "",
      );
      setShowDomainIp(
        parsedForm.domain_suffix_raw.trim() !== "" ||
          parsedForm.domain_raw.trim() !== "" ||
          parsedForm.ip_cidr_raw.trim() !== "",
      );
      setShowPort(parsedForm.port_raw.trim() !== "");
      setShowPriority(editing.priority !== 100);
      setShowRawJson(parsedForm.has_extra_keys || parsedForm.use_raw_match);
    } else {
      setMachineId(defaultMachineId || machines[0]?.id || "");
      setPriority("100");
      setOutboundTag("direct");
      setMatchForm(parseRouteRuleMatchObject("{}"));
      setEnabled(true);

      setShowInbound(true);
      setShowRuleSet(false);
      setShowDomainIp(false);
      setShowPort(false);
      setShowPriority(false);
      setShowRawJson(false);
    }
  }, [open, editing, machines, inbounds, defaultMachineId]);

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: m.name,
        value: m.id,
      })),
    [machines],
  );

  const outboundTagItems = useMemo(
    () =>
      buildMachineOutboundSelectItems({
        machineId,
        outbounds,
        reverseTunnels,
        machines,
        inbounds,
        currentValue: outboundTag,
      }),
    [machineId, outbounds, reverseTunnels, machines, inbounds, outboundTag],
  );

  const machineInbounds = useMemo(
    () => inbounds.filter((i) => i.machine_id === machineId),
    [inbounds, machineId],
  );

  const updateMatchForm = (patch: Partial<RouteRuleMatchFormState>) => {
    setMatchForm((prev) => ({ ...prev, ...patch }));
  };

  const getEffectiveMatchForm = (
    overrides?: Partial<{
      showInbound: boolean;
      showRuleSet: boolean;
      showDomainIp: boolean;
      showPort: boolean;
      showRawJson: boolean;
    }>,
  ): RouteRuleMatchFormState => {
    const incInbound = overrides?.showInbound ?? showInbound;
    const incRuleSet = overrides?.showRuleSet ?? showRuleSet;
    const incDomainIp = overrides?.showDomainIp ?? showDomainIp;
    const incPort = overrides?.showPort ?? showPort;
    const incRaw = overrides?.showRawJson ?? showRawJson;

    return {
      ...matchForm,
      preset: "custom",
      inbound_tags: incInbound ? matchForm.inbound_tags : [],
      extra_inbound_raw: incInbound ? matchForm.extra_inbound_raw : "",
      rule_set: incRuleSet ? matchForm.rule_set : [],
      extra_rule_set_raw: incRuleSet ? matchForm.extra_rule_set_raw : "",
      domain_suffix_raw: incDomainIp ? matchForm.domain_suffix_raw : "",
      domain_raw: incDomainIp ? matchForm.domain_raw : "",
      ip_cidr_raw: incDomainIp ? matchForm.ip_cidr_raw : "",
      port_raw: incPort ? matchForm.port_raw : "",
      use_raw_match: incRaw,
    };
  };

  const handleToggleRawJson = (nextRaw: boolean) => {
    setShowRawJson(nextRaw);
    if (nextRaw) {
      const effective = getEffectiveMatchForm({ showRawJson: false });
      const serialized = JSON.stringify(
        buildRouteRuleMatchObject(effective),
        null,
        2,
      );
      updateMatchForm({
        use_raw_match: true,
        raw_match_json:
          matchForm.raw_match_json === "{}" || !matchForm.use_raw_match
            ? serialized
            : matchForm.raw_match_json,
      });
    } else {
      updateMatchForm({ use_raw_match: false });
    }
  };

  const toggleRuleSetTag = (tag: string, checked: boolean) => {
    setMatchForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.rule_set, tag]))
        : prev.rule_set.filter((t) => t !== tag);
      return { ...prev, rule_set: next };
    });
  };

  const toggleInboundTag = (tag: string, checked: boolean) => {
    setMatchForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.inbound_tags, tag]))
        : prev.inbound_tags.filter((t) => t !== tag);
      return { ...prev, inbound_tags: next };
    });
  };

  const handleApplyQuickRuleSets = (tags: string[]) => {
    setMatchForm((prev) => ({
      ...prev,
      preset: "custom",
      rule_set: [...tags],
    }));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machineId) {
      toast.error("请选择所属边缘服务器");
      return;
    }

    const prio = showPriority ? Number(priority) : 100;
    if (!Number.isInteger(prio) || prio < 0) {
      toast.error("优先级必须是 >= 0 的整数");
      return;
    }

    const targetTag = outboundTag.trim();
    if (!targetTag) {
      toast.error("请选择目标出站");
      return;
    }

    const matchedOutbound = outbounds.find(
      (o) => o.machine_id === machineId && o.tag === targetTag,
    );
    const isTrueDirect = matchedOutbound
      ? isOutboundTrueDirect(matchedOutbound)
      : targetTag === "direct";

    const effectiveMatchForm = getEffectiveMatchForm();
    if (!showRawJson) {
      const formCheck = validateRouteRuleMatchForm(effectiveMatchForm);
      if (formCheck.error) {
        toast.error(formCheck.error);
        return;
      }
    }

    const matchJSON = showRawJson
      ? matchForm.raw_match_json.trim() || "{}"
      : JSON.stringify(buildRouteRuleMatchObject(effectiveMatchForm));

    const check = validateRouteRuleMatchJSON(matchJSON, isTrueDirect);
    if (check.error) {
      toast.error(check.error);
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        priority: prio,
        match_json: matchJSON,
        outbound_tag: targetTag,
        enabled,
      };
      if (editing) {
        await api.routeRules.update(editing.id, payload);
        toast.success("路由规则已更新");
      } else {
        await api.routeRules.create(payload);
        toast.success("路由规则已创建");
      }
      onOpenChange(false);
      await onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存路由规则失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader className="flex flex-row items-start justify-between gap-4 pr-6">
          <div className="flex flex-col gap-1">
            <DialogTitle>{isEdit ? "编辑路由规则" : "添加路由规则"}</DialogTitle>
            <DialogDescription>
              将入站流量或指定分流条件导向目标出站；按需从右上角「规则选项」开启更多条件。
            </DialogDescription>
          </div>

          <DropdownMenu>
            <DropdownMenuTrigger
              render={<Button type="button" variant="outline" size="sm" />}
            >
              <SlidersHorizontalIcon data-icon="inline-start" />
              规则选项
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuGroup>
                <DropdownMenuLabel>匹配与高级选项</DropdownMenuLabel>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showInbound}
                  onCheckedChange={(checked) => setShowInbound(Boolean(checked))}
                >
                  入站
                </DropdownMenuCheckboxItem>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showRuleSet}
                  onCheckedChange={(checked) => setShowRuleSet(Boolean(checked))}
                >
                  规则集 (Rule-Set)
                </DropdownMenuCheckboxItem>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showDomainIp}
                  onCheckedChange={(checked) => setShowDomainIp(Boolean(checked))}
                >
                  域名 / IP
                </DropdownMenuCheckboxItem>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showPort}
                  onCheckedChange={(checked) => setShowPort(Boolean(checked))}
                >
                  端口
                </DropdownMenuCheckboxItem>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showPriority}
                  onCheckedChange={(checked) => {
                    const next = Boolean(checked);
                    setShowPriority(next);
                    if (!next) {
                      setPriority("100");
                    }
                  }}
                >
                  优先级
                </DropdownMenuCheckboxItem>
                <DropdownMenuCheckboxItem
                  closeOnClick={false}
                  checked={showRawJson}
                  onCheckedChange={(checked) =>
                    handleToggleRawJson(Boolean(checked))
                  }
                >
                  高级 JSON
                </DropdownMenuCheckboxItem>
              </DropdownMenuGroup>
            </DropdownMenuContent>
          </DropdownMenu>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            {/* Core fields: 1. Machine, 3. Target Outbound */}
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="rule-machine">所属边缘服务器</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => {
                    const nextMachineId = v ?? "";
                    setMachineId(nextMachineId);
                    setMatchForm((prev) => ({
                      ...prev,
                      inbound_tags: [],
                    }));
                    if (!RESERVED_OUTBOUND_TAGS.has(outboundTag.toLowerCase())) {
                      const existsOnNewMachine = outbounds.some(
                        (o) =>
                          o.machine_id === nextMachineId &&
                          o.tag === outboundTag,
                      );
                      if (!existsOnNewMachine) {
                        setOutboundTag("direct");
                      }
                    }
                  }}
                >
                  <SelectTrigger id="rule-machine" className="w-full">
                    <SelectValue placeholder="选择边缘服务器" />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {machineItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>

              <Field>
                <FieldLabel htmlFor="rule-outbound">目标出站</FieldLabel>
                <Select
                  items={outboundTagItems}
                  value={outboundTag}
                  onValueChange={(v) => setOutboundTag(v ?? "direct")}
                >
                  <SelectTrigger id="rule-outbound" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {outboundTagItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {/* Core field 2 (default ON in create mode): 入站 */}
            {showInbound && !showRawJson ? (
              <div className="flex flex-col gap-2.5 rounded-lg border bg-muted/20 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium">入站筛选 (inbound)</span>
                  <span className="text-[11px] text-muted-foreground">
                    不勾选则表示匹配全部入站
                  </span>
                </div>
                {machineInbounds.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {machineInbounds.map((inb) => (
                      <Field
                        key={inb.id}
                        orientation="horizontal"
                        className="w-fit rounded-md border bg-background px-2.5 py-1.5"
                      >
                        <Checkbox
                          id={`rule-inb-${inb.id}`}
                          checked={matchForm.inbound_tags.includes(inb.tag)}
                          onCheckedChange={(c) =>
                            toggleInboundTag(inb.tag, Boolean(c))
                          }
                        />
                        <FieldLabel
                          htmlFor={`rule-inb-${inb.id}`}
                          className="cursor-pointer font-mono text-xs"
                        >
                          {inb.tag}
                          <span className="ml-1 text-[10px] text-muted-foreground">
                            ({inb.protocol.toUpperCase()} :{inb.listen_port})
                          </span>
                        </FieldLabel>
                      </Field>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-md border border-dashed bg-background px-3 py-2 text-xs text-muted-foreground">
                    该边缘服务器暂无已配置入站，可在下方手动填写 Tag 或前往「入站」创建。
                  </div>
                )}

                <Field>
                  <FieldLabel htmlFor="rule-inbound-extra">
                    附加入站 Tag (可选，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-inbound-extra"
                    value={matchForm.extra_inbound_raw}
                    onChange={(e) =>
                      updateMatchForm({ extra_inbound_raw: e.target.value })
                    }
                    placeholder="例如: vless-443"
                    className="font-mono text-xs"
                  />
                </Field>
              </div>
            ) : null}

            {/* Optional: 规则集 (Rule-Set) */}
            {showRuleSet && !showRawJson ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium">规则集 (Rule-Set)</span>
                  <div className="flex flex-wrap gap-1.5">
                    {ruleSetQuickPresets.map((preset) => (
                      <Button
                        key={preset.preset}
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() =>
                          handleApplyQuickRuleSets(preset.default_rule_sets ?? [])
                        }
                      >
                        {preset.name}
                      </Button>
                    ))}
                  </div>
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {ruleSetCatalog.map((rs) => (
                    <Field
                      key={rs.tag}
                      orientation="horizontal"
                      className="rounded-md border bg-background px-2.5 py-1.5"
                    >
                      <Checkbox
                        id={`rule-rs-${rs.tag}`}
                        checked={matchForm.rule_set.includes(rs.tag)}
                        onCheckedChange={(c) =>
                          toggleRuleSetTag(rs.tag, Boolean(c))
                        }
                      />
                      <FieldLabel
                        htmlFor={`rule-rs-${rs.tag}`}
                        className="flex flex-1 cursor-pointer items-center justify-between gap-2 text-xs"
                      >
                        <span>{rs.name}</span>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {rs.tag}
                        </Badge>
                      </FieldLabel>
                    </Field>
                  ))}
                </div>
                <Field>
                  <FieldLabel htmlFor="rule-extra-rs">
                    附加 Rule-Set Tag (可选，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-extra-rs"
                    value={matchForm.extra_rule_set_raw}
                    onChange={(e) =>
                      updateMatchForm({ extra_rule_set_raw: e.target.value })
                    }
                    placeholder="custom-geosite"
                    className="font-mono text-xs"
                  />
                </Field>
              </div>
            ) : null}

            {/* Optional: 域名 / IP */}
            {showDomainIp && !showRawJson ? (
              <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                <span className="text-xs font-medium">域名 / IP 匹配</span>
                <Field>
                  <FieldLabel htmlFor="rule-domain-suffix">
                    域名后缀 (domain_suffix，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-domain-suffix"
                    value={matchForm.domain_suffix_raw}
                    onChange={(e) =>
                      updateMatchForm({ domain_suffix_raw: e.target.value })
                    }
                    placeholder="openai.com, anthropic.com"
                  />
                </Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="rule-domain">
                      精确域名 (domain，逗号分隔)
                    </FieldLabel>
                    <Input
                      id="rule-domain"
                      value={matchForm.domain_raw}
                      onChange={(e) =>
                        updateMatchForm({ domain_raw: e.target.value })
                      }
                      placeholder="ifconfig.me"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="rule-cidr">
                      目标 IP CIDR (逗号分隔)
                    </FieldLabel>
                    <Input
                      id="rule-cidr"
                      value={matchForm.ip_cidr_raw}
                      onChange={(e) =>
                        updateMatchForm({ ip_cidr_raw: e.target.value })
                      }
                      placeholder="10.0.0.0/8"
                    />
                  </Field>
                </div>
              </div>
            ) : null}

            {/* Optional: 端口 */}
            {showPort && !showRawJson ? (
              <div className="rounded-lg border bg-muted/20 p-3">
                <Field>
                  <FieldLabel htmlFor="rule-port">
                    目标端口 (port，逗号分隔)
                  </FieldLabel>
                  <Input
                    id="rule-port"
                    value={matchForm.port_raw}
                    onChange={(e) =>
                      updateMatchForm({ port_raw: e.target.value })
                    }
                    placeholder="80, 443"
                  />
                </Field>
              </div>
            ) : null}

            {/* Optional: 优先级 */}
            {showPriority ? (
              <div className="rounded-lg border bg-muted/20 p-3">
                <Field>
                  <FieldLabel htmlFor="rule-priority">
                    优先级（数值越小越优先，默认 100）
                  </FieldLabel>
                  <Input
                    id="rule-priority"
                    type="number"
                    min={0}
                    value={priority}
                    onChange={(e) => setPriority(e.target.value)}
                  />
                </Field>
              </div>
            ) : null}

            {/* Optional: 高级 JSON */}
            {showRawJson ? (
              <div className="flex flex-col gap-2 rounded-lg border bg-muted/20 p-3">
                <Field>
                  <FieldLabel htmlFor="rule-raw-json">
                    原始匹配条件 JSON (match_json)
                  </FieldLabel>
                  <Textarea
                    id="rule-raw-json"
                    rows={6}
                    className="font-mono text-xs"
                    value={matchForm.raw_match_json}
                    onChange={(e) =>
                      updateMatchForm({
                        use_raw_match: true,
                        raw_match_json: e.target.value,
                      })
                    }
                  />
                  <FieldDescription>
                    对非本机直出目标禁止设置 action: "resolve" 或 domain_strategy，以保留跨机落地解析。
                  </FieldDescription>
                </Field>
              </div>
            ) : null}

            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="rule-enabled">启用该路由规则</FieldLabel>
              </FieldContent>
              <Switch
                id="rule-enabled"
                checked={enabled}
                onCheckedChange={(checked) => setEnabled(Boolean(checked))}
              />
            </Field>
          </FieldGroup>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              {isEdit ? "保存修改" : "添加规则"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
