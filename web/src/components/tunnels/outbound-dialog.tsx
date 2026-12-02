import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { AlertTriangleIcon, ChevronDownIcon, CodeIcon, LockIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { NatTunnelOrchestrationForm } from "@/components/tunnels/reverse-tunnel-dialog";
import { api } from "@/lib/api-client";
import {
  applyOutboundTemplatePreset,
  buildOutboundTemplateSettings,
  createDefaultOutboundFormState,
  isLoopbackTunnelOutbound,
  NON_DETOURABLE_OUTBOUND_TYPES,
  OUTBOUND_TYPE_ITEMS,
  parseOutboundSettingsToForm,
  SHADOWSOCKS_METHODS,
  validateOutboundDraft,
  type OutboundFormState,
  type OutboundTemplateKind,
} from "@/lib/phase3-helpers";
import type {
  CertificateView,
  Inbound,
  Machine,
  NginxConfig,
  Outbound,
  OutboundType,
  ReverseTunnel,
} from "@/types/api";

const OUTBOUND_TEMPLATE_OPTIONS: {
  label: string;
  value: OutboundTemplateKind;
}[] = [
  { label: "Cloudflare WARP (WireGuard)", value: "warp" },
  { label: "住宅 SOCKS5 代理", value: "residential_socks" },
  { label: "住宅 HTTP / HTTPS 代理", value: "residential_http" },
  { label: "VLESS 中继出站", value: "relay_vless" },
  { label: "Trojan 中继出站", value: "relay_trojan" },
  { label: "Hysteria2 中继出站", value: "relay_hysteria2" },
  { label: "Shadowsocks 中继出站", value: "relay_shadowsocks" },
  { label: "手动策略组 (selector)", value: "selector" },
  { label: "自动测速组 (urltest)", value: "urltest" },
  { label: "direct 直连", value: "direct" },
  { label: "block 阻断", value: "block" },
];

const SOCKS_VERSION_ITEMS = [
  { label: "SOCKS 5", value: "5" },
  { label: "SOCKS 4a", value: "4a" },
  { label: "SOCKS 4", value: "4" },
];

const TRANSPORT_ITEMS = [
  { label: "TCP (默认)", value: "tcp" },
  { label: "WebSocket (WS)", value: "ws" },
  { label: "gRPC", value: "grpc" },
];

export interface OutboundDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machines: Machine[];
  outbounds: Outbound[];
  reverseTunnels?: ReverseTunnel[];
  inbounds?: Inbound[];
  nginxConfigs?: NginxConfig[];
  certificates?: CertificateView[];
  editing?: Outbound | null;
  defaultMachineId?: string;
  defaultMode?: "nat_reverse" | "regular";
  defaultTargetMachineId?: string;
  onSaved: (created?: Outbound) => void | Promise<void>;
}

export function OutboundDialog({
  open,
  onOpenChange,
  machines,
  outbounds,
  reverseTunnels = [],
  inbounds = [],
  nginxConfigs = [],
  certificates = [],
  editing = null,
  defaultMachineId,
  defaultMode,
  defaultTargetMachineId,
  onSaved,
}: OutboundDialogProps) {
  const isEdit = editing !== null;
  const [createMode, setCreateMode] = useState<"nat_reverse" | "regular">("regular");

  const [machineId, setMachineId] = useState("");
  const [tag, setTag] = useState("");
  const [detourId, setDetourId] = useState("");
  const [templateKind, setTemplateKind] = useState<string>("");
  const [form, setForm] = useState<OutboundFormState>(() =>
    createDefaultOutboundFormState("direct"),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [loopbackInsecureUnlocked, setLoopbackInsecureUnlocked] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  const initSessionRef = useRef<string | null>(null);
  const appliedInitialMachineRef = useRef(false);

  const availableMachineTags = useMemo(() => {
    const tags = new Set<string>(["direct"]);
    for (const o of outbounds) {
      if (o.machine_id === machineId && o.id !== editing?.id) {
        tags.add(o.tag);
      }
    }
    return Array.from(tags);
  }, [outbounds, machineId, editing]);

  useEffect(() => {
    if (!open) {
      initSessionRef.current = null;
      appliedInitialMachineRef.current = false;
      return;
    }

    const sessionKey = editing
      ? `edit:${editing.id}`
      : `create:${defaultMode ?? ""}:${defaultMachineId ?? ""}:${defaultTargetMachineId ?? ""}`;

    if (initSessionRef.current !== sessionKey) {
      initSessionRef.current = sessionKey;
      if (editing) {
        appliedInitialMachineRef.current = true;
        setCreateMode("regular");
        setMachineId(editing.machine_id);
        setTag(editing.tag);
        setDetourId(editing.detour_outbound_id ?? "");
        setEnabled(editing.enabled);
        setTemplateKind("");
        const tagsForMachine = [
          "direct",
          ...outbounds
            .filter((o) => o.machine_id === editing.machine_id && o.id !== editing.id)
            .map((o) => o.tag),
        ];
        const parsedForm = parseOutboundSettingsToForm(
          editing.type,
          editing.settings_json,
          tagsForMachine,
        );
        setForm(parsedForm);
        setAdvancedOpen(parsedForm.has_extra_keys);
        setLoopbackInsecureUnlocked(false);
      } else {
        const resolvedMode =
          defaultMode ?? (defaultTargetMachineId ? "nat_reverse" : "regular");
        const initMachineId = defaultMachineId || machines[0]?.id || "";
        appliedInitialMachineRef.current = Boolean(initMachineId);
        setCreateMode(resolvedMode);
        setMachineId(initMachineId);
        setTag("");
        setDetourId("");
        setTemplateKind("");
        setForm(createDefaultOutboundFormState("direct"));
        setAdvancedOpen(false);
        setLoopbackInsecureUnlocked(false);
        setEnabled(true);
      }
      return;
    }

    if (!editing && !appliedInitialMachineRef.current && machines.length > 0) {
      const initMachineId = defaultMachineId || machines[0]?.id || "";
      if (initMachineId) {
        appliedInitialMachineRef.current = true;
        setMachineId((prev) => prev || initMachineId);
      }
    }
  }, [
    open,
    editing,
    machines,
    outbounds,
    defaultMachineId,
    defaultMode,
    defaultTargetMachineId,
  ]);

  const machineItems = useMemo(
    () =>
      machines.map((m) => ({
        label: m.name,
        value: m.id,
      })),
    [machines],
  );

  const detourItems = useMemo(
    () => [
      { label: "无链式前置 (直出)", value: "" },
      ...outbounds
        .filter(
          (o) =>
            o.machine_id === machineId &&
            o.id !== editing?.id &&
            !NON_DETOURABLE_OUTBOUND_TYPES.has(o.type),
        )
        .map((o) => ({
          label: `${o.tag} (${o.type})`,
          value: o.id,
        })),
    ],
    [outbounds, machineId, editing],
  );

  const updateForm = (patch: Partial<OutboundFormState>) => {
    setForm((prev) => ({ ...prev, ...patch }));
  };

  const handleApplyTemplate = (kind: OutboundTemplateKind) => {
    setTemplateKind(kind);
    const next = applyOutboundTemplatePreset(kind, form);
    setForm(next);
    setAdvancedOpen(false);
    setLoopbackInsecureUnlocked(false);
    if (!isEdit && !tag.trim()) {
      const suggestedTags: Record<OutboundTemplateKind, string> = {
        direct: "direct-out",
        block: "block-out",
        warp: "warp-out",
        residential_socks: "res-socks",
        residential_http: "res-http",
        relay_vless: "relay-vless",
        relay_trojan: "relay-trojan",
        relay_hysteria2: "relay-hy2",
        relay_shadowsocks: "relay-ss",
        selector: "select-group",
        urltest: "auto-urltest",
      };
      setTag(suggestedTags[kind]);
    }
  };

  const toggleGroupOutboundTag = (candidateTag: string, checked: boolean) => {
    setForm((prev) => {
      const next = checked
        ? Array.from(new Set([...prev.group_outbounds, candidateTag]))
        : prev.group_outbounds.filter((t) => t !== candidateTag);
      return { ...prev, group_outbounds: next };
    });
  };

  const loopbackTunnelInfo = useMemo(
    () => isLoopbackTunnelOutbound(form, machineId, reverseTunnels),
    [form, machineId, reverseTunnels],
  );
  const isLoopbackTlsActive =
    !form.use_raw_settings &&
    loopbackTunnelInfo.isLoopback &&
    (form.type === "hysteria2" ||
      ((form.type === "vless" || form.type === "trojan") && form.tls_enabled));
  const isInsecureLocked =
    isLoopbackTlsActive && form.insecure && !loopbackInsecureUnlocked;

  const handleRegularSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const machineOutbounds = outbounds.filter((o) => o.machine_id === machineId);
    const check = validateOutboundDraft({
      machine_id: machineId,
      tag,
      type: form.type,
      detour_outbound_id: detourId || null,
      editing_outbound_id: editing?.id ?? null,
      form,
      machine_outbounds: machineOutbounds,
    });
    if (check.error || !check.settings_json) {
      toast.error(check.error ?? "出站参数无效");
      return;
    }

    setSaving(true);
    try {
      const payload = {
        machine_id: machineId,
        tag: tag.trim(),
        type: form.type,
        detour_outbound_id: detourId || null,
        settings_json: check.settings_json,
        enabled,
      };
      let saved: Outbound;
      if (editing) {
        saved = await api.outbounds.update(editing.id, payload);
        toast.success(`出站 ${payload.tag} 已更新`);
      } else {
        saved = await api.outbounds.create(payload);
        toast.success(`出站 ${payload.tag} 已创建`);
      }
      onOpenChange(false);
      await onSaved(saved);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存出站失败");
    } finally {
      setSaving(false);
    }
  };

  const showNatReverse = !isEdit && createMode === "nat_reverse";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑出站" : "新增出站"}</DialogTitle>
          <DialogDescription>
            {isEdit
              ? "修改该边缘服务器的出口参数或前置链式转发。"
              : "支持无公网主机一键回连出站，或创建 WARP、住宅代理、中继与策略组出站。"}
          </DialogDescription>
        </DialogHeader>

        {!isEdit ? (
          <div className="grid gap-2 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => setCreateMode("nat_reverse")}
              className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                createMode === "nat_reverse"
                  ? "border-primary bg-primary/5"
                  : "border-border hover:bg-muted/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">无公网主机回连出站</span>
                {createMode === "nat_reverse" ? (
                  <Badge variant="default" className="text-[10px]">
                    当前模式
                  </Badge>
                ) : null}
              </div>
              <span className="text-xs text-muted-foreground">
                自动建隧道 + 落地出站，主界面直接选 VLESS / Hysteria2 / Trojan
              </span>
            </button>

            <button
              type="button"
              onClick={() => setCreateMode("regular")}
              className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                createMode === "regular"
                  ? "border-primary bg-primary/5"
                  : "border-border hover:bg-muted/40"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">普通出站</span>
                {createMode === "regular" ? (
                  <Badge variant="default" className="text-[10px]">
                    当前模式
                  </Badge>
                ) : null}
              </div>
              <span className="text-xs text-muted-foreground">
                WARP / 住宅 SOCKS / HTTP / 中继 / 策略组
              </span>
            </button>
          </div>
        ) : null}

        {showNatReverse ? (
          <NatTunnelOrchestrationForm
            open={open}
            machines={machines}
            inbounds={inbounds}
            existingTunnels={reverseTunnels}
            outbounds={outbounds}
            nginxConfigs={nginxConfigs}
            certificates={certificates}
            defaultEntryMachineId={defaultMachineId}
            defaultTargetMachineId={defaultTargetMachineId}
            lockAutoCreate
            submitLabel="创建回连隧道与出站"
            onCancel={() => onOpenChange(false)}
            onSaved={async (created) => {
              onOpenChange(false);
              await onSaved(created?.entry_outbound);
            }}
          />
        ) : (
          <form
            onSubmit={(e) => void handleRegularSubmit(e)}
            className="flex flex-col gap-4"
          >
            <FieldGroup>
              {!isEdit ? (
                <Field>
                  <FieldLabel htmlFor="outbound-template">
                    图形化模板快速填充 (可选)
                  </FieldLabel>
                  <Select
                    items={[
                      { label: "手动选择类型与参数", value: "" },
                      ...OUTBOUND_TEMPLATE_OPTIONS,
                    ]}
                    value={templateKind}
                    onValueChange={(v) => {
                      if (v) {
                        handleApplyTemplate(v as OutboundTemplateKind);
                      } else {
                        setTemplateKind("");
                      }
                    }}
                  >
                    <SelectTrigger id="outbound-template" className="w-full">
                      <SelectValue placeholder="选择预设模板（WARP / 住宅代理 / 中继 / 策略组）" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        <SelectItem value="">手动选择类型与参数</SelectItem>
                        {OUTBOUND_TEMPLATE_OPTIONS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              ) : null}

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="outbound-machine">所属边缘服务器</FieldLabel>
                  <Select
                    items={machineItems}
                    value={machineId}
                    onValueChange={(v) => {
                      setMachineId(v ?? "");
                      setDetourId("");
                    }}
                  >
                    <SelectTrigger id="outbound-machine" className="w-full">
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
                  <FieldLabel htmlFor="outbound-tag">出站 Tag</FieldLabel>
                  <Input
                    id="outbound-tag"
                    value={tag}
                    onChange={(e) => setTag(e.target.value)}
                    placeholder="例如: warp-out"
                  />
                </Field>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="outbound-type">出站类型</FieldLabel>
                  <Select
                    items={OUTBOUND_TYPE_ITEMS}
                    value={form.type}
                    onValueChange={(v) => {
                      if (v) {
                        const nextType = v as OutboundType;
                        const defaults = createDefaultOutboundFormState(nextType);
                        setLoopbackInsecureUnlocked(false);
                        setForm((prev) => ({
                          ...defaults,
                          use_raw_settings: prev.use_raw_settings,
                          raw_settings_json: prev.raw_settings_json,
                        }));
                      }
                    }}
                  >
                    <SelectTrigger id="outbound-type" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {OUTBOUND_TYPE_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="outbound-detour">链式前置出站</FieldLabel>
                  <Select
                    items={detourItems}
                    value={detourId}
                    onValueChange={(v) => setDetourId(v ?? "")}
                  >
                    <SelectTrigger id="outbound-detour" className="w-full">
                      <SelectValue placeholder="无链式前置" />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {detourItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              {!form.use_raw_settings && form.type === "direct" ? (
                <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="out-override-addr">
                      覆盖目标地址 (可选，常用于回环转发)
                    </FieldLabel>
                    <Input
                      id="out-override-addr"
                      value={form.override_address}
                      onChange={(e) =>
                        updateForm({ override_address: e.target.value })
                      }
                      placeholder="例如: 127.0.0.1"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-override-port">
                      覆盖目标端口 (可选)
                    </FieldLabel>
                    <Input
                      id="out-override-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={form.override_port}
                      onChange={(e) =>
                        updateForm({ override_port: e.target.value })
                      }
                      placeholder="18443"
                    />
                  </Field>
                </div>
              ) : null}

              {!form.use_raw_settings && form.type === "wireguard" ? (
                <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor="out-wg-priv">
                      本地私钥 (private_key)
                    </FieldLabel>
                    <Input
                      id="out-wg-priv"
                      value={form.warp_private_key}
                      onChange={(e) =>
                        updateForm({ warp_private_key: e.target.value })
                      }
                      placeholder="WireGuard / WARP 44 位 Base64 私钥"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-wg-pub">对端公钥 (public_key)</FieldLabel>
                    <Input
                      id="out-wg-pub"
                      value={form.warp_public_key}
                      onChange={(e) =>
                        updateForm({ warp_public_key: e.target.value })
                      }
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-wg-ep">对端端点 (host:port)</FieldLabel>
                    <Input
                      id="out-wg-ep"
                      value={form.warp_endpoint}
                      onChange={(e) =>
                        updateForm({ warp_endpoint: e.target.value })
                      }
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-wg-addr">
                      本地接口地址 (CIDR，逗号分隔)
                    </FieldLabel>
                    <Input
                      id="out-wg-addr"
                      value={form.warp_addresses_raw}
                      onChange={(e) =>
                        updateForm({ warp_addresses_raw: e.target.value })
                      }
                    />
                  </Field>
                  <div className="grid grid-cols-2 gap-2">
                    <Field>
                      <FieldLabel htmlFor="out-wg-res">Reserved (可选)</FieldLabel>
                      <Input
                        id="out-wg-res"
                        value={form.warp_reserved_raw}
                        onChange={(e) =>
                          updateForm({ warp_reserved_raw: e.target.value })
                        }
                        placeholder="12, 34, 56"
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="out-wg-mtu">MTU</FieldLabel>
                      <Input
                        id="out-wg-mtu"
                        type="number"
                        value={form.warp_mtu}
                        onChange={(e) => updateForm({ warp_mtu: e.target.value })}
                      />
                    </Field>
                  </div>
                </div>
              ) : null}

              {!form.use_raw_settings &&
              (form.type === "socks" || form.type === "http") ? (
                <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="out-server">远端服务器地址</FieldLabel>
                    <Input
                      id="out-server"
                      value={form.server}
                      onChange={(e) => updateForm({ server: e.target.value })}
                      placeholder="127.0.0.1 或代理主机"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-port">端口</FieldLabel>
                    <Input
                      id="out-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={form.server_port}
                      onChange={(e) => updateForm({ server_port: e.target.value })}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-user">用户名 (可选)</FieldLabel>
                    <Input
                      id="out-user"
                      value={form.username}
                      onChange={(e) => updateForm({ username: e.target.value })}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-pass">密码 (可选)</FieldLabel>
                    <Input
                      id="out-pass"
                      type="password"
                      value={form.password}
                      onChange={(e) => updateForm({ password: e.target.value })}
                    />
                  </Field>
                  {form.type === "socks" ? (
                    <Field>
                      <FieldLabel>SOCKS 版本</FieldLabel>
                      <Select
                        items={SOCKS_VERSION_ITEMS}
                        value={form.socks_version}
                        onValueChange={(v) =>
                          updateForm({ socks_version: v ?? "5" })
                        }
                      >
                        <SelectTrigger className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent alignItemWithTrigger={false}>
                          <SelectGroup>
                            {SOCKS_VERSION_ITEMS.map((item) => (
                              <SelectItem key={item.value} value={item.value}>
                                {item.label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    </Field>
                  ) : (
                    <>
                      <Field>
                        <FieldLabel htmlFor="out-http-path">请求路径 (可选)</FieldLabel>
                        <Input
                          id="out-http-path"
                          value={form.http_path}
                          onChange={(e) => updateForm({ http_path: e.target.value })}
                          placeholder="/"
                        />
                      </Field>
                      <Field orientation="horizontal" className="sm:col-span-2">
                        <FieldContent>
                          <FieldLabel htmlFor="out-http-tls">启用 HTTPS TLS</FieldLabel>
                        </FieldContent>
                        <Switch
                          id="out-http-tls"
                          checked={form.tls_enabled}
                          onCheckedChange={(c) =>
                            updateForm({ tls_enabled: Boolean(c) })
                          }
                        />
                      </Field>
                      {form.tls_enabled ? (
                        <Field className="sm:col-span-2">
                          <FieldLabel htmlFor="out-http-sni">TLS SNI</FieldLabel>
                          <Input
                            id="out-http-sni"
                            value={form.server_name}
                            onChange={(e) =>
                              updateForm({ server_name: e.target.value })
                            }
                          />
                        </Field>
                      ) : null}
                    </>
                  )}
                </div>
              ) : null}

              {!form.use_raw_settings &&
              (form.type === "vless" ||
                form.type === "trojan" ||
                form.type === "hysteria2" ||
                form.type === "shadowsocks") ? (
                <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="out-relay-server">远端服务器地址</FieldLabel>
                    <Input
                      id="out-relay-server"
                      value={form.server}
                      onChange={(e) => updateForm({ server: e.target.value })}
                      placeholder="landing.example.com"
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="out-relay-port">端口</FieldLabel>
                    <Input
                      id="out-relay-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={form.server_port}
                      onChange={(e) => updateForm({ server_port: e.target.value })}
                    />
                  </Field>

                  {form.type === "vless" ? (
                    <>
                      <Field>
                        <FieldLabel htmlFor="out-uuid">VLESS UUID</FieldLabel>
                        <Input
                          id="out-uuid"
                          value={form.uuid}
                          onChange={(e) => updateForm({ uuid: e.target.value })}
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="out-flow">Flow (可选)</FieldLabel>
                        <Input
                          id="out-flow"
                          value={form.flow}
                          onChange={(e) => updateForm({ flow: e.target.value })}
                          placeholder="xtls-rprx-vision"
                        />
                      </Field>
                    </>
                  ) : null}

                  {form.type === "trojan" || form.type === "hysteria2" ? (
                    <Field className="sm:col-span-2">
                      <FieldLabel htmlFor="out-relay-pass">认证密码</FieldLabel>
                      <Input
                        id="out-relay-pass"
                        type="password"
                        value={form.password}
                        onChange={(e) => updateForm({ password: e.target.value })}
                      />
                    </Field>
                  ) : null}

                  {form.type === "shadowsocks" ? (
                    <>
                      <Field>
                        <FieldLabel>加密方式</FieldLabel>
                        <Select
                          items={SHADOWSOCKS_METHODS.map((m) => ({
                            label: m,
                            value: m,
                          }))}
                          value={form.ss_method}
                          onValueChange={(v) => {
                            if (v) updateForm({ ss_method: v });
                          }}
                        >
                          <SelectTrigger className="w-full">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent alignItemWithTrigger={false}>
                            <SelectGroup>
                              {SHADOWSOCKS_METHODS.map((m) => (
                                <SelectItem key={m} value={m}>
                                  {m}
                                </SelectItem>
                              ))}
                            </SelectGroup>
                          </SelectContent>
                        </Select>
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="out-ss-pass">密码</FieldLabel>
                        <Input
                          id="out-ss-pass"
                          type="password"
                          value={form.password}
                          onChange={(e) => updateForm({ password: e.target.value })}
                        />
                      </Field>
                    </>
                  ) : null}

                  {form.type === "hysteria2" ? (
                    <>
                      <Field>
                        <FieldLabel htmlFor="out-hy2-up">上行 Mbps (可选)</FieldLabel>
                        <Input
                          id="out-hy2-up"
                          type="number"
                          value={form.up_mbps}
                          onChange={(e) => updateForm({ up_mbps: e.target.value })}
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="out-hy2-down">下行 Mbps (可选)</FieldLabel>
                        <Input
                          id="out-hy2-down"
                          type="number"
                          value={form.down_mbps}
                          onChange={(e) => updateForm({ down_mbps: e.target.value })}
                        />
                      </Field>
                      <p className="text-xs text-muted-foreground sm:col-span-2">
                        留空则回退 BBR；服务端上行 (up_mbps) 对应客户端下载，服务端下行 (down_mbps) 对应客户端上传。
                      </p>
                      <Field className="sm:col-span-2">
                        <FieldLabel htmlFor="out-hy2-obfs">
                          Salamander 混淆密码 (可选)
                        </FieldLabel>
                        <Input
                          id="out-hy2-obfs"
                          value={form.obfs_password}
                          onChange={(e) =>
                            updateForm({ obfs_password: e.target.value })
                          }
                        />
                      </Field>
                    </>
                  ) : null}

                  {form.type === "vless" ||
                  form.type === "trojan" ||
                  form.type === "hysteria2" ? (
                    <>
                      {form.type !== "hysteria2" ? (
                        <Field orientation="horizontal" className="sm:col-span-2">
                          <FieldContent>
                            <FieldLabel htmlFor="out-tls-enabled">
                              启用 TLS / Reality
                            </FieldLabel>
                          </FieldContent>
                          <Switch
                            id="out-tls-enabled"
                            checked={form.tls_enabled}
                            onCheckedChange={(c) =>
                              updateForm({ tls_enabled: Boolean(c) })
                            }
                          />
                        </Field>
                      ) : null}

                      {form.type === "hysteria2" || form.tls_enabled ? (
                        <>
                          <Field>
                            <FieldLabel htmlFor="out-sni">TLS SNI</FieldLabel>
                            <Input
                              id="out-sni"
                              value={form.server_name}
                              onChange={(e) =>
                                updateForm({ server_name: e.target.value })
                              }
                            />
                          </Field>
                          <Field>
                            <FieldLabel htmlFor="out-fp">uTLS 指纹 (可选)</FieldLabel>
                            <Input
                              id="out-fp"
                              value={form.utls_fingerprint}
                              onChange={(e) =>
                                updateForm({ utls_fingerprint: e.target.value })
                              }
                              placeholder="chrome"
                            />
                          </Field>
                          {isLoopbackTlsActive && form.insecure ? (
                            <Alert className="sm:col-span-2 border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200">
                              <LockIcon />
                              <AlertTitle>本地反向隧道回环 TLS 保护</AlertTitle>
                              <AlertDescription className="text-xs text-amber-800 dark:text-amber-300">
                                该出站通过本地反向隧道回环（127.0.0.1
                                {loopbackTunnelInfo.matchedTunnel
                                  ? ` · ${loopbackTunnelInfo.matchedTunnel.name}`
                                  : ""}
                                ）转发，外层隧道已完成加密与认证；内层回环自签证书必须保持「跳过证书校验」开启，默认已锁定防止日常改带宽时误关闭。
                              </AlertDescription>
                            </Alert>
                          ) : null}
                          {isLoopbackTlsActive && !form.insecure ? (
                            <Alert variant="destructive" className="sm:col-span-2">
                              <AlertTriangleIcon />
                              <AlertTitle>
                                警告：回环隧道出站已关闭「跳过证书校验」
                              </AlertTitle>
                              <AlertDescription className="flex flex-col gap-2 text-xs">
                                <span>
                                  内层回环入站使用本地自签证书，关闭校验会导致 TLS 握手 x509 报错并直接断网。
                                </span>
                                <div>
                                  <Button
                                    type="button"
                                    size="xs"
                                    variant="destructive"
                                    onClick={() => {
                                      updateForm({ insecure: true });
                                      setLoopbackInsecureUnlocked(false);
                                    }}
                                  >
                                    一键恢复开启（修复 x509 断网）
                                  </Button>
                                </div>
                              </AlertDescription>
                            </Alert>
                          ) : null}
                          <Field orientation="horizontal" className="sm:col-span-2">
                            <FieldContent>
                              <FieldLabel htmlFor="out-insecure">
                                跳过证书校验 (insecure)
                              </FieldLabel>
                              {isInsecureLocked ? (
                                <FieldDescription>
                                  已锁定保护，防止修改带宽等参数时误关闭导致 x509 断网。
                                </FieldDescription>
                              ) : null}
                            </FieldContent>
                            <div className="flex items-center gap-2">
                              {isInsecureLocked ? (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="xs"
                                  onClick={() => setLoopbackInsecureUnlocked(true)}
                                >
                                  解锁修改
                                </Button>
                              ) : null}
                              <Switch
                                id="out-insecure"
                                checked={form.insecure}
                                disabled={isInsecureLocked}
                                onCheckedChange={(c) =>
                                  updateForm({ insecure: Boolean(c) })
                                }
                              />
                            </div>
                          </Field>
                          {form.type === "vless" ? (
                            <>
                              <Field>
                                <FieldLabel htmlFor="out-r-pub">
                                  Reality Public Key (可选)
                                </FieldLabel>
                                <Input
                                  id="out-r-pub"
                                  value={form.reality_public_key}
                                  onChange={(e) =>
                                    updateForm({
                                      reality_public_key: e.target.value,
                                    })
                                  }
                                />
                              </Field>
                              <Field>
                                <FieldLabel htmlFor="out-r-sid">
                                  Reality Short ID (可选)
                                </FieldLabel>
                                <Input
                                  id="out-r-sid"
                                  value={form.reality_short_id}
                                  onChange={(e) =>
                                    updateForm({ reality_short_id: e.target.value })
                                  }
                                />
                              </Field>
                            </>
                          ) : null}
                        </>
                      ) : null}

                      {form.type === "vless" || form.type === "trojan" ? (
                        <>
                          <Field>
                            <FieldLabel>传输协议</FieldLabel>
                            <Select
                              items={TRANSPORT_ITEMS}
                              value={form.transport_type}
                              onValueChange={(v) => {
                                if (v === "tcp" || v === "ws" || v === "grpc") {
                                  updateForm({ transport_type: v });
                                }
                              }}
                            >
                              <SelectTrigger className="w-full">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent alignItemWithTrigger={false}>
                                <SelectGroup>
                                  {TRANSPORT_ITEMS.map((item) => (
                                    <SelectItem key={item.value} value={item.value}>
                                      {item.label}
                                    </SelectItem>
                                  ))}
                                </SelectGroup>
                              </SelectContent>
                            </Select>
                          </Field>
                          {form.transport_type === "ws" ? (
                            <>
                              <Field>
                                <FieldLabel htmlFor="out-ws-path">WS 路径</FieldLabel>
                                <Input
                                  id="out-ws-path"
                                  value={form.ws_path}
                                  onChange={(e) =>
                                    updateForm({ ws_path: e.target.value })
                                  }
                                />
                              </Field>
                              <Field className="sm:col-span-2">
                                <FieldLabel htmlFor="out-ws-host">
                                  WS Host (可选)
                                </FieldLabel>
                                <Input
                                  id="out-ws-host"
                                  value={form.ws_host}
                                  onChange={(e) =>
                                    updateForm({ ws_host: e.target.value })
                                  }
                                  placeholder="cdn.example.com"
                                />
                              </Field>
                            </>
                          ) : form.transport_type === "grpc" ? (
                            <Field>
                              <FieldLabel htmlFor="out-grpc-sn">
                                gRPC Service Name
                              </FieldLabel>
                              <Input
                                id="out-grpc-sn"
                                value={form.grpc_service_name}
                                onChange={(e) =>
                                  updateForm({
                                    grpc_service_name: e.target.value,
                                  })
                                }
                              />
                            </Field>
                          ) : null}
                        </>
                      ) : null}
                    </>
                  ) : null}
                </div>
              ) : null}

              {!form.use_raw_settings &&
              (form.type === "selector" || form.type === "urltest") ? (
                <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3">
                  <span className="text-xs font-medium text-muted-foreground">
                    勾选候选出站 Tag（支持与手动附加 Tag 合并）
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {availableMachineTags.map((t) => (
                      <Field
                        key={t}
                        orientation="horizontal"
                        className="w-fit rounded-md border bg-background px-2.5 py-1.5"
                      >
                        <Checkbox
                          id={`out-grp-${t}`}
                          checked={form.group_outbounds.includes(t)}
                          onCheckedChange={(c) =>
                            toggleGroupOutboundTag(t, Boolean(c))
                          }
                        />
                        <FieldLabel
                          htmlFor={`out-grp-${t}`}
                          className="cursor-pointer font-mono text-xs"
                        >
                          {t}
                        </FieldLabel>
                      </Field>
                    ))}
                  </div>
                  <Field>
                    <FieldLabel htmlFor="out-extra-tags">
                      附加候选 Tag (逗号分隔，可选)
                    </FieldLabel>
                    <Input
                      id="out-extra-tags"
                      value={form.group_extra_tags_raw}
                      onChange={(e) =>
                        updateForm({ group_extra_tags_raw: e.target.value })
                      }
                      placeholder="warp-out, res-socks"
                    />
                  </Field>
                  {form.type === "selector" ? (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field>
                        <FieldLabel htmlFor="out-sel-default">默认出站 Tag</FieldLabel>
                        <Input
                          id="out-sel-default"
                          value={form.selector_default}
                          onChange={(e) =>
                            updateForm({ selector_default: e.target.value })
                          }
                        />
                      </Field>
                      <Field orientation="horizontal" className="self-end pb-2">
                        <FieldContent>
                          <FieldLabel htmlFor="out-sel-int">
                            切换时中断已有连接
                          </FieldLabel>
                        </FieldContent>
                        <Switch
                          id="out-sel-int"
                          checked={form.selector_interrupt}
                          onCheckedChange={(c) =>
                            updateForm({ selector_interrupt: Boolean(c) })
                          }
                        />
                      </Field>
                    </div>
                  ) : (
                    <div className="grid gap-3 sm:grid-cols-3">
                      <Field className="sm:col-span-2">
                        <FieldLabel htmlFor="out-ut-url">测速 URL</FieldLabel>
                        <Input
                          id="out-ut-url"
                          value={form.urltest_url}
                          onChange={(e) =>
                            updateForm({ urltest_url: e.target.value })
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="out-ut-int">测速间隔</FieldLabel>
                        <Input
                          id="out-ut-int"
                          value={form.urltest_interval}
                          onChange={(e) =>
                            updateForm({ urltest_interval: e.target.value })
                          }
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="out-ut-tol">容差 (ms)</FieldLabel>
                        <Input
                          id="out-ut-tol"
                          type="number"
                          value={form.urltest_tolerance}
                          onChange={(e) =>
                            updateForm({ urltest_tolerance: e.target.value })
                          }
                        />
                      </Field>
                    </div>
                  )}
                </div>
              ) : null}

              <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
                <CollapsibleTrigger
                  render={
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      className="w-fit px-1.5 text-muted-foreground"
                    />
                  }
                >
                  <CodeIcon data-icon="inline-start" />
                  高级模式：原始 JSON 参数 (settings_json)
                  <ChevronDownIcon
                    data-icon="inline-end"
                    className={`transition-transform ${advancedOpen ? "rotate-180" : ""}`}
                  />
                </CollapsibleTrigger>
                <CollapsibleContent className="flex flex-col gap-3 pt-2">
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="out-use-raw">
                        直接提交下方原始 JSON
                      </FieldLabel>
                    </FieldContent>
                    <Switch
                      id="out-use-raw"
                      checked={form.use_raw_settings}
                      onCheckedChange={(checked) => {
                        const next = Boolean(checked);
                        if (next && form.raw_settings_json === "{}") {
                          const built = buildOutboundTemplateSettings({
                            ...form,
                            use_raw_settings: false,
                          });
                          if (built.settings) {
                            updateForm({
                              use_raw_settings: true,
                              raw_settings_json: JSON.stringify(
                                built.settings,
                                null,
                                2,
                              ),
                            });
                            return;
                          }
                        }
                        updateForm({ use_raw_settings: next });
                      }}
                    />
                  </Field>
                  <Textarea
                    rows={5}
                    className="font-mono text-xs"
                    value={form.raw_settings_json}
                    onChange={(e) =>
                      updateForm({ raw_settings_json: e.target.value })
                    }
                    disabled={!form.use_raw_settings}
                  />
                </CollapsibleContent>
              </Collapsible>

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="outbound-enabled">启用该出站</FieldLabel>
                </FieldContent>
                <Switch
                  id="outbound-enabled"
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
                {isEdit ? "保存修改" : "创建出站"}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
