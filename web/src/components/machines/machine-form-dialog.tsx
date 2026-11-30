import { useEffect, useState, type FormEvent } from "react";
import { AlertTriangleIcon, ChevronDownIcon, EyeIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { CopyButton } from "@/components/shared/copy-button";
import { api } from "@/lib/api-client";
import {
  buildDNSSettingsJSON,
  DEFAULT_DNS_SETTINGS,
  parseDNSSettings,
} from "@/lib/phase2-helpers";
import type {
  CreateMachineResponse,
  DNSMode,
  DNSPreviewResponse,
  Edge443Mode,
  Machine,
  NetworkMode,
} from "@/types/api";

interface MachineFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machine: Machine | null;
  onCreated: (created: CreateMachineResponse) => void;
  onUpdated: (updated: Machine) => void;
}

export function MachineFormDialog({
  open,
  onOpenChange,
  machine,
  onCreated,
  onUpdated,
}: MachineFormDialogProps) {
  const isEdit = machine !== null;
  const [name, setName] = useState("");
  const [region, setRegion] = useState("");
  const [publicIP, setPublicIP] = useState("");
  const [networkMode, setNetworkMode] = useState<NetworkMode>("public");
  const [edge443Mode, setEdge443Mode] = useState<Edge443Mode>("nginx_stream_sni");
  const [dnsMode, setDnsMode] = useState<DNSMode>("system");
  const [opsSSHEnabled, setOpsSSHEnabled] = useState(false);

  // Unbound DNS graphical settings
  const [cacheLimitMB, setCacheLimitMB] = useState(
    String(DEFAULT_DNS_SETTINGS.cache_limit_mb),
  );
  const [ednsBufferSize, setEdnsBufferSize] = useState(
    String(DEFAULT_DNS_SETTINGS.edns_buffer_size),
  );
  const [doIP6, setDoIP6] = useState(DEFAULT_DNS_SETTINGS.do_ip6);
  const [qnameMinimisation, setQnameMinimisation] = useState(
    DEFAULT_DNS_SETTINGS.qname_minimisation,
  );
  const [prefetch, setPrefetch] = useState(DEFAULT_DNS_SETTINGS.prefetch);
  const [customConf, setCustomConf] = useState("");
  const [dnsAdvancedOpen, setDnsAdvancedOpen] = useState(false);

  // DNS preview modal state
  const [dnsPreviewOpen, setDnsPreviewOpen] = useState(false);
  const [dnsPreviewLoading, setDnsPreviewLoading] = useState(false);
  const [dnsPreviewData, setDnsPreviewData] =
    useState<DNSPreviewResponse | null>(null);
  const [dnsPreviewError, setDnsPreviewError] = useState<string | null>(null);

  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    setDnsPreviewOpen(false);
    setDnsPreviewData(null);
    setDnsPreviewError(null);

    if (machine) {
      setName(machine.name);
      setRegion(machine.region);
      setPublicIP(machine.public_ip);
      setNetworkMode(machine.network_mode);
      setEdge443Mode(machine.edge_443_mode);
      setDnsMode(machine.dns_mode);
      setOpsSSHEnabled(machine.ops_ssh_enabled);
      const parsedDNS = parseDNSSettings(machine.dns_settings_json);
      setCacheLimitMB(String(parsedDNS.cache_limit_mb));
      setEdnsBufferSize(String(parsedDNS.edns_buffer_size));
      setDoIP6(parsedDNS.do_ip6);
      setQnameMinimisation(parsedDNS.qname_minimisation);
      setPrefetch(parsedDNS.prefetch);
      setCustomConf(parsedDNS.custom_conf);
      setDnsAdvancedOpen(parsedDNS.custom_conf.trim().length > 0);
    } else {
      setName("");
      setRegion("");
      setPublicIP("");
      setNetworkMode("public");
      setEdge443Mode("nginx_stream_sni");
      setDnsMode("system");
      setOpsSSHEnabled(false);
      setCacheLimitMB(String(DEFAULT_DNS_SETTINGS.cache_limit_mb));
      setEdnsBufferSize(String(DEFAULT_DNS_SETTINGS.edns_buffer_size));
      setDoIP6(DEFAULT_DNS_SETTINGS.do_ip6);
      setQnameMinimisation(DEFAULT_DNS_SETTINGS.qname_minimisation);
      setPrefetch(DEFAULT_DNS_SETTINGS.prefetch);
      setCustomConf("");
      setDnsAdvancedOpen(false);
    }
  }, [open, machine]);

  const buildCurrentDNSSettingsJSON = (): string => {
    const cacheNum = Number(cacheLimitMB);
    const ednsNum = Number(ednsBufferSize);
    return buildDNSSettingsJSON({
      cache_limit_mb: Number.isFinite(cacheNum)
        ? cacheNum
        : DEFAULT_DNS_SETTINGS.cache_limit_mb,
      do_ip6: doIP6,
      qname_minimisation: qnameMinimisation,
      prefetch,
      edns_buffer_size: Number.isFinite(ednsNum)
        ? ednsNum
        : DEFAULT_DNS_SETTINGS.edns_buffer_size,
      custom_conf: customConf,
    });
  };

  const handlePreviewDNS = async () => {
    if (!machine) {
      return;
    }
    setDnsPreviewOpen(true);
    setDnsPreviewLoading(true);
    setDnsPreviewData(null);
    setDnsPreviewError(null);
    try {
      const res = await api.machines.previewDNS(machine.id, {
        dns_mode: dnsMode,
        dns_settings_json: buildCurrentDNSSettingsJSON(),
      });
      setDnsPreviewData(res);
    } catch (err) {
      setDnsPreviewError(
        err instanceof Error ? err.message : "预览 Unbound 配置失败",
      );
    } finally {
      setDnsPreviewLoading(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      toast.error("请输入边缘节点名称");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: trimmedName,
        region: region.trim(),
        public_ip: publicIP.trim(),
        network_mode: networkMode,
        edge_443_mode: edge443Mode,
        dns_mode: dnsMode,
        dns_settings_json:
          dnsMode === "unbound_local"
            ? buildCurrentDNSSettingsJSON()
            : machine?.dns_settings_json || "{}",
        ops_ssh_enabled: opsSSHEnabled,
      };
      if (machine) {
        const updated = await api.machines.update(machine.id, payload);
        toast.success(`边缘节点 ${updated.name} 已更新`);
        onOpenChange(false);
        onUpdated(updated);
      } else {
        const created = await api.machines.create(payload);
        toast.success(`边缘节点 ${created.name} 已创建`);
        onOpenChange(false);
        onCreated(created);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存边缘节点失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>{isEdit ? "编辑边缘节点" : "新增边缘节点"}</DialogTitle>
            <DialogDescription>
              {isEdit
                ? "修改边缘节点配置将自动递增期望版本并下发增量同步。"
                : "创建边缘节点后将生成一次性 machine_token 用于裸机接入。"}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="machine-name">节点名称</FieldLabel>
                <Input
                  id="machine-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如: edge-hk-01"
                  required
                />
              </Field>

              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="machine-region">区域标识 (Region)</FieldLabel>
                  <Input
                    id="machine-region"
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    placeholder="例如: HK / US / JP"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="machine-ip">公网 IP / 域名</FieldLabel>
                  <Input
                    id="machine-ip"
                    value={publicIP}
                    onChange={(e) => setPublicIP(e.target.value)}
                    placeholder="无公网 IP 可留空"
                  />
                </Field>
              </div>

              <Field>
                <FieldTitle id="network-mode-label">网络模式 (network_mode)</FieldTitle>
                <ToggleGroup
                  aria-labelledby="network-mode-label"
                  variant="outline"
                  spacing={2}
                  value={[networkMode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      setNetworkMode(vals[0] as NetworkMode);
                    }
                  }}
                >
                  <ToggleGroupItem value="public">公网直连 (public)</ToggleGroupItem>
                  <ToggleGroupItem value="nat_reverse">NAT 反向中转 (nat_reverse)</ToggleGroupItem>
                </ToggleGroup>
              </Field>

              <Field>
                <FieldTitle id="edge-443-label">443 端口模式 (edge_443_mode)</FieldTitle>
                <ToggleGroup
                  aria-labelledby="edge-443-label"
                  variant="outline"
                  spacing={2}
                  value={[edge443Mode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      setEdge443Mode(vals[0] as Edge443Mode);
                    }
                  }}
                >
                  <ToggleGroupItem value="nginx_stream_sni">Nginx SNI 分流</ToggleGroupItem>
                  <ToggleGroupItem value="singbox_direct">sing-box 直管</ToggleGroupItem>
                </ToggleGroup>
              </Field>

              <Field>
                <FieldTitle id="dns-mode-label">出口 DNS 模式 (dns_mode)</FieldTitle>
                <ToggleGroup
                  aria-labelledby="dns-mode-label"
                  variant="outline"
                  spacing={2}
                  value={[dnsMode]}
                  onValueChange={(vals) => {
                    if (vals[0]) {
                      setDnsMode(vals[0] as DNSMode);
                    }
                  }}
                >
                  <ToggleGroupItem value="system">system</ToggleGroupItem>
                  <ToggleGroupItem value="unbound_local">unbound_local (127.0.0.1:53)</ToggleGroupItem>
                  <ToggleGroupItem value="knot_local">knot_local</ToggleGroupItem>
                </ToggleGroup>
              </Field>

              {dnsMode === "unbound_local" ? (
                <div className="flex flex-col gap-3 rounded-lg border bg-muted/20 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-col">
                      <span className="text-sm font-medium">
                        Unbound 本地递归 DNS 参数
                      </span>
                      <span className="text-xs text-muted-foreground">
                        边缘节点将仅在 127.0.0.1:53 监听，供 sing-box 出站本地递归解析。
                      </span>
                    </div>
                    {isEdit ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() => void handlePreviewDNS()}
                      >
                        <EyeIcon data-icon="inline-start" />
                        预览 Unbound 配置
                      </Button>
                    ) : null}
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field>
                      <FieldLabel htmlFor="dns-cache-limit">
                        缓存上限 (MB, 8–256)
                      </FieldLabel>
                      <Input
                        id="dns-cache-limit"
                        type="number"
                        min={8}
                        max={256}
                        value={cacheLimitMB}
                        onChange={(e) => setCacheLimitMB(e.target.value)}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="dns-edns-buffer">
                        EDNS 缓冲大小 (512–4096)
                      </FieldLabel>
                      <Input
                        id="dns-edns-buffer"
                        type="number"
                        min={512}
                        max={4096}
                        value={ednsBufferSize}
                        onChange={(e) => setEdnsBufferSize(e.target.value)}
                      />
                    </Field>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field orientation="horizontal">
                      <FieldContent>
                        <FieldLabel htmlFor="dns-do-ip6">启用 IPv6 (do-ip6)</FieldLabel>
                      </FieldContent>
                      <Switch
                        id="dns-do-ip6"
                        checked={doIP6}
                        onCheckedChange={(checked) => setDoIP6(Boolean(checked))}
                      />
                    </Field>
                    <Field orientation="horizontal">
                      <FieldContent>
                        <FieldLabel htmlFor="dns-qname-min">QNAME 最小化</FieldLabel>
                      </FieldContent>
                      <Switch
                        id="dns-qname-min"
                        checked={qnameMinimisation}
                        onCheckedChange={(checked) =>
                          setQnameMinimisation(Boolean(checked))
                        }
                      />
                    </Field>
                    <Field orientation="horizontal">
                      <FieldContent>
                        <FieldLabel htmlFor="dns-prefetch">热点预取 (prefetch)</FieldLabel>
                      </FieldContent>
                      <Switch
                        id="dns-prefetch"
                        checked={prefetch}
                        onCheckedChange={(checked) => setPrefetch(Boolean(checked))}
                      />
                    </Field>
                  </div>

                  <Collapsible
                    open={dnsAdvancedOpen}
                    onOpenChange={setDnsAdvancedOpen}
                  >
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
                      <ChevronDownIcon
                        data-icon="inline-start"
                        className={`transition-transform ${dnsAdvancedOpen ? "rotate-180" : ""}`}
                      />
                      高级模式：自定义 Unbound 白名单指令 (custom_conf)
                    </CollapsibleTrigger>
                    <CollapsibleContent className="pt-2">
                      <Field>
                        <FieldLabel htmlFor="dns-custom-conf">
                          自定义安全调优指令 (每行 key: value)
                        </FieldLabel>
                        <Textarea
                          id="dns-custom-conf"
                          rows={4}
                          className="font-mono text-xs"
                          value={customConf}
                          onChange={(e) => setCustomConf(e.target.value)}
                          placeholder={"# 仅允许安全白名单调优参数，例如:\nserve-expired: yes\nnum-threads: 2"}
                        />
                        <FieldDescription>
                          中心服务器会对每条指令执行白名单与范围校验，禁止覆盖 interface/port/access-control 等核心隔离项。
                        </FieldDescription>
                      </Field>
                    </CollapsibleContent>
                  </Collapsible>
                </div>
              ) : null}

              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="machine-ops-ssh">允许按需反向运维 SSH</FieldLabel>
                  <FieldDescription>
                    仅绑定 127.0.0.1:22，默认关闭，开启后受限时长 TTL 审计管控。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="machine-ops-ssh"
                  checked={opsSSHEnabled}
                  onCheckedChange={(checked) => setOpsSSHEnabled(Boolean(checked))}
                />
              </Field>
            </FieldGroup>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={submitting}
                onClick={() => onOpenChange(false)}
              >
                取消
              </Button>
              <Button type="submit" disabled={submitting}>
                {submitting ? <Spinner data-icon="inline-start" /> : null}
                {isEdit ? "保存修改" : "创建节点"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={dnsPreviewOpen} onOpenChange={setDnsPreviewOpen}>
        <DialogContent className="flex max-h-[85vh] flex-col sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Unbound 配置编译预览</DialogTitle>
            <DialogDescription>
              由中心服务器编译器生成的最终 Unbound 配置文本（只读预览）。
            </DialogDescription>
          </DialogHeader>

          {dnsPreviewLoading ? (
            <div className="flex flex-col gap-3 py-2">
              <Skeleton className="h-6 w-48" />
              <Skeleton className="h-56 w-full" />
            </div>
          ) : dnsPreviewError ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>预览编译失败</AlertTitle>
              <AlertDescription>{dnsPreviewError}</AlertDescription>
            </Alert>
          ) : dnsPreviewData ? (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge variant="outline" className="font-mono">
                  {dnsPreviewData.mode}
                </Badge>
                {dnsPreviewData.listen_addr ? (
                  <Badge variant="secondary" className="font-mono">
                    {dnsPreviewData.listen_addr}
                  </Badge>
                ) : null}
                {dnsPreviewData.sha256 ? (
                  <span className="truncate font-mono text-muted-foreground">
                    SHA-256: {dnsPreviewData.sha256.slice(0, 16)}…
                  </span>
                ) : null}
              </div>
              <ScrollArea className="max-h-[55vh] rounded-lg border bg-muted/40 p-3">
                <pre className="font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                  {dnsPreviewData.config_text || "# system 模式无需生成 Unbound 配置"}
                </pre>
              </ScrollArea>
            </div>
          ) : null}

          <DialogFooter>
            <CopyButton
              value={dnsPreviewData?.config_text ?? ""}
              label="复制配置内容"
              successMessage="已复制 Unbound 配置"
            />
            <Button type="button" onClick={() => setDnsPreviewOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
