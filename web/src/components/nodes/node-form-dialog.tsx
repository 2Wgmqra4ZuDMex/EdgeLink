import { useEffect, useMemo, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { buildMachineOutboundSelectItems } from "@/components/tunnels/route-rule-dialog";
import { Button } from "@/components/ui/button";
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
import { api } from "@/lib/api-client";
import type { Inbound, Machine, Node, Outbound, ReverseTunnel } from "@/types/api";

interface NodeFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  node: Node | null;
  inbounds: Inbound[];
  machines: Machine[];
  outbounds: Outbound[];
  reverseTunnels: ReverseTunnel[];
  defaultInboundId?: string;
  onSaved: () => void;
}

export function NodeFormDialog({
  open,
  onOpenChange,
  node,
  inbounds,
  machines,
  outbounds,
  reverseTunnels,
  defaultInboundId,
  onSaved,
}: NodeFormDialogProps) {
  const isEdit = node !== null;
  const [name, setName] = useState("");
  const [inboundId, setInboundId] = useState("");
  const [outboundTag, setOutboundTag] = useState("");
  const [entryMachineId, setEntryMachineId] = useState("");
  const [serverAddr, setServerAddr] = useState("");
  const [serverPort, setServerPort] = useState("443");
  const [sni, setSni] = useState("");
  const [hostHeader, setHostHeader] = useState("");
  const [tlsEnabled, setTlsEnabled] = useState(true);
  const [rate, setRate] = useState("1");
  const [sortOrder, setSortOrder] = useState("0");
  const [tagsRaw, setTagsRaw] = useState("");
  const [extraParamsJson, setExtraParamsJson] = useState("{}");
  const [visible, setVisible] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const selectedInbound = inbounds.find((inb) => inb.id === inboundId);
  const isHY2 = selectedInbound?.protocol === "hysteria2";
  const customDirect = outbounds.find((out) => out.machine_id === selectedInbound?.machine_id && out.tag === "direct");
  const builtinDirect = "@builtin/direct";
  const outboundItems = [
    { label: "不指定出口", value: "" },
    { label: "本机直出（内置）", value: builtinDirect },
    ...(customDirect?.enabled || outboundTag === "direct"
      ? [{ label: `direct（${customDirect?.type ?? "已删除"}）`, value: "direct" }]
      : []),
    ...buildMachineOutboundSelectItems({
      machineId: selectedInbound?.machine_id ?? "",
      inbounds,
      machines,
      reverseTunnels,
      outbounds: outbounds.filter((out) => out.enabled || out.tag === outboundTag),
      currentValue: outboundTag,
    }).filter((item) => !["direct", "block", "reject", builtinDirect].includes(item.value)),
  ];

  const machineMap = useMemo(
    () => new Map(machines.map((m) => [m.id, m])),
    [machines],
  );

  const inboundItems = useMemo(
    () => [
      { label: "请选择入站", value: "" },
      ...inbounds.map((inb) => {
        const m = machineMap.get(inb.machine_id);
        return {
          label: `${inb.tag} [${inb.protocol}:${inb.listen_port}] — ${m?.name ?? inb.machine_id}`,
          value: inb.id,
        };
      }),
    ],
    [inbounds, machineMap],
  );

  const entryMachineItems = useMemo(
    () => [
      { label: "直连入站所属节点 (无中转)", value: "" },
      ...machines.map((m) => ({
        label: `${m.name}${m.public_ip ? ` (${m.public_ip})` : ""}`,
        value: m.id,
      })),
    ],
    [machines],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (node) {
      setName(node.name);
      setInboundId(node.inbound_id);
      setOutboundTag(node.outbound_tag ?? "");
      setEntryMachineId(node.entry_machine_id ?? "");
      setServerAddr(node.server_addr);
      setServerPort(String(node.server_port));
      setSni(node.sni);
      setHostHeader(node.host_header);
      setTlsEnabled(node.tls_enabled);
      setRate(String(node.rate));
      setSortOrder(String(node.sort_order));
      setTagsRaw((node.tags ?? []).join(", "));
      setExtraParamsJson(node.extra_params_json || "{}");
      setVisible(node.visible);
    } else {
      const firstInb =
        (defaultInboundId ? inbounds.find((i) => i.id === defaultInboundId) : undefined) ??
        inbounds[0];
      const firstMachine = firstInb ? machineMap.get(firstInb.machine_id) : undefined;
      setName(firstInb && firstMachine ? `${firstMachine.name}-${firstInb.protocol}` : "");
      setInboundId(firstInb?.id ?? "");
      setOutboundTag("");
      setEntryMachineId("");
      setServerAddr(firstMachine?.public_ip ?? "");
      setServerPort(firstInb ? String(firstInb.listen_port) : "443");
      setSni("");
      setHostHeader("");
      setTlsEnabled(firstInb ? firstInb.tls_mode !== "none" : true);
      setRate("1");
      setSortOrder("0");
      setTagsRaw("");
      setExtraParamsJson("{}");
      setVisible(true);
    }
  }, [open, node, inbounds, machineMap, defaultInboundId]);

  const handleInboundChange = (nextId: string) => {
    setInboundId(nextId);
    if (nextId !== inboundId) {
      setOutboundTag("");
    }
    if (!isEdit) {
      const inb = inbounds.find((i) => i.id === nextId);
      if (inb) {
        setServerPort(String(inb.listen_port));
        setTlsEnabled(inb.tls_mode !== "none");
        const m = machineMap.get(inb.machine_id);
        if (m?.public_ip && !serverAddr) {
          setServerAddr(m.public_ip);
        }
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.error("请输入节点名称");
      return;
    }
    if (!inboundId) {
      toast.error("请选择关联入站");
      return;
    }
    if (!serverAddr.trim()) {
      toast.error("请输入连接地址 (server_addr)");
      return;
    }
    const port = Number(serverPort);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      toast.error("端口必须为 1~65535 整数");
      return;
    }
    const parsedRate = Number(rate);
    if (!Number.isFinite(parsedRate) || parsedRate <= 0) {
      toast.error("流量倍率必须大于 0");
      return;
    }

    const tags = tagsRaw
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);

    setSubmitting(true);
    try {
      const payload = {
        name: name.trim(),
        inbound_id: inboundId,
        outbound_tag: isHY2 ? outboundTag : "",
        entry_machine_id: entryMachineId,
        server_addr: serverAddr.trim(),
        server_port: port,
        sni: sni.trim(),
        host_header: hostHeader.trim(),
        tls_enabled: tlsEnabled,
        rate: parsedRate,
        sort_order: Number(sortOrder) || 0,
        tags,
        extra_params_json: extraParamsJson.trim() || "{}",
        visible,
      };
      if (node) {
        await api.nodes.update(node.id, payload);
        toast.success(`节点 ${payload.name} 已更新`);
      } else {
        await api.nodes.create(payload);
        toast.success(`节点 ${payload.name} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存节点失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑代理节点" : "新增代理节点"}</DialogTitle>
          <DialogDescription>
            节点定义用户订阅中展示的连接端点、倍率及可选中转入口。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="node-name">节点名称</FieldLabel>
                <Input
                  id="node-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如: HK-BGP-01"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="node-inbound">绑定入站</FieldLabel>
                <Select
                  items={inboundItems}
                  value={inboundId}
                  onValueChange={(v) => handleInboundChange(v ?? "")}
                >
                  <SelectTrigger id="node-inbound" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false}>
                    <SelectGroup>
                      {inboundItems.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </Field>
            </div>

            {isHY2 && (
              <Field>
                <FieldLabel htmlFor="node-outbound">出口</FieldLabel>
                <Select
                  items={outboundItems}
                  value={outboundTag}
                  onValueChange={(value) => setOutboundTag(value ?? "")}
                >
                  <SelectTrigger id="node-outbound" className="w-full">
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
                <FieldDescription>同一 HY2 入站下的节点必须全部选择出口，或全部留空。</FieldDescription>
              </Field>
            )}

            <Field>
              <FieldLabel htmlFor="node-entry-machine">中转入口边缘节点 (可选)</FieldLabel>
              <Select
                items={entryMachineItems}
                value={entryMachineId}
                onValueChange={(v) => setEntryMachineId(v ?? "")}
              >
                <SelectTrigger id="node-entry-machine" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {entryMachineItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <FieldDescription>
                针对无公网 IP 出口节点可选择公网边缘节点作为中转入口。
              </FieldDescription>
            </Field>

            <div className="grid gap-4 sm:grid-cols-3">
              <Field className="sm:col-span-2">
                <FieldLabel htmlFor="node-addr">订阅连接地址</FieldLabel>
                <Input
                  id="node-addr"
                  value={serverAddr}
                  onChange={(e) => setServerAddr(e.target.value)}
                  placeholder="example.com 或公网 IP"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="node-port">连接端口</FieldLabel>
                <Input
                  id="node-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={serverPort}
                  onChange={(e) => setServerPort(e.target.value)}
                  required
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="node-sni">SNI (可选)</FieldLabel>
                <Input
                  id="node-sni"
                  value={sni}
                  onChange={(e) => setSni(e.target.value)}
                  placeholder="覆盖默认 SNI"
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="node-host">Host Header (可选)</FieldLabel>
                <Input
                  id="node-host"
                  value={hostHeader}
                  onChange={(e) => setHostHeader(e.target.value)}
                  placeholder="WS/HTTP Host"
                />
              </Field>
            </div>

            <div className="grid gap-4 sm:grid-cols-3">
              <Field>
                <FieldLabel htmlFor="node-rate">计费倍率 (Rate)</FieldLabel>
                <Input
                  id="node-rate"
                  type="number"
                  step="0.1"
                  min="0.1"
                  value={rate}
                  onChange={(e) => setRate(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="node-sort">排序权重</FieldLabel>
                <Input
                  id="node-sort"
                  type="number"
                  value={sortOrder}
                  onChange={(e) => setSortOrder(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="node-tags">标签 (逗号分隔)</FieldLabel>
                <Input
                  id="node-tags"
                  value={tagsRaw}
                  onChange={(e) => setTagsRaw(e.target.value)}
                  placeholder="BGP, 流媒体"
                />
              </Field>
            </div>

            <Field>
              <FieldLabel htmlFor="node-extra-params">extra_params_json</FieldLabel>
              <Textarea
                id="node-extra-params"
                className="font-mono text-xs"
                rows={3}
                value={extraParamsJson}
                onChange={(e) => setExtraParamsJson(e.target.value)}
                placeholder='{"insecure":true,"alpn":["h3"]}'
              />
            </Field>

            <div className="grid gap-4 sm:grid-cols-2">
              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="node-tls">订阅启用 TLS</FieldLabel>
                </FieldContent>
                <Switch
                  id="node-tls"
                  checked={tlsEnabled}
                  onCheckedChange={(c) => setTlsEnabled(Boolean(c))}
                />
              </Field>
              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="node-visible">订阅可见</FieldLabel>
                </FieldContent>
                <Switch
                  id="node-visible"
                  checked={visible}
                  onCheckedChange={(c) => setVisible(Boolean(c))}
                />
              </Field>
            </div>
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
              {isEdit ? "保存节点" : "创建节点"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
