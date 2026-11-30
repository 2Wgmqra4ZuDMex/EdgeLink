import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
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
  FieldTitle,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import type {
  CreateMachineResponse,
  DNSMode,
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
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (machine) {
      setName(machine.name);
      setRegion(machine.region);
      setPublicIP(machine.public_ip);
      setNetworkMode(machine.network_mode);
      setEdge443Mode(machine.edge_443_mode);
      setDnsMode(machine.dns_mode);
      setOpsSSHEnabled(machine.ops_ssh_enabled);
    } else {
      setName("");
      setRegion("");
      setPublicIP("");
      setNetworkMode("public");
      setEdge443Mode("nginx_stream_sni");
      setDnsMode("system");
      setOpsSSHEnabled(false);
    }
  }, [open, machine]);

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
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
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
  );
}
