import { useEffect, useMemo, useState, type FormEvent } from "react";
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
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldTitle,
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
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api-client";
import type {
  AccessCredentialView,
  CertificateView,
  DeployerType,
  Machine,
} from "@/types/api";

interface DeploymentDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultCertificateId?: string;
  certificates: CertificateView[];
  machines: Machine[];
  credentials: AccessCredentialView[];
  onSaved: () => void;
}

export function DeploymentDialog({
  open,
  onOpenChange,
  defaultCertificateId,
  certificates,
  machines,
  credentials,
  onSaved,
}: DeploymentDialogProps) {
  const [certId, setCertId] = useState("");
  const [deployerType, setDeployerType] = useState<DeployerType>("edge_machine");
  const [machineId, setMachineId] = useState("");
  const [certPath, setCertPath] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [accessId, setAccessId] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const certItems = useMemo(
    () => [
      { label: "请选择证书", value: "" },
      ...certificates.map((c) => ({
        label: c.domains.join(", ") || c.id,
        value: c.id,
      })),
    ],
    [certificates],
  );

  const machineItems = useMemo(
    () => [
      { label: "请选择目标边缘服务器", value: "" },
      ...machines.map((m) => ({
        label: `${m.name}${m.region ? ` (${m.region})` : ""}`,
        value: m.id,
      })),
    ],
    [machines],
  );

  const webhookCredItems = useMemo(
    () => [
      { label: "不使用外部凭证 (下方填 URL)", value: "" },
      ...credentials
        .filter((c) => c.provider_type === "webhook")
        .map((c) => ({ label: c.name, value: c.id })),
    ],
    [credentials],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    setCertId(defaultCertificateId || certificates[0]?.id || "");
    setDeployerType("edge_machine");
    setMachineId(machines[0]?.id ?? "");
    setCertPath("");
    setKeyPath("");
    setWebhookUrl("");
    setAccessId("");
  }, [open, defaultCertificateId, certificates, machines]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!certId) {
      toast.error("请选择需要分发的证书");
      return;
    }

    let configJSON = "{}";
    if (deployerType === "webhook" && webhookUrl.trim()) {
      configJSON = JSON.stringify({ url: webhookUrl.trim() });
    }

    setSubmitting(true);
    try {
      await api.certificates.createDeployment(certId, {
        deployer_type: deployerType,
        target_machine_id: deployerType === "edge_machine" ? machineId || null : null,
        target_path_cert: certPath.trim() || undefined,
        target_path_key: keyPath.trim() || undefined,
        access_id: deployerType === "webhook" && accessId ? accessId : null,
        config_json: configJSON,
      });
      toast.success("分发目标已添加");
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "添加分发目标失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>新增证书分发目标</DialogTitle>
          <DialogDescription>
            除「协议与线路」中自动绑定推送外，可额外配置任意边缘路径、Webhook 回调或本地磁盘输出。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="dep-cert">选择证书</FieldLabel>
              <Select items={certItems} value={certId} onValueChange={(v) => setCertId(v ?? "")}>
                <SelectTrigger id="dep-cert" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {certItems.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            <Field>
              <FieldTitle id="dep-type-label">分发器类型</FieldTitle>
              <ToggleGroup
                aria-labelledby="dep-type-label"
                variant="outline"
                spacing={2}
                value={[deployerType]}
                onValueChange={(vals) => {
                  if (vals[0]) {
                    setDeployerType(vals[0] as DeployerType);
                  }
                }}
              >
                <ToggleGroupItem value="edge_machine">边缘服务器路径</ToggleGroupItem>
                <ToggleGroupItem value="webhook">HTTP Webhook</ToggleGroupItem>
                <ToggleGroupItem value="local_file">中心机本地路径</ToggleGroupItem>
              </ToggleGroup>
            </Field>

            {deployerType === "edge_machine" ? (
              <Field>
                <FieldLabel htmlFor="dep-machine">目标边缘服务器</FieldLabel>
                <Select
                  items={machineItems}
                  value={machineId}
                  onValueChange={(v) => setMachineId(v ?? "")}
                >
                  <SelectTrigger id="dep-machine" className="w-full">
                    <SelectValue />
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
            ) : null}

            {deployerType === "webhook" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="dep-wh-cred">关联 Webhook 凭证 (可选)</FieldLabel>
                  <Select
                    items={webhookCredItems}
                    value={accessId}
                    onValueChange={(v) => setAccessId(v ?? "")}
                  >
                    <SelectTrigger id="dep-wh-cred" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {webhookCredItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="dep-wh-url">推送目标 URL</FieldLabel>
                  <Input
                    id="dep-wh-url"
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder="https://cdn.example.com/deploy-cert（若已选凭证可留空）"
                  />
                </Field>
              </>
            ) : null}

            {deployerType !== "webhook" ? (
              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="dep-cert-path">
                    证书文件路径 {deployerType === "edge_machine" ? "(可选)" : ""}
                  </FieldLabel>
                  <Input
                    id="dep-cert-path"
                    value={certPath}
                    onChange={(e) => setCertPath(e.target.value)}
                    placeholder="/etc/edgelink/certs/.../fullchain.pem"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="dep-key-path">
                    私钥文件路径 {deployerType === "edge_machine" ? "(可选)" : ""}
                  </FieldLabel>
                  <Input
                    id="dep-key-path"
                    value={keyPath}
                    onChange={(e) => setKeyPath(e.target.value)}
                    placeholder="/etc/edgelink/certs/.../privkey.pem"
                  />
                  {deployerType === "edge_machine" ? (
                    <FieldDescription>留空则使用默认托管目录。</FieldDescription>
                  ) : null}
                </Field>
              </div>
            ) : null}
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
              添加目标
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
