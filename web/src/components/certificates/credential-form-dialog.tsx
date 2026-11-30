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
import { api } from "@/lib/api-client";
import type { AccessCredentialView, DNSProviderType } from "@/types/api";

interface CredentialFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  credential: AccessCredentialView | null;
  onSaved: () => void;
}

const PROVIDER_ITEMS = [
  { label: "Cloudflare DNS (API Token)", value: "cloudflare" },
  { label: "阿里云 DNS (Aliyun)", value: "alidns" },
  { label: "腾讯云 DNSPod (TC3)", value: "dnspod" },
  { label: "通用 HTTP Webhook", value: "webhook" },
];

export function CredentialFormDialog({
  open,
  onOpenChange,
  credential,
  onSaved,
}: CredentialFormDialogProps) {
  const isEdit = credential !== null;
  const [name, setName] = useState("");
  const [providerType, setProviderType] = useState<DNSProviderType>("cloudflare");

  const [cfToken, setCfToken] = useState("");
  const [cfZoneId, setCfZoneId] = useState("");
  const [aliKeyId, setAliKeyId] = useState("");
  const [aliKeySecret, setAliKeySecret] = useState("");
  const [tcSecretId, setTcSecretId] = useState("");
  const [tcSecretKey, setTcSecretKey] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [bearerToken, setBearerToken] = useState("");
  const [acmeEmail, setAcmeEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (credential) {
      setName(credential.name);
      setProviderType((credential.provider_type as DNSProviderType) || "cloudflare");
    } else {
      setName("");
      setProviderType("cloudflare");
    }
    setCfToken("");
    setCfZoneId("");
    setAliKeyId("");
    setAliKeySecret("");
    setTcSecretId("");
    setTcSecretKey("");
    setWebhookUrl("");
    setBearerToken("");
    setAcmeEmail("");
  }, [open, credential]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.error("请输入凭证名称");
      return;
    }

    const secret: Record<string, string> = {};
    if (providerType === "cloudflare") {
      if (cfToken.trim()) {
        secret.api_token = cfToken.trim();
      }
      if (cfZoneId.trim()) {
        secret.zone_id = cfZoneId.trim();
      }
    } else if (providerType === "alidns") {
      if (aliKeyId.trim()) {
        secret.access_key_id = aliKeyId.trim();
      }
      if (aliKeySecret.trim()) {
        secret.access_key_secret = aliKeySecret.trim();
      }
    } else if (providerType === "dnspod") {
      if (tcSecretId.trim()) {
        secret.secret_id = tcSecretId.trim();
      }
      if (tcSecretKey.trim()) {
        secret.secret_key = tcSecretKey.trim();
      }
    } else if (providerType === "webhook") {
      if (webhookUrl.trim()) {
        secret.webhook_url = webhookUrl.trim();
      }
      if (bearerToken.trim()) {
        secret.bearer_token = bearerToken.trim();
      }
    }
    if (acmeEmail.trim()) {
      secret.email = acmeEmail.trim();
    }

    if (!isEdit && Object.keys(secret).length === 0) {
      toast.error("请填写凭证密钥字段");
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: name.trim(),
        provider_type: providerType,
        secret: Object.keys(secret).length > 0 ? secret : undefined,
      };
      if (credential) {
        await api.credentials.update(credential.id, payload);
        toast.success(`DNS 凭证 ${payload.name} 已更新`);
      } else {
        await api.credentials.create(payload);
        toast.success(`DNS 凭证 ${payload.name} 已创建`);
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存凭证失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑 DNS / 分发凭证" : "新增 DNS / 分发凭证"}</DialogTitle>
          <DialogDescription>
            所有密钥经中心节点 AES-256-GCM 加密落库，绝不暴露给任何边缘服务器或接口响应。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="cred-name">凭证名称</FieldLabel>
              <Input
                id="cred-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如: Cloudflare 主账号 / 阿里云 DNS"
                required
              />
            </Field>

            <Field>
              <FieldLabel htmlFor="cred-provider">服务商类型</FieldLabel>
              <Select
                items={PROVIDER_ITEMS}
                value={providerType}
                onValueChange={(v) => setProviderType((v as DNSProviderType) || "cloudflare")}
              >
                <SelectTrigger id="cred-provider" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {PROVIDER_ITEMS.map((item) => (
                      <SelectItem key={item.value} value={item.value}>
                        {item.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            {providerType === "cloudflare" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="cf-token">
                    API Token {isEdit ? "(留空保持原密钥不变)" : ""}
                  </FieldLabel>
                  <Input
                    id="cf-token"
                    type="password"
                    value={cfToken}
                    onChange={(e) => setCfToken(e.target.value)}
                    placeholder="需要 Zone:DNS:Edit 权限"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="cf-zone">Zone ID (可选)</FieldLabel>
                  <Input
                    id="cf-zone"
                    value={cfZoneId}
                    onChange={(e) => setCfZoneId(e.target.value)}
                    placeholder="留空则按域名自动反查 Zone ID"
                  />
                </Field>
              </>
            ) : null}

            {providerType === "alidns" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="ali-id">AccessKey ID</FieldLabel>
                  <Input
                    id="ali-id"
                    value={aliKeyId}
                    onChange={(e) => setAliKeyId(e.target.value)}
                    placeholder={isEdit ? "留空保持原配置不变" : "LTAI..."}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="ali-secret">AccessKey Secret</FieldLabel>
                  <Input
                    id="ali-secret"
                    type="password"
                    value={aliKeySecret}
                    onChange={(e) => setAliKeySecret(e.target.value)}
                    placeholder={isEdit ? "留空保持原密钥不变" : ""}
                  />
                </Field>
              </>
            ) : null}

            {providerType === "dnspod" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="tc-id">腾讯云 SecretId</FieldLabel>
                  <Input
                    id="tc-id"
                    value={tcSecretId}
                    onChange={(e) => setTcSecretId(e.target.value)}
                    placeholder={isEdit ? "留空保持原配置不变" : "AKID..."}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="tc-key">腾讯云 SecretKey</FieldLabel>
                  <Input
                    id="tc-key"
                    type="password"
                    value={tcSecretKey}
                    onChange={(e) => setTcSecretKey(e.target.value)}
                    placeholder={isEdit ? "留空保持原密钥不变" : ""}
                  />
                </Field>
              </>
            ) : null}

            {providerType === "webhook" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="wh-url">Webhook URL</FieldLabel>
                  <Input
                    id="wh-url"
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder="https://dns-hook.example.com/challenge"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="wh-token">Bearer Token (可选)</FieldLabel>
                  <Input
                    id="wh-token"
                    type="password"
                    value={bearerToken}
                    onChange={(e) => setBearerToken(e.target.value)}
                  />
                </Field>
              </>
            ) : null}

            <Field>
              <FieldLabel htmlFor="acme-email">ACME 联系邮箱 (可选)</FieldLabel>
              <Input
                id="acme-email"
                type="email"
                value={acmeEmail}
                onChange={(e) => setAcmeEmail(e.target.value)}
                placeholder="admin@example.com（留空使用默认邮箱）"
              />
              <FieldDescription>
                用于 Let's Encrypt / ZeroSSL 账户注册及续期告警通知。
              </FieldDescription>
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
              {isEdit ? "保存修改" : "保存凭证"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
