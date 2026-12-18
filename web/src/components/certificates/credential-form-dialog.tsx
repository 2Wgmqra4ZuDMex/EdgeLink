import { useEffect, useState, type FormEvent } from "react";
import { InfoIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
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
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api-client";
import { validateCredentialDraft } from "@/lib/phase3-helpers";
import type { AccessCredentialView, DNSProviderType } from "@/types/api";

interface CredentialFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  credential: AccessCredentialView | null;
  onSaved: () => void;
}

const PROVIDER_ITEMS: { label: string; value: DNSProviderType }[] = [
  { label: "Cloudflare DNS (API Token)", value: "cloudflare" },
  { label: "阿里云 DNS (Aliyun)", value: "alidns" },
  { label: "腾讯云 DNSPod (TC3)", value: "dnspod" },
  { label: "通用 HTTP Webhook", value: "webhook" },
  { label: "通用 SSH 主机 (证书部署)", value: "ssh" },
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
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshUsername, setSshUsername] = useState("");
  const [sshPrivateKey, setSshPrivateKey] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPassphrase, setSshPassphrase] = useState("");
  const [sshHostKeyFingerprint, setSshHostKeyFingerprint] = useState("");
  const [acmeEmail, setAcmeEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      setCfToken("");
      setCfZoneId("");
      return;
    }
    if (credential) {
      setName(credential.name);
      setProviderType(credential.provider_type === "cf" ? "cloudflare" : (credential.provider_type as DNSProviderType) || "cloudflare");
      setSshPort("");
    } else {
      setName("");
      setProviderType("cloudflare");
      setSshPort("22");
    }
    setCfToken("");
    setCfZoneId("");
    setAliKeyId("");
    setAliKeySecret("");
    setTcSecretId("");
    setTcSecretKey("");
    setWebhookUrl("");
    setBearerToken("");
    setSshHost("");
    setSshUsername("");
    setSshPrivateKey("");
    setSshPassword("");
    setSshPassphrase("");
    setSshHostKeyFingerprint("");
    setAcmeEmail("");
  }, [open, credential]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();

    const secretFields: Record<string, string> = {};
    if (providerType === "cloudflare") {
      secretFields.api_token = cfToken;
      secretFields.zone_id = cfZoneId;
    } else if (providerType === "alidns") {
      secretFields.access_key_id = aliKeyId;
      secretFields.access_key_secret = aliKeySecret;
    } else if (providerType === "dnspod") {
      secretFields.secret_id = tcSecretId;
      secretFields.secret_key = tcSecretKey;
    } else if (providerType === "webhook") {
      secretFields.webhook_url = webhookUrl;
      secretFields.bearer_token = bearerToken;
    } else if (providerType === "ssh") {
      secretFields.host = sshHost;
      secretFields.port = sshPort;
      secretFields.username = sshUsername;
      secretFields.private_key = sshPrivateKey;
      secretFields.password = sshPassword;
      secretFields.passphrase = sshPassphrase;
      secretFields.host_key_fingerprint = sshHostKeyFingerprint;
    }

    const validated = validateCredentialDraft({
      isEdit,
      name,
      provider_type: providerType,
      secretFields,
      acme_email: acmeEmail,
    });
    if (validated.error) {
      toast.error(validated.error);
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        name: name.trim(),
        provider_type: providerType,
        secret: validated.secret,
      };
      if (credential) {
        await api.credentials.update(credential.id, payload);
        toast.success(`凭证 ${payload.name} 已更新`);
      } else {
        await api.credentials.create(payload);
        toast.success(`凭证 ${payload.name} 已创建`);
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
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑访问与分发凭证" : "新增访问与分发凭证"}</DialogTitle>
          <DialogDescription>
            所有密钥经中心节点 AES-256-GCM 加密落库，绝不暴露给任何无关边缘服务器或接口响应。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          {isEdit && credential ? (
            <Alert>
              <InfoIcon />
              <AlertDescription className="flex flex-col gap-2">
                <span>
                    {providerType === "cloudflare" ? "留空的字段保留原值。轮换 Token 只需填写新 Token；若要替换或取消固定 Zone，请新建授权。" : "密钥已脱敏保存。全部留空保存将保留原密钥不变；若修改任意密钥字段，请完整填写该类型的必填密钥字段。"}
                </span>
                {credential.secret_keys.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="text-xs text-muted-foreground">已保存字段：</span>
                    {credential.secret_keys.map((keyName) => (
                      <Badge key={keyName} variant="secondary" className="font-mono text-xs">
                        {keyName}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </AlertDescription>
            </Alert>
          ) : null}

          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="cred-name">凭证名称</FieldLabel>
              <Input
                id="cred-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如: Cloudflare 主账号 / 阿里云 / 远程 Nginx SSH"
                required
              />
            </Field>

            <Field>
              <FieldLabel htmlFor="cred-provider">服务商类型</FieldLabel>
              <Select
                items={PROVIDER_ITEMS}
                disabled={isEdit && providerType === "cloudflare"}
                value={providerType}
                onValueChange={(v) => {
                  const next = (v as DNSProviderType) || "cloudflare";
                  setProviderType(next);
                  if (!isEdit && next === "ssh" && !sshPort.trim()) {
                    setSshPort("22");
                  }
                }}
              >
                <SelectTrigger id="cred-provider" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  <SelectGroup>
                    {PROVIDER_ITEMS.map((item) => (
                      <SelectItem key={item.value} value={item.value} disabled={isEdit && providerType !== "cloudflare" && item.value === "cloudflare"}>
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
                    autoComplete="new-password"
                    placeholder={isEdit ? "留空保留原 Token" : "Cloudflare API Token"}
                  />
                  <FieldDescription>域名需要 Zone Read；查看解析需要 DNS Read 或 Write；修改解析和 DNS-01 签发需要 DNS Write。能查看不代表能写入。</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="cf-zone">Zone ID (可选)</FieldLabel>
                  <Input
                    id="cf-zone"
                    value={cfZoneId}
                    onChange={(e) => setCfZoneId(e.target.value)}
                    placeholder={isEdit ? "留空保留原范围" : "留空列出令牌可访问的域名"}
                  />
                  <FieldDescription>填写后，DNS 管理和向导仅访问指定 Zone。建议在 Cloudflare 同时限制令牌的域名范围。</FieldDescription>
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

            {providerType === "ssh" ? (
              <>
                <div className="grid gap-4 sm:grid-cols-3">
                  <Field className="sm:col-span-2">
                    <FieldLabel htmlFor="ssh-host">主机地址 (Host)</FieldLabel>
                    <Input
                      id="ssh-host"
                      value={sshHost}
                      onChange={(e) => setSshHost(e.target.value)}
                      placeholder={isEdit ? "留空保持原配置不变" : "198.51.100.10 或 host.example.com"}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="ssh-port">端口 (可选)</FieldLabel>
                    <Input
                      id="ssh-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={sshPort}
                      onChange={(e) => setSshPort(e.target.value)}
                      placeholder="22"
                    />
                  </Field>
                </div>

                <Field>
                  <FieldLabel htmlFor="ssh-username">用户名 (Username)</FieldLabel>
                  <Input
                    id="ssh-username"
                    value={sshUsername}
                    onChange={(e) => setSshUsername(e.target.value)}
                    placeholder={isEdit ? "留空保持原配置不变" : "root 或 deploy"}
                  />
                </Field>

                <Field>
                  <FieldLabel htmlFor="ssh-private-key">SSH 私钥 (与密码二选一)</FieldLabel>
                  <Textarea
                    id="ssh-private-key"
                    rows={4}
                    className="font-mono text-xs"
                    value={sshPrivateKey}
                    onChange={(e) => setSshPrivateKey(e.target.value)}
                    placeholder={
                      isEdit
                        ? "留空保持原私钥不变"
                        : "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
                    }
                  />
                </Field>

                <div className="grid gap-4 sm:grid-cols-2">
                  <Field>
                    <FieldLabel htmlFor="ssh-password">SSH 密码 (可选)</FieldLabel>
                    <Input
                      id="ssh-password"
                      type="password"
                      value={sshPassword}
                      onChange={(e) => setSshPassword(e.target.value)}
                      placeholder={isEdit ? "留空保持不变" : "若无私钥可填密码"}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="ssh-passphrase">私钥口令 (可选)</FieldLabel>
                    <Input
                      id="ssh-passphrase"
                      type="password"
                      value={sshPassphrase}
                      onChange={(e) => setSshPassphrase(e.target.value)}
                      placeholder="仅加密私钥需要"
                    />
                  </Field>
                </div>

                <Field>
                  <FieldLabel htmlFor="ssh-fp">主机公钥指纹 SHA256 (可选)</FieldLabel>
                  <Input
                    id="ssh-fp"
                    className="font-mono text-xs"
                    value={sshHostKeyFingerprint}
                    onChange={(e) => setSshHostKeyFingerprint(e.target.value)}
                    placeholder="SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                  />
                  <FieldDescription>
                    用于严格主机公钥固定校验；也可在具体证书分发目标中按主机覆盖配置。
                  </FieldDescription>
                </Field>
              </>
            ) : null}

            {providerType !== "ssh" ? (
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
              {isEdit ? "保存修改" : "保存凭证"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
