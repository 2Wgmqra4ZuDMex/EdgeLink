import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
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
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api, ApiError } from "@/lib/api-client";
import type { AccessCredentialView, ACMEProviderType, CertificateView } from "@/types/api";

interface CertificateFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  certificate: CertificateView | null;
  credentials: AccessCredentialView[];
  prefill?: {domain:string; access:string; zone:string};
  onSaved: (failedId?:string) => void;
}

const ACME_CA_ITEMS = [
  { label: "Let's Encrypt (生产)", value: "letsencrypt" },
  { label: "Let's Encrypt Staging (测试)", value: "letsencrypt_staging" },
  { label: "ZeroSSL", value: "zerossl" },
];

export function CertificateFormDialog({
  open,
  onOpenChange,
  certificate,
  credentials,
  prefill,
  onSaved,
}: CertificateFormDialogProps) {
  const isEdit = certificate !== null;
  const [mode, setMode] = useState<"acme" | "self_signed" | "manual">("acme");
  const [domainsRaw, setDomainsRaw] = useState("");
  const [acmeProvider, setAcmeProvider] = useState<ACMEProviderType>("letsencrypt");
  const [accessId, setAccessId] = useState("");
  const [autoRenew, setAutoRenew] = useState(true);
  const [issueNow, setIssueNow] = useState(true);
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const submittingRef=useRef(false);

  const credentialItems = useMemo(
    () => [
      { label: "暂不绑定 DNS 凭证 (仅保存待签发)", value: "" },
      ...credentials.map((c) => ({
        label: `${c.name} (${c.provider_type})`,
        value: c.id,
      })),
    ],
    [credentials],
  );

  useEffect(() => {
    if (!open) {
      return;
    }
    if (certificate) {
      const p = certificate.acme_provider;
      if (p === "manual") {
        setMode("manual");
      } else if (p === "self_signed") {
        setMode("self_signed");
      } else {
        setMode("acme");
        setAcmeProvider((p as ACMEProviderType) || "letsencrypt");
      }
      setDomainsRaw(certificate.domains.join(", "));
      setAccessId(certificate.access_id ?? "");
      setAutoRenew(certificate.auto_renew);
      setIssueNow(false);
      setCertPem("");
      setKeyPem("");
    } else {
      setMode("acme");
      setDomainsRaw(prefill?.domain ?? "");
      setAcmeProvider("letsencrypt");
      setAccessId(prefill?.access ?? credentials[0]?.id ?? "");
      setAutoRenew(true);
      setIssueNow(true);
      setCertPem("");
      setKeyPem("");
    }
  }, [open, certificate, credentials, prefill]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if(submittingRef.current)return;
    const domains = domainsRaw
      .split(/[\s,\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    if (mode !== "manual" && domains.length === 0) {
      toast.error("请输入至少一个域名（支持通配符如 *.example.com）");
      return;
    }
    if (mode === "manual" && !isEdit && (!certPem.trim() || !keyPem.trim())) {
      toast.error("手动上传必须同时提供 Cert PEM 与 Private Key PEM");
      return;
    }
    if (mode === "acme" && issueNow && !isEdit && !accessId) {
      toast.error("勾选立即签发时必须选择 DNS 凭证");
      return;
    }

    const effectiveProvider: ACMEProviderType =
      mode === "manual" ? "manual" : mode === "self_signed" ? "self_signed" : acmeProvider;

    submittingRef.current=true;
    setSubmitting(true);
    try {
      const payload = {
        domains: domains.length > 0 ? domains : undefined,
        acme_provider: effectiveProvider,
        access_id: mode === "acme" ? (prefill?.access ?? accessId) || null : null,
        cloudflare_zone_id: mode === "acme" ? prefill?.zone : undefined,
        auto_renew: mode === "manual" ? false : autoRenew,
        cert_pem: certPem.trim() || undefined,
        key_pem: keyPem.trim() || undefined,
        issue_now: !isEdit && (mode === "self_signed" || (mode === "acme" && issueNow)),
      };
      if (certificate) {
        await api.certificates.update(certificate.id, payload);
        toast.success("证书配置已更新");
      } else {
        const created = await api.certificates.create(payload);
        toast.success(
          created.status === "valid"
            ? `证书签发成功 (${created.domains.join(", ")})`
            : `证书记录已创建 (${created.domains.join(", ")})`,
        );
      }
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "保存证书失败");
      if(!certificate && err instanceof ApiError && err.certificateId){
        onOpenChange(false);
        onSaved(err.certificateId);
      }
    } finally {
      submittingRef.current=false;
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={v=>{if(!submittingRef.current)onOpenChange(v)}}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{isEdit ? "编辑 SSL 证书" : "申请 / 导入 SSL 证书"}</DialogTitle>
          <DialogDescription>
            支持多域名独立证书或单证书多 SAN；签发后在「入站」绑定即可自动下发至边缘服务器。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldTitle id="cert-mode-label">签发 / 来源方式</FieldTitle>
              <ToggleGroup
                aria-labelledby="cert-mode-label"
                className="max-w-full flex-wrap"
                variant="outline"
                spacing={2}
                value={[mode]}
                onValueChange={(vals) => {
                  if (vals[0]) {
                    setMode(vals[0] as "acme" | "self_signed" | "manual");
                  }
                }}
              >
                <ToggleGroupItem value="acme">ACME DNS-01 自动签发</ToggleGroupItem>
                <ToggleGroupItem value="self_signed">内部自签测试证书</ToggleGroupItem>
                <ToggleGroupItem value="manual">手动上传 PEM</ToggleGroupItem>
              </ToggleGroup>
            </Field>

            <Field>
              <FieldLabel htmlFor="cert-domains">
                域名列表 (SAN){mode === "manual" ? " — 留空则自动从 PEM 解析" : ""}
              </FieldLabel>
              <Input
                id="cert-domains"
                value={domainsRaw}
                onChange={(e) => setDomainsRaw(e.target.value)}
                placeholder="例如: *.example.com, example.com"
                required={mode !== "manual"}
              />
              <FieldDescription>多个域名可用逗号或空格分隔。</FieldDescription>
            </Field>

            {mode === "acme" ? (
              <div className="grid gap-4 sm:grid-cols-2">
                <Field>
                  <FieldLabel htmlFor="cert-ca">ACME 机构</FieldLabel>
                  <Select
                    items={ACME_CA_ITEMS}
                    value={acmeProvider}
                    onValueChange={(v) => setAcmeProvider((v as ACMEProviderType) || "letsencrypt")}
                  >
                    <SelectTrigger id="cert-ca" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {ACME_CA_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </Field>

                <Field>
                  <FieldLabel htmlFor="cert-cred">DNS-01 凭证</FieldLabel>
                  <Select
                    items={credentialItems}
                    disabled={!!prefill}
                    value={accessId}
                    onValueChange={(v) => setAccessId(v ?? "")}
                  >
                    <SelectTrigger id="cert-cred" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent alignItemWithTrigger={false}>
                      <SelectGroup>
                        {credentialItems.map((item) => (
                          <SelectItem key={item.value} value={item.value}>
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                  {prefill && <FieldDescription className="[overflow-wrap:anywhere]">已锁定所选授权与 Zone {prefill.zone}。跨账号同名或无法确认时，请使用固定 Zone 授权。</FieldDescription>}
                </Field>
              </div>
            ) : null}

            {mode === "manual" ? (
              <>
                <Field>
                  <FieldLabel htmlFor="cert-pem">证书链 PEM (fullchain.pem)</FieldLabel>
                  <Textarea
                    id="cert-pem"
                    className="font-mono text-xs"
                    rows={4}
                    value={certPem}
                    onChange={(e) => setCertPem(e.target.value)}
                    placeholder="-----BEGIN CERTIFICATE-----"
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="key-pem">私钥 PEM (privkey.pem)</FieldLabel>
                  <Textarea
                    id="key-pem"
                    className="font-mono text-xs"
                    rows={4}
                    value={keyPem}
                    onChange={(e) => setKeyPem(e.target.value)}
                    placeholder="-----BEGIN EC PRIVATE KEY-----"
                  />
                </Field>
              </>
            ) : (
              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="cert-auto-renew">自动续签并分发给已绑定使用方</FieldLabel>
                  <FieldDescription>
                    中心节点每 12 小时检查一次；未签发或有效期剩余不超过 30 天时尝试签发或续签。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="cert-auto-renew"
                  checked={autoRenew}
                  onCheckedChange={(c) => setAutoRenew(Boolean(c))}
                />
              </Field>
            )}

            {!isEdit && mode === "acme" ? (
              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="cert-issue-now">创建后立即发起 ACME 签发</FieldLabel>
                  <FieldDescription>若当前尚未准备好 DNS 凭证，可取消勾选先建档。</FieldDescription>
                </FieldContent>
                <Switch
                  id="cert-issue-now"
                  checked={issueNow}
                  onCheckedChange={(c) => setIssueNow(Boolean(c))}
                />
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
              {isEdit ? "保存修改" : mode === "manual" ? "导入证书" : "提交"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
