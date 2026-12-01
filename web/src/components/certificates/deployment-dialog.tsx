import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  ChevronDownIcon,
  CodeIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api-client";
import {
  BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
  createDefaultDeploymentFormState,
  createDeploymentHeaderRow,
  DEPLOY_CATEGORY_LABELS,
  filterCredentialsForDeployProvider,
  getCredentialProviderLabel,
  getDeployProviderInfo,
  hydrateDeploymentFormState,
  serializeDeploymentGraphicalConfig,
  validateAndBuildDeploymentPayload,
  type DeploymentFormState,
} from "@/lib/phase3-helpers";
import type {
  AccessCredentialView,
  CertDeployment,
  CertificateView,
  DeployProviderField,
  DeployProviderInfo,
  Machine,
} from "@/types/api";

interface DeploymentDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultCertificateId?: string;
  sourceDeployment?: CertDeployment | null;
  providers?: DeployProviderInfo[];
  certificates: CertificateView[];
  machines: Machine[];
  credentials: AccessCredentialView[];
  onSaved: () => void;
}

const CATEGORY_ORDER = ["cluster", "cloud", "host", "webhook"];

export function DeploymentDialog({
  open,
  onOpenChange,
  defaultCertificateId,
  sourceDeployment,
  providers,
  certificates,
  machines,
  credentials,
  onSaved,
}: DeploymentDialogProps) {
  const effectiveProviders = useMemo(
    () => (providers && providers.length > 0 ? providers : BUILTIN_DEPLOY_PROVIDERS_FALLBACK),
    [providers],
  );

  const [formState, setFormState] = useState<DeploymentFormState>(() =>
    createDefaultDeploymentFormState(effectiveProviders[0]),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (sourceDeployment) {
      const hydrated = hydrateDeploymentFormState(sourceDeployment, effectiveProviders);
      setFormState(hydrated);
      setAdvancedOpen(hydrated.use_raw_config || hydrated.has_extra_keys);
      return;
    }
    const initialProvider = effectiveProviders[0];
    setFormState(
      createDefaultDeploymentFormState(initialProvider, {
        certificate_id: defaultCertificateId || certificates[0]?.id || "",
        machines,
        credentials,
      }),
    );
    setAdvancedOpen(false);
  }, [open, sourceDeployment, effectiveProviders, defaultCertificateId, certificates, machines, credentials]);

  const activeProvider = useMemo(
    () =>
      getDeployProviderInfo(effectiveProviders, formState.deployer_type) ??
      effectiveProviders[0],
    [effectiveProviders, formState.deployer_type],
  );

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

  const providerItems = useMemo(
    () => effectiveProviders.map((p) => ({ label: p.label, value: p.id })),
    [effectiveProviders],
  );

  const groupedProviders = useMemo(() => {
    const groups = new Map<string, DeployProviderInfo[]>();
    for (const p of effectiveProviders) {
      const cat = p.category || "other";
      const list = groups.get(cat) ?? [];
      list.push(p);
      groups.set(cat, list);
    }
    const orderedKeys = [
      ...CATEGORY_ORDER.filter((k) => groups.has(k)),
      ...Array.from(groups.keys()).filter((k) => !CATEGORY_ORDER.includes(k)),
    ];
    return orderedKeys.map((category) => ({
      category,
      label: DEPLOY_CATEGORY_LABELS[category] ?? category,
      items: groups.get(category) ?? [],
    }));
  }, [effectiveProviders]);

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

  const matchingCredentials = useMemo(
    () => filterCredentialsForDeployProvider(activeProvider, credentials),
    [activeProvider, credentials],
  );

  const credentialItems = useMemo(() => {
    if (!activeProvider.credential_provider_type) {
      return [];
    }
    if (!activeProvider.requires_credential) {
      return [
        { label: "不使用外部凭证 (使用下方配置)", value: "" },
        ...matchingCredentials.map((c) => ({ label: c.name, value: c.id })),
      ];
    }
    if (matchingCredentials.length === 0) {
      return [{ label: "暂无可用凭证", value: "" }];
    }
    return matchingCredentials.map((c) => ({ label: c.name, value: c.id }));
  }, [activeProvider, matchingCredentials]);

  const selectedCredential = useMemo(
    () => matchingCredentials.find((c) => c.id === formState.access_id) ?? null,
    [matchingCredentials, formState.access_id],
  );

  const handleProviderChange = (nextId: string | null) => {
    if (!nextId) {
      return;
    }
    const nextProvider = getDeployProviderInfo(effectiveProviders, nextId);
    if (!nextProvider) {
      return;
    }
    setFormState(
      createDefaultDeploymentFormState(nextProvider, {
        certificate_id: formState.certificate_id,
        machines,
        credentials,
      }),
    );
    setAdvancedOpen(false);
  };

  const updateConfigValue = (key: string, value: string | boolean) => {
    setFormState((prev) => ({
      ...prev,
      config_values: {
        ...prev.config_values,
        [key]: value,
      },
    }));
  };

  const handleToggleRawMode = (checked: boolean) => {
    setFormState((prev) => {
      if (checked && !prev.use_raw_config) {
        const shouldSyncGraphical =
          !prev.has_extra_keys || prev.raw_config_json.trim() === "" || prev.raw_config_json.trim() === "{}";
        if (shouldSyncGraphical) {
          const serialized = serializeDeploymentGraphicalConfig(prev, activeProvider);
          return {
            ...prev,
            use_raw_config: true,
            raw_config_json: JSON.stringify(serialized, null, 2),
          };
        }
      }
      return {
        ...prev,
        use_raw_config: checked,
      };
    });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const { payload, error } = validateAndBuildDeploymentPayload(
      formState,
      activeProvider,
      { selectedCredential },
    );
    if (error || !payload) {
      toast.error(error ?? "分发配置校验失败");
      return;
    }

    setSubmitting(true);
    try {
      await api.certificates.createDeployment(formState.certificate_id, payload);
      toast.success(sourceDeployment ? "已基于原配置创建分发目标" : "分发目标已添加");
      onOpenChange(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "添加分发目标失败");
    } finally {
      setSubmitting(false);
    }
  };

  const topLevelMachineField = activeProvider.fields.find(
    (f) => f.target === "top_level" && f.type === "machine_select",
  );
  const topLevelPathFields = activeProvider.fields.filter(
    (f) => f.target === "top_level" && f.type !== "machine_select",
  );
  const configFields = activeProvider.fields.filter((f) => f.target === "config");

  const renderTopLevelPathField = (field: DeployProviderField) => {
    const isCert = field.key === "target_path_cert";
    const value = isCert ? formState.target_path_cert : formState.target_path_key;
    return (
      <Field key={field.key}>
        <FieldLabel htmlFor={`dep-${field.key}`}>
          {field.label} {field.required ? "*" : "(可选)"}
        </FieldLabel>
        <Input
          id={`dep-${field.key}`}
          className="font-mono text-xs"
          value={value}
          onChange={(e) =>
            setFormState((prev) =>
              isCert
                ? { ...prev, target_path_cert: e.target.value }
                : { ...prev, target_path_key: e.target.value },
            )
          }
          placeholder={field.placeholder}
        />
        {field.description ? (
          <FieldDescription>{field.description}</FieldDescription>
        ) : null}
      </Field>
    );
  };

  const renderConfigField = (field: DeployProviderField) => {
    if (field.type === "key_value") {
      return (
        <Field key={field.key}>
          <div className="flex items-center justify-between gap-2">
            <FieldLabel>{field.label}</FieldLabel>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() =>
                setFormState((prev) => ({
                  ...prev,
                  header_rows: [...prev.header_rows, createDeploymentHeaderRow()],
                }))
              }
            >
              <PlusIcon data-icon="inline-start" />
              添加请求头
            </Button>
          </div>
          {field.description ? (
            <FieldDescription>{field.description}</FieldDescription>
          ) : null}
          {formState.header_rows.length === 0 ? (
            <p className="text-xs text-muted-foreground">暂未配置自定义请求头</p>
          ) : (
            <div className="flex flex-col gap-2">
              {formState.header_rows.map((row) => (
                <div key={row.id} className="flex items-center gap-2">
                  <Input
                    className="font-mono text-xs"
                    value={row.key}
                    onChange={(e) =>
                      setFormState((prev) => ({
                        ...prev,
                        header_rows: prev.header_rows.map((r) =>
                          r.id === row.id ? { ...r, key: e.target.value } : r,
                        ),
                      }))
                    }
                    placeholder="Header-Name"
                    aria-label="请求头名称"
                  />
                  <Input
                    className="font-mono text-xs"
                    value={row.value}
                    onChange={(e) =>
                      setFormState((prev) => ({
                        ...prev,
                        header_rows: prev.header_rows.map((r) =>
                          r.id === row.id ? { ...r, value: e.target.value } : r,
                        ),
                      }))
                    }
                    placeholder="Header Value"
                    aria-label="请求头值"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label="删除请求头"
                    onClick={() =>
                      setFormState((prev) => ({
                        ...prev,
                        header_rows: prev.header_rows.filter((r) => r.id !== row.id),
                      }))
                    }
                  >
                    <Trash2Icon />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Field>
      );
    }

    if (field.type === "boolean") {
      const checked = Boolean(formState.config_values[field.key]);
      return (
        <Field key={field.key} orientation="horizontal">
          <FieldContent>
            <FieldLabel htmlFor={`dep-cfg-${field.key}`}>{field.label}</FieldLabel>
            {field.description ? (
              <FieldDescription>{field.description}</FieldDescription>
            ) : null}
          </FieldContent>
          <Switch
            id={`dep-cfg-${field.key}`}
            checked={checked}
            onCheckedChange={(c) => updateConfigValue(field.key, Boolean(c))}
          />
        </Field>
      );
    }

    if (field.type === "select") {
      const options = (field.options ?? []).map((opt) => ({
        label: opt,
        value: opt,
      }));
      const rawVal = formState.config_values[field.key];
      const strVal = typeof rawVal === "string" ? rawVal : "";
      return (
        <Field key={field.key}>
          <FieldLabel htmlFor={`dep-cfg-${field.key}`}>
            {field.label} {field.required ? "*" : "(可选)"}
          </FieldLabel>
          <Select
            items={options}
            value={strVal}
            onValueChange={(v) => updateConfigValue(field.key, v ?? "")}
          >
            <SelectTrigger id={`dep-cfg-${field.key}`} className="w-full">
              <SelectValue placeholder={field.placeholder ?? "请选择"} />
            </SelectTrigger>
            <SelectContent alignItemWithTrigger={false}>
              <SelectGroup>
                {options.map((opt) => (
                  <SelectItem key={opt.value} value={opt.value}>
                    {opt.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          {field.description ? (
            <FieldDescription>{field.description}</FieldDescription>
          ) : null}
        </Field>
      );
    }

    const rawVal = formState.config_values[field.key];
    const strVal = typeof rawVal === "string" ? rawVal : "";
    const isSSHCredFingerprintHint =
      activeProvider.id === "ssh" &&
      field.key === "host_key_fingerprint" &&
      Boolean(selectedCredential?.secret_keys.includes("host_key_fingerprint"));

    return (
      <Field key={field.key}>
        <FieldLabel htmlFor={`dep-cfg-${field.key}`}>
          {field.label} {field.required ? "*" : "(可选)"}
        </FieldLabel>
        <Input
          id={`dep-cfg-${field.key}`}
          type={
            field.type === "password"
              ? "password"
              : field.type === "number"
                ? "number"
                : "text"
          }
          className={
            field.key === "host_key_fingerprint" || field.key === "post_command"
              ? "font-mono text-xs"
              : undefined
          }
          value={strVal}
          onChange={(e) => updateConfigValue(field.key, e.target.value)}
          placeholder={field.placeholder}
        />
        {isSSHCredFingerprintHint ? (
          <FieldDescription>
            所选 SSH 凭证已包含主机指纹；如需针对此任务覆盖可在此填写。
          </FieldDescription>
        ) : field.description ? (
          <FieldDescription>{field.description}</FieldDescription>
        ) : null}
      </Field>
    );
  };

  const missingRequiredCred =
    activeProvider.requires_credential && matchingCredentials.length === 0;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {sourceDeployment ? "复制 / 新建证书分发目标" : "新增证书分发目标"}
          </DialogTitle>
          <DialogDescription>
            除「协议与线路」自动同步外，可将证书分发至边缘服务器、云平台 SSL/CDN/SLB、SSH 主机、Webhook 或中心服务器本地目录。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="dep-cert">选择证书</FieldLabel>
              <Select
                items={certItems}
                value={formState.certificate_id}
                onValueChange={(v) =>
                  setFormState((prev) => ({ ...prev, certificate_id: v ?? "" }))
                }
              >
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
              <FieldLabel htmlFor="dep-provider">分发目标类型</FieldLabel>
              <Select
                items={providerItems}
                value={activeProvider.id}
                onValueChange={handleProviderChange}
              >
                <SelectTrigger id="dep-provider" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent alignItemWithTrigger={false}>
                  {groupedProviders.map((group) => (
                    <SelectGroup key={group.category}>
                      <SelectLabel>{group.label}</SelectLabel>
                      {group.items.map((item) => (
                        <SelectItem key={item.id} value={item.id}>
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  ))}
                </SelectContent>
              </Select>
              {activeProvider.description ? (
                <FieldDescription>{activeProvider.description}</FieldDescription>
              ) : null}
            </Field>

            {activeProvider.credential_provider_type ? (
              <Field>
                <FieldLabel htmlFor="dep-credential">
                  关联{getCredentialProviderLabel(activeProvider.credential_provider_type)}凭证
                  {activeProvider.requires_credential ? " *" : " (可选)"}
                </FieldLabel>
                {missingRequiredCred ? (
                  <Alert>
                    <AlertTriangleIcon />
                    <AlertDescription>
                      暂无可用的 {getCredentialProviderLabel(activeProvider.credential_provider_type)} 凭证，请先在「访问与分发凭证」标签页新增。
                    </AlertDescription>
                  </Alert>
                ) : (
                  <Select
                    items={credentialItems}
                    value={formState.access_id}
                    onValueChange={(v) =>
                      setFormState((prev) => ({ ...prev, access_id: v ?? "" }))
                    }
                  >
                    <SelectTrigger id="dep-credential" className="w-full">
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
                )}
              </Field>
            ) : null}

            {topLevelMachineField ? (
              <Field>
                <FieldLabel htmlFor="dep-machine">
                  {topLevelMachineField.label} {topLevelMachineField.required ? "*" : ""}
                </FieldLabel>
                <Select
                  items={machineItems}
                  value={formState.target_machine_id}
                  onValueChange={(v) =>
                    setFormState((prev) => ({
                      ...prev,
                      target_machine_id: v ?? "",
                    }))
                  }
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
                {topLevelMachineField.description ? (
                  <FieldDescription>{topLevelMachineField.description}</FieldDescription>
                ) : null}
              </Field>
            ) : null}

            {topLevelPathFields.length > 0 ? (
              <div className="grid gap-4 sm:grid-cols-2">
                {topLevelPathFields.map((field) => renderTopLevelPathField(field))}
              </div>
            ) : null}

            {!formState.use_raw_config ? (
              configFields.map((field) => renderConfigField(field))
            ) : null}

            {configFields.length > 0 || formState.use_raw_config ? (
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
                  高级模式：自定义原始 JSON 配置 (config_json)
                  <ChevronDownIcon
                    data-icon="inline-end"
                    className={`transition-transform ${advancedOpen ? "rotate-180" : ""}`}
                  />
                </CollapsibleTrigger>
                <CollapsibleContent className="flex flex-col gap-3 pt-2">
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="dep-use-raw-json">
                        使用原始 JSON 覆盖图形配置
                      </FieldLabel>
                      <FieldDescription>
                        {formState.has_extra_keys
                          ? "检测到额外或自定义 JSON 字段，已自动切换至高级 JSON 模式。"
                          : "仅在需要覆盖额外接口参数（如 api_base_url / port）时开启。"}
                      </FieldDescription>
                    </FieldContent>
                    <Switch
                      id="dep-use-raw-json"
                      checked={formState.use_raw_config}
                      onCheckedChange={(c) => handleToggleRawMode(Boolean(c))}
                    />
                  </Field>
                  <Textarea
                    rows={5}
                    className="font-mono text-xs"
                    disabled={!formState.use_raw_config}
                    value={formState.raw_config_json}
                    onChange={(e) =>
                      setFormState((prev) => ({
                        ...prev,
                        raw_config_json: e.target.value,
                      }))
                    }
                    placeholder="{}"
                  />
                </CollapsibleContent>
              </Collapsible>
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
            <Button type="submit" disabled={submitting || missingRequiredCred}>
              {submitting ? <Spinner data-icon="inline-start" /> : null}
              {sourceDeployment ? "创建目标" : "添加目标"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
