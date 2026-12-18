import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CloudflareDNSTab } from "@/components/certificates/cloudflare-dns-tab";
import {
  CopyIcon,
  InfoIcon,
  KeyRoundIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldCheckIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { CertificateFormDialog } from "@/components/certificates/certificate-form-dialog";
import { CredentialFormDialog } from "@/components/certificates/credential-form-dialog";
import { DeploymentDialog } from "@/components/certificates/deployment-dialog";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { api } from "@/lib/api-client";
import { formatDateTime } from "@/lib/format";
import {
  BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
  formatDeployStatus,
  getCredentialProviderLabel,
  getDeployerLabel,
  isDNS01CredentialProvider,
  summarizeDeploymentTarget,
} from "@/lib/phase3-helpers";
import type {
  AccessCredentialView,
  CertDeployment,
  CertificateView,
  DeployProviderInfo,
  Machine,
} from "@/types/api";

function CertStatusBadge({ status, days }: { status: string; days: number }) {
  if (status === "error") {
    return <Badge variant="destructive">异常</Badge>;
  }
  if (status === "valid") {
    if (days > 0 && days <= 15) {
      return <Badge variant="secondary">即将到期 ({days}天)</Badge>;
    }
    return <Badge>有效 ({days}天)</Badge>;
  }
  return <Badge variant="outline">{status || "待签发"}</Badge>;
}

export function CertificatesPage() {
  const [params,setParams]=useSearchParams();
  const tab=params.get("tab")??"certs";
  const [prefill,setPrefill]=useState<{domain:string;access:string;zone:string}>();
  const [failedIssue,setFailedIssue]=useState<string>();
  const loadGeneration=useRef(0);
  const [credentialRevision,setCredentialRevision]=useState(0);
  const [certs, setCerts] = useState<CertificateView[]>([]);
  const [creds, setCreds] = useState<AccessCredentialView[]>([]);
  const [deployments, setDeployments] = useState<CertDeployment[]>([]);
  const [deployProviders, setDeployProviders] = useState<DeployProviderInfo[]>(
    BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
  );
  const [machines, setMachines] = useState<Machine[]>([]);
  const [loading, setLoading] = useState(true);

  const [certFormOpen, setCertFormOpen] = useState(false);
  const [editingCert, setEditingCert] = useState<CertificateView | null>(null);
  const [deletingCert, setDeletingCert] = useState<CertificateView | null>(null);
  const [deleteCertPending, setDeleteCertPending] = useState(false);
  const [issuingCertId, setIssuingCertId] = useState<string | null>(null);

  const [credFormOpen, setCredFormOpen] = useState(false);
  const [editingCred, setEditingCred] = useState<AccessCredentialView | null>(null);
  const [deletingCred, setDeletingCred] = useState<AccessCredentialView | null>(null);
  const [deleteCredPending, setDeleteCredPending] = useState(false);

  const [deployOpen, setDeployOpen] = useState(false);
  const [defaultDeployCertId, setDefaultDeployCertId] = useState<string | undefined>(undefined);
  const [sourceDeployment, setSourceDeployment] = useState<CertDeployment | null>(null);
  const [triggeringDepId, setTriggeringDepId] = useState<string | null>(null);
  const [deletingDep, setDeletingDep] = useState<CertDeployment | null>(null);
  const [deleteDepPending, setDeleteDepPending] = useState(false);

  const loadAll = useCallback(async () => {
    const generation=++loadGeneration.current;
    setLoading(true);
    try {
      const [certList, credList, depList, machList, providerList] = await Promise.all([
        api.certificates.list(),
        api.credentials.list(),
        api.certDeployments.list(),
        api.machines.list(),
        api.certDeployments
          .providers()
          .catch(() => BUILTIN_DEPLOY_PROVIDERS_FALLBACK),
      ]);
      if(generation!==loadGeneration.current)return;
      setCerts(certList);
      setCreds(credList);
      setDeployments(depList);
      setMachines(machList);
      setDeployProviders(
        providerList.length > 0 ? providerList : BUILTIN_DEPLOY_PROVIDERS_FALLBACK,
      );
    } catch (err) {
      if(generation!==loadGeneration.current)return;
      toast.error(err instanceof Error ? err.message : "加载证书数据失败");
    } finally {
      if(generation===loadGeneration.current)setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const certMap = useMemo(() => new Map(certs.map((c) => [c.id, c])), [certs]);
  const credMap = useMemo(() => new Map(creds.map((c) => [c.id, c])), [creds]);
  const machineMap = useMemo(() => new Map(machines.map((m) => [m.id, m.name])), [machines]);
  const dnsCredentials = useMemo(
    () => creds.filter((c) => isDNS01CredentialProvider(c.provider_type)),
    [creds],
  );

  const handleIssueOrRenew = async (c: CertificateView) => {
    setIssuingCertId(c.id);
    try {
      await api.certificates.renew(c.id);
      toast.success(`证书 ${c.domains[0] ?? c.id} 已签发/续签，分发结果请另行核对`);
      setFailedIssue(id=>id===c.id?undefined:id);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "签发/续签失败");
      await loadAll();
    } finally {
      setIssuingCertId(null);
    }
  };

  const handleDeleteCert = async () => {
    if (!deletingCert) {
      return;
    }
    setDeleteCertPending(true);
    try {
      await api.certificates.delete(deletingCert.id);
      toast.success("证书已删除");
      setDeletingCert(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除证书失败");
    } finally {
      setDeleteCertPending(false);
    }
  };

  const handleDeleteCred = async () => {
    if (!deletingCred) {
      return;
    }
    setDeleteCredPending(true);
    try {
      await api.credentials.delete(deletingCred.id);
      toast.success(`凭证 ${deletingCred.name} 已删除`);
      setDeletingCred(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除凭证失败");
    } finally {
      setDeleteCredPending(false);
    }
  };

  const handleTriggerDep = async (dep: CertDeployment) => {
    setTriggeringDepId(dep.id);
    try {
      await api.certDeployments.trigger(dep.id);
      toast.success("分发任务执行成功");
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "分发执行失败");
      await loadAll();
    } finally {
      setTriggeringDepId(null);
    }
  };

  const handleDeleteDep = async () => {
    if (!deletingDep) {
      return;
    }
    setDeleteDepPending(true);
    try {
      await api.certDeployments.delete(deletingDep.id);
      toast.success("分发目标已删除");
      setDeletingDep(null);
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "删除分发目标失败");
    } finally {
      setDeleteDepPending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">证书与域名</h1>
          <p className="text-sm text-muted-foreground">
            集中申请、续期证书，并自动下发到用到它的边缘服务器。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()}>
          <RefreshCwIcon data-icon="inline-start" />
          刷新
        </Button>
      </div>

      <Alert>
        <InfoIcon />
        <AlertTitle>按需最小化自动下发已启用</AlertTitle>
        <AlertDescription>
          API Token 与部署密钥仅在中心节点加密保存，永不下发至无关边缘服务器；在「入站」选中任意证书后，对应边缘服务器将自动收到证书与私钥并在续签后热重载。
        </AlertDescription>
      </Alert>

      {failedIssue && <Alert variant="destructive">
        <AlertTitle>证书已建档，签发未完成</AlertTitle>
        <AlertDescription className="[overflow-wrap:anywhere]">
          {certMap.get(failedIssue)?.domains.join("、")} · ID {failedIssue}。请核对原凭证后重试，无需重复创建。
          <Button size="sm" variant="outline" disabled={!!issuingCertId || loading || !certMap.has(failedIssue)} onClick={()=>{
            const saved=certMap.get(failedIssue);if(saved)void handleIssueOrRenew(saved);
          }}>重试原证书签发</Button>
        </AlertDescription>
      </Alert>}
      <Tabs value={["certs","creds","deploys","cloudflare"].includes(tab)?tab:"certs"} onValueChange={v=>setParams(prev=>{prev.set("tab",String(v));return prev},{replace:true})}>
        <TabsList className="max-w-full flex-wrap group-data-horizontal/tabs:h-auto [&>[role=tab]]:h-7">
          <TabsTrigger value="certs">SSL 证书 ({certs.length})</TabsTrigger>
          <TabsTrigger value="creds">访问与分发凭证 ({creds.length})</TabsTrigger>
          <TabsTrigger value="deploys">外部分发目标 ({deployments.length})</TabsTrigger>
          <TabsTrigger value="cloudflare">Cloudflare DNS</TabsTrigger>
        </TabsList>
        <TabsContent value="cloudflare" className="min-w-0">
          {tab==="cloudflare"&&<CloudflareDNSTab key={`${credentialRevision}/${params.get("machine_id")}`} credentials={creds} certificates={certs} machineFilter={params.get("machine_id")??""}
            onCredential={c=>{setEditingCred(c);setCredFormOpen(true)}}
            onIssue={(domain,access,zone)=>{setEditingCert(null);setPrefill({domain,access,zone});setCertFormOpen(true)}}
            onRenew={handleIssueOrRenew} renewing={!!issuingCertId}/>}
        </TabsContent>

        <TabsContent value="certs">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div className="flex flex-col gap-1">
                <CardTitle>托管证书列表</CardTitle>
                <CardDescription>支持多域名通配符证书、自签测试证书及手动 PEM 导入</CardDescription>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setEditingCert(null);
                  setCertFormOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                申请 / 导入证书
              </Button>
            </CardHeader>
            <CardContent>
              {loading ? (
                <div className="flex flex-col gap-3">
                  <Skeleton className="h-10 w-full" />
                  <Skeleton className="h-10 w-full" />
                </div>
              ) : certs.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <ShieldCheckIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无托管证书</EmptyTitle>
                    <EmptyDescription>
                      点击「申请 / 导入证书」支持先生成内部自签测试证书，或绑定 Cloudflare / 阿里云 / 腾讯云 DNS-01 自动签发。
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent>
                    <Button
                      size="sm"
                      onClick={() => {
                        setEditingCert(null);
                        setCertFormOpen(true);
                      }}
                    >
                      <PlusIcon data-icon="inline-start" />
                      申请 / 导入证书
                    </Button>
                  </EmptyContent>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>域名 (SAN)</TableHead>
                      <TableHead>签发方式 / DNS 凭证</TableHead>
                      <TableHead>状态 / 过期时间</TableHead>
                      <TableHead>关联入站 / 分发</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {certs.map((c) => {
                      const cred = c.access_id ? credMap.get(c.access_id) : undefined;
                      return (
                        <TableRow key={c.id}>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {c.domains.map((d) => (
                                <Badge key={d} variant="outline" className="font-mono text-xs">
                                  {d}
                                </Badge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-0.5 text-xs">
                              <span className="font-medium">{c.acme_provider}</span>
                              <span className="text-muted-foreground">
                                {cred ? cred.name : c.challenge_type}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col gap-1">
                              <div className="flex items-center gap-1.5">
                                <CertStatusBadge status={c.status} days={c.days_remaining} />
                                {c.auto_renew ? (
                                  <Badge variant="secondary">自动续签</Badge>
                                ) : null}
                              </div>
                              {c.not_after ? (
                                <span className="text-xs text-muted-foreground">
                                  到期: {formatDateTime(c.not_after)}
                                </span>
                              ) : null}
                              {c.last_renew_error ? (
                                <span className="max-w-xs truncate text-xs text-destructive" title={c.last_renew_error}>
                                  {c.last_renew_error}
                                </span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            入站 {c.inbounds_count} 个 / 分发 {c.deployments_count} 个
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              {c.acme_provider !== "manual" ? (
                                <Button
                                  variant="outline"
                                  size="xs"
                                  disabled={issuingCertId === c.id}
                                  onClick={() => void handleIssueOrRenew(c)}
                                >
                                  {issuingCertId === c.id ? (
                                    <Spinner data-icon="inline-start" />
                                  ) : (
                                    <RefreshCwIcon data-icon="inline-start" />
                                  )}
                                  {c.status === "valid" ? "续签" : "签发"}
                                </Button>
                              ) : null}
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => {
                                  setSourceDeployment(null);
                                  setDefaultDeployCertId(c.id);
                                  setDeployOpen(true);
                                }}
                              >
                                <SendIcon data-icon="inline-start" />
                                分发
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`编辑证书 ${c.domains[0] ?? c.id}`}
                                onClick={() => {
                                  setEditingCert(c);
                                  setCertFormOpen(true);
                                }}
                              >
                                <PencilIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label={`删除证书 ${c.domains[0] ?? c.id}`}
                                onClick={() => setDeletingCert(c)}
                              >
                                <Trash2Icon />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="creds">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div className="flex flex-col gap-1">
                <CardTitle>访问与分发凭证</CardTitle>
                <CardDescription>
                  支持 Cloudflare、阿里云、腾讯云、HTTP Webhook 与通用 SSH 主机
                </CardDescription>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setEditingCred(null);
                  setCredFormOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                新增凭证
              </Button>
            </CardHeader>
            <CardContent>
              {creds.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <KeyRoundIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无访问与分发凭证</EmptyTitle>
                    <EmptyDescription>
                      添加云服务商 API 凭证或 SSH 主机凭证，即可用于 DNS-01 自动签发及证书自动外部分发。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>名称</TableHead>
                      <TableHead>服务商</TableHead>
                      <TableHead>已配置密钥字段</TableHead>
                      <TableHead>创建时间</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {creds.map((cred) => (
                      <TableRow key={cred.id}>
                        <TableCell className="font-medium">{cred.name}</TableCell>
                        <TableCell>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline">
                              {getCredentialProviderLabel(cred.provider_type)}
                            </Badge>
                            <span className="font-mono text-xs text-muted-foreground">
                              {cred.provider_type}
                            </span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {cred.secret_keys.map((k) => (
                              <Badge key={k} variant="secondary" className="font-mono text-xs">
                                {k}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground">
                          {formatDateTime(cred.created_at)}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex items-center justify-end gap-1.5">
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`编辑凭证 ${cred.name}`}
                              onClick={() => {
                                setEditingCred(cred);
                                setCredFormOpen(true);
                              }}
                            >
                              <PencilIcon />
                            </Button>
                            <Button
                              variant="destructive"
                              size="icon-xs"
                              aria-label={`删除凭证 ${cred.name}`}
                              onClick={() => setDeletingCred(cred)}
                            >
                              <Trash2Icon />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="deploys">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between gap-4">
              <div className="flex flex-col gap-1">
                <CardTitle>额外分发目标</CardTitle>
                <CardDescription>
                  除入站自动绑定推送外，可显式推送至指定边缘服务器路径、云平台 SSL/CDN/SLB、通用 SSH 主机、Webhook 或中心服务器本地路径
                </CardDescription>
              </div>
              <Button
                size="sm"
                disabled={certs.length === 0}
                onClick={() => {
                  setSourceDeployment(null);
                  setDefaultDeployCertId(certs[0]?.id);
                  setDeployOpen(true);
                }}
              >
                <PlusIcon data-icon="inline-start" />
                新增分发目标
              </Button>
            </CardHeader>
            <CardContent>
              {deployments.length === 0 ? (
                <Empty>
                  <EmptyHeader>
                    <EmptyMedia variant="icon">
                      <SendIcon />
                    </EmptyMedia>
                    <EmptyTitle>暂无显式分发目标</EmptyTitle>
                    <EmptyDescription>
                      已在「入站」关联证书的边缘服务器会自动接收同步；若需推送至云平台、SSH 主机、Webhook 或本地路径可在此新增。
                    </EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>证书域名</TableHead>
                      <TableHead>分发器</TableHead>
                      <TableHead>目标位置</TableHead>
                      <TableHead>状态</TableHead>
                      <TableHead className="text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {deployments.map((dep) => {
                      const cert = certMap.get(dep.certificate_id);
                      const statusInfo = formatDeployStatus(dep.status);
                      const targetSummary = summarizeDeploymentTarget(dep, {
                        machineMap,
                        credMap,
                      });
                      return (
                        <TableRow key={dep.id}>
                          <TableCell className="font-mono text-xs">
                            {cert?.domains.join(", ") ?? dep.certificate_id}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col items-start gap-0.5">
                              <Badge variant="outline">
                                {getDeployerLabel(dep.deployer_type, deployProviders)}
                              </Badge>
                              <span className="font-mono text-xs text-muted-foreground">
                                {dep.deployer_type}
                              </span>
                            </div>
                          </TableCell>
                          <TableCell className="max-w-xs truncate text-xs" title={targetSummary}>
                            {targetSummary}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col items-start gap-1">
                              <Badge variant={statusInfo.variant}>
                                {statusInfo.label} (v{dep.last_deployed_version})
                              </Badge>
                              {dep.last_error ? (
                                <Tooltip>
                                  <TooltipTrigger
                                    render={
                                      <span className="max-w-xs cursor-help truncate text-xs text-destructive underline decoration-dotted" />
                                    }
                                  >
                                    {dep.last_error}
                                  </TooltipTrigger>
                                  <TooltipContent className="max-w-md break-all">
                                    {dep.last_error}
                                  </TooltipContent>
                                </Tooltip>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <Button
                                variant="outline"
                                size="xs"
                                disabled={triggeringDepId === dep.id}
                                onClick={() => void handleTriggerDep(dep)}
                              >
                                {triggeringDepId === dep.id ? (
                                  <Spinner data-icon="inline-start" />
                                ) : (
                                  <SendIcon data-icon="inline-start" />
                                )}
                                {dep.status === "error" ? "重试分发" : "立即分发"}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon-xs"
                                aria-label="复制此分发配置"
                                onClick={() => {
                                  setSourceDeployment(dep);
                                  setDefaultDeployCertId(dep.certificate_id);
                                  setDeployOpen(true);
                                }}
                              >
                                <CopyIcon />
                              </Button>
                              <Button
                                variant="destructive"
                                size="icon-xs"
                                aria-label="删除分发目标"
                                onClick={() => setDeletingDep(dep)}
                              >
                                <Trash2Icon />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <CertificateFormDialog
        open={certFormOpen}
        onOpenChange={open=>{setCertFormOpen(open);if(!open)setPrefill(undefined)}}
        prefill={prefill}
        certificate={editingCert}
        credentials={dnsCredentials}
        onSaved={failedId=>{
          setFailedIssue(failedId);
          if(failedId)setParams(prev=>{prev.set("tab","certs");return prev},{replace:true});
          void loadAll();
        }}
      />

      <CredentialFormDialog
        open={credFormOpen}
        onOpenChange={setCredFormOpen}
        credential={editingCred}
        onSaved={() => {setCreds([]);setCredentialRevision(n=>n+1);void loadAll()}}
      />

      <DeploymentDialog
        open={deployOpen}
        onOpenChange={(nextOpen) => {
          setDeployOpen(nextOpen);
          if (!nextOpen) {
            setSourceDeployment(null);
          }
        }}
        defaultCertificateId={defaultDeployCertId}
        sourceDeployment={sourceDeployment}
        providers={deployProviders}
        certificates={certs}
        machines={machines}
        credentials={creds}
        onSaved={() => void loadAll()}
      />

      <ConfirmDialog
        open={deletingCert !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingCert(null);
          }
        }}
        title="删除 SSL 证书"
        description={`确认删除证书「${deletingCert?.domains.join(", ") ?? ""}」吗？关联入站将解除绑定并同步边缘服务器。`}
        confirmLabel="确认删除"
        pending={deleteCertPending}
        onConfirm={handleDeleteCert}
      />

      <ConfirmDialog
        open={deletingCred !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingCred(null);
          }
        }}
        title="删除访问与分发凭证"
        description={`确认删除凭证「${deletingCred?.name ?? ""}」吗？`}
        confirmLabel="确认删除"
        pending={deleteCredPending}
        onConfirm={handleDeleteCred}
      />

      <ConfirmDialog
        open={deletingDep !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeletingDep(null);
          }
        }}
        title="删除分发目标"
        description="确认删除此分发目标吗？"
        confirmLabel="确认删除"
        pending={deleteDepPending}
        onConfirm={handleDeleteDep}
      />
    </div>
  );
}
