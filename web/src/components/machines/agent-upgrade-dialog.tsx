import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  ArrowUpCircleIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  CodeIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
} from "lucide-react";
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
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api-client";
import { formatBytes, formatDateTime, safeJsonParse } from "@/lib/format";
import {
  isAgentVersionAtLeast,
  isNewerReleaseVersion,
  matchReleaseAsset,
  normalizeAgentArch,
  validateManualUpgradeInput,
} from "@/lib/phase3-helpers";
import type {
  Machine,
  MachineCapabilities,
  ReleaseInfo,
  UpgradeMachineRequest,
  UpgradeResult,
} from "@/types/api";

interface AgentUpgradeDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machine: Machine | null;
  initialRelease?: ReleaseInfo | null;
  onUpgraded: () => void;
}

export function AgentUpgradeDialog({
  open,
  onOpenChange,
  machine,
  initialRelease = null,
  onUpgraded,
}: AgentUpgradeDialogProps) {
  const [release, setRelease] = useState<ReleaseInfo | null>(initialRelease);
  const [releaseLoading, setReleaseLoading] = useState(false);
  const [releaseError, setReleaseError] = useState<string | null>(null);

  const [proxyViaCenter, setProxyViaCenter] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [useAdvanced, setUseAdvanced] = useState(false);
  const [targetVersion, setTargetVersion] = useState("");
  const [downloadUrl, setDownloadUrl] = useState("");
  const [sha256, setSha256] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [upgradeError, setUpgradeError] = useState<string | null>(null);

  const fetchLatestRelease = async () => {
    setReleaseLoading(true);
    setReleaseError(null);
    try {
      const latest = await api.releases.latest();
      setRelease(latest);
    } catch (err) {
      setReleaseError(
        err instanceof Error ? err.message : "从 GitHub 获取最新版本失败",
      );
    } finally {
      setReleaseLoading(false);
    }
  };

  useEffect(() => {
    if (!open) {
      return;
    }
    setProxyViaCenter(machine?.network_mode === "nat_reverse");
    setAdvancedOpen(false);
    setUseAdvanced(false);
    setTargetVersion("");
    setDownloadUrl("");
    setSha256("");
    setUpgradeError(null);
    setReleaseError(null);

    if (initialRelease) {
      setRelease(initialRelease);
    } else {
      setRelease(null);
      void fetchLatestRelease();
    }
  }, [open, machine, initialRelease]);

  const caps = useMemo(
    () =>
      machine
        ? safeJsonParse<MachineCapabilities>(machine.capabilities_json, {})
        : {},
    [machine],
  );

  const currentOS = (caps.os ?? "").trim() || "linux";
  const currentArch = normalizeAgentArch(caps.arch) || caps.arch || "";
  const matchedAsset = useMemo(
    () =>
      release
        ? matchReleaseAsset(release.assets, caps.os, caps.arch)
        : undefined,
    [release, caps.os, caps.arch],
  );

  const hasNewer = isNewerReleaseVersion(caps.agent_version, release?.tag_name);
  const isSameOrNewer = isAgentVersionAtLeast(
    caps.agent_version,
    release?.tag_name,
  );

  const isOffline = machine?.status !== "online";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!machine) {
      return;
    }
    setUpgradeError(null);

    if (isOffline) {
      const msg = "边缘服务器当前处于离线状态，无法下发在线升级指令";
      setUpgradeError(msg);
      toast.error(msg);
      return;
    }

    const payload: UpgradeMachineRequest = {
      proxy_via_center: proxyViaCenter,
    };

    if (useAdvanced) {
      const errMsg = validateManualUpgradeInput({
        target_version: targetVersion,
        download_url: downloadUrl,
        sha256,
        allow_http_loopback: proxyViaCenter,
      });
      if (errMsg) {
        setUpgradeError(errMsg);
        toast.error(errMsg);
        return;
      }
      if (targetVersion.trim()) {
        payload.target_version = targetVersion.trim();
      }
      payload.download_url = downloadUrl.trim();
      payload.sha256 = sha256.trim().toLowerCase();
    } else {
      if (!release) {
        const msg = "尚未获取到最新 Release 信息，请重试或展开高级模式手动指定下载地址";
        setUpgradeError(msg);
        toast.error(msg);
        return;
      }
      if (!matchedAsset) {
        const msg = `最新 Release (${release.tag_name}) 未找到匹配 ${currentOS}/${currentArch || "未知架构"} 的二进制包`;
        setUpgradeError(msg);
        toast.error(msg);
        return;
      }
    }

    setSubmitting(true);
    try {
      const res = await api.machines.upgrade(machine.id, payload);
      // CRITICAL: Center returns HTTP 200 with ControlAckPayload even when Agent rejects upgrade
      if (!res.success) {
        const msg = res.message || "边缘服务器拒绝升级或校验未通过";
        setUpgradeError(msg);
        toast.error(msg);
        return;
      }

      const data =
        res.data && typeof res.data === "object"
          ? (res.data as Partial<UpgradeResult>)
          : null;
      const upgradedTo =
        data?.target_version ||
        payload.target_version ||
        release?.tag_name ||
        "目标版本";
      const sizeText =
        typeof data?.bytes === "number" && data.bytes > 0
          ? ` (${formatBytes(data.bytes)})`
          : "";
      toast.success(
        `边缘服务器「${machine.name}」已成功切换至 ${upgradedTo}${sizeText}，正在平滑重启恢复连接`,
      );
      onOpenChange(false);
      onUpgraded();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "下发升级指令失败";
      setUpgradeError(msg);
      toast.error(msg);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ArrowUpCircleIcon className="size-5" />
            一键升级 EdgeLink Agent ({machine?.name ?? ""})
          </DialogTitle>
          <DialogDescription>
            自动匹配边缘服务器架构并校验 SHA-256 摘要，执行可执行文件冒烟测试后原子替换二进制并平滑重启（失败自动回滚）。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="flex flex-col gap-4">
          {isOffline ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>边缘服务器当前离线</AlertTitle>
              <AlertDescription>
                需要边缘服务器在线保持 WebSocket 控制通道连接，才能下发远程自更新指令。
              </AlertDescription>
            </Alert>
          ) : null}

          {upgradeError ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>升级执行失败</AlertTitle>
              <AlertDescription className="break-all whitespace-pre-wrap">
                {upgradeError}
              </AlertDescription>
            </Alert>
          ) : null}

          <div className="grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs">
            <span className="text-muted-foreground">当前 Agent 版本</span>
            <span className="font-mono font-medium">
              {caps.agent_version || "未上报 / 未知"}
            </span>
            <span className="text-muted-foreground">运行平台 / 架构</span>
            <span className="font-mono">
              {currentOS} / {currentArch || "未上报"}
            </span>
            <span className="text-muted-foreground">最新稳定版本</span>
            <div className="flex items-center gap-1.5">
              {releaseLoading ? (
                <span className="flex items-center gap-1 text-muted-foreground">
                  <Spinner /> 获取中...
                </span>
              ) : release ? (
                <>
                  <Badge variant={hasNewer ? "default" : "secondary"}>
                    {release.tag_name}
                  </Badge>
                  {hasNewer ? (
                    <Badge variant="outline">可升级</Badge>
                  ) : isSameOrNewer ? (
                    <span className="flex items-center gap-1 text-muted-foreground">
                      <CheckCircle2Icon className="size-3.5 text-emerald-500" />
                      已是最新
                    </span>
                  ) : null}
                </>
              ) : (
                <span className="text-muted-foreground">获取失败</span>
              )}
            </div>
          </div>

          {!useAdvanced ? (
            <div className="flex flex-col gap-2 rounded-lg border p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">自动匹配发行版包</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  disabled={releaseLoading}
                  onClick={() => void fetchLatestRelease()}
                >
                  <RefreshCwIcon data-icon="inline-start" />
                  重新检测
                </Button>
              </div>

              {releaseError ? (
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertDescription className="text-xs">
                    {releaseError}。可点击右上角重试，或展开下方「高级模式」手动提供下载链接与 SHA-256。
                  </AlertDescription>
                </Alert>
              ) : release ? (
                <>
                  {matchedAsset ? (
                    <div className="flex flex-col gap-1.5 rounded-md bg-muted/40 p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium">
                          {matchedAsset.name}
                        </span>
                        <Badge variant="outline">
                          {matchedAsset.os}/{matchedAsset.arch}
                        </Badge>
                      </div>
                      <div className="break-all font-mono text-[11px] text-muted-foreground">
                        SHA-256: {matchedAsset.sha256 || "未包含在 SHA256SUMS.txt 中"}
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                        <span>发布时间: {formatDateTime(release.published_at)}</span>
                        {release.html_url ? (
                          <a
                            href={release.html_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-primary hover:underline"
                          >
                            Release 详情
                            <ExternalLinkIcon className="size-3" />
                          </a>
                        ) : null}
                      </div>
                    </div>
                  ) : (
                    <Alert variant="destructive">
                      <AlertTriangleIcon />
                      <AlertDescription className="text-xs">
                        最新 Release ({release.tag_name}) 中未找到匹配{" "}
                        <code className="font-mono">
                          {currentOS}/{currentArch || "未知架构"}
                        </code>{" "}
                        的 Agent 安装包。
                      </AlertDescription>
                    </Alert>
                  )}
                </>
              ) : null}
            </div>
          ) : null}

          <FieldGroup>
            <Field orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor="upgrade-proxy-center">
                  通过中心服务器中转下载（适合国内边缘服务器或无公网主机）
                </FieldLabel>
                <FieldDescription>
                  开启后由中心服务器拉取安装包并签发一次性加密令牌供边缘服务器下载，避免边缘服务器直连 GitHub 失败。
                </FieldDescription>
              </FieldContent>
              <Switch
                id="upgrade-proxy-center"
                checked={proxyViaCenter}
                onCheckedChange={(c) => setProxyViaCenter(Boolean(c))}
              />
            </Field>
          </FieldGroup>

          <Separator />

          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
            <CollapsibleTrigger
              render={
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="w-full justify-between"
                />
              }
            >
              <span className="flex items-center gap-2">
                <CodeIcon />
                高级模式（手动指定升级包 URL 与 SHA-256）
              </span>
              <ChevronDownIcon
                className={
                  advancedOpen
                    ? "rotate-180 transition-transform"
                    : "transition-transform"
                }
              />
            </CollapsibleTrigger>

            <CollapsibleContent className="mt-3 flex flex-col gap-4 rounded-lg border p-3">
              <Field orientation="horizontal">
                <FieldContent>
                  <FieldLabel htmlFor="upgrade-use-advanced">
                    使用自定义下载地址替代自动匹配
                  </FieldLabel>
                  <FieldDescription>
                    适用于指定历史版本、内部镜像站或自定义编译二进制包。
                  </FieldDescription>
                </FieldContent>
                <Switch
                  id="upgrade-use-advanced"
                  checked={useAdvanced}
                  onCheckedChange={(c) => setUseAdvanced(Boolean(c))}
                />
              </Field>

              {useAdvanced ? (
                <FieldGroup>
                  <Field>
                    <FieldLabel htmlFor="upgrade-target-ver">
                      目标版本号（可选）
                    </FieldLabel>
                    <Input
                      id="upgrade-target-ver"
                      value={targetVersion}
                      onChange={(e) => setTargetVersion(e.target.value)}
                      placeholder="例如 v0.4.0"
                    />
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="upgrade-dl-url">
                      下载地址 (HTTPS URL)
                    </FieldLabel>
                    <Input
                      id="upgrade-dl-url"
                      value={downloadUrl}
                      onChange={(e) => setDownloadUrl(e.target.value)}
                      placeholder="https://github.com/.../edgelink-agent-linux-amd64"
                    />
                  </Field>

                  <Field>
                    <FieldLabel htmlFor="upgrade-sha256">
                      SHA-256 校验值（64 位十六进制）
                    </FieldLabel>
                    <Input
                      id="upgrade-sha256"
                      className="font-mono text-xs"
                      value={sha256}
                      onChange={(e) => setSha256(e.target.value)}
                      placeholder="64 位小写或大写十六进制 SHA-256 摘要"
                    />
                  </Field>
                </FieldGroup>
              ) : null}
            </CollapsibleContent>
          </Collapsible>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={submitting}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button
              type="submit"
              disabled={
                submitting ||
                isOffline ||
                (!useAdvanced && (!release || !matchedAsset))
              }
            >
              {submitting ? <Spinner data-icon="inline-start" /> : null}
              立即下发升级
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
