import { useEffect, useState } from "react";
import { KeyRoundIcon, ShieldAlertIcon, TerminalIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { CopyButton } from "@/components/shared/copy-button";
import { buildApiUrl } from "@/lib/admin-path";
import { api } from "@/lib/api-client";
import {
  buildReverseSSHProxyCommand,
  EDGE_ALLOW_OPS_SSH_COMMAND,
} from "@/lib/phase2-helpers";
import type { Machine, OpsSessionInfo } from "@/types/api";

interface ReverseSSHDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machine: Machine | null;
}

const TTL_PRESETS = ["60", "300", "600", "1800", "3600"] as const;

function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const m = Math.floor(clamped / 60);
  const s = clamped % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function ReverseSSHDialog({
  open,
  onOpenChange,
  machine,
}: ReverseSSHDialogProps) {
  const [ttlInput, setTtlInput] = useState("600");
  const [bindLocalTcp, setBindLocalTcp] = useState(false);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [session, setSession] = useState<OpsSessionInfo | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);

  useEffect(() => {
    if (!open) {
      setSession(null);
      setRemainingSec(0);
    }
  }, [open]);

  useEffect(() => {
    if (!session?.expires_at) {
      setRemainingSec(0);
      return;
    }
    const expiresAtMs = Date.parse(session.expires_at);
    const updateRemaining = () => {
      setRemainingSec(Math.max(0, Math.ceil((expiresAtMs - Date.now()) / 1000)));
    };
    updateRemaining();
    const timer = window.setInterval(updateRemaining, 1000);
    return () => window.clearInterval(timer);
  }, [session]);

  const handleCreate = async () => {
    if (!machine) {
      return;
    }
    const ttl = Number(ttlInput);
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 3600) {
      toast.error("会话 TTL 必须是 60–3600 秒之间的整数");
      return;
    }

    setCreating(true);
    try {
      const created = await api.ops.createSession(machine.id, {
        mode: "reverse_ssh_tcp",
        target_addr: "127.0.0.1:22",
        ttl_sec: ttl,
        bind_local_tcp: bindLocalTcp,
      });
      setSession(created);
      toast.success("临时反向 SSH 隧道已创建");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "创建临时 SSH 会话失败");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async () => {
    if (!machine || !session) {
      return;
    }
    setRevoking(true);
    try {
      await api.ops.closeSession(machine.id, session.session_id);
      setSession(null);
      toast.success("临时 SSH 会话已吊销");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "吊销会话失败");
    } finally {
      setRevoking(false);
    }
  };

  const proxyCommand =
    session && session.ticket
      ? buildReverseSSHProxyCommand(
          session.tcp_ws_url ||
            buildApiUrl(`/ops/sessions/${session.session_id}/tcp-ws`),
          session.ticket,
        )
      : "";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <div className="flex items-center gap-2">
            <KeyRoundIcon className="size-4 text-primary" />
            <DialogTitle>
              临时反向 SSH 运维通道 — {machine?.name ?? ""}
            </DialogTitle>
          </div>
          <DialogDescription>
            针对无公网 IP 或防火墙封闭的边缘服务器，通过中心服务器按需建立仅限回环 127.0.0.1:22 的受限 TTL SSH 隧道。
          </DialogDescription>
        </DialogHeader>

        <Alert>
          <ShieldAlertIcon />
          <AlertTitle>双开关安全提示与护栏</AlertTitle>
          <AlertDescription className="flex flex-col gap-2">
            <span>
              边缘服务器仅允许转发至本机 <code className="font-mono">127.0.0.1:22</code>，凭据有效期受限于 60–3600 秒并自动记入审计日志。发起会话需<strong>同时</strong>在面板开启「允许远程运维」，并在边缘服务器本地环境文件中启用{" "}
              <code className="font-mono">ALLOW_OPS_SSH=true</code>：
            </span>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-2.5 py-1.5">
              <code className="font-mono text-xs break-all">
                {EDGE_ALLOW_OPS_SSH_COMMAND}
              </code>
              <CopyButton
                value={EDGE_ALLOW_OPS_SSH_COMMAND}
                label="复制放行命令"
                size="xs"
                successMessage="已复制边缘放行命令"
              />
            </div>
          </AlertDescription>
        </Alert>

        <FieldGroup>
          <Field>
            <FieldLabel>选择会话有效时长 (TTL: 60–3600 秒)</FieldLabel>
            <div className="flex flex-wrap items-center gap-3">
              <ToggleGroup
                variant="outline"
                spacing={1}
                value={
                  TTL_PRESETS.includes(ttlInput as (typeof TTL_PRESETS)[number])
                    ? [ttlInput]
                    : []
                }
                onValueChange={(vals) => {
                  if (vals[0]) {
                    setTtlInput(vals[0]);
                  }
                }}
              >
                <ToggleGroupItem value="60">60s</ToggleGroupItem>
                <ToggleGroupItem value="300">5 分钟</ToggleGroupItem>
                <ToggleGroupItem value="600">10 分钟</ToggleGroupItem>
                <ToggleGroupItem value="1800">30 分钟</ToggleGroupItem>
                <ToggleGroupItem value="3600">60 分钟</ToggleGroupItem>
              </ToggleGroup>
              <Input
                type="number"
                min={60}
                max={3600}
                value={ttlInput}
                onChange={(e) => setTtlInput(e.target.value)}
                className="w-28"
                aria-label="自定义 TTL 秒数"
              />
            </div>
          </Field>

          <Field orientation="horizontal">
            <FieldContent>
              <FieldLabel htmlFor="reverse-ssh-local-tcp">
                在中心服务器绑定临时本地回环端口
              </FieldLabel>
              <FieldDescription>
                可选开启：在中心服务器 127.0.0.1 分配随机临时端口用于本机直连。
              </FieldDescription>
            </FieldContent>
            <Switch
              id="reverse-ssh-local-tcp"
              checked={bindLocalTcp}
              onCheckedChange={(checked) => setBindLocalTcp(Boolean(checked))}
            />
          </Field>
        </FieldGroup>

        {session ? (
          <div className="flex flex-col gap-3 rounded-lg border bg-muted/30 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-medium">
                <TerminalIcon className="size-4" />
                <span>会话已就绪</span>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant={remainingSec > 0 ? "default" : "destructive"}>
                  {remainingSec > 0 ? "有效" : "已过期"}
                </Badge>
                <Badge variant="outline" className="font-mono">
                  剩余 {formatCountdown(remainingSec)}
                </Badge>
              </div>
            </div>

            {proxyCommand ? (
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    本地终端 ProxyCommand（需本地已安装 edgelink-agent）
                  </span>
                  <CopyButton
                    value={proxyCommand}
                    label="复制 SSH 命令"
                    successMessage="已复制 SSH ProxyCommand"
                  />
                </div>
                <pre className="overflow-x-auto rounded-md border bg-background p-2.5 font-mono text-xs break-all whitespace-pre-wrap">
                  {proxyCommand}
                </pre>
              </div>
            ) : null}

            {session.local_tcp_addr ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-background px-3 py-2 text-xs">
                <span>
                  中心服务器临时回环地址:{" "}
                  <code className="font-mono font-medium">
                    {session.local_tcp_addr}
                  </code>
                </span>
                <CopyButton
                  value={`ssh -p ${session.local_tcp_addr.split(":").pop() ?? "22"} root@127.0.0.1`}
                  label="复制中心节点直连命令"
                  size="xs"
                />
              </div>
            ) : null}
          </div>
        ) : null}

        <DialogFooter>
          {session ? (
            <Button
              type="button"
              variant="destructive"
              disabled={revoking}
              onClick={() => void handleRevoke()}
            >
              {revoking ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <XCircleIcon data-icon="inline-start" />
              )}
              立即吊销会话
            </Button>
          ) : null}
          <Button
            type="button"
            disabled={creating || !machine}
            onClick={() => void handleCreate()}
          >
            {creating ? <Spinner data-icon="inline-start" /> : null}
            {session ? "重新生成临时 SSH" : "生成临时 SSH 凭据"}
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
