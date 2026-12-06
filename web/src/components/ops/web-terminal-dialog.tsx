import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangleIcon,
  RotateCwIcon,
  ShieldAlertIcon,
  SquareTerminalIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/shared/copy-button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { buildApiUrl } from "@/lib/admin-path";
import { api } from "@/lib/api-client";
import {
  buildOpsWebSocketUrl,
  EDGE_ALLOW_OPS_SSH_COMMAND,
} from "@/lib/phase2-helpers";
import type { Machine, OpsSessionInfo } from "@/types/api";

interface WebTerminalDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  machine: Machine | null;
}

const TTL_ITEMS = [
  { label: "5 分钟 (300s)", value: "300" },
  { label: "10 分钟 (600s)", value: "600" },
  { label: "30 分钟 (1800s)", value: "1800" },
  { label: "60 分钟 (3600s)", value: "3600" },
];

type ConnectionState =
  | "idle"
  | "connecting"
  | "connected"
  | "closed"
  | "error";

function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const m = Math.floor(clamped / 60);
  const s = clamped % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function WebTerminalDialog({
  open,
  onOpenChange,
  machine,
}: WebTerminalDialogProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const sessionRef = useRef<OpsSessionInfo | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const closedByUserRef = useRef(false);

  const [ttlSec, setTtlSec] = useState("600");
  const [reconnectNonce, setReconnectNonce] = useState(0);
  const [connState, setConnState] = useState<ConnectionState>("idle");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [session, setSession] = useState<OpsSessionInfo | null>(null);
  const [remainingSec, setRemainingSec] = useState<number>(0);

  const revokeSessionQuietly = useCallback(
    async (targetMachineId: string, sess: OpsSessionInfo | null) => {
      if (!sess) {
        return;
      }
      try {
        await api.ops.closeSession(targetMachineId, sess.session_id);
      } catch {
        // Session may already be expired or closed by agent/TTL.
      }
    },
    [],
  );

  useEffect(() => {
    if (!session?.expires_at) {
      setRemainingSec(0);
      return;
    }
    const expiresAtMs = Date.parse(session.expires_at);
    const updateRemaining = () => {
      const diff = Math.max(0, Math.ceil((expiresAtMs - Date.now()) / 1000));
      setRemainingSec(diff);
    };
    updateRemaining();
    const timer = window.setInterval(updateRemaining, 1000);
    return () => window.clearInterval(timer);
  }, [session]);

  useEffect(() => {
    if (!open || !machine) {
      return;
    }

    let cancelled = false;
    let term: import("@xterm/xterm").Terminal | null = null;
    let fitAddon: import("@xterm/addon-fit").FitAddon | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let ws: WebSocket | null = null;
    const machineId = machine.id;
    const requestedTTL = Number(ttlSec) || 600;
    closedByUserRef.current = false;

    setConnState("connecting");
    setErrorMsg(null);
    setSession(null);

    const startTerminal = async () => {
      try {
        const [{ Terminal }, { FitAddon }] = await Promise.all([
          import("@xterm/xterm"),
          import("@xterm/addon-fit"),
          import("@xterm/xterm/css/xterm.css"),
        ]);

        if (cancelled) {
          return;
        }

        const created = await api.ops.createSession(machineId, {
          mode: "web_pty",
          ttl_sec: requestedTTL,
        });

        if (cancelled) {
          await revokeSessionQuietly(machineId, created);
          return;
        }

        sessionRef.current = created;
        setSession(created);

        const el = containerRef.current;
        if (!el) {
          await revokeSessionQuietly(machineId, created);
          return;
        }

        term = new Terminal({
          cursorBlink: true,
          fontSize: 13,
          fontFamily:
            'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
          theme: {
            background: "#09090b",
            foreground: "#fafafa",
          },
        });
        fitAddon = new FitAddon();
        term.loadAddon(fitAddon);
        term.open(el);
        fitAddon.fit();
        term.focus();

        const wsPath =
          created.ws_url || buildApiUrl(`/ops/sessions/${created.session_id}/ws`);
        const wsUrl = buildOpsWebSocketUrl(wsPath, created.ticket);

        ws = new WebSocket(wsUrl);
        ws.binaryType = "arraybuffer";
        wsRef.current = ws;

        const encoder = new TextEncoder();

        const sendResize = (cols: number, rows: number) => {
          if (ws && ws.readyState === WebSocket.OPEN && cols > 0 && rows > 0) {
            ws.send(JSON.stringify({ type: "resize", cols, rows }));
          }
        };

        ws.onopen = () => {
          if (cancelled || !term || !fitAddon) {
            return;
          }
          setConnState("connected");
          fitAddon.fit();
          sendResize(term.cols, term.rows);
          term.focus();
        };

        ws.onmessage = (event) => {
          if (!term) {
            return;
          }
          if (event.data instanceof ArrayBuffer) {
            term.write(new Uint8Array(event.data));
          } else if (typeof event.data === "string") {
            term.write(event.data);
          }
        };

        ws.onerror = () => {
          if (!cancelled && !closedByUserRef.current) {
            setConnState("error");
            setErrorMsg("WebSocket 终端连接发生错误");
          }
        };

        ws.onclose = (ev) => {
          if (cancelled) {
            return;
          }
          setConnState("closed");
          if (term) {
            const reasonText = ev.reason ? ` (${ev.reason})` : "";
            term.writeln(`\r\n\x1b[33m[会话已断开${reasonText}]\x1b[0m`);
          }
        };

        term.onData((data) => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(encoder.encode(data));
          }
        });

        term.onResize(({ cols, rows }) => {
          sendResize(cols, rows);
        });

        resizeObserver = new ResizeObserver(() => {
          if (fitAddon && term) {
            fitAddon.fit();
            sendResize(term.cols, term.rows);
          }
        });
        resizeObserver.observe(el);
      } catch (err) {
        if (!cancelled) {
          setConnState("error");
          setErrorMsg(err instanceof Error ? err.message : "无法建立 Web PTY 会话");
        }
      }
    };

    void startTerminal();

    return () => {
      cancelled = true;
      closedByUserRef.current = true;
      if (resizeObserver) {
        resizeObserver.disconnect();
      }
      if (ws && ws.readyState !== WebSocket.CLOSED) {
        ws.close();
      }
      wsRef.current = null;
      if (term) {
        term.dispose();
      }
      const activeSession = sessionRef.current;
      sessionRef.current = null;
      if (activeSession) {
        void revokeSessionQuietly(machineId, activeSession);
      }
    };
  }, [open, machine, ttlSec, reconnectNonce, revokeSessionQuietly]);

  const handleRevokeAndClose = async () => {
    closedByUserRef.current = true;
    const active = sessionRef.current;
    sessionRef.current = null;
    if (wsRef.current && wsRef.current.readyState !== WebSocket.CLOSED) {
      wsRef.current.close();
    }
    if (machine && active) {
      await revokeSessionQuietly(machine.id, active);
      toast.success("Web 终端会话已终止");
    }
    onOpenChange(false);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-4xl">
        <DialogHeader>
          <div className="flex flex-wrap items-center justify-between gap-2 pr-6">
            <div className="flex items-center gap-2">
              <SquareTerminalIcon className="size-4 text-primary" />
              <DialogTitle>
                网页运维终端 (Web PTY) — {machine?.name ?? ""}
              </DialogTitle>
            </div>
            <div className="flex items-center gap-2">
              {connState === "connected" ? (
                <Badge variant="default">已连接</Badge>
              ) : connState === "connecting" ? (
                <Badge variant="outline">连接中...</Badge>
              ) : connState === "error" ? (
                <Badge variant="destructive">连接异常</Badge>
              ) : (
                <Badge variant="secondary">已断开</Badge>
              )}
              {session ? (
                <Badge variant="outline" className="font-mono">
                  TTL {formatCountdown(remainingSec)}
                </Badge>
              ) : null}
            </div>
          </div>
          <DialogDescription>
            通过中心服务器临时 Ops 通道直连边缘服务器交互式 Shell，受限时长 TTL 与审计日志管控。
          </DialogDescription>
        </DialogHeader>

        <Alert>
          <ShieldAlertIcon />
          <AlertTitle>双开关安全提示</AlertTitle>
          <AlertDescription className="flex flex-col gap-2">
            <span>
              为防止单侧失守，远程终端需<strong>同时</strong>满足：1) 中心面板已开启该边缘服务器的「允许远程运维」；2) 目标边缘服务器本地配置文件中已放行{" "}
              <code className="font-mono">ALLOW_OPS_SSH=true</code>。若连接被拒绝，可在目标服务器上执行以下命令一键放行：
            </span>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-2.5 py-1.5">
              <code className="font-mono text-xs break-all">
                {EDGE_ALLOW_OPS_SSH_COMMAND}
              </code>
              <CopyButton
                value={EDGE_ALLOW_OPS_SSH_COMMAND}
                label="复制命令"
                size="xs"
                successMessage="已复制边缘放行命令"
              />
            </div>
          </AlertDescription>
        </Alert>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <span>会话有效期:</span>
            <Select
              items={TTL_ITEMS}
              value={ttlSec}
              onValueChange={(v) => {
                if (v) {
                  setTtlSec(v);
                }
              }}
            >
              <SelectTrigger size="sm" className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  {TTL_ITEMS.map((item) => (
                    <SelectItem key={item.value} value={item.value}>
                      {item.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setReconnectNonce((n) => n + 1)}
          >
            <RotateCwIcon data-icon="inline-start" />
            重新连接
          </Button>
        </div>

        {errorMsg ? (
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>终端连接失败</AlertTitle>
            <AlertDescription>{errorMsg}</AlertDescription>
          </Alert>
        ) : null}

        <div className="relative min-h-[380px] flex-1 overflow-hidden rounded-lg border bg-zinc-950 p-2">
          {connState === "connecting" ? (
            <div className="absolute inset-0 z-10 flex items-center justify-center gap-2 bg-zinc-950/80 text-xs text-zinc-200">
              <Spinner />
              <span>正在初始化边缘服务器 PTY 通道...</span>
            </div>
          ) : null}
          <div ref={containerRef} className="h-[380px] w-full" />
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="destructive"
            onClick={() => void handleRevokeAndClose()}
          >
            <XCircleIcon data-icon="inline-start" />
            终止并关闭
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
          >
            关闭窗口
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
