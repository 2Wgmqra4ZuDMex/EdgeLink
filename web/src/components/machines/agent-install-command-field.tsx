import type { ReactNode } from "react";
import { AlertTriangleIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { manualInstallNotice, type AgentInstallView } from "@/lib/agent-install";

interface AgentInstallCommandFieldProps {
  id: string;
  view: AgentInstallView;
  /** Rendered next to the description, e.g. the wizard's copy button. */
  action?: ReactNode;
}

export function AgentInstallCommandField({ id, view, action }: AgentInstallCommandFieldProps) {
  const isRelease = view.mode === "release";

  return (
    <Field>
      <FieldLabel htmlFor={id}>
        {isRelease ? `一键安装命令 (${view.releaseVersion})` : "裸机安装命令 (scripts/install-agent.sh)"}
      </FieldLabel>
      {isRelease ? null : <ManualInstallAlert view={view} />}
      <Textarea
        id={id}
        value={view.command}
        readOnly
        rows={isRelease ? 5 : 3}
        className="font-mono text-xs break-all"
      />
      <div className="flex flex-wrap items-start justify-between gap-2 pt-1">
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          {isRelease ? (
            <>
              <FieldDescription>
                以 root 身份在新的 Linux 服务器上粘贴执行（非 root 用户请先执行{" "}
                <code className="font-mono">sudo -i</code>）。命令会从 GitHub 发布页下载与中心节点同版本的
                install-agent.sh，再安装同版本的边缘节点程序和 sing-box；脚本下载失败时不会执行任何安装步骤。
              </FieldDescription>
              <FieldDescription>
                服务器连不上 GitHub 时：在其他电脑打开{" "}
                <a href={view.releasePageUrl} target="_blank" rel="noreferrer">
                  发布页 {view.releaseVersion}
                </a>
                ，下载 install-agent.sh、edgelink-agent-linux-&lt;架构&gt; 和 sing-box-linux-&lt;架构&gt;（架构为
                amd64 或 arm64），上传到服务器同一目录，先执行{" "}
                <code className="font-mono">install -m 0755 sing-box-linux-&lt;架构&gt; /usr/local/bin/sing-box</code>
                ，再执行{" "}
                <code className="font-mono">
                  sh install-agent.sh --server … --token … --local-bin ./edgelink-agent-linux-&lt;架构&gt;
                </code>
                （--server 和 --token 与上方命令相同）。
              </FieldDescription>
            </>
          ) : (
            <FieldDescription>
              默认基于隐身策略，中心节点不公开提供二进制下载；如需指定下载地址或离线二进制，请追加{" "}
              <code className="font-mono">--bin-url &lt;AGENT_BIN_URL&gt;</code> 或{" "}
              <code className="font-mono">--local-bin /path/to/edgelink-agent</code>。
            </FieldDescription>
          )}
        </div>
        {action}
      </div>
    </Field>
  );
}

function ManualInstallAlert({ view }: { view: AgentInstallView }) {
  const notice = manualInstallNotice(view);
  if (!notice) {
    return null;
  }
  return (
    <Alert>
      <AlertTriangleIcon />
      <AlertTitle>{notice.title}</AlertTitle>
      <AlertDescription>
        <p>
          {notice.body.map((part, index) =>
            part.code ? (
              <code key={index} className="font-mono">
                {part.text}
              </code>
            ) : (
              <span key={index}>{part.text}</span>
            ),
          )}
        </p>
      </AlertDescription>
    </Alert>
  );
}
