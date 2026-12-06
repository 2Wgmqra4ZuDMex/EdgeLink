import { TerminalIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
import { Textarea } from "@/components/ui/textarea";
import { CopyButton } from "@/components/shared/copy-button";
import { buildInstallAgentCommand } from "@/lib/admin-path";
import type { CreateMachineResponse } from "@/types/api";

interface MachineInstallDialogProps {
  created: CreateMachineResponse | null;
  onClose: () => void;
}

export function MachineInstallDialog({
  created,
  onClose,
}: MachineInstallDialogProps) {
  const token = created ? created.machine_token || created.token : "";
  const installCmd = created ? buildInstallAgentCommand(token) : "";

  return (
    <Dialog
      open={created !== null}
      onOpenChange={(open) => {
        if (!open) {
          onClose();
        }
      }}
    >
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>边缘服务器接入凭证 ({created?.name ?? ""})</DialogTitle>
          <DialogDescription>
            此 machine_token 仅展示一次，中心节点数据库仅保存其哈希值。
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4">
          <Alert>
            <TerminalIcon />
            <AlertTitle>请立即保存安装命令或 Token</AlertTitle>
            <AlertDescription>
              在目标 Linux 边缘服务器以 root 权限执行下方命令完成 systemd 部署。
            </AlertDescription>
          </Alert>

          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="machine-token-once">一次性 Machine Token</FieldLabel>
              <InputGroup>
                <InputGroupInput id="machine-token-once" value={token} readOnly />
                <InputGroupAddon align="inline-end">
                  <CopyButton
                    value={token}
                    variant="ghost"
                    size="xs"
                    successMessage="Machine Token 已复制"
                  />
                </InputGroupAddon>
              </InputGroup>
            </Field>

            <Field>
              <FieldLabel htmlFor="machine-install-cmd">裸机安装命令 (scripts/install-agent.sh)</FieldLabel>
              <Textarea
                id="machine-install-cmd"
                value={installCmd}
                readOnly
                rows={3}
                className="font-mono text-xs"
              />
              <FieldDescription>
                默认基于隐身策略，中心节点不公开提供二进制下载；如需指定下载地址或离线二进制，请追加{" "}
                <code className="font-mono">--bin-url &lt;AGENT_BIN_URL&gt;</code> 或{" "}
                <code className="font-mono">--local-bin /path/to/edgelink-agent</code>。
              </FieldDescription>
            </Field>
          </FieldGroup>
        </div>

        <DialogFooter>
          <CopyButton
            value={installCmd}
            label="复制安装命令"
            successMessage="安装命令已复制"
          />
          <Button type="button" onClick={onClose}>
            我已保存
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
