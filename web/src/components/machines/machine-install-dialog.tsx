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
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
import { CopyButton } from "@/components/shared/copy-button";
import { AgentInstallCommandField } from "@/components/machines/agent-install-command-field";
import { resolveAgentInstallView } from "@/lib/agent-install";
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
  const installView = resolveAgentInstallView({
    installCommand: created?.install_command,
    agentInstall: created?.agent_install,
    token,
    origin: typeof window !== "undefined" ? window.location.origin : "",
  });
  const installCmd = installView.command;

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

            <AgentInstallCommandField id="machine-install-cmd" view={installView} />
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
