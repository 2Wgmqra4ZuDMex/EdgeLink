import { useState } from "react";
import { RefreshCwIcon } from "lucide-react";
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
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
import { ConfirmDialog } from "@/components/shared/confirm-dialog";
import { CopyButton } from "@/components/shared/copy-button";
import { buildSubUrl } from "@/lib/admin-path";
import { api } from "@/lib/api-client";
import type { UserResponse } from "@/types/api";

interface UserSubDialogProps {
  user: UserResponse | null;
  onClose: () => void;
  onUserUpdated: (updated: UserResponse) => void;
}

export function UserSubDialog({
  user,
  onClose,
  onUserUpdated,
}: UserSubDialogProps) {
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);

  const clashUrl = user ? buildSubUrl(user.sub_token, "clash") : "";
  const singboxUrl = user ? buildSubUrl(user.sub_token, "sing-box") : "";
  const uriUrl = user ? buildSubUrl(user.sub_token, "uri") : "";

  const handleResetToken = async () => {
    if (!user) {
      return;
    }
    setResetting(true);
    try {
      const updated = await api.users.resetSubToken(user.id);
      toast.success(`已重置 ${updated.username} 的订阅 Token`);
      setConfirmResetOpen(false);
      onUserUpdated(updated);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "重置订阅 Token 失败");
    } finally {
      setResetting(false);
    }
  };

  return (
    <>
      <Dialog
        open={user !== null}
        onOpenChange={(open) => {
          if (!open) {
            onClose();
          }
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>纯节点订阅链接 — {user?.username ?? ""}</DialogTitle>
            <DialogDescription>
              EdgeLink 仅输出纯代理节点列表，不包含客户端分流规则。
            </DialogDescription>
          </DialogHeader>

          {user ? (
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="sub-clash">Clash / Mihomo YAML</FieldLabel>
                <InputGroup>
                  <InputGroupInput id="sub-clash" value={clashUrl} readOnly />
                  <InputGroupAddon align="inline-end">
                    <CopyButton
                      value={clashUrl}
                      variant="ghost"
                      size="xs"
                      successMessage="Clash 订阅链接已复制"
                    />
                  </InputGroupAddon>
                </InputGroup>
              </Field>

              <Field>
                <FieldLabel htmlFor="sub-singbox">sing-box JSON (outbounds)</FieldLabel>
                <InputGroup>
                  <InputGroupInput id="sub-singbox" value={singboxUrl} readOnly />
                  <InputGroupAddon align="inline-end">
                    <CopyButton
                      value={singboxUrl}
                      variant="ghost"
                      size="xs"
                      successMessage="sing-box 订阅链接已复制"
                    />
                  </InputGroupAddon>
                </InputGroup>
              </Field>

              <Field>
                <FieldLabel htmlFor="sub-uri">Base64 URI 列表</FieldLabel>
                <InputGroup>
                  <InputGroupInput id="sub-uri" value={uriUrl} readOnly />
                  <InputGroupAddon align="inline-end">
                    <CopyButton
                      value={uriUrl}
                      variant="ghost"
                      size="xs"
                      successMessage="Base64 订阅链接已复制"
                    />
                  </InputGroupAddon>
                </InputGroup>
              </Field>
            </FieldGroup>
          ) : null}

          <DialogFooter className="sm:justify-between">
            <Button
              type="button"
              variant="destructive"
              size="sm"
              onClick={() => setConfirmResetOpen(true)}
            >
              <RefreshCwIcon data-icon="inline-start" />
              重置订阅 Token
            </Button>
            <Button type="button" onClick={onClose}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={confirmResetOpen}
        onOpenChange={setConfirmResetOpen}
        title="重置订阅 Token"
        description={`确定要重置「${user?.username ?? ""}」的订阅 Token 吗？旧的订阅链接将立即失效。`}
        confirmLabel="确认重置"
        pending={resetting}
        onConfirm={handleResetToken}
      />
    </>
  );
}
