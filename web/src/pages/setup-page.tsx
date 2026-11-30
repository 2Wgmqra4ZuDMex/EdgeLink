import { useState, type FormEvent } from "react";
import { QRCodeSVG } from "qrcode.react";
import { ShieldCheckIcon, KeyRoundIcon, ArrowRightIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  InputGroup,
  InputGroupAddon,
  InputGroupInput,
} from "@/components/ui/input-group";
import { Spinner } from "@/components/ui/spinner";
import { CopyButton } from "@/components/shared/copy-button";
import { useAuth } from "@/context/auth-context";
import { ApiError, api } from "@/lib/api-client";
import type { AuthSetupResponse } from "@/types/api";

export function SetupPage() {
  const { actions } = useAuth();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AuthSetupResponse | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedUser = username.trim();
    if (!trimmedUser) {
      setError("请输入管理员用户名");
      return;
    }
    if (password.length < 6 || password.length > 72) {
      setError("密码长度需在 6 到 72 个字符之间");
      return;
    }
    if (password !== confirmPassword) {
      setError("两次输入的密码不一致");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.auth.setup({ username: trimmedUser, password });
      setResult(res);
      toast.success("管理员初始化成功，请绑定 TOTP 双因素验证器");
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        await actions.refreshStatus();
        return;
      }
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/30 p-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldCheckIcon className="text-primary" />
            <CardTitle>EdgeLink 中心节点初始化</CardTitle>
          </div>
          <CardDescription>
            {result
              ? "请使用 Google Authenticator / 1Password / Bitwarden 扫描下方二维码绑定 2FA。"
              : "创建首个管理员账号并生成 RFC 6238 TOTP 双因素密钥。"}
          </CardDescription>
        </CardHeader>

        {result ? (
          <>
            <CardContent className="flex flex-col gap-4">
              <Alert>
                <KeyRoundIcon />
                <AlertTitle>请立即保存 TOTP 密钥</AlertTitle>
                <AlertDescription>
                  登录中心节点控制台时必须输入 6 位动态验证码，密钥仅在初始化时展示一次。
                </AlertDescription>
              </Alert>

              <div className="flex flex-col items-center gap-3 rounded-lg border bg-background p-4">
                <QRCodeSVG value={result.otpauth_url} size={184} level="M" />
                <span className="text-xs text-muted-foreground">
                  账号: {result.username}
                </span>
              </div>

              <FieldGroup>
                <Field>
                  <FieldLabel htmlFor="totp-secret">TOTP 密钥 (Base32)</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="totp-secret"
                      value={result.totp_secret}
                      readOnly
                    />
                    <InputGroupAddon align="inline-end">
                      <CopyButton
                        value={result.totp_secret}
                        variant="ghost"
                        size="xs"
                        successMessage="TOTP 密钥已复制"
                      />
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
                <Field>
                  <FieldLabel htmlFor="otpauth-url">otpauth URI</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="otpauth-url"
                      value={result.otpauth_url}
                      readOnly
                    />
                    <InputGroupAddon align="inline-end">
                      <CopyButton
                        value={result.otpauth_url}
                        variant="ghost"
                        size="xs"
                        successMessage="otpauth URI 已复制"
                      />
                    </InputGroupAddon>
                  </InputGroup>
                </Field>
              </FieldGroup>
            </CardContent>
            <CardFooter>
              <Button
                className="w-full"
                onClick={() => actions.markSetupComplete(result.username)}
              >
                前往登录
                <ArrowRightIcon data-icon="inline-end" />
              </Button>
            </CardFooter>
          </>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)}>
            <CardContent className="flex flex-col gap-4">
              {error ? (
                <Alert variant="destructive">
                  <AlertTitle>初始化失败</AlertTitle>
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              ) : null}

              <FieldGroup>
                <Field data-invalid={!username.trim() && error ? true : undefined}>
                  <FieldLabel htmlFor="setup-username">管理员用户名</FieldLabel>
                  <Input
                    id="setup-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    required
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="setup-password">管理员密码</FieldLabel>
                  <Input
                    id="setup-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                  <FieldDescription>长度 6 ~ 72 位字符</FieldDescription>
                </Field>
                <Field>
                  <FieldLabel htmlFor="setup-confirm">确认密码</FieldLabel>
                  <Input
                    id="setup-confirm"
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                </Field>
              </FieldGroup>
            </CardContent>
            <CardFooter>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? <Spinner data-icon="inline-start" /> : null}
                完成初始化并生成 2FA
              </Button>
            </CardFooter>
          </form>
        )}
      </Card>
    </div>
  );
}
