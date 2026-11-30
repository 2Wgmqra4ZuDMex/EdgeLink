import { useState, type FormEvent } from "react";
import { LockIcon, ShieldIcon } from "lucide-react";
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
  InputOTP,
  InputOTPGroup,
  InputOTPSlot,
} from "@/components/ui/input-otp";
import { Spinner } from "@/components/ui/spinner";
import { useAuth } from "@/context/auth-context";
import { ApiError } from "@/lib/api-client";

export function LoginPage() {
  const { state, actions } = useAuth();
  const [username, setUsername] = useState(state.prefillUsername || "admin");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!username.trim() || !password) {
      setError("请输入用户名与密码");
      return;
    }
    if (totpCode.trim().length !== 6) {
      setError("请输入完整的 6 位 TOTP 验证码");
      return;
    }

    setSubmitting(true);
    try {
      await actions.login(username.trim(), password, totpCode.trim());
      toast.success("登录成功");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setError("用户名、密码或 TOTP 验证码无效");
      } else {
        setError(err instanceof Error ? err.message : "登录失败");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/30 p-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldIcon className="text-primary" />
            <CardTitle>EdgeLink 中心节点登录</CardTitle>
          </div>
          <CardDescription>
            使用管理员凭证与 TOTP 2FA 验证登录控制平面。
          </CardDescription>
        </CardHeader>

        <form onSubmit={(e) => void handleSubmit(e)}>
          <CardContent className="flex flex-col gap-4">
            {error ? (
              <Alert variant="destructive">
                <AlertTitle>认证失败</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}

            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="login-username">用户名</FieldLabel>
                <Input
                  id="login-username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="login-password">密码</FieldLabel>
                <Input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="login-totp">TOTP 2FA 验证码</FieldLabel>
                <InputOTP
                  id="login-totp"
                  maxLength={6}
                  value={totpCode}
                  onChange={setTotpCode}
                >
                  <InputOTPGroup>
                    <InputOTPSlot index={0} />
                    <InputOTPSlot index={1} />
                    <InputOTPSlot index={2} />
                    <InputOTPSlot index={3} />
                    <InputOTPSlot index={4} />
                    <InputOTPSlot index={5} />
                  </InputOTPGroup>
                </InputOTP>
                <FieldDescription>请输入验证器中当前的 6 位数字验证码</FieldDescription>
              </Field>
            </FieldGroup>
          </CardContent>
          <CardFooter>
            <Button type="submit" className="w-full" disabled={submitting}>
              {submitting ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <LockIcon data-icon="inline-start" />
              )}
              登录控制台
            </Button>
          </CardFooter>
        </form>
      </Card>
    </div>
  );
}
