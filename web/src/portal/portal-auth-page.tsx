import { useState, type FormEvent } from "react";
import { KeyRoundIcon, MegaphoneIcon, ShieldIcon, UserPlusIcon } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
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
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePortalAuth } from "@/portal/portal-auth-context";

const USERNAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,31}$/;

export function PortalAuthPage() {
  const { state, actions } = usePortalAuth();
  const publicStatus = state.publicStatus;
  const registrationEnabled = Boolean(publicStatus?.registration_enabled);
  const inviteRequired = Boolean(publicStatus?.invite_code_required);
  const siteTitle = publicStatus?.site_title || "EdgeLink";
  const announcement = publicStatus?.announcement?.trim() ?? "";

  const [tab, setTab] = useState("login");

  const [loginUsername, setLoginUsername] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginPending, setLoginPending] = useState(false);

  const [regUsername, setRegUsername] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirm, setRegConfirm] = useState("");
  const [regInviteCode, setRegInviteCode] = useState("");
  const [regPending, setRegPending] = useState(false);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    if (!loginUsername.trim() || !loginPassword) {
      toast.error("请输入用户名和密码");
      return;
    }
    setLoginPending(true);
    try {
      await actions.login(loginUsername.trim(), loginPassword);
      toast.success("登录成功");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "登录失败，请检查账号或密码");
    } finally {
      setLoginPending(false);
    }
  };

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedUser = regUsername.trim();
    if (!USERNAME_PATTERN.test(trimmedUser)) {
      toast.error("用户名需为 3–32 位，以字母或数字开头，仅允许字母、数字、.、_、-");
      return;
    }
    if (regPassword.length < 6 || regPassword.length > 72) {
      toast.error("密码长度需在 6 到 72 个字符之间");
      return;
    }
    if (regPassword !== regConfirm) {
      toast.error("两次输入的密码不一致");
      return;
    }
    if (inviteRequired && !regInviteCode.trim()) {
      toast.error("请输入熟人注册口令");
      return;
    }

    setRegPending(true);
    try {
      await actions.register({
        username: trimmedUser,
        password: regPassword,
        email: regEmail.trim() || undefined,
        invite_code: regInviteCode.trim() || undefined,
      });
      toast.success("注册成功，已自动登录");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "注册失败");
    } finally {
      setRegPending(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-muted/30 p-4">
      <div className="flex w-full max-w-md flex-col gap-4">
        <div className="flex items-center justify-center gap-3">
          <div className="flex size-10 items-center justify-center rounded-lg bg-primary text-primary-foreground">
            <ShieldIcon />
          </div>
          <div className="flex flex-col">
            <h1 className="text-lg font-semibold tracking-tight">{siteTitle}</h1>
            <p className="text-xs text-muted-foreground">用户自助服务前台</p>
          </div>
        </div>

        {announcement ? (
          <Alert>
            <MegaphoneIcon />
            <AlertTitle>站点公告</AlertTitle>
            <AlertDescription className="whitespace-pre-line">{announcement}</AlertDescription>
          </Alert>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle>{tab === "register" && registrationEnabled ? "注册新账号" : "账号登录"}</CardTitle>
            <CardDescription>
              {registrationEnabled
                ? "登录后可查看套餐流量、到期时间、一键复制订阅链接与节点在线状态。"
                : "当前仅开放已有账号登录，如需开通请联系管理员。"}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {registrationEnabled ? (
              <Tabs value={tab} onValueChange={(v) => setTab(String(v))}>
                <TabsList className="w-full">
                  <TabsTrigger value="login">账号登录</TabsTrigger>
                  <TabsTrigger value="register">自助注册</TabsTrigger>
                </TabsList>

                <TabsContent value="login" className="pt-4">
                  <form onSubmit={(e) => void handleLogin(e)} className="flex flex-col gap-4">
                    <FieldGroup>
                      <Field>
                        <FieldLabel htmlFor="portal-login-username">用户名</FieldLabel>
                        <Input
                          id="portal-login-username"
                          autoComplete="username"
                          value={loginUsername}
                          onChange={(e) => setLoginUsername(e.target.value)}
                          placeholder="输入用户名"
                          required
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="portal-login-password">密码</FieldLabel>
                        <Input
                          id="portal-login-password"
                          type="password"
                          autoComplete="current-password"
                          value={loginPassword}
                          onChange={(e) => setLoginPassword(e.target.value)}
                          placeholder="输入登录密码"
                          required
                        />
                      </Field>
                    </FieldGroup>
                    <Button type="submit" disabled={loginPending}>
                      {loginPending ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <KeyRoundIcon data-icon="inline-start" />
                      )}
                      登录
                    </Button>
                  </form>
                </TabsContent>

                <TabsContent value="register" className="pt-4">
                  <form onSubmit={(e) => void handleRegister(e)} className="flex flex-col gap-4">
                    <FieldGroup>
                      <Field>
                        <FieldLabel htmlFor="portal-reg-username">用户名</FieldLabel>
                        <Input
                          id="portal-reg-username"
                          autoComplete="username"
                          value={regUsername}
                          onChange={(e) => setRegUsername(e.target.value)}
                          placeholder="3–32 位字母/数字/._-"
                          required
                        />
                        <FieldDescription>
                          需以字母或数字开头，长度 3–32 个字符。
                        </FieldDescription>
                      </Field>

                      <Field>
                        <FieldLabel htmlFor="portal-reg-email">邮箱 (可选)</FieldLabel>
                        <Input
                          id="portal-reg-email"
                          type="email"
                          autoComplete="email"
                          value={regEmail}
                          onChange={(e) => setRegEmail(e.target.value)}
                          placeholder="name@example.com"
                        />
                      </Field>

                      <Field>
                        <FieldLabel htmlFor="portal-reg-password">登录密码</FieldLabel>
                        <Input
                          id="portal-reg-password"
                          type="password"
                          autoComplete="new-password"
                          value={regPassword}
                          onChange={(e) => setRegPassword(e.target.value)}
                          placeholder="至少 6 位字符"
                          required
                        />
                      </Field>

                      <Field>
                        <FieldLabel htmlFor="portal-reg-confirm">确认密码</FieldLabel>
                        <Input
                          id="portal-reg-confirm"
                          type="password"
                          autoComplete="new-password"
                          value={regConfirm}
                          onChange={(e) => setRegConfirm(e.target.value)}
                          placeholder="再次输入密码"
                          required
                        />
                      </Field>

                      {inviteRequired ? (
                        <Field>
                          <FieldLabel htmlFor="portal-reg-invite">熟人注册口令</FieldLabel>
                          <Input
                            id="portal-reg-invite"
                            value={regInviteCode}
                            onChange={(e) => setRegInviteCode(e.target.value)}
                            placeholder="请输入管理员提供的注册口令"
                            required
                          />
                        </Field>
                      ) : null}
                    </FieldGroup>

                    <Button type="submit" disabled={regPending}>
                      {regPending ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <UserPlusIcon data-icon="inline-start" />
                      )}
                      提交注册
                    </Button>
                  </form>
                </TabsContent>
              </Tabs>
            ) : (
              <form onSubmit={(e) => void handleLogin(e)} className="flex flex-col gap-4">
                <FieldGroup>
                  <Field>
                    <FieldLabel htmlFor="portal-login-username">用户名</FieldLabel>
                    <Input
                      id="portal-login-username"
                      autoComplete="username"
                      value={loginUsername}
                      onChange={(e) => setLoginUsername(e.target.value)}
                      placeholder="输入用户名"
                      required
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="portal-login-password">密码</FieldLabel>
                    <Input
                      id="portal-login-password"
                      type="password"
                      autoComplete="current-password"
                      value={loginPassword}
                      onChange={(e) => setLoginPassword(e.target.value)}
                      placeholder="输入登录密码"
                      required
                    />
                  </Field>
                </FieldGroup>
                <Button type="submit" disabled={loginPending}>
                  {loginPending ? (
                    <Spinner data-icon="inline-start" />
                  ) : (
                    <KeyRoundIcon data-icon="inline-start" />
                  )}
                  登录
                </Button>
              </form>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
