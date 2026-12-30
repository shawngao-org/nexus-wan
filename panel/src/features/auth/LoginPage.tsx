import React, { useState } from 'react';
import { ArrowLeft, ArrowRight, Fingerprint, ShieldCheck } from 'lucide-react';
import { NexusAPIError, getPasskeyUnavailableReason } from '@nexuswan/shared';
import { Button, Card, Input, ThemeSwitcher, useToast } from '@nexuswan/ui';
import { BrandLogo, SiteFooter } from '../../components/SiteBrandingBar';
import { useAuth } from '../../context/AuthContext';
import { useBranding } from '../../context/BrandingContext';

export function LoginPage() {
  const { login, completeMFALogin, loginWithPasskey } = useAuth();
  const { branding, effectiveSiteName, effectiveLogoUrl } = useBranding();
  const toast = useToast();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaTicket, setMfaTicket] = useState('');
  const [mfaCode, setMfaCode] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [passkeySubmitting, setPasskeySubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setErrorMsg('请输入用户名和密码');
      return;
    }
    setSubmitting(true);
    setErrorMsg('');
    try {
      await login(username.trim(), password);
      toast.success('登录成功');
    } catch (err) {
      if (err instanceof NexusAPIError && err.code === 'MFA_REQUIRED') {
        const ticket = String(err.details?.mfa_ticket || '');
        setMfaTicket(ticket);
        setMfaCode('');
        setErrorMsg('');
        return;
      }
      const msg = err instanceof NexusAPIError ? err.message : '登录请求失败，请检查服务端连接';
      setErrorMsg(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handleMFASubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaCode.trim()) {
      setErrorMsg('请输入动态验证码或恢复码');
      return;
    }
    setSubmitting(true);
    setErrorMsg('');
    try {
      await completeMFALogin(mfaTicket, mfaCode.trim());
      toast.success('登录成功');
    } catch (err) {
      const msg = err instanceof NexusAPIError ? err.message : '两步验证失败，请重试';
      setErrorMsg(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasskeyLogin = async () => {
    const unavailable = getPasskeyUnavailableReason();
    if (unavailable) {
      setErrorMsg(unavailable);
      return;
    }
    setPasskeySubmitting(true);
    setErrorMsg('');
    try {
      await loginWithPasskey(username);
      toast.success('通行密钥登录成功');
    } catch (err) {
      const msg =
        err instanceof NexusAPIError
          ? err.message
          : err instanceof Error
            ? err.message
            : '通行密钥登录失败';
      setErrorMsg(msg);
    } finally {
      setPasskeySubmitting(false);
    }
  };

  const resetToCredentials = () => {
    setMfaTicket('');
    setMfaCode('');
    setErrorMsg('');
  };

  return (
    <div className="relative flex min-h-[100dvh] flex-col justify-between overflow-hidden bg-zinc-50 px-4 py-6 sm:py-8 dark:bg-zinc-950">
      <div className="pointer-events-none absolute -top-40 left-1/2 h-96 w-[640px] -translate-x-1/2 rounded-full bg-indigo-500/15 blur-3xl dark:bg-indigo-500/10" />

      <header className="relative mx-auto flex w-full max-w-6xl items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <BrandLogo src={effectiveLogoUrl} alt={effectiveSiteName} className="h-9 w-9 rounded-lg" />
          <span className="truncate text-sm font-semibold tracking-tight text-zinc-900 dark:text-zinc-100">
            {effectiveSiteName}
          </span>
        </div>
        <ThemeSwitcher />
      </header>

      <main className="relative mx-auto my-auto w-full max-w-sm py-8 sm:py-10">
        <Card className="p-5 shadow-xl sm:p-7 dark:border-zinc-800/90 dark:bg-zinc-900/85">
          <div className="mb-6 space-y-1">
            <div className="flex items-center gap-2.5">
              {mfaTicket && (
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/10 text-indigo-500">
                  <ShieldCheck className="h-4 w-4" />
                </div>
              )}
              <h1 className="text-xl font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">
                {mfaTicket ? '两步验证' : '登录'}
              </h1>
            </div>
            {!mfaTicket && branding.site_subtitle.trim() && (
              <p className="text-xs text-zinc-500 dark:text-zinc-400">{branding.site_subtitle.trim()}</p>
            )}
          </div>

          {errorMsg && (
            <div className="mb-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-600 dark:text-rose-400">
              {errorMsg}
            </div>
          )}

          {mfaTicket ? (
            <form onSubmit={handleMFASubmit} className="space-y-4">
              <Input
                id="login-mfa-code"
                label="验证码或恢复码"
                placeholder="6 位动态验证码或恢复码"
                autoComplete="one-time-code"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="font-mono tracking-wider"
                autoFocus
              />

              <Button type="submit" size="lg" loading={submitting} className="w-full">
                <span>验证并登录</span>
                <ArrowRight className="h-4 w-4" />
              </Button>

              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={resetToCredentials}
                disabled={submitting}
                className="w-full"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                <span>返回账号密码登录</span>
              </Button>
            </form>
          ) : (
            <div className="space-y-4">
              <form onSubmit={handlePasswordSubmit} className="space-y-4">
                <Input
                  id="login-username"
                  label="用户名"
                  placeholder="请输入用户名"
                  autoComplete="username webauthn"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                />
                <Input
                  id="login-password"
                  type="password"
                  label="密码"
                  placeholder="请输入密码"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />

                <Button
                  type="submit"
                  size="lg"
                  loading={submitting}
                  disabled={passkeySubmitting}
                  className="mt-2 w-full"
                >
                  <span>登录</span>
                  <ArrowRight className="h-4 w-4" />
                </Button>
              </form>

              <div className="relative flex items-center py-1">
                <div className="grow border-t border-zinc-200 dark:border-zinc-800" />
                <span className="mx-3 shrink text-[11px] text-zinc-400">或</span>
                <div className="grow border-t border-zinc-200 dark:border-zinc-800" />
              </div>

              <Button
                type="button"
                variant="secondary"
                size="lg"
                loading={passkeySubmitting}
                disabled={submitting}
                onClick={handlePasskeyLogin}
                className="w-full"
              >
                <Fingerprint className="h-4 w-4 text-indigo-500" />
                <span>使用通行密钥登录</span>
              </Button>
            </div>
          )}
        </Card>
      </main>

      <SiteFooter className="relative mx-auto w-full max-w-4xl pt-2" />
    </div>
  );
}
