import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BookOpen,
  Fingerprint,
  Gift,
  KeyRound,
  Lock,
  Palette,
  Pencil,
  Plus,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Privileges,
  createBrowserPasskeyCredential,
  formatBytes,
  formatDateTime,
  formatRateLimitKbps,
  getPasskeyUnavailableReason,
  type APIToken,
  type AccountSecurityStatus,
  type CreatedAPITokenResult,
  type PasskeyCredentialItem,
  type TOTPSetupPayload,
} from '@nexuswan/shared';
import {
  AccentColorPicker,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopySnippet,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  ProgressBar,
  QRCodePanel,
  Switch,
  Tabs,
  ThemeSwitcher,
  type UILayoutWidth,
  type UIRadiusMode,
  usePermission,
  useTheme,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';
import { useBranding } from '../../context/BrandingContext';

export function AccountPage() {
  const { api, user, reloadIdentity } = useAuth();
  const { branding } = useBranding();
  const { can } = usePermission();
  const {
    userAccent,
    setUserAccent,
    radiusMode,
    setRadiusMode,
    layoutWidth,
    setLayoutWidth,
  } = useTheme();
  const toast = useToast();
  const canAuditSys = can('/system', Privileges.SysAudit);

  // Redeem Code State
  const [redeemCode, setRedeemCode] = useState('');
  const [redeeming, setRedeeming] = useState(false);

  // Account Security (MFA & Passkeys) State
  const [secStatus, setSecStatus] = useState<AccountSecurityStatus | null>(null);
  const [totpSetup, setTotpSetup] = useState<TOTPSetupPayload | null>(null);
  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [enablingTotp, setEnablingTotp] = useState(false);
  const [recoveryCodesModal, setRecoveryCodesModal] = useState<string[] | null>(null);

  // Shared MFA Re-auth Modal ('regen' | 'disable' | null)
  const [mfaReauthAction, setMfaReauthAction] = useState<'regen' | 'disable' | null>(null);
  const [reauthPassword, setReauthPassword] = useState('');
  const [reauthCode, setReauthCode] = useState('');
  const [submittingReauth, setSubmittingReauth] = useState(false);

  // Passkey Modals
  const [addPasskeyOpen, setAddPasskeyOpen] = useState(false);
  const [newPasskeyName, setNewPasskeyName] = useState('');
  const [registeringPasskey, setRegisteringPasskey] = useState(false);
  const [renamingPasskey, setRenamingPasskey] = useState<PasskeyCredentialItem | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [savingPasskeyName, setSavingPasskeyName] = useState(false);
  const [deletingPasskey, setDeletingPasskey] = useState<PasskeyCredentialItem | null>(null);

  // Password Change State
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [revokeSessions, setRevokeSessions] = useState(true);
  const [changingPwd, setChangingPwd] = useState(false);

  // Personal API Tokens State
  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokPrivSep, setTokPrivSep] = useState(true);
  const [tokDays, setTokDays] = useState('90');
  const [creatingTok, setCreatingTok] = useState(false);
  const [createdSecret, setCreatedSecret] = useState<CreatedAPITokenResult | null>(null);
  const [deletingTok, setDeletingTok] = useState<APIToken | null>(null);

  const passkeyUnavailableReason = getPasskeyUnavailableReason();

  const loadSecurityAndTokens = useCallback(async () => {
    try {
      const [sec, tokList] = await Promise.all([api.getMySecurityStatus(), api.listMyAPITokens()]);
      setSecStatus(sec);
      setTokens(tokList);
    } catch {
      // Ignore initial load error
    }
  }, [api]);

  useEffect(() => {
    loadSecurityAndTokens();
  }, [loadSecurityAndTokens]);

  const handleRedeem = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!redeemCode.trim()) return;
    setRedeeming(true);
    try {
      await api.redeemCode(redeemCode.trim());
      await reloadIdentity();
      setRedeemCode('');
      toast.success('兑换码核销成功');
    } catch (err) {
      toast.error('核销失败', extractErrorMessage(err));
    } finally {
      setRedeeming(false);
    }
  };

  // --- MFA Handlers ---
  const handleStartTOTPSetup = async () => {
    try {
      const payload = await api.setupMyTOTP();
      setTotpSetup(payload);
      setTotpVerifyCode('');
      setTotpModalOpen(true);
    } catch (err) {
      toast.error('初始化两步验证失败', extractErrorMessage(err));
    }
  };

  const handleEnableTOTP = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpVerifyCode.trim()) return;
    setEnablingTotp(true);
    try {
      const res = await api.enableMyTOTP(totpVerifyCode.trim());
      setTotpModalOpen(false);
      setTotpSetup(null);
      setTotpVerifyCode('');
      setRecoveryCodesModal(res.recovery_codes);
      await Promise.all([loadSecurityAndTokens(), reloadIdentity()]);
      toast.success('两步验证已开启');
    } catch (err) {
      toast.error('验证失败', extractErrorMessage(err));
    } finally {
      setEnablingTotp(false);
    }
  };

  const openReauthModal = (action: 'regen' | 'disable') => {
    setMfaReauthAction(action);
    setReauthPassword('');
    setReauthCode('');
  };

  const handleConfirmMFAReauth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaReauthAction) return;
    if (!reauthPassword && !reauthCode.trim()) {
      toast.error('请填写登录密码或动态验证码');
      return;
    }
    setSubmittingReauth(true);
    try {
      const payload = {
        password: reauthPassword || undefined,
        code: reauthCode.trim() || undefined,
      };
      if (mfaReauthAction === 'regen') {
        const res = await api.regenerateMyRecoveryCodes(payload);
        setMfaReauthAction(null);
        setRecoveryCodesModal(res.recovery_codes);
        await loadSecurityAndTokens();
        toast.success('已生成新的恢复码');
      } else {
        await api.disableMyMFA(payload);
        setMfaReauthAction(null);
        await Promise.all([loadSecurityAndTokens(), reloadIdentity()]);
        toast.success('两步验证已关闭');
      }
    } catch (err) {
      toast.error('操作失败', extractErrorMessage(err));
    } finally {
      setSubmittingReauth(false);
    }
  };

  // --- Passkey Handlers ---
  const handleRegisterPasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegisteringPasskey(true);
    try {
      const begin = await api.beginPasskeyRegistration();
      const credential = await createBrowserPasskeyCredential(begin.public_key);
      await api.finishPasskeyRegistration({
        ceremony_id: begin.ceremony_id,
        name: newPasskeyName.trim() || undefined,
        credential,
      });
      setAddPasskeyOpen(false);
      setNewPasskeyName('');
      await Promise.all([loadSecurityAndTokens(), reloadIdentity()]);
      toast.success('通行密钥已绑定');
    } catch (err) {
      toast.error('绑定通行密钥失败', extractErrorMessage(err));
    } finally {
      setRegisteringPasskey(false);
    }
  };

  const handleSavePasskeyName = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renamingPasskey || !renameValue.trim()) return;
    setSavingPasskeyName(true);
    try {
      await api.renameMyPasskey(renamingPasskey.id, renameValue.trim());
      setRenamingPasskey(null);
      await loadSecurityAndTokens();
      toast.success('通行密钥名称已更新');
    } catch (err) {
      toast.error('重命名失败', extractErrorMessage(err));
    } finally {
      setSavingPasskeyName(false);
    }
  };

  const handleConfirmDeletePasskey = async () => {
    if (!deletingPasskey) return;
    try {
      await api.deleteMyPasskey(deletingPasskey.id);
      setDeletingPasskey(null);
      await Promise.all([loadSecurityAndTokens(), reloadIdentity()]);
      toast.success('通行密钥已移除');
    } catch (err) {
      toast.error('移除失败', extractErrorMessage(err));
    }
  };

  // --- Password & API Tokens Handlers ---
  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPassword || newPassword.length < 8) {
      toast.error('参数校验失败', '请输入原密码，且新密码长度至少需要 8 位字符');
      return;
    }
    setChangingPwd(true);
    try {
      await api.changeMyPassword(currentPassword, newPassword, revokeSessions);
      setCurrentPassword('');
      setNewPassword('');
      toast.success('密码已更新', revokeSessions ? '已同时注销其他设备的旧会话' : '新密码已生效');
    } catch (err) {
      toast.error('修改密码失败', extractErrorMessage(err));
    } finally {
      setChangingPwd(false);
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokName.trim()) return;
    setCreatingTok(true);
    try {
      const days = Number(tokDays) || 0;
      const res = await api.createMyAPIToken({
        name: tokName.trim(),
        priv_sep: tokPrivSep,
        expires_in_days: days > 0 ? days : undefined,
      });
      setCreatedSecret(res);
      setCreateModalOpen(false);
      setTokName('');
      await loadSecurityAndTokens();
      toast.success('API 令牌已签发');
    } catch (err) {
      toast.error('创建 API 令牌失败', extractErrorMessage(err));
    } finally {
      setCreatingTok(false);
    }
  };

  const handleConfirmDeleteToken = async () => {
    if (!deletingTok) return;
    try {
      await api.deleteMyAPIToken(deletingTok.id);
      setDeletingTok(null);
      await loadSecurityAndTokens();
      toast.success('API 令牌已吊销');
    } catch (err) {
      toast.error('吊销失败', extractErrorMessage(err));
    }
  };

  const quota = user?.quota;
  const passkeys = secStatus?.passkeys || [];
  const mfaEnabled = Boolean(secStatus?.mfa_enabled ?? user?.mfa_enabled);

  return (
    <div className="space-y-6">
      <PageHeader title="个人设置" />

      {/* Profile & Quota Summary */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="space-y-4 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold">账号资料与配额详情</h2>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                账号名：<strong className="text-zinc-900 dark:text-zinc-100">{user?.username}</strong> · 到期时间：
                {formatDateTime(quota?.expires_at)}
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {user?.is_superadmin && <Badge tone="accent">超级管理员</Badge>}
              {user?.groups?.map((g) => (
                <Badge key={g.id} tone="neutral">
                  组: {g.name}
                </Badge>
              ))}
            </div>
          </div>

          {quota && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="flex justify-between text-xs tabular-nums">
                  <span className="text-zinc-500">终端设备配额</span>
                  <span className="font-semibold">
                    {user?.device_count || 0} / {quota.max_devices > 0 ? `${quota.max_devices} 台` : '无限制'}
                  </span>
                </div>
                <ProgressBar value={user?.device_count || 0} max={quota.max_devices || 100} />
                <div className="text-[11px] text-zinc-400">
                  单设备默认速率：{formatRateLimitKbps(quota.default_up_kbps)} ↑ /{' '}
                  {formatRateLimitKbps(quota.default_down_kbps)} ↓
                </div>
              </div>

              <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="flex justify-between text-xs tabular-nums">
                  <span className="text-zinc-500">周期流量消耗</span>
                  <span className="font-semibold">
                    {formatBytes(quota.traffic_used_bytes)} /{' '}
                    {quota.traffic_limit_bytes > 0 ? formatBytes(quota.traffic_limit_bytes) : '无上限'}
                  </span>
                </div>
                <ProgressBar
                  value={quota.traffic_used_bytes}
                  max={quota.traffic_limit_bytes > 0 ? quota.traffic_limit_bytes : Math.max(1, quota.traffic_used_bytes * 2)}
                />
                <div className="text-[11px] text-zinc-400">
                  下次流量重置：{quota.quota_reset_at ? formatDateTime(quota.quota_reset_at) : '不按月重置'}
                </div>
              </div>
            </div>
          )}
        </Card>

        {/* Redeem Code Card */}
        <Card className="flex flex-col justify-between space-y-4">
          <div className="flex items-center gap-2">
            <Gift className="h-4 w-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">使用兑换码</h2>
          </div>

          <form onSubmit={handleRedeem} className="space-y-3">
            <Input
              placeholder="NXW-XXXX-XXXX-XXXX"
              value={redeemCode}
              onChange={(e) => setRedeemCode(e.target.value.toUpperCase())}
              className="font-mono uppercase"
            />
            <Button type="submit" loading={redeeming} className="w-full">
              立即核销
            </Button>
          </form>
        </Card>
      </div>

      {/* Personal Browser Appearance & Personalization Preferences */}
      <Card className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Palette className="h-4 w-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">界面外观与本地偏好</h2>
          </div>
          {canAuditSys && (
            <Link to="/system?tab=branding">
              <Button variant="secondary" size="sm">
                <Settings2 className="h-3.5 w-3.5" />
                <span>管理全站品牌、Logo 与备案号</span>
              </Button>
            </Link>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-300">深浅外观</span>
            <ThemeSwitcher />
          </div>

          <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-300">圆角风格</span>
            <Tabs<UIRadiusMode>
              tabs={[
                { key: 'sharp', label: '紧凑' },
                { key: 'default', label: '标准' },
                { key: 'rounded', label: '圆润' },
              ]}
              activeKey={radiusMode}
              onChange={setRadiusMode}
            />
          </div>

          <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-300">页面布局宽度</span>
            <Tabs<UILayoutWidth>
              tabs={[
                { key: 'boxed', label: '标准居中' },
                { key: 'fluid', label: '宽屏铺满' },
              ]}
              activeKey={layoutWidth}
              onChange={setLayoutWidth}
            />
          </div>
        </div>

        <div className="space-y-2 pt-1">
          <span className="block text-xs font-medium text-zinc-600 dark:text-zinc-300">
            本机主题色偏好
          </span>
          <AccentColorPicker
            value={userAccent}
            onChange={setUserAccent}
            allowFollowSite
            siteAccent={branding.accent_color}
          />
        </div>
      </Card>

      {/* Login Security: MFA (TOTP + Recovery Codes) & Passkeys */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Two-Factor Authentication Card */}
        <Card className="flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-indigo-500" />
                <h2 className="text-sm font-semibold">两步验证</h2>
              </div>
              <Badge tone={mfaEnabled ? 'success' : 'neutral'}>{mfaEnabled ? '已开启' : '未开启'}</Badge>
            </div>

            {mfaEnabled ? (
              <div className="flex items-center justify-between rounded-xl border border-zinc-200/70 bg-zinc-50/70 px-4 py-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60">
                <span className="text-zinc-500">剩余可用恢复码</span>
                <span className="font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                  {secStatus?.recovery_codes_remaining ?? 0} 个
                </span>
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-zinc-200/80 px-4 py-6 text-center text-xs text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
                暂未开启两步验证
              </div>
            )}
          </div>

          <div className="flex flex-wrap justify-end gap-2">
            {mfaEnabled ? (
              <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto">
                <Button variant="secondary" size="sm" onClick={() => openReauthModal('regen')}>
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>重置恢复码</span>
                </Button>
                <Button variant="danger-subtle" size="sm" onClick={() => openReauthModal('disable')}>
                  <span>关闭两步验证</span>
                </Button>
              </div>
            ) : (
              <Button size="sm" onClick={handleStartTOTPSetup} className="w-full sm:w-auto">
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>开启两步验证</span>
              </Button>
            )}
          </div>
        </Card>

        {/* Passkeys Card */}
        <Card className="flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Fingerprint className="h-4 w-4 text-indigo-500" />
                <h2 className="text-sm font-semibold">通行密钥</h2>
                {passkeys.length > 0 && <Badge tone="accent">{passkeys.length}</Badge>}
              </div>
              <Button
                size="sm"
                onClick={() => {
                  if (passkeyUnavailableReason) {
                    toast.error('当前访问方式不支持通行密钥', passkeyUnavailableReason);
                    return;
                  }
                  setNewPasskeyName('');
                  setAddPasskeyOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>添加通行密钥</span>
              </Button>
            </div>

            {passkeys.length === 0 ? (
              <div className="rounded-xl border border-dashed border-zinc-200/80 px-4 py-6 text-center text-xs text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
                暂未绑定通行密钥
              </div>
            ) : (
              <div className="divide-y divide-zinc-200/60 rounded-xl border border-zinc-200/70 dark:divide-zinc-800/70 dark:border-zinc-800">
                {passkeys.map((pk) => (
                  <div key={pk.id} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 font-medium text-zinc-900 dark:text-zinc-100">
                        <span className="truncate">{pk.name}</span>
                        <Badge tone="neutral">{pk.backup_eligible ? '同步密钥' : '设备密钥'}</Badge>
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-zinc-500 tabular-nums">
                        {pk.rp_id} · {pk.last_used_at ? `最近使用 ${formatDateTime(pk.last_used_at)}` : '尚未使用'}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Button
                        variant="secondary"
                        size="icon"
                        title="重命名通行密钥"
                        onClick={() => {
                          setRenamingPasskey(pk);
                          setRenameValue(pk.name);
                        }}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        variant="danger-subtle"
                        size="icon"
                        title="移除通行密钥"
                        onClick={() => setDeletingPasskey(pk)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Personal API Tokens */}
      <Card className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">API 令牌</h2>
          </div>
          <div className="flex items-center gap-2">
            <Link to="/api-docs">
              <Button variant="secondary" size="sm">
                <BookOpen className="h-3.5 w-3.5" />
                <span>API 文档</span>
              </Button>
            </Link>
            <Button size="sm" onClick={() => setCreateModalOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              <span>创建令牌</span>
            </Button>
          </div>
        </div>

        {tokens.length === 0 ? (
          <EmptyState title="暂无 API 令牌" />
        ) : (
          <>
            <div className="space-y-2.5 md:hidden">
              {tokens.map((tok) => (
                <div
                  key={tok.id}
                  className="flex items-start justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                        {user?.username}!{tok.name}
                      </span>
                      <Badge tone={tok.priv_sep ? 'accent' : 'warning'}>
                        {tok.priv_sep ? '独立权限' : '继承本人权限'}
                      </Badge>
                    </div>
                    <div className="font-mono text-[11px] text-zinc-500">前缀: {tok.token_prefix}...</div>
                    <div className="text-[11px] text-zinc-500 tabular-nums">
                      到期: {formatDateTime(tok.expires_at)} ·{' '}
                      {tok.last_used_at ? `最近调用 ${formatDateTime(tok.last_used_at)}` : '从未使用'}
                    </div>
                  </div>
                  <Button
                    variant="danger-subtle"
                    size="icon"
                    title="吊销令牌"
                    onClick={() => setDeletingTok(tok)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>

            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
                  <tr>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">令牌标识</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">前缀摘要</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">权限模式</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">到期时间</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">最近调用</th>
                    <th className="pb-2.5 text-right font-medium whitespace-nowrap">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                  {tokens.map((tok) => (
                    <tr key={tok.id}>
                      <td className="py-3 pr-4 font-mono font-medium whitespace-nowrap">
                        {user?.username}!{tok.name}
                      </td>
                      <td className="py-3 pr-4 font-mono whitespace-nowrap text-zinc-500">{tok.token_prefix}...</td>
                      <td className="py-3 pr-4 whitespace-nowrap">
                        <Badge tone={tok.priv_sep ? 'accent' : 'warning'}>
                          {tok.priv_sep ? '独立权限' : '继承本人权限'}
                        </Badge>
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                        {formatDateTime(tok.expires_at)}
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                        {tok.last_used_at ? formatDateTime(tok.last_used_at) : '从未使用'}
                      </td>
                      <td className="py-3 text-right">
                        <Button
                          variant="danger-subtle"
                          size="icon"
                          title="吊销令牌"
                          onClick={() => setDeletingTok(tok)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* Change Password */}
      <Card className="max-w-xl space-y-4">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-indigo-500" />
          <h2 className="text-sm font-semibold">修改登录密码</h2>
        </div>
        <form onSubmit={handlePasswordChange} className="space-y-4">
          <Input
            type="password"
            label="当前原密码"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            autoComplete="current-password"
          />
          <Input
            type="password"
            label="新密码（至少 8 位）"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            autoComplete="new-password"
          />
          <Switch
            checked={revokeSessions}
            onChange={setRevokeSessions}
            label="修改密码后同时踢出其他设备上的已登录会话"
          />
          <div>
            <Button type="submit" loading={changingPwd} className="w-full sm:w-auto">
              更新密码
            </Button>
          </div>
        </form>
      </Card>

      {/* Enable TOTP Setup Modal */}
      <Modal open={totpModalOpen} onClose={() => setTotpModalOpen(false)} title="开启两步验证">
        {totpSetup && (
          <form onSubmit={handleEnableTOTP} className="space-y-4">
            <div className="flex flex-col items-center gap-3 pt-1">
              <QRCodePanel content={totpSetup.otpauth_uri} size={184} />
              <span className="text-center text-xs text-zinc-500">使用身份验证器扫描二维码，或手动输入下方密钥</span>
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">手动配置密钥</span>
              <CopySnippet code={totpSetup.secret} />
            </div>
            <Input
              label="6 位动态验证码"
              placeholder="输入应用显示的 6 位数字"
              value={totpVerifyCode}
              onChange={(e) => setTotpVerifyCode(e.target.value)}
              className="font-mono tracking-widest"
              autoComplete="one-time-code"
              required
            />
            <ModalFooter>
              <Button type="button" variant="secondary" onClick={() => setTotpModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" loading={enablingTotp}>
                验证并开启
              </Button>
            </ModalFooter>
          </form>
        )}
      </Modal>

      {/* One-Time Recovery Codes Display Modal */}
      <Modal
        open={Boolean(recoveryCodesModal)}
        onClose={() => setRecoveryCodesModal(null)}
        title="两步验证恢复码"
      >
        {recoveryCodesModal && (
          <div className="space-y-4">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-600 dark:text-amber-300">
              每个恢复码仅可使用一次。请立即妥善保存，关闭后将不再显示明文。
            </div>
            <CopySnippet code={recoveryCodesModal.join('\n')} />
            <ModalFooter>
              <Button onClick={() => setRecoveryCodesModal(null)}>我已妥善保存</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      {/* Shared MFA Re-auth Modal (Regenerate Recovery Codes / Disable MFA) */}
      <Modal
        open={Boolean(mfaReauthAction)}
        onClose={() => setMfaReauthAction(null)}
        title={mfaReauthAction === 'regen' ? '重置两步验证恢复码' : '关闭两步验证'}
      >
        <form onSubmit={handleConfirmMFAReauth} className="space-y-4">
          <Input
            type="password"
            label="当前登录密码"
            placeholder="输入登录密码（与下方验证码二选一）"
            value={reauthPassword}
            onChange={(e) => setReauthPassword(e.target.value)}
            autoComplete="current-password"
          />
          <Input
            label="或输入动态验证码"
            placeholder="6 位动态验证码"
            value={reauthCode}
            onChange={(e) => setReauthCode(e.target.value)}
            className="font-mono tracking-wider"
            autoComplete="one-time-code"
          />
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setMfaReauthAction(null)}>
              取消
            </Button>
            <Button
              type="submit"
              variant={mfaReauthAction === 'disable' ? 'danger' : 'primary'}
              loading={submittingReauth}
            >
              {mfaReauthAction === 'regen' ? '生成新恢复码' : '确认关闭'}
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* Add Passkey Modal */}
      <Modal open={addPasskeyOpen} onClose={() => setAddPasskeyOpen(false)} title="添加通行密钥">
        <form onSubmit={handleRegisterPasskey} className="space-y-4">
          <Input
            label="密钥名称（可选）"
            placeholder="例如 MacBook 指纹 / 手机通行密钥"
            value={newPasskeyName}
            onChange={(e) => setNewPasskeyName(e.target.value)}
            autoFocus
          />
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setAddPasskeyOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={registeringPasskey}>
              立即绑定
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* Rename Passkey Modal */}
      <Modal
        open={Boolean(renamingPasskey)}
        onClose={() => setRenamingPasskey(null)}
        title="重命名通行密钥"
      >
        <form onSubmit={handleSavePasskeyName} className="space-y-4">
          <Input
            label="密钥名称"
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            required
            autoFocus
          />
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setRenamingPasskey(null)}>
              取消
            </Button>
            <Button type="submit" loading={savingPasskeyName}>
              保存
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingPasskey)}
        title="确认移除通行密钥？"
        description={`移除「${deletingPasskey?.name}」后，将无法再使用该密钥免密登录。`}
        confirmLabel="确认移除"
        onConfirm={handleConfirmDeletePasskey}
        onCancel={() => setDeletingPasskey(null)}
      />

      {/* Create API Token Modal */}
      <Modal open={createModalOpen} onClose={() => setCreateModalOpen(false)} title="创建 API 令牌">
        <form onSubmit={handleCreateToken} className="space-y-4">
          <Input
            label="名称"
            placeholder="例如 automation-bot"
            value={tokName}
            onChange={(e) => setTokName(e.target.value)}
            required
          />
          <Input
            type="number"
            label="有效天数（0=永久）"
            value={tokDays}
            onChange={(e) => setTokDays(e.target.value)}
            min={0}
          />
          <div className="rounded-xl border border-zinc-200/80 bg-zinc-50 p-3 dark:border-zinc-800 dark:bg-zinc-950/60">
            <Switch checked={tokPrivSep} onChange={setTokPrivSep} label="启用独立权限限制" />
          </div>
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setCreateModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creatingTok}>
              立即签发
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* One-time Secret Display Modal */}
      <Modal open={Boolean(createdSecret)} onClose={() => setCreatedSecret(null)} title="API 令牌密钥">
        {createdSecret && (
          <div className="space-y-4">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-600 dark:text-amber-300">
              请立即复制保存，关闭窗口后将无法再次查看。
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">完整凭证值</span>
              <CopySnippet code={createdSecret.full_secret} />
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">HTTP 请求头示例</span>
              <CopySnippet code={`Authorization: NexusWANAPIToken=${createdSecret.full_secret}`} />
            </div>
            <ModalFooter>
              <Button onClick={() => setCreatedSecret(null)}>我已妥善保存</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingTok)}
        title="确认吊销 API 令牌？"
        description={`吊销 ${user?.username}!${deletingTok?.name} 后，使用该凭证的所有外部脚本将立即失去访问权限。`}
        confirmLabel="立即吊销"
        onConfirm={handleConfirmDeleteToken}
        onCancel={() => setDeletingTok(null)}
      />
    </div>
  );
}
