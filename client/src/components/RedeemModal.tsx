import React, { useState } from 'react';
import { Gift } from 'lucide-react';
import { NexusAPIError } from '@nexuswan/shared';
import { Button, Input, Modal, useToast } from '@nexuswan/ui';
import { createScopedApiClient } from '../lib/profile-store';

export function RedeemModal({
  open,
  serverUrl,
  onClose,
  onRedeemed,
}: {
  open: boolean;
  serverUrl: string;
  onClose: () => void;
  onRedeemed: () => void;
}) {
  const toast = useToast();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password || !code.trim()) {
      toast.error('请填写账号密码及赞助兑换码');
      return;
    }

    setSubmitting(true);
    try {
      const loginClient = createScopedApiClient(serverUrl);
      const auth = await loginClient.login(username.trim(), password, mfaCode.trim() || undefined);
      const authed = createScopedApiClient(serverUrl, auth.access_token);
      await authed.redeemCode(code.trim());
      toast.success('兑换码核销成功', '配额已实时刷新并解除停机限制');
      setCode('');
      setPassword('');
      setMfaRequired(false);
      setMfaCode('');
      onRedeemed();
      onClose();
    } catch (err) {
      if (err instanceof NexusAPIError && err.code === 'MFA_REQUIRED') {
        setMfaRequired(true);
        toast.info('请输入两步验证码或恢复码');
        return;
      }
      toast.error('兑换失败', err instanceof Error ? err.message : '请确认兑换码与账号信息无误');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="使用兑换码">
      <form onSubmit={handleSubmit} className="space-y-3.5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Input
            label="面板用户名"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="用户名"
            autoComplete="username"
          />
          <Input
            label="登录密码"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••"
            autoComplete="current-password"
          />
        </div>
        {mfaRequired && (
          <Input
            label="两步验证码或恢复码"
            value={mfaCode}
            onChange={(e) => setMfaCode(e.target.value)}
            placeholder="输入 6 位动态验证码或恢复码"
            className="font-mono tracking-wider"
            autoFocus
          />
        )}
        <Input
          label="兑换码"
          value={code}
          onChange={(e) => setCode(e.target.value.toUpperCase())}
          placeholder="NXW-XXXX-XXXX-XXXX"
          className="font-mono tracking-wider"
        />
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
            取消
          </Button>
          <Button type="submit" loading={submitting}>
            <Gift className="h-4 w-4" />
            立即兑换并同步状态
          </Button>
        </div>
      </form>
    </Modal>
  );
}
