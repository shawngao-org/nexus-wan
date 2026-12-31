import React, { useEffect, useState } from 'react';
import { ClipboardPaste, KeyRound, Network as NetworkIcon, UserCheck } from 'lucide-react';
import { formatDriverBadge, NexusAPIError, type Network } from '@nexuswan/shared';
import { Badge, Button, Input, Modal, StatusDot, Tabs, useToast } from '@nexuswan/ui';
import {
  createScopedApiClient,
  generateProfileId,
  normalizeServerUrl,
  parseEnrollInput,
  type EnrolledProfile,
} from '../lib/profile-store';
import { tauriBridge, type ClientHostInfo } from '../lib/tauri-bridge';

type EnrollMode = 'token' | 'account';

export function OnboardingModal({
  open,
  canClose,
  hostInfo,
  defaultServerUrl = '',
  onClose,
  onEnrolled,
}: {
  open: boolean;
  canClose: boolean;
  hostInfo: ClientHostInfo;
  defaultServerUrl?: string;
  onClose: () => void;
  onEnrolled: (profile: EnrolledProfile) => void;
}) {
  const toast = useToast();
  const [mode, setMode] = useState<EnrollMode>('token');
  const [serverUrl, setServerUrl] = useState(defaultServerUrl || 'http://127.0.0.1:8080');
  const [deviceName, setDeviceName] = useState(hostInfo.device_name);

  // Token mode state
  const [rawTokenInput, setRawTokenInput] = useState('');
  const [enrolling, setEnrolling] = useState(false);

  // Account login mode state
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [selectedNetworkId, setSelectedNetworkId] = useState<string>('');
  const [loadingNetworks, setLoadingNetworks] = useState(false);

  useEffect(() => {
    if (hostInfo.device_name) {
      setDeviceName(hostInfo.device_name);
    }
  }, [hostInfo.device_name]);

  useEffect(() => {
    if (defaultServerUrl) {
      setServerUrl(defaultServerUrl);
    }
  }, [defaultServerUrl]);

  const handleTokenTextChange = (val: string) => {
    setRawTokenInput(val);
    if (/^(nexuswan:\/\/|https?:\/\/)/i.test(val.trim())) {
      const parsed = parseEnrollInput(val, serverUrl);
      if (parsed.serverUrl) {
        setServerUrl(parsed.serverUrl);
      }
    }
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text.trim()) {
        toast.info('剪贴板为空');
        return;
      }
      handleTokenTextChange(text.trim());
      toast.success('已从剪贴板读取接入凭证');
    } catch {
      toast.error('无法读取剪贴板，请直接使用快捷键粘贴');
    }
  };

  const finalizeEnrollment = async (
    profileId: string,
    normalizedServer: string,
    publicKey: string,
    cleanDeviceName: string,
    enrollRes: {
      peer_id: string;
      device_token: string;
      sync_interval_sec: number;
      config: EnrolledProfile['config'];
      quota_snapshot: EnrolledProfile['quota_snapshot'];
    },
  ) => {
    const api = createScopedApiClient(normalizedServer);
    let lanPeers: EnrolledProfile['lan_peers'] = [];
    let latestQuota = enrollRes.quota_snapshot;
    let latestConfig = enrollRes.config;

    try {
      const syncRes = await api.syncClientTunnel(
        enrollRes.device_token,
        enrollRes.config.config_version,
      );
      lanPeers = syncRes.lan_peers ?? [];
      latestQuota = syncRes.quota_snapshot ?? latestQuota;
      if (syncRes.config) {
        latestConfig = syncRes.config;
      }
    } catch {
      // Non-fatal if initial peer directory fetch fails
    }

    const now = new Date().toISOString();
    const profile: EnrolledProfile = {
      profile_id: profileId,
      server_url: normalizedServer,
      device_name: cleanDeviceName,
      device_os: hostInfo.device_os,
      public_key: publicKey,
      peer_id: enrollRes.peer_id,
      device_token: enrollRes.device_token,
      sync_interval_sec: enrollRes.sync_interval_sec || 10,
      config: latestConfig,
      quota_snapshot: latestQuota,
      lan_peers: lanPeers,
      last_synced_at: now,
      created_at: now,
    };

    onEnrolled(profile);
    setRawTokenInput('');
    setPassword('');
    setMfaRequired(false);
    setMfaCode('');
    setSessionToken(null);
    setNetworks([]);
    toast.success(`已接入专网「${latestConfig.network_name}」`, `分配虚拟 IP: ${latestConfig.interface.addresses[0] || '-'}`);
  };

  const handleEnrollByToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const { serverUrl: resolvedServer, enrollToken } = parseEnrollInput(rawTokenInput, serverUrl);
    if (!resolvedServer) {
      toast.error('请输入控制平面服务器地址');
      return;
    }
    if (!enrollToken) {
      toast.error('请粘贴一次性接入码或 nexuswan:// 接入链接');
      return;
    }
    const cleanName = deviceName.trim() || hostInfo.device_name || 'NexusWAN-Device';

    setEnrolling(true);
    const profileId = generateProfileId();
    try {
      const publicKey = await tauriBridge.ensureKeypair(profileId);
      const api = createScopedApiClient(resolvedServer);
      const res = await api.enrollClientWithToken({
        enroll_token: enrollToken,
        device_name: cleanName,
        device_os: hostInfo.device_os,
        public_key: publicKey,
      });
      await finalizeEnrollment(profileId, resolvedServer, publicKey, cleanName, res);
    } catch (err) {
      await tauriBridge.deleteKeypair(profileId).catch(() => {});
      toast.error('接入专网失败', err instanceof Error ? err.message : '请检查接入码是否过期');
    } finally {
      setEnrolling(false);
    }
  };

  const handleLoginFetchNetworks = async (e: React.FormEvent) => {
    e.preventDefault();
    const normalizedServer = normalizeServerUrl(serverUrl);
    if (!normalizedServer || !username.trim() || !password) {
      toast.error('请填写完整的服务器地址、账号与密码');
      return;
    }

    setLoadingNetworks(true);
    try {
      const loginClient = createScopedApiClient(normalizedServer);
      const auth = await loginClient.login(username.trim(), password, mfaCode.trim() || undefined);
      const authedClient = createScopedApiClient(normalizedServer, auth.access_token);
      const list = await authedClient.listNetworks();
      const eligibleNetworks = list.filter(
        (n) => (n.driver_type === 'wireguard' || n.driver_type === 'headscale') && n.status === 'active',
      );

      setMfaRequired(false);
      setMfaCode('');
      setSessionToken(auth.access_token);
      setNetworks(eligibleNetworks);
      if (eligibleNetworks.length > 0) {
        setSelectedNetworkId(eligibleNetworks[0].id);
      } else {
        toast.info('当前账号暂无可直连的活跃虚拟专网');
      }
    } catch (err) {
      if (err instanceof NexusAPIError && err.code === 'MFA_REQUIRED') {
        setMfaRequired(true);
        toast.info('该账号已开启两步验证，请输入验证码或恢复码');
        return;
      }
      toast.error('登录控制平面失败', err instanceof Error ? err.message : '请检查服务器地址或账号密码');
    } finally {
      setLoadingNetworks(false);
    }
  };

  const handleRegisterSelectedNetwork = async () => {
    const normalizedServer = normalizeServerUrl(serverUrl);
    if (!sessionToken || !selectedNetworkId) {
      toast.error('请先选择要加入的虚拟专网');
      return;
    }
    const cleanName = deviceName.trim() || hostInfo.device_name || 'NexusWAN-Device';

    setEnrolling(true);
    const profileId = generateProfileId();
    try {
      const publicKey = await tauriBridge.ensureKeypair(profileId);
      const authedClient = createScopedApiClient(normalizedServer, sessionToken);
      const res = await authedClient.registerClientByLogin(selectedNetworkId, {
        device_name: cleanName,
        device_os: hostInfo.device_os,
        public_key: publicKey,
      });
      await finalizeEnrollment(profileId, normalizedServer, publicKey, cleanName, res);
    } catch (err) {
      await tauriBridge.deleteKeypair(profileId).catch(() => {});
      toast.error('注册设备失败', err instanceof Error ? err.message : '可能超出最大设备配额或缺少接入权限');
    } finally {
      setEnrolling(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => {
        if (canClose) onClose();
      }}
      title="添加虚拟专网"
    >
      <div className="space-y-4">
        <Tabs<EnrollMode>
          tabs={[
            { key: 'token', label: '接入码 / 链接' },
            { key: 'account', label: '账号登录选网' },
          ]}
          activeKey={mode}
          onChange={setMode}
        />

        {mode === 'token' ? (
          <form onSubmit={handleEnrollByToken} className="space-y-3.5">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  一次性接入码或订阅链接
                </label>
                <button
                  type="button"
                  onClick={handlePasteClipboard}
                  className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:text-indigo-500 dark:text-indigo-400"
                >
                  <ClipboardPaste className="h-3.5 w-3.5" />
                  从剪贴板识别
                </button>
              </div>
              <input
                type="text"
                value={rawTokenInput}
                onChange={(e) => handleTokenTextChange(e.target.value)}
                placeholder="粘贴 nexuswan://... 或 nxwe_... / nxwts_..."
                className="h-9 w-full rounded-lg border border-zinc-200 bg-white px-3 font-mono text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-100"
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Input
                label="服务器地址"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="https://wan.example.com"
              />
              <Input
                label="设备名称"
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                placeholder="MacBook-Pro"
              />
            </div>

            <div className="flex justify-end gap-2 pt-1">
              {canClose && (
                <Button type="button" variant="secondary" onClick={onClose} disabled={enrolling}>
                  取消
                </Button>
              )}
              <Button type="submit" loading={enrolling}>
                <KeyRound className="h-4 w-4" />
                立即注册并获取配置
              </Button>
            </div>
          </form>
        ) : !sessionToken ? (
          <form onSubmit={handleLoginFetchNetworks} className="space-y-3.5">
            <Input
              label="控制平面地址"
              value={serverUrl}
              onChange={(e) => setServerUrl(e.target.value)}
              placeholder="https://wan.example.com"
            />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Input
                label="用户名"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="输入面板账号"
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
              label="本机设备名称"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="MacBook-Pro"
            />

            <div className="flex justify-end gap-2 pt-1">
              {canClose && (
                <Button type="button" variant="secondary" onClick={onClose} disabled={loadingNetworks}>
                  取消
                </Button>
              )}
              <Button type="submit" loading={loadingNetworks}>
                <UserCheck className="h-4 w-4" />
                验证账号并拉取专网列表
              </Button>
            </div>
          </form>
        ) : (
          <div className="space-y-3.5">
            <div className="flex items-center justify-between text-xs text-zinc-500 dark:text-zinc-400">
              <span>已通过身份认证，请选择本设备要加入的专网：</span>
              <button
                type="button"
                onClick={() => {
                  setSessionToken(null);
                  setNetworks([]);
                }}
                className="text-indigo-600 hover:underline dark:text-indigo-400"
              >
                切换账号
              </button>
            </div>

            {networks.length === 0 ? (
              <div className="rounded-xl border border-dashed border-zinc-300 p-6 text-center text-xs text-zinc-500 dark:border-zinc-800">
                当前账号暂无可加入的虚拟专网。
              </div>
            ) : (
              <div className="max-h-52 space-y-2 overflow-y-auto pr-1">
                {networks.map((net) => {
                  const selected = net.id === selectedNetworkId;
                  return (
                    <button
                      key={net.id}
                      type="button"
                      onClick={() => setSelectedNetworkId(net.id)}
                      className={`flex w-full items-center justify-between rounded-xl border p-3 text-left transition ${
                        selected
                          ? 'border-indigo-500 bg-indigo-500/10'
                          : 'border-zinc-200 bg-white hover:bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-950/60 dark:hover:bg-zinc-800/60'
                      }`}
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <NetworkIcon className="h-4 w-4 text-indigo-500" />
                          <span className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
                            {net.name}
                          </span>
                          <Badge tone={net.driver_type === 'headscale' ? 'accent' : 'neutral'}>
                            {formatDriverBadge(net.driver_type)}
                          </Badge>
                          <Badge tone="neutral">{net.cidr_v4}</Badge>
                        </div>
                        <p className="text-xs text-zinc-500 dark:text-zinc-400">
                          入口 Endpoint: {net.public_endpoint} · 在线设备 {net.online_peer_count}/{net.peer_count}
                        </p>
                      </div>
                      <StatusDot state={net.node_connected ? 'online' : 'warning'} />
                    </button>
                  );
                })}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              {canClose && (
                <Button type="button" variant="secondary" onClick={onClose} disabled={enrolling}>
                  取消
                </Button>
              )}
              <Button
                type="button"
                loading={enrolling}
                disabled={!selectedNetworkId}
                onClick={handleRegisterSelectedNetwork}
              >
                一键注册并接入该专网
              </Button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
