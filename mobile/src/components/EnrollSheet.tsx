import React, { useEffect, useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { formatDriverBadge, NexusAPIError, type Network } from '@nexuswan/shared';
import {
  ActionButton,
  BottomSheet,
  Card,
  SegmentedControl,
  StatusBadge,
  StatusDot,
  TextField,
  useToast,
} from './primitives';
import {
  createScopedApiClient,
  generateProfileId,
  normalizeServerUrl,
  parseEnrollInput,
  type EnrolledProfile,
} from '../lib/mobile-store';
import { vpnBridge, type MobileHostInfo } from '../lib/native-vpn';
import { useAppTheme } from '../theme/theme';

type EnrollMode = 'token' | 'account';

export function EnrollSheet({
  visible,
  canClose,
  hostInfo,
  defaultServerUrl = '',
  deepLinkUri = '',
  onConsumeDeepLink,
  onClose,
  onEnrolled,
}: {
  visible: boolean;
  canClose: boolean;
  hostInfo: MobileHostInfo;
  defaultServerUrl?: string;
  deepLinkUri?: string;
  onConsumeDeepLink?: () => void;
  onClose: () => void;
  onEnrolled: (profile: EnrolledProfile) => void;
}) {
  const { colors } = useAppTheme();
  const toast = useToast();

  const [mode, setMode] = useState<EnrollMode>('token');
  const [serverUrl, setServerUrl] = useState(defaultServerUrl || '');
  const [deviceName, setDeviceName] = useState(hostInfo.device_name);

  // Token mode
  const [rawTokenInput, setRawTokenInput] = useState('');
  const [enrolling, setEnrolling] = useState(false);

  // Account login mode
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [selectedNetworkId, setSelectedNetworkId] = useState('');
  const [loadingNetworks, setLoadingNetworks] = useState(false);

  useEffect(() => {
    if (hostInfo.device_name) {
      setDeviceName(hostInfo.device_name);
    }
  }, [hostInfo.device_name]);

  useEffect(() => {
    if (defaultServerUrl && !serverUrl) {
      setServerUrl(defaultServerUrl);
    }
  }, [defaultServerUrl, serverUrl]);

  useEffect(() => {
    if (deepLinkUri) {
      setMode('token');
      setRawTokenInput(deepLinkUri);
      const parsed = parseEnrollInput(deepLinkUri, serverUrl);
      if (parsed.serverUrl) {
        setServerUrl(parsed.serverUrl);
      }
      onConsumeDeepLink?.();
    }
  }, [deepLinkUri, onConsumeDeepLink, serverUrl]);

  const handleTokenInputChange = (val: string) => {
    setRawTokenInput(val);
    if (/^(nexuswan:\/\/|https?:\/\/)/i.test(val.trim())) {
      const parsed = parseEnrollInput(val, serverUrl);
      if (parsed.serverUrl) {
        setServerUrl(parsed.serverUrl);
      }
    }
  };

  const handlePasteClipboard = async () => {
    const text = (await vpnBridge.clipboardRead()).trim();
    if (!text) {
      toast.info('剪贴板为空');
      return;
    }
    handleTokenInputChange(text);
    toast.success('已填入剪贴板凭证');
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
      // Initial LAN directory fetch is best-effort
    }

    const now = new Date().toISOString();
    const profile: EnrolledProfile = {
      profile_id: profileId,
      server_url: normalizedServer,
      device_name: cleanDeviceName,
      device_os: 'android',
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

    setRawTokenInput('');
    setPassword('');
    setMfaRequired(false);
    setMfaCode('');
    setSessionToken(null);
    setNetworks([]);
    onEnrolled(profile);
  };

  const handleEnrollByToken = async () => {
    const parsed = parseEnrollInput(rawTokenInput, serverUrl);
    if (!parsed.serverUrl) {
      toast.error('请填写控制端服务器地址');
      return;
    }
    if (!parsed.enrollToken) {
      toast.error('请粘贴接入链接或接入码');
      return;
    }
    const cleanName = deviceName.trim() || hostInfo.device_name || 'Android';

    setEnrolling(true);
    const profileId = generateProfileId();
    try {
      const publicKey = await vpnBridge.ensureKeypair(profileId);
      const api = createScopedApiClient(parsed.serverUrl);
      const res = await api.enrollClientWithToken({
        enroll_token: parsed.enrollToken,
        device_name: cleanName,
        device_os: 'android',
        public_key: publicKey,
      });
      await finalizeEnrollment(profileId, parsed.serverUrl, publicKey, cleanName, res);
    } catch (err) {
      await vpnBridge.deleteKeypair(profileId);
      toast.error('接入失败', err instanceof Error ? err.message : '请检查服务器地址或接入码');
    } finally {
      setEnrolling(false);
    }
  };

  const handleLoginFetchNetworks = async () => {
    const normalized = normalizeServerUrl(serverUrl);
    if (!normalized) {
      toast.error('请输入控制端地址');
      return;
    }
    if (!username.trim() || !password) {
      toast.error('请输入用户名和密码');
      return;
    }

    setLoadingNetworks(true);
    try {
      const loginClient = createScopedApiClient(normalized);
      const tokens = await loginClient.login(username.trim(), password, mfaCode.trim() || undefined);
      const authedClient = createScopedApiClient(normalized, tokens.access_token);
      const allNets = await authedClient.listNetworks();
      const activeNets = allNets.filter(
        (n) => (n.driver_type === 'wireguard' || n.driver_type === 'headscale') && n.status === 'active',
      );
      setMfaRequired(false);
      setMfaCode('');
      setSessionToken(tokens.access_token);
      setNetworks(activeNets);
      setSelectedNetworkId(activeNets[0]?.id || '');

      if (activeNets.length === 0) {
        toast.info('当前账号下暂无可用的活跃专网');
      }
    } catch (err) {
      if (err instanceof NexusAPIError && err.code === 'MFA_REQUIRED') {
        setMfaRequired(true);
        toast.info('请输入两步验证码或恢复码');
        return;
      }
      toast.error('登录失败', err instanceof Error ? err.message : '请检查地址或账号密码');
    } finally {
      setLoadingNetworks(false);
    }
  };

  const handleRegisterSelectedNetwork = async () => {
    if (!sessionToken || !selectedNetworkId) return;
    const normalized = normalizeServerUrl(serverUrl);
    const cleanName = deviceName.trim() || hostInfo.device_name || 'Android';

    setEnrolling(true);
    const profileId = generateProfileId();
    try {
      const publicKey = await vpnBridge.ensureKeypair(profileId);
      const api = createScopedApiClient(normalized, sessionToken);
      const res = await api.registerClientByLogin(selectedNetworkId, {
        device_name: cleanName,
        device_os: 'android',
        public_key: publicKey,
      });
      await finalizeEnrollment(profileId, normalized, publicKey, cleanName, res);
    } catch (err) {
      await vpnBridge.deleteKeypair(profileId);
      toast.error('注册设备失败', err instanceof Error ? err.message : '请检查账号设备数配额');
    } finally {
      setEnrolling(false);
    }
  };

  return (
    <BottomSheet
      visible={visible}
      title="接入虚拟专网"
      canClose={canClose}
      onClose={onClose}
    >
      <SegmentedControl<EnrollMode>
        options={[
          { key: 'token', label: '接入码 / 链接', icon: 'key' },
          { key: 'account', label: '账号登录', icon: 'users' },
        ]}
        value={mode}
        onChange={setMode}
      />

      <TextField
        label="控制端地址"
        leadingIcon="globe"
        placeholder="例如 http://192.168.100.104:8090"
        autoCapitalize="none"
        autoCorrect={false}
        keyboardType="url"
        value={serverUrl}
        onChangeText={setServerUrl}
      />

      <TextField
        label="本机设备名称"
        leadingIcon="smartphone"
        placeholder="例如 Xiaomi-15"
        value={deviceName}
        onChangeText={setDeviceName}
      />

      {mode === 'token' ? (
        <View style={{ gap: 15 }}>
          <TextField
            label="接入链接或一次性接入码"
            leadingIcon="key"
            placeholder="nexuswan://enroll?... 或 nxwe_... / nxwts_..."
            autoCapitalize="none"
            autoCorrect={false}
            value={rawTokenInput}
            onChangeText={handleTokenInputChange}
            rightActionLabel="粘贴"
            rightActionIcon="copy"
            onRightActionPress={() => void handlePasteClipboard()}
          />
          <View style={styles.footerRow}>
            {canClose ? (
              <ActionButton
                label="取消"
                variant="secondary"
                onPress={onClose}
                style={{ flex: 1 }}
              />
            ) : null}
            <ActionButton
              label="验证并接入"
              icon="check"
              loading={enrolling}
              onPress={() => void handleEnrollByToken()}
              style={{ flex: 2 }}
            />
          </View>
        </View>
      ) : !sessionToken ? (
        <View style={{ gap: 15 }}>
          <TextField
            label="用户名"
            leadingIcon="users"
            placeholder="输入登录账号"
            autoCapitalize="none"
            autoCorrect={false}
            value={username}
            onChangeText={setUsername}
          />
          <TextField
            label="登录密码"
            leadingIcon="lock"
            placeholder="输入登录密码"
            secureTextEntry
            value={password}
            onChangeText={setPassword}
          />
          {mfaRequired ? (
            <TextField
              label="两步验证码或恢复码"
              leadingIcon="shield"
              placeholder="输入 6 位动态验证码或恢复码"
              autoCapitalize="characters"
              autoCorrect={false}
              value={mfaCode}
              onChangeText={setMfaCode}
            />
          ) : null}
          <View style={styles.footerRow}>
            {canClose ? (
              <ActionButton
                label="取消"
                variant="secondary"
                onPress={onClose}
                style={{ flex: 1 }}
              />
            ) : null}
            <ActionButton
              label="登录并获取专网"
              loading={loadingNetworks}
              onPress={() => void handleLoginFetchNetworks()}
              style={{ flex: 2 }}
            />
          </View>
        </View>
      ) : (
        <View style={{ gap: 13 }}>
          <View style={styles.accountBar}>
            <Text style={{ fontSize: 13, color: colors.textSecondary }}>
              已登录: <Text style={{ color: colors.text, fontWeight: '700' }}>{username}</Text>
            </Text>
            <Pressable
              onPress={() => {
                setSessionToken(null);
                setNetworks([]);
              }}
            >
              <Text style={{ fontSize: 12.5, color: colors.primaryText, fontWeight: '600' }}>
                切换账号
              </Text>
            </Pressable>
          </View>

          {networks.length === 0 ? (
            <Card>
              <Text style={{ fontSize: 13, color: colors.textMuted, textAlign: 'center' }}>
                当前账号暂无可加入的专网
              </Text>
            </Card>
          ) : (
            <View style={{ gap: 9 }}>
              {networks.map((net) => {
                const selected = net.id === selectedNetworkId;
                return (
                  <Pressable
                    key={net.id}
                    collapsable={false}
                    onPress={() => setSelectedNetworkId(net.id)}
                    style={[
                      styles.networkOption,
                      {
                        backgroundColor: selected ? colors.primarySoft : colors.surfaceMuted,
                        borderColor: selected ? colors.primary : colors.border,
                      },
                    ]}
                  >
                    <View style={{ gap: 4, flex: 1 }}>
                      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
                        <StatusDot state={net.node_connected ? 'online' : 'warning'} />
                        <Text style={{ fontSize: 14, fontWeight: '700', color: colors.text }}>
                          {net.name}
                        </Text>
                        <StatusBadge
                          label={formatDriverBadge(net.driver_type)}
                          tone={net.driver_type === 'headscale' ? 'accent' : 'neutral'}
                        />
                      </View>
                      <Text style={{ fontSize: 12, color: colors.textMuted }}>
                        {net.cidr_v4} · {net.public_endpoint}
                      </Text>
                    </View>
                    <StatusBadge
                      label={`${net.online_peer_count}/${net.peer_count} 在线`}
                      tone={selected ? 'accent' : 'neutral'}
                    />
                  </Pressable>
                );
              })}
            </View>
          )}

          <ActionButton
            label="接入所选专网"
            icon="check"
            loading={enrolling}
            disabled={!selectedNetworkId}
            onPress={() => void handleRegisterSelectedNetwork()}
          />
        </View>
      )}
    </BottomSheet>
  );
}

const styles = StyleSheet.create({
  footerRow: {
    flexDirection: 'row',
    gap: 10,
    marginTop: 2,
  },
  accountBar: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  networkOption: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    borderWidth: 1,
    borderRadius: 15,
    padding: 13,
    gap: 10,
    overflow: 'hidden',
  },
});
