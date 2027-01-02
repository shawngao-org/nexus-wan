import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppState,
  Image,
  Linking,
  Pressable,
  StatusBar,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import brandLogo from './assets/logo.png';
import {
  NEXUSWAN_VERSION,
  NexusAPIError,
  createEmptyTunnelMetrics,
} from '@nexuswan/shared';
import { EnrollSheet } from './components/EnrollSheet';
import { Icon, type IconName } from './components/icons';
import { IconButton, ToastProvider, useToast } from './components/primitives';
import {
  createScopedApiClient,
  loadStoredActiveProfileId,
  loadStoredProfiles,
  mergePreservedMeshPeerEndpoints,
  saveStoredActiveProfileId,
  saveStoredProfiles,
  toPublicTunnelSpec,
  type EnrolledProfile,
} from './lib/mobile-store';
import {
  vpnBridge,
  type MobileHostInfo,
  type TunnelLiveMetrics,
  type VpnStatusReport,
} from './lib/native-vpn';
import { ConnectionView } from './screens/ConnectionView';
import { PeersView } from './screens/PeersView';
import { ProfilesSettingsView } from './screens/ProfilesSettingsView';
import { QuotaView } from './screens/QuotaView';
import { ThemeProvider, useAppTheme } from './theme/theme';

type NavTab = 'connect' | 'peers' | 'quota' | 'settings';

function MobileWorkspace() {
  const { colors, safe } = useAppTheme();
  const toast = useToast();

  const [hydrated, setHydrated] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>('connect');
  const [hostInfo, setHostInfo] = useState<MobileHostInfo>({
    device_name: 'Android',
    device_os: 'android',
    app_version: NEXUSWAN_VERSION,
  });

  const [profiles, setProfiles] = useState<EnrolledProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [vpnStatus, setVpnStatus] = useState<VpnStatusReport>({
    prepared: false,
    connected: false,
    active_profile_id: null,
    active_network_name: null,
    interface_name: null,
    assigned_ip: null,
    last_error: null,
  });
  const [metrics, setMetrics] = useState<TunnelLiveMetrics>(createEmptyTunnelMetrics);

  const [enrollOpen, setEnrollOpen] = useState(false);
  const [deepLinkUri, setDeepLinkUri] = useState('');
  const [toggling, setToggling] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const syncInFlightRef = useRef(false);
  const postConnectSyncTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (postConnectSyncTimerRef.current) {
        clearTimeout(postConnectSyncTimerRef.current);
      }
    };
  }, []);

  const activeProfile = useMemo(
    () =>
      profiles.find((p) => p.profile_id === activeProfileId) ??
      profiles[0] ??
      null,
    [profiles, activeProfileId],
  );

  const activeProfileRef = useRef<EnrolledProfile | null>(null);
  activeProfileRef.current = activeProfile;

  const vpnStatusRef = useRef<VpnStatusReport>(vpnStatus);
  vpnStatusRef.current = vpnStatus;
  const metricsRef = useRef<TunnelLiveMetrics>(metrics);
  metricsRef.current = metrics;

  const isCurrentConnected = Boolean(
    vpnStatus.connected &&
      activeProfile &&
      vpnStatus.active_profile_id === activeProfile.profile_id,
  );

  const persistProfiles = useCallback((next: EnrolledProfile[]) => {
    setProfiles(next);
    void saveStoredProfiles(next);
  }, []);

  const selectActiveId = useCallback((id: string | null) => {
    setActiveProfileId(id);
    void saveStoredActiveProfileId(id);
  }, []);

  // Hydrate native host info, persisted profiles, VPN runtime status, and initial deep link
  useEffect(() => {
    void (async () => {
      const [info, savedProfiles, savedActiveId, status, initialUrl] =
        await Promise.all([
          vpnBridge.getHostInfo(),
          loadStoredProfiles(),
          loadStoredActiveProfileId(),
          vpnBridge.getVpnStatus(),
          Linking.getInitialURL().catch(() => null),
        ]);

      setHostInfo(info);
      setProfiles(savedProfiles);
      setVpnStatus(status);

      const resolvedId =
        status.active_profile_id &&
        savedProfiles.some((p) => p.profile_id === status.active_profile_id)
          ? status.active_profile_id
          : savedActiveId &&
              savedProfiles.some((p) => p.profile_id === savedActiveId)
            ? savedActiveId
            : savedProfiles[0]?.profile_id ?? null;

      setActiveProfileId(resolvedId);

      if (initialUrl && /^nexuswan:\/\//i.test(initialUrl)) {
        setDeepLinkUri(initialUrl);
        setEnrollOpen(true);
      } else if (savedProfiles.length === 0) {
        setEnrollOpen(true);
      }
      setHydrated(true);
    })();
  }, []);

  // Subscribe to incoming `nexuswan://enroll?...` deep links while app is alive
  useEffect(() => {
    const sub = Linking.addEventListener('url', ({ url }) => {
      if (url && /^nexuswan:\/\//i.test(url)) {
        setDeepLinkUri(url);
        setEnrollOpen(true);
      }
    });
    return () => sub.remove();
  }, []);

  // Control-plane hot-sync engine (updates routes, DNS, peer directory, and quota with 0ms interruption)
  const syncProfile = useCallback(
    async (target: EnrolledProfile, manual = false, overrideConnected?: boolean) => {
      if (syncInFlightRef.current) return;
      syncInFlightRef.current = true;
      if (manual) setSyncing(true);

      try {
        const api = createScopedApiClient(target.server_url);
        const queryVer = manual ? 0 : target.config.config_version;
        const liveVpn = vpnStatusRef.current;
        const isTunnelActive =
          typeof overrideConnected === 'boolean'
            ? overrideConnected
            : Boolean(liveVpn.connected && liveVpn.active_profile_id === target.profile_id);
        const isMesh = target.config.driver_type === 'headscale';
        const res = await api.syncClientTunnel(
          target.device_token,
          queryVer,
          isTunnelActive,
          isMesh
            ? {
                topologyHash: manual ? undefined : target.config.topology_hash,
                discoKey: isTunnelActive ? metricsRef.current.disco_public_key ?? undefined : undefined,
                endpoints: isTunnelActive ? metricsRef.current.discovered_endpoints : undefined,
              }
            : undefined,
        );

        let nextConfig = target.config;
        let configChanged = false;
        let topologyChanged = false;
        if (!res.up_to_date && res.config) {
          const merged = mergePreservedMeshPeerEndpoints(res.config, target.config);
          configChanged =
            merged.config_version !== target.config.config_version ||
            JSON.stringify(merged.gateway.allowed_ips) !==
              JSON.stringify(target.config.gateway.allowed_ips) ||
            JSON.stringify(merged.interface.dns) !==
              JSON.stringify(target.config.interface.dns);
          topologyChanged =
            (merged.topology_hash || '') !== (target.config.topology_hash || '');
          nextConfig = merged;
        }

        const updated: EnrolledProfile = {
          ...target,
          config: nextConfig,
          quota_snapshot: res.quota_snapshot ?? target.quota_snapshot,
          lan_peers: res.lan_peers ?? target.lan_peers,
          last_synced_at: new Date().toISOString(),
        };

        setProfiles((prev) => {
          const next = prev.map((p) =>
            p.profile_id === updated.profile_id ? updated : p,
          );
          void saveStoredProfiles(next);
          return next;
        });

        if (updated.quota_snapshot.status !== 'active') {
          if (
            vpnStatusRef.current.connected &&
            vpnStatusRef.current.active_profile_id === target.profile_id
          ) {
            const st = await vpnBridge.disconnectTunnel();
            vpnStatusRef.current = st;
            setVpnStatus(st);
            void api.disconnectClientTunnel(target.device_token).catch(() => undefined);
            toast.error('专网连接已暂停', '流量配额耗尽或账号已到期');
          }
          return;
        }

        if (
          (configChanged || topologyChanged) &&
          vpnStatusRef.current.connected &&
          vpnStatusRef.current.active_profile_id === target.profile_id
        ) {
          const st = await vpnBridge.hotReloadTunnel(
            target.profile_id,
            toPublicTunnelSpec(nextConfig),
          );
          vpnStatusRef.current = st;
          setVpnStatus(st);
          if (configChanged) {
            toast.success(`路由配置已热更新至 v${nextConfig.config_version}`);
          }
        } else if (manual) {
          toast.success('已同步最新路由与节点状态');
        }
      } catch (err) {
        if (err instanceof NexusAPIError && err.code === 'CLIENT_TOKEN_REVOKED') {
          if (
            vpnStatusRef.current.connected &&
            vpnStatusRef.current.active_profile_id === target.profile_id
          ) {
            const st = await vpnBridge.disconnectTunnel();
            vpnStatusRef.current = st;
            setVpnStatus(st);
          }
          toast.error('设备凭证已失效', '该设备可能已在管理面板中被移除');
        } else if (manual) {
          toast.error(
            '同步失败',
            err instanceof Error ? err.message : '请检查控制端网络连通性',
          );
        }
      } finally {
        syncInFlightRef.current = false;
        if (manual) setSyncing(false);
      }
    },
    [toast],
  );

  // Subscribe to native Android VpnService broadcasts & trigger instant sync on foreground resume
  useEffect(() => {
    const unsubVpn = vpnBridge.onStateChanged((nextStatus) => {
      vpnStatusRef.current = nextStatus;
      setVpnStatus(nextStatus);
      if (!nextStatus.connected) {
        setMetrics(createEmptyTunnelMetrics());
      }
    });

    const appSub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        void vpnBridge.getVpnStatus().then((st) => {
          vpnStatusRef.current = st;
          setVpnStatus(st);
          if (activeProfileRef.current) {
            const activeNow = Boolean(
              st.connected && st.active_profile_id === activeProfileRef.current.profile_id,
            );
            void syncProfile(activeProfileRef.current, false, activeNow);
          }
        });
      }
    });

    return () => {
      unsubVpn();
      appSub.remove();
    };
  }, [syncProfile]);

  // 1-second live telemetry polling while VPN tunnel is active
  useEffect(() => {
    if (!vpnStatus.connected) {
      setMetrics(createEmptyTunnelMetrics());
      return;
    }
    let mounted = true;
    const sample = async () => {
      const m = await vpnBridge.getLiveMetrics();
      if (mounted) setMetrics(m);
    };
    void sample();
    const timer = setInterval(() => void sample(), 1000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, [vpnStatus.connected]);

  // Automatic 10s periodic background hot-sync while foregrounded
  useEffect(() => {
    if (!activeProfile) return;
    const intervalMs =
      Math.min(15, Math.max(5, activeProfile.sync_interval_sec || 10)) * 1000;
    const timer = setInterval(() => {
      void syncProfile(activeProfile, false);
    }, intervalMs);
    return () => clearInterval(timer);
  }, [activeProfile, syncProfile]);

  const handleToggleConnect = async () => {
    if (!activeProfile) {
      setEnrollOpen(true);
      return;
    }

    setToggling(true);
    if (postConnectSyncTimerRef.current) {
      clearTimeout(postConnectSyncTimerRef.current);
      postConnectSyncTimerRef.current = null;
    }
    try {
      if (isCurrentConnected) {
        const st = await vpnBridge.disconnectTunnel();
        vpnStatusRef.current = st;
        setVpnStatus(st);
        void createScopedApiClient(activeProfile.server_url)
          .disconnectClientTunnel(activeProfile.device_token)
          .catch(() => undefined);
        toast.info('专网隧道已断开');
      } else {
        if (activeProfile.quota_snapshot.status !== 'active') {
          setActiveTab('quota');
          toast.error('当前账号配额受限，请先核销续期');
          return;
        }
        const st = await vpnBridge.connectTunnel(
          activeProfile.profile_id,
          toPublicTunnelSpec(activeProfile.config),
        );
        vpnStatusRef.current = st;
        setVpnStatus(st);
        if (st.connected) {
          toast.success(`已连接至「${activeProfile.config.network_name}」`);
          void syncProfile(activeProfile, false, true);
          if (activeProfile.config.driver_type === 'headscale') {
            postConnectSyncTimerRef.current = setTimeout(() => {
              postConnectSyncTimerRef.current = null;
              void syncProfile(activeProfile, false);
            }, 1500);
          }
        }
      }
    } catch (err) {
      toast.error(
        isCurrentConnected ? '断开连接失败' : '建立连接失败',
        err instanceof Error ? err.message : '请检查系统 VPN 授权',
      );
    } finally {
      setToggling(false);
    }
  };

  const handleEnrolled = async (newProfile: EnrolledProfile) => {
    const filtered = profiles.filter(
      (p) =>
        !(
          p.server_url === newProfile.server_url &&
          p.config.network_id === newProfile.config.network_id
        ),
    );
    const nextList = [newProfile, ...filtered];
    persistProfiles(nextList);
    selectActiveId(newProfile.profile_id);
    setEnrollOpen(false);
    setActiveTab('connect');
    toast.success(`已接入专网「${newProfile.config.network_name}」`);

    try {
      setToggling(true);
      const st = await vpnBridge.connectTunnel(
        newProfile.profile_id,
        toPublicTunnelSpec(newProfile.config),
      );
      setVpnStatus(st);
    } catch {
      // User can tap Connect manually if VPN consent was deferred
    } finally {
      setToggling(false);
    }
  };

  const handleSelectProfile = async (profileId: string) => {
    if (profileId === activeProfile?.profile_id) {
      setActiveTab('connect');
      return;
    }
    const target = profiles.find((p) => p.profile_id === profileId);
    if (!target) return;

    selectActiveId(profileId);
    setActiveTab('connect');

    if (vpnStatus.connected && vpnStatus.active_profile_id !== profileId) {
      try {
        setToggling(true);
        const st = await vpnBridge.connectTunnel(
          target.profile_id,
          toPublicTunnelSpec(target.config),
        );
        setVpnStatus(st);
        toast.success(`已切换连接至「${target.config.network_name}」`);
      } catch (err) {
        toast.error(
          '切换隧道失败',
          err instanceof Error ? err.message : '请手动点击连接',
        );
      } finally {
        setToggling(false);
      }
    }
  };

  const handleDeleteProfile = async (profileId: string) => {
    const target = profiles.find((p) => p.profile_id === profileId);
    if (vpnStatus.connected && vpnStatus.active_profile_id === profileId) {
      const st = await vpnBridge.disconnectTunnel();
      vpnStatusRef.current = st;
      setVpnStatus(st);
      if (target) {
        void createScopedApiClient(target.server_url)
          .disconnectClientTunnel(target.device_token)
          .catch(() => undefined);
      }
    }
    await vpnBridge.deleteKeypair(profileId);
    const remaining = profiles.filter((p) => p.profile_id !== profileId);
    persistProfiles(remaining);
    if (activeProfileId === profileId) {
      selectActiveId(remaining[0]?.profile_id ?? null);
    }
    toast.info('已移除专网配置与本地密钥');
  };

  const handleCopyText = async (text: string, label: string) => {
    const ok = await vpnBridge.clipboardWrite(text);
    if (ok) {
      toast.success(`已复制${label}`, text);
    }
  };

  const triggerManualRefresh = useCallback(() => {
    if (activeProfileRef.current) {
      void syncProfile(activeProfileRef.current, true);
    }
  }, [syncProfile]);

  const navItems: Array<{
    key: NavTab;
    label: string;
    icon: IconName;
    badge?: number;
  }> = [
    {
      key: 'connect',
      label: '连接',
      icon: vpnStatus.connected ? 'shield-check' : 'shield',
    },
    {
      key: 'peers',
      label: '节点',
      icon: 'users',
      badge: activeProfile ? activeProfile.lan_peers.length : undefined,
    },
    { key: 'quota', label: '配额', icon: 'gauge' },
    { key: 'settings', label: '设置', icon: 'settings' },
  ];

  return (
    <View
      style={[
        styles.root,
        {
          backgroundColor: colors.bg,
          paddingLeft: safe.horizontal,
          paddingRight: safe.horizontal,
        },
      ]}
    >
      <StatusBar
        translucent
        backgroundColor="transparent"
        barStyle={colors.isDark ? 'light-content' : 'dark-content'}
      />

      {/* Safe-Area Top Header Bar */}
      <View
        style={[
          styles.appBar,
          {
            paddingTop: safe.top,
            backgroundColor: colors.surface,
            borderBottomColor: colors.borderSubtle,
          },
        ]}
      >
        <View style={styles.brandRow}>
          <Image
            source={brandLogo}
            style={{ width: 32, height: 32 }}
            resizeMode="contain"
          />
          <View style={{ gap: 1 }}>
            <Text style={[styles.brandName, { color: colors.text }]}>
              NexusWAN
            </Text>
            <View style={styles.statusSubRow}>
              <View
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: 3,
                  backgroundColor: vpnStatus.connected
                    ? colors.success
                    : colors.textMuted,
                }}
              />
              <Text
                style={{
                  fontSize: 11.5,
                  fontWeight: '600',
                  color: vpnStatus.connected
                    ? colors.success
                    : colors.textMuted,
                }}
              >
                {vpnStatus.connected
                  ? `VPN 保护中${vpnStatus.assigned_ip ? ` · ${vpnStatus.assigned_ip}` : ''}`
                  : '未连接'}
              </Text>
            </View>
          </View>
        </View>

        <View style={styles.headerActions}>
          {activeProfile ? (
            <IconButton
              icon="refresh"
              loading={syncing}
              onPress={triggerManualRefresh}
            />
          ) : null}
          {/* Hide duplicate '+' icon on Settings tab where '+ 新增专网' CTA sits directly below */}
          {activeTab !== 'settings' ? (
            <IconButton
              icon="plus"
              active={profiles.length === 0}
              onPress={() => setEnrollOpen(true)}
            />
          ) : null}
        </View>
      </View>

      {/* Main Screen Content */}
      <View style={{ flex: 1 }}>
        {activeTab === 'connect' ? (
          <ConnectionView
            profile={activeProfile}
            isConnected={isCurrentConnected}
            toggling={toggling}
            refreshing={syncing}
            metrics={metrics}
            onToggleConnect={() => void handleToggleConnect()}
            onRefresh={triggerManualRefresh}
            onCopyText={(t, l) => void handleCopyText(t, l)}
            onOpenEnroll={() => setEnrollOpen(true)}
            onOpenQuotaTab={() => setActiveTab('quota')}
            onOpenProfilesTab={() => setActiveTab('settings')}
          />
        ) : activeTab === 'peers' ? (
          <PeersView
            profile={activeProfile}
            isConnected={isCurrentConnected}
            refreshing={syncing}
            onRefresh={triggerManualRefresh}
            onCopyText={(t, l) => void handleCopyText(t, l)}
          />
        ) : activeTab === 'quota' ? (
          <QuotaView
            profile={activeProfile}
            refreshing={syncing}
            onRefresh={triggerManualRefresh}
            onRedeemed={async () => {
              if (activeProfile) {
                await syncProfile(activeProfile, true);
              }
            }}
          />
        ) : (
          <ProfilesSettingsView
            profiles={profiles}
            activeProfileId={activeProfile?.profile_id ?? null}
            connectedProfileId={vpnStatus.active_profile_id}
            hostInfo={hostInfo}
            onSelectProfile={(id) => void handleSelectProfile(id)}
            onDeleteProfile={(id) => void handleDeleteProfile(id)}
            onOpenEnroll={() => setEnrollOpen(true)}
            onCopyText={(t, l) => void handleCopyText(t, l)}
          />
        )}
      </View>

      {/* Safe-Area Bottom Navigation Bar */}
      <View
        style={[
          styles.tabBar,
          {
            paddingBottom: safe.bottom,
            backgroundColor: colors.surface,
            borderTopColor: colors.borderSubtle,
          },
        ]}
      >
        {navItems.map((tab) => {
          const active = tab.key === activeTab;
          const fg = active ? colors.primaryText : colors.textMuted;
          return (
            <Pressable
              key={tab.key}
              onPress={() => setActiveTab(tab.key)}
              style={({ pressed }) => [
                styles.tabItem,
                { opacity: pressed ? 0.78 : 1 },
              ]}
            >
              <View style={styles.tabIconStage}>
                {/* collapsable={false} + explicit transparent background + exact half-height radius prevents Android dynamic-style rectangle bug */}
                <View
                  collapsable={false}
                  style={[
                    styles.tabIconCapsule,
                    {
                      backgroundColor: active
                        ? colors.primarySoft
                        : 'transparent',
                    },
                  ]}
                >
                  <Icon
                    name={tab.icon}
                    size={19}
                    color={fg}
                    strokeWidth={active ? 2.3 : 1.9}
                  />
                </View>

                {tab.badge != null && tab.badge > 0 ? (
                  <View
                    collapsable={false}
                    style={[
                      styles.tabCountBadge,
                      {
                        backgroundColor: active
                          ? colors.primary
                          : colors.isDark
                            ? '#282E45'
                            : '#E4E8FF',
                        borderColor: colors.surface,
                      },
                    ]}
                  >
                    <Text
                      style={{
                        fontSize: 9.5,
                        fontWeight: '700',
                        color: active ? '#FFFFFF' : colors.primaryText,
                      }}
                    >
                      {tab.badge > 99 ? '99+' : tab.badge}
                    </Text>
                  </View>
                ) : null}
              </View>

              <Text
                style={{
                  fontSize: 11.5,
                  fontWeight: active ? '700' : '500',
                  color: active ? colors.primaryText : colors.textSecondary,
                }}
              >
                {tab.label}
              </Text>
            </Pressable>
          );
        })}
      </View>

      {/* Enrollment Onboarding Bottom Sheet */}
      {hydrated ? (
        <EnrollSheet
          visible={enrollOpen}
          canClose={profiles.length > 0 || Boolean(deepLinkUri) || enrollOpen}
          hostInfo={hostInfo}
          defaultServerUrl={activeProfile?.server_url || ''}
          deepLinkUri={deepLinkUri}
          onConsumeDeepLink={() => setDeepLinkUri('')}
          onClose={() => setEnrollOpen(false)}
          onEnrolled={(p) => void handleEnrolled(p)}
        />
      ) : null}
    </View>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <MobileWorkspace />
      </ToastProvider>
    </ThemeProvider>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
  },
  appBar: {
    paddingHorizontal: 18,
    paddingBottom: 12,
    borderBottomWidth: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  brandRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 11,
  },
  logoEmblem: {
    width: 36,
    height: 36,
    borderRadius: 11,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  brandName: {
    fontSize: 16.5,
    fontWeight: '800',
    letterSpacing: 0.2,
  },
  statusSubRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
  },
  headerActions: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  tabBar: {
    paddingTop: 7,
    paddingHorizontal: 10,
    borderTopWidth: 1,
    flexDirection: 'row',
    alignItems: 'center',
  },
  tabItem: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: 3,
  },
  tabIconStage: {
    width: 58,
    height: 32,
    alignItems: 'center',
    justifyContent: 'center',
  },
  tabIconCapsule: {
    width: 54,
    height: 30,
    borderRadius: 15,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  tabCountBadge: {
    position: 'absolute',
    top: -2,
    right: 1,
    minWidth: 17,
    height: 17,
    paddingHorizontal: 4,
    borderRadius: 8.5,
    borderWidth: 1.5,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
});
