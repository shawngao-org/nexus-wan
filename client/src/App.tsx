import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Cpu,
  Plus,
  Power,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  NEXUSWAN_VERSION,
  createEmptyTunnelMetrics,
  formatBytes,
  formatDriverBadge,
  mergePreservedMeshPeerEndpoints,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  StatusDot,
  ThemeSwitcher,
  TrafficAreaChart,
  copyToClipboard,
  useToast,
  type DualSeriesPoint,
} from '@nexuswan/ui';
import { InspectorTabs } from './components/InspectorTabs';
import { OnboardingModal } from './components/OnboardingModal';
import { RedeemModal } from './components/RedeemModal';
import {
  createScopedApiClient,
  formatDurationClock,
  loadActiveProfileId,
  loadProfiles,
  saveActiveProfileId,
  saveProfiles,
  type EnrolledProfile,
} from './lib/profile-store';
import {
  isTauriRuntime,
  tauriBridge,
  toPublicTunnelSpec,
  type ClientHostInfo,
  type DaemonStatusReport,
  type TunnelLiveMetrics,
} from './lib/tauri-bridge';

const MAX_WAVEFORM_POINTS = 45;

function createEmptyWaveform(): DualSeriesPoint[] {
  return [
    { label: '45s 前', rx: 0, tx: 0 },
    { label: '现在', rx: 0, tx: 0 },
  ];
}

export function App() {
  const toast = useToast();
  const inTauri = isTauriRuntime();

  const [hostInfo, setHostInfo] = useState<ClientHostInfo>({
    device_name: 'NexusWAN-Desktop',
    device_os: 'macos',
    app_version: NEXUSWAN_VERSION,
  });

  const [profiles, setProfiles] = useState<EnrolledProfile[]>(() => loadProfiles());
  const [activeProfileId, setActiveProfileId] = useState<string | null>(() => {
    const saved = loadActiveProfileId();
    const initial = loadProfiles();
    if (saved && initial.some((p) => p.profile_id === saved)) return saved;
    return initial[0]?.profile_id ?? null;
  });

  const [daemonStatus, setDaemonStatus] = useState<DaemonStatusReport>({
    running: false,
    version: NEXUSWAN_VERSION,
    connected: false,
    active_profile_id: null,
    active_network_name: null,
    interface_name: null,
    assigned_ip: null,
  });

  const [metrics, setMetrics] = useState<TunnelLiveMetrics>(createEmptyTunnelMetrics);

  const [waveform, setWaveform] = useState<DualSeriesPoint[]>(createEmptyWaveform);
  const [installingDaemon, setInstallingDaemon] = useState(false);
  const [togglingTunnel, setTogglingTunnel] = useState(false);
  const [syncingNow, setSyncingNow] = useState(false);
  const [copiedSelfIp, setCopiedSelfIp] = useState(false);

  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(() => loadProfiles().length === 0);
  const [redeemOpen, setRedeemOpen] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  const activeProfile = useMemo(
    () => profiles.find((p) => p.profile_id === activeProfileId) ?? profiles[0] ?? null,
    [profiles, activeProfileId],
  );

  // Persist profiles & active selection cleanly
  const profilesRef = useRef(profiles);
  profilesRef.current = profiles;
  const activeProfileRef = useRef(activeProfile);
  activeProfileRef.current = activeProfile;
  const daemonStatusRef = useRef(daemonStatus);
  daemonStatusRef.current = daemonStatus;
  const metricsRef = useRef(metrics);
  metricsRef.current = metrics;
  const togglingTunnelRef = useRef(false);
  const postConnectSyncTimerRef = useRef<number | undefined>(undefined);
  const copySelfIpTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (postConnectSyncTimerRef.current !== undefined) {
        window.clearTimeout(postConnectSyncTimerRef.current);
      }
      if (copySelfIpTimerRef.current !== undefined) {
        window.clearTimeout(copySelfIpTimerRef.current);
      }
    };
  }, []);

  const setProfileSelfOnline = useCallback((profileId: string, online: boolean) => {
    setProfiles((prev) =>
      prev.map((item) =>
        item.profile_id === profileId
          ? {
              ...item,
              lan_peers: (item.lan_peers || []).map((peer) =>
                peer.peer_id === item.peer_id ? { ...peer, online } : peer,
              ),
            }
          : item,
      ),
    );
  }, []);

  useEffect(() => {
    saveProfiles(profiles);
  }, [profiles]);

  useEffect(() => {
    saveActiveProfileId(activeProfile?.profile_id ?? null);
  }, [activeProfile?.profile_id]);

  const isCurrentProfileConnected = Boolean(
    daemonStatus.connected &&
      activeProfile &&
      daemonStatus.active_profile_id === activeProfile.profile_id,
  );

  // 1-second live dataplane telemetry & throughput waveform poller while connected
  useEffect(() => {
    if (!daemonStatus.connected) {
      setMetrics(createEmptyTunnelMetrics());
      return;
    }

    let cancelled = false;
    const sampleOnce = async () => {
      const live = await tauriBridge.getLiveMetrics();
      if (cancelled) return;
      setMetrics(live);
      if (!live.connected) {
        const st = await tauriBridge.getDaemonStatus();
        if (!cancelled) setDaemonStatus(st);
        return;
      }
      const nowLabel = new Date().toLocaleTimeString('zh-CN', {
        hour12: false,
        minute: '2-digit',
        second: '2-digit',
      });
      setWaveform((prev) => {
        const next = [...prev, { label: nowLabel, rx: live.rx_bps, tx: live.tx_bps }];
        return next.slice(-MAX_WAVEFORM_POINTS);
      });
    };

    void sampleOnce();
    const timer = window.setInterval(sampleOnce, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [daemonStatus.connected]);

  // Core silent hot-sync logic against `/api/v1/client/tunnel/sync`
  const syncInFlightRef = useRef(false);
  const performProfileSync = useCallback(
    async (target: EnrolledProfile, manual = false, overrideConnected?: boolean) => {
      if (syncInFlightRef.current) return;
      syncInFlightRef.current = true;
      if (manual) setSyncingNow(true);

      try {
        const api = createScopedApiClient(target.server_url);
        const liveDaemon = daemonStatusRef.current;
        const isTunnelActive =
          typeof overrideConnected === 'boolean'
            ? overrideConnected
            : Boolean(liveDaemon.connected && liveDaemon.active_profile_id === target.profile_id);
        const isMesh = target.config.driver_type === 'headscale';
        const res = await api.syncClientTunnel(
          target.device_token,
          target.config.config_version,
          isTunnelActive,
          isMesh
            ? {
                topologyHash: target.config.topology_hash,
                discoKey: isTunnelActive ? metricsRef.current.disco_public_key ?? undefined : undefined,
                endpoints: isTunnelActive ? metricsRef.current.discovered_endpoints : undefined,
              }
            : undefined,
        );

        const rawNextConfig = !res.up_to_date && res.config ? res.config : target.config;
        const nextConfig = mergePreservedMeshPeerEndpoints(rawNextConfig, target.config);
        const versionChanged = nextConfig.config_version !== target.config.config_version;
        const topologyChanged =
          (nextConfig.topology_hash || '') !== (target.config.topology_hash || '');
        const nowIso = new Date().toISOString();

        setProfiles((prev) =>
          prev.map((item) =>
            item.profile_id === target.profile_id
              ? {
                  ...item,
                  config: nextConfig,
                  quota_snapshot: res.quota_snapshot,
                  lan_peers: res.lan_peers ?? item.lan_peers,
                  last_synced_at: nowIso,
                }
              : item,
          ),
        );

        // Enforce immediate tunnel teardown if account/peer became suspended or disabled
        if (
          res.quota_snapshot.status !== 'active' &&
          daemonStatusRef.current.connected &&
          daemonStatusRef.current.active_profile_id === target.profile_id
        ) {
          const st = await tauriBridge.disconnectTunnel();
          daemonStatusRef.current = st;
          setDaemonStatus(st);
          setMetrics(createEmptyTunnelMetrics());
          setWaveform(createEmptyWaveform());
          setProfileSelfOnline(target.profile_id, false);
          void api.disconnectClientTunnel(target.device_token).catch(() => undefined);
          toast.error('专网连接已自动暂停', '当前账号流量耗尽或订阅已到期，请核销兑换码后恢复连接');
          return;
        }

        // Seamless 0ms-disruption route/DNS/peer-topology hot-reload!
        if (
          (versionChanged || topologyChanged) &&
          daemonStatusRef.current.connected &&
          daemonStatusRef.current.active_profile_id === target.profile_id
        ) {
          const st = await tauriBridge.hotReloadTunnel(
            target.profile_id,
            toPublicTunnelSpec(nextConfig),
          );
          daemonStatusRef.current = st;
          setDaemonStatus(st);
          if (versionChanged) {
            toast.success(
              `隧道策略已无损热更新至 v${nextConfig.config_version}`,
              '最新子网路由与 DNS 已即时生效',
            );
          }
        } else if (manual) {
          toast.success('已同步最新专网状态与节点目录');
        }
      } catch (err) {
        if (manual) {
          toast.error('同步控制平面失败', err instanceof Error ? err.message : '请检查网络连通性');
        }
      } finally {
        syncInFlightRef.current = false;
        if (manual) setSyncingNow(false);
      }
    },
    [setProfileSelfOnline, toast],
  );

  // Automatic periodic hot-sync interval + instant sync when window regains focus
  useEffect(() => {
    if (!activeProfile) return;
    const intervalMs = Math.min(15, Math.max(5, activeProfile.sync_interval_sec || 10)) * 1000;
    const timer = window.setInterval(() => {
      void performProfileSync(activeProfile, false);
    }, intervalMs);
    const onFocus = () => {
      void performProfileSync(activeProfile, false);
    };
    window.addEventListener('focus', onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  }, [activeProfile, performProfileSync]);

  const notifyProfileDisconnected = useCallback(
    (target: EnrolledProfile, resyncAfter = true) => {
      setProfileSelfOnline(target.profile_id, false);
      void createScopedApiClient(target.server_url)
        .disconnectClientTunnel(target.device_token)
        .catch(() => undefined)
        .finally(() => {
          if (resyncAfter && profilesRef.current.some((p) => p.profile_id === target.profile_id)) {
            void performProfileSync(target, false, false);
          }
        });
    },
    [performProfileSync, setProfileSelfOnline],
  );

  const connectProfile = useCallback(
    async (target: EnrolledProfile) => {
      if (togglingTunnelRef.current) return;
      if (target.quota_snapshot.status !== 'active') {
        void tauriBridge.showMainWindow();
        toast.error('当前设备处于停机受限状态', '请先核销兑换码或联系专网管理员恢复配额');
        return;
      }

      togglingTunnelRef.current = true;
      setTogglingTunnel(true);
      try {
        if (
          inTauri &&
          (!daemonStatusRef.current.running || daemonStatusRef.current.needs_upgrade)
        ) {
          const st = await tauriBridge.installDaemon();
          daemonStatusRef.current = st;
          setDaemonStatus(st);
        }

        setMetrics(createEmptyTunnelMetrics());
        setWaveform(createEmptyWaveform());
        if (postConnectSyncTimerRef.current !== undefined) {
          window.clearTimeout(postConnectSyncTimerRef.current);
          postConnectSyncTimerRef.current = undefined;
        }
        const st = await tauriBridge.connectTunnel(
          target.profile_id,
          toPublicTunnelSpec(target.config),
        );
        daemonStatusRef.current = st;
        setDaemonStatus(st);
        setProfileSelfOnline(target.profile_id, st.connected);
        toast.success(
          `已连接「${target.config.network_name}」`,
          `虚拟网卡 ${st.interface_name || 'utun'} · 内网 IP ${st.assigned_ip || '-'}`,
        );
        void performProfileSync(target, false, st.connected);
        if (st.connected && target.config.driver_type === 'headscale') {
          postConnectSyncTimerRef.current = window.setTimeout(() => {
            postConnectSyncTimerRef.current = undefined;
            void performProfileSync(target, false);
          }, 1500);
        }
      } catch (err) {
        const freshStatus = await tauriBridge.getDaemonStatus();
        daemonStatusRef.current = freshStatus;
        setDaemonStatus(freshStatus);
        toast.error('隧道操作失败', err instanceof Error ? err.message : '请检查守护服务与网关连通性');
      } finally {
        togglingTunnelRef.current = false;
        setTogglingTunnel(false);
      }
    },
    [inTauri, performProfileSync, setProfileSelfOnline, toast],
  );

  // Initial host info, daemon status probe & system tray connect/disconnect listeners
  useEffect(() => {
    let mounted = true;
    tauriBridge.getHostInfo().then((info) => {
      if (mounted) setHostInfo(info);
    });
    tauriBridge.getDaemonStatus().then((st) => {
      if (mounted) {
        daemonStatusRef.current = st;
        setDaemonStatus(st);
        if (st.active_profile_id) {
          setActiveProfileId((prev) => prev ?? st.active_profile_id);
        }
      }
    });

    let unlistenDisconnect: (() => void) | undefined;
    let unlistenConnect: (() => void) | undefined;

    tauriBridge
      .onTrayDisconnected((disconnectedProfileId) => {
        const prevConnectedId =
          disconnectedProfileId ?? daemonStatusRef.current.active_profile_id;
        if (prevConnectedId) {
          const prof = profilesRef.current.find((p) => p.profile_id === prevConnectedId);
          if (prof) {
            notifyProfileDisconnected(prof, true);
          }
        }
        tauriBridge.getDaemonStatus().then((st) => {
          if (mounted) {
            daemonStatusRef.current = st;
            setDaemonStatus(st);
            setMetrics(createEmptyTunnelMetrics());
            setWaveform(createEmptyWaveform());
            toast.info('已从系统托盘断开虚拟专网隧道');
          }
        });
      })
      .then((fn) => {
        if (!mounted) {
          fn();
          return;
        }
        unlistenDisconnect = fn;
      });

    tauriBridge
      .onTrayConnectRequested(() => {
        const target = activeProfileRef.current ?? profilesRef.current[0] ?? null;
        if (!target) {
          void tauriBridge.showMainWindow();
          setOnboardingOpen(true);
          return;
        }
        void connectProfile(target);
      })
      .then((fn) => {
        if (!mounted) {
          fn();
          return;
        }
        unlistenConnect = fn;
      });

    return () => {
      mounted = false;
      unlistenDisconnect?.();
      unlistenConnect?.();
    };
  }, [connectProfile, notifyProfileDisconnected, toast]);

  const handleInstallDaemon = async () => {
    const wasUpgrade = Boolean(daemonStatusRef.current.running && daemonStatusRef.current.needs_upgrade);
    const reconnectTarget =
      daemonStatusRef.current.connected &&
      activeProfile &&
      daemonStatusRef.current.active_profile_id === activeProfile.profile_id
        ? activeProfile
        : null;

    setInstallingDaemon(true);
    try {
      const st = await tauriBridge.installDaemon();
      daemonStatusRef.current = st;
      setDaemonStatus(st);
      if (reconnectTarget) {
        toast.success('后台守护服务已完成热升级', '正在自动重连当前虚拟专网...');
        await connectProfile(reconnectTarget);
      } else {
        toast.success(
          wasUpgrade ? 'NexusWAN 后台守护服务已更新至最新内核' : 'NexusWAN 特权守护服务已激活',
          '现在可随时免密码一键开关虚拟专网',
        );
      }
    } catch (err) {
      toast.error('启用或更新守护服务失败', err instanceof Error ? err.message : '请确认已完成系统授权');
    } finally {
      setInstallingDaemon(false);
    }
  };

  const handleToggleConnection = async () => {
    if (!activeProfile) {
      setOnboardingOpen(true);
      return;
    }

    if (isCurrentProfileConnected) {
      if (togglingTunnelRef.current) return;
      togglingTunnelRef.current = true;
      setTogglingTunnel(true);
      if (postConnectSyncTimerRef.current !== undefined) {
        window.clearTimeout(postConnectSyncTimerRef.current);
        postConnectSyncTimerRef.current = undefined;
      }
      try {
        const st = await tauriBridge.disconnectTunnel();
        daemonStatusRef.current = st;
        setDaemonStatus(st);
        setMetrics(createEmptyTunnelMetrics());
        setWaveform(createEmptyWaveform());
        notifyProfileDisconnected(activeProfile, true);
        toast.info(`已断开专网「${activeProfile.config.network_name}」`);
      } catch (err) {
        const freshStatus = await tauriBridge.getDaemonStatus();
        daemonStatusRef.current = freshStatus;
        setDaemonStatus(freshStatus);
        toast.error('隧道操作失败', err instanceof Error ? err.message : '请检查守护服务与网关连通性');
      } finally {
        togglingTunnelRef.current = false;
        setTogglingTunnel(false);
      }
      return;
    }

    await connectProfile(activeProfile);
  };

  const handleProfileSwitch = async (nextId: string) => {
    if (nextId === activeProfile?.profile_id) return;
    setActiveProfileId(nextId);
    const target = profiles.find((p) => p.profile_id === nextId);
    if (target) {
      void performProfileSync(target, false);
    }
  };

  const handleDeleteActiveProfile = async () => {
    if (!activeProfile) return;
    const target = activeProfile;
    setConfirmDeleteOpen(false);

    if (daemonStatus.connected && daemonStatus.active_profile_id === target.profile_id) {
      if (postConnectSyncTimerRef.current !== undefined) {
        window.clearTimeout(postConnectSyncTimerRef.current);
        postConnectSyncTimerRef.current = undefined;
      }
      const st = await tauriBridge.disconnectTunnel();
      daemonStatusRef.current = st;
      setDaemonStatus(st);
      setMetrics(createEmptyTunnelMetrics());
      setWaveform(createEmptyWaveform());
      notifyProfileDisconnected(target, false);
    }
    await tauriBridge.deleteKeypair(target.profile_id).catch(() => {});

    const remaining = profiles.filter((p) => p.profile_id !== target.profile_id);
    setProfiles(remaining);
    setActiveProfileId(remaining[0]?.profile_id ?? null);
    toast.info(`已移除专网配置「${target.config.network_name}」及本机对应私钥`);
    if (remaining.length === 0) {
      setOnboardingOpen(true);
    }
  };

  const primaryAssignedIp =
    (isCurrentProfileConnected ? daemonStatus.assigned_ip : null) ||
    activeProfile?.config.interface.addresses[0]?.split('/')[0] ||
    '-';

  const handleCopySelfIp = async () => {
    if (!primaryAssignedIp || primaryAssignedIp === '-') return;
    const ok = await copyToClipboard(primaryAssignedIp);
    if (!ok) return;
    setCopiedSelfIp(true);
    toast.info(`已复制本机专网 IP: ${primaryAssignedIp}`);
    if (copySelfIpTimerRef.current !== undefined) {
      window.clearTimeout(copySelfIpTimerRef.current);
    }
    copySelfIpTimerRef.current = window.setTimeout(() => setCopiedSelfIp(false), 1600);
  };

  const isSuspended = Boolean(
    activeProfile && activeProfile.quota_snapshot.status !== 'active',
  );

  return (
    <div className="relative flex min-h-screen flex-col overflow-x-hidden bg-zinc-50 text-zinc-900 transition-colors dark:bg-zinc-950 dark:text-zinc-100">
      {/* Ambient status glow */}
      <div
        aria-hidden="true"
        className={`pointer-events-none fixed inset-x-0 -top-28 mx-auto h-72 w-[620px] rounded-full blur-3xl transition-all duration-700 ${
          isCurrentProfileConnected
            ? 'bg-emerald-500/18 dark:bg-emerald-500/15'
            : isSuspended
              ? 'bg-rose-500/15 dark:bg-rose-500/14'
              : 'bg-indigo-500/12 dark:bg-indigo-500/12'
        }`}
      />

      {/* Top Navigation & Profile Switcher Bar */}
      <header className="relative z-10 flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200/80 bg-white/80 px-5 py-3 backdrop-blur-md dark:border-zinc-800/80 dark:bg-zinc-900/75">
        <div className="flex items-center gap-3">
          <img src="/logo.png" alt="NexusWAN" className="h-8 w-8 shrink-0 object-contain" />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold tracking-tight">NexusWAN</span>
              <Badge
                tone={
                  daemonStatus.running && !daemonStatus.needs_upgrade
                    ? 'success'
                    : inTauri
                      ? 'warning'
                      : 'neutral'
                }
              >
                <Cpu className="h-3 w-3" />
                {daemonStatus.running
                  ? daemonStatus.needs_upgrade
                    ? '守护需更新'
                    : '守护已就绪'
                  : inTauri
                    ? '守护待启用'
                    : 'Web 预览'}
              </Badge>
            </div>
            <p className="text-[11px] text-zinc-500 dark:text-zinc-400">{hostInfo.device_name}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {profiles.length > 0 && (
            <select
              aria-label="选择虚拟专网"
              value={activeProfile?.profile_id || ''}
              onChange={(e) => handleProfileSwitch(e.target.value)}
              className="h-8 rounded-lg border border-zinc-200 bg-white px-2.5 text-xs font-medium text-zinc-900 focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-100"
            >
              {profiles.map((p) => (
                <option key={p.profile_id} value={p.profile_id}>
                  {p.config.network_name} ({p.config.interface.addresses[0]?.split('/')[0] || '-'})
                </option>
              ))}
            </select>
          )}

          {activeProfile && (
            <>
              <Button
                variant="secondary"
                size="sm"
                loading={syncingNow}
                onClick={() => performProfileSync(activeProfile, true)}
                title="立即从控制平面同步路由与在线伙伴"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                同步
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setConfirmDeleteOpen(true)}
                title="移除当前专网配置"
              >
                <Trash2 className="h-3.5 w-3.5 text-rose-500" />
              </Button>
            </>
          )}

          <Button variant="primary" size="sm" onClick={() => setOnboardingOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            添加专网
          </Button>

          <ThemeSwitcher />
        </div>
      </header>

      {/* Main Cockpit Content */}
      <main className="relative z-10 mx-auto flex w-full max-w-5xl flex-1 flex-col gap-4 p-5">
        {/* Privileged Daemon One-Click Setup / Outdated Daemon Upgrade Banner */}
        {inTauri && (!daemonStatus.running || daemonStatus.needs_upgrade) && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs">
            <div className="flex items-center gap-2.5 text-amber-800 dark:text-amber-200">
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-500" />
              <span>
                {daemonStatus.running && daemonStatus.needs_upgrade
                  ? '检测到新版客户端内核，后台守护服务仍是旧版本（拖拽替换应用后需同步更新后台服务以启用完整 Tailscale P2P / DERP 组网能力）。'
                  : '首次连接需启用后台网络服务，授权一次后即可直接开关专网。'}
              </span>
            </div>
            <Button
              size="sm"
              loading={installingDaemon}
              onClick={handleInstallDaemon}
            >
              <Sparkles className="h-3.5 w-3.5" />
              {daemonStatus.running && daemonStatus.needs_upgrade
                ? '一键更新守护服务'
                : '一键授权启用守护服务'}
            </Button>
          </div>
        )}

        {/* Quota / Expiry Suspension Banner */}
        {activeProfile && isSuspended && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs">
            <div className="flex items-center gap-2.5 text-rose-800 dark:text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-500" />
              <span>
                {activeProfile.quota_snapshot.status === 'suspended_quota'
                  ? '当前账号本周期流量配额已用尽，隧道已自动进入保护性停机状态。'
                  : activeProfile.quota_snapshot.status === 'suspended_expired'
                    ? '当前账号专网订阅已到期，续期后无需重配即可一键恢复组网。'
                    : '当前设备已被专网管理员暂停接入权限。'}
              </span>
            </div>
            {activeProfile.quota_snapshot.status !== 'disabled' && (
              <Button size="sm" variant="danger" onClick={() => setRedeemOpen(true)}>
                使用兑换码立即恢复
              </Button>
            )}
          </div>
        )}

        {/* Another profile currently connected notice */}
        {daemonStatus.connected &&
          activeProfile &&
          daemonStatus.active_profile_id &&
          daemonStatus.active_profile_id !== activeProfile.profile_id && (
            <div className="flex items-center justify-between rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-800 dark:text-indigo-200">
              <span>
                后台正在运行另一专网隧道「{daemonStatus.active_network_name}」，点击下方连接按钮将自动无缝切换至当前专网。
              </span>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setActiveProfileId(daemonStatus.active_profile_id)}
              >
                切回活跃专网
              </Button>
            </div>
          )}

        {!activeProfile ? (
          <div className="flex flex-1 items-center justify-center py-10">
            <EmptyState
              title="尚未添加虚拟专网"
              action={
                <Button onClick={() => setOnboardingOpen(true)}>
                  <Plus className="h-4 w-4" />
                  添加专网
                </Button>
              }
            />
          </div>
        ) : (
          <>
            {/* Center Hero Connection Switch + Live Throughput Waveform */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
              {/* Tactile Connection Cockpit Card */}
              <Card className="flex flex-col items-center justify-between gap-4 p-5 text-center md:col-span-5">
                <div className="flex w-full items-center justify-between text-xs">
                  <div className="inline-flex items-center gap-2">
                    <StatusDot
                      state={
                        isCurrentProfileConnected
                          ? 'online'
                          : isSuspended
                            ? 'warning'
                            : 'offline'
                      }
                    />
                    <span className="font-semibold text-zinc-800 dark:text-zinc-100">
                      {activeProfile.config.network_name}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-zinc-400">
                    {isCurrentProfileConnected
                      ? `${formatDriverBadge(activeProfile.config.driver_type)} · ${daemonStatus.interface_name || 'utun'}`
                      : formatDriverBadge(activeProfile.config.driver_type)}
                  </span>
                </div>

                {/* Big Tactile Power Ring Button */}
                <div className="relative my-1 flex items-center justify-center">
                  {isCurrentProfileConnected && (
                    <span className="pointer-events-none absolute h-28 w-28 animate-ping rounded-full bg-emerald-500/15" />
                  )}
                  <button
                    type="button"
                    disabled={togglingTunnel}
                    onClick={handleToggleConnection}
                    aria-label={isCurrentProfileConnected ? '断开专网连接' : '连接虚拟专网'}
                    className={`group relative flex h-24 w-24 items-center justify-center rounded-full border-2 shadow-lg transition-all duration-300 focus:outline-none focus-visible:ring-4 focus-visible:ring-indigo-500/40 disabled:cursor-wait ${
                      isCurrentProfileConnected
                        ? 'border-emerald-400 bg-emerald-500/15 text-emerald-500 shadow-emerald-500/20 hover:bg-emerald-500/25'
                        : isSuspended
                          ? 'border-rose-400/60 bg-rose-500/10 text-rose-400 hover:bg-rose-500/15'
                          : 'border-zinc-300 bg-zinc-100 text-zinc-600 hover:border-indigo-500 hover:text-indigo-500 dark:border-zinc-700 dark:bg-zinc-800/90 dark:text-zinc-300 dark:hover:border-indigo-400 dark:hover:text-indigo-400'
                    }`}
                  >
                    {togglingTunnel ? (
                      <span className="h-8 w-8 animate-spin rounded-full border-3 border-current border-t-transparent" />
                    ) : (
                      <Power className="h-9 w-9 transition-transform group-hover:scale-105" />
                    )}
                  </button>
                </div>

                <div className="space-y-1">
                  <div className="text-base font-semibold tracking-tight">
                    {togglingTunnel
                      ? '正在连接...'
                      : isCurrentProfileConnected
                        ? `已连接 · ${formatDurationClock(metrics.uptime_sec)}`
                        : '未连接'}
                  </div>
                  <p className="text-xs text-zinc-500 tabular-nums dark:text-zinc-400">
                    {isCurrentProfileConnected
                      ? activeProfile.config.driver_type === 'headscale'
                        ? `${metrics.derp_connected ? 'DERP 已就绪' : 'DERP 连接中'} · P2P 直连 ${metrics.p2p_direct_peers ?? 0} 台${
                            metrics.handshake_rtt_ms ? ` · ${metrics.handshake_rtt_ms} ms` : ''
                          }`
                        : metrics.last_handshake_ago_sec !== null
                          ? `最近握手 ${metrics.last_handshake_ago_sec}s 前${
                              metrics.handshake_rtt_ms ? ` · ${metrics.handshake_rtt_ms} ms` : ''
                            }`
                          : '正在握手...'
                      : activeProfile.config.derp_relay?.endpoint || activeProfile.config.gateway.endpoint}
                  </p>
                </div>

                {/* Assigned Virtual IP Copy Pill */}
                <button
                  type="button"
                  onClick={handleCopySelfIp}
                  className="inline-flex items-center gap-2 rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-1.5 font-mono text-xs font-medium text-zinc-800 transition hover:border-indigo-400 dark:border-zinc-800 dark:bg-zinc-950/90 dark:text-zinc-100"
                >
                  <span className="font-sans text-zinc-400">本机专网 IP</span>
                  <span>{primaryAssignedIp}</span>
                  {copiedSelfIp ? (
                    <Check className="h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5 text-zinc-400" />
                  )}
                </button>
              </Card>

              {/* Live 1-Second Throughput Waveform Card (Reusing @nexuswan/ui TrafficAreaChart) */}
              <Card className="flex flex-col justify-between gap-3 p-5 md:col-span-7">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">实时流量</h2>
                  <div className="flex items-center gap-3 text-xs text-zinc-500 tabular-nums dark:text-zinc-400">
                    <span>
                      本次下行 <strong className="text-zinc-800 dark:text-zinc-200">{formatBytes(metrics.rx_bytes)}</strong>
                    </span>
                    <span>
                      本次上行 <strong className="text-zinc-800 dark:text-zinc-200">{formatBytes(metrics.tx_bytes)}</strong>
                    </span>
                  </div>
                </div>

                <TrafficAreaChart data={waveform} mode="throughput" height={168} />
              </Card>
            </div>

            {/* Bottom Inspector: LAN Peers + Ping, Routes & DNS, Quota & Redeem */}
            <InspectorTabs
              profile={activeProfile}
              isConnected={isCurrentProfileConnected}
              onOpenRedeem={() => setRedeemOpen(true)}
            />
          </>
        )}
      </main>

      {/* Modals */}
      <OnboardingModal
        open={onboardingOpen}
        canClose={profiles.length > 0}
        hostInfo={hostInfo}
        defaultServerUrl={activeProfile?.server_url}
        onClose={() => setOnboardingOpen(false)}
        onEnrolled={(newProfile) => {
          setProfiles((prev) => [
            newProfile,
            ...prev.filter(
              (p) =>
                !(
                  p.server_url === newProfile.server_url &&
                  p.config.network_id === newProfile.config.network_id
                ),
            ),
          ]);
          setActiveProfileId(newProfile.profile_id);
          setOnboardingOpen(false);
        }}
      />

      {activeProfile && (
        <RedeemModal
          open={redeemOpen}
          serverUrl={activeProfile.server_url}
          onClose={() => setRedeemOpen(false)}
          onRedeemed={() => {
            void performProfileSync(activeProfile, true);
          }}
        />
      )}

      <ConfirmDialog
        open={confirmDeleteOpen}
        title="移除该专网配置？"
        description={`将从本机移除「${activeProfile?.config.network_name || ''}」的接入凭证，并销毁本地加密保险库中对应的设备私钥。移除后如需再次接入需重新生成接入码或登录选网。`}
        confirmLabel="确认移除"
        danger
        onConfirm={handleDeleteActiveProfile}
        onCancel={() => setConfirmDeleteOpen(false)}
      />
    </div>
  );
}
