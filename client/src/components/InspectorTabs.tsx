import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Check,
  Copy,
  Gauge,
  Gift,
  Globe,
  Laptop,
  Route as RouteIcon,
  Search,
  Shield,
} from 'lucide-react';
import {
  PEER_QUOTA_STATUS_META,
  formatBytes,
  formatDateTime,
  formatRateLimitKbps,
  formatRelativeTime,
} from '@nexuswan/shared';
import { Badge, Button, Card, ProgressBar, StatusDot, Tabs, copyToClipboard, useToast } from '@nexuswan/ui';
import type { EnrolledProfile } from '../lib/profile-store';
import { tauriBridge, type PeerPingResult } from '../lib/tauri-bridge';

type InspectorTabKey = 'peers' | 'routes' | 'quota';

export function InspectorTabs({
  profile,
  isConnected,
  onOpenRedeem,
}: {
  profile: EnrolledProfile;
  isConnected: boolean;
  onOpenRedeem: () => void;
}) {
  const toast = useToast();
  const [tab, setTab] = useState<InspectorTabKey>('peers');
  const [peerQuery, setPeerQuery] = useState('');
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const copyTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== undefined) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);
  const [pingMap, setPingMap] = useState<Record<string, PeerPingResult | 'loading'>>({});
  const [pingingAll, setPingingAll] = useState(false);

  useEffect(() => {
    if (!isConnected) {
      setPingMap({});
    }
  }, [isConnected, profile.profile_id]);

  const filteredPeers = useMemo(() => {
    const q = peerQuery.trim().toLowerCase();
    const list = profile.lan_peers || [];
    if (!q) return list;
    return list.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.assigned_ip_v4.toLowerCase().includes(q) ||
        p.device_os.toLowerCase().includes(q),
    );
  }, [profile.lan_peers, peerQuery]);

  const onlinePeerCount = useMemo(
    () =>
      (profile.lan_peers || []).filter((p) =>
        p.peer_id === profile.peer_id ? isConnected : p.online,
      ).length,
    [profile.lan_peers, profile.peer_id, isConnected],
  );

  const isExitNodeEnabled = useMemo(
    () => (profile.config.gateway.allowed_ips || []).some((cidr) => cidr.trim() === '0.0.0.0/0'),
    [profile.config.gateway.allowed_ips],
  );

  const customSubnetCount = useMemo(
    () =>
      isExitNodeEnabled
        ? 0
        : Math.max(0, (profile.config.gateway.allowed_ips || []).length - 1),
    [isExitNodeEnabled, profile.config.gateway.allowed_ips],
  );

  const handleCopyIp = async (ip: string) => {
    const ok = await copyToClipboard(ip);
    if (!ok) return;
    setCopiedIp(ip);
    toast.info(`已复制内网 IP: ${ip}`);
    if (copyTimerRef.current !== undefined) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(
      () => setCopiedIp((prev) => (prev === ip ? null : prev)),
      1500,
    );
  };

  const handlePingSingle = async (ip: string) => {
    setPingMap((prev) => ({ ...prev, [ip]: 'loading' }));
    try {
      const res = await tauriBridge.pingLanPeer(ip);
      setPingMap((prev) => ({ ...prev, [ip]: res }));
    } catch {
      setPingMap((prev) => ({
        ...prev,
        [ip]: { address: ip, reachable: false, latency_ms: null },
      }));
    }
  };

  const handlePingAllOnline = async () => {
    const targets = filteredPeers.filter((p) => p.peer_id !== profile.peer_id);
    if (targets.length === 0) return;
    setPingingAll(true);
    try {
      await Promise.all(targets.map((p) => handlePingSingle(p.assigned_ip_v4)));
    } finally {
      setPingingAll(false);
    }
  };

  const quota = profile.quota_snapshot;
  const statusMeta = PEER_QUOTA_STATUS_META[quota.status] || { label: quota.status, tone: 'neutral' };

  return (
    <Card className="flex flex-col gap-3.5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Tabs<InspectorTabKey>
          tabs={[
            {
              key: 'peers',
              label: '同网节点与测速',
              badge: `${onlinePeerCount}/${profile.lan_peers.length}`,
            },
            {
              key: 'routes',
              label: '生效路由与 DNS',
              badge: profile.config.gateway.allowed_ips.length,
            },
            {
              key: 'quota',
              label: '配额与速率策略',
            },
          ]}
          activeKey={tab}
          onChange={setTab}
        />
        <span className="text-[11px] text-zinc-400 tabular-nums">
          配置版本 v{profile.config.config_version} · 同步于 {formatRelativeTime(profile.last_synced_at)}
        </span>
      </div>

      {tab === 'peers' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-zinc-400" />
              <input
                type="text"
                value={peerQuery}
                onChange={(e) => setPeerQuery(e.target.value)}
                placeholder="搜索同网伙伴设备名或虚拟 IP..."
                className="h-8 w-full rounded-lg border border-zinc-200 bg-zinc-50 pl-8 pr-3 text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950/70 dark:text-zinc-100"
              />
            </div>
            <Button
              variant="secondary"
              size="sm"
              disabled={!isConnected || filteredPeers.length === 0}
              loading={pingingAll}
              onClick={handlePingAllOnline}
            >
              <Activity className="h-3.5 w-3.5" />
              一键全部测速
            </Button>
          </div>

          {filteredPeers.length === 0 ? (
            <div className="rounded-xl border border-dashed border-zinc-200 py-7 text-center text-xs text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
              暂无其他在线节点
            </div>
          ) : (
            <div className="max-h-44 divide-y divide-zinc-200/60 overflow-y-auto pr-1 dark:divide-zinc-800/70">
              {filteredPeers.map((peer) => {
                const isSelf = peer.peer_id === profile.peer_id;
                const isPeerOnline = isSelf ? isConnected : peer.online;
                const pingState = pingMap[peer.assigned_ip_v4];
                return (
                  <div
                    key={peer.peer_id}
                    className="flex items-center justify-between gap-3 py-2.5 first:pt-0.5 last:pb-0.5"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <StatusDot state={isPeerOnline ? 'online' : 'offline'} />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-xs font-medium text-zinc-900 dark:text-zinc-100">
                            {peer.name}
                          </span>
                          {isSelf && <Badge tone="accent">本机</Badge>}
                          <span className="inline-flex items-center gap-1 rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] text-zinc-500 dark:bg-zinc-800 dark:text-zinc-400">
                            <Laptop className="h-2.5 w-2.5" />
                            {peer.device_os || 'peer'}
                          </span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {pingState && pingState !== 'loading' && (
                        <Badge
                          tone={
                            !pingState.reachable
                              ? 'danger'
                              : (pingState.latency_ms ?? 999) < 40
                                ? 'success'
                                : (pingState.latency_ms ?? 999) < 110
                                  ? 'warning'
                                  : 'danger'
                          }
                        >
                          {pingState.reachable ? `${pingState.latency_ms} ms` : '不可达'}
                        </Badge>
                      )}

                      <button
                        type="button"
                        onClick={() => handleCopyIp(peer.assigned_ip_v4)}
                        className="inline-flex items-center gap-1 rounded-md border border-zinc-200/80 bg-zinc-50 px-2 py-1 font-mono text-xs text-zinc-700 transition hover:border-indigo-400 hover:text-indigo-600 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-200 dark:hover:text-indigo-400"
                        title="点击复制虚拟 IP"
                      >
                        {peer.assigned_ip_v4}
                        {copiedIp === peer.assigned_ip_v4 ? (
                          <Check className="h-3 w-3 text-emerald-500" />
                        ) : (
                          <Copy className="h-3 w-3 opacity-60" />
                        )}
                      </button>

                      {!isSelf && (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={!isConnected}
                          loading={pingState === 'loading'}
                          onClick={() => handlePingSingle(peer.assigned_ip_v4)}
                          className="h-7 px-2 text-xs"
                        >
                          Ping
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'routes' && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-2 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="flex items-center justify-between text-xs font-medium text-zinc-700 dark:text-zinc-300">
              <span className="inline-flex items-center gap-1.5">
                <RouteIcon className="h-3.5 w-3.5 text-indigo-500" />
                转发网段
              </span>
              {isExitNodeEnabled ? (
                <Badge tone="accent">
                  <Globe className="h-3 w-3" />
                  全流量出口
                </Badge>
              ) : customSubnetCount > 0 ? (
                <Badge tone="success">子网路由 ({customSubnetCount})</Badge>
              ) : (
                <Badge tone="neutral">专网直连</Badge>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              {profile.config.gateway.allowed_ips.map((cidr) => (
                <span
                  key={cidr}
                  className="rounded-md border border-zinc-200 bg-white px-2 py-0.5 font-mono text-xs text-zinc-800 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-200"
                >
                  {cidr}
                </span>
              ))}
            </div>
          </div>

          <div className="space-y-2 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="flex items-center justify-between text-xs font-medium text-zinc-700 dark:text-zinc-300">
              <span className="inline-flex items-center gap-1.5">
                <Shield className="h-3.5 w-3.5 text-emerald-500" />
                网关隧道与 DNS 参数
              </span>
              <span className="font-mono text-[11px] text-zinc-400">
                MTU {profile.config.interface.mtu || 1420}
              </span>
            </div>
            <div className="space-y-1 text-xs text-zinc-600 dark:text-zinc-400">
              <div className="flex items-center justify-between gap-2">
                <span>{profile.config.driver_type === 'headscale' ? 'DERP / STUN 中继' : '网关 Endpoint'}</span>
                <code className="font-mono text-zinc-900 dark:text-zinc-200">
                  {profile.config.derp_relay?.endpoint || profile.config.gateway.endpoint}
                </code>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span>NAT 保活间隔</span>
                <span className="font-mono text-zinc-900 dark:text-zinc-200">
                  {profile.config.gateway.persistent_keepalive || 25}s
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span>专网 DNS</span>
                <span className="font-mono text-zinc-900 dark:text-zinc-200">
                  {profile.config.interface.dns?.length
                    ? profile.config.interface.dns.join(', ')
                    : '沿用系统默认 DNS'}
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'quota' && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
          <div className="space-y-2.5 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 sm:col-span-7 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                周期流量配额使用情况
              </span>
              <Badge tone={statusMeta.tone}>{statusMeta.label}</Badge>
            </div>
            {quota.traffic_limit_bytes > 0 ? (
              <>
                <ProgressBar value={quota.traffic_used_bytes} max={quota.traffic_limit_bytes} />
                <div className="flex items-center justify-between text-xs text-zinc-500 tabular-nums dark:text-zinc-400">
                  <span>已用 {formatBytes(quota.traffic_used_bytes)}</span>
                  <span>总额度 {formatBytes(quota.traffic_limit_bytes)}</span>
                </div>
              </>
            ) : (
              <div className="py-1 text-xs text-zinc-600 tabular-nums dark:text-zinc-300">
                当前账号享有 <strong>不限流量额度</strong>（累计已统计 {formatBytes(quota.traffic_used_bytes)}）
              </div>
            )}
          </div>

          <div className="flex flex-col justify-between gap-2 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 sm:col-span-5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="space-y-1 text-xs">
              <div className="flex items-center justify-between text-zinc-600 dark:text-zinc-400">
                <span className="inline-flex items-center gap-1">
                  <Gauge className="h-3.5 w-3.5 text-indigo-500" />
                  QoS 带宽策略
                </span>
                <span className="font-medium text-zinc-900 tabular-nums dark:text-zinc-100">
                  ↑ {formatRateLimitKbps(quota.rate_up_kbps)} / ↓ {formatRateLimitKbps(quota.rate_down_kbps)}
                </span>
              </div>
              <div className="flex items-center justify-between text-zinc-600 dark:text-zinc-400">
                <span>订阅有效期至</span>
                <span className="font-medium text-zinc-900 tabular-nums dark:text-zinc-100">
                  {formatDateTime(quota.expires_at)}
                </span>
              </div>
            </div>

            <Button variant="secondary" size="sm" onClick={onOpenRedeem} className="w-full">
              <Gift className="h-3.5 w-3.5 text-indigo-500" />
              使用赞助兑换码扩容 / 续期
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}
