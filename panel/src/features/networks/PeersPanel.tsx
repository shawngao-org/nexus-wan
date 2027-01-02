import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Download,
  Gauge,
  KeyRound,
  Laptop,
  Plus,
  QrCode,
  Search,
  Settings2,
  Sparkles,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  Privileges,
  buildWireGuardConf,
  formatBytes,
  formatClientModeLabel,
  formatDateTime,
  formatRateLimitKbps,
  formatRelativeTime,
  formatThroughputBps,
  generateLocalWireGuardKeyPair,
  kbpsToMbpsInput,
  mbpsInputToKbps,
  shellSingleQuote,
  type EnrollTokenCreatedResult,
  type Network,
  type PageResult,
  type Peer,
  type PeerStatus,
  type TailscalePreAuthKeyResult,
  type TrafficHourlyPoint,
  type UserSummary,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  CapabilityGuard,
  Card,
  ConfirmDialog,
  CopySnippet,
  Drawer,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PaginationBar,
  PermissionGuard,
  QRCodePanel,
  Select,
  StatusDot,
  Switch,
  Tabs,
  TrafficAreaChart,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

function renderPeerStatusBadge(peer: Peer) {
  if (peer.status === 'active') {
    if (peer.online) {
      return <Badge tone="success">隧道在线</Badge>;
    }
    return <Badge tone="neutral">{peer.last_handshake_at ? '已离线' : '待握手'}</Badge>;
  }
  const map: Record<PeerStatus, { label: string; tone: 'warning' | 'danger' | 'neutral' }> = {
    active: { label: '正常', tone: 'neutral' },
    suspended_quota: { label: '流量耗尽挂起', tone: 'warning' },
    suspended_expired: { label: '到期挂起', tone: 'danger' },
    disabled: { label: '已手动停用', tone: 'neutral' },
  };
  const cfg = map[peer.status];
  return <Badge tone={cfg.tone}>{cfg.label}</Badge>;
}

export function PeersPanel({ network, onChanged }: { network: Network; onChanged: () => void }) {
  const { api, user, subscribeSSE } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const netPath = `/networks/${network.id}`;
  const canAllocateAny = can(netPath, Privileges.PeerAllocate);
  const canCreateDevice = canAllocateAny || can(netPath, Privileges.PeerAllocateSelf);
  const canAuditUsers = can('/access', Privileges.AccessUserAudit);

  const [pageData, setPageData] = useState<PageResult<Peer> | null>(null);
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');
  const [selectableUsers, setSelectableUsers] = useState<UserSummary[]>([]);
  const [targetOwnerId, setTargetOwnerId] = useState('');

  // Standard WireGuard Zero-Trust Modal (.conf + QR)
  const [stdModalOpen, setStdModalOpen] = useState(false);
  const [stdName, setStdName] = useState('');
  const [stdOS, setStdOS] = useState('ios');
  const [stdUsePSK, setStdUsePSK] = useState(true);
  const [stdStaticIP, setStdStaticIP] = useState('');
  const [creatingStd, setCreatingStd] = useState(false);
  const [generatedConf, setGeneratedConf] = useState<{ peerName: string; confText: string } | null>(null);

  // Tauri Client One-Time Enroll Token Modal
  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [enrollSuggestedName, setEnrollSuggestedName] = useState('');
  const [creatingEnroll, setCreatingEnroll] = useState(false);
  const [enrollResult, setEnrollResult] = useState<EnrollTokenCreatedResult | null>(null);

  // Official Tailscale Pre-Auth Key & Interactive Join Modal
  const [tsModalOpen, setTsModalOpen] = useState(false);
  const [tsInteractiveOpen, setTsInteractiveOpen] = useState(false);
  const [tsSuggestedName, setTsSuggestedName] = useState('');
  const [tsTtlMinutes, setTsTtlMinutes] = useState('60');
  const [tsReusable, setTsReusable] = useState(false);
  const [creatingTsKey, setCreatingTsKey] = useState(false);
  const [tsKeyResult, setTsKeyResult] = useState<TailscalePreAuthKeyResult | null>(null);

  // Slide-Over Peer Detail & QoS Drawer
  const [selectedPeer, setSelectedPeer] = useState<Peer | null>(null);
  const [editPeerName, setEditPeerName] = useState('');
  const [editPeerActive, setEditPeerActive] = useState(true);
  const [editRateUpMbps, setEditRateUpMbps] = useState('');
  const [editRateDownMbps, setEditRateDownMbps] = useState('');
  const [savingPeer, setSavingPeer] = useState(false);
  const [trafficRange, setTrafficRange] = useState<'24h' | '7d' | '30d'>('24h');
  const [trafficPoints, setTrafficPoints] = useState<TrafficHourlyPoint[]>([]);
  const trafficReqSeqRef = useRef(0);

  const [deletingPeer, setDeletingPeer] = useState<Peer | null>(null);

  const loadPeers = useCallback(async () => {
    try {
      const res = await api.listPeers(network.id, { page, page_size: 20, q: keyword.trim() || undefined });
      setPageData(res);
    } catch (err) {
      toast.error('获取设备列表失败', extractErrorMessage(err));
    }
  }, [api, keyword, network.id, page, toast]);

  useEffect(() => {
    loadPeers();
  }, [loadPeers]);

  // Periodically refresh peer list so standard WireGuard `.conf` devices also transition offline cleanly after handshake expiry
  useEffect(() => {
    const timer = window.setInterval(() => {
      api
        .listPeers(network.id, { page, page_size: 20, q: keyword.trim() || undefined })
        .then(setPageData)
        .catch(() => undefined);
    }, 20000);
    return () => window.clearInterval(timer);
  }, [api, keyword, network.id, page]);

  useEffect(() => {
    if (canAllocateAny && canAuditUsers) {
      api
        .listAllUsers()
        .then((list) => setSelectableUsers(list))
        .catch(() => undefined);
    }
  }, [api, canAllocateAny, canAuditUsers]);

  // Patch realtime Rx/Tx bitrates, cumulative bytes, and online/offline transitions directly from SSE stream!
  useEffect(() => {
    return subscribeSSE((evt) => {
      if (evt.data.network_id !== network.id) return;

      if (evt.type === 'peer.offline') {
        const pid = String(evt.data.peer_id || '');
        setPageData((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            items: prev.items.map((p) =>
              p.id === pid
                ? {
                    ...p,
                    online: false,
                    rx_bps: 0,
                    tx_bps: 0,
                  }
                : p,
            ),
          };
        });
        onChanged();
        return;
      }

      if (evt.type === 'peer.telemetry' || evt.type === 'peer.online') {
        const pid = String(evt.data.peer_id || '');
        let onlineTransitioned = false;
        setPageData((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            items: prev.items.map((p) => {
              if (p.id !== pid) return p;
              const nextOnline =
                typeof evt.data.online === 'boolean' ? evt.data.online : p.online;
              if (nextOnline !== p.online) {
                onlineTransitioned = true;
              }
              return {
                ...p,
                rx_bps: nextOnline ? Number(evt.data.rx_bps || 0) : 0,
                tx_bps: nextOnline ? Number(evt.data.tx_bps || 0) : 0,
                total_rx_bytes: Number(evt.data.total_rx_bytes ?? p.total_rx_bytes),
                total_tx_bytes: Number(evt.data.total_tx_bytes ?? p.total_tx_bytes),
                last_handshake_at:
                  (evt.data.last_handshake_at as string) || p.last_handshake_at,
                online: nextOnline,
              };
            }),
          };
        });
        if (onlineTransitioned) {
          onChanged();
        }
      }
    });
  }, [network.id, onChanged, subscribeSSE]);

  const handleCreateStandardPeer = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingStd(true);
    try {
      // Zero-Trust: Curve25519 Private Key is generated in browser memory and NEVER sent to backend!
      const kp = await generateLocalWireGuardKeyPair();
      const res = await api.createStandardPeer(network.id, {
        name: stdName.trim(),
        device_os: stdOS,
        public_key: kp.publicKey,
        use_preshared_key: stdUsePSK,
        owner_user_id: targetOwnerId || undefined,
        requested_ip_v4: stdStaticIP.trim() || undefined,
      });
      const confText = buildWireGuardConf(kp.privateKey, res.peer.name, res.tunnel_template);
      setStdModalOpen(false);
      setStdName('');
      setStdStaticIP('');
      setGeneratedConf({ peerName: res.peer.name, confText });
      await loadPeers();
      onChanged();
      toast.success('设备已添加');
    } catch (err) {
      toast.error('添加设备失败', extractErrorMessage(err));
    } finally {
      setCreatingStd(false);
    }
  };

  const downloadConfFile = (peerName: string, content: string) => {
    const safeName = peerName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'nexuswan';
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${safeName}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCreateEnrollToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingEnroll(true);
    try {
      const res = await api.createEnrollToken(network.id, {
        suggested_name: enrollSuggestedName.trim() || undefined,
        owner_user_id: targetOwnerId || undefined,
        ttl_minutes: 15,
      });
      setEnrollResult(res);
      toast.success('一次性桌面端接入码已生成');
    } catch (err) {
      toast.error('生成接入码失败', extractErrorMessage(err));
    } finally {
      setCreatingEnroll(false);
    }
  };

  const handleCreateTailscalePreAuthKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingTsKey(true);
    try {
      const res = await api.createTailscalePreAuthKey(network.id, {
        suggested_name: tsSuggestedName.trim() || undefined,
        owner_user_id: targetOwnerId || undefined,
        ttl_minutes: Number(tsTtlMinutes) || 60,
        reusable: tsReusable,
      });
      setTsKeyResult(res);
      toast.success('Tailscale 预授权密钥已生成');
    } catch (err) {
      toast.error('生成预授权密钥失败', extractErrorMessage(err));
    } finally {
      setCreatingTsKey(false);
    }
  };

  const browserLoginServerUrl = typeof window !== 'undefined' ? window.location.origin : '';

  const openPeerDrawer = useCallback(
    (peer: Peer) => {
      setSelectedPeer(peer);
      setEditPeerName(peer.name);
      setEditPeerActive(peer.status === 'active');
      setEditRateUpMbps(kbpsToMbpsInput(peer.rate_up_kbps, true));
      setEditRateDownMbps(kbpsToMbpsInput(peer.rate_down_kbps, true));
      setTrafficRange('24h');
      setTrafficPoints([]);
      trafficReqSeqRef.current += 1;
      const reqId = trafficReqSeqRef.current;
      api
        .getPeerTraffic(peer.id, '24h')
        .then((pts) => {
          if (trafficReqSeqRef.current === reqId) setTrafficPoints(pts);
        })
        .catch(() => {
          if (trafficReqSeqRef.current === reqId) setTrafficPoints([]);
        });
    },
    [api],
  );

  const handleTrafficRangeChange = (nextRange: '24h' | '7d' | '30d') => {
    setTrafficRange(nextRange);
    if (selectedPeer) {
      setTrafficPoints([]);
      trafficReqSeqRef.current += 1;
      const reqId = trafficReqSeqRef.current;
      api
        .getPeerTraffic(selectedPeer.id, nextRange)
        .then((pts) => {
          if (trafficReqSeqRef.current === reqId) setTrafficPoints(pts);
        })
        .catch(() => {
          if (trafficReqSeqRef.current === reqId) setTrafficPoints([]);
        });
    }
  };

  const handleSavePeer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPeer) return;
    setSavingPeer(true);
    try {
      const peerPath = `${netPath}/peers/${selectedPeer.id}`;
      const canRateLimit = can(peerPath, Privileges.PeerConfigRateLimit);

      const payload: Parameters<typeof api.updatePeer>[1] = {
        name: editPeerName.trim(),
        status: editPeerActive ? 'active' : 'disabled',
      };

      if (canRateLimit && network.capabilities.rate_limit) {
        if (editRateUpMbps.trim() === '' && editRateDownMbps.trim() === '') {
          payload.clear_rate_overrides = true;
        } else {
          if (editRateUpMbps.trim() !== '') {
            payload.rate_up_kbps = mbpsInputToKbps(editRateUpMbps);
          }
          if (editRateDownMbps.trim() !== '') {
            payload.rate_down_kbps = mbpsInputToKbps(editRateDownMbps);
          }
        }
      }

      await api.updatePeer(selectedPeer.id, payload);
      setSelectedPeer(null);
      await loadPeers();
      onChanged();
      toast.success('设备策略已保存并同步至边缘网关');
    } catch (err) {
      toast.error('更新设备失败', extractErrorMessage(err));
    } finally {
      setSavingPeer(false);
    }
  };

  const handleConfirmDeletePeer = async () => {
    if (!deletingPeer) return;
    try {
      await api.deletePeer(deletingPeer.id);
      setDeletingPeer(null);
      setSelectedPeer(null);
      await loadPeers();
      onChanged();
      toast.success('设备已移除，IP 地址与限速队列已回收');
    } catch (err) {
      toast.error('删除设备失败', extractErrorMessage(err));
    }
  };

  return (
    <Card className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="relative w-full sm:max-w-xs sm:flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-zinc-400" />
          <input
            type="search"
            placeholder="搜索设备名称或内网 IP..."
            value={keyword}
            onChange={(e) => {
              setKeyword(e.target.value);
              setPage(1);
            }}
            className="h-9 w-full rounded-lg border border-zinc-200 bg-zinc-50 pr-3 pl-9 text-xs focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950/70"
          />
        </div>

        {canCreateDevice && (
          <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
            <CapabilityGuard capabilities={network.capabilities} require="subscription_sync">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setEnrollResult(null);
                  setEnrollSuggestedName('');
                  setEnrollModalOpen(true);
                }}
              >
                <Sparkles className="h-3.5 w-3.5 text-indigo-500" />
                <span>生成接入码</span>
              </Button>
            </CapabilityGuard>

            <CapabilityGuard capabilities={network.capabilities} require="config_export">
              <Button size="sm" onClick={() => setStdModalOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>添加设备</span>
              </Button>
            </CapabilityGuard>

            <CapabilityGuard capabilities={network.capabilities} require="relay_management">
              <Button variant="secondary" size="sm" onClick={() => setTsInteractiveOpen(true)}>
                <Terminal className="h-3.5 w-3.5" />
                <span>交互式接入</span>
              </Button>
              <Button
                size="sm"
                onClick={() => {
                  setTsKeyResult(null);
                  setTsSuggestedName('');
                  setTsReusable(false);
                  setTsTtlMinutes('60');
                  setTsModalOpen(true);
                }}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>预授权密钥</span>
              </Button>
            </CapabilityGuard>
          </div>
        )}
      </div>

      {/* Peers List (Responsive Mobile Cards + Desktop Table) */}
      {!pageData || pageData.items.length === 0 ? (
        <EmptyState title="暂无设备" />
      ) : (
        <>
          <div className="space-y-2.5 md:hidden">
            {pageData.items.map((peer) => (
              <div
                key={peer.id}
                className="space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusDot state={peer.online ? 'online' : peer.status === 'active' ? 'offline' : 'warning'} />
                      <span className="truncate text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                        {peer.name}
                      </span>
                      {renderPeerStatusBadge(peer)}
                    </div>
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      {peer.device_os.toUpperCase()} · {formatClientModeLabel(peer.client_mode)} ·{' '}
                      {formatRelativeTime(peer.last_handshake_at)}
                    </div>
                  </div>
                  <Button variant="secondary" size="sm" onClick={() => openPeerDrawer(peer)}>
                    <Settings2 className="h-3.5 w-3.5" />
                    <span>详情</span>
                  </Button>
                </div>

                <div className="grid grid-cols-2 gap-2 rounded-lg border border-zinc-200/60 bg-white p-2.5 font-mono text-[11px] tabular-nums dark:border-zinc-800/80 dark:bg-zinc-900/70">
                  <div>
                    <div className="font-sans text-zinc-400">虚拟内网 IP</div>
                    <div className="mt-0.5 font-semibold text-zinc-900 dark:text-zinc-100">{peer.assigned_ip_v4}</div>
                  </div>
                  <div>
                    <div className="font-sans text-zinc-400">累计流量</div>
                    <div className="mt-0.5 font-medium text-zinc-800 dark:text-zinc-200">
                      {formatBytes(peer.total_rx_bytes + peer.total_tx_bytes)}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-zinc-400">实时速率</div>
                    <div className="mt-0.5">
                      <span className="text-emerald-600 dark:text-emerald-400">↓ {formatThroughputBps(peer.rx_bps)}</span>
                      <span className="mx-1 text-zinc-300 dark:text-zinc-700">/</span>
                      <span className="text-indigo-600 dark:text-indigo-400">↑ {formatThroughputBps(peer.tx_bps)}</span>
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-zinc-400">
                      {network.capabilities.rate_limit ? '限速策略' : '连接端点'}
                    </div>
                    <div className="mt-0.5 truncate font-sans text-zinc-600 dark:text-zinc-300">
                      {network.capabilities.rate_limit ? (
                        <>
                          ↑ {formatRateLimitKbps(peer.effective_rate_up_kbps)} / ↓{' '}
                          {formatRateLimitKbps(peer.effective_rate_down_kbps)}
                        </>
                      ) : (
                        <span className="font-mono">{peer.last_endpoint || '待上报'}</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="hidden overflow-x-auto md:block">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
                <tr>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">终端设备</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">虚拟内网 IP</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">状态 / 最近握手</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">实时上下行速率</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">
                    {network.capabilities.rate_limit ? '生效限速策略' : '公网 / 局域网端点'}
                  </th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">累计收发流量</th>
                  <th className="pb-2.5 text-right font-medium whitespace-nowrap">管理</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                {pageData.items.map((peer) => (
                  <tr key={peer.id} className="hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30">
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <div className="flex items-center gap-2.5">
                        <StatusDot state={peer.online ? 'online' : peer.status === 'active' ? 'offline' : 'warning'} />
                        <div>
                          <div className="font-medium text-zinc-900 dark:text-zinc-100">{peer.name}</div>
                          <div className="text-[11px] text-zinc-400">
                            {peer.device_os.toUpperCase()} · {formatClientModeLabel(peer.client_mode)}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3 pr-4 font-mono font-medium whitespace-nowrap tabular-nums">
                      {peer.assigned_ip_v4}
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <div className="flex flex-col items-start gap-1">
                        {renderPeerStatusBadge(peer)}
                        <span className="text-[11px] text-zinc-400 tabular-nums">
                          {formatRelativeTime(peer.last_handshake_at)}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 pr-4 font-mono whitespace-nowrap tabular-nums">
                      <div className="text-emerald-600 dark:text-emerald-400">↓ {formatThroughputBps(peer.rx_bps)}</div>
                      <div className="text-indigo-600 dark:text-indigo-400">↑ {formatThroughputBps(peer.tx_bps)}</div>
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                      {network.capabilities.rate_limit ? (
                        <>
                          <div>↑ {formatRateLimitKbps(peer.effective_rate_up_kbps)}</div>
                          <div>↓ {formatRateLimitKbps(peer.effective_rate_down_kbps)}</div>
                        </>
                      ) : (
                        <span className="font-mono text-xs">{peer.last_endpoint || '-'}</span>
                      )}
                    </td>
                    <td className="py-3 pr-4 font-mono whitespace-nowrap tabular-nums text-zinc-600 dark:text-zinc-300">
                      {formatBytes(peer.total_rx_bytes + peer.total_tx_bytes)}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <Button variant="secondary" size="sm" onClick={() => openPeerDrawer(peer)}>
                        <Settings2 className="h-3.5 w-3.5" />
                        <span>详情</span>
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <PaginationBar pagination={pageData.pagination} onPageChange={setPage} />
        </>
      )}

      {/* Add Standard Device Modal (Zero-Trust WebCrypto Key Generation) */}
      <Modal open={stdModalOpen} onClose={() => setStdModalOpen(false)} title="添加设备">
        <form onSubmit={handleCreateStandardPeer} className="space-y-4">
          <Input
            label="设备名称"
            placeholder="例如 iPhone 或 OpenWrt"
            value={stdName}
            onChange={(e) => setStdName(e.target.value)}
            required
          />
          <Select
            label="终端系统类型"
            value={stdOS}
            onChange={(e) => setStdOS(e.target.value)}
            options={[
              { value: 'ios', label: 'iOS (iPhone / iPad)' },
              { value: 'android', label: 'Android' },
              { value: 'router', label: 'OpenWrt / 软路由 / NAS' },
              { value: 'macos', label: 'macOS' },
              { value: 'windows', label: 'Windows' },
              { value: 'linux', label: 'Linux' },
            ]}
          />
          {canAllocateAny && selectableUsers.length > 0 && (
            <Select
              label="归属用户账号"
              value={targetOwnerId}
              onChange={(e) => setTargetOwnerId(e.target.value)}
              options={[
                { value: '', label: `当前本人 (${user?.username})` },
                ...selectableUsers
                  .filter((u) => u.id !== user?.id)
                  .map((u) => ({ value: u.id, label: u.username })),
              ]}
            />
          )}
          {canAllocateAny && (
            <Input
              label="固定内网 IP（可选）"
              placeholder="留空自动分配"
              value={stdStaticIP}
              onChange={(e) => setStdStaticIP(e.target.value)}
            />
          )}
          <Switch checked={stdUsePSK} onChange={setStdUsePSK} label="启用预共享密钥" />

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setStdModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creatingStd}>
              <QrCode className="h-4 w-4" />
              <span>生成二维码与配置文件</span>
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* One-Time QR Code & .conf Display Modal */}
      <Modal
        open={Boolean(generatedConf)}
        onClose={() => setGeneratedConf(null)}
        title={`设备接入配置: ${generatedConf?.peerName || ''}`}
      >
        {generatedConf && (
          <div className="space-y-4">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
              请立即扫码或下载配置文件，关闭窗口后无法再次查看。
            </div>
            <div className="flex justify-center py-1">
              <QRCodePanel content={generatedConf.confText} size={200} />
            </div>
            <CopySnippet code={generatedConf.confText} className="max-h-52" />
            <ModalFooter align="between">
              <Button
                variant="secondary"
                onClick={() => downloadConfFile(generatedConf.peerName, generatedConf.confText)}
              >
                <Download className="h-4 w-4" />
                <span>下载 .conf 文件</span>
              </Button>
              <Button onClick={() => setGeneratedConf(null)}>已完成接入</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      {/* Tauri Desktop One-Click Enroll Token Modal */}
      <Modal open={enrollModalOpen} onClose={() => setEnrollModalOpen(false)} title="生成客户端接入码">
        {!enrollResult ? (
          <form onSubmit={handleCreateEnrollToken} className="space-y-4">
            <Input
              label="设备备注名（可选）"
              placeholder="例如 MacBook-Pro"
              value={enrollSuggestedName}
              onChange={(e) => setEnrollSuggestedName(e.target.value)}
            />
            {canAllocateAny && selectableUsers.length > 0 && (
              <Select
                label="归属用户账号"
                value={targetOwnerId}
                onChange={(e) => setTargetOwnerId(e.target.value)}
                options={[
                  { value: '', label: `当前本人 (${user?.username})` },
                  ...selectableUsers
                    .filter((u) => u.id !== user?.id)
                    .map((u) => ({ value: u.id, label: u.username })),
                ]}
              />
            )}
            <ModalFooter>
              <Button type="button" variant="secondary" onClick={() => setEnrollModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" loading={creatingEnroll}>
                <Laptop className="h-4 w-4" />
                <span>生成一次性接入码</span>
              </Button>
            </ModalFooter>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">接入链接</span>
              <CopySnippet code={enrollResult.enroll_uri} />
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">接入码</span>
              <CopySnippet code={enrollResult.enroll_token} />
            </div>
            <ModalFooter>
              <Button onClick={() => setEnrollModalOpen(false)}>关闭</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      {/* Official Tailscale Pre-Auth Key Modal */}
      <Modal open={tsModalOpen} onClose={() => setTsModalOpen(false)} title="生成 Tailscale 预授权密钥">
        {!tsKeyResult ? (
          <form onSubmit={handleCreateTailscalePreAuthKey} className="space-y-4">
            <Input
              label="设备备注名（可选）"
              placeholder="留空则使用终端主机名"
              value={tsSuggestedName}
              onChange={(e) => setTsSuggestedName(e.target.value)}
            />
            <Select
              label="密钥有效期"
              value={tsTtlMinutes}
              onChange={(e) => setTsTtlMinutes(e.target.value)}
              options={[
                { value: '60', label: '1 小时' },
                { value: '1440', label: '24 小时' },
                { value: '10080', label: '7 天' },
                { value: '43200', label: '30 天' },
                { value: '129600', label: '90 天' },
              ]}
            />
            {canAllocateAny && selectableUsers.length > 0 && (
              <Select
                label="归属用户账号"
                value={targetOwnerId}
                onChange={(e) => setTargetOwnerId(e.target.value)}
                options={[
                  { value: '', label: `当前本人 (${user?.username})` },
                  ...selectableUsers
                    .filter((u) => u.id !== user?.id)
                    .map((u) => ({ value: u.id, label: u.username })),
                ]}
              />
            )}
            <Switch checked={tsReusable} onChange={setTsReusable} label="允许重复使用（多台服务器批量接入）" />

            <ModalFooter>
              <Button type="button" variant="secondary" onClick={() => setTsModalOpen(false)}>
                取消
              </Button>
              <Button type="submit" loading={creatingTsKey}>
                <KeyRound className="h-4 w-4" />
                <span>生成密钥与接入指令</span>
              </Button>
            </ModalFooter>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-500">
              <span>{tsKeyResult.reusable ? '可重复使用' : '单次有效'}</span>
              <span>过期时间: {formatDateTime(tsKeyResult.expires_at)}</span>
            </div>
            {tsKeyResult.enroll_uri && (
              <div className="space-y-1.5">
                <span className="text-xs font-medium text-zinc-500">NexusWAN 客户端一键接入链接</span>
                <CopySnippet code={tsKeyResult.enroll_uri} />
              </div>
            )}
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">官方 Tailscale 客户端接入命令</span>
              <CopySnippet code={tsKeyResult.cli_command} />
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">预授权密钥 (AuthKey)</span>
              <CopySnippet code={tsKeyResult.auth_key} />
            </div>
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-500">控制端地址 (Login Server URL)</span>
              <CopySnippet code={tsKeyResult.login_server_url} />
            </div>
            <ModalFooter>
              <Button onClick={() => setTsModalOpen(false)}>关闭</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      {/* Official Tailscale Interactive Browser Login Guide Modal */}
      <Modal open={tsInteractiveOpen} onClose={() => setTsInteractiveOpen(false)} title="Tailscale 官方客户端接入指引">
        <div className="space-y-4 text-xs">
          <div className="space-y-1.5">
            <span className="font-medium text-zinc-600 dark:text-zinc-300">
              1. Linux / macOS / Windows 命令行登录
            </span>
            <CopySnippet code={`tailscale up --login-server=${shellSingleQuote(browserLoginServerUrl)} --accept-routes`} />
          </div>
          <div className="space-y-1.5">
            <span className="font-medium text-zinc-600 dark:text-zinc-300">
              2. iOS / Android / 桌面图形端自定义控制服务器地址
            </span>
            <CopySnippet code={browserLoginServerUrl} />
          </div>
          <div className="rounded-xl border border-zinc-200/80 bg-zinc-50/80 p-3 text-zinc-600 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
            在官方 Tailscale 客户端配置上述控制端地址并发起登录后，打开弹出的授权链接即可批准设备接入当前专网。
          </div>
          <ModalFooter>
            <Button onClick={() => setTsInteractiveOpen(false)}>知道了</Button>
          </ModalFooter>
        </div>
      </Modal>

      {/* Peer Telemetry & Rate-Limit Control Drawer */}
      <Drawer
        open={Boolean(selectedPeer)}
        onClose={() => setSelectedPeer(null)}
        title={`设备详情与限速: ${selectedPeer?.name || ''}`}
      >
        {selectedPeer && (
          <div className="flex min-h-full flex-col justify-between gap-6">
            <div className="space-y-5">
              {/* Historical Traffic Chart */}
              <div className="space-y-2.5 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold">流量历史趋势</span>
                  <Tabs
                    tabs={[
                      { key: '24h', label: '24小时' },
                      { key: '7d', label: '7天' },
                      { key: '30d', label: '30天' },
                    ]}
                    activeKey={trafficRange}
                    onChange={handleTrafficRangeChange}
                  />
                </div>
                <TrafficAreaChart
                  mode="volume"
                  height={145}
                  data={trafficPoints.map((pt) => ({
                    label: new Date(pt.bucket_hour).toLocaleTimeString('zh-CN', {
                      month: '2-digit',
                      day: '2-digit',
                      hour: '2-digit',
                    }),
                    rx: pt.rx_bytes,
                    tx: pt.tx_bytes,
                  }))}
                />
              </div>

              <div className="space-y-1 rounded-xl border border-zinc-200/70 p-3 font-mono text-[11px] text-zinc-500 dark:border-zinc-800">
                <div>虚拟 IP: {selectedPeer.assigned_ip_v4}</div>
                <div className="truncate">公钥: {selectedPeer.public_key}</div>
                <div>公网来源: {selectedPeer.last_endpoint || '暂无上报'}</div>
              </div>

              <form onSubmit={handleSavePeer} className="space-y-4">
                <Input
                  label="设备名称"
                  value={editPeerName}
                  onChange={(e) => setEditPeerName(e.target.value)}
                  required
                />

                <Switch checked={editPeerActive} onChange={setEditPeerActive} label="允许该设备接入组网隧道" />

                <CapabilityGuard capabilities={network.capabilities} require="rate_limit">
                  <PermissionGuard
                    path={`${netPath}/peers/${selectedPeer.id}`}
                    require={Privileges.PeerConfigRateLimit}
                  >
                    <div className="space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                      <div className="flex items-center gap-1.5 text-xs font-semibold">
                        <Gauge className="h-3.5 w-3.5 text-indigo-500" />
                        <span>设备独立限速</span>
                      </div>
                      <div className="grid grid-cols-2 gap-3">
                        <Input
                          type="number"
                          min={0}
                          step="any"
                          label="上行限速 (Mbps)"
                          placeholder="继承配额"
                          value={editRateUpMbps}
                          onChange={(e) => setEditRateUpMbps(e.target.value)}
                        />
                        <Input
                          type="number"
                          min={0}
                          step="any"
                          label="下行限速 (Mbps)"
                          placeholder="继承配额"
                          value={editRateDownMbps}
                          onChange={(e) => setEditRateDownMbps(e.target.value)}
                        />
                      </div>
                    </div>
                  </PermissionGuard>
                </CapabilityGuard>

                <div className="grid grid-cols-2 gap-2.5 pt-1">
                  <Button type="button" variant="secondary" onClick={() => setSelectedPeer(null)}>
                    取消
                  </Button>
                  <Button type="submit" loading={savingPeer}>
                    保存设备设置
                  </Button>
                </div>
              </form>
            </div>

            {(selectedPeer.user_id === user?.id || canAllocateAny) && (
              <div className="border-t border-zinc-200 pt-4 dark:border-zinc-800">
                <Button
                  variant="danger-subtle"
                  className="w-full"
                  onClick={() => setDeletingPeer(selectedPeer)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>永久删除此设备并释放内网 IP</span>
                </Button>
              </div>
            )}
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(deletingPeer)}
        title="确认删除设备？"
        description={`删除 ${deletingPeer?.name} (${deletingPeer?.assigned_ip_v4}) 后，边缘网关将立即移除其内核隧道与限速规则。`}
        confirmLabel="立即删除"
        onConfirm={handleConfirmDeletePeer}
        onCancel={() => setDeletingPeer(null)}
      />
    </Card>
  );
}
