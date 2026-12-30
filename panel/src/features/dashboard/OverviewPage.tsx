import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Cpu,
  Gift,
  Laptop,
  Network as NetworkIcon,
  RefreshCw,
  Server,
  Users,
} from 'lucide-react';
import {
  Privileges,
  formatBytes,
  formatDateTime,
  formatRateLimitKbps,
  formatThroughputBps,
  type ClusterOverview,
  type GatewayNode,
  type Network,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ProgressBar,
  Skeleton,
  StatCard,
  StatusDot,
  TrafficAreaChart,
  usePermission,
} from '@nexuswan/ui';
import { PageHeader } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

export function OverviewPage() {
  const { api, user, latestOverview, throughputSeries, pushThroughputSample, subscribeSSE } = useAuth();
  const { can, canAnyUnder } = usePermission();

  const canSysAudit = can('/system', Privileges.SysAudit);
  const canViewNodes = canAnyUnder('/nodes', Privileges.NodeAudit);
  const canViewNetworks = canAnyUnder('/networks', Privileges.NetworkAudit);

  const [overview, setOverview] = useState<ClusterOverview | null>(null);
  const [nodes, setNodes] = useState<GatewayNode[]>([]);
  const [networks, setNetworks] = useState<Network[]>([]);
  const [loading, setLoading] = useState(true);

  const loadDashboard = useCallback(async () => {
    try {
      const tasks: Promise<void>[] = [];
      if (canSysAudit) {
        tasks.push(
          api.getSystemOverview().then((ov) => {
            setOverview(ov);
            pushThroughputSample(ov.cluster_rx_bps, ov.cluster_tx_bps);
          }),
        );
      }
      if (canViewNodes) {
        tasks.push(api.listNodes().then(setNodes));
      }
      if (canViewNetworks) {
        tasks.push(api.listNetworks().then(setNetworks));
      }
      await Promise.all(tasks);
    } finally {
      setLoading(false);
    }
  }, [api, canSysAudit, canViewNetworks, canViewNodes, pushThroughputSample]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (latestOverview) {
      setOverview(latestOverview);
    }
  }, [latestOverview]);

  useEffect(() => {
    return subscribeSSE((evt) => {
      if (evt.type === 'node.online' || evt.type === 'node.offline' || evt.type === 'node.metrics') {
        if (canViewNodes) {
          api.listNodes().then(setNodes).catch(() => undefined);
        }
      }
      if (evt.type === 'peer.offline' || evt.type === 'peer.online') {
        if (canViewNetworks) {
          api.listNetworks().then(setNetworks).catch(() => undefined);
        }
      }
    });
  }, [api, canViewNetworks, canViewNodes, subscribeSSE]);

  const quota = user?.quota;

  return (
    <div className="space-y-6">
      <PageHeader
        title={canSysAudit ? '总览' : `你好，${user?.username}`}
        actions={
          <Button variant="secondary" size="sm" onClick={loadDashboard}>
            <RefreshCw className="h-3.5 w-3.5" />
            <span>刷新</span>
          </Button>
        }
      />

      {/* Global Cluster KPIs & Live Throughput Chart (for Sys.Audit holders) */}
      {canSysAudit && (
        <>
          {loading && !overview ? (
            <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
              {Array.from({ length: 4 }).map((_, idx) => (
                <Skeleton key={idx} className="h-24 sm:h-28" />
              ))}
            </div>
          ) : (
            overview && (
              <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
                <StatCard
                  label="边缘网关节点"
                  value={`${overview.online_nodes} / ${overview.total_nodes}`}
                  subtext="在线连接 / 已注册总数"
                  accent="emerald"
                  icon={<Server className="h-4 w-4" />}
                />
                <StatCard
                  label="活跃虚拟专网"
                  value={`${overview.active_networks} / ${overview.total_networks}`}
                  subtext="运行中 / 组网总数"
                  accent="indigo"
                  icon={<NetworkIcon className="h-4 w-4" />}
                />
                <StatCard
                  label="全网终端设备"
                  value={`${overview.online_peers} / ${overview.total_peers}`}
                  subtext={
                    overview.suspended_peers > 0
                      ? `${overview.suspended_peers} 台因超额或到期挂起`
                      : '所有设备配额状态正常'
                  }
                  accent={overview.suspended_peers > 0 ? 'amber' : 'emerald'}
                  icon={<Laptop className="h-4 w-4" />}
                />
                <StatCard
                  label="注册用户规模"
                  value={overview.total_users}
                  subtext={`实时吞吐 ${formatThroughputBps(overview.cluster_rx_bps + overview.cluster_tx_bps)}`}
                  accent="default"
                  icon={<Users className="h-4 w-4" />}
                />
              </div>
            )
          )}

          <Card className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="h-4 w-4 text-indigo-500" />
                <h2 className="text-sm font-semibold">实时总吞吐</h2>
              </div>
            </div>
            <TrafficAreaChart data={throughputSeries} mode="throughput" height={190} />
          </Card>
        </>
      )}

      {/* Personal Quota Self-Service Summary Card */}
      {quota && (
        <Card className="space-y-4">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold">我的配额与速率策略</h2>
              <p className="mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
                有效期至：{formatDateTime(quota.expires_at)} · 默认速率：上行 {formatRateLimitKbps(quota.default_up_kbps)} / 下行{' '}
                {formatRateLimitKbps(quota.default_down_kbps)}
              </p>
            </div>
            <Link to="/account" className="w-full shrink-0 sm:w-auto">
              <Button variant="secondary" size="sm" className="w-full sm:w-auto">
                <Gift className="h-3.5 w-3.5" />
                <span>使用兑换码 / API 凭证</span>
              </Button>
            </Link>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-zinc-200/70 bg-zinc-50/60 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/50">
              <div className="mb-2 flex justify-between text-xs tabular-nums">
                <span className="text-zinc-500 dark:text-zinc-400">已接入终端设备</span>
                <span className="font-medium">
                  {user?.device_count || 0} / {quota.max_devices > 0 ? `${quota.max_devices} 台` : '不限数量'}
                </span>
              </div>
              <ProgressBar value={user?.device_count || 0} max={quota.max_devices > 0 ? quota.max_devices : 100} />
            </div>

            <div className="rounded-xl border border-zinc-200/70 bg-zinc-50/60 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/50">
              <div className="mb-2 flex justify-between text-xs tabular-nums">
                <span className="text-zinc-500 dark:text-zinc-400">本周期计费流量</span>
                <span className="font-medium">
                  {formatBytes(quota.traffic_used_bytes)} /{' '}
                  {quota.traffic_limit_bytes > 0 ? formatBytes(quota.traffic_limit_bytes) : '无上限'}
                </span>
              </div>
              <ProgressBar
                value={quota.traffic_used_bytes}
                max={quota.traffic_limit_bytes > 0 ? quota.traffic_limit_bytes : Math.max(1, quota.traffic_used_bytes * 2)}
              />
            </div>
          </div>
        </Card>
      )}

      {/* Edge Nodes Snapshot */}
      {canViewNodes && nodes.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">边缘网关节点健康状态</h2>
            <Link to="/nodes" className="inline-flex items-center gap-1 text-xs font-medium text-indigo-500 hover:text-indigo-400">
              <span>管理全部节点</span>
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {nodes.slice(0, 6).map((node) => {
              const memPct =
                node.system_metrics?.mem_total_bytes > 0
                  ? Math.round((node.system_metrics.mem_used_bytes / node.system_metrics.mem_total_bytes) * 100)
                  : 0;
              return (
                <Card key={node.id} className="space-y-3 p-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <StatusDot
                        state={node.status === 'draining' ? 'warning' : node.connected ? 'online' : 'offline'}
                      />
                      <span className="text-sm font-semibold">{node.name}</span>
                    </div>
                    <Badge tone={node.connected ? 'success' : 'neutral'}>
                      {node.traffic_multiplier}x 倍率
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between gap-2 font-mono text-xs text-zinc-500 dark:text-zinc-400">
                    <span className="truncate">{node.public_host}</span>
                    <span className="shrink-0">{node.region.toUpperCase()}</span>
                  </div>
                  <div className="flex items-center justify-between border-t border-zinc-200/70 pt-2.5 text-xs text-zinc-500 tabular-nums dark:border-zinc-800 dark:text-zinc-400">
                    <span className="inline-flex items-center gap-1">
                      <Cpu className="h-3.5 w-3.5" />
                      CPU {(node.system_metrics?.cpu_percent || 0).toFixed(1)}% · 内存 {memPct}%
                    </span>
                    <span>{node.network_count} 个网络</span>
                  </div>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {/* Authorized Virtual Networks Quick Access */}
      {canViewNetworks && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">可用虚拟专网</h2>
            <Link to="/networks" className="inline-flex items-center gap-1 text-xs font-medium text-indigo-500 hover:text-indigo-400">
              <span>网络工作台</span>
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Link>
          </div>

          {networks.length === 0 ? (
            <EmptyState title="暂无可用虚拟专网" />
          ) : (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {networks.map((net) => (
                <Link key={net.id} to={`/networks/${net.id}`}>
                  <Card className="group h-full space-y-3 p-4 transition hover:border-indigo-500/50">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-zinc-900 group-hover:text-indigo-500 dark:text-zinc-100">
                        {net.name}
                      </span>
                      <Badge tone={net.isolation_mode === 'mesh' ? 'success' : 'warning'}>
                        {net.isolation_mode === 'mesh' ? 'Mesh 互通' : '终端隔离'}
                      </Badge>
                    </div>
                    <div className="truncate font-mono text-xs text-zinc-500 tabular-nums dark:text-zinc-400">
                      {net.cidr_v4} · {net.public_endpoint}
                    </div>
                    <div className="flex items-center justify-between border-t border-zinc-200/70 pt-2.5 text-xs text-zinc-500 tabular-nums dark:border-zinc-800 dark:text-zinc-400">
                      <span>
                        在线设备 {net.online_peer_count} / {net.peer_count}
                      </span>
                      <span className="text-indigo-500">管理设备 →</span>
                    </div>
                  </Card>
                </Link>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
