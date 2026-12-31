import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Globe, Network as NetworkIcon, Plus, RefreshCw } from 'lucide-react';
import {
  Privileges,
  formatDriverBadge,
  type Capabilities,
  type DriverDescriptor,
  type GatewayNode,
  type Network,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PermissionGuard,
  Select,
  Skeleton,
  StatusDot,
  Switch,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

const CAPABILITY_LABELS: Array<{ key: keyof Capabilities; label: string }> = [
  { key: 'relay_management', label: '自建 DERP 中继' },
  { key: 'rate_limit', label: '单设备限速' },
  { key: 'traffic_quota', label: '流量统计' },
  { key: 'route_management', label: '子网路由' },
  { key: 'firewall_policy', label: '流量防火墙' },
  { key: 'config_export', label: '二维码/.conf' },
  { key: 'subscription_sync', label: '客户端热同步' },
];

export function NetworksPage() {
  const { api, subscribeSSE } = useAuth();
  const { canAnyUnder } = usePermission();
  const toast = useToast();
  const navigate = useNavigate();

  const [networks, setNetworks] = useState<Network[]>([]);
  const [drivers, setDrivers] = useState<DriverDescriptor[]>([]);
  const [nodes, setNodes] = useState<GatewayNode[]>([]);
  const [loading, setLoading] = useState(true);

  // Create Network Modal State
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [nodeId, setNodeId] = useState('');
  const [driverType, setDriverType] = useState('wireguard');
  const [ifaceName, setIfaceName] = useState('wg0');
  const [cidrV4, setCidrV4] = useState('10.100.0.0/24');
  const [listenPort, setListenPort] = useState('51820');
  const [publicEndpoint, setPublicEndpoint] = useState('');
  const [dnsText, setDnsText] = useState('223.5.5.5, 1.1.1.1');
  const [mtu, setMtu] = useState('1420');
  const [isolationMode, setIsolationMode] = useState<'mesh' | 'isolated'>('mesh');
  const [enableNatExit, setEnableNatExit] = useState(false);
  const [enablePublicDerp, setEnablePublicDerp] = useState(false);
  const [creating, setCreating] = useState(false);

  const canViewNodes = canAnyUnder('/nodes', Privileges.NodeAudit);

  const loadData = useCallback(async () => {
    try {
      const [netList, drvList] = await Promise.all([api.listNetworks(), api.listDrivers()]);
      setNetworks(netList);
      setDrivers(drvList);
      if (canViewNodes) {
        const nodeList = await api.listNodes();
        setNodes(nodeList);
      }
    } catch (err) {
      toast.error('加载网络列表失败', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [api, canViewNodes, toast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  useEffect(() => {
    const unsub = subscribeSSE((evt) => {
      if (
        evt.type === 'peer.offline' ||
        evt.type === 'peer.online' ||
        evt.type === 'node.online' ||
        evt.type === 'node.offline'
      ) {
        api.listNetworks().then(setNetworks).catch(() => undefined);
      }
    });
    const timer = window.setInterval(() => {
      api.listNetworks().then(setNetworks).catch(() => undefined);
    }, 20000);
    return () => {
      unsub();
      window.clearInterval(timer);
    };
  }, [api, subscribeSSE]);

  // Auto-recommend non-conflicting interface, CIDR, and port 51820+N when opening wizard
  const applyRecommendedDefaultsForDriver = (nextDriver: string) => {
    const idx = networks.length;
    if (nextDriver === 'headscale') {
      setIfaceName(`ts${idx}`);
      setCidrV4(`100.64.${idx % 250}.0/24`);
    } else {
      setIfaceName(`wg${idx}`);
      setCidrV4(`10.100.${idx % 250}.0/24`);
    }
    setListenPort(String(51820 + idx));
    const defaultNode = nodes.find((n) => n.id === nodeId) || nodes.find((n) => n.status !== 'draining') || nodes[0];
    if (defaultNode) {
      setNodeId(defaultNode.id);
      setPublicEndpoint(`${defaultNode.public_host}:${51820 + idx}`);
    }
  };

  const openCreateWizard = () => {
    setDriverType('wireguard');
    setEnablePublicDerp(false);
    setEnableNatExit(false);
    applyRecommendedDefaultsForDriver('wireguard');
    setCreateOpen(true);
  };

  const selectedDriver = useMemo(
    () => drivers.find((d) => d.type === driverType) || drivers[0],
    [driverType, drivers],
  );

  const handleNodeChange = (nextNodeId: string) => {
    setNodeId(nextNodeId);
    const targetNode = nodes.find((n) => n.id === nextNodeId);
    if (targetNode) {
      setPublicEndpoint(`${targetNode.public_host}:${listenPort || '51820'}`);
    }
  };

  const handleCreateNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeId) {
      toast.error('请先选择承载该网络的边缘网关节点');
      return;
    }
    setCreating(true);
    try {
      const dnsList = dnsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const created = await api.createNetwork({
        name: name.trim(),
        node_id: nodeId,
        driver_type: driverType,
        interface_name: ifaceName.trim(),
        cidr_v4: cidrV4.trim(),
        listen_port: Number(listenPort),
        public_endpoint: publicEndpoint.trim() || undefined,
        dns_servers: dnsList,
        mtu: Number(mtu) || 1420,
        isolation_mode: isolationMode,
        enable_nat_exit: driverType === 'wireguard' ? enableNatExit : false,
        driver_meta:
          driverType === 'headscale'
            ? {
                enable_public_derp: enablePublicDerp,
                enable_magic_dns: true,
              }
            : undefined,
      });
      setCreateOpen(false);
      setName('');
      toast.success('虚拟专网已创建', '配置已通过加密通道实时下推至边缘网关节点');
      navigate(`/networks/${created.id}`);
    } catch (err) {
      toast.error('创建网络失败', extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="虚拟专网"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={loadData}>
              <RefreshCw className="h-3.5 w-3.5" />
              <span>刷新</span>
            </Button>
            <PermissionGuard path="/networks" require={Privileges.NetworkAllocate}>
              <Button size="sm" onClick={openCreateWizard}>
                <Plus className="h-3.5 w-3.5" />
                <span>新建专网</span>
              </Button>
            </PermissionGuard>
          </>
        }
      />

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          <Skeleton className="h-52" />
          <Skeleton className="h-52" />
          <Skeleton className="h-52" />
        </div>
      ) : networks.length === 0 ? (
        <EmptyState
          title="暂无虚拟专网"
          action={
            <PermissionGuard path="/networks" require={Privileges.NetworkAllocate}>
              <Button onClick={openCreateWizard}>
                <Plus className="h-4 w-4" />
                <span>新建专网</span>
              </Button>
            </PermissionGuard>
          }
        />
      ) : (
        <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
          {networks.map((net) => (
            <Link key={net.id} to={`/networks/${net.id}`}>
              <Card className="group flex h-full flex-col justify-between space-y-4 transition hover:border-indigo-500/50">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusDot state={net.node_connected && net.status === 'active' ? 'online' : 'warning'} />
                      <h3 className="text-base font-semibold group-hover:text-indigo-500">{net.name}</h3>
                    </div>
                    <Badge tone={net.isolation_mode === 'mesh' ? 'success' : 'warning'}>
                      {net.isolation_mode === 'mesh' ? 'Mesh 互通' : '客户端隔离'}
                    </Badge>
                  </div>

                  <div className="space-y-1 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3 font-mono text-xs tabular-nums dark:border-zinc-800 dark:bg-zinc-950/60">
                    <div className="flex justify-between">
                      <span className="text-zinc-500">虚拟网段:</span>
                      <span className="font-medium">{net.cidr_v4}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">
                        {net.driver_type === 'headscale' ? '实例标识:' : '网关接口:'}
                      </span>
                      <span>
                        {net.driver_type === 'headscale'
                          ? net.interface_name
                          : `${net.interface_name} (${net.gateway_ip_v4})`}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">
                        {net.driver_type === 'headscale' ? 'DERP 中继:' : '接入地址:'}
                      </span>
                      <span className="truncate pl-2">{net.public_endpoint}</span>
                    </div>
                  </div>

                  {/* Driver Capability Chips */}
                  <div className="flex flex-wrap gap-1.5">
                    <Badge tone="accent">{formatDriverBadge(net.driver_type)}</Badge>
                    {net.enable_nat_exit && (
                      <Badge tone="warning">
                        <Globe className="h-3 w-3" /> 全局出口 NAT
                      </Badge>
                    )}
                    {CAPABILITY_LABELS.filter((c) => net.capabilities?.[c.key])
                      .slice(0, 3)
                      .map((c) => (
                        <Badge key={c.key} tone="neutral">
                          {c.label}
                        </Badge>
                      ))}
                  </div>
                </div>

                <div className="flex items-center justify-between border-t border-zinc-200/70 pt-3 text-xs tabular-nums dark:border-zinc-800">
                  <span className="text-zinc-500 dark:text-zinc-400">
                    在线设备 <strong className="text-zinc-900 dark:text-zinc-100">{net.online_peer_count}</strong> /{' '}
                    {net.peer_count}
                  </span>
                  <span className="inline-flex items-center gap-1 font-medium text-indigo-500">
                    进入工作台 <ArrowRight className="h-3.5 w-3.5" />
                  </span>
                </div>
              </Card>
            </Link>
          ))}
        </div>
      )}

      {/* Create Network Wizard Modal */}
      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="新建虚拟专网">
        <form onSubmit={handleCreateNetwork} className="space-y-4">
          <Input
            label="专网名称"
            placeholder="例如 研发内网"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />

          <div className="grid gap-3 sm:grid-cols-2">
            <Select
              label="承载节点"
              value={nodeId}
              onChange={(e) => handleNodeChange(e.target.value)}
              options={
                nodes.length > 0
                  ? nodes.map((n) => ({
                      value: n.id,
                      label: `${n.name} (${n.connected ? '在线' : '离线'} · ${n.traffic_multiplier}x)`,
                    }))
                  : [{ value: '', label: '请先添加边缘节点' }]
              }
            />
            <Select
              label="协议类型"
              value={driverType}
              onChange={(e) => {
                const next = e.target.value;
                setDriverType(next);
                applyRecommendedDefaultsForDriver(next);
              }}
              options={drivers.map((d) => ({
                value: d.type,
                label: d.enabled ? d.display_name : `${d.display_name} [规划中]`,
              }))}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <Input
              label={driverType === 'headscale' ? '实例标识' : '虚拟网卡名'}
              value={ifaceName}
              onChange={(e) => setIfaceName(e.target.value)}
              placeholder={driverType === 'headscale' ? 'ts0' : 'wg0'}
              required
            />
            <Input
              label="IPv4 网段"
              value={cidrV4}
              onChange={(e) => setCidrV4(e.target.value)}
              placeholder={driverType === 'headscale' ? '100.64.0.0/24' : '10.100.0.0/24'}
              required
            />
            <Input
              type="number"
              label={driverType === 'headscale' ? 'DERP/STUN 端口' : '监听端口'}
              value={listenPort}
              onChange={(e) => {
                setListenPort(e.target.value);
                const targetNode = nodes.find((n) => n.id === nodeId);
                if (targetNode) setPublicEndpoint(`${targetNode.public_host}:${e.target.value}`);
              }}
              min={1024}
              max={65535}
              required
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <Input
                label={driverType === 'headscale' ? 'DERP 中继地址' : '接入地址'}
                value={publicEndpoint}
                onChange={(e) => setPublicEndpoint(e.target.value)}
                placeholder="hk01.example.com:51820"
              />
            </div>
            <Input
              type="number"
              label="MTU"
              value={mtu}
              onChange={(e) => setMtu(e.target.value)}
              min={1280}
              max={1500}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <Input
              label="DNS 服务器"
              value={dnsText}
              onChange={(e) => setDnsText(e.target.value)}
            />
            <Select
              label="互通模式"
              value={isolationMode}
              onChange={(e) => setIsolationMode(e.target.value as 'mesh' | 'isolated')}
              options={[
                { value: 'mesh', label: '全互通' },
                { value: 'isolated', label: '终端隔离' },
              ]}
            />
          </div>

          {driverType === 'headscale' ? (
            <Switch
              checked={enablePublicDerp}
              onChange={setEnablePublicDerp}
              label="启用官方公共 DERP 节点兜底"
            />
          ) : (
            <Switch
              checked={enableNatExit}
              onChange={setEnableNatExit}
              label="启用全局流量出口转发"
            />
          )}

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creating} disabled={!selectedDriver?.enabled}>
              <NetworkIcon className="h-4 w-4" />
              <span>创建并下发配置</span>
            </Button>
          </ModalFooter>
        </form>
      </Modal>
    </div>
  );
}
