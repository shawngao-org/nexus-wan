import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Cpu,
  HardDrive,
  KeyRound,
  Plus,
  RefreshCw,
  Save,
  Server,
  Settings2,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  Privileges,
  buildAgentDeploySnippets,
  formatBytes,
  formatRelativeTime,
  formatThroughputBps,
  type GatewayNode,
  type NodeDeployCommands,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopySnippet,
  Drawer,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PermissionGuard,
  ProgressBar,
  Skeleton,
  StatusDot,
  Switch,
  Tabs,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

export function NodesPage() {
  const { api, subscribeSSE } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const canModifySys = can('/system', Privileges.SysModify);

  const [nodes, setNodes] = useState<GatewayNode[]>([]);
  const [loading, setLoading] = useState(true);

  // Create Node Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newRegion, setNewRegion] = useState('hk');
  const [newHost, setNewHost] = useState('');
  const [newMultiplier, setNewMultiplier] = useState('1.0');
  const [creating, setCreating] = useState(false);

  // One-Click Docker Deploy Modal
  const [deployModal, setDeployModal] = useState<{ nodeName: string; cmds: NodeDeployCommands } | null>(null);
  const [deployTab, setDeployTab] = useState<'run' | 'compose'>('run');
  const [deployServerInput, setDeployServerInput] = useState('');
  const [savingDefaultUrl, setSavingDefaultUrl] = useState(false);

  const openDeployModalWith = (nodeName: string, cmds: NodeDeployCommands) => {
    setDeployTab('run');
    const initialBase =
      cmds.server_base_url ||
      cmds.server_stream_url.replace(/\/api\/v1\/agent\/stream$/, '');
    setDeployServerInput(initialBase);
    setDeployModal({ nodeName, cmds });
  };

  const liveDeploySnippets = useMemo(() => {
    if (!deployModal) return null;
    return buildAgentDeploySnippets({
      nodeName: deployModal.nodeName,
      serverAddress: deployServerInput || deployModal.cmds.server_stream_url,
      nodeToken: deployModal.cmds.node_token,
      agentImage: deployModal.cmds.agent_image,
      udpPortRange: deployModal.cmds.udp_port_range,
    });
  }, [deployModal, deployServerInput]);

  const handleSaveDefaultServerUrl = async () => {
    if (!deployServerInput.trim()) return;
    setSavingDefaultUrl(true);
    try {
      const updated = await api.updateSystemSettings({
        agent_server_url: deployServerInput.trim(),
      });
      setDeployServerInput(updated.agent_server_url || updated.public_server_url);
      toast.success('已保存为默认节点回连地址');
    } catch (err) {
      toast.error('保存默认地址失败', extractErrorMessage(err));
    } finally {
      setSavingDefaultUrl(false);
    }
  };

  // Edit Node Drawer
  const [editingNode, setEditingNode] = useState<GatewayNode | null>(null);
  const [editName, setEditName] = useState('');
  const [editRegion, setEditRegion] = useState('');
  const [editHost, setEditHost] = useState('');
  const [editMultiplier, setEditMultiplier] = useState('1.0');
  const [editDraining, setEditDraining] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);

  // Confirmations
  const [rotatingNode, setRotatingNode] = useState<GatewayNode | null>(null);
  const [deletingNode, setDeletingNode] = useState<GatewayNode | null>(null);

  const loadNodes = useCallback(async () => {
    try {
      const list = await api.listNodes();
      setNodes(list);
    } catch (err) {
      toast.error('获取边缘节点失败', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [api, toast]);

  useEffect(() => {
    loadNodes();
  }, [loadNodes]);

  useEffect(() => {
    return subscribeSSE((evt) => {
      if (
        evt.type === 'node.online' ||
        evt.type === 'node.offline' ||
        evt.type === 'node.metrics' ||
        evt.type === 'node.sync_ack'
      ) {
        api.listNodes().then(setNodes).catch(() => undefined);
      }
    });
  }, [api, subscribeSSE]);

  const handleCreateNode = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const mult = Number(newMultiplier);
      const res = await api.createNode({
        name: newName.trim(),
        region: newRegion.trim() || 'default',
        public_host: newHost.trim(),
        traffic_multiplier: Number.isNaN(mult) ? 1.0 : mult,
      });
      setCreateOpen(false);
      setNewName('');
      setNewHost('');
      setNewMultiplier('1.0');
      openDeployModalWith(res.node.name, res.deploy);
      await loadNodes();
      toast.success('边缘节点已添加');
    } catch (err) {
      toast.error('注册节点失败', extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const openEditDrawer = (node: GatewayNode) => {
    setEditingNode(node);
    setEditName(node.name);
    setEditRegion(node.region);
    setEditHost(node.public_host);
    setEditMultiplier(String(node.traffic_multiplier));
    setEditDraining(node.status === 'draining');
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingNode) return;
    setSavingEdit(true);
    try {
      await api.updateNode(editingNode.id, {
        name: editName.trim(),
        region: editRegion.trim(),
        public_host: editHost.trim(),
        traffic_multiplier: Number(editMultiplier),
        status: editDraining ? 'draining' : editingNode.connected ? 'online' : 'offline',
      });
      setEditingNode(null);
      await loadNodes();
      toast.success('边缘节点配置已更新');
    } catch (err) {
      toast.error('更新失败', extractErrorMessage(err));
    } finally {
      setSavingEdit(false);
    }
  };

  const handleConfirmRotate = async () => {
    if (!rotatingNode) return;
    try {
      const cmds = await api.rotateNodeToken(rotatingNode.id);
      const nodeName = rotatingNode.name;
      setRotatingNode(null);
      setEditingNode(null);
      openDeployModalWith(nodeName, cmds);
      await loadNodes();
      toast.success('已生成新的部署命令');
    } catch (err) {
      toast.error('轮换凭证失败', extractErrorMessage(err));
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingNode) return;
    try {
      await api.deleteNode(deletingNode.id);
      setDeletingNode(null);
      setEditingNode(null);
      await loadNodes();
      toast.success('边缘节点已移除');
    } catch (err) {
      toast.error('删除节点失败', extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="边缘节点"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={loadNodes}>
              <RefreshCw className="h-3.5 w-3.5" />
              <span>刷新</span>
            </Button>
            <PermissionGuard path="/nodes" require={Privileges.NodeAllocate}>
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>添加节点</span>
              </Button>
            </PermissionGuard>
          </>
        }
      />

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          <Skeleton className="h-56" />
          <Skeleton className="h-56" />
        </div>
      ) : nodes.length === 0 ? (
        <EmptyState
          title="暂无边缘节点"
          action={
            <PermissionGuard path="/nodes" require={Privileges.NodeAllocate}>
              <Button onClick={() => setCreateOpen(true)}>
                <Plus className="h-4 w-4" />
                <span>添加节点</span>
              </Button>
            </PermissionGuard>
          }
        />
      ) : (
        <div className="grid gap-5 md:grid-cols-2">
          {nodes.map((node) => {
            const m = node.system_metrics;
            const caps = node.runtime_capabilities;
            const memPct = m?.mem_total_bytes > 0 ? Math.round((m.mem_used_bytes / m.mem_total_bytes) * 100) : 0;
            const syncOk = !node.last_sync_error && node.applied_revision >= node.desired_revision;

            return (
              <Card key={node.id} className="flex flex-col justify-between space-y-4">
                {/* Card Header */}
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusDot
                        state={node.status === 'draining' ? 'warning' : node.connected ? 'online' : 'offline'}
                      />
                      <h3 className="text-base font-semibold">{node.name}</h3>
                      <Badge tone="neutral">{node.region.toUpperCase()}</Badge>
                      <Badge tone="accent">{node.traffic_multiplier}x 倍率</Badge>
                    </div>
                    <p className="break-all font-mono text-xs text-zinc-500 sm:break-normal dark:text-zinc-400">
                      公网入口: {node.public_host} · 心跳: {formatRelativeTime(node.last_heartbeat_at)}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {node.status === 'draining' ? (
                      <Badge tone="warning">维护中</Badge>
                    ) : node.connected ? (
                      <Badge tone="success">在线</Badge>
                    ) : (
                      <Badge tone="danger">离线</Badge>
                    )}

                    {!node.connected && (
                      <PermissionGuard path={`/nodes/${node.id}`} require={Privileges.NodeAllocate}>
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={async () => {
                            try {
                              const cmds = await api.rotateNodeToken(node.id);
                              openDeployModalWith(node.name, cmds);
                            } catch (err) {
                              toast.error('获取部署命令失败', extractErrorMessage(err));
                            }
                          }}
                        >
                          <Terminal className="h-3.5 w-3.5" />
                          <span>部署</span>
                        </Button>
                      </PermissionGuard>
                    )}

                    <PermissionGuard path={`/nodes/${node.id}`} require={Privileges.NodeConfig}>
                      <Button
                        variant="secondary"
                        size="icon"
                        onClick={() => openEditDrawer(node)}
                        title="配置节点"
                      >
                        <Settings2 className="h-4 w-4" />
                      </Button>
                    </PermissionGuard>
                  </div>
                </div>

                {/* Telemetry Bars */}
                <div className="grid gap-3 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3.5 sm:grid-cols-2 dark:border-zinc-800 dark:bg-zinc-950/60">
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs tabular-nums">
                      <span className="inline-flex items-center gap-1 text-zinc-500">
                        <Cpu className="h-3.5 w-3.5" /> CPU 负载
                      </span>
                      <span className="font-medium">{(m?.cpu_percent || 0).toFixed(1)}%</span>
                    </div>
                    <ProgressBar value={m?.cpu_percent || 0} max={100} />
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs tabular-nums">
                      <span className="inline-flex items-center gap-1 text-zinc-500">
                        <HardDrive className="h-3.5 w-3.5" /> 内存 ({memPct}%)
                      </span>
                      <span className="font-medium">{formatBytes(m?.mem_used_bytes || 0, 1)}</span>
                    </div>
                    <ProgressBar value={m?.mem_used_bytes || 0} max={m?.mem_total_bytes || 1} />
                  </div>
                </div>

                {/* Runtime Capabilities & Sync Revision Footer */}
                <div className="space-y-2 border-t border-zinc-200/70 pt-3 text-xs dark:border-zinc-800">
                  <div className="flex flex-wrap items-center justify-between gap-2 tabular-nums">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {caps?.wg_runtime_backend && (
                        <Badge tone="neutral">
                          {caps.wg_runtime_backend === 'kernel_netlink' ? '内核态' : '用户态'}
                        </Badge>
                      )}
                      {caps?.qos_backend && (
                        <Badge tone="neutral">
                          {caps.qos_backend === 'tc_htb_ifb' ? 'HTB+IFB' : caps.qos_backend}
                        </Badge>
                      )}
                      {caps?.nftables_ready && <Badge tone="success">nftables</Badge>}
                      {caps?.supported_drivers?.includes('headscale') && (
                        <Badge tone="accent">DERP/STUN</Badge>
                      )}
                    </div>

                    <span className="font-mono text-zinc-500">
                      ↓ {formatThroughputBps(m?.total_rx_bps)} · ↑ {formatThroughputBps(m?.total_tx_bps)}
                    </span>
                  </div>

                  <div className="flex items-center justify-between text-[11px] text-zinc-500 tabular-nums dark:text-zinc-400">
                    <span>
                      承载网络: {node.network_count} 个 · 活跃隧道 Peer: {m?.active_peers || 0}
                    </span>
                    <span className={syncOk ? 'text-emerald-500' : 'text-amber-500'}>
                      修订版本 v{node.applied_revision} / v{node.desired_revision}
                    </span>
                  </div>

                  {node.last_sync_error && (
                    <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-500">
                      调谐报错: {node.last_sync_error}
                    </div>
                  )}
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Register New Node Modal */}
      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="添加边缘节点">
        <form onSubmit={handleCreateNode} className="space-y-4">
          <Input
            label="节点名称"
            placeholder="例如 HK-CN2-01"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            required
          />
          <div className="grid gap-4 sm:grid-cols-2">
            <Input
              label="地域标识"
              placeholder="hk / jp / sh"
              value={newRegion}
              onChange={(e) => setNewRegion(e.target.value)}
            />
            <Input
              type="number"
              step="0.1"
              min="0"
              label="流量倍率"
              value={newMultiplier}
              onChange={(e) => setNewMultiplier(e.target.value)}
            />
          </div>
          <Input
            label="公网域名或 IP"
            placeholder="例如 hk01.example.com 或 203.0.113.10"
            value={newHost}
            onChange={(e) => setNewHost(e.target.value)}
            required
          />
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creating}>
              <Server className="h-4 w-4" />
              <span>创建并获取部署命令</span>
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* One-Click Docker Deployment Modal */}
      <Modal
        open={Boolean(deployModal)}
        onClose={() => setDeployModal(null)}
        title={`部署节点: ${deployModal?.nodeName || ''}`}
      >
        {deployModal && liveDeploySnippets && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                控制端回连地址
              </label>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <input
                  type="text"
                  value={deployServerInput}
                  onChange={(e) => setDeployServerInput(e.target.value)}
                  placeholder="例如 https://wan.example.com 或 203.0.113.10:8080"
                  className="h-9 w-full rounded-lg border border-zinc-200 bg-white px-3 font-mono text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 sm:flex-1 dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-100"
                />
                {canModifySys && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    loading={savingDefaultUrl}
                    onClick={handleSaveDefaultServerUrl}
                    className="h-9 w-full sm:w-auto"
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>存为默认</span>
                  </Button>
                )}
              </div>
            </div>

            <Tabs
              tabs={[
                { key: 'run', label: 'Docker Run' },
                { key: 'compose', label: 'Docker Compose' },
              ]}
              activeKey={deployTab}
              onChange={setDeployTab}
            />

            <CopySnippet
              code={deployTab === 'run' ? liveDeploySnippets.dockerRun : liveDeploySnippets.dockerCompose}
            />

            <ModalFooter>
              <Button onClick={() => setDeployModal(null)}>关闭</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      {/* Edit Node Slide-Over Drawer */}
      <Drawer
        open={Boolean(editingNode)}
        onClose={() => setEditingNode(null)}
        title={`配置节点: ${editingNode?.name || ''}`}
      >
        {editingNode && (
          <div className="flex min-h-full flex-col justify-between gap-6">
            <form id="edit-node-form" onSubmit={handleSaveEdit} className="space-y-4">
              <Input label="节点名称" value={editName} onChange={(e) => setEditName(e.target.value)} required />
              <Input label="地域标签" value={editRegion} onChange={(e) => setEditRegion(e.target.value)} />
              <Input label="公网主机域名或 IP" value={editHost} onChange={(e) => setEditHost(e.target.value)} required />
              <Input
                type="number"
                step="0.1"
                min="0"
                label="流量计费倍率"
                value={editMultiplier}
                onChange={(e) => setEditMultiplier(e.target.value)}
              />
              <div className="rounded-xl border border-zinc-200/80 bg-zinc-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
                <Switch checked={editDraining} onChange={setEditDraining} label="维护模式（暂停挂载新专网）" />
              </div>
              <div className="grid grid-cols-2 gap-2.5 pt-1">
                <Button type="button" variant="secondary" onClick={() => setEditingNode(null)}>
                  取消
                </Button>
                <Button type="submit" loading={savingEdit}>
                  保存节点设置
                </Button>
              </div>
            </form>

            <PermissionGuard path={`/nodes/${editingNode.id}`} require={Privileges.NodeAllocate}>
              <div className="space-y-3 border-t border-zinc-200 pt-4 dark:border-zinc-800">
                <p className="text-xs font-medium text-zinc-500">高危运维操作</p>
                <div className="flex flex-col gap-2">
                  <Button variant="secondary" className="w-full" onClick={() => setRotatingNode(editingNode)}>
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>轮换节点凭证并获取部署命令</span>
                  </Button>
                  <Button variant="danger-subtle" className="w-full" onClick={() => setDeletingNode(editingNode)}>
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>移除该边缘节点</span>
                  </Button>
                </div>
              </div>
            </PermissionGuard>
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={Boolean(rotatingNode)}
        title="确认轮换节点接入 Token？"
        description={`轮换后，${rotatingNode?.name} 当前运行的 Agent 容器会立即断开连接，你需要用新生成的命令替换容器环境变量。`}
        confirmLabel="确认轮换"
        onConfirm={handleConfirmRotate}
        onCancel={() => setRotatingNode(null)}
      />

      <ConfirmDialog
        open={Boolean(deletingNode)}
        title="确认移除边缘节点？"
        description={`即将永久移除节点 ${deletingNode?.name}（需先确保其下未挂载任何虚拟网络）。`}
        confirmLabel="确认移除"
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeletingNode(null)}
      />
    </div>
  );
}
