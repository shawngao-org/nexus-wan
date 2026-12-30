import React, { useCallback, useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, GitBranch, Plus, Save, ShieldAlert, Trash2 } from 'lucide-react';
import {
  Privileges,
  type FirewallRule,
  type Network,
  type Peer,
  type Route,
  type UserGroup,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PermissionGuard,
  Select,
  Switch,
  copyToClipboard,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

// ============================================================================
// Subnet Routes Management Tab
// ============================================================================

export function RoutesPanel({ network }: { network: Network }) {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const netPath = `/networks/${network.id}`;
  const canEditRoute = can(netPath, Privileges.NetworkRoute);

  const [routes, setRoutes] = useState<Route[]>([]);
  const [peers, setPeers] = useState<Peer[]>([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [destCidr, setDestCidr] = useState('');
  const [viaPeerId, setViaPeerId] = useState('');
  const [desc, setDesc] = useState('');
  const [creating, setCreating] = useState(false);
  const [deletingRoute, setDeletingRoute] = useState<Route | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [rtList, peerPage] = await Promise.all([
        api.listRoutes(network.id),
        api.listPeers(network.id, { page: 1, page_size: 100 }).catch(() => null),
      ]);
      setRoutes(rtList);
      if (peerPage) setPeers(peerPage.items);
    } catch (err) {
      toast.error('获取子网路由失败', extractErrorMessage(err));
    }
  }, [api, network.id, toast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreateRoute = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      await api.createRoute(network.id, {
        destination_cidr: destCidr.trim(),
        via_peer_id: viaPeerId || null,
        description: desc.trim(),
        enabled: true,
      });
      setModalOpen(false);
      setDestCidr('');
      setViaPeerId('');
      setDesc('');
      await loadData();
      toast.success('子网路由已添加');
    } catch (err) {
      toast.error('创建子网路由失败', extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const handleToggleRoute = async (rt: Route) => {
    try {
      await api.updateRoute(network.id, rt.id, { enabled: !rt.enabled });
      await loadData();
      toast.success(rt.enabled ? '路由已暂停' : '路由已启用');
    } catch (err) {
      toast.error('切换路由状态失败', extractErrorMessage(err));
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingRoute) return;
    try {
      await api.deleteRoute(network.id, deletingRoute.id);
      setDeletingRoute(null);
      await loadData();
      toast.success('子网路由已删除');
    } catch (err) {
      toast.error('删除路由失败', extractErrorMessage(err));
    }
  };

  const resolveViaPeerLabel = (pid?: string | null) => {
    if (!pid) return '边缘网关节点直连内网 (NAT Masquerade)';
    const found = peers.find((p) => p.id === pid);
    return found ? `内网网关设备: ${found.name} (${found.assigned_ip_v4})` : `设备 ID: ${pid.slice(0, 8)}...`;
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">子网路由</h3>
        <PermissionGuard path={netPath} require={Privileges.NetworkRoute}>
          <Button size="sm" onClick={() => setModalOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>新增路由</span>
          </Button>
        </PermissionGuard>
      </div>

      {routes.length === 0 ? (
        <EmptyState title="暂无子网路由" />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {routes.map((rt) => (
            <div
              key={rt.id}
              className="flex items-start justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 sm:items-center sm:p-4 dark:border-zinc-800 dark:bg-zinc-950/60"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <GitBranch className="h-4 w-4 shrink-0 text-indigo-500" />
                  <span className="font-mono text-sm font-semibold">{rt.destination_cidr}</span>
                  <Badge tone={rt.enabled ? 'success' : 'neutral'}>{rt.enabled ? '生效中' : '已停用'}</Badge>
                </div>
                <p className="break-words text-xs text-zinc-600 dark:text-zinc-400">
                  {resolveViaPeerLabel(rt.via_peer_id)}
                </p>
                {rt.description && <p className="break-words text-[11px] text-zinc-400">{rt.description}</p>}
              </div>

              {canEditRoute && (
                <div className="flex shrink-0 items-center gap-2">
                  <Switch checked={rt.enabled} onChange={() => handleToggleRoute(rt)} />
                  <Button
                    variant="danger-subtle"
                    size="icon"
                    title="删除路由"
                    onClick={() => setDeletingRoute(rt)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title="新增子网路由规则">
        <form onSubmit={handleCreateRoute} className="space-y-4">
          <Input
            label="目标内网网段 (IPv4 CIDR)"
            placeholder="例如 192.168.50.0/24"
            value={destCidr}
            onChange={(e) => setDestCidr(e.target.value)}
            required
          />
          <Select
            label="下一跳转发网关"
            value={viaPeerId}
            onChange={(e) => setViaPeerId(e.target.value)}
            options={[
              { value: '', label: '由承载本专网的边缘网关宿主机直接转发' },
              ...peers.map((p) => ({
                value: p.id,
                label: `经由终端设备: ${p.name} (${p.assigned_ip_v4})`,
              })),
            ]}
          />
          <Input
            label="路由备注"
            placeholder="例如 家里群晖 NAS 与打印机所在网段"
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
          />
          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creating}>
              创建并推送
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingRoute)}
        title="确认删除子网路由？"
        description={`移除 ${deletingRoute?.destination_cidr} 后，客户端将不再把发往该网段的流量路由进专网隧道。`}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeletingRoute(null)}
      />
    </Card>
  );
}

// ============================================================================
// Data-Plane nftables Firewall Rules Editor Tab
// ============================================================================

type EditableRule = Omit<FirewallRule, 'id' | 'network_id'>;

export function FirewallPanel({ network }: { network: Network }) {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const netPath = `/networks/${network.id}`;
  const canEditFirewall = can(netPath, Privileges.NetworkFirewall);
  const canReadGroups = can('/access', Privileges.AccessUserAudit);

  const [rules, setRules] = useState<EditableRule[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  const loadRules = useCallback(async () => {
    try {
      const list = await api.listFirewallRules(network.id);
      setRules(
        list.map((r) => ({
          priority: r.priority,
          action: r.action,
          src_selector: r.src_selector,
          dst_selector: r.dst_selector,
          protocol: r.protocol,
          port_range: r.port_range || '',
          description: r.description || '',
          enabled: r.enabled,
        })),
      );
      setDirty(false);
      if (canReadGroups) {
        api.listGroups().then(setGroups).catch(() => undefined);
      }
    } catch (err) {
      toast.error('加载流量防火墙规则失败', extractErrorMessage(err));
    }
  }, [api, canReadGroups, network.id, toast]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const addBlankRule = () => {
    setRules((prev) => [
      ...prev,
      {
        priority: (prev.length + 1) * 10,
        action: 'allow',
        src_selector: 'all',
        dst_selector: 'network',
        protocol: 'all',
        port_range: '',
        description: '',
        enabled: true,
      },
    ]);
    setDirty(true);
  };

  const updateRuleAt = (idx: number, patch: Partial<EditableRule>) => {
    setRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
    setDirty(true);
  };

  const moveRule = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (target < 0 || target >= rules.length) return;
    const copy = [...rules];
    [copy[idx], copy[target]] = [copy[target], copy[idx]];
    setRules(copy.map((r, i) => ({ ...r, priority: (i + 1) * 10 })));
    setDirty(true);
  };

  const removeRuleAt = (idx: number) => {
    setRules((prev) => prev.filter((_, i) => i !== idx).map((r, i) => ({ ...r, priority: (i + 1) * 10 })));
    setDirty(true);
  };

  const handleSaveAll = async () => {
    setSaving(true);
    try {
      const normalized = rules.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
      await api.replaceFirewallRules(network.id, normalized);
      setDirty(false);
      await loadRules();
      toast.success('防火墙规则已保存');
    } catch (err) {
      toast.error('保存防火墙规则失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-sm font-semibold">流量防火墙</h3>

        {canEditFirewall && (
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={addBlankRule}>
              <Plus className="h-3.5 w-3.5" />
              <span>添加规则</span>
            </Button>
            <Button size="sm" loading={saving} disabled={!dirty} onClick={handleSaveAll}>
              <Save className="h-3.5 w-3.5" />
              <span>保存规则</span>
            </Button>
          </div>
        )}
      </div>

      {groups.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 rounded-xl border border-zinc-200/70 bg-zinc-50/60 px-3 py-2 text-[11px] text-zinc-500 dark:border-zinc-800 dark:bg-zinc-950/50">
          <span>快捷复制用户组选择器：</span>
          {groups.map((g) => (
            <button
              key={g.id}
              type="button"
              onClick={() => {
                void copyToClipboard(`group:${g.id}`).then((ok) => {
                  if (ok) toast.info(`已复制 group:${g.id} (${g.name})`);
                });
              }}
              className="rounded-md border border-zinc-300 bg-white px-2 py-0.5 font-mono text-zinc-700 hover:border-indigo-500 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300"
            >
              {g.name} (group:{g.id.slice(0, 6)}…)
            </button>
          ))}
        </div>
      )}

      {rules.length === 0 ? (
        <EmptyState title="暂无自定义过滤规则" />
      ) : (
        <div className="space-y-2.5">
          {rules.map((rule, idx) => (
            <div
              key={idx}
              className="grid grid-cols-1 items-center gap-2.5 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 sm:grid-cols-2 lg:grid-cols-[auto_132px_minmax(0,1fr)_minmax(0,1fr)_96px_140px_minmax(0,1fr)_auto] dark:border-zinc-800 dark:bg-zinc-950/60"
            >
              <div className="flex items-center justify-between gap-2 sm:col-span-2 lg:col-span-1 lg:justify-start">
                <div className="flex items-center gap-1.5">
                  <Badge tone="neutral">#{(idx + 1) * 10}</Badge>
                  {canEditFirewall && (
                    <div className="inline-flex items-center gap-1">
                      <Button
                        type="button"
                        variant="secondary"
                        size="icon"
                        title="上移优先级"
                        onClick={() => moveRule(idx, -1)}
                        disabled={idx === 0}
                        className="h-7 w-7"
                      >
                        <ArrowUp className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        size="icon"
                        title="下移优先级"
                        onClick={() => moveRule(idx, 1)}
                        disabled={idx === rules.length - 1}
                        className="h-7 w-7"
                      >
                        <ArrowDown className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  )}
                </div>

                {canEditFirewall && (
                  <div className="flex items-center gap-2 lg:hidden">
                    <Switch checked={rule.enabled} onChange={(next) => updateRuleAt(idx, { enabled: next })} />
                    <Button
                      type="button"
                      variant="danger-subtle"
                      size="icon"
                      title="删除规则"
                      onClick={() => removeRuleAt(idx)}
                      className="h-7 w-7"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                )}
              </div>

              <div>
                <Select
                  value={rule.action}
                  disabled={!canEditFirewall}
                  onChange={(e) => updateRuleAt(idx, { action: e.target.value as 'allow' | 'drop' })}
                  options={[
                    { value: 'allow', label: 'ALLOW 放行' },
                    { value: 'drop', label: 'DROP 丢弃' },
                  ]}
                />
              </div>

              <div>
                <Input
                  placeholder="源: all / group:..."
                  value={rule.src_selector}
                  disabled={!canEditFirewall}
                  onChange={(e) => updateRuleAt(idx, { src_selector: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>

              <div>
                <Input
                  placeholder="目标: network / IP"
                  value={rule.dst_selector}
                  disabled={!canEditFirewall}
                  onChange={(e) => updateRuleAt(idx, { dst_selector: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>

              <div>
                <Select
                  value={rule.protocol}
                  disabled={!canEditFirewall}
                  onChange={(e) => updateRuleAt(idx, { protocol: e.target.value as FirewallRule['protocol'] })}
                  options={[
                    { value: 'all', label: 'ALL' },
                    { value: 'tcp', label: 'TCP' },
                    { value: 'udp', label: 'UDP' },
                    { value: 'icmp', label: 'ICMP' },
                  ]}
                />
              </div>

              <div>
                <Input
                  placeholder={rule.protocol === 'tcp' || rule.protocol === 'udp' ? '端口: 80,443' : '无需端口'}
                  disabled={!canEditFirewall || (rule.protocol !== 'tcp' && rule.protocol !== 'udp')}
                  value={rule.port_range || ''}
                  onChange={(e) => updateRuleAt(idx, { port_range: e.target.value })}
                  className="font-mono text-xs"
                />
              </div>

              <div className="sm:col-span-2 lg:col-span-1">
                <Input
                  placeholder="规则说明"
                  disabled={!canEditFirewall}
                  value={rule.description || ''}
                  onChange={(e) => updateRuleAt(idx, { description: e.target.value })}
                  className="text-xs"
                />
              </div>

              {canEditFirewall && (
                <div className="hidden items-center gap-2 lg:flex">
                  <Switch checked={rule.enabled} onChange={(next) => updateRuleAt(idx, { enabled: next })} />
                  <Button
                    type="button"
                    variant="danger-subtle"
                    size="icon"
                    title="删除规则"
                    onClick={() => removeRuleAt(idx)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {dirty && (
        <div className="flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-600 dark:text-amber-300">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>有未保存的规则变更，请点击右上角「保存规则」使其生效。</span>
        </div>
      )}
    </Card>
  );
}
