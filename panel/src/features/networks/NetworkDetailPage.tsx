import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  Plus,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import {
  BuiltinRoles,
  Privileges,
  formatDriverBadge,
  type ACLGrant,
  type Network,
  type Role,
  type UserGroup,
  type UserSummary,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  Drawer,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PermissionGuard,
  Select,
  Skeleton,
  StatusDot,
  Switch,
  Tabs,
  type TabOption,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';
import { PeersPanel } from './PeersPanel';
import { FirewallPanel, RoutesPanel } from './RoutesFirewallPanel';

type WorkspaceTab = 'peers' | 'routes' | 'firewall' | 'permissions';

export function NetworkDetailPage() {
  const { networkId = '' } = useParams();
  const navigate = useNavigate();
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const netPath = `/networks/${networkId}`;

  const [network, setNetwork] = useState<Network | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('peers');

  // Edit Network Settings Drawer
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [editName, setEditName] = useState('');
  const [editEndpoint, setEditEndpoint] = useState('');
  const [editDns, setEditDns] = useState('');
  const [editMtu, setEditMtu] = useState('1420');
  const [editIso, setEditIso] = useState<'mesh' | 'isolated'>('mesh');
  const [editNatExit, setEditNatExit] = useState(false);
  const [editPublicDerp, setEditPublicDerp] = useState(false);
  const [editMagicDns, setEditMagicDns] = useState(true);
  const [editActive, setEditActive] = useState(true);
  const [savingSettings, setSavingSettings] = useState(false);

  const [reconciling, setReconciling] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  // Scoped Proxmox VE ACL Grants for `/networks/:networkId`
  const canManageLocalPerm = can(netPath, Privileges.AccessPermModify);
  const [localGrants, setLocalGrants] = useState<ACLGrant[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [aclModalOpen, setAclModalOpen] = useState(false);
  const [aclSubjType, setAclSubjType] = useState<'group' | 'user'>('group');
  const [aclSubjId, setAclSubjId] = useState('');
  const [aclRoleId, setAclRoleId] = useState<string>(BuiltinRoles.NetworkMember);
  const [savingAcl, setSavingAcl] = useState(false);

  const loadNetwork = useCallback(async () => {
    try {
      const net = await api.getNetwork(networkId);
      setNetwork(net);
    } catch (err) {
      toast.error('无法加载虚拟专网详情', extractErrorMessage(err));
      navigate('/networks');
    } finally {
      setLoading(false);
    }
  }, [api, navigate, networkId, toast]);

  useEffect(() => {
    setLoading(true);
    setActiveTab('peers');
    loadNetwork();
  }, [loadNetwork, networkId]);

  const loadScopedPermissions = useCallback(async () => {
    if (!canManageLocalPerm) return;
    try {
      const [acls, roleList] = await Promise.all([
        api.listACLs({ path: netPath }),
        api.listRoles(),
      ]);
      setLocalGrants(acls);
      setRoles(roleList);
      if (can('/access', Privileges.AccessUserAudit)) {
        const [grpList, allUsers] = await Promise.all([
          api.listGroups(),
          api.listAllUsers(),
        ]);
        setGroups(grpList);
        setUsers(allUsers);
      }
    } catch {
      // Ignore optional directory lookup failure
    }
  }, [api, can, canManageLocalPerm, netPath]);

  useEffect(() => {
    if (activeTab === 'permissions') {
      loadScopedPermissions();
    }
  }, [activeTab, loadScopedPermissions]);

  const availableTabs = useMemo<TabOption<WorkspaceTab>[]>(() => {
    if (!network) return [{ key: 'peers', label: '终端设备' }];
    const list: TabOption<WorkspaceTab>[] = [
      { key: 'peers', label: '终端设备', badge: network.peer_count },
    ];
    if (network.capabilities.route_management) {
      list.push({ key: 'routes', label: '子网路由' });
    }
    if (network.capabilities.firewall_policy) {
      list.push({ key: 'firewall', label: '流量防火墙' });
    }
    if (canManageLocalPerm) {
      list.push({ key: 'permissions', label: '权限管理' });
    }
    return list;
  }, [canManageLocalPerm, network]);

  useEffect(() => {
    if (!availableTabs.some((t) => t.key === activeTab)) {
      setActiveTab('peers');
    }
  }, [activeTab, availableTabs]);

  const openSettings = () => {
    if (!network) return;
    setEditName(network.name);
    setEditEndpoint(network.public_endpoint);
    setEditDns((network.dns_servers || []).join(', '));
    setEditMtu(String(network.mtu));
    setEditIso(network.isolation_mode);
    setEditNatExit(network.enable_nat_exit);
    setEditPublicDerp(Boolean(network.driver_meta?.enable_public_derp));
    setEditMagicDns(network.driver_meta?.enable_magic_dns !== false);
    setEditActive(network.status === 'active');
    setSettingsOpen(true);
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!network) return;
    setSavingSettings(true);
    try {
      const dnsServers = editDns
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await api.updateNetwork(network.id, {
        name: editName.trim(),
        public_endpoint: editEndpoint.trim(),
        dns_servers: dnsServers,
        mtu: Number(editMtu) || 1420,
        isolation_mode: editIso,
        enable_nat_exit: network.driver_type === 'wireguard' ? editNatExit : false,
        status: editActive ? 'active' : 'stopped',
        driver_meta:
          network.driver_type === 'headscale'
            ? {
                enable_public_derp: editPublicDerp,
                enable_magic_dns: editMagicDns,
              }
            : undefined,
      });
      setNetwork(updated);
      setSettingsOpen(false);
      toast.success('专网配置已更新并同步');
    } catch (err) {
      toast.error('保存配置失败', extractErrorMessage(err));
    } finally {
      setSavingSettings(false);
    }
  };

  const handleTriggerReconcile = async () => {
    if (!network) return;
    setReconciling(true);
    try {
      const res = await api.reconcileNetwork(network.id);
      if (res.dispatched_to_online_agent) {
        toast.success('已向在线边缘 Agent 节点发送全量内核自愈调谐指令');
      } else {
        toast.info('配置版本已递增，边缘 Agent 重连后将立即自动对齐');
      }
    } catch (err) {
      toast.error('触发调谐失败', extractErrorMessage(err));
    } finally {
      setReconciling(false);
    }
  };

  const handleDeleteNetwork = async () => {
    if (!network) return;
    try {
      await api.deleteNetwork(network.id);
      toast.success('虚拟专网已停用并销毁');
      navigate('/networks');
    } catch (err) {
      toast.error('销毁专网失败', extractErrorMessage(err));
    }
  };

  const handleGrantLocalACL = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!aclSubjId.trim()) return;
    setSavingAcl(true);
    try {
      await api.upsertACL({
        path: netPath,
        subject_type: aclSubjType,
        subject_id: aclSubjId.trim(),
        role_id: aclRoleId,
        propagate: true,
      });
      setAclModalOpen(false);
      setAclSubjId('');
      await loadScopedPermissions();
      toast.success('局部专网权限已生效');
    } catch (err) {
      toast.error('委派权限失败', extractErrorMessage(err));
    } finally {
      setSavingAcl(false);
    }
  };

  const resolveSubjectName = (g: ACLGrant) => {
    if (g.subject_type === 'group') {
      const found = groups.find((x) => x.id === g.subject_id);
      return found ? `用户组: ${found.name}` : `组 ID: ${g.subject_id}`;
    }
    if (g.subject_type === 'user') {
      const found = users.find((x) => x.id === g.subject_id);
      return found ? `用户: ${found.username}` : `用户 ID: ${g.subject_id}`;
    }
    return `Token: ${g.subject_id}`;
  };

  if (loading || !network) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24" />
        <Skeleton className="h-96" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb & Network Summary Banner */}
      <div className="space-y-4">
        <Link
          to="/networks"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>返回虚拟专网列表</span>
        </Link>

        <Card className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center lg:gap-6">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <StatusDot state={network.node_connected && network.status === 'active' ? 'online' : 'warning'} />
              <h1 className="text-lg font-semibold tracking-tight sm:text-xl">{network.name}</h1>
              <Badge tone="accent">{formatDriverBadge(network.driver_type)}</Badge>
              <Badge tone={network.isolation_mode === 'mesh' ? 'success' : 'warning'}>
                {network.isolation_mode === 'mesh' ? '全互通' : '终端隔离'}
              </Badge>
              {network.enable_nat_exit && <Badge tone="warning">全局出口</Badge>}
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-zinc-500 tabular-nums dark:text-zinc-400">
              <span>网段: {network.cidr_v4}</span>
              {network.driver_type === 'headscale' ? (
                <>
                  <span>实例: {network.interface_name}</span>
                  <span>DERP/STUN: {network.public_endpoint} (TCP/UDP)</span>
                  <span>
                    MagicDNS:{' '}
                    {network.driver_meta?.enable_magic_dns !== false
                      ? `${network.interface_name}.nxw.internal`
                      : '已关闭'}
                  </span>
                </>
              ) : (
                <>
                  <span>
                    接口: {network.interface_name} ({network.gateway_ip_v4})
                  </span>
                  <span>Endpoint: {network.public_endpoint}</span>
                  <span className="max-w-full truncate sm:max-w-xs">网关公钥: {network.server_public_key}</span>
                </>
              )}
            </div>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2 border-t border-zinc-200/70 pt-3 lg:justify-end lg:border-t-0 lg:pt-0 dark:border-zinc-800/80">
            <Button variant="secondary" size="sm" onClick={loadNetwork} className="flex-1 sm:flex-none">
              <RefreshCw className="h-3.5 w-3.5" />
              <span>刷新</span>
            </Button>

            <PermissionGuard path={netPath} require={Privileges.NetworkReconcile}>
              <Button
                variant="secondary"
                size="sm"
                loading={reconciling}
                onClick={handleTriggerReconcile}
                className="flex-1 sm:flex-none"
              >
                <Wrench className="h-3.5 w-3.5" />
                <span>重新同步</span>
              </Button>
            </PermissionGuard>

            <PermissionGuard path={netPath} require={Privileges.NetworkConfig}>
              <Button size="sm" onClick={openSettings} className="flex-1 sm:flex-none">
                <Settings2 className="h-3.5 w-3.5" />
                <span>网络设置</span>
              </Button>
            </PermissionGuard>
          </div>
        </Card>
      </div>

      {/* Workspace Section Tabs */}
      <Tabs tabs={availableTabs} activeKey={activeTab} onChange={setActiveTab} />

      {activeTab === 'peers' && <PeersPanel network={network} onChanged={loadNetwork} />}
      {activeTab === 'routes' && <RoutesPanel network={network} />}
      {activeTab === 'firewall' && <FirewallPanel network={network} />}

      {activeTab === 'permissions' && canManageLocalPerm && (
        <Card className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-indigo-500" />
              <h3 className="text-sm font-semibold">专网访问授权</h3>
            </div>
            <Button
              size="sm"
              onClick={() => {
                if (groups.length > 0) {
                  setAclSubjType('group');
                  setAclSubjId(groups[0].id);
                } else if (users.length > 0) {
                  setAclSubjType('user');
                  setAclSubjId(users[0].id);
                }
                setAclModalOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>新增授权</span>
            </Button>
          </div>

          {localGrants.length === 0 ? (
            <EmptyState title="暂无本专网独立授权记录" />
          ) : (
            <>
              <div className="space-y-2.5 md:hidden">
                {localGrants.map((g) => (
                  <div
                    key={g.id}
                    className="flex items-center justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-zinc-900 dark:text-zinc-100">{resolveSubjectName(g)}</span>
                        <Badge tone={g.role_id === 'NoAccess' ? 'danger' : 'accent'}>{g.role_id}</Badge>
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-500">
                        {g.path} · {g.propagate ? '向下继承' : '仅当前路径'}
                      </div>
                    </div>
                    <Button
                      variant="danger-subtle"
                      size="icon"
                      title="移除授权"
                      onClick={() =>
                        api
                          .deleteACL(g.id)
                          .then(() => {
                            toast.success('已移除局部授权');
                            loadScopedPermissions();
                          })
                          .catch((err) => toast.error('移除失败', extractErrorMessage(err)))
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                ))}
              </div>

              <div className="hidden overflow-x-auto md:block">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="pb-2.5 font-medium">作用域路径</th>
                      <th className="pb-2.5 font-medium">授权对象</th>
                      <th className="pb-2.5 font-medium">赋予角色</th>
                      <th className="pb-2.5 font-medium">向下继承</th>
                      <th className="pb-2.5 text-right font-medium">移除</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                    {localGrants.map((g) => (
                      <tr key={g.id}>
                        <td className="py-3 pr-4 font-mono whitespace-nowrap">{g.path}</td>
                        <td className="py-3 pr-4 font-medium whitespace-nowrap">{resolveSubjectName(g)}</td>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <Badge tone={g.role_id === 'NoAccess' ? 'danger' : 'accent'}>{g.role_id}</Badge>
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap">{g.propagate ? '是' : '仅当前路径'}</td>
                        <td className="py-3 text-right">
                          <Button
                            variant="danger-subtle"
                            size="icon"
                            title="移除授权"
                            onClick={() =>
                              api
                                .deleteACL(g.id)
                                .then(() => {
                                  toast.success('已移除局部授权');
                                  loadScopedPermissions();
                                })
                                .catch((err) => toast.error('移除失败', extractErrorMessage(err)))
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Card>
      )}

      {/* Local ACL Grant Modal */}
      <Modal open={aclModalOpen} onClose={() => setAclModalOpen(false)} title="委派本专网访问或运维权限">
        <form onSubmit={handleGrantLocalACL} className="space-y-4">
          <Select
            label="授权主体类型"
            value={aclSubjType}
            onChange={(e) => {
              const t = e.target.value as 'group' | 'user';
              setAclSubjType(t);
              setAclSubjId(t === 'group' ? groups[0]?.id || '' : users[0]?.id || '');
            }}
            options={[
              { value: 'group', label: '用户组' },
              { value: 'user', label: '单用户' },
            ]}
          />

          {aclSubjType === 'group' && groups.length > 0 ? (
            <Select
              label="选择用户组"
              value={aclSubjId}
              onChange={(e) => setAclSubjId(e.target.value)}
              options={groups.map((g) => ({ value: g.id, label: `${g.name} (${g.comment || '无备注'})` }))}
            />
          ) : aclSubjType === 'user' && users.length > 0 ? (
            <Select
              label="选择用户"
              value={aclSubjId}
              onChange={(e) => setAclSubjId(e.target.value)}
              options={users.map((u) => ({ value: u.id, label: u.username }))}
            />
          ) : (
            <Input
              label="主体 UUID"
              placeholder="输入用户或用户组 UUID"
              value={aclSubjId}
              onChange={(e) => setAclSubjId(e.target.value)}
              required
            />
          )}

          <Select
            label="赋予角色"
            value={aclRoleId}
            onChange={(e) => setAclRoleId(e.target.value)}
            options={roles.map((r) => ({
              value: r.id,
              label: `${r.id} — ${r.comment}`,
            }))}
          />

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setAclModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={savingAcl}>
              保存授权
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* Network Settings Slide-Over Drawer */}
      <Drawer open={settingsOpen} onClose={() => setSettingsOpen(false)} title="虚拟专网参数设置">
        <div className="flex min-h-full flex-col justify-between gap-6">
          <form onSubmit={handleSaveSettings} className="space-y-4">
            <Input label="专网名称" value={editName} onChange={(e) => setEditName(e.target.value)} required />
            <Input
              label={network.driver_type === 'headscale' ? 'DERP 中继地址' : '对外连接 Endpoint'}
              value={editEndpoint}
              onChange={(e) => setEditEndpoint(e.target.value)}
              required
            />
            <Input label="DNS 服务器（逗号分隔）" value={editDns} onChange={(e) => setEditDns(e.target.value)} />
            <Input
              type="number"
              label="MTU"
              value={editMtu}
              onChange={(e) => setEditMtu(e.target.value)}
              min={1280}
              max={1500}
            />
            <Select
              label="默认拓扑模式"
              value={editIso}
              onChange={(e) => setEditIso(e.target.value as 'mesh' | 'isolated')}
              options={[
                { value: 'mesh', label: 'Mesh 全互通' },
                { value: 'isolated', label: 'Isolated 终端隔离' },
              ]}
            />
            {network.driver_type === 'headscale' ? (
              <>
                <Switch checked={editMagicDns} onChange={setEditMagicDns} label="启用 MagicDNS 内网主机名解析" />
                <Switch checked={editPublicDerp} onChange={setEditPublicDerp} label="启用官方公共 DERP 节点兜底" />
              </>
            ) : (
              <Switch checked={editNatExit} onChange={setEditNatExit} label="启用 Exit Node 全局流量转发 NAT" />
            )}
            <Switch
              checked={editActive}
              onChange={setEditActive}
              label={network.driver_type === 'headscale' ? '启用该专网与 DERP 中继服务' : '启用该虚拟专网数据面网卡'}
            />
            <div className="grid grid-cols-2 gap-2.5 pt-2">
              <Button type="button" variant="secondary" onClick={() => setSettingsOpen(false)}>
                取消
              </Button>
              <Button type="submit" loading={savingSettings}>
                保存并实时同步
              </Button>
            </div>
          </form>

          <PermissionGuard path={netPath} require={Privileges.NetworkAllocate}>
            <div className="border-t border-zinc-200 pt-4 dark:border-zinc-800">
              <Button
                variant="danger-subtle"
                className="w-full"
                onClick={() => setConfirmDeleteOpen(true)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>停用并永久销毁该虚拟专网</span>
              </Button>
            </div>
          </PermissionGuard>
        </div>
      </Drawer>

      <ConfirmDialog
        open={confirmDeleteOpen}
        title="确认销毁虚拟专网？"
        description={`销毁「${network.name}」将永久移除其下所有注册设备、子网路由与防火墙规则，并自动清理边缘网关内核网卡。`}
        confirmLabel="确认销毁"
        onConfirm={handleDeleteNetwork}
        onCancel={() => setConfirmDeleteOpen(false)}
      />
    </div>
  );
}
