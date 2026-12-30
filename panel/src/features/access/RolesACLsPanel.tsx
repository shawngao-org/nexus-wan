import React, { useMemo, useState } from 'react';
import { Lock, Plus, ShieldCheck, Trash2 } from 'lucide-react';
import {
  BuiltinRoles,
  Privileges,
  type ACLGrant,
  type GatewayNode,
  type Network,
  type Privilege,
  type PrivilegeDescriptor,
  type Role,
  type SubjectType,
  type UserGroup,
  type UserSummary,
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
  Select,
  Switch,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

// ============================================================================
// Proxmox VE Roles & 18-Privilege Matrix Sub-Panel
// ============================================================================

export function RolesSubPanel({
  roles,
  privileges,
  onChanged,
}: {
  roles: Role[];
  privileges: PrivilegeDescriptor[];
  onChanged: () => void;
}) {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const canModifyPerm = can('/access', Privileges.AccessPermModify);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<Role | null>(null);
  const [roleId, setRoleId] = useState('');
  const [comment, setComment] = useState('');
  const [selectedPrivs, setSelectedPrivs] = useState<Privilege[]>([]);
  const [saving, setSaving] = useState(false);
  const [deletingRole, setDeletingRole] = useState<Role | null>(null);

  const groupedPrivs = useMemo(() => {
    const map = new Map<string, PrivilegeDescriptor[]>();
    for (const p of privileges) {
      const list = map.get(p.domain) || [];
      list.push(p);
      map.set(p.domain, list);
    }
    return Array.from(map.entries());
  }, [privileges]);

  const openRoleModal = (role?: Role) => {
    if (role) {
      setEditingRole(role);
      setRoleId(role.id);
      setComment(role.comment || '');
      setSelectedPrivs(role.privileges || []);
    } else {
      setEditingRole(null);
      setRoleId('');
      setComment('');
      setSelectedPrivs([Privileges.NetworkAudit]);
    }
    setModalOpen(true);
  };

  const togglePriv = (code: Privilege) => {
    setSelectedPrivs((prev) => (prev.includes(code) ? prev.filter((x) => x !== code) : [...prev, code]));
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (editingRole) {
        await api.updateRole(editingRole.id, { comment: comment.trim(), privileges: selectedPrivs });
      } else {
        await api.createRole({ id: roleId.trim(), comment: comment.trim(), privileges: selectedPrivs });
      }
      setModalOpen(false);
      onChanged();
      toast.success(editingRole ? '自定义角色权限集已实时生效' : '自定义角色已创建');
    } catch (err) {
      toast.error('保存角色失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteRole = async () => {
    if (!deletingRole) return;
    try {
      await api.deleteRole(deletingRole.id);
      setDeletingRole(null);
      onChanged();
      toast.success('自定义角色已删除');
    } catch (err) {
      toast.error('删除角色失败', extractErrorMessage(err));
    }
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">角色列表</h3>
        {canModifyPerm && (
          <Button size="sm" onClick={() => openRoleModal()}>
            <Plus className="h-3.5 w-3.5" />
            <span>新建角色</span>
          </Button>
        )}
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {roles.map((r) => (
          <div
            key={r.id}
            className="flex flex-col justify-between space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-950/60"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 font-semibold">
                  <span>{r.id}</span>
                  {r.is_builtin ? (
                    <Badge tone="neutral">
                      <Lock className="h-3 w-3" /> 内置
                    </Badge>
                  ) : (
                    <Badge tone="accent">自定义</Badge>
                  )}
                </div>
                <span className="text-xs text-zinc-400 tabular-nums">{r.privileges?.length || 0} 项权限</span>
              </div>
              <p className="text-xs text-zinc-500">{r.comment}</p>
              <div className="flex flex-wrap gap-1 pt-1">
                {r.id === BuiltinRoles.NoAccess ? (
                  <Badge tone="danger">显式阻断父级权限继承</Badge>
                ) : (
                  (r.privileges || []).map((p) => (
                    <span
                      key={p}
                      className="rounded-md border border-zinc-200 bg-white px-1.5 py-0.5 font-mono text-[10px] text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300"
                    >
                      {p}
                    </span>
                  ))
                )}
              </div>
            </div>

            {!r.is_builtin && canModifyPerm && (
              <div className="flex items-center justify-end gap-2 border-t border-zinc-200/70 pt-2.5 dark:border-zinc-800">
                <Button variant="secondary" size="sm" onClick={() => openRoleModal(r)}>
                  编辑权限
                </Button>
                <Button
                  variant="danger-subtle"
                  size="icon"
                  title="删除角色"
                  onClick={() => setDeletingRole(r)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Custom Role Privilege Matrix Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingRole ? `编辑角色权限: ${editingRole.id}` : '创建自定义角色'}
      >
        <form onSubmit={handleSaveRole} className="space-y-4">
          {!editingRole && (
            <Input
              label="角色标识"
              placeholder="例如 RouteOperator"
              value={roleId}
              onChange={(e) => setRoleId(e.target.value)}
              required
            />
          )}
          <Input label="备注说明" value={comment} onChange={(e) => setComment(e.target.value)} />

          <div className="max-h-80 space-y-3 overflow-y-auto rounded-xl border border-zinc-200 p-3 dark:border-zinc-800">
            {groupedPrivs.map(([domain, items]) => (
              <div key={domain} className="space-y-1.5">
                <div className="text-xs font-semibold text-indigo-600 dark:text-indigo-400">{domain} 域</div>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  {items.map((item) => (
                    <label
                      key={item.code}
                      title={item.description}
                      className="flex cursor-pointer items-start gap-2 rounded-lg border border-zinc-200/70 bg-zinc-50/70 p-2 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                    >
                      <input
                        type="checkbox"
                        checked={selectedPrivs.includes(item.code)}
                        onChange={() => togglePriv(item.code)}
                        className="mt-0.5 rounded border-zinc-300 text-indigo-600"
                      />
                      <div>
                        <div className="font-mono text-[11px] font-medium">{item.code}</div>
                        <div className="text-[11px] text-zinc-500">{item.label}</div>
                      </div>
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </div>

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={saving}>
              保存角色
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingRole)}
        title="确认删除自定义角色？"
        description={`即将删除角色 ${deletingRole?.id}（需确保当前无路径 ACL 引用该角色）。`}
        onConfirm={handleDeleteRole}
        onCancel={() => setDeletingRole(null)}
      />
    </Card>
  );
}

// ============================================================================
// Proxmox VE Resource Path ACL Delegation Tree Sub-Panel
// ============================================================================

export function ACLsSubPanel({
  acls,
  roles,
  groups,
  users,
  nodes,
  networks,
  onChanged,
}: {
  acls: ACLGrant[];
  roles: Role[];
  groups: UserGroup[];
  users: UserSummary[];
  nodes: GatewayNode[];
  networks: Network[];
  onChanged: () => void;
}) {
  const { api, reloadIdentity } = useAuth();
  const toast = useToast();

  const [pathFilter, setPathFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [presetPath, setPresetPath] = useState('/networks');
  const [customPath, setCustomPath] = useState('/networks');
  const [subjType, setSubjType] = useState<SubjectType>('group');
  const [subjId, setSubjId] = useState('');
  const [roleId, setRoleId] = useState<string>(BuiltinRoles.NetworkMember);
  const [propagate, setPropagate] = useState(true);
  const [saving, setSaving] = useState(false);

  const pathOptions = useMemo(() => {
    const base = [
      { value: '/', label: '/ (全局根作用域)' },
      { value: '/system', label: '/system (系统设置与审计)' },
      { value: '/access', label: '/access (用户组与权限中心)' },
      { value: '/nodes', label: '/nodes (所有边缘节点)' },
      ...nodes.map((n) => ({ value: `/nodes/${n.id}`, label: `/nodes/${n.name} (单边缘节点)` })),
      { value: '/networks', label: '/networks (所有虚拟专网)' },
      ...networks.map((net) => ({ value: `/networks/${net.id}`, label: `/networks/${net.name} (单虚拟专网)` })),
      { value: '__custom__', label: '手动输入更细子路径 (如 /networks/<id>/peers/<id>)' },
    ];
    return base;
  }, [networks, nodes]);

  const filteredACLs = useMemo(() => {
    if (!pathFilter.trim()) return acls;
    return acls.filter((a) => a.path.includes(pathFilter.trim()));
  }, [acls, pathFilter]);

  const formatPathReadable = (p: string) => {
    for (const net of networks) {
      if (p === `/networks/${net.id}`) return `${p} (${net.name})`;
    }
    for (const n of nodes) {
      if (p === `/nodes/${n.id}`) return `${p} (${n.name})`;
    }
    return p;
  };

  const formatSubjectReadable = (g: ACLGrant) => {
    if (g.subject_type === 'group') {
      const grp = groups.find((x) => x.id === g.subject_id);
      return grp ? `组: ${grp.name}` : `组: ${g.subject_id}`;
    }
    if (g.subject_type === 'user') {
      const usr = users.find((x) => x.id === g.subject_id);
      return usr ? `用户: ${usr.username}` : `用户: ${g.subject_id}`;
    }
    return `API Token: ${g.subject_id}`;
  };

  const openGrantModal = () => {
    setPresetPath('/networks');
    setCustomPath('/networks');
    if (groups.length > 0) {
      setSubjType('group');
      setSubjId(groups[0].id);
    } else if (users.length > 0) {
      setSubjType('user');
      setSubjId(users[0].id);
    }
    setModalOpen(true);
  };

  const handleSaveACL = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetPath = presetPath === '__custom__' ? customPath.trim() : presetPath;
    if (!targetPath || !subjId.trim()) return;
    setSaving(true);
    try {
      await api.upsertACL({
        path: targetPath,
        subject_type: subjType,
        subject_id: subjId.trim(),
        role_id: roleId,
        propagate,
      });
      setModalOpen(false);
      onChanged();
      await reloadIdentity();
      toast.success('资源路径 ACL 委派已生效');
    } catch (err) {
      toast.error('保存路径权限失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-indigo-500" />
          <h3 className="text-sm font-semibold">资源路径授权</h3>
        </div>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          <div className="flex-1 sm:w-52 sm:flex-none">
            <Input
              placeholder="按路径过滤..."
              value={pathFilter}
              onChange={(e) => setPathFilter(e.target.value)}
              className="text-xs"
            />
          </div>
          <Button size="sm" onClick={openGrantModal}>
            <Plus className="h-3.5 w-3.5" />
            <span>新增授权</span>
          </Button>
        </div>
      </div>

      {filteredACLs.length === 0 ? (
        <EmptyState title="暂无路径授权记录" />
      ) : (
        <>
          <div className="space-y-2.5 md:hidden">
            {filteredACLs.map((g) => (
              <div
                key={g.id}
                className="flex items-center justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-medium text-zinc-900 dark:text-zinc-100">{formatSubjectReadable(g)}</span>
                    <Badge tone={g.role_id === BuiltinRoles.NoAccess ? 'danger' : 'accent'}>{g.role_id}</Badge>
                    <Badge tone={g.propagate ? 'success' : 'neutral'}>
                      {g.propagate ? '向下传播' : '仅当前节点'}
                    </Badge>
                  </div>
                  <div className="break-all font-mono text-[11px] text-zinc-500">
                    {formatPathReadable(g.path)}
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
                        onChanged();
                        reloadIdentity();
                        toast.success('路径授权已移除');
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
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">资源路径</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">授权对象</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">角色</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">子级继承</th>
                  <th className="pb-2.5 text-right font-medium whitespace-nowrap">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                {filteredACLs.map((g) => (
                  <tr key={g.id}>
                    <td className="py-3 pr-4 font-mono font-medium">{formatPathReadable(g.path)}</td>
                    <td className="py-3 pr-4 whitespace-nowrap">{formatSubjectReadable(g)}</td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <Badge tone={g.role_id === BuiltinRoles.NoAccess ? 'danger' : 'accent'}>{g.role_id}</Badge>
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <Badge tone={g.propagate ? 'success' : 'neutral'}>
                        {g.propagate ? '向下传播' : '仅当前节点'}
                      </Badge>
                    </td>
                    <td className="py-3 text-right">
                      <Button
                        variant="danger-subtle"
                        size="icon"
                        title="移除授权"
                        onClick={() =>
                          api
                            .deleteACL(g.id)
                            .then(() => {
                              onChanged();
                              reloadIdentity();
                              toast.success('路径授权已移除');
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

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title="新增路径授权">
        <form onSubmit={handleSaveACL} className="space-y-4">
          <Select
            label="选择目标资源路径"
            value={presetPath}
            onChange={(e) => {
              setPresetPath(e.target.value);
              if (e.target.value !== '__custom__') setCustomPath(e.target.value);
            }}
            options={pathOptions}
          />
          {presetPath === '__custom__' && (
            <Input
              label="自定义资源路径"
              placeholder="/networks/<network_uuid>/peers/<peer_uuid>"
              value={customPath}
              onChange={(e) => setCustomPath(e.target.value)}
              className="font-mono"
              required
            />
          )}

          <Select
            label="主体类型"
            value={subjType}
            onChange={(e) => {
              const t = e.target.value as SubjectType;
              setSubjType(t);
              if (t === 'group') setSubjId(groups[0]?.id || '');
              else if (t === 'user') setSubjId(users[0]?.id || '');
              else setSubjId('');
            }}
            options={[
              { value: 'group', label: '用户组' },
              { value: 'user', label: '单用户' },
              { value: 'token', label: 'API 令牌' },
            ]}
          />

          {subjType === 'group' && groups.length > 0 ? (
            <Select
              label="目标用户组"
              value={subjId}
              onChange={(e) => setSubjId(e.target.value)}
              options={groups.map((g) => ({ value: g.id, label: g.name }))}
            />
          ) : subjType === 'user' && users.length > 0 ? (
            <Select
              label="目标用户"
              value={subjId}
              onChange={(e) => setSubjId(e.target.value)}
              options={users.map((u) => ({ value: u.id, label: u.username }))}
            />
          ) : (
            <Input
              label="目标主体 UUID"
              placeholder="粘贴 API Token ID 或用户/组 UUID"
              value={subjId}
              onChange={(e) => setSubjId(e.target.value)}
              className="font-mono"
              required
            />
          )}

          <Select
            label="绑定角色"
            value={roleId}
            onChange={(e) => setRoleId(e.target.value)}
            options={roles.map((r) => ({ value: r.id, label: `${r.id} (${r.comment})` }))}
          />

          <Switch checked={propagate} onChange={setPropagate} label="向子级资源继承权限" />

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={saving}>
              保存路径授权
            </Button>
          </ModalFooter>
        </form>
      </Modal>
    </Card>
  );
}
