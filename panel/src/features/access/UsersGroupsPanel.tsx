import React, { useCallback, useEffect, useState } from 'react';
import { Plus, RotateCcw, Search, Settings2, Trash2, Users } from 'lucide-react';
import {
  Privileges,
  bytesToGbInput,
  formatBytes,
  formatDateTime,
  formatRateLimitKbps,
  gbInputToBytes,
  kbpsToMbpsInput,
  mbpsInputToKbps,
  type PageResult,
  type QuotaTemplate,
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
  PaginationBar,
  PermissionGuard,
  ProgressBar,
  Switch,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

// ============================================================================
// Users & Quotas Management Sub-Panel
// ============================================================================

export function UsersSubPanel({ groups }: { groups: UserGroup[] }) {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const canModify = can('/access', Privileges.AccessUserModify);

  const [pageData, setPageData] = useState<PageResult<UserSummary> | null>(null);
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');

  // Create User Modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newGroupIds, setNewGroupIds] = useState<string[]>([]);
  const [newMaxDevices, setNewMaxDevices] = useState('3');
  const [newTrafficGB, setNewTrafficGB] = useState('0');
  const [newUpMbps, setNewUpMbps] = useState('0');
  const [newDownMbps, setNewDownMbps] = useState('0');
  const [newValidDays, setNewValidDays] = useState('0');
  const [creating, setCreating] = useState(false);

  // Edit User & Quota Drawer
  const [selectedUser, setSelectedUser] = useState<UserSummary | null>(null);
  const [editActive, setEditActive] = useState(true);
  const [editResetPwd, setEditResetPwd] = useState('');
  const [editResetMFA, setEditResetMFA] = useState(false);
  const [editGroupIds, setEditGroupIds] = useState<string[]>([]);
  const [editMaxDevices, setEditMaxDevices] = useState('3');
  const [editTrafficGB, setEditTrafficGB] = useState('0');
  const [editUpMbps, setEditUpMbps] = useState('0');
  const [editDownMbps, setEditDownMbps] = useState('0');
  const [editExpiryDate, setEditExpiryDate] = useState('');
  const [savingUser, setSavingUser] = useState(false);

  const loadUsers = useCallback(async () => {
    try {
      const res = await api.listUsers({ page, page_size: 20, q: keyword.trim() || undefined });
      setPageData(res);
    } catch (err) {
      toast.error('查询用户失败', extractErrorMessage(err));
    }
  }, [api, keyword, page, toast]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const toggleGroupInList = (list: string[], gid: string): string[] =>
    list.includes(gid) ? list.filter((x) => x !== gid) : [...list, gid];

  const handleToggleCreateGroup = (gid: string) => {
    const next = toggleGroupInList(newGroupIds, gid);
    setNewGroupIds(next);
    // Auto-fill quota template from first selected group if present
    const firstWithTpl = groups.find((g) => next.includes(g.id) && g.default_quota_template);
    if (firstWithTpl?.default_quota_template) {
      const tpl = firstWithTpl.default_quota_template;
      setNewMaxDevices(String(tpl.max_devices));
      setNewTrafficGB(bytesToGbInput(tpl.traffic_limit_bytes));
      setNewUpMbps(kbpsToMbpsInput(tpl.default_up_kbps));
      setNewDownMbps(kbpsToMbpsInput(tpl.default_down_kbps));
      if (tpl.valid_days) setNewValidDays(String(tpl.valid_days));
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const days = Number(newValidDays) || 0;
      const expiresAt =
        days > 0 ? new Date(Date.now() + days * 86400 * 1000).toISOString() : undefined;

      await api.createUser({
        username: newUsername.trim(),
        password: newPassword,
        group_ids: newGroupIds,
        max_devices: Math.max(0, Math.trunc(Number(newMaxDevices) || 0)),
        traffic_limit_bytes: gbInputToBytes(newTrafficGB),
        default_up_kbps: mbpsInputToKbps(newUpMbps),
        default_down_kbps: mbpsInputToKbps(newDownMbps),
        expires_at: expiresAt,
      });
      setCreateOpen(false);
      setNewUsername('');
      setNewPassword('');
      setNewGroupIds([]);
      await loadUsers();
      toast.success('用户已创建并套用配额策略');
    } catch (err) {
      toast.error('创建用户失败', extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const openUserDrawer = (u: UserSummary) => {
    setSelectedUser(u);
    setEditActive(u.status === 'active');
    setEditResetPwd('');
    setEditResetMFA(false);
    setEditGroupIds((u.groups || []).map((g) => g.id));
    setEditMaxDevices(String(u.quota?.max_devices ?? 3));
    setEditTrafficGB(bytesToGbInput(u.quota?.traffic_limit_bytes));
    setEditUpMbps(kbpsToMbpsInput(u.quota?.default_up_kbps));
    setEditDownMbps(kbpsToMbpsInput(u.quota?.default_down_kbps));
    setEditExpiryDate(u.quota?.expires_at ? u.quota.expires_at.slice(0, 10) : '');
  };

  const handleSaveUserAndQuota = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUser) return;
    setSavingUser(true);
    let userUpdated = false;
    try {
      await api.updateUser(selectedUser.id, {
        status: editActive ? 'active' : 'disabled',
        new_password: editResetPwd.trim() || undefined,
        reset_mfa: editResetMFA || undefined,
        group_ids: editGroupIds,
      });
      userUpdated = true;

      await api.updateUserQuota(selectedUser.id, {
        max_devices: Math.max(0, Math.trunc(Number(editMaxDevices) || 0)),
        traffic_limit_bytes: gbInputToBytes(editTrafficGB),
        default_up_kbps: mbpsInputToKbps(editUpMbps),
        default_down_kbps: mbpsInputToKbps(editDownMbps),
        expires_at: editExpiryDate ? new Date(`${editExpiryDate}T23:59:59Z`).toISOString() : undefined,
        clear_expires_at: editExpiryDate === '',
      });

      setSelectedUser(null);
      await loadUsers();
      toast.success('用户与配额设置已保存');
    } catch (err) {
      if (userUpdated) {
        await loadUsers();
      }
      toast.error('保存失败', extractErrorMessage(err));
    } finally {
      setSavingUser(false);
    }
  };

  const handleResetTraffic = async (userId: string) => {
    try {
      await api.resetUserTraffic(userId);
      await loadUsers();
      toast.success('已清零本周期流量消耗，因超额挂起的设备已自动恢复');
    } catch (err) {
      toast.error('重置流量失败', extractErrorMessage(err));
    }
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="relative w-full sm:max-w-xs sm:flex-1">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-zinc-400" />
          <input
            type="search"
            placeholder="搜索用户名..."
            value={keyword}
            onChange={(e) => {
              setKeyword(e.target.value);
              setPage(1);
            }}
            className="h-9 w-full rounded-lg border border-zinc-200 bg-zinc-50 pr-3 pl-9 text-xs focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950/70"
          />
        </div>

        <PermissionGuard path="/access" require={Privileges.AccessUserModify}>
          <Button size="sm" onClick={() => setCreateOpen(true)} className="w-full sm:w-auto">
            <Plus className="h-3.5 w-3.5" />
            <span>新建用户</span>
          </Button>
        </PermissionGuard>
      </div>

      {!pageData || pageData.items.length === 0 ? (
        <EmptyState title="未找到匹配的用户" />
      ) : (
        <>
          <div className="space-y-2.5 md:hidden">
            {pageData.items.map((u) => {
              const q = u.quota;
              return (
                <div
                  key={u.id}
                  className="space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5 font-semibold text-zinc-900 dark:text-zinc-100">
                        <span>{u.username}</span>
                        <Badge tone={u.status === 'active' ? 'success' : 'danger'}>
                          {u.status === 'active' ? '正常' : '已停用'}
                        </Badge>
                        {u.is_superadmin && <Badge tone="accent">Root</Badge>}
                        {u.mfa_enabled && <Badge tone="success">两步验证</Badge>}
                      </div>
                      {(u.groups || []).length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {(u.groups || []).map((g) => (
                            <Badge key={g.id} tone="neutral">
                              {g.name}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>
                    {canModify && (
                      <Button variant="secondary" size="sm" onClick={() => openUserDrawer(u)}>
                        <Settings2 className="h-3.5 w-3.5" />
                        <span>编辑</span>
                      </Button>
                    )}
                  </div>

                  <div className="space-y-2 rounded-lg border border-zinc-200/60 bg-white p-2.5 text-[11px] tabular-nums dark:border-zinc-800/80 dark:bg-zinc-900/70">
                    <div>
                      <div className="mb-1 flex justify-between font-mono">
                        <span>流量 {formatBytes(q?.traffic_used_bytes || 0, 1)}</span>
                        <span className="text-zinc-400">
                          {q?.traffic_limit_bytes ? formatBytes(q.traffic_limit_bytes, 0) : '不限'}
                        </span>
                      </div>
                      <ProgressBar
                        value={q?.traffic_used_bytes || 0}
                        max={q?.traffic_limit_bytes || Math.max(1, (q?.traffic_used_bytes || 0) * 2)}
                      />
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-500">
                      <span>
                        设备 {u.device_count} / {q?.max_devices ? q.max_devices : '∞'}
                      </span>
                      <span>
                        {formatRateLimitKbps(q?.default_up_kbps)} ↑ / {formatRateLimitKbps(q?.default_down_kbps)} ↓
                      </span>
                      <span>到期 {formatDateTime(q?.expires_at)}</span>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="hidden overflow-x-auto md:block">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800">
                <tr>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">账号 / 用户组</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">状态</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">设备数</th>
                  <th className="pr-8 pb-2.5 font-medium whitespace-nowrap">流量使用</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">默认限速</th>
                  <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">到期时间</th>
                  {canModify && <th className="pb-2.5 text-right font-medium whitespace-nowrap">操作</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                {pageData.items.map((u) => {
                  const q = u.quota;
                  return (
                    <tr key={u.id}>
                      <td className="py-3 pr-4">
                        <div className="flex flex-wrap items-center gap-1.5 font-medium">
                          <span>{u.username}</span>
                          {u.is_superadmin && <Badge tone="accent">Root</Badge>}
                          {u.mfa_enabled && <Badge tone="success">两步验证</Badge>}
                          {(u.passkey_count || 0) > 0 && <Badge tone="neutral">通行密钥 ×{u.passkey_count}</Badge>}
                        </div>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {(u.groups || []).map((g) => (
                            <Badge key={g.id} tone="neutral">
                              {g.name}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <Badge tone={u.status === 'active' ? 'success' : 'danger'}>
                          {u.status === 'active' ? '正常' : '已停用'}
                        </Badge>
                      </td>
                      <td className="py-3 pr-4 font-mono tabular-nums">
                        {u.device_count} / {q?.max_devices ? q.max_devices : '∞'}
                      </td>
                      <td className="w-56 py-3 pr-8">
                        <div className="mb-1 flex justify-between gap-3 font-mono text-[11px] tabular-nums">
                          <span>{formatBytes(q?.traffic_used_bytes || 0, 1)}</span>
                          <span className="text-zinc-400">
                            {q?.traffic_limit_bytes ? formatBytes(q.traffic_limit_bytes, 0) : '不限'}
                          </span>
                        </div>
                        <ProgressBar
                          value={q?.traffic_used_bytes || 0}
                          max={q?.traffic_limit_bytes || Math.max(1, (q?.traffic_used_bytes || 0) * 2)}
                        />
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                        {formatRateLimitKbps(q?.default_up_kbps)} ↑ / {formatRateLimitKbps(q?.default_down_kbps)} ↓
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">{formatDateTime(q?.expires_at)}</td>
                      {canModify && (
                        <td className="py-3 text-right">
                          <Button variant="secondary" size="sm" onClick={() => openUserDrawer(u)}>
                            <Settings2 className="h-3.5 w-3.5" />
                            <span>编辑</span>
                          </Button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <PaginationBar pagination={pageData.pagination} onPageChange={setPage} />
        </>
      )}

      {/* Create User Modal */}
      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="新建用户">
        <form onSubmit={handleCreateUser} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Input label="用户名" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required />
            <Input
              type="password"
              label="初始密码"
              placeholder="至少 8 位"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
          </div>

          {groups.length > 0 && (
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">所属用户组</span>
              <div className="flex flex-wrap gap-2 rounded-xl border border-zinc-200 p-2.5 dark:border-zinc-800">
                {groups.map((g) => (
                  <label key={g.id} className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
                    <input
                      type="checkbox"
                      checked={newGroupIds.includes(g.id)}
                      onChange={() => handleToggleCreateGroup(g.id)}
                      className="rounded border-zinc-300 text-indigo-600"
                    />
                    <span>{g.name}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Input
              type="number"
              min={0}
              label="最大设备数 (0=不限)"
              value={newMaxDevices}
              onChange={(e) => setNewMaxDevices(e.target.value)}
            />
            <Input
              type="number"
              min={0}
              step="any"
              label="流量上限 (GB, 0=不限)"
              value={newTrafficGB}
              onChange={(e) => setNewTrafficGB(e.target.value)}
            />
            <Input
              type="number"
              min={0}
              label="有效天数 (0=永久)"
              value={newValidDays}
              onChange={(e) => setNewValidDays(e.target.value)}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              type="number"
              min={0}
              step="any"
              label="默认上行 (Mbps, 0=不限)"
              value={newUpMbps}
              onChange={(e) => setNewUpMbps(e.target.value)}
            />
            <Input
              type="number"
              min={0}
              step="any"
              label="默认下行 (Mbps, 0=不限)"
              value={newDownMbps}
              onChange={(e) => setNewDownMbps(e.target.value)}
            />
          </div>

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creating}>
              创建用户
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* Edit User & Quota Drawer */}
      <Drawer
        open={Boolean(selectedUser)}
        onClose={() => setSelectedUser(null)}
        title={`编辑用户: ${selectedUser?.username || ''}`}
      >
        {selectedUser && (
          <form onSubmit={handleSaveUserAndQuota} className="space-y-4">
            {!selectedUser.is_superadmin && (
              <Switch checked={editActive} onChange={setEditActive} label="账号处于启用状态" />
            )}

            {selectedUser.mfa_enabled && (
              <Switch
                checked={editResetMFA}
                onChange={setEditResetMFA}
                label="重置并关闭该用户的两步验证"
              />
            )}

            <Input
              type="password"
              label="重置密码（留空则保持原密码不变）"
              placeholder="输入至少 8 位新密码"
              value={editResetPwd}
              onChange={(e) => setEditResetPwd(e.target.value)}
            />

            {groups.length > 0 && (
              <div className="space-y-1.5">
                <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">所属用户组</span>
                <div className="flex flex-wrap gap-2 rounded-xl border border-zinc-200 p-3 dark:border-zinc-800">
                  {groups.map((g) => (
                    <label key={g.id} className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
                      <input
                        type="checkbox"
                        checked={editGroupIds.includes(g.id)}
                        onChange={() => setEditGroupIds((prev) => toggleGroupInList(prev, g.id))}
                        className="rounded border-zinc-300 text-indigo-600"
                      />
                      <span>{g.name}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <Input
                type="number"
                min={0}
                label="最大设备数 (0=不限)"
                value={editMaxDevices}
                onChange={(e) => setEditMaxDevices(e.target.value)}
              />
              <Input
                type="number"
                min={0}
                step="any"
                label="周期流量上限 (GB, 0=不限)"
                value={editTrafficGB}
                onChange={(e) => setEditTrafficGB(e.target.value)}
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <Input
                type="number"
                min={0}
                step="any"
                label="默认上行限速 (Mbps)"
                value={editUpMbps}
                onChange={(e) => setEditUpMbps(e.target.value)}
              />
              <Input
                type="number"
                min={0}
                step="any"
                label="默认下行限速 (Mbps)"
                value={editDownMbps}
                onChange={(e) => setEditDownMbps(e.target.value)}
              />
            </div>

            <Input
              type="date"
              label="套餐到期日期（清空表示永久有效）"
              value={editExpiryDate}
              onChange={(e) => setEditExpiryDate(e.target.value)}
            />

            <Button
              type="button"
              variant="secondary"
              className="w-full"
              onClick={() => handleResetTraffic(selectedUser.id)}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>清零已用流量 ({formatBytes(selectedUser.quota?.traffic_used_bytes || 0)})</span>
            </Button>

            <div className="grid grid-cols-2 gap-2.5 pt-1">
              <Button type="button" variant="secondary" onClick={() => setSelectedUser(null)}>
                取消
              </Button>
              <Button type="submit" loading={savingUser}>
                保存更改
              </Button>
            </div>
          </form>
        )}
      </Drawer>
    </Card>
  );
}

// ============================================================================
// User Groups & Default Quota Templates Sub-Panel
// ============================================================================

export function GroupsSubPanel({
  groups,
  allUsers,
  onChanged,
}: {
  groups: UserGroup[];
  allUsers: UserSummary[];
  onChanged: () => void;
}) {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const canModify = can('/access', Privileges.AccessUserModify);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<UserGroup | null>(null);
  const [name, setName] = useState('');
  const [comment, setComment] = useState('');
  const [memberIds, setMemberIds] = useState<string[]>([]);
  const [enableTpl, setEnableTpl] = useState(true);
  const [tplDevices, setTplDevices] = useState('3');
  const [tplTrafficGB, setTplTrafficGB] = useState('200');
  const [tplUpMbps, setTplUpMbps] = useState('20');
  const [tplDownMbps, setTplDownMbps] = useState('50');
  const [tplDays, setTplDays] = useState('30');
  const [saving, setSaving] = useState(false);
  const [deletingGroup, setDeletingGroup] = useState<UserGroup | null>(null);

  const openModalFor = (g?: UserGroup) => {
    if (g) {
      setEditingGroup(g);
      setName(g.name);
      setComment(g.comment || '');
      setMemberIds(
        allUsers.filter((u) => (u.groups || []).some((ug) => ug.id === g.id)).map((u) => u.id),
      );
      const tpl = g.default_quota_template;
      setEnableTpl(Boolean(tpl));
      setTplDevices(String(tpl?.max_devices ?? 3));
      setTplTrafficGB(bytesToGbInput(tpl?.traffic_limit_bytes));
      setTplUpMbps(kbpsToMbpsInput(tpl?.default_up_kbps));
      setTplDownMbps(kbpsToMbpsInput(tpl?.default_down_kbps));
      setTplDays(String(tpl?.valid_days ?? 30));
    } else {
      setEditingGroup(null);
      setName('');
      setComment('');
      setMemberIds([]);
      setEnableTpl(true);
    }
    setModalOpen(true);
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const tpl: QuotaTemplate | null = enableTpl
        ? {
            max_devices: Math.max(0, Math.trunc(Number(tplDevices) || 0)),
            traffic_limit_bytes: gbInputToBytes(tplTrafficGB),
            default_up_kbps: mbpsInputToKbps(tplUpMbps),
            default_down_kbps: mbpsInputToKbps(tplDownMbps),
            valid_days: Math.max(0, Math.trunc(Number(tplDays) || 0)),
          }
        : null;

      if (editingGroup) {
        await api.updateGroup(editingGroup.id, {
          name: name.trim(),
          comment: comment.trim(),
          default_quota_template: tpl,
          member_user_ids: memberIds,
        });
      } else {
        await api.createGroup({
          name: name.trim(),
          comment: comment.trim(),
          default_quota_template: tpl,
          member_user_ids: memberIds,
        });
      }
      setModalOpen(false);
      onChanged();
      toast.success(editingGroup ? '用户组已更新' : '用户组已创建');
    } catch (err) {
      toast.error('保存用户组失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteGroup = async () => {
    if (!deletingGroup) return;
    try {
      await api.deleteGroup(deletingGroup.id);
      setDeletingGroup(null);
      onChanged();
      toast.success('用户组及关联 ACL 已清理');
    } catch (err) {
      toast.error('删除失败', extractErrorMessage(err));
    }
  };

  return (
    <Card className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">用户组</h3>
        {canModify && (
          <Button size="sm" onClick={() => openModalFor()}>
            <Plus className="h-3.5 w-3.5" />
            <span>新建用户组</span>
          </Button>
        )}
      </div>

      {groups.length === 0 ? (
        <EmptyState title="暂无用户组" />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {groups.map((g) => {
            const tpl = g.default_quota_template;
            return (
              <div
                key={g.id}
                className="flex flex-col justify-between space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-950/60"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 font-semibold">
                      <Users className="h-4 w-4 text-indigo-500" />
                      <span>{g.name}</span>
                    </div>
                    <Badge tone="accent">{g.member_count || 0} 名成员</Badge>
                  </div>
                  <p className="text-xs text-zinc-500">{g.comment || '无备注说明'}</p>
                  {tpl && (
                    <div className="mt-2 rounded-lg border border-zinc-200/60 bg-white p-2.5 text-[11px] text-zinc-500 tabular-nums dark:border-zinc-800 dark:bg-zinc-900">
                      模板: {tpl.max_devices || '∞'} 台 ·{' '}
                      {tpl.traffic_limit_bytes ? formatBytes(tpl.traffic_limit_bytes, 0) : '不限流量'} ·{' '}
                      {formatRateLimitKbps(tpl.default_down_kbps)} ↓
                    </div>
                  )}
                </div>

                {canModify && (
                  <div className="flex items-center justify-end gap-2 border-t border-zinc-200/70 pt-2.5 dark:border-zinc-800">
                    <Button variant="secondary" size="sm" onClick={() => openModalFor(g)}>
                      编辑
                    </Button>
                    <Button
                      variant="danger-subtle"
                      size="icon"
                      title="删除用户组"
                      onClick={() => setDeletingGroup(g)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingGroup ? `编辑用户组: ${editingGroup.name}` : '新建用户组'}
      >
        <form onSubmit={handleSaveGroup} className="space-y-4">
          <Input
            label="用户组名称"
            placeholder="例如 friends-gaming"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <Input label="备注说明" placeholder="周末游戏联机合租组" value={comment} onChange={(e) => setComment(e.target.value)} />

          {allUsers.length > 0 && (
            <div className="space-y-1.5">
              <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">组内成员勾选</span>
              <div className="flex max-h-36 flex-wrap gap-2.5 overflow-y-auto rounded-xl border border-zinc-200 p-2.5 dark:border-zinc-800">
                {allUsers.map((u) => (
                  <label key={u.id} className="inline-flex cursor-pointer items-center gap-1.5 text-xs">
                    <input
                      type="checkbox"
                      checked={memberIds.includes(u.id)}
                      onChange={() =>
                        setMemberIds((prev) =>
                          prev.includes(u.id) ? prev.filter((id) => id !== u.id) : [...prev, u.id],
                        )
                      }
                      className="rounded border-zinc-300 text-indigo-600"
                    />
                    <span>{u.username}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          <Switch checked={enableTpl} onChange={setEnableTpl} label="预设该组的新成员默认配额模板" />

          {enableTpl && (
            <div className="grid grid-cols-1 gap-3 rounded-xl border border-zinc-200 p-3 sm:grid-cols-2 dark:border-zinc-800">
              <Input
                type="number"
                min={0}
                label="默认设备数"
                value={tplDevices}
                onChange={(e) => setTplDevices(e.target.value)}
              />
              <Input
                type="number"
                min={0}
                step="any"
                label="流量上限 (GB)"
                value={tplTrafficGB}
                onChange={(e) => setTplTrafficGB(e.target.value)}
              />
              <Input
                type="number"
                min={0}
                step="any"
                label="默认上行 (Mbps)"
                value={tplUpMbps}
                onChange={(e) => setTplUpMbps(e.target.value)}
              />
              <Input
                type="number"
                min={0}
                step="any"
                label="默认下行 (Mbps)"
                value={tplDownMbps}
                onChange={(e) => setTplDownMbps(e.target.value)}
              />
              <div className="sm:col-span-2">
                <Input
                  type="number"
                  min={0}
                  label="默认有效天数 (0=永久)"
                  value={tplDays}
                  onChange={(e) => setTplDays(e.target.value)}
                />
              </div>
            </div>
          )}

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={saving}>
              保存用户组
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingGroup)}
        title="确认删除用户组？"
        description={`删除 ${deletingGroup?.name} 将移除组内成员关联关系与绑定在该组上的所有路径 ACL（不会删除用户账号本身）。`}
        onConfirm={handleDeleteGroup}
        onCancel={() => setDeletingGroup(null)}
      />
    </Card>
  );
}
