import React, { useCallback, useEffect, useState } from 'react';
import { Gift, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  Privileges,
  formatBytes,
  formatDateTime,
  type BatchRedeemResult,
  type PageResult,
  type RedeemCode,
  type UserGroup,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  CopySnippet,
  EmptyState,
  Input,
  Modal,
  ModalFooter,
  PaginationBar,
  PermissionGuard,
  Select,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

const GB_BYTES = 1024 * 1024 * 1024;

export function RedeemPage() {
  const { api } = useAuth();
  const toast = useToast();

  const [pageData, setPageData] = useState<PageResult<RedeemCode> | null>(null);
  const [page, setPage] = useState(1);
  const [groups, setGroups] = useState<UserGroup[]>([]);

  // Batch Generation Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [count, setCount] = useState('5');
  const [batchNote, setBatchNote] = useState('');
  const [addDays, setAddDays] = useState('30');
  const [setMaxDevices, setSetMaxDevices] = useState('3');
  const [addTrafficGB, setAddTrafficGB] = useState('100');
  const [joinGroupId, setJoinGroupId] = useState('');
  const [maxUses, setMaxUses] = useState('1');
  const [codeValidDays, setCodeValidDays] = useState('30');
  const [creating, setCreating] = useState(false);

  const [generatedBatch, setGeneratedBatch] = useState<BatchRedeemResult | null>(null);
  const [deletingCode, setDeletingCode] = useState<RedeemCode | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [res, grpList] = await Promise.all([
        api.listRedeemCodes(page, 20),
        api.listGroups().catch(() => []),
      ]);
      setPageData(res);
      setGroups(grpList);
    } catch (err) {
      toast.error('获取兑换码记录失败', extractErrorMessage(err));
    }
  }, [api, page, toast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreateBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const expDays = Number(codeValidDays) || 0;
      const expiresAt = expDays > 0 ? new Date(Date.now() + expDays * 86400 * 1000).toISOString() : undefined;

      const res = await api.createRedeemCodesBatch({
        count: Number(count) || 1,
        batch_note: batchNote.trim(),
        add_days: Number(addDays) || 0,
        set_max_devices: Number(setMaxDevices) || 0,
        add_traffic_bytes: Math.round((Number(addTrafficGB) || 0) * GB_BYTES),
        join_group_id: joinGroupId || undefined,
        max_uses: Number(maxUses) || 1,
        expires_at: expiresAt,
      });
      setModalOpen(false);
      setGeneratedBatch(res);
      await loadData();
      toast.success(`已生成 ${res.plain_codes.length} 枚兑换码，请立即复制保存`);
    } catch (err) {
      toast.error('生成兑换码失败', extractErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingCode) return;
    try {
      await api.deleteRedeemCode(deletingCode.id);
      setDeletingCode(null);
      await loadData();
      toast.success('兑换码已作废删除');
    } catch (err) {
      toast.error('删除失败', extractErrorMessage(err));
    }
  };

  const groupNameById = (gid?: string | null) => {
    if (!gid) return null;
    return groups.find((g) => g.id === gid)?.name || gid.slice(0, 8);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="兑换码"
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={loadData}>
              <RefreshCw className="h-3.5 w-3.5" />
              <span>刷新</span>
            </Button>
            <PermissionGuard path="/access" require={Privileges.AccessUserModify}>
              <Button size="sm" onClick={() => setModalOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>生成兑换码</span>
              </Button>
            </PermissionGuard>
          </>
        }
      />

      <Card className="space-y-4">
        {!pageData || pageData.items.length === 0 ? (
          <EmptyState title="暂无兑换码" />
        ) : (
          <>
            <div className="space-y-2.5 md:hidden">
              {pageData.items.map((rc) => {
                const exhausted = rc.used_count >= rc.max_uses;
                const grpName = groupNameById(rc.join_group_id);
                return (
                  <div
                    key={rc.id}
                    className="space-y-2.5 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-zinc-900 dark:text-zinc-100">
                            {rc.code_masked}
                          </span>
                          <Badge tone={exhausted ? 'neutral' : 'success'}>
                            已核销 {rc.used_count} / {rc.max_uses}
                          </Badge>
                        </div>
                        {rc.batch_note && <div className="text-[11px] text-zinc-500">{rc.batch_note}</div>}
                      </div>
                      <PermissionGuard path="/access" require={Privileges.AccessUserModify}>
                        <Button
                          variant="danger-subtle"
                          size="icon"
                          title="删除兑换码"
                          onClick={() => setDeletingCode(rc)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </PermissionGuard>
                    </div>

                    <div className="flex flex-wrap gap-1.5">
                      {rc.add_days > 0 && <Badge tone="success">+{rc.add_days} 天</Badge>}
                      {rc.set_max_devices > 0 && <Badge tone="neutral">{rc.set_max_devices} 台设备</Badge>}
                      {rc.add_traffic_bytes > 0 && (
                        <Badge tone="accent">+{formatBytes(rc.add_traffic_bytes, 0)}</Badge>
                      )}
                      {grpName && <Badge tone="accent">入组: {grpName}</Badge>}
                    </div>

                    <div className="text-[11px] text-zinc-500 tabular-nums">
                      兑换截止：{formatDateTime(rc.expires_at)}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800">
                  <tr>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">脱敏掩码 / 批次</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">包含权益</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">自动入组解锁</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">核销进度</th>
                    <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">兑换码截止日</th>
                    <th className="pb-2.5 text-right font-medium whitespace-nowrap">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                  {pageData.items.map((rc) => {
                    const exhausted = rc.used_count >= rc.max_uses;
                    const grpName = groupNameById(rc.join_group_id);
                    return (
                      <tr key={rc.id}>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <div className="font-mono font-medium">{rc.code_masked}</div>
                          {rc.batch_note && <div className="text-[11px] text-zinc-400">{rc.batch_note}</div>}
                        </td>
                        <td className="py-3 pr-4">
                          <div className="flex flex-wrap gap-1">
                            {rc.add_days > 0 && <Badge tone="success">+{rc.add_days} 天</Badge>}
                            {rc.set_max_devices > 0 && <Badge tone="neutral">{rc.set_max_devices} 台设备</Badge>}
                            {rc.add_traffic_bytes > 0 && (
                              <Badge tone="accent">+{formatBytes(rc.add_traffic_bytes, 0)}</Badge>
                            )}
                          </div>
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          {grpName ? <Badge tone="accent">入组: {grpName}</Badge> : <span className="text-zinc-400">-</span>}
                        </td>
                        <td className="py-3 pr-4 font-mono whitespace-nowrap tabular-nums">
                          <Badge tone={exhausted ? 'neutral' : 'success'}>
                            {rc.used_count} / {rc.max_uses}
                          </Badge>
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                          {formatDateTime(rc.expires_at)}
                        </td>
                        <td className="py-3 text-right">
                          <PermissionGuard path="/access" require={Privileges.AccessUserModify}>
                            <Button
                              variant="danger-subtle"
                              size="icon"
                              title="删除兑换码"
                              onClick={() => setDeletingCode(rc)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </PermissionGuard>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <PaginationBar pagination={pageData.pagination} onPageChange={setPage} />
          </>
        )}
      </Card>

      {/* Batch Generate Modal */}
      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title="生成兑换码">
        <form onSubmit={handleCreateBatch} className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <Input
              type="number"
              min={1}
              max={200}
              label="生成数量"
              value={count}
              onChange={(e) => setCount(e.target.value)}
              required
            />
            <Input
              type="number"
              min={1}
              label="单码可使用次数"
              value={maxUses}
              onChange={(e) => setMaxUses(e.target.value)}
            />
          </div>

          <Input
            label="批次备注"
            placeholder="例如 2027 Q1 联机服务器 AA 分摊续期"
            value={batchNote}
            onChange={(e) => setBatchNote(e.target.value)}
          />

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Input
              type="number"
              min={0}
              label="延长天数"
              value={addDays}
              onChange={(e) => setAddDays(e.target.value)}
            />
            <Input
              type="number"
              min={0}
              label="提升设备上限"
              value={setMaxDevices}
              onChange={(e) => setSetMaxDevices(e.target.value)}
            />
            <Input
              type="number"
              min={0}
              label="叠加流量 (GB)"
              value={addTrafficGB}
              onChange={(e) => setAddTrafficGB(e.target.value)}
            />
          </div>

          <Select
            label="核销后加入用户组（可选）"
            value={joinGroupId}
            onChange={(e) => setJoinGroupId(e.target.value)}
            options={[
              { value: '', label: '不变更用户组' },
              ...groups.map((g) => ({ value: g.id, label: g.name })),
            ]}
          />

          <Input
            type="number"
            min={0}
            label="兑换码有效期（天，0=永久）"
            value={codeValidDays}
            onChange={(e) => setCodeValidDays(e.target.value)}
          />

          <ModalFooter>
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              取消
            </Button>
            <Button type="submit" loading={creating}>
              <Gift className="h-4 w-4" />
              <span>立即生成</span>
            </Button>
          </ModalFooter>
        </form>
      </Modal>

      {/* One-Time Plaintext Codes Export Modal */}
      <Modal
        open={Boolean(generatedBatch)}
        onClose={() => setGeneratedBatch(null)}
        title="生成结果"
      >
        {generatedBatch && (
          <div className="space-y-4">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
              请立即复制保存，关闭窗口后将无法再次查看完整兑换码。
            </div>
            <CopySnippet code={generatedBatch.plain_codes.join('\n')} className="max-h-64 overflow-y-auto" />
            <ModalFooter>
              <Button onClick={() => setGeneratedBatch(null)}>已复制保存</Button>
            </ModalFooter>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(deletingCode)}
        title="确认删除兑换码？"
        description={`即将作废兑换码 ${deletingCode?.code_masked}，未被领取的剩余次数将立即失效。`}
        onConfirm={handleConfirmDelete}
        onCancel={() => setDeletingCode(null)}
      />
    </div>
  );
}
