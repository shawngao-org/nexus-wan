import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { FileSearch, Globe, Plus, RefreshCw, Save, Send, Trash2, Webhook } from 'lucide-react';
import {
  Privileges,
  formatDateTime,
  normalizeAgentStreamUrl,
  type AuditLog,
  type ClientDownloadsConfig,
  type PageResult,
  type WebhookEndpoint,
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
  PaginationBar,
  PermissionGuard,
  Switch,
  Tabs,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';
import { useBranding } from '../../context/BrandingContext';
import { ClientDownloadsEditor } from '../downloads/ClientDownloadsEditor';
import { SiteBrandingEditor } from './SiteBrandingEditor';

const SUPPORTED_WEBHOOK_EVENTS = [
  { code: '*', label: '全部事件 (*)' },
  { code: 'node.online', label: '节点上线 (node.online)' },
  { code: 'node.offline', label: '节点离线 (node.offline)' },
  { code: 'user.created', label: '用户创建 (user.created)' },
  { code: 'peer.enrolled', label: '设备接入 (peer.enrolled)' },
  { code: 'quota.exhausted', label: '流量耗尽 (quota.exhausted)' },
  { code: 'account.expired', label: '订阅到期 (account.expired)' },
  { code: 'peer.restored', label: '连接恢复 (peer.restored)' },
  { code: 'redeem.used', label: '兑换码使用 (redeem.used)' },
];

type SystemTab = 'branding' | 'settings' | 'downloads' | 'audit' | 'webhooks';

export function SystemPage() {
  const { api } = useAuth();
  const { refreshBranding } = useBranding();
  const { can } = usePermission();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const canModifySys = can('/system', Privileges.SysModify);

  const resolveTabFromQuery = useCallback((): SystemTab => {
    const q = searchParams.get('tab');
    if (q === 'branding' || q === 'settings' || q === 'downloads' || q === 'audit' || q === 'webhooks') {
      return q;
    }
    return 'branding';
  }, [searchParams]);

  const [tab, setTabState] = useState<SystemTab>(resolveTabFromQuery);

  useEffect(() => {
    setTabState(resolveTabFromQuery());
  }, [resolveTabFromQuery]);

  const setTab = (next: SystemTab) => {
    setTabState(next);
    setSearchParams({ tab: next }, { replace: true });
  };

  // Global System Settings State
  const [publicServerUrl, setPublicServerUrl] = useState('');
  const [agentServerUrl, setAgentServerUrl] = useState('');
  const [agentDockerImage, setAgentDockerImage] = useState('ghcr.io/nexuswan/nexuswan-agent:latest');
  const [agentUdpPortRange, setAgentUdpPortRange] = useState('51820-51830');
  const [savingSettings, setSavingSettings] = useState(false);

  // Client Downloads Settings State
  const [downloadsConfig, setDownloadsConfig] = useState<ClientDownloadsConfig | null>(null);

  // Audit Logs State
  const [auditPage, setAuditPage] = useState<PageResult<AuditLog> | null>(null);
  const [page, setPage] = useState(1);
  const [actorFilter, setActorFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');
  const [pathFilter, setPathFilter] = useState('');

  // Webhooks State
  const [webhooks, setWebhooks] = useState<WebhookEndpoint[]>([]);
  const [whModalOpen, setWhModalOpen] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['*']);
  const [whEnabled, setWhEnabled] = useState(true);
  const [savingWh, setSavingWh] = useState(false);
  const [testingWhId, setTestingWhId] = useState<string | null>(null);
  const [deletingWh, setDeletingWh] = useState<WebhookEndpoint | null>(null);

  const loadSettings = useCallback(async () => {
    try {
      const s = await api.getSystemSettings();
      setPublicServerUrl(s.public_server_url || '');
      setAgentServerUrl(s.agent_server_url || '');
      setAgentDockerImage(s.agent_docker_image || 'ghcr.io/nexuswan/nexuswan-agent:latest');
      setAgentUdpPortRange(s.agent_udp_port_range || '51820-51830');
    } catch (err) {
      toast.error('获取系统设置失败', extractErrorMessage(err));
    }
  }, [api, toast]);

  const loadAudit = useCallback(async () => {
    try {
      const res = await api.listAuditLogs({
        page,
        page_size: 25,
        actor: actorFilter.trim() || undefined,
        action: actionFilter.trim() || undefined,
        resource_path: pathFilter.trim() || undefined,
      });
      setAuditPage(res);
    } catch (err) {
      toast.error('获取操作日志失败', extractErrorMessage(err));
    }
  }, [actionFilter, actorFilter, api, page, pathFilter, toast]);

  const loadWebhooks = useCallback(async () => {
    try {
      const list = await api.listWebhooks();
      setWebhooks(list);
    } catch (err) {
      toast.error('获取 Webhook 列表失败', extractErrorMessage(err));
    }
  }, [api, toast]);

  const loadDownloadsConfig = useCallback(async () => {
    try {
      const cfg = await api.getClientDownloads();
      setDownloadsConfig(cfg);
    } catch (err) {
      toast.error('获取客户端下载配置失败', extractErrorMessage(err));
    }
  }, [api, toast]);

  useEffect(() => {
    if (tab === 'branding') void refreshBranding();
    else if (tab === 'settings') loadSettings();
    else if (tab === 'downloads') loadDownloadsConfig();
    else if (tab === 'audit') loadAudit();
    else loadWebhooks();
  }, [loadAudit, loadDownloadsConfig, loadSettings, loadWebhooks, refreshBranding, tab]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const updated = await api.updateSystemSettings({
        public_server_url: publicServerUrl.trim(),
        agent_server_url: agentServerUrl.trim(),
        agent_docker_image: agentDockerImage.trim(),
        agent_udp_port_range: agentUdpPortRange.trim(),
      });
      setPublicServerUrl(updated.public_server_url);
      setAgentServerUrl(updated.agent_server_url);
      setAgentDockerImage(updated.agent_docker_image);
      setAgentUdpPortRange(updated.agent_udp_port_range);
      toast.success('系统设置已保存');
    } catch (err) {
      toast.error('保存设置失败', extractErrorMessage(err));
    } finally {
      setSavingSettings(false);
    }
  };

  const toggleWhEvent = (code: string) => {
    setWhEvents((prev) => (prev.includes(code) ? prev.filter((x) => x !== code) : [...prev, code]));
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (whEvents.length === 0) {
      toast.error('请至少勾选一个事件');
      return;
    }
    setSavingWh(true);
    try {
      await api.createWebhook({
        name: whName.trim(),
        url: whUrl.trim(),
        secret: whSecret.trim() || undefined,
        events: whEvents,
        enabled: whEnabled,
      });
      setWhModalOpen(false);
      setWhName('');
      setWhUrl('');
      setWhSecret('');
      await loadWebhooks();
      toast.success('Webhook 已创建');
    } catch (err) {
      toast.error('创建 Webhook 失败', extractErrorMessage(err));
    } finally {
      setSavingWh(false);
    }
  };

  const handleTestWebhook = async (id: string) => {
    setTestingWhId(id);
    try {
      const res = await api.testWebhook(id);
      await loadWebhooks();
      toast.success('测试事件已送达', `HTTP ${res.remote_status_code}`);
    } catch (err) {
      await loadWebhooks();
      toast.error('测试推送失败', extractErrorMessage(err));
    } finally {
      setTestingWhId(null);
    }
  };

  const handleDeleteWebhook = async () => {
    if (!deletingWh) return;
    try {
      await api.deleteWebhook(deletingWh.id);
      setDeletingWh(null);
      await loadWebhooks();
      toast.success('Webhook 已删除');
    } catch (err) {
      toast.error('删除失败', extractErrorMessage(err));
    }
  };

  const previewStreamUrl = normalizeAgentStreamUrl(agentServerUrl.trim() || publicServerUrl.trim());

  return (
    <div className="space-y-6">
      <PageHeader
        title="系统与审计"
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              if (tab === 'branding') void refreshBranding();
              else if (tab === 'settings') loadSettings();
              else if (tab === 'downloads') loadDownloadsConfig();
              else if (tab === 'audit') loadAudit();
              else loadWebhooks();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>刷新</span>
          </Button>
        }
      />

      <Tabs<SystemTab>
        tabs={[
          { key: 'branding', label: '站点个性化' },
          { key: 'settings', label: '接入与节点设置' },
          { key: 'downloads', label: '客户端下载配置' },
          { key: 'audit', label: '操作日志', badge: auditPage?.pagination.total },
          { key: 'webhooks', label: 'Webhook 通知', badge: webhooks.length },
        ]}
        activeKey={tab}
        onChange={setTab}
      />

      {tab === 'branding' && (
        <div className="max-w-4xl">
          <SiteBrandingEditor canEdit={canModifySys} />
        </div>
      )}

      {tab === 'downloads' && (
        <Card className="max-w-4xl">
          {downloadsConfig ? (
            <ClientDownloadsEditor
              config={downloadsConfig}
              canEdit={canModifySys}
              onSaved={(updated) => setDownloadsConfig(updated)}
            />
          ) : (
            <EmptyState title="加载配置中..." />
          )}
        </Card>
      )}

      {tab === 'settings' && (
        <Card className="max-w-2xl space-y-5">
          <form onSubmit={handleSaveSettings} className="space-y-4">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  控制端对外地址
                </label>
                {canModifySys && typeof window !== 'undefined' && (
                  <button
                    type="button"
                    onClick={() => setPublicServerUrl(window.location.origin)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:text-indigo-500 dark:text-indigo-400"
                  >
                    <Globe className="h-3 w-3" />
                    填入当前访问地址
                  </button>
                )}
              </div>
              <Input
                value={publicServerUrl}
                disabled={!canModifySys}
                onChange={(e) => setPublicServerUrl(e.target.value)}
                placeholder="https://wan.example.com"
                required
              />
            </div>

            <Input
              label="边缘节点独立回连地址（可选）"
              value={agentServerUrl}
              disabled={!canModifySys}
              onChange={(e) => setAgentServerUrl(e.target.value)}
              placeholder="留空则默认使用控制端对外地址"
            />

            <div className="grid gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <Input
                  label="边缘节点容器镜像"
                  value={agentDockerImage}
                  disabled={!canModifySys}
                  onChange={(e) => setAgentDockerImage(e.target.value)}
                  placeholder="ghcr.io/nexuswan/nexuswan-agent:latest"
                  required
                />
              </div>
              <Input
                label="默认映射 UDP 端口段"
                value={agentUdpPortRange}
                disabled={!canModifySys}
                onChange={(e) => setAgentUdpPortRange(e.target.value)}
                placeholder="51820-51830"
                required
              />
            </div>

            <div className="flex flex-col gap-1 rounded-xl border border-zinc-200/70 bg-zinc-50/70 px-3.5 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between dark:border-zinc-800 dark:bg-zinc-950/60">
              <span className="shrink-0 text-zinc-500">当前生成的节点通信地址</span>
              <code className="break-all font-mono text-zinc-800 dark:text-zinc-200">{previewStreamUrl}</code>
            </div>

            {canModifySys && (
              <div className="flex justify-end pt-1">
                <Button type="submit" loading={savingSettings} className="w-full sm:w-auto">
                  <Save className="h-4 w-4" />
                  <span>保存设置</span>
                </Button>
              </div>
            )}
          </form>
        </Card>
      )}

      {tab === 'audit' && (
        <Card className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <Input
              placeholder="按操作账号过滤"
              value={actorFilter}
              onChange={(e) => {
                setActorFilter(e.target.value);
                setPage(1);
              }}
            />
            <Input
              placeholder="按动作标识过滤"
              value={actionFilter}
              onChange={(e) => {
                setActionFilter(e.target.value);
                setPage(1);
              }}
            />
            <Input
              placeholder="按资源路径过滤"
              value={pathFilter}
              onChange={(e) => {
                setPathFilter(e.target.value);
                setPage(1);
              }}
            />
          </div>

          {!auditPage || auditPage.items.length === 0 ? (
            <EmptyState title="暂无操作记录" />
          ) : (
            <>
              <div className="space-y-2.5 md:hidden">
                {auditPage.items.map((log) => (
                  <div
                    key={log.id}
                    className="space-y-2 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950/60"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                          {log.actor_username || 'system'}
                        </span>
                        <Badge tone="accent">{log.action}</Badge>
                      </div>
                      <span className="text-[11px] text-zinc-500 tabular-nums">
                        {formatDateTime(log.created_at)}
                      </span>
                    </div>
                    <div className="break-all font-mono text-[11px] text-zinc-500">
                      {log.resource_path} {log.actor_ip ? `· ${log.actor_ip}` : ''}
                    </div>
                    <div className="flex items-start gap-1.5 text-zinc-700 dark:text-zinc-300">
                      <FileSearch className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-400" />
                      <span>{log.summary}</span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="hidden overflow-x-auto md:block">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-200/80 text-zinc-500 dark:border-zinc-800">
                    <tr>
                      <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">时间</th>
                      <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">操作人 / IP</th>
                      <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">动作</th>
                      <th className="pr-4 pb-2.5 font-medium whitespace-nowrap">路径</th>
                      <th className="pb-2.5 font-medium">详情</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200/60 dark:divide-zinc-800/70">
                    {auditPage.items.map((log) => (
                      <tr key={log.id}>
                        <td className="py-3 pr-4 whitespace-nowrap tabular-nums text-zinc-500">
                          {formatDateTime(log.created_at)}
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <div className="font-medium">{log.actor_username || 'system'}</div>
                          <div className="font-mono text-[11px] text-zinc-400">{log.actor_ip || '-'}</div>
                        </td>
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <Badge tone="accent">{log.action}</Badge>
                        </td>
                        <td className="py-3 pr-4 font-mono whitespace-nowrap text-zinc-500">{log.resource_path}</td>
                        <td className="py-3 text-zinc-700 dark:text-zinc-300">
                          <div className="flex items-center gap-1.5">
                            <FileSearch className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                            <span>{log.summary}</span>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <PaginationBar pagination={auditPage.pagination} onPageChange={setPage} />
            </>
          )}
        </Card>
      )}

      {tab === 'webhooks' && (
        <Card className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">Webhook 端点</h3>
            <PermissionGuard path="/system" require={Privileges.SysModify}>
              <Button size="sm" onClick={() => setWhModalOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                <span>新增 Webhook</span>
              </Button>
            </PermissionGuard>
          </div>

          {webhooks.length === 0 ? (
            <EmptyState title="暂无 Webhook 端点" />
          ) : (
            <div className="space-y-3">
              {webhooks.map((wh) => (
                <div
                  key={wh.id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-4 sm:flex-row sm:items-center dark:border-zinc-800 dark:bg-zinc-950/60"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <Webhook className="h-4 w-4 text-indigo-500" />
                      <span className="font-semibold">{wh.name}</span>
                      <Badge tone={wh.enabled ? 'success' : 'neutral'}>{wh.enabled ? '已启用' : '已停用'}</Badge>
                      {wh.last_status_code ? (
                        <Badge tone={wh.last_status_code >= 200 && wh.last_status_code < 300 ? 'success' : 'danger'}>
                          HTTP {wh.last_status_code}
                        </Badge>
                      ) : null}
                    </div>
                    <div className="font-mono text-xs break-all text-zinc-500">{wh.url}</div>
                    <div className="flex flex-wrap gap-1">
                      {(wh.events || []).map((ev) => (
                        <Badge key={ev} tone="neutral">
                          {ev}
                        </Badge>
                      ))}
                    </div>
                    {wh.last_error && <div className="text-xs text-rose-500">错误: {wh.last_error}</div>}
                  </div>

                  {canModifySys && (
                    <div className="flex shrink-0 items-center justify-between gap-2 border-t border-zinc-200/70 pt-2.5 sm:justify-end sm:border-t-0 sm:pt-0 dark:border-zinc-800">
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={testingWhId === wh.id}
                        onClick={() => handleTestWebhook(wh.id)}
                      >
                        <Send className="h-3.5 w-3.5" />
                        <span>测试推送</span>
                      </Button>
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={wh.enabled}
                          onChange={(next) =>
                            api
                              .updateWebhook(wh.id, { enabled: next })
                              .then(loadWebhooks)
                              .catch((err) => toast.error('切换失败', extractErrorMessage(err)))
                          }
                        />
                        <Button
                          variant="danger-subtle"
                          size="icon"
                          title="删除 Webhook"
                          onClick={() => setDeletingWh(wh)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          <Modal open={whModalOpen} onClose={() => setWhModalOpen(false)} title="新增 Webhook">
            <form onSubmit={handleCreateWebhook} className="space-y-4">
              <Input
                label="名称"
                placeholder="例如 告警通知机器人"
                value={whName}
                onChange={(e) => setWhName(e.target.value)}
                required
              />
              <Input
                label="回调 URL"
                placeholder="https://hooks.example.com/nexuswan"
                value={whUrl}
                onChange={(e) => setWhUrl(e.target.value)}
                required
              />
              <Input
                label="签名密钥（可选）"
                placeholder="留空自动生成"
                value={whSecret}
                onChange={(e) => setWhSecret(e.target.value)}
              />

              <div className="space-y-1.5">
                <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">订阅事件</span>
                <div className="grid max-h-48 gap-1.5 overflow-y-auto rounded-xl border border-zinc-200 p-2.5 sm:grid-cols-2 dark:border-zinc-800">
                  {SUPPORTED_WEBHOOK_EVENTS.map((ev) => (
                    <label key={ev.code} className="inline-flex cursor-pointer items-center gap-2 text-xs">
                      <input
                        type="checkbox"
                        checked={whEvents.includes(ev.code)}
                        onChange={() => toggleWhEvent(ev.code)}
                        className="rounded border-zinc-300 text-indigo-600"
                      />
                      <span>{ev.label}</span>
                    </label>
                  ))}
                </div>
              </div>

              <Switch checked={whEnabled} onChange={setWhEnabled} label="立即启用" />

              <ModalFooter>
                <Button type="button" variant="secondary" onClick={() => setWhModalOpen(false)}>
                  取消
                </Button>
                <Button type="submit" loading={savingWh}>
                  创建
                </Button>
              </ModalFooter>
            </form>
          </Modal>

          <ConfirmDialog
            open={Boolean(deletingWh)}
            title="确认删除 Webhook？"
            description={`即将移除回调端点「${deletingWh?.name}」。`}
            onConfirm={handleDeleteWebhook}
            onCancel={() => setDeletingWh(null)}
          />
        </Card>
      )}
    </div>
  );
}
