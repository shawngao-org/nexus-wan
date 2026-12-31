import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Laptop, ShieldCheck } from 'lucide-react';
import {
  formatDateTime,
  type TailscaleAuthApproveResult,
  type TailscaleAuthTicketView,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  Select,
  Skeleton,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

export function TailscaleAuthPage() {
  const { ticket = '' } = useParams();
  const { api } = useAuth();
  const toast = useToast();

  const [ticketData, setTicketData] = useState<TailscaleAuthTicketView | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorText, setErrorText] = useState('');

  const [selectedNetworkId, setSelectedNetworkId] = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [approving, setApproving] = useState(false);
  const [approvedResult, setApprovedResult] = useState<TailscaleAuthApproveResult | null>(null);

  const loadTicket = useCallback(async () => {
    if (!ticket) return;
    setLoading(true);
    setErrorText('');
    try {
      const res = await api.getTailscaleAuthTicket(ticket);
      setTicketData(res);
      setDeviceName(res.hostname || 'tailscale-device');
      if (res.eligible_networks.length > 0) {
        setSelectedNetworkId((prev) => prev || res.eligible_networks[0].id);
      }
      if (res.approved && res.approved_ip_v4) {
        setApprovedResult({
          peer_id: '',
          network_id: res.eligible_networks[0]?.id || '',
          network_name: res.approved_network_name || 'Tailscale 专网',
          assigned_ip_v4: res.approved_ip_v4,
          device_name: res.hostname,
        });
      }
    } catch (err) {
      setErrorText(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [api, ticket]);

  useEffect(() => {
    loadTicket();
  }, [loadTicket]);

  const handleApprove = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNetworkId) {
      toast.error('请选择要接入的 Tailscale 专网');
      return;
    }
    setApproving(true);
    try {
      const res = await api.approveTailscaleAuthTicket(ticket, {
        network_id: selectedNetworkId,
        device_name: deviceName.trim() || undefined,
      });
      setApprovedResult(res);
      toast.success('设备已批准入网');
    } catch (err) {
      toast.error('批准接入失败', extractErrorMessage(err));
    } finally {
      setApproving(false);
    }
  };

  if (loading) {
    return (
      <div className="mx-auto max-w-lg py-10">
        <Skeleton className="h-80" />
      </div>
    );
  }

  if (errorText || !ticketData) {
    return (
      <div className="mx-auto max-w-lg py-10">
        <Card>
          <EmptyState
            title="授权链接无效或已过期"
            description={errorText || '请在终端重新执行 tailscale up 获取新的授权地址。'}
            action={
              <Link to="/networks">
                <Button variant="secondary" size="sm">返回虚拟专网</Button>
              </Link>
            }
          />
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-lg py-6 sm:py-10">
      <Card className="space-y-5">
        <div className="flex items-center justify-between gap-3 border-b border-zinc-200/80 pb-4 dark:border-zinc-800">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-semibold">Tailscale 设备接入授权</h1>
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                有效期至 {formatDateTime(ticketData.expires_at)}
              </p>
            </div>
          </div>
          <Badge tone={approvedResult ? 'success' : 'accent'}>
            {approvedResult ? '已批准' : '待确认'}
          </Badge>
        </div>

        <div className="space-y-2 rounded-xl border border-zinc-200/70 bg-zinc-50/70 p-3.5 font-mono text-xs dark:border-zinc-800 dark:bg-zinc-950/60">
          <div className="flex items-center justify-between gap-2">
            <span className="font-sans text-zinc-500">终端主机:</span>
            <span className="font-semibold text-zinc-900 dark:text-zinc-100">{ticketData.hostname}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="font-sans text-zinc-500">操作系统:</span>
            <span>
              {ticketData.device_os.toUpperCase()}
              {ticketData.os_version ? ` (${ticketData.os_version})` : ''}
            </span>
          </div>
          {ticketData.client_ip && (
            <div className="flex items-center justify-between gap-2">
              <span className="font-sans text-zinc-500">来源地址:</span>
              <span>{ticketData.client_ip}</span>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="font-sans text-zinc-500">节点公钥:</span>
            <span className="max-w-[220px] truncate">{ticketData.public_key}</span>
          </div>
        </div>

        {approvedResult ? (
          <div className="space-y-4">
            <div className="flex items-start gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <div className="space-y-1">
                <div className="font-semibold">设备已接入「{approvedResult.network_name}」</div>
                <div className="font-mono">分配内网 IP: {approvedResult.assigned_ip_v4}</div>
              </div>
            </div>

            <div className="flex justify-end">
              <Link to={approvedResult.network_id ? `/networks/${approvedResult.network_id}` : '/networks'}>
                <Button size="sm">
                  <span>前往专网工作台</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </div>
          </div>
        ) : ticketData.eligible_networks.length === 0 ? (
          <EmptyState
            title="暂无可接入的 Tailscale 专网"
            description="请先在虚拟专网页面创建一个协议类型为 Tailscale 的专网。"
            action={
              <Link to="/networks">
                <Button size="sm">前往创建专网</Button>
              </Link>
            }
          />
        ) : (
          <form onSubmit={handleApprove} className="space-y-4">
            <Select
              label="接入目标专网"
              value={selectedNetworkId}
              onChange={(e) => setSelectedNetworkId(e.target.value)}
              options={ticketData.eligible_networks.map((n) => ({
                value: n.id,
                label: `${n.name} (${n.cidr_v4})`,
              }))}
            />

            <Input
              label="设备显示名称"
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
              placeholder="例如 MacBook-Pro"
              required
            />

            <div className="flex items-center justify-end gap-2.5 pt-1">
              <Link to="/networks">
                <Button type="button" variant="secondary">
                  取消
                </Button>
              </Link>
              <Button type="submit" loading={approving}>
                <Laptop className="h-4 w-4" />
                <span>批准设备接入</span>
              </Button>
            </div>
          </form>
        )}
      </Card>
    </div>
  );
}
