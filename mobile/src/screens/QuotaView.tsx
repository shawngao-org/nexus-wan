import React, { useState } from 'react';
import { RefreshControl, ScrollView, StyleSheet, Text, View } from 'react-native';
import {
  NexusAPIError,
  createScopedApiClient,
  formatBytes,
  formatDateTime,
  formatRateLimitKbps,
  type EnrolledProfile,
} from '@nexuswan/shared';
import { Icon } from '../components/icons';
import {
  ActionButton,
  Card,
  EmptyCard,
  ProgressBar,
  StatusBadge,
  TextField,
  useToast,
} from '../components/primitives';
import { vpnBridge } from '../lib/native-vpn';
import { useAppTheme } from '../theme/theme';

export function QuotaView({
  profile,
  refreshing,
  onRefresh,
  onRedeemed,
}: {
  profile: EnrolledProfile | null;
  refreshing: boolean;
  onRefresh: () => void;
  onRedeemed: () => Promise<void>;
}) {
  const { colors } = useAppTheme();
  const toast = useToast();

  const [code, setCode] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (!profile) {
    return (
      <View style={styles.emptyWrap}>
        <EmptyCard
          icon="gauge"
          title="尚未接入专网"
          description="接入后可查看实时流量配额、速率上限并核销兑换码"
        />
      </View>
    );
  }

  const q = profile.quota_snapshot;
  const hasLimit = q.traffic_limit_bytes > 0;
  const pct = hasLimit
    ? Math.min(100, Math.round((q.traffic_used_bytes / q.traffic_limit_bytes) * 100))
    : 0;

  const statusMeta =
    q.status === 'active'
      ? { label: '正常生效', tone: 'success' as const }
      : q.status === 'suspended_quota'
        ? { label: '流量耗尽', tone: 'danger' as const }
        : q.status === 'suspended_expired'
          ? { label: '授权到期', tone: 'warning' as const }
          : { label: '已停用', tone: 'danger' as const };

  const handlePasteCode = async () => {
    const text = (await vpnBridge.clipboardRead()).trim();
    if (!text) {
      toast.info('剪贴板为空');
      return;
    }
    setCode(text);
  };

  const handleRedeem = async () => {
    if (!code.trim()) {
      toast.error('请输入兑换码');
      return;
    }
    if (!username.trim() || !password) {
      toast.error('请输入账号用户名与密码进行核销');
      return;
    }

    setSubmitting(true);
    try {
      const loginApi = createScopedApiClient(profile.server_url);
      const tokens = await loginApi.login(username.trim(), password, mfaCode.trim() || undefined);
      const authedApi = createScopedApiClient(profile.server_url, tokens.access_token);
      await authedApi.redeemCode(code.trim());

      setCode('');
      setPassword('');
      setMfaRequired(false);
      setMfaCode('');
      toast.success('兑换码核销成功', '正在刷新配额与隧道状态');
      await onRedeemed();
    } catch (err) {
      if (err instanceof NexusAPIError && err.code === 'MFA_REQUIRED') {
        setMfaRequired(true);
        toast.info('请输入两步验证码或恢复码');
        return;
      }
      toast.error('核销失败', err instanceof Error ? err.message : '请检查兑换码或账号密码');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ScrollView
      overScrollMode="never"
      showsVerticalScrollIndicator={false}
      refreshControl={
        <RefreshControl
          refreshing={refreshing}
          onRefresh={onRefresh}
          tintColor={colors.primaryText}
          colors={[colors.primary]}
          progressBackgroundColor={colors.surface}
        />
      }
      contentContainerStyle={styles.scrollContent}
    >
      <Text style={[styles.pageTitle, { color: colors.text }]}>配额与续期</Text>

      {/* Account Quota Overview Card */}
      <Card style={{ gap: 16 }}>
        <View style={styles.rowBetween}>
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
            <Icon name="gauge" size={18} color={colors.primaryText} />
            <Text style={{ fontSize: 15, fontWeight: '700', color: colors.text }}>
              专网配额概览
            </Text>
          </View>
          <StatusBadge label={statusMeta.label} tone={statusMeta.tone} dot />
        </View>

        <View style={{ gap: 9 }}>
          <View style={styles.rowBetween}>
            <Text style={{ fontSize: 12.5, color: colors.textMuted }}>
              周期流量消耗{hasLimit ? ` (${pct}%)` : ''}
            </Text>
            <Text style={[styles.tabularText, { color: colors.text }]}>
              {formatBytes(q.traffic_used_bytes)} /{' '}
              {hasLimit ? formatBytes(q.traffic_limit_bytes) : '不限流量'}
            </Text>
          </View>
          {hasLimit ? (
            <ProgressBar value={q.traffic_used_bytes} max={q.traffic_limit_bytes} />
          ) : null}
        </View>

        <View style={styles.rateBoxes}>
          <View
            collapsable={false}
            style={[
              styles.rateTile,
              {
                backgroundColor: colors.surfaceMuted,
                borderColor: colors.borderSubtle,
              },
            ]}
          >
            <View style={{ flexDirection: 'row', alignItems: 'center', gap: 5 }}>
              <Icon name="arrow-down" size={13} color={colors.success} />
              <Text style={{ fontSize: 11.5, color: colors.textMuted }}>下行上限</Text>
            </View>
            <Text style={[styles.rateVal, { color: colors.text }]}>
              {formatRateLimitKbps(q.rate_down_kbps)}
            </Text>
          </View>

          <View
            collapsable={false}
            style={[
              styles.rateTile,
              {
                backgroundColor: colors.surfaceMuted,
                borderColor: colors.borderSubtle,
              },
            ]}
          >
            <View style={{ flexDirection: 'row', alignItems: 'center', gap: 5 }}>
              <Icon name="arrow-up" size={13} color={colors.primaryText} />
              <Text style={{ fontSize: 11.5, color: colors.textMuted }}>上行上限</Text>
            </View>
            <Text style={[styles.rateVal, { color: colors.text }]}>
              {formatRateLimitKbps(q.rate_up_kbps)}
            </Text>
          </View>
        </View>

        <View style={[styles.expiryRow, { borderTopColor: colors.borderSubtle }]}>
          <Text style={{ fontSize: 12.5, color: colors.textMuted }}>授权有效期</Text>
          <Text style={{ fontSize: 13, fontWeight: '600', color: colors.text }}>
            {formatDateTime(q.expires_at)}
          </Text>
        </View>
      </Card>

      {/* Redeem Code Form Card */}
      <Card style={{ gap: 13 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
          <Icon name="sparkles" size={17} color={colors.primaryText} />
          <Text style={{ fontSize: 15, fontWeight: '700', color: colors.text }}>
            兑换码扩容 / 续期
          </Text>
        </View>

        <TextField
          label="兑换码"
          leadingIcon="key"
          placeholder="NXW-XXXX-XXXX-XXXX"
          autoCapitalize="characters"
          autoCorrect={false}
          value={code}
          onChangeText={setCode}
          rightActionLabel="粘贴"
          rightActionIcon="copy"
          onRightActionPress={() => void handlePasteCode()}
        />

        <TextField
          label="账号用户名"
          leadingIcon="users"
          placeholder="输入归属用户名"
          autoCapitalize="none"
          autoCorrect={false}
          value={username}
          onChangeText={setUsername}
        />

        <TextField
          label="登录密码"
          leadingIcon="lock"
          placeholder="输入账号密码"
          secureTextEntry
          value={password}
          onChangeText={setPassword}
        />

        {mfaRequired ? (
          <TextField
            label="两步验证码或恢复码"
            leadingIcon="shield"
            placeholder="输入 6 位动态验证码或恢复码"
            autoCapitalize="characters"
            autoCorrect={false}
            value={mfaCode}
            onChangeText={setMfaCode}
          />
        ) : null}

        <ActionButton
          label="立即核销"
          icon="check"
          loading={submitting}
          onPress={() => void handleRedeem()}
          style={{ marginTop: 2 }}
        />
      </Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  emptyWrap: {
    flex: 1,
    justifyContent: 'center',
    padding: 20,
  },
  scrollContent: {
    paddingHorizontal: 18,
    paddingTop: 14,
    paddingBottom: 26,
    gap: 14,
  },
  pageTitle: {
    fontSize: 17,
    fontWeight: '700',
  },
  rowBetween: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  tabularText: {
    fontSize: 13,
    fontWeight: '700',
    fontVariant: ['tabular-nums'],
  },
  rateBoxes: {
    flexDirection: 'row',
    gap: 10,
  },
  rateTile: {
    flex: 1,
    borderRadius: 14,
    borderWidth: 1,
    padding: 12,
    gap: 5,
    overflow: 'hidden',
  },
  rateVal: {
    fontSize: 15,
    fontWeight: '700',
    fontVariant: ['tabular-nums'],
  },
  expiryRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingTop: 12,
    borderTopWidth: 1,
  },
});
