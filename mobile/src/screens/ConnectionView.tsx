import React, { useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  Animated,
  Easing,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import {
  formatBytes,
  formatDriverBadge,
  formatDurationClock,
  formatThroughputBps,
  type EnrolledProfile,
} from '@nexuswan/shared';
import { Icon } from '../components/icons';
import {
  ActionButton,
  Card,
  EmptyCard,
  StatusBadge,
  StatusDot,
} from '../components/primitives';
import type { TunnelLiveMetrics } from '../lib/native-vpn';
import { useAppTheme } from '../theme/theme';

export function ConnectionView({
  profile,
  isConnected,
  toggling,
  refreshing,
  metrics,
  onToggleConnect,
  onRefresh,
  onCopyText,
  onOpenEnroll,
  onOpenQuotaTab,
  onOpenProfilesTab,
}: {
  profile: EnrolledProfile | null;
  isConnected: boolean;
  toggling: boolean;
  refreshing: boolean;
  metrics: TunnelLiveMetrics;
  onToggleConnect: () => void;
  onRefresh: () => void;
  onCopyText: (text: string, label: string) => void;
  onOpenEnroll: () => void;
  onOpenQuotaTab: () => void;
  onOpenProfilesTab: () => void;
}) {
  const { colors } = useAppTheme();
  const pulseAnim = useRef(new Animated.Value(0)).current;
  const [copiedIp, setCopiedIp] = useState(false);

  useEffect(() => {
    if (!isConnected) {
      pulseAnim.stopAnimation();
      pulseAnim.setValue(0);
      return;
    }
    const loop = Animated.loop(
      Animated.sequence([
        Animated.timing(pulseAnim, {
          toValue: 1,
          duration: 1900,
          easing: Easing.inOut(Easing.ease),
          useNativeDriver: true,
        }),
        Animated.timing(pulseAnim, {
          toValue: 0,
          duration: 1900,
          easing: Easing.inOut(Easing.ease),
          useNativeDriver: true,
        }),
      ]),
    );
    loop.start();
    return () => loop.stop();
  }, [isConnected, pulseAnim]);

  if (!profile) {
    return (
      <View style={styles.emptyContainer}>
        <EmptyCard
          icon="shield"
          title="尚未接入虚拟专网"
          description="使用控制端生成的接入链接、一次性接入码或账号登录即可一键组网"
          actionLabel="接入虚拟专网"
          onAction={onOpenEnroll}
        />
      </View>
    );
  }

  const assignedIp =
    (profile.config.interface.addresses[0] || '-').split('/')[0] || '-';
  const allowedIps = profile.config.gateway.allowed_ips ?? [];
  const routedSubnets = profile.config.routed_subnets ?? [];
  const isFullTunnel = allowedIps.includes('0.0.0.0/0');
  const customSubnetCount = isFullTunnel ? 0 : Math.max(0, allowedIps.length - 1);
  const quotaStatus = profile.quota_snapshot.status;
  const isSuspended = quotaStatus !== 'active';

  const routeModeBadge = isFullTunnel
    ? { label: '全流量出口', tone: 'accent' as const, dot: true }
    : customSubnetCount > 0
      ? { label: `子网路由 (${customSubnetCount})`, tone: 'success' as const, dot: true }
      : { label: '专网直连', tone: 'neutral' as const, dot: false };

  const accentHex = isSuspended
    ? colors.danger
    : isConnected
      ? colors.success
      : colors.primary;
  const accentSoft = isSuspended
    ? colors.dangerSoft
    : isConnected
      ? colors.successSoft
      : colors.primarySoft;
  const accentBorder = isSuspended
    ? colors.dangerBorder
    : isConnected
      ? colors.successBorder
      : colors.primaryBorder;

  const haloScale = pulseAnim.interpolate({
    inputRange: [0, 1],
    outputRange: [1, 1.075],
  });
  const haloOpacity = pulseAnim.interpolate({
    inputRange: [0, 1],
    outputRange: [0.5, 1],
  });

  const handlePressCopyIp = () => {
    onCopyText(assignedIp, '专网地址');
    setCopiedIp(true);
    setTimeout(() => setCopiedIp(false), 1600);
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
      {/* Active Network Switcher Strip */}
      <Pressable
        collapsable={false}
        onPress={onOpenProfilesTab}
        style={({ pressed }) => [
          styles.networkStrip,
          {
            backgroundColor: colors.surface,
            borderColor: colors.border,
            opacity: pressed ? 0.85 : 1,
          },
        ]}
      >
        <StatusDot
          state={isSuspended ? 'warning' : isConnected ? 'online' : 'offline'}
        />
        <View style={{ flex: 1, gap: 2 }}>
          <View style={styles.networkTitleRow}>
            <Text
              numberOfLines={1}
              style={[styles.networkTitle, { color: colors.text }]}
            >
              {profile.config.network_name}
            </Text>
            <StatusBadge
              label={formatDriverBadge(profile.config.driver_type)}
              tone={profile.config.driver_type === 'headscale' ? 'accent' : 'neutral'}
            />
            <StatusBadge
              label={`v${profile.config.config_version}`}
              tone={isConnected ? 'success' : 'neutral'}
            />
          </View>
          <Text
            numberOfLines={1}
            style={{ fontSize: 11.5, color: colors.textMuted }}
          >
            {profile.device_name} · {profile.server_url.replace(/^https?:\/\//, '')}
          </Text>
        </View>
        <View style={styles.switchHint}>
          <Text style={{ fontSize: 12, fontWeight: '600', color: colors.textSecondary }}>
            切换
          </Text>
          <Icon name="chevron-right" size={15} color={colors.textMuted} />
        </View>
      </Pressable>

      {/* Suspended Quota Alert Banner */}
      {isSuspended ? (
        <Card
          style={{
            borderColor: colors.dangerBorder,
            backgroundColor: colors.dangerSoft,
            padding: 15,
          }}
        >
          <View style={styles.suspendedRow}>
            <Icon name="alert-circle" size={20} color={colors.danger} />
            <View style={{ flex: 1, gap: 2 }}>
              <Text style={{ fontSize: 13.5, fontWeight: '700', color: colors.danger }}>
                {quotaStatus === 'suspended_quota'
                  ? '周期流量配额已耗尽'
                  : quotaStatus === 'suspended_expired'
                    ? '账号授权已到期'
                    : '当前设备已被停用'}
              </Text>
              <Text style={{ fontSize: 12, color: colors.textSecondary }}>
                核销兑换码续期后将自动恢复连接
              </Text>
            </View>
            {quotaStatus !== 'disabled' ? (
              <ActionButton
                label="去续期"
                size="sm"
                variant="danger"
                onPress={onOpenQuotaTab}
              />
            ) : null}
          </View>
        </Card>
      ) : null}

      {/* Hero Tunnel Control Card */}
      <Card style={styles.heroCard}>
        <View style={styles.powerStage}>
          <Animated.View
            pointerEvents="none"
            collapsable={false}
            style={[
              styles.powerAura,
              {
                backgroundColor: accentSoft,
                borderColor: accentBorder,
                transform: [{ scale: haloScale }],
                opacity: haloOpacity,
              },
            ]}
          />
          <Pressable
            collapsable={false}
            onPress={onToggleConnect}
            disabled={toggling || quotaStatus === 'disabled'}
            style={({ pressed }) => [
              styles.powerRingOuter,
              {
                backgroundColor: colors.surface,
                borderColor: accentHex,
                transform: [{ scale: pressed ? 0.96 : 1 }],
              },
            ]}
          >
            {toggling ? (
              <ActivityIndicator size="large" color={accentHex} />
            ) : (
              <View style={styles.powerCenterContent}>
                <View
                  collapsable={false}
                  style={[
                    styles.powerIconBadge,
                    { backgroundColor: accentSoft },
                  ]}
                >
                  <Icon
                    name={isConnected ? 'shield-check' : 'power'}
                    size={25}
                    color={accentHex}
                    strokeWidth={2.2}
                  />
                </View>
                <Text style={[styles.powerActionLabel, { color: colors.text }]}>
                  {isConnected ? '已连接' : '点击连接'}
                </Text>
                <Text style={{ fontSize: 11.5, color: colors.textMuted }}>
                  {isConnected ? '轻触断开隧道' : '启动加密专网'}
                </Text>
              </View>
            )}
          </Pressable>
        </View>

        {/* Virtual IP Copy Pill */}
        <Pressable
          collapsable={false}
          onPress={handlePressCopyIp}
          style={({ pressed }) => [
            styles.ipBadge,
            {
              backgroundColor: colors.surfaceMuted,
              borderColor: colors.border,
              opacity: pressed ? 0.78 : 1,
            },
          ]}
        >
          <Text style={{ fontSize: 12, color: colors.textMuted }}>专网地址</Text>
          <Text style={[styles.ipValue, { color: colors.text }]}>{assignedIp}</Text>
          <View
            collapsable={false}
            style={[
              styles.copyChip,
              {
                backgroundColor: copiedIp
                  ? colors.successSoft
                  : colors.primarySoft,
              },
            ]}
          >
            <Icon
              name={copiedIp ? 'check' : 'copy'}
              size={12}
              color={copiedIp ? colors.success : colors.primaryText}
              strokeWidth={2.3}
            />
            <Text
              style={{
                fontSize: 11,
                color: copiedIp ? colors.success : colors.primaryText,
                fontWeight: '600',
              }}
            >
              {copiedIp ? '已复制' : '复制'}
            </Text>
          </View>
        </Pressable>

        {/* Inset 3-Column Session Metrics */}
        <View
          collapsable={false}
          style={[
            styles.metricsBox,
            {
              backgroundColor: colors.surfaceMuted,
              borderColor: colors.borderSubtle,
            },
          ]}
        >
          <View style={styles.heroStatCell}>
            <Text style={{ fontSize: 11, color: colors.textMuted }}>在线时长</Text>
            <Text style={[styles.heroStatVal, { color: colors.text }]}>
              {isConnected ? formatDurationClock(metrics.uptime_sec) : '00:00:00'}
            </Text>
          </View>
          <View style={[styles.statDivider, { backgroundColor: colors.border }]} />
          <View style={styles.heroStatCell}>
            <Text style={{ fontSize: 11, color: colors.textMuted }}>握手延迟</Text>
            <Text style={[styles.heroStatVal, { color: colors.text }]}>
              {isConnected && metrics.handshake_rtt_ms != null
                ? `${metrics.handshake_rtt_ms} ms`
                : '-'}
            </Text>
          </View>
          <View style={[styles.statDivider, { backgroundColor: colors.border }]} />
          <View style={styles.heroStatCell}>
            <Text style={{ fontSize: 11, color: colors.textMuted }}>最近握手</Text>
            <Text style={[styles.heroStatVal, { color: colors.text }]}>
              {!isConnected
                ? '未连接'
                : metrics.last_handshake_ago_sec != null
                  ? `${metrics.last_handshake_ago_sec}s 前`
                  : '握手中'}
            </Text>
          </View>
        </View>
      </Card>

      {/* Live Throughput Grid */}
      <View style={styles.rateGrid}>
        <Card style={{ flex: 1, gap: 10, padding: 16 }}>
          <View style={styles.rateHeaderRow}>
            <View
              collapsable={false}
              style={[
                styles.rateIconBox,
                { backgroundColor: colors.successSoft },
              ]}
            >
              <Icon name="arrow-down" size={15} color={colors.success} strokeWidth={2.4} />
            </View>
            <Text style={{ fontSize: 12.5, fontWeight: '600', color: colors.textSecondary }}>
              实时下行
            </Text>
          </View>
          <Text style={[styles.rateNumber, { color: colors.text }]}>
            {isConnected ? formatThroughputBps(metrics.rx_bps) : '0 B/s'}
          </Text>
          <Text style={{ fontSize: 11.5, color: colors.textMuted }}>
            累计 {formatBytes(isConnected ? metrics.rx_bytes : 0)}
          </Text>
        </Card>

        <Card style={{ flex: 1, gap: 10, padding: 16 }}>
          <View style={styles.rateHeaderRow}>
            <View
              collapsable={false}
              style={[
                styles.rateIconBox,
                { backgroundColor: colors.primarySoft },
              ]}
            >
              <Icon name="arrow-up" size={15} color={colors.primaryText} strokeWidth={2.4} />
            </View>
            <Text style={{ fontSize: 12.5, fontWeight: '600', color: colors.textSecondary }}>
              实时上行
            </Text>
          </View>
          <Text style={[styles.rateNumber, { color: colors.text }]}>
            {isConnected ? formatThroughputBps(metrics.tx_bps) : '0 B/s'}
          </Text>
          <Text style={{ fontSize: 11.5, color: colors.textMuted }}>
            累计 {formatBytes(isConnected ? metrics.tx_bytes : 0)}
          </Text>
        </Card>
      </View>

      {/* Routing & Gateway Details Card */}
      <Card style={{ gap: 14 }}>
        <View style={styles.cardHeaderRow}>
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
            <Icon name="route" size={17} color={colors.primaryText} />
            <Text style={[styles.sectionTitle, { color: colors.text }]}>
              路由与网关参数
            </Text>
          </View>
          <StatusBadge
            label={routeModeBadge.label}
            tone={routeModeBadge.tone}
            dot={routeModeBadge.dot}
          />
        </View>

        <View style={{ gap: 8 }}>
          <Text style={{ fontSize: 12, color: colors.textMuted }}>
            {customSubnetCount > 0 ? '专网网段与已启用子网路由' : '生效专网网段'}
          </Text>
          <View style={styles.cidrWrap}>
            {allowedIps.map((cidr, idx) => {
              const isExtraRoute = !isFullTunnel && idx > 0;
              return (
                <View
                  key={cidr}
                  collapsable={false}
                  style={[
                    styles.cidrChip,
                    {
                      backgroundColor: isExtraRoute
                        ? colors.primarySoft
                        : colors.surfaceMuted,
                      borderColor: isExtraRoute
                        ? colors.primaryBorder
                        : colors.border,
                    },
                  ]}
                >
                  <Text
                    style={[
                      styles.cidrText,
                      {
                        color: isExtraRoute ? colors.primaryText : colors.text,
                      },
                    ]}
                  >
                    {cidr}
                  </Text>
                </View>
              );
            })}
          </View>
        </View>

        {routedSubnets.length > 0 ? (
          <View style={{ gap: 6 }}>
            <Text style={{ fontSize: 12, color: colors.textMuted }}>本机代理子网</Text>
            <View style={styles.cidrWrap}>
              {routedSubnets.map((cidr) => (
                <StatusBadge key={cidr} label={cidr} tone="accent" />
              ))}
            </View>
          </View>
        ) : null}

        <View style={[styles.kvRow, { borderTopColor: colors.borderSubtle }]}>
          <View style={styles.kvLabelGroup}>
            <Icon name="globe" size={14} color={colors.textMuted} />
            <Text style={{ fontSize: 12.5, color: colors.textMuted }}>
              {profile.config.driver_type === 'headscale' ? 'DERP 中继 / P2P' : '网关入口'}
            </Text>
          </View>
          <Text style={[styles.kvMono, { color: colors.text }]}>
            {profile.config.driver_type === 'headscale'
              ? `${profile.config.derp_relay?.endpoint || profile.config.gateway.endpoint}${
                  isConnected
                    ? ` · P2P ${metrics.p2p_direct_peers ?? 0} 台`
                    : ''
                }`
              : profile.config.gateway.endpoint}
          </Text>
        </View>

        <View style={[styles.kvRow, { borderTopColor: colors.borderSubtle }]}>
          <View style={styles.kvLabelGroup}>
            <Icon name="server" size={14} color={colors.textMuted} />
            <Text style={{ fontSize: 12.5, color: colors.textMuted }}>DNS / MTU</Text>
          </View>
          <Text style={[styles.kvMono, { color: colors.text }]}>
            {(profile.config.interface.dns ?? []).join(', ') || '系统默认'} · MTU{' '}
            {profile.config.interface.mtu || 1420}
          </Text>
        </View>
      </Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  emptyContainer: {
    flex: 1,
    justifyContent: 'center',
    padding: 20,
  },
  scrollContent: {
    paddingHorizontal: 18,
    paddingTop: 12,
    paddingBottom: 22,
    gap: 12,
  },
  networkStrip: {
    flexDirection: 'row',
    alignItems: 'center',
    borderRadius: 18,
    borderWidth: 1,
    paddingHorizontal: 14,
    paddingVertical: 11,
    gap: 10,
    overflow: 'hidden',
  },
  networkTitleRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  networkTitle: {
    fontSize: 15.5,
    fontWeight: '700',
    flexShrink: 1,
  },
  switchHint: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 3,
  },
  suspendedRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  heroCard: {
    alignItems: 'center',
    paddingTop: 18,
    paddingBottom: 15,
    gap: 15,
  },
  powerStage: {
    width: 152,
    height: 152,
    alignItems: 'center',
    justifyContent: 'center',
  },
  powerAura: {
    position: 'absolute',
    width: 148,
    height: 148,
    borderRadius: 74,
    borderWidth: 1.5,
    overflow: 'hidden',
  },
  powerRingOuter: {
    width: 128,
    height: 128,
    borderRadius: 64,
    borderWidth: 2.5,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  powerCenterContent: {
    alignItems: 'center',
    gap: 4,
  },
  powerIconBadge: {
    width: 44,
    height: 44,
    borderRadius: 22,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 2,
  },
  powerActionLabel: {
    fontSize: 16.5,
    fontWeight: '700',
  },
  ipBadge: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    paddingLeft: 14,
    paddingRight: 7,
    paddingVertical: 6,
    borderRadius: 20,
    borderWidth: 1,
    overflow: 'hidden',
  },
  ipValue: {
    fontSize: 14,
    fontWeight: '700',
    fontVariant: ['tabular-nums'],
  },
  copyChip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 4,
    paddingHorizontal: 9,
    paddingVertical: 4,
    borderRadius: 12,
    overflow: 'hidden',
  },
  metricsBox: {
    flexDirection: 'row',
    alignItems: 'center',
    width: '100%',
    borderRadius: 15,
    borderWidth: 1,
    paddingVertical: 11,
    overflow: 'hidden',
  },
  heroStatCell: {
    flex: 1,
    alignItems: 'center',
    gap: 4,
  },
  heroStatVal: {
    fontSize: 13,
    fontWeight: '700',
    fontVariant: ['tabular-nums'],
  },
  statDivider: {
    width: 1,
    height: 24,
  },
  rateGrid: {
    flexDirection: 'row',
    gap: 12,
  },
  rateHeaderRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  rateIconBox: {
    width: 28,
    height: 28,
    borderRadius: 9,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  rateNumber: {
    fontSize: 19,
    fontWeight: '700',
    fontVariant: ['tabular-nums'],
  },
  cardHeaderRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  sectionTitle: {
    fontSize: 14.5,
    fontWeight: '700',
  },
  cidrWrap: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 7,
  },
  cidrChip: {
    paddingHorizontal: 11,
    paddingVertical: 5,
    borderRadius: 9,
    borderWidth: 1,
    overflow: 'hidden',
  },
  cidrText: {
    fontSize: 12.5,
    fontWeight: '600',
    fontVariant: ['tabular-nums'],
  },
  kvRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingTop: 11,
    borderTopWidth: 1,
    gap: 12,
  },
  kvLabelGroup: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  kvMono: {
    fontSize: 12.5,
    fontWeight: '600',
    fontVariant: ['tabular-nums'],
    flexShrink: 1,
    textAlign: 'right',
  },
});
