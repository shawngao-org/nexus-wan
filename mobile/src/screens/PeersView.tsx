import React, { useMemo, useState } from 'react';
import {
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import type { EnrolledProfile } from '@nexuswan/shared';
import { Icon, type IconName } from '../components/icons';
import {
  ActionButton,
  Card,
  EmptyCard,
  StatusBadge,
  StatusDot,
  TextField,
} from '../components/primitives';
import { vpnBridge, type PeerPingResult } from '../lib/native-vpn';
import { useAppTheme } from '../theme/theme';

function iconForDeviceOs(os?: string): IconName {
  const clean = (os || '').toLowerCase();
  if (clean.includes('android') || clean.includes('ios')) return 'smartphone';
  if (clean.includes('mac') || clean.includes('win')) return 'laptop';
  return 'server';
}

export function PeersView({
  profile,
  isConnected,
  refreshing,
  onRefresh,
  onCopyText,
}: {
  profile: EnrolledProfile | null;
  isConnected: boolean;
  refreshing: boolean;
  onRefresh: () => void;
  onCopyText: (text: string, label: string) => void;
}) {
  const { colors } = useAppTheme();
  const [keyword, setKeyword] = useState('');
  const [pingMap, setPingMap] = useState<Record<string, PeerPingResult | 'loading'>>({});
  const [sweeping, setSweeping] = useState(false);

  const peers = profile?.lan_peers ?? [];

  const filteredPeers = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    if (!kw) return peers;
    return peers.filter(
      (p) =>
        p.name.toLowerCase().includes(kw) ||
        p.assigned_ip_v4.toLowerCase().includes(kw) ||
        p.device_os.toLowerCase().includes(kw),
    );
  }, [keyword, peers]);

  if (!profile) {
    return (
      <View style={styles.emptyWrap}>
        <EmptyCard
          icon="users"
          title="尚未接入专网"
          description="接入虚拟专网后可查看同网在线节点并探测延迟"
        />
      </View>
    );
  }

  const handlePingSingle = async (ip: string) => {
    setPingMap((prev) => ({ ...prev, [ip]: 'loading' }));
    const res = await vpnBridge.pingLanPeer(ip);
    setPingMap((prev) => ({ ...prev, [ip]: res }));
  };

  const handlePingAll = async () => {
    const targets = filteredPeers.filter((p) => p.peer_id !== profile.peer_id);
    if (targets.length === 0) return;
    setSweeping(true);
    const loadingInit: Record<string, 'loading'> = {};
    for (const p of targets) {
      loadingInit[p.assigned_ip_v4] = 'loading';
    }
    setPingMap((prev) => ({ ...prev, ...loadingInit }));

    await Promise.all(
      targets.map(async (p) => {
        const res = await vpnBridge.pingLanPeer(p.assigned_ip_v4);
        setPingMap((prev) => ({ ...prev, [p.assigned_ip_v4]: res }));
      }),
    );
    setSweeping(false);
  };

  const onlineCount = peers.filter((p) =>
    p.peer_id === profile.peer_id ? isConnected : p.online,
  ).length;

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
      <View style={styles.headerRow}>
        <View style={{ gap: 2 }}>
          <Text style={[styles.title, { color: colors.text }]}>同网节点目录</Text>
          <Text style={{ fontSize: 12, color: colors.textMuted }}>
            在线 {onlineCount} / 总计 {peers.length} 台设备
          </Text>
        </View>
        <ActionButton
          label="全部测速"
          icon="activity"
          size="sm"
          variant="secondary"
          loading={sweeping}
          disabled={!isConnected || peers.length === 0}
          onPress={() => void handlePingAll()}
        />
      </View>

      <TextField
        leadingIcon="search"
        placeholder="搜索设备名称、系统或专网 IP..."
        value={keyword}
        onChangeText={setKeyword}
      />

      {filteredPeers.length === 0 ? (
        <EmptyCard
          icon="users"
          title="暂无匹配的同网设备"
          description={
            peers.length === 0
              ? '当前专网暂无其他在线设备或开启了终端隔离模式'
              : '请尝试其他搜索关键词'
          }
        />
      ) : (
        <View style={{ gap: 10 }}>
          {filteredPeers.map((peer) => {
            const isSelf = peer.peer_id === profile.peer_id;
            const isPeerOnline = isSelf ? isConnected : peer.online;
            const probe = pingMap[peer.assigned_ip_v4];
            const osIcon = iconForDeviceOs(peer.device_os);

            return (
              <Card key={peer.peer_id} style={styles.peerCard}>
                <View
                  collapsable={false}
                  style={[
                    styles.osIconBox,
                    {
                      backgroundColor: isPeerOnline
                        ? colors.primarySoft
                        : colors.surfaceMuted,
                      borderColor: isPeerOnline
                        ? colors.primaryBorder
                        : colors.border,
                    },
                  ]}
                >
                  <Icon
                    name={osIcon}
                    size={18}
                    color={isPeerOnline ? colors.primaryText : colors.textMuted}
                  />
                </View>

                <View style={{ flex: 1, gap: 5 }}>
                  <View style={styles.peerNameRow}>
                    <Text
                      numberOfLines={1}
                      style={[styles.peerName, { color: colors.text }]}
                    >
                      {peer.name}
                    </Text>
                    {isSelf ? <StatusBadge label="本机" tone="accent" /> : null}
                    <StatusDot state={isPeerOnline ? 'online' : 'offline'} />
                  </View>

                  <Pressable
                    onPress={() => onCopyText(peer.assigned_ip_v4, `${peer.name} IP`)}
                    style={styles.peerMetaRow}
                  >
                    <Text style={[styles.peerIp, { color: colors.textSecondary }]}>
                      {peer.assigned_ip_v4}
                    </Text>
                    <Icon name="copy" size={12} color={colors.textMuted} />
                    <Text style={{ fontSize: 11, color: colors.textMuted }}>
                      {(peer.device_os || 'unknown').toUpperCase()}
                    </Text>
                  </Pressable>
                </View>

                <View style={{ alignItems: 'flex-end', gap: 7 }}>
                  {probe === 'loading' ? (
                    <StatusBadge label="探测中" tone="neutral" />
                  ) : probe ? (
                    <StatusBadge
                      label={
                        probe.reachable && probe.latency_ms != null
                          ? `${probe.latency_ms} ms`
                          : '不可达'
                      }
                      tone={
                        !probe.reachable
                          ? 'danger'
                          : (probe.latency_ms ?? 999) < 50
                            ? 'success'
                            : 'warning'
                      }
                      dot
                    />
                  ) : null}

                  {!isSelf ? (
                    <ActionButton
                      label="测速"
                      size="sm"
                      variant="secondary"
                      disabled={!isConnected}
                      onPress={() => void handlePingSingle(peer.assigned_ip_v4)}
                    />
                  ) : null}
                </View>
              </Card>
            );
          })}
        </View>
      )}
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
  headerRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  title: {
    fontSize: 17,
    fontWeight: '700',
  },
  peerCard: {
    flexDirection: 'row',
    alignItems: 'center',
    padding: 14,
    gap: 12,
  },
  osIconBox: {
    width: 40,
    height: 40,
    borderRadius: 12,
    borderWidth: 1,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  peerNameRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  peerName: {
    fontSize: 14.5,
    fontWeight: '700',
    flexShrink: 1,
  },
  peerMetaRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  peerIp: {
    fontSize: 13,
    fontWeight: '600',
    fontVariant: ['tabular-nums'],
  },
});
