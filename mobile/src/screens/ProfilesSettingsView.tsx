import React, { useState } from 'react';
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { formatDriverBadge, type EnrolledProfile } from '@nexuswan/shared';
import { Icon } from '../components/icons';
import {
  ActionButton,
  Card,
  EmptyCard,
  SegmentedControl,
  StatusBadge,
} from '../components/primitives';
import type { ThemeMode } from '../lib/mobile-store';
import type { MobileHostInfo } from '../lib/native-vpn';
import { useAppTheme } from '../theme/theme';

export function ProfilesSettingsView({
  profiles,
  activeProfileId,
  connectedProfileId,
  hostInfo,
  onSelectProfile,
  onDeleteProfile,
  onOpenEnroll,
  onCopyText,
}: {
  profiles: EnrolledProfile[];
  activeProfileId: string | null;
  connectedProfileId: string | null;
  hostInfo: MobileHostInfo;
  onSelectProfile: (profileId: string) => void;
  onDeleteProfile: (profileId: string) => void;
  onOpenEnroll: () => void;
  onCopyText: (text: string, label: string) => void;
}) {
  const { colors, mode, setMode } = useAppTheme();
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const confirmDelete = (p: EnrolledProfile) => {
    Alert.alert(
      '移除专网配置',
      `确定移除「${p.config.network_name}」并销毁本地加密密钥吗？`,
      [
        { text: '取消', style: 'cancel' },
        {
          text: '确认移除',
          style: 'destructive',
          onPress: () => onDeleteProfile(p.profile_id),
        },
      ],
    );
  };

  const handleCopyPubkey = (p: EnrolledProfile) => {
    onCopyText(p.public_key, '本机公钥');
    setCopiedId(p.profile_id);
    setTimeout(() => {
      setCopiedId((prev) => (prev === p.profile_id ? null : prev));
    }, 1500);
  };

  return (
    <ScrollView
      overScrollMode="never"
      showsVerticalScrollIndicator={false}
      contentContainerStyle={styles.scrollContent}
    >
      <View style={styles.headerRow}>
        <Text style={[styles.pageTitle, { color: colors.text }]}>专网与设置</Text>
        <ActionButton
          label="新增专网"
          icon="plus"
          size="sm"
          onPress={onOpenEnroll}
        />
      </View>

      {/* Saved Profiles List */}
      {profiles.length === 0 ? (
        <EmptyCard
          icon="globe"
          title="暂无已保存的专网配置"
          actionLabel="接入专网"
          onAction={onOpenEnroll}
        />
      ) : (
        <View style={{ gap: 12 }}>
          {profiles.map((p) => {
            const isActive = p.profile_id === activeProfileId;
            const isRunning = p.profile_id === connectedProfileId;
            const ip = (p.config.interface.addresses[0] || '-').split('/')[0];
            const isKeyCopied = copiedId === p.profile_id;

            return (
              <Card
                key={p.profile_id}
                style={[
                  { gap: 12 },
                  isRunning
                    ? { borderColor: colors.successBorder }
                    : isActive
                      ? { borderColor: colors.primaryBorder }
                      : null,
                ]}
              >
                <Pressable
                  onPress={() => onSelectProfile(p.profile_id)}
                  style={({ pressed }) => ({
                    gap: 12,
                    opacity: pressed ? 0.86 : 1,
                  })}
                >
                  <View style={styles.rowBetween}>
                    <View style={styles.profileTitleGroup}>
                      <View
                        collapsable={false}
                        style={[
                          styles.profileIconTile,
                          {
                            backgroundColor: isRunning
                              ? colors.successSoft
                              : colors.primarySoft,
                          },
                        ]}
                      >
                        <Icon
                          name={isRunning ? 'shield-check' : 'shield'}
                          size={18}
                          color={isRunning ? colors.success : colors.primaryText}
                        />
                      </View>
                      <View style={{ flex: 1, gap: 2 }}>
                        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 7 }}>
                          <Text
                            numberOfLines={1}
                            style={{
                              fontSize: 15.5,
                              fontWeight: '700',
                              color: colors.text,
                              flexShrink: 1,
                            }}
                          >
                            {p.config.network_name}
                          </Text>
                          <StatusBadge
                            label={formatDriverBadge(p.config.driver_type)}
                            tone={p.config.driver_type === 'headscale' ? 'accent' : 'neutral'}
                          />
                          <Text style={{ fontSize: 11.5, color: colors.textMuted, fontWeight: '600' }}>
                            v{p.config.config_version}
                          </Text>
                        </View>
                        <Text
                          numberOfLines={1}
                          style={{ fontSize: 12, color: colors.textMuted }}
                        >
                          设备名: {p.device_name}
                        </Text>
                      </View>
                    </View>
                    <StatusBadge
                      label={isRunning ? '已连接' : isActive ? '当前选中' : '点击切换'}
                      tone={isRunning ? 'success' : isActive ? 'accent' : 'neutral'}
                      dot={isRunning}
                    />
                  </View>

                  {/* Structured Inset Detail Box */}
                  <View
                    collapsable={false}
                    style={[
                      styles.metaBox,
                      {
                        backgroundColor: colors.surfaceMuted,
                        borderColor: colors.borderSubtle,
                      },
                    ]}
                  >
                    <View style={styles.metaRow}>
                      <Text style={{ fontSize: 12, color: colors.textMuted }}>专网地址</Text>
                      <Text style={[styles.metaVal, { color: colors.text }]}>{ip}</Text>
                    </View>
                    <View style={styles.metaRow}>
                      <Text style={{ fontSize: 12, color: colors.textMuted }}>控制端</Text>
                      <Text
                        numberOfLines={1}
                        style={[styles.metaVal, { color: colors.textSecondary, flex: 1, textAlign: 'right' }]}
                      >
                        {p.server_url}
                      </Text>
                    </View>
                  </View>
                </Pressable>

                <View style={styles.profileFooter}>
                  <Pressable
                    collapsable={false}
                    onPress={() => handleCopyPubkey(p)}
                    style={({ pressed }) => [
                      styles.footerPillBtn,
                      {
                        backgroundColor: isKeyCopied
                          ? colors.successSoft
                          : colors.primarySoft,
                        opacity: pressed ? 0.78 : 1,
                      },
                    ]}
                  >
                    <Icon
                      name={isKeyCopied ? 'check' : 'copy'}
                      size={13}
                      color={isKeyCopied ? colors.success : colors.primaryText}
                    />
                    <Text
                      style={{
                        fontSize: 12,
                        color: isKeyCopied ? colors.success : colors.primaryText,
                        fontWeight: '600',
                      }}
                    >
                      {isKeyCopied ? '公钥已复制' : '复制公钥'}
                    </Text>
                  </Pressable>

                  <Pressable
                    collapsable={false}
                    onPress={() => confirmDelete(p)}
                    style={({ pressed }) => [
                      styles.footerPillBtn,
                      {
                        backgroundColor: colors.dangerSoft,
                        opacity: pressed ? 0.78 : 1,
                      },
                    ]}
                  >
                    <Icon name="trash" size={13} color={colors.danger} />
                    <Text style={{ fontSize: 12, color: colors.danger, fontWeight: '600' }}>
                      移除配置
                    </Text>
                  </Pressable>
                </View>
              </Card>
            );
          })}
        </View>
      )}

      {/* Theme Appearance Card */}
      <Card style={{ gap: 13 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
          <Icon name="palette" size={17} color={colors.primaryText} />
          <Text style={{ fontSize: 15, fontWeight: '700', color: colors.text }}>
            外观主题
          </Text>
        </View>
        <SegmentedControl<ThemeMode>
          options={[
            { key: 'system', label: '系统', icon: 'monitor' },
            { key: 'light', label: '浅色', icon: 'sun' },
            { key: 'dark', label: '深色', icon: 'moon' },
          ]}
          value={mode}
          onChange={setMode}
        />
      </Card>

      {/* Device & App Version Summary */}
      <Card style={{ gap: 11 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
          <Icon name="smartphone" size={17} color={colors.primaryText} />
          <Text style={{ fontSize: 15, fontWeight: '700', color: colors.text }}>
            设备信息
          </Text>
        </View>
        <View style={[styles.infoRow, { borderTopColor: colors.borderSubtle }]}>
          <Text style={{ fontSize: 12.5, color: colors.textMuted }}>本机名称</Text>
          <Text style={{ fontSize: 13, fontWeight: '600', color: colors.text }}>
            {hostInfo.device_name}
          </Text>
        </View>
        <View style={[styles.infoRow, { borderTopColor: colors.borderSubtle }]}>
          <Text style={{ fontSize: 12.5, color: colors.textMuted }}>客户端版本</Text>
          <Text style={{ fontSize: 13, fontWeight: '600', color: colors.text }}>
            Android · v{hostInfo.app_version}
          </Text>
        </View>
      </Card>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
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
  pageTitle: {
    fontSize: 17,
    fontWeight: '700',
  },
  rowBetween: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 10,
  },
  profileTitleGroup: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 11,
    flex: 1,
  },
  profileIconTile: {
    width: 40,
    height: 40,
    borderRadius: 12,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  metaBox: {
    borderRadius: 13,
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 10,
    gap: 7,
    overflow: 'hidden',
  },
  metaRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
  },
  metaVal: {
    fontSize: 12.5,
    fontWeight: '600',
    fontVariant: ['tabular-nums'],
  },
  profileFooter: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 10,
  },
  footerPillBtn: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 10,
    overflow: 'hidden',
  },
  infoRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingTop: 10,
    borderTopWidth: 1,
  },
});
