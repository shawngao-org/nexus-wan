import React, { createContext, useCallback, useContext, useRef, useState } from 'react';
import {
  ActivityIndicator,
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  type StyleProp,
  type TextInputProps,
  type ViewStyle,
} from 'react-native';
import { Icon, type IconName } from './icons';
import { useAppTheme } from '../theme/theme';

// --- Elevated Surface Card ---

export function Card({
  children,
  style,
}: {
  children: React.ReactNode;
  style?: StyleProp<ViewStyle>;
}) {
  const { colors } = useAppTheme();
  return (
    <View
      collapsable={false}
      style={[
        styles.card,
        {
          backgroundColor: colors.surface,
          borderColor: colors.border,
        },
        style,
      ]}
    >
      {children}
    </View>
  );
}

// --- Action Button & Icon Button ---

export function ActionButton({
  label,
  icon,
  onPress,
  variant = 'primary',
  size = 'md',
  loading = false,
  disabled = false,
  style,
}: {
  label: string;
  icon?: IconName;
  onPress: () => void;
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
  loading?: boolean;
  disabled?: boolean;
  style?: StyleProp<ViewStyle>;
}) {
  const { colors } = useAppTheme();
  const isDisabled = disabled || loading;

  const bgColor =
    variant === 'primary'
      ? colors.primary
      : variant === 'danger'
        ? colors.danger
        : variant === 'secondary'
          ? colors.surfaceMuted
          : 'transparent';

  const borderColor =
    variant === 'secondary' ? colors.border : 'transparent';

  const textColor =
    variant === 'primary' || variant === 'danger'
      ? '#FFFFFF'
      : variant === 'secondary'
        ? colors.text
        : colors.textSecondary;

  const height = size === 'sm' ? 36 : size === 'lg' ? 50 : 44;
  const fontSize = size === 'sm' ? 12.5 : 14;
  const iconSize = size === 'sm' ? 14 : 16;
  const paddingHorizontal = size === 'sm' ? 13 : size === 'lg' ? 22 : 16;

  return (
    <Pressable
      collapsable={false}
      onPress={onPress}
      disabled={isDisabled}
      style={({ pressed }) => [
        styles.buttonBase,
        {
          height,
          paddingHorizontal,
          backgroundColor: bgColor,
          borderColor,
          borderWidth: variant === 'secondary' ? 1 : 0,
          opacity: isDisabled ? 0.5 : pressed ? 0.82 : 1,
        },
        style,
      ]}
    >
      {loading ? (
        <ActivityIndicator size="small" color={textColor} />
      ) : icon ? (
        <Icon name={icon} size={iconSize} color={textColor} strokeWidth={2.2} />
      ) : null}
      <Text style={[styles.buttonText, { color: textColor, fontSize }]}>
        {label}
      </Text>
    </Pressable>
  );
}

export function IconButton({
  icon,
  onPress,
  loading = false,
  disabled = false,
  active = false,
  size = 38,
}: {
  icon: IconName;
  onPress: () => void;
  loading?: boolean;
  disabled?: boolean;
  active?: boolean;
  size?: number;
}) {
  const { colors } = useAppTheme();
  const isDisabled = disabled || loading;
  return (
    <Pressable
      collapsable={false}
      onPress={onPress}
      disabled={isDisabled}
      hitSlop={6}
      style={({ pressed }) => [
        styles.iconBtn,
        {
          width: size,
          height: size,
          backgroundColor: active ? colors.primarySoft : colors.surfaceMuted,
          borderColor: active ? colors.primaryBorder : colors.border,
          opacity: isDisabled ? 0.45 : pressed ? 0.75 : 1,
        },
      ]}
    >
      {loading ? (
        <ActivityIndicator size="small" color={colors.primaryText} />
      ) : (
        <Icon
          name={icon}
          size={17}
          color={active ? colors.primaryText : colors.textSecondary}
          strokeWidth={2.1}
        />
      )}
    </Pressable>
  );
}

// --- Status Badge & Dot ---

export type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'accent';

export function StatusBadge({
  label,
  tone = 'neutral',
  dot = false,
}: {
  label: string;
  tone?: BadgeTone;
  dot?: boolean;
}) {
  const { colors } = useAppTheme();
  const palette =
    tone === 'success'
      ? { bg: colors.successSoft, border: colors.successBorder, fg: colors.success }
      : tone === 'warning'
        ? { bg: colors.warningSoft, border: colors.warningBorder, fg: colors.warning }
        : tone === 'danger'
          ? { bg: colors.dangerSoft, border: colors.dangerBorder, fg: colors.danger }
          : tone === 'accent'
            ? { bg: colors.primarySoft, border: colors.primaryBorder, fg: colors.primaryText }
            : { bg: colors.surfaceMuted, border: colors.border, fg: colors.textSecondary };

  return (
    <View
      collapsable={false}
      style={[
        styles.badge,
        { backgroundColor: palette.bg, borderColor: palette.border },
      ]}
    >
      {dot ? (
        <View
          style={{
            width: 6,
            height: 6,
            borderRadius: 3,
            backgroundColor: palette.fg,
          }}
        />
      ) : null}
      <Text style={[styles.badgeText, { color: palette.fg }]}>{label}</Text>
    </View>
  );
}

export function StatusDot({ state }: { state: 'online' | 'warning' | 'offline' }) {
  const { colors } = useAppTheme();
  const dotColor =
    state === 'online'
      ? colors.success
      : state === 'warning'
        ? colors.warning
        : colors.textMuted;
  const haloColor =
    state === 'online'
      ? colors.successSoft
      : state === 'warning'
        ? colors.warningSoft
        : 'transparent';

  return (
    <View
      collapsable={false}
      style={{
        width: 16,
        height: 16,
        borderRadius: 8,
        overflow: 'hidden',
        backgroundColor: haloColor,
        alignItems: 'center',
        justifyContent: 'center',
      }}
    >
      <View
        collapsable={false}
        style={{
          width: 8,
          height: 8,
          borderRadius: 4,
          overflow: 'hidden',
          backgroundColor: dotColor,
        }}
      />
    </View>
  );
}

// --- TextField ---

export interface TextFieldProps extends TextInputProps {
  label?: string;
  leadingIcon?: IconName;
  rightActionLabel?: string;
  rightActionIcon?: IconName;
  onRightActionPress?: () => void;
}

export function TextField({
  label,
  leadingIcon,
  rightActionLabel,
  rightActionIcon,
  onRightActionPress,
  style,
  ...rest
}: TextFieldProps) {
  const { colors } = useAppTheme();
  const [focused, setFocused] = useState(false);

  return (
    <View style={{ gap: 7 }}>
      {label ? (
        <Text style={[styles.fieldLabel, { color: colors.textSecondary }]}>
          {label}
        </Text>
      ) : null}
      <View
        collapsable={false}
        style={[
          styles.inputWrap,
          {
            backgroundColor: colors.surfaceMuted,
            borderColor: focused ? colors.primary : colors.border,
          },
        ]}
      >
        {leadingIcon ? (
          <Icon
            name={leadingIcon}
            size={16}
            color={focused ? colors.primaryText : colors.textMuted}
            style={{ marginRight: 8 }}
          />
        ) : null}
        <TextInput
          placeholderTextColor={colors.textMuted}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          style={[
            styles.input,
            {
              color: colors.text,
            },
            style,
          ]}
          {...rest}
        />
        {rightActionLabel && onRightActionPress ? (
          <Pressable
            onPress={onRightActionPress}
            style={({ pressed }) => [
              styles.inputAction,
              {
                backgroundColor: colors.surface,
                borderColor: colors.border,
                opacity: pressed ? 0.75 : 1,
              },
            ]}
          >
            {rightActionIcon ? (
              <Icon
                name={rightActionIcon}
                size={13}
                color={colors.primaryText}
              />
            ) : null}
            <Text style={[styles.inputActionText, { color: colors.primaryText }]}>
              {rightActionLabel}
            </Text>
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}

// --- Segmented Control ---

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
}: {
  options: Array<{ key: T; label: string; icon?: IconName }>;
  value: T;
  onChange: (next: T) => void;
}) {
  const { colors } = useAppTheme();
  return (
    <View
      style={[
        styles.segmentedWrap,
        {
          backgroundColor: colors.surfaceMuted,
          borderColor: colors.border,
        },
      ]}
    >
      {options.map((item) => {
        const active = item.key === value;
        const fg = active ? colors.text : colors.textSecondary;
        return (
          <Pressable
            key={item.key}
            collapsable={false}
            onPress={() => onChange(item.key)}
            style={[
              styles.segmentItem,
              {
                backgroundColor: active ? colors.surface : 'transparent',
                borderColor: active ? colors.border : 'transparent',
              },
            ]}
          >
            {item.icon ? (
              <Icon
                name={item.icon}
                size={14}
                color={active ? colors.primaryText : colors.textMuted}
              />
            ) : null}
            <Text
              style={[
                styles.segmentText,
                {
                  color: fg,
                  fontWeight: active ? '700' : '500',
                },
              ]}
            >
              {item.label}
            </Text>
          </Pressable>
        );
      })}
    </View>
  );
}

// --- ProgressBar ---

export function ProgressBar({ value, max }: { value: number; max: number }) {
  const { colors } = useAppTheme();
  const pct = max > 0 ? Math.min(100, Math.max(0, (value / max) * 100)) : 0;
  const barColor =
    pct >= 90 ? colors.danger : pct >= 75 ? colors.warning : colors.primary;

  return (
    <View style={[styles.progressTrack, { backgroundColor: colors.surfaceMuted }]}>
      <View
        style={[
          styles.progressFill,
          { width: `${pct}%`, backgroundColor: barColor },
        ]}
      />
    </View>
  );
}

// --- BottomSheet Modal (Edge-to-Edge Safe Area Aware) ---

export function BottomSheet({
  visible,
  title,
  canClose = true,
  onClose,
  children,
}: {
  visible: boolean;
  title: string;
  canClose?: boolean;
  onClose: () => void;
  children: React.ReactNode;
}) {
  const { colors, safe } = useAppTheme();
  return (
    <Modal
      visible={visible}
      transparent
      statusBarTranslucent
      animationType="slide"
      onRequestClose={() => {
        if (canClose) onClose();
      }}
    >
      <KeyboardAvoidingView
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
        style={[styles.sheetBackdrop, { paddingTop: safe.top + 16 }]}
      >
        <Pressable
          style={StyleSheet.absoluteFill}
          onPress={() => {
            if (canClose) onClose();
          }}
        />
        <View
          style={[
            styles.sheetContainer,
            {
              backgroundColor: colors.surfaceElevated,
              borderColor: colors.border,
            },
          ]}
        >
          <View style={styles.sheetGrabberWrap}>
            <View
              style={[styles.sheetGrabber, { backgroundColor: colors.border }]}
            />
          </View>
          <View style={[styles.sheetHeader, { borderBottomColor: colors.borderSubtle }]}>
            <Text style={[styles.sheetTitle, { color: colors.text }]}>{title}</Text>
            {canClose ? (
              <Pressable
                collapsable={false}
                onPress={onClose}
                hitSlop={12}
                style={[
                  styles.sheetCloseBtn,
                  { backgroundColor: colors.surfaceMuted },
                ]}
              >
                <Icon name="close" size={16} color={colors.textSecondary} />
              </Pressable>
            ) : null}
          </View>
          <ScrollView
            keyboardShouldPersistTaps="handled"
            showsVerticalScrollIndicator={false}
            contentContainerStyle={[
              styles.sheetBody,
              { paddingBottom: safe.bottom + 20 },
            ]}
          >
            {children}
          </ScrollView>
        </View>
      </KeyboardAvoidingView>
    </Modal>
  );
}

// --- Empty State ---

export function EmptyCard({
  icon = 'shield',
  title,
  description,
  actionLabel,
  onAction,
}: {
  icon?: IconName;
  title: string;
  description?: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  const { colors } = useAppTheme();
  return (
    <View
      style={[
        styles.emptyBox,
        {
          borderColor: colors.border,
          backgroundColor: colors.surface,
        },
      ]}
    >
      <View
        style={[
          styles.emptyIconCircle,
          {
            backgroundColor: colors.primarySoft,
            borderColor: colors.primaryBorder,
          },
        ]}
      >
        <Icon name={icon} size={24} color={colors.primaryText} />
      </View>
      <Text style={[styles.emptyTitle, { color: colors.text }]}>{title}</Text>
      {description ? (
        <Text style={[styles.emptyDesc, { color: colors.textMuted }]}>
          {description}
        </Text>
      ) : null}
      {actionLabel && onAction ? (
        <View style={{ marginTop: 18 }}>
          <ActionButton
            label={actionLabel}
            icon="plus"
            size="md"
            onPress={onAction}
          />
        </View>
      ) : null}
    </View>
  );
}

// --- Safe-Area Aware Toast Notification System ---

interface ToastItem {
  id: number;
  tone: 'success' | 'error' | 'info';
  title: string;
  detail?: string;
}

interface ToastContextValue {
  success: (title: string, detail?: string) => void;
  error: (title: string, detail?: string) => void;
  info: (title: string, detail?: string) => void;
}

const ToastContext = createContext<ToastContextValue>({
  success: () => {},
  error: () => {},
  info: () => {},
});

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const { colors, safe } = useAppTheme();
  const [toast, setToast] = useState<ToastItem | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const show = useCallback(
    (tone: ToastItem['tone'], title: string, detail?: string) => {
      if (timerRef.current) clearTimeout(timerRef.current);
      setToast({ id: Date.now(), tone, title, detail });
      timerRef.current = setTimeout(() => setToast(null), 2800);
    },
    [],
  );

  const api: ToastContextValue = {
    success: (t, d) => show('success', t, d),
    error: (t, d) => show('error', t, d),
    info: (t, d) => show('info', t, d),
  };

  const accentColor =
    toast?.tone === 'success'
      ? colors.success
      : toast?.tone === 'error'
        ? colors.danger
        : colors.primary;

  const toastIcon: IconName =
    toast?.tone === 'success'
      ? 'check'
      : toast?.tone === 'error'
        ? 'alert-circle'
        : 'shield';

  return (
    <ToastContext.Provider value={api}>
      {children}
      {toast ? (
        <View
          pointerEvents="box-none"
          style={[styles.toastOverlay, { top: safe.top + 8 }]}
        >
          <View
            collapsable={false}
            style={[
              styles.toastCard,
              {
                backgroundColor: colors.surfaceElevated,
                borderColor: colors.border,
              },
            ]}
          >
            <View
              collapsable={false}
              style={[
                styles.toastIconBadge,
                { backgroundColor: `${accentColor}1E` },
              ]}
            >
              <Icon name={toastIcon} size={16} color={accentColor} strokeWidth={2.4} />
            </View>
            <View style={{ flex: 1 }}>
              <Text style={[styles.toastTitle, { color: colors.text }]}>
                {toast.title}
              </Text>
              {toast.detail ? (
                <Text style={[styles.toastDetail, { color: colors.textSecondary }]}>
                  {toast.detail}
                </Text>
              ) : null}
            </View>
          </View>
        </View>
      ) : null}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}

const styles = StyleSheet.create({
  card: {
    borderRadius: 20,
    borderWidth: 1,
    padding: 17,
    overflow: 'hidden',
  },
  buttonBase: {
    borderRadius: 13,
    overflow: 'hidden',
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 7,
  },
  buttonText: {
    fontWeight: '600',
  },
  iconBtn: {
    borderRadius: 12,
    borderWidth: 1,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  badge: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 12,
    borderWidth: 1,
    alignSelf: 'flex-start',
    overflow: 'hidden',
  },
  badgeText: {
    fontSize: 11,
    fontWeight: '600',
  },
  fieldLabel: {
    fontSize: 12,
    fontWeight: '600',
  },
  inputWrap: {
    flexDirection: 'row',
    alignItems: 'center',
    borderWidth: 1,
    borderRadius: 13,
    minHeight: 46,
    paddingHorizontal: 13,
    overflow: 'hidden',
  },
  input: {
    flex: 1,
    fontSize: 14,
    paddingVertical: 9,
  },
  inputAction: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 4,
    marginLeft: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 9,
    borderWidth: 1,
  },
  inputActionText: {
    fontSize: 12,
    fontWeight: '600',
  },
  segmentedWrap: {
    flexDirection: 'row',
    borderRadius: 13,
    borderWidth: 1,
    padding: 3,
  },
  segmentItem: {
    flex: 1,
    height: 36,
    borderRadius: 10,
    borderWidth: 1,
    overflow: 'hidden',
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
  },
  segmentText: {
    fontSize: 13,
  },
  progressTrack: {
    height: 9,
    borderRadius: 4.5,
    overflow: 'hidden',
    width: '100%',
  },
  progressFill: {
    height: '100%',
    borderRadius: 4.5,
  },
  sheetBackdrop: {
    flex: 1,
    backgroundColor: 'rgba(0,0,0,0.56)',
    justifyContent: 'flex-end',
  },
  sheetContainer: {
    maxHeight: '90%',
    borderTopLeftRadius: 28,
    borderTopRightRadius: 28,
    borderTopWidth: 1,
  },
  sheetGrabberWrap: {
    alignItems: 'center',
    paddingTop: 10,
    paddingBottom: 2,
  },
  sheetGrabber: {
    width: 38,
    height: 4,
    borderRadius: 2,
  },
  sheetHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingHorizontal: 20,
    paddingVertical: 14,
    borderBottomWidth: 1,
  },
  sheetTitle: {
    fontSize: 17,
    fontWeight: '700',
  },
  sheetCloseBtn: {
    width: 30,
    height: 30,
    borderRadius: 15,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  sheetBody: {
    paddingHorizontal: 20,
    paddingTop: 16,
    gap: 15,
  },
  emptyBox: {
    borderRadius: 22,
    borderWidth: 1,
    borderStyle: 'dashed',
    paddingVertical: 38,
    paddingHorizontal: 24,
    alignItems: 'center',
  },
  emptyIconCircle: {
    width: 52,
    height: 52,
    borderRadius: 16,
    borderWidth: 1,
    alignItems: 'center',
    justifyContent: 'center',
    marginBottom: 14,
  },
  emptyTitle: {
    fontSize: 15,
    fontWeight: '700',
  },
  emptyDesc: {
    marginTop: 6,
    fontSize: 12.5,
    textAlign: 'center',
    lineHeight: 19,
  },
  toastOverlay: {
    position: 'absolute',
    left: 16,
    right: 16,
    zIndex: 999,
  },
  toastCard: {
    flexDirection: 'row',
    alignItems: 'center',
    borderRadius: 16,
    borderWidth: 1,
    paddingVertical: 12,
    paddingHorizontal: 14,
    elevation: 8,
    shadowColor: '#000000',
    shadowOffset: { width: 0, height: 6 },
    shadowOpacity: 0.14,
    shadowRadius: 12,
    gap: 12,
  },
  toastIconBadge: {
    width: 32,
    height: 32,
    borderRadius: 10,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
  },
  toastTitle: {
    fontSize: 13.5,
    fontWeight: '700',
  },
  toastDetail: {
    marginTop: 2,
    fontSize: 12,
  },
});
