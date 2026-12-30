import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { StatusBar, useColorScheme } from 'react-native';
import {
  loadStoredThemeMode,
  saveStoredThemeMode,
  type ThemeMode,
} from '../lib/mobile-store';
import { vpnBridge, type SafeAreaInsets } from '../lib/native-vpn';

export interface ThemePalette {
  isDark: boolean;
  bg: string;
  surface: string;
  surfaceMuted: string;
  surfaceElevated: string;
  border: string;
  borderSubtle: string;
  text: string;
  textSecondary: string;
  textMuted: string;
  primary: string;
  primarySoft: string;
  primaryBorder: string;
  primaryText: string;
  success: string;
  successSoft: string;
  successBorder: string;
  warning: string;
  warningSoft: string;
  warningBorder: string;
  danger: string;
  dangerSoft: string;
  dangerBorder: string;
}

const LIGHT_PALETTE: ThemePalette = {
  isDark: false,
  bg: '#F2F4F8',
  surface: '#FFFFFF',
  surfaceMuted: '#F1F3F9',
  surfaceElevated: '#FFFFFF',
  border: '#E2E5EE',
  borderSubtle: '#ECEEF5',
  text: '#111827',
  textSecondary: '#4B5563',
  textMuted: '#6B7280',
  primary: '#4F46E5',
  primarySoft: 'rgba(79, 70, 229, 0.11)',
  primaryBorder: 'rgba(79, 70, 229, 0.24)',
  primaryText: '#4F46E5',
  success: '#10B981',
  successSoft: 'rgba(16, 185, 129, 0.11)',
  successBorder: 'rgba(16, 185, 129, 0.26)',
  warning: '#F59E0B',
  warningSoft: 'rgba(245, 158, 11, 0.12)',
  warningBorder: 'rgba(245, 158, 11, 0.28)',
  danger: '#E11D48',
  dangerSoft: 'rgba(225, 29, 72, 0.10)',
  dangerBorder: 'rgba(225, 29, 72, 0.26)',
};

const DARK_PALETTE: ThemePalette = {
  isDark: true,
  bg: '#090A10',
  surface: '#12151F',
  surfaceMuted: '#1A1E2C',
  surfaceElevated: '#171B26',
  border: '#262B3D',
  borderSubtle: '#1E2333',
  text: '#F3F4F6',
  textSecondary: '#9CA3AF',
  textMuted: '#6B7280',
  primary: '#6366F1',
  primarySoft: 'rgba(99, 102, 241, 0.18)',
  primaryBorder: 'rgba(99, 102, 241, 0.36)',
  primaryText: '#818CF8',
  success: '#10B981',
  successSoft: 'rgba(16, 185, 129, 0.16)',
  successBorder: 'rgba(16, 185, 129, 0.34)',
  warning: '#F59E0B',
  warningSoft: 'rgba(245, 158, 11, 0.16)',
  warningBorder: 'rgba(245, 158, 11, 0.34)',
  danger: '#FB7185',
  dangerSoft: 'rgba(251, 113, 133, 0.16)',
  dangerBorder: 'rgba(251, 113, 133, 0.34)',
};

export interface SafeLayoutMetrics {
  /** Exact hardware status-bar + camera cutout / capsule-island height + comfortable breathing gap */
  top: number;
  /** Bottom navigation bar / gesture pill clearance */
  bottom: number;
  /** Horizontal cutout safe padding */
  horizontal: number;
}

interface ThemeContextValue {
  mode: ThemeMode;
  setMode: (next: ThemeMode) => void;
  colors: ThemePalette;
  safe: SafeLayoutMetrics;
}

function normalizeSafeMetrics(raw: SafeAreaInsets): SafeLayoutMetrics {
  const minStatusBar = Math.max(StatusBar.currentHeight ?? 32, 32);
  return {
    // Guarantee clearance below clock, 5G/VPN indicators, and center capsule island + 10dp airy margin
    top: Math.ceil(Math.max(raw.top, minStatusBar)) + 10,
    // Guarantee clearance above Android 3-button nav bar or gesture indicator + 8dp breathing room
    bottom: Math.ceil(Math.max(raw.bottom, 14)) + 8,
    horizontal: Math.ceil(Math.max(raw.left, raw.right, 0)),
  };
}

const ThemeContext = createContext<ThemeContextValue>({
  mode: 'system',
  setMode: () => {},
  colors: LIGHT_PALETTE,
  safe: { top: 44, bottom: 20, horizontal: 0 },
});

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const systemScheme = useColorScheme();
  const [mode, setModeState] = useState<ThemeMode>('system');
  const [rawInsets, setRawInsets] = useState<SafeAreaInsets>(() =>
    vpnBridge.getWindowInsetsSync(),
  );

  useEffect(() => {
    void loadStoredThemeMode().then((saved) => setModeState(saved));
    void vpnBridge.getWindowInsets().then((ins) => setRawInsets(ins));
    return vpnBridge.onInsetsChanged((next) => setRawInsets(next));
  }, []);

  const setMode = (next: ThemeMode) => {
    setModeState(next);
    void saveStoredThemeMode(next);
  };

  const isDark =
    mode === 'dark' || (mode === 'system' && systemScheme === 'dark');

  useEffect(() => {
    vpnBridge.setSystemBarsAppearance(isDark);
  }, [isDark]);

  const safe = useMemo(() => normalizeSafeMetrics(rawInsets), [rawInsets]);

  const value = useMemo<ThemeContextValue>(
    () => ({
      mode,
      setMode,
      colors: isDark ? DARK_PALETTE : LIGHT_PALETTE,
      safe,
    }),
    [mode, isDark, safe],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useAppTheme(): ThemeContextValue {
  return useContext(ThemeContext);
}
