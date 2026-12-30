import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { AccentPresetKey } from '@nexuswan/shared';
import { cn } from './utils';

export type ThemeMode = 'light' | 'dark' | 'system';
export type UIRadiusMode = 'sharp' | 'default' | 'rounded';
export type UILayoutWidth = 'boxed' | 'fluid';

export interface AccentPresetMeta {
  key: AccentPresetKey;
  label: string;
  hex: string;
}

export const ACCENT_PRESETS: AccentPresetMeta[] = [
  { key: 'indigo', label: '星云靛蓝', hex: '#4f46e5' },
  { key: 'blue', label: '深海科技蓝', hex: '#2563eb' },
  { key: 'cyan', label: '极光青蓝', hex: '#0891b2' },
  { key: 'emerald', label: '翡翠森林绿', hex: '#059669' },
  { key: 'violet', label: '幻影紫罗兰', hex: '#7c3aed' },
  { key: 'rose', label: '绯红胭脂', hex: '#e11d48' },
  { key: 'amber', label: '琥珀流金', hex: '#d97706' },
  { key: 'slate', label: '极简石墨灰', hex: '#475569' },
];

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export function resolveAccentHex(accent: string | null | undefined): string {
  const clean = (accent || '').trim().toLowerCase();
  const preset = ACCENT_PRESETS.find((p) => p.key === clean);
  if (preset) return preset.hex;
  if (HEX_COLOR_RE.test(clean)) return clean;
  return '#4f46e5';
}

function srgbChannelToLinear(c: number): number {
  return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

function hexToOklch(hex: string): { l: number; c: number; h: number } {
  const clean = hex.replace('#', '');
  const r = srgbChannelToLinear(parseInt(clean.slice(0, 2), 16) / 255);
  const g = srgbChannelToLinear(parseInt(clean.slice(2, 4), 16) / 255);
  const b = srgbChannelToLinear(parseInt(clean.slice(4, 6), 16) / 255);

  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);

  const okL = 0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s;
  const okA = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s;
  const okB = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;

  const c = Math.sqrt(okA * okA + okB * okB);
  const h = c < 0.0001 ? 0 : ((Math.atan2(okB, okA) * 180) / Math.PI + 360) % 360;
  return { l: okL, c, h };
}

const SHADE_STOPS: Array<{ shade: string; lightnessPct: number; chromaFactor: number }> = [
  { shade: '50', lightnessPct: 97.0, chromaFactor: 0.12 },
  { shade: '100', lightnessPct: 93.5, chromaFactor: 0.24 },
  { shade: '200', lightnessPct: 87.5, chromaFactor: 0.45 },
  { shade: '300', lightnessPct: 78.5, chromaFactor: 0.68 },
  { shade: '400', lightnessPct: 68.0, chromaFactor: 0.88 },
  { shade: '500', lightnessPct: 59.0, chromaFactor: 1.0 },
  { shade: '600', lightnessPct: 51.2, chromaFactor: 1.03 },
  { shade: '700', lightnessPct: 44.5, chromaFactor: 0.93 },
  { shade: '800', lightnessPct: 38.0, chromaFactor: 0.78 },
  { shade: '900', lightnessPct: 32.0, chromaFactor: 0.6 },
  { shade: '950', lightnessPct: 24.0, chromaFactor: 0.42 },
];

function applyDocumentAccentPalette(accent: string) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const normalized = (accent || 'indigo').trim().toLowerCase();

  // Default Tailwind v4 indigo needs no inline CSS variable overrides
  if (normalized === 'indigo' || normalized === '#4f46e5') {
    for (const s of SHADE_STOPS) {
      root.style.removeProperty(`--color-indigo-${s.shade}`);
    }
    return;
  }

  const hex = resolveAccentHex(normalized);
  const { c, h } = hexToOklch(hex);
  const baseC = c < 0.015 ? c : Math.min(0.27, Math.max(0.035, c));

  for (const s of SHADE_STOPS) {
    const stopC = (baseC * s.chromaFactor).toFixed(4);
    root.style.setProperty(`--color-indigo-${s.shade}`, `oklch(${s.lightnessPct}% ${stopC} ${h.toFixed(2)})`);
  }
}

function applyDocumentRadius(mode: UIRadiusMode) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  if (mode === 'sharp') {
    root.style.setProperty('--radius-md', '0.2rem');
    root.style.setProperty('--radius-lg', '0.32rem');
    root.style.setProperty('--radius-xl', '0.45rem');
    root.style.setProperty('--radius-2xl', '0.6rem');
  } else if (mode === 'rounded') {
    root.style.setProperty('--radius-md', '0.5rem');
    root.style.setProperty('--radius-lg', '0.72rem');
    root.style.setProperty('--radius-xl', '1rem');
    root.style.setProperty('--radius-2xl', '1.35rem');
  } else {
    root.style.removeProperty('--radius-md');
    root.style.removeProperty('--radius-lg');
    root.style.removeProperty('--radius-xl');
    root.style.removeProperty('--radius-2xl');
  }
}

interface ThemeContextValue {
  theme: ThemeMode;
  resolvedTheme: 'light' | 'dark';
  hasUserThemeOverride: boolean;
  setTheme: (next: ThemeMode) => void;
  setSiteDefaultTheme: (next: ThemeMode) => void;

  siteAccent: string;
  userAccent: string; // '' = follow siteAccent
  effectiveAccent: string;
  setSiteAccent: (next: string) => void;
  setUserAccent: (next: string) => void;

  radiusMode: UIRadiusMode;
  setRadiusMode: (next: UIRadiusMode) => void;

  layoutWidth: UILayoutWidth;
  setLayoutWidth: (next: UILayoutWidth) => void;
}

const STORAGE_THEME_KEY = 'nexuswan_theme_mode';
const STORAGE_USER_ACCENT_KEY = 'nexuswan_user_accent';
const STORAGE_RADIUS_KEY = 'nexuswan_ui_radius';
const STORAGE_LAYOUT_KEY = 'nexuswan_layout_width';

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({
  children,
  defaultTheme = 'system',
}: {
  children: React.ReactNode;
  defaultTheme?: ThemeMode;
}) {
  const [siteDefaultTheme, setSiteDefaultThemeState] = useState<ThemeMode>(defaultTheme);

  const [userThemeOverride, setUserThemeOverride] = useState<ThemeMode | null>(() => {
    if (typeof window === 'undefined') return null;
    const saved = window.localStorage.getItem(STORAGE_THEME_KEY) as ThemeMode | null;
    return saved === 'light' || saved === 'dark' || saved === 'system' ? saved : null;
  });

  const [siteAccent, setSiteAccentState] = useState<string>('indigo');

  const [userAccent, setUserAccentState] = useState<string>(() => {
    if (typeof window === 'undefined') return '';
    return window.localStorage.getItem(STORAGE_USER_ACCENT_KEY) || '';
  });

  const [radiusMode, setRadiusModeState] = useState<UIRadiusMode>(() => {
    if (typeof window === 'undefined') return 'default';
    const saved = window.localStorage.getItem(STORAGE_RADIUS_KEY) as UIRadiusMode | null;
    return saved === 'sharp' || saved === 'default' || saved === 'rounded' ? saved : 'default';
  });

  const [layoutWidth, setLayoutWidthState] = useState<UILayoutWidth>(() => {
    if (typeof window === 'undefined') return 'boxed';
    const saved = window.localStorage.getItem(STORAGE_LAYOUT_KEY) as UILayoutWidth | null;
    return saved === 'boxed' || saved === 'fluid' ? saved : 'boxed';
  });

  const [systemDark, setSystemDark] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return true;
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const listener = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', listener);
    return () => mq.removeEventListener('change', listener);
  }, []);

  const theme: ThemeMode = userThemeOverride ?? siteDefaultTheme;
  const resolvedTheme: 'light' | 'dark' = theme === 'system' ? (systemDark ? 'dark' : 'light') : theme;
  const effectiveAccent = (userAccent || siteAccent || 'indigo').trim().toLowerCase();

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const root = document.documentElement;
    root.classList.remove('light', 'dark');
    root.classList.add(resolvedTheme);
    root.style.colorScheme = resolvedTheme;
  }, [resolvedTheme]);

  useEffect(() => {
    applyDocumentAccentPalette(effectiveAccent);
  }, [effectiveAccent]);

  useEffect(() => {
    applyDocumentRadius(radiusMode);
  }, [radiusMode]);

  const setTheme = useCallback((next: ThemeMode) => {
    setUserThemeOverride(next);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(STORAGE_THEME_KEY, next);
    }
  }, []);

  const setSiteDefaultTheme = useCallback((next: ThemeMode) => {
    if (next === 'light' || next === 'dark' || next === 'system') {
      setSiteDefaultThemeState(next);
    }
  }, []);

  const setSiteAccent = useCallback((next: string) => {
    setSiteAccentState((next || 'indigo').trim().toLowerCase());
  }, []);

  const setUserAccent = useCallback((next: string) => {
    const clean = next.trim().toLowerCase();
    setUserAccentState(clean);
    if (typeof window !== 'undefined') {
      if (clean) {
        window.localStorage.setItem(STORAGE_USER_ACCENT_KEY, clean);
      } else {
        window.localStorage.removeItem(STORAGE_USER_ACCENT_KEY);
      }
    }
  }, []);

  const setRadiusMode = useCallback((next: UIRadiusMode) => {
    setRadiusModeState(next);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(STORAGE_RADIUS_KEY, next);
    }
  }, []);

  const setLayoutWidth = useCallback((next: UILayoutWidth) => {
    setLayoutWidthState(next);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(STORAGE_LAYOUT_KEY, next);
    }
  }, []);

  const value = useMemo<ThemeContextValue>(
    () => ({
      theme,
      resolvedTheme,
      hasUserThemeOverride: userThemeOverride !== null,
      setTheme,
      setSiteDefaultTheme,
      siteAccent,
      userAccent,
      effectiveAccent,
      setSiteAccent,
      setUserAccent,
      radiusMode,
      setRadiusMode,
      layoutWidth,
      setLayoutWidth,
    }),
    [
      effectiveAccent,
      layoutWidth,
      radiusMode,
      resolvedTheme,
      setLayoutWidth,
      setRadiusMode,
      setSiteAccent,
      setSiteDefaultTheme,
      setTheme,
      setUserAccent,
      siteAccent,
      theme,
      userAccent,
      userThemeOverride,
    ],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return ctx;
}

// --- Shared Accent Color Swatch & Custom Hex Picker ---

export function AccentColorPicker({
  value,
  onChange,
  allowFollowSite = false,
  siteAccent = 'indigo',
  disabled = false,
}: {
  value: string;
  onChange: (next: string) => void;
  allowFollowSite?: boolean;
  siteAccent?: string;
  disabled?: boolean;
}) {
  const normalized = value.trim().toLowerCase();
  const isFollowingSite = allowFollowSite && normalized === '';
  const matchedPreset = ACCENT_PRESETS.find((p) => p.key === normalized || p.hex === normalized);
  const currentHex = resolveAccentHex(isFollowingSite ? siteAccent : normalized);
  const isCustomHex = !isFollowingSite && !matchedPreset && HEX_COLOR_RE.test(normalized);
  const [hexDraft, setHexDraft] = useState<string>(isCustomHex ? normalized : currentHex);

  useEffect(() => {
    setHexDraft(isCustomHex ? normalized : currentHex);
  }, [currentHex, isCustomHex, normalized]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {allowFollowSite && (
          <button
            type="button"
            disabled={disabled}
            onClick={() => onChange('')}
            className={cn(
              'inline-flex h-8 shrink-0 cursor-pointer items-center gap-2 rounded-lg border px-3 text-xs font-medium transition',
              isFollowingSite
                ? 'border-indigo-500 bg-indigo-500/10 text-indigo-600 dark:text-indigo-300'
                : 'border-zinc-200 bg-white text-zinc-600 hover:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300',
              disabled && 'cursor-not-allowed opacity-50',
            )}
          >
            <span
              className="h-3.5 w-3.5 rounded-full border border-black/10"
              style={{ backgroundColor: resolveAccentHex(siteAccent) }}
            />
            <span>跟随站点默认</span>
          </button>
        )}

        {ACCENT_PRESETS.map((preset) => {
          const active = !isFollowingSite && (normalized === preset.key || normalized === preset.hex);
          return (
            <button
              key={preset.key}
              type="button"
              disabled={disabled}
              onClick={() => onChange(preset.key)}
              className={cn(
                'inline-flex h-8 shrink-0 cursor-pointer items-center gap-2 rounded-lg border px-2.5 text-xs font-medium transition',
                active
                  ? 'border-zinc-900 bg-zinc-900/5 text-zinc-900 ring-2 ring-zinc-900/10 dark:border-zinc-100 dark:bg-white/10 dark:text-zinc-50 dark:ring-white/15'
                  : 'border-zinc-200 bg-white text-zinc-600 hover:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:border-zinc-700',
                disabled && 'cursor-not-allowed opacity-50',
              )}
            >
              <span
                className="flex h-3.5 w-3.5 items-center justify-center rounded-full border border-black/10 text-[9px] font-bold text-white"
                style={{ backgroundColor: preset.hex }}
              >
                {active ? '✓' : ''}
              </span>
              <span>{preset.label}</span>
            </button>
          );
        })}
      </div>

      {/* Custom Hex Color Picker Row */}
      <div className="flex flex-wrap items-center gap-2.5">
        <label
          className={cn(
            'inline-flex h-8 cursor-pointer items-center gap-2 rounded-lg border px-2.5 text-xs font-medium transition',
            isCustomHex
              ? 'border-indigo-500 bg-indigo-500/10 text-indigo-600 dark:text-indigo-300'
              : 'border-zinc-200 bg-white text-zinc-600 hover:border-zinc-300 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300',
            disabled && 'pointer-events-none opacity-50',
          )}
        >
          <input
            type="color"
            disabled={disabled}
            value={currentHex}
            onChange={(e) => onChange(e.target.value.toLowerCase())}
            className="h-4 w-5 cursor-pointer border-0 bg-transparent p-0"
          />
          <span>自定义取色</span>
        </label>

        <input
          type="text"
          maxLength={7}
          disabled={disabled}
          value={hexDraft}
          onChange={(e) => {
            const raw = e.target.value;
            setHexDraft(raw);
            const v = raw.trim();
            if (HEX_COLOR_RE.test(v)) {
              onChange(v.toLowerCase());
            } else if (v.length === 6 && /^[0-9a-fA-F]{6}$/.test(v)) {
              onChange(`#${v.toLowerCase()}`);
            }
          }}
          onBlur={() => setHexDraft(isCustomHex ? normalized : currentHex)}
          placeholder="#4f46e5"
          className="h-8 w-28 rounded-lg border border-zinc-200 bg-white px-2.5 font-mono text-xs text-zinc-800 focus:border-indigo-500 focus:outline-none disabled:opacity-50 dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-200"
        />
      </div>
    </div>
  );
}
