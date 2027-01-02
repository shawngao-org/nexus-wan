import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { sanitizeImageUrl, type SiteBrandingConfig } from '@nexuswan/shared';
import { useTheme } from '@nexuswan/ui';
import { useAuth } from './AuthContext';

export const DEFAULT_LOGO_PATH = '/logo.png';
export const DEFAULT_FAVICON_PATH = '/favicon.png';
const BRANDING_CACHE_KEY = 'nexuswan_site_branding_cache';

export const DEFAULT_SITE_BRANDING: SiteBrandingConfig = {
  site_name: 'NexusWAN',
  site_subtitle: '',
  logo_url: '',
  favicon_url: '',
  accent_color: 'indigo',
  default_theme_mode: 'dark',
  announcement_enabled: false,
  announcement_text: '',
  announcement_tone: 'info',
  footer_text: '',
  icp_number: '',
  icp_url: '',
  police_number: '',
  police_url: '',
};

interface BrandingContextValue {
  branding: SiteBrandingConfig;
  effectiveSiteName: string;
  effectiveLogoUrl: string;
  effectiveFaviconUrl: string;
  applyBranding: (next: SiteBrandingConfig) => void;
  refreshBranding: () => Promise<void>;
}

const BrandingContext = createContext<BrandingContextValue | null>(null);

function loadCachedBranding(): SiteBrandingConfig {
  if (typeof window === 'undefined') return DEFAULT_SITE_BRANDING;
  try {
    const raw = window.localStorage.getItem(BRANDING_CACHE_KEY);
    if (!raw) return DEFAULT_SITE_BRANDING;
    const parsed = JSON.parse(raw) as Partial<SiteBrandingConfig>;
    return { ...DEFAULT_SITE_BRANDING, ...parsed };
  } catch {
    return DEFAULT_SITE_BRANDING;
  }
}

export function BrandingProvider({ children }: { children: React.ReactNode }) {
  const { api, subscribeSSE } = useAuth();
  const { setSiteAccent, setSiteDefaultTheme } = useTheme();

  const [branding, setBranding] = useState<SiteBrandingConfig>(() => loadCachedBranding());

  const applyBranding = useCallback(
    (next: SiteBrandingConfig) => {
      const merged: SiteBrandingConfig = { ...DEFAULT_SITE_BRANDING, ...next };
      setBranding(merged);
      setSiteAccent(merged.accent_color || 'indigo');
      setSiteDefaultTheme(merged.default_theme_mode || 'dark');
      if (typeof window !== 'undefined') {
        try {
          window.localStorage.setItem(BRANDING_CACHE_KEY, JSON.stringify(merged));
        } catch {
          // Ignore storage quota errors
        }
      }
    },
    [setSiteAccent, setSiteDefaultTheme],
  );

  const refreshBranding = useCallback(async () => {
    try {
      const latest = await api.getSiteBranding();
      applyBranding(latest);
    } catch {
      // Keep cached/default branding if backend is momentarily unreachable
    }
  }, [api, applyBranding]);

  // Apply cached branding immediately on mount, then refresh from backend
  useEffect(() => {
    setSiteAccent(branding.accent_color || 'indigo');
    setSiteDefaultTheme(branding.default_theme_mode || 'dark');
    void refreshBranding();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Subscribe to realtime SSE updates when admin saves site branding
  useEffect(() => {
    return subscribeSSE((evt) => {
      if (evt.type === 'system.branding_updated' && evt.data) {
        applyBranding(evt.data as unknown as SiteBrandingConfig);
      }
    });
  }, [applyBranding, subscribeSSE]);

  const effectiveSiteName = branding.site_name.trim() || 'NexusWAN';
  const effectiveLogoUrl = sanitizeImageUrl(branding.logo_url, DEFAULT_LOGO_PATH);
  const effectiveFaviconUrl = sanitizeImageUrl(
    branding.favicon_url.trim() || branding.logo_url.trim(),
    DEFAULT_FAVICON_PATH,
  );

  // Sync browser tab title & <link rel="icon">
  useEffect(() => {
    if (typeof document === 'undefined') return;
    document.title = effectiveSiteName;

    let iconLink = document.querySelector<HTMLLinkElement>("link[rel~='icon']");
    if (!iconLink) {
      iconLink = document.createElement('link');
      iconLink.rel = 'icon';
      document.head.appendChild(iconLink);
    }
    if (iconLink.getAttribute('href') !== effectiveFaviconUrl) {
      iconLink.setAttribute('href', effectiveFaviconUrl);
    }
  }, [effectiveFaviconUrl, effectiveSiteName]);

  const ctxValue = useMemo<BrandingContextValue>(
    () => ({
      branding,
      effectiveSiteName,
      effectiveLogoUrl,
      effectiveFaviconUrl,
      applyBranding,
      refreshBranding,
    }),
    [
      applyBranding,
      branding,
      effectiveFaviconUrl,
      effectiveLogoUrl,
      effectiveSiteName,
      refreshBranding,
    ],
  );

  return <BrandingContext.Provider value={ctxValue}>{children}</BrandingContext.Provider>;
}

export function useBranding(): BrandingContextValue {
  const ctx = useContext(BrandingContext);
  if (!ctx) {
    throw new Error('useBranding must be used within a BrandingProvider');
  }
  return ctx;
}
