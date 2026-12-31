import {
  createScopedApiClient,
  formatDurationClock,
  generateProfileId,
  mergePreservedMeshPeerEndpoints,
  normalizeServerUrl,
  parseEnrollInput,
  toPublicTunnelSpec,
  type EnrolledProfile,
  type PublicTunnelSpec,
} from '@nexuswan/shared';
import { vpnBridge } from './native-vpn';

export {
  createScopedApiClient,
  formatDurationClock,
  generateProfileId,
  mergePreservedMeshPeerEndpoints,
  normalizeServerUrl,
  parseEnrollInput,
  toPublicTunnelSpec,
  type EnrolledProfile,
  type PublicTunnelSpec,
};

export type ThemeMode = 'system' | 'light' | 'dark';

const PROFILES_KEY = 'nxw_mobile_profiles_v1';
const ACTIVE_ID_KEY = 'nxw_mobile_active_profile_v1';
const THEME_MODE_KEY = 'nxw_mobile_theme_mode_v1';

export async function loadStoredProfiles(): Promise<EnrolledProfile[]> {
  const raw = await vpnBridge.storageGet(PROFILES_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as EnrolledProfile[]) : [];
  } catch {
    return [];
  }
}

export async function saveStoredProfiles(profiles: EnrolledProfile[]): Promise<void> {
  await vpnBridge.storageSet(PROFILES_KEY, JSON.stringify(profiles));
}

export async function loadStoredActiveProfileId(): Promise<string | null> {
  return vpnBridge.storageGet(ACTIVE_ID_KEY);
}

export async function saveStoredActiveProfileId(profileId: string | null): Promise<void> {
  await vpnBridge.storageSet(ACTIVE_ID_KEY, profileId);
}

export async function loadStoredThemeMode(): Promise<ThemeMode> {
  const raw = await vpnBridge.storageGet(THEME_MODE_KEY);
  if (raw === 'light' || raw === 'dark' || raw === 'system') {
    return raw;
  }
  return 'system';
}

export async function saveStoredThemeMode(mode: ThemeMode): Promise<void> {
  await vpnBridge.storageSet(THEME_MODE_KEY, mode);
}
