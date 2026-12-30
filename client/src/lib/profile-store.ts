import {
  createScopedApiClient,
  formatDurationClock,
  generateProfileId,
  normalizeServerUrl,
  parseEnrollInput,
  type EnrolledProfile,
} from '@nexuswan/shared';

export {
  createScopedApiClient,
  formatDurationClock,
  generateProfileId,
  normalizeServerUrl,
  parseEnrollInput,
  type EnrolledProfile,
};

const PROFILES_STORAGE_KEY = 'nxw_client_profiles_v1';
const ACTIVE_PROFILE_STORAGE_KEY = 'nxw_client_active_profile_v1';

export function loadProfiles(): EnrolledProfile[] {
  try {
    const raw = localStorage.getItem(PROFILES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as EnrolledProfile[]) : [];
  } catch {
    return [];
  }
}

export function saveProfiles(profiles: EnrolledProfile[]): void {
  localStorage.setItem(PROFILES_STORAGE_KEY, JSON.stringify(profiles));
}

export function loadActiveProfileId(): string | null {
  return localStorage.getItem(ACTIVE_PROFILE_STORAGE_KEY);
}

export function saveActiveProfileId(profileId: string | null): void {
  if (!profileId) {
    localStorage.removeItem(ACTIVE_PROFILE_STORAGE_KEY);
  } else {
    localStorage.setItem(ACTIVE_PROFILE_STORAGE_KEY, profileId);
  }
}
