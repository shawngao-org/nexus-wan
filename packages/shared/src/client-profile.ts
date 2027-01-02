import { NexusAPIClient } from './api-client';
import { shouldDefaultToHttp } from './formatters';
import type {
  ClientCompiledFirewallRule,
  ClientDERPRelaySpec,
  ClientMeshPeerSpec,
  ClientQuotaSnapshot,
  ClientTunnelConfig,
  DriverType,
  LANPeerDirectoryEntry,
} from './types';

export const NEXUSWAN_VERSION = '0.1.6';

export interface TunnelLiveMetrics {
  connected: boolean;
  profile_id: string | null;
  interface_name: string | null;
  assigned_ip: string | null;
  driver_type?: string;
  uptime_sec: number;
  rx_bytes: number;
  tx_bytes: number;
  rx_bps: number;
  tx_bps: number;
  last_handshake_ago_sec: number | null;
  handshake_rtt_ms: number | null;
  packet_loss_pct: number;
  disco_public_key?: string | null;
  discovered_endpoints?: string[];
  derp_connected?: boolean;
  p2p_direct_peers?: number;
}

export interface PeerPingResult {
  address: string;
  reachable: boolean;
  latency_ms: number | null;
}

export function createEmptyTunnelMetrics(): TunnelLiveMetrics {
  return {
    connected: false,
    profile_id: null,
    interface_name: null,
    assigned_ip: null,
    uptime_sec: 0,
    rx_bytes: 0,
    tx_bytes: 0,
    rx_bps: 0,
    tx_bps: 0,
    last_handshake_ago_sec: null,
    handshake_rtt_ms: null,
    packet_loss_pct: 0,
  };
}

export const PEER_QUOTA_STATUS_META: Record<
  string,
  { label: string; tone: 'success' | 'warning' | 'danger' | 'neutral' }
> = {
  active: { label: '正常生效', tone: 'success' },
  suspended_quota: { label: '流量耗尽停机', tone: 'danger' },
  suspended_expired: { label: '订阅到期停机', tone: 'warning' },
  disabled: { label: '已被管理员禁用', tone: 'danger' },
};

/**
 * Persisted client tunnel profile metadata shared across Desktop (Tauri) and Mobile (React Native).
 * Device WireGuard private keys NEVER live in this object — they stay sealed inside the OS native vault
 * (Rust AES-256-GCM KeyVaultStore on Desktop, Android Hardware Keystore AES-GCM on Android).
 */
export interface EnrolledProfile {
  profile_id: string;
  server_url: string;
  device_name: string;
  device_os: string;
  public_key: string;
  peer_id: string;
  device_token: string;
  sync_interval_sec: number;
  config: ClientTunnelConfig;
  quota_snapshot: ClientQuotaSnapshot;
  lan_peers: LANPeerDirectoryEntry[];
  last_synced_at: string;
  created_at: string;
}

/**
 * Normalized public tunnel parameters passed over IPC / JNI to the native WireGuard / Tailscale Mesh engine.
 */
export interface PublicTunnelSpec {
  network_id: string;
  network_name: string;
  driver_type: DriverType;
  config_version: number;
  topology_hash: string;
  isolation_mode: 'mesh' | 'isolated';
  addresses: string[];
  dns: string[];
  mtu: number;
  server_public_key: string;
  preshared_key: string | null;
  endpoint: string;
  allowed_ips: string[];
  routed_subnets: string[];
  persistent_keepalive: number;
  derp_relay: ClientDERPRelaySpec | null;
  mesh_peers: ClientMeshPeerSpec[];
  firewall_rules: ClientCompiledFirewallRule[];
}

export function toPublicTunnelSpec(cfg: ClientTunnelConfig): PublicTunnelSpec {
  return {
    network_id: cfg.network_id,
    network_name: cfg.network_name,
    driver_type: cfg.driver_type || 'wireguard',
    config_version: cfg.config_version,
    topology_hash: cfg.topology_hash || '',
    isolation_mode: cfg.isolation_mode || 'mesh',
    addresses: cfg.interface.addresses,
    dns: cfg.interface.dns ?? [],
    mtu: cfg.interface.mtu || 1420,
    server_public_key: cfg.gateway.public_key || '',
    preshared_key: cfg.gateway.preshared_key ?? null,
    endpoint: cfg.gateway.endpoint || '',
    allowed_ips: cfg.gateway.allowed_ips ?? [],
    routed_subnets: cfg.routed_subnets ?? [],
    persistent_keepalive: cfg.gateway.persistent_keepalive || 25,
    derp_relay: cfg.derp_relay ?? null,
    mesh_peers: cfg.mesh_peers ?? [],
    firewall_rules: cfg.firewall_rules ?? [],
  };
}

/**
 * Preserves previously cached P2P UDP endpoints for identical peers (`peer_id` + `public_key`)
 * when an older control plane temporarily returns `endpoints: []` upon enabling a same-subnet route.
 */
export function mergePreservedMeshPeerEndpoints(
  nextConfig: ClientTunnelConfig,
  prevConfig: ClientTunnelConfig,
): ClientTunnelConfig {
  if (
    nextConfig === prevConfig ||
    !nextConfig.mesh_peers?.length ||
    !prevConfig.mesh_peers?.length
  ) {
    return nextConfig;
  }
  return {
    ...nextConfig,
    mesh_peers: nextConfig.mesh_peers.map((mp) => {
      if (mp.endpoints && mp.endpoints.length > 0) return mp;
      const prev = prevConfig.mesh_peers?.find(
        (old) => old.peer_id === mp.peer_id && old.public_key === mp.public_key,
      );
      return prev?.endpoints?.length ? { ...mp, endpoints: prev.endpoints } : mp;
    }),
  };
}

export function generateProfileId(): string {
  const cryptoObj = (globalThis as { crypto?: { getRandomValues?: (arr: Uint8Array) => Uint8Array } })
    .crypto;
  if (cryptoObj?.getRandomValues) {
    const bytes = new Uint8Array(6);
    cryptoObj.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `prf_${Date.now().toString(36)}_${hex}`;
  }
  const rand = Math.random().toString(36).slice(2, 10);
  return `prf_${Date.now().toString(36)}_${rand}`;
}

/**
 * Normalizes a user-entered control-plane address:
 * - Defaults localhost and bare IPv4/IPv6 addresses (e.g. `192.168.100.104:8090`, `119.23.249.87:8090`) to `http://` (unless `:443`)
 * - Defaults bare domain names (e.g. `wan.example.com`) to `https://` (unless `:80`/`:8080`/`:8090`)
 * - Rejects non-`http(s)://` schemes and strips `#fragment` / `?query`
 */
export function normalizeServerUrl(raw: string): string {
  let trimmed = raw.replace(/[\r\n\0]+/g, '').trim();
  if (!trimmed) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    if (!/^https?:\/\//i.test(trimmed)) {
      return '';
    }
  } else {
    const scheme = shouldDefaultToHttp(trimmed) ? 'http' : 'https';
    trimmed = `${scheme}://${trimmed}`;
  }
  return trimmed.split('#')[0].split('?')[0].replace(/\/+$/, '');
}

function parseQueryParams(queryString: string): Record<string, string> {
  const out: Record<string, string> = {};
  const clean = queryString.replace(/^\?/, '');
  if (!clean) return out;
  for (const part of clean.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
    try {
      const k = decodeURIComponent(rawKey.replace(/\+/g, ' ')).trim();
      const v = decodeURIComponent(rawVal.replace(/\+/g, ' ')).trim();
      if (k) out[k] = v;
    } catch {
      // Ignore malformed percent-encoding segment
    }
  }
  return out;
}

/**
 * Engine-agnostic parser (works identically in Browser, Tauri WebView, and React Native Hermes) for:
 * 1) `nexuswan://enroll?server=http%3A%2F%2F192.168.100.104%3A8090&token=nxwe_xxx`
 * 2) `https://wan.example.com/...?token=nxwe_xxx`
 * 3) Bare `nxwe_xxx` one-time enrollment token combined with `fallbackServerUrl`
 */
export function parseEnrollInput(
  rawInput: string,
  fallbackServerUrl: string,
): { serverUrl: string; enrollToken: string } {
  const text = rawInput.trim();
  if (!text) {
    return { serverUrl: normalizeServerUrl(fallbackServerUrl), enrollToken: '' };
  }

  if (/^nexuswan:\/\//i.test(text)) {
    const qIdx = text.indexOf('?');
    if (qIdx >= 0) {
      const params = parseQueryParams(text.slice(qIdx + 1));
      return {
        serverUrl: normalizeServerUrl(params.server || fallbackServerUrl),
        enrollToken: (params.token || '').trim(),
      };
    }
  }

  if (/^https?:\/\//i.test(text)) {
    const qIdx = text.indexOf('?');
    if (qIdx >= 0) {
      const params = parseQueryParams(text.slice(qIdx + 1));
      if (params.token) {
        const originMatch = text.match(/^(https?:\/\/[^/?#]+)/i);
        const derivedOrigin = originMatch ? originMatch[1] : fallbackServerUrl;
        return {
          serverUrl: normalizeServerUrl(params.server || derivedOrigin),
          enrollToken: params.token.trim(),
        };
      }
    }
  }

  return {
    serverUrl: normalizeServerUrl(fallbackServerUrl),
    enrollToken: text,
  };
}

export function createScopedApiClient(
  serverUrl: string,
  accessToken?: string | null,
): NexusAPIClient {
  let token = accessToken ?? null;
  return new NexusAPIClient({
    baseUrl: normalizeServerUrl(serverUrl),
    credentials: 'omit',
    getAccessToken: () => token,
    onTokensUpdated: (next) => {
      token = next.access_token;
    },
  });
}

export function formatDurationClock(totalSeconds: number): string {
  const sec = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(sec / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  const rem = sec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(hrs)}:${pad(mins)}:${pad(rem)}`;
}
