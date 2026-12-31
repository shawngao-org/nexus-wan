import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import {
  generateLocalWireGuardKeyPair,
  toPublicTunnelSpec,
  type PublicTunnelSpec,
} from '@nexuswan/shared';

export { toPublicTunnelSpec, type PublicTunnelSpec };

export interface ClientHostInfo {
  device_name: string;
  device_os: string;
  app_version: string;
}

export interface DaemonStatusReport {
  running: boolean;
  version: string;
  connected: boolean;
  active_profile_id: string | null;
  active_network_name: string | null;
  interface_name: string | null;
  assigned_ip: string | null;
  binary_sha256?: string;
  capabilities?: string[];
  needs_upgrade?: boolean;
}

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

interface CommandErrorPayload {
  code?: string;
  message?: string;
}

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    ('__TAURI_INTERNALS__' in window || '__TAURI__' in window)
  );
}

function unwrapCommandError(err: unknown): Error {
  if (err instanceof Error) return err;
  if (typeof err === 'string') return new Error(err);
  if (err && typeof err === 'object') {
    const payload = err as CommandErrorPayload;
    if (payload.message) return new Error(payload.message);
  }
  return new Error('客户端底层调用异常');
}

async function callTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw unwrapCommandError(err);
  }
}

const PREVIEW_PUBKEYS_STORAGE = 'nxw_browser_preview_pubkeys_v1';

async function ensureBrowserPreviewPublicKey(profileId: string): Promise<string> {
  const raw = localStorage.getItem(PREVIEW_PUBKEYS_STORAGE);
  const map: Record<string, string> = raw ? (JSON.parse(raw) as Record<string, string>) : {};
  if (!map[profileId]) {
    const kp = await generateLocalWireGuardKeyPair();
    map[profileId] = kp.publicKey;
    localStorage.setItem(PREVIEW_PUBKEYS_STORAGE, JSON.stringify(map));
  }
  return map[profileId];
}

export const tauriBridge = {
  async getHostInfo(): Promise<ClientHostInfo> {
    if (!isTauriRuntime()) {
      const ua = navigator.userAgent.toLowerCase();
      const os = ua.includes('win') ? 'windows' : ua.includes('mac') ? 'macos' : 'linux';
      return {
        device_name: 'NexusWAN-Preview',
        device_os: os,
        app_version: '0.1.0',
      };
    }
    return callTauri<ClientHostInfo>('client_host_info');
  },

  async getDaemonStatus(): Promise<DaemonStatusReport> {
    if (!isTauriRuntime()) {
      return {
        running: false,
        version: '0.1.0',
        connected: false,
        active_profile_id: null,
        active_network_name: null,
        interface_name: null,
        assigned_ip: null,
      };
    }
    return callTauri<DaemonStatusReport>('daemon_status');
  },

  async installDaemon(): Promise<DaemonStatusReport> {
    if (!isTauriRuntime()) {
      throw new Error('当前处于浏览器预览环境，请在 Tauri 桌面客户端中启用特权守护服务');
    }
    return callTauri<DaemonStatusReport>('daemon_install');
  },

  async ensureKeypair(profileId: string): Promise<string> {
    if (!isTauriRuntime()) {
      return ensureBrowserPreviewPublicKey(profileId);
    }
    return callTauri<string>('keypair_ensure', { profileId });
  },

  async deleteKeypair(profileId: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await callTauri<boolean>('keypair_delete', { profileId });
  },

  async connectTunnel(profileId: string, spec: PublicTunnelSpec): Promise<DaemonStatusReport> {
    if (!isTauriRuntime()) {
      throw new Error('浏览器预览模式不支持创建系统虚拟网卡，请通过 Tauri 客户端运行');
    }
    return callTauri<DaemonStatusReport>('tunnel_connect', { profileId, spec });
  },

  async hotReloadTunnel(profileId: string, spec: PublicTunnelSpec): Promise<DaemonStatusReport> {
    if (!isTauriRuntime()) {
      return this.getDaemonStatus();
    }
    return callTauri<DaemonStatusReport>('tunnel_hot_reload', { profileId, spec });
  },

  async disconnectTunnel(): Promise<DaemonStatusReport> {
    if (!isTauriRuntime()) {
      return this.getDaemonStatus();
    }
    return callTauri<DaemonStatusReport>('tunnel_disconnect');
  },

  async getLiveMetrics(): Promise<TunnelLiveMetrics> {
    if (!isTauriRuntime()) {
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
    return callTauri<TunnelLiveMetrics>('tunnel_live_metrics');
  },

  async pingLanPeer(address: string): Promise<PeerPingResult> {
    if (!isTauriRuntime()) {
      return { address, reachable: false, latency_ms: null };
    }
    return callTauri<PeerPingResult>('ping_lan_peer', { address });
  },

  async showMainWindow(): Promise<void> {
    if (!isTauriRuntime()) return;
    await callTauri<void>('window_show');
  },

  async onTrayDisconnected(handler: (disconnectedProfileId: string | null) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) {
      return () => {};
    }
    return listen<string | null>('nexuswan://tray-disconnected', (event) =>
      handler(event.payload ?? null),
    );
  },

  async onTrayConnectRequested(handler: () => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) {
      return () => {};
    }
    return listen('nexuswan://tray-connect-requested', () => handler());
  },
};
