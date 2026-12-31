import { NativeEventEmitter, NativeModules, StatusBar } from 'react-native';
import type { PublicTunnelSpec } from '@nexuswan/shared';

export interface MobileHostInfo {
  device_name: string;
  device_os: string;
  app_version: string;
}

export interface SafeAreaInsets {
  top: number;
  bottom: number;
  left: number;
  right: number;
}

export interface VpnStatusReport {
  prepared: boolean;
  connected: boolean;
  active_profile_id: string | null;
  active_network_name: string | null;
  interface_name: string | null;
  assigned_ip: string | null;
  last_error: string | null;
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

interface NativeNexusWanVpnSpec {
  getHostInfo(): Promise<MobileHostInfo>;
  getWindowInsetsSync(): SafeAreaInsets;
  getWindowInsets(): Promise<SafeAreaInsets>;
  setSystemBarsAppearance(isDarkTheme: boolean): void;
  getVpnStatus(): Promise<VpnStatusReport>;
  prepareVpn(): Promise<boolean>;
  ensureKeypair(profileId: string): Promise<string>;
  deleteKeypair(profileId: string): Promise<boolean>;
  connectTunnel(profileId: string, specJson: string): Promise<VpnStatusReport>;
  hotReloadTunnel(profileId: string, specJson: string): Promise<VpnStatusReport>;
  disconnectTunnel(): Promise<VpnStatusReport>;
  getLiveMetrics(): Promise<TunnelLiveMetrics>;
  pingLanPeer(address: string): Promise<PeerPingResult>;
  storageGet(key: string): Promise<string | null>;
  storageSet(key: string, value: string | null): Promise<boolean>;
  clipboardRead(): Promise<string>;
  clipboardWrite(text: string): Promise<boolean>;
  addListener(eventName: string): void;
  removeListeners(count: number): void;
}

const RawModule = NativeModules.NexusWanVpn as NativeNexusWanVpnSpec | undefined;
const emitter = RawModule ? new NativeEventEmitter(NativeModules.NexusWanVpn) : null;

function requireModule(): NativeNexusWanVpnSpec {
  if (!RawModule) {
    throw new Error('未加载原生 VPN 模块 (NexusWanVpn)');
  }
  return RawModule;
}

function normalizeError(err: unknown): Error {
  if (err instanceof Error) return err;
  if (typeof err === 'string') return new Error(err);
  if (err && typeof err === 'object' && 'message' in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === 'string' && msg.trim()) return new Error(msg);
  }
  return new Error('客户端底层调用失败');
}

function fallbackInsets(): SafeAreaInsets {
  return {
    top: Math.max(StatusBar.currentHeight ?? 32, 32),
    bottom: 18,
    left: 0,
    right: 0,
  };
}

export const vpnBridge = {
  async getHostInfo(): Promise<MobileHostInfo> {
    try {
      return await requireModule().getHostInfo();
    } catch {
      return {
        device_name: 'Android-Device',
        device_os: 'android',
        app_version: '0.1.0',
      };
    }
  },

  getWindowInsetsSync(): SafeAreaInsets {
    try {
      const raw = RawModule?.getWindowInsetsSync?.();
      if (raw && typeof raw.top === 'number') {
        return raw;
      }
    } catch {
      // Fallback below
    }
    return fallbackInsets();
  },

  async getWindowInsets(): Promise<SafeAreaInsets> {
    try {
      return await requireModule().getWindowInsets();
    } catch {
      return fallbackInsets();
    }
  },

  setSystemBarsAppearance(isDarkTheme: boolean): void {
    try {
      RawModule?.setSystemBarsAppearance?.(isDarkTheme);
    } catch {
      // Ignore on unsupported hosts
    }
  },

  async getVpnStatus(): Promise<VpnStatusReport> {
    try {
      return await requireModule().getVpnStatus();
    } catch {
      return {
        prepared: false,
        connected: false,
        active_profile_id: null,
        active_network_name: null,
        interface_name: null,
        assigned_ip: null,
        last_error: null,
      };
    }
  },

  async prepareVpn(): Promise<boolean> {
    try {
      return await requireModule().prepareVpn();
    } catch (err) {
      throw normalizeError(err);
    }
  },

  async ensureKeypair(profileId: string): Promise<string> {
    try {
      return await requireModule().ensureKeypair(profileId);
    } catch (err) {
      throw normalizeError(err);
    }
  },

  async deleteKeypair(profileId: string): Promise<void> {
    try {
      await requireModule().deleteKeypair(profileId);
    } catch {
      // Non-fatal cleanup
    }
  },

  async connectTunnel(profileId: string, spec: PublicTunnelSpec): Promise<VpnStatusReport> {
    try {
      const mod = requireModule();
      await mod.prepareVpn();
      return await mod.connectTunnel(profileId, JSON.stringify(spec));
    } catch (err) {
      throw normalizeError(err);
    }
  },

  async hotReloadTunnel(profileId: string, spec: PublicTunnelSpec): Promise<VpnStatusReport> {
    try {
      return await requireModule().hotReloadTunnel(profileId, JSON.stringify(spec));
    } catch (err) {
      throw normalizeError(err);
    }
  },

  async disconnectTunnel(): Promise<VpnStatusReport> {
    try {
      return await requireModule().disconnectTunnel();
    } catch (err) {
      throw normalizeError(err);
    }
  },

  async getLiveMetrics(): Promise<TunnelLiveMetrics> {
    try {
      return await requireModule().getLiveMetrics();
    } catch {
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
  },

  async pingLanPeer(address: string): Promise<PeerPingResult> {
    try {
      return await requireModule().pingLanPeer(address);
    } catch {
      return { address, reachable: false, latency_ms: null };
    }
  },

  async storageGet(key: string): Promise<string | null> {
    try {
      return await requireModule().storageGet(key);
    } catch {
      return null;
    }
  },

  async storageSet(key: string, value: string | null): Promise<void> {
    try {
      await requireModule().storageSet(key, value);
    } catch {
      // Ignore transient write errors
    }
  },

  async clipboardRead(): Promise<string> {
    try {
      return await requireModule().clipboardRead();
    } catch {
      return '';
    }
  },

  async clipboardWrite(text: string): Promise<boolean> {
    try {
      return await requireModule().clipboardWrite(text);
    } catch {
      return false;
    }
  },

  onStateChanged(listener: (status: VpnStatusReport) => void): () => void {
    if (!emitter) return () => {};
    const sub = emitter.addListener('NexusWanVpnStateChanged', (payload: VpnStatusReport) => {
      listener(payload);
    });
    return () => sub.remove();
  },

  onInsetsChanged(listener: (insets: SafeAreaInsets) => void): () => void {
    if (!emitter) return () => {};
    const sub = emitter.addListener('NexusWanInsetsChanged', (payload: SafeAreaInsets) => {
      listener(payload);
    });
    return () => sub.remove();
  },
};
