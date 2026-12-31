import type { DriverType, PeerClientMode, TunnelTemplate } from './types';

export function formatDriverBadge(driverType?: DriverType | string): string {
  if (driverType === 'headscale') return 'TAILSCALE';
  return (driverType || 'wireguard').toUpperCase();
}

export function formatClientModeLabel(mode?: PeerClientMode | string): string {
  if (mode === 'tauri_managed') return '客户端托管';
  if (mode === 'tailscale') return 'Tailscale 官方端';
  return '标准配置';
}

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;

export function formatBytes(bytes: number | null | undefined, decimals = 2): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), BYTE_UNITS.length - 1);
  const val = bytes / Math.pow(k, idx);
  return `${val.toFixed(idx === 0 ? 0 : decimals)} ${BYTE_UNITS[idx]}`;
}

export function formatThroughputBps(bytesPerSec: number | null | undefined): string {
  if (!bytesPerSec || bytesPerSec <= 0) return '0 B/s';
  return `${formatBytes(bytesPerSec, 1)}/s`;
}

export function formatRateLimitKbps(kbps: number | null | undefined): string {
  if (!kbps || kbps <= 0) return '不限速';
  if (kbps >= 1024 && kbps % 1024 === 0) {
    return `${kbps / 1024} Mbps`;
  }
  if (kbps >= 1024) {
    return `${(kbps / 1024).toFixed(1)} Mbps`;
  }
  return `${kbps} Kbps`;
}

export function formatRelativeTime(isoString?: string | null): string {
  if (!isoString) return '从未握手';
  const target = new Date(isoString).getTime();
  if (Number.isNaN(target)) return '未知';
  const diffSec = Math.floor((Date.now() - target) / 1000);
  if (diffSec < 5) return '刚刚';
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function formatDateTime(isoString?: string | null): string {
  if (!isoString) return '永久有效';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Generates a standard WireGuard `.conf` file purely in local memory using the locally generated privateKey
 * and server-returned TunnelTemplate, preserving zero-trust key isolation.
 */
export function buildWireGuardConf(
  privateKeyBase64: string,
  peerName: string,
  tpl: TunnelTemplate,
): string {
  const lines: string[] = [
    `# NexusWAN WireGuard Configuration (${peerName})`,
    '[Interface]',
    `PrivateKey = ${privateKeyBase64}`,
    `Address = ${tpl.address.join(', ')}`,
  ];
  if (tpl.dns && tpl.dns.length > 0) {
    lines.push(`DNS = ${tpl.dns.join(', ')}`);
  }
  if (tpl.mtu > 0) {
    lines.push(`MTU = ${tpl.mtu}`);
  }
  lines.push(
    '',
    '[Peer]',
    `PublicKey = ${tpl.server_public_key}`,
  );
  if (tpl.preshared_key) {
    lines.push(`PresharedKey = ${tpl.preshared_key}`);
  }
  lines.push(
    `Endpoint = ${tpl.endpoint}`,
    `AllowedIPs = ${tpl.allowed_ips.join(', ')}`,
    `PersistentKeepalive = ${tpl.persistent_keepalive || 25}`,
    '',
  );
  return lines.join('\n');
}

export function normalizeAgentStreamUrl(rawBaseOrStream: string): string {
  let cleaned = rawBaseOrStream.trim().replace(/\/+$/, '');
  cleaned = cleaned.replace(/\/api\/v1\/agent\/stream$/, '').replace(/\/+$/, '');
  if (!cleaned) {
    return 'ws://localhost:8080/api/v1/agent/stream';
  }
  if (cleaned.startsWith('https://')) {
    cleaned = `wss://${cleaned.slice('https://'.length)}`;
  } else if (cleaned.startsWith('http://')) {
    cleaned = `ws://${cleaned.slice('http://'.length)}`;
  } else if (!cleaned.startsWith('ws://') && !cleaned.startsWith('wss://')) {
    const isLocal = cleaned.startsWith('localhost') || cleaned.startsWith('127.');
    cleaned = `${isLocal ? 'ws' : 'wss'}://${cleaned}`;
  }
  return `${cleaned}/api/v1/agent/stream`;
}

export function buildAgentDeploySnippets(params: {
  nodeName: string;
  serverAddress: string;
  nodeToken: string;
  agentImage?: string;
  udpPortRange?: string;
}): { streamUrl: string; dockerRun: string; dockerCompose: string } {
  const streamUrl = normalizeAgentStreamUrl(params.serverAddress);
  const image = (params.agentImage || 'ghcr.io/nexuswan/nexuswan-agent:latest').trim();
  const ports = (params.udpPortRange || '51820-51830').trim();

  const dockerRun = [
    'docker run -d --name nexuswan-agent --restart unless-stopped \\',
    '  --cap-add NET_ADMIN --cap-add NET_RAW \\',
    '  --device /dev/net/tun:/dev/net/tun \\',
    '  --sysctl net.ipv4.ip_forward=1 \\',
    '  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\',
    `  -p ${ports}:${ports}/udp \\`,
    `  -p ${ports}:${ports}/tcp \\`,
    '  -v nexuswan_agent_state:/var/lib/nexuswan-agent \\',
    `  -e NEXUS_SERVER_URL=${JSON.stringify(streamUrl)} \\`,
    `  -e NEXUS_NODE_TOKEN=${JSON.stringify(params.nodeToken)} \\`,
    `  ${image}`,
  ].join('\n');

  const dockerCompose = [
    `# NexusWAN Edge Agent (${params.nodeName})`,
    'services:',
    '  nexuswan-agent:',
    `    image: ${image}`,
    '    container_name: nexuswan-agent',
    '    restart: unless-stopped',
    '    cap_add: [NET_ADMIN, NET_RAW]',
    '    devices:',
    '      - /dev/net/tun:/dev/net/tun',
    '    sysctls:',
    '      - net.ipv4.ip_forward=1',
    '      - net.ipv4.conf.all.src_valid_mark=1',
    '    ports:',
    `      - "${ports}:${ports}/udp"`,
    `      - "${ports}:${ports}/tcp"`,
    '    volumes:',
    '      - agent_state:/var/lib/nexuswan-agent',
    '    environment:',
    `      NEXUS_SERVER_URL: ${JSON.stringify(streamUrl)}`,
    `      NEXUS_NODE_TOKEN: ${JSON.stringify(params.nodeToken)}`,
    'volumes:',
    '  agent_state:',
    '',
  ].join('\n');

  return { streamUrl, dockerRun, dockerCompose };
}
