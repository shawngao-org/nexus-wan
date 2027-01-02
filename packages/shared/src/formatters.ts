import type { DriverType, PeerClientMode, TunnelTemplate } from './types';

export const GB_BYTES = 1024 * 1024 * 1024;

export function formatDriverBadge(driverType?: DriverType | string): string {
  if (driverType === 'headscale' || driverType === 'tailscale') return 'TAILSCALE';
  return (driverType || 'wireguard').toUpperCase();
}

export function formatClientModeLabel(mode?: PeerClientMode | string): string {
  if (mode === 'tauri_managed') return '客户端托管';
  if (mode === 'tailscale') return 'Tailscale 官方端';
  return '标准配置';
}

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;

export function formatBytes(bytes: number | null | undefined, decimals = 2): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1) return '< 1 B';
  const k = 1024;
  const idx = Math.max(
    0,
    Math.min(Math.floor(Math.log(bytes) / Math.log(k)), BYTE_UNITS.length - 1),
  );
  const val = bytes / Math.pow(k, idx);
  return `${val.toFixed(idx === 0 ? 0 : Math.max(0, decimals))} ${BYTE_UNITS[idx]}`;
}

export function formatThroughputBps(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec == null || !Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '0 B/s';
  return `${formatBytes(bytesPerSec, 1)}/s`;
}

export function formatRateLimitKbps(kbps: number | null | undefined): string {
  if (kbps == null || !Number.isFinite(kbps) || kbps <= 0) return '不限速';
  if (kbps >= 1024 && kbps % 1024 === 0) {
    return `${kbps / 1024} Mbps`;
  }
  if (kbps >= 1024) {
    return `${(kbps / 1024).toFixed(1)} Mbps`;
  }
  return `${Math.round(kbps)} Kbps`;
}

function formatTrimmedDecimal(value: number, maxFractionDigits = 3): string {
  if (!Number.isFinite(value) || value <= 0) return '0';
  return Number(value.toFixed(maxFractionDigits)).toString();
}

/** Converts Kbps to a lossless decimal Mbps input string (e.g. `512` -> `"0.5"`, `10240` -> `"10"`). */
export function kbpsToMbpsInput(kbps: number | null | undefined, emptyWhenNull = false): string {
  if (kbps == null) return emptyWhenNull ? '' : '0';
  if (!Number.isFinite(kbps) || kbps <= 0) return '0';
  return formatTrimmedDecimal(kbps / 1024, 3);
}

/** Converts a decimal Mbps input string back into integer Kbps. */
export function mbpsInputToKbps(input: string | number): number {
  const num = typeof input === 'number' ? input : Number(input);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return Math.max(0, Math.round(num * 1024));
}

/** Converts bytes to a lossless decimal GB input string (e.g. `536870912` -> `"0.5"`). */
export function bytesToGbInput(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return '0';
  return formatTrimmedDecimal(bytes / GB_BYTES, 3);
}

/** Converts a decimal GB input string back into integer bytes. */
export function gbInputToBytes(input: string | number): number {
  const num = typeof input === 'number' ? input : Number(input);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return Math.max(0, Math.round(num * GB_BYTES));
}

export function formatRelativeTime(isoString?: string | null, emptyLabel = '从未握手'): string {
  if (!isoString) return emptyLabel;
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

export function extractErrorMessage(
  err: unknown,
  fallback = '操作请求失败，请稍后重试',
): string {
  if (err instanceof Error && err.message) {
    return err.message;
  }
  if (typeof err === 'string' && err.trim()) {
    return err.trim();
  }
  if (err && typeof err === 'object' && 'message' in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === 'string' && msg.trim()) {
      return msg.trim();
    }
  }
  return fallback;
}

/**
 * Sanitizes untrusted external/admin-configured links (`icp_url`, `police_url`, client download links).
 * Permits ONLY `http://`, `https://`, or single-slash root-relative paths (`/downloads/...`),
 * blocking `javascript:`, `vbscript:`, `data:`, and protocol-relative `//` URLs.
 */
export function sanitizeHttpUrl(rawUrl: string | null | undefined, fallback = ''): string {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return fallback;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return fallback;
  }
  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.startsWith('/\\')) {
    return trimmed;
  }
  if (/^https?:\/\/[a-z0-9[\].:-]+(?:[/?#][^\s]*)?$/i.test(trimmed)) {
    return trimmed;
  }
  return fallback;
}

const SAFE_RASTER_DATA_IMAGE_RE =
  /^data:image\/(?:png|jpeg|jpg|webp|gif|x-icon|vnd\.microsoft\.icon);base64,[a-z0-9+/=\s]+$/i;

/**
 * Sanitizes custom logo / favicon URLs: permits `http(s)://`, root-relative `/...`, and raster `data:image/*;base64,...`
 * while strictly blocking `javascript:` and script-capable `data:image/svg+xml`.
 */
export function sanitizeImageUrl(rawUrl: string | null | undefined, fallback = ''): string {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return fallback;
  if (SAFE_RASTER_DATA_IMAGE_RE.test(trimmed)) {
    return trimmed;
  }
  return sanitizeHttpUrl(trimmed, fallback);
}

/** POSIX single-quotes an arbitrary value so shells perform zero `$VAR` / `$(...)` / backtick expansion. */
export function shellSingleQuote(value: string): string {
  const clean = value.replace(/[\r\n\0]+/g, '');
  return `'${clean.replace(/'/g, "'\\''")}'`;
}

function stripIniLineBreaks(raw: string): string {
  return raw.replace(/[\r\n\0]+/g, ' ').trim();
}

/**
 * Generates a standard WireGuard `.conf` file purely in local memory using the locally generated privateKey
 * and server-returned TunnelTemplate, preserving zero-trust key isolation and stripping INI line breaks.
 */
export function buildWireGuardConf(
  privateKeyBase64: string,
  peerName: string,
  tpl: TunnelTemplate,
): string {
  const safeName = stripIniLineBreaks(peerName);
  const safePriv = stripIniLineBreaks(privateKeyBase64);
  const safeAddrs = (tpl.address || []).map(stripIniLineBreaks).filter(Boolean);
  const safeDns = (tpl.dns || []).map(stripIniLineBreaks).filter(Boolean);
  const safeAllowed = (tpl.allowed_ips || []).map(stripIniLineBreaks).filter(Boolean);

  const lines: string[] = [
    `# NexusWAN WireGuard Configuration (${safeName})`,
    '[Interface]',
    `PrivateKey = ${safePriv}`,
    `Address = ${safeAddrs.join(', ')}`,
  ];
  if (safeDns.length > 0) {
    lines.push(`DNS = ${safeDns.join(', ')}`);
  }
  if (tpl.mtu > 0) {
    lines.push(`MTU = ${Math.trunc(tpl.mtu)}`);
  }
  lines.push(
    '',
    '[Peer]',
    `PublicKey = ${stripIniLineBreaks(tpl.server_public_key)}`,
  );
  if (tpl.preshared_key) {
    lines.push(`PresharedKey = ${stripIniLineBreaks(tpl.preshared_key)}`);
  }
  lines.push(
    `Endpoint = ${stripIniLineBreaks(tpl.endpoint)}`,
    `AllowedIPs = ${safeAllowed.join(', ')}`,
    `PersistentKeepalive = ${Math.trunc(tpl.persistent_keepalive || 25)}`,
    '',
  );
  return lines.join('\n');
}

export function isLocalOrPrivateHost(rawHostOrAuthority: string): boolean {
  const authority = rawHostOrAuthority.split('/')[0] || '';
  let host = '';
  if (authority.startsWith('[')) {
    host = authority.slice(1).split(']')[0] || '';
  } else {
    host = authority.split(':')[0] || '';
  }
  const lower = host.trim().toLowerCase();
  if (!lower) return false;
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower.endsWith('.local')) {
    return true;
  }
  if (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }
  const m = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return false;
  return (
    a === 127 ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

export function shouldDefaultToHttp(rawHostOrAuthority: string): boolean {
  const authority = rawHostOrAuthority.split('/')[0] || '';
  let host = '';
  let port = '';
  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx >= 0) {
      host = authority.slice(1, closeIdx);
      const tail = authority.slice(closeIdx + 1);
      port = tail.startsWith(':') ? tail.slice(1) : '';
    } else {
      host = authority;
    }
  } else {
    const colonCount = (authority.match(/:/g) || []).length;
    if (colonCount > 1) {
      host = authority;
    } else if (colonCount === 1) {
      const [h, p] = authority.split(':');
      host = h || '';
      port = p || '';
    } else {
      host = authority;
    }
  }

  const lower = host.trim().toLowerCase();
  if (!lower) return false;
  if (port === '443') return false;
  if (port === '80' || port === '8080' || port === '8090') return true;
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower.endsWith('.local')) {
    return true;
  }
  if (lower.includes(':')) {
    // Bare or bracketed IPv6 literal
    return true;
  }
  const m = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  return (
    Number(m[1]) <= 255 &&
    Number(m[2]) <= 255 &&
    Number(m[3]) <= 255 &&
    Number(m[4]) <= 255
  );
}

export function normalizeAgentStreamUrl(rawBaseOrStream: string): string {
  let cleaned = rawBaseOrStream.replace(/[\r\n\0]+/g, '').trim().replace(/\/+$/, '');
  cleaned = cleaned.replace(/\/api\/v1\/agent\/stream$/, '').replace(/\/+$/, '');
  if (!cleaned) {
    return 'ws://localhost:8080/api/v1/agent/stream';
  }
  if (cleaned.startsWith('https://')) {
    cleaned = `wss://${cleaned.slice('https://'.length)}`;
  } else if (cleaned.startsWith('http://')) {
    cleaned = `ws://${cleaned.slice('http://'.length)}`;
  } else if (!cleaned.startsWith('ws://') && !cleaned.startsWith('wss://')) {
    cleaned = `${shouldDefaultToHttp(cleaned) ? 'ws' : 'wss'}://${cleaned}`;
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
  const image =
    (params.agentImage || 'ghcr.io/nexuswan/nexuswan-agent:latest')
      .replace(/[\r\n\0]+/g, '')
      .trim() || 'ghcr.io/nexuswan/nexuswan-agent:latest';
  const rawPorts = (params.udpPortRange || '51820-51830').trim();
  const ports = /^\d{1,5}(?:-\d{1,5})?$/.test(rawPorts) ? rawPorts : '51820-51830';
  const safeNodeName = stripIniLineBreaks(params.nodeName);

  const dockerRun = [
    'docker run -d --name nexuswan-agent --restart unless-stopped \\',
    '  --cap-add NET_ADMIN --cap-add NET_RAW \\',
    '  --device /dev/net/tun:/dev/net/tun \\',
    '  --sysctl net.ipv4.ip_forward=1 \\',
    '  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\',
    `  -p ${ports}:${ports}/udp \\`,
    `  -p ${ports}:${ports}/tcp \\`,
    '  -v nexuswan_agent_state:/var/lib/nexuswan-agent \\',
    `  -e NEXUS_SERVER_URL=${shellSingleQuote(streamUrl)} \\`,
    `  -e NEXUS_NODE_TOKEN=${shellSingleQuote(params.nodeToken)} \\`,
    `  ${shellSingleQuote(image)}`,
  ].join('\n');

  const dockerCompose = [
    `# NexusWAN Edge Agent (${safeNodeName})`,
    'services:',
    '  nexuswan-agent:',
    `    image: ${JSON.stringify(image)}`,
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
