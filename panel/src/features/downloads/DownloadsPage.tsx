import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Container,
  Copy,
  Download,
  Laptop,
  Monitor,
  QrCode,
  Settings2,
  Smartphone,
  Terminal,
} from 'lucide-react';
import {
  NEXUSWAN_VERSION,
  Privileges,
  sanitizeHttpUrl,
  shellSingleQuote,
  type ClientDownloadItem,
  type ClientDownloadPlatform,
  type ClientDownloadsConfig,
} from '@nexuswan/shared';
import {
  Badge,
  Button,
  Card,
  CopySnippet,
  Modal,
  QRCodePanel,
  Skeleton,
  Tabs,
  copyToClipboard,
  usePermission,
  useToast,
} from '@nexuswan/ui';
import { PageHeader, extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';
import { ClientDownloadsEditor } from './ClientDownloadsEditor';

type PlatformTab = 'all' | 'linux' | 'windows' | 'macos' | 'android';
type LinuxDistroTab = 'debian_ubuntu' | 'openwrt' | 'docker';
type DockerModeTab = 'compose' | 'run';

function detectVisitorPlatform(): ClientDownloadPlatform | null {
  if (typeof navigator === 'undefined') return null;
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('android')) return 'android';
  if (ua.includes('mac os') || ua.includes('macintosh')) return 'macos';
  if (ua.includes('windows')) return 'windows';
  if (ua.includes('linux')) return 'linux';
  return null;
}

function resolveFullDownloadUrl(rawUrl: string, origin: string): string {
  const safe = sanitizeHttpUrl(rawUrl);
  if (!safe) return '';
  if (safe.startsWith('/')) {
    return `${origin.replace(/\/$/, '')}${safe}`;
  }
  return safe;
}

function extractFilename(url: string, fallback: string): string {
  try {
    const clean = url.split('?')[0].split('#')[0];
    const last = decodeURIComponent(clean.substring(clean.lastIndexOf('/') + 1));
    const safeName = last.replace(/[^a-zA-Z0-9._+-]/g, '');
    return safeName && safeName !== '.' && safeName !== '..' ? safeName : fallback;
  } catch {
    return fallback;
  }
}

function DownloadItemRow({
  item,
  origin,
  onShowQr,
}: {
  item: ClientDownloadItem;
  origin: string;
  onShowQr?: (url: string, title: string) => void;
}) {
  const toast = useToast();
  const fullUrl = resolveFullDownloadUrl(item.url, origin);
  const configured = Boolean(fullUrl);

  const handleCopyUrl = async () => {
    if (!fullUrl) return;
    const ok = await copyToClipboard(fullUrl);
    if (ok) toast.success('下载链接已复制');
  };

  const handleCopySha = async () => {
    if (!item.sha256) return;
    const ok = await copyToClipboard(item.sha256);
    if (ok) toast.success('SHA256 校验值已复制');
  };

  return (
    <div className="flex flex-col justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 sm:flex-row sm:items-center dark:border-zinc-800 dark:bg-zinc-950/60">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
            {item.label}
          </span>
          <Badge tone="neutral">{item.format}</Badge>
          {item.version && <Badge tone="accent">v{item.version}</Badge>}
        </div>
        {item.sha256 && (
          <button
            type="button"
            onClick={handleCopySha}
            className="block max-w-full truncate font-mono text-[11px] text-zinc-400 hover:text-indigo-500"
            title="点击复制完整 SHA256"
          >
            SHA256: {item.sha256}
          </button>
        )}
      </div>

      <div className="flex w-full shrink-0 flex-wrap items-center gap-2 sm:w-auto sm:justify-end">
        {configured ? (
          <>
            <Button variant="secondary" size="sm" onClick={handleCopyUrl} title="复制直链地址">
              <Copy className="h-3.5 w-3.5" />
              <span>复制链接</span>
            </Button>
            {onShowQr && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => onShowQr(fullUrl, `${item.label} (${item.arch})`)}
              >
                <QrCode className="h-3.5 w-3.5" />
                <span>扫码下载</span>
              </Button>
            )}
            <a
              href={fullUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex h-8 flex-1 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg bg-indigo-600 px-3 text-xs font-medium text-white shadow-xs transition-all hover:bg-indigo-500 active:scale-[0.98] sm:flex-none"
            >
              <Download className="h-3.5 w-3.5" />
              <span>下载</span>
            </a>
          </>
        ) : (
          <Badge tone="neutral">暂未配置下载链接</Badge>
        )}
      </div>
    </div>
  );
}

export function DownloadsPage() {
  const { api } = useAuth();
  const { can } = usePermission();
  const toast = useToast();

  const canModifySys = can('/system', Privileges.SysModify);
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:8090';
  const detectedPlatform = useMemo(() => detectVisitorPlatform(), []);

  const [config, setConfig] = useState<ClientDownloadsConfig | null>(null);
  const [loading, setLoading] = useState(true);
  const [platformTab, setPlatformTab] = useState<PlatformTab>('all');
  const [linuxTab, setLinuxTab] = useState<LinuxDistroTab>('debian_ubuntu');
  const [dockerMode, setDockerMode] = useState<DockerModeTab>('compose');

  // Modals
  const [editModalOpen, setEditModalOpen] = useState(false);
  const [qrModal, setQrModal] = useState<{ url: string; title: string } | null>(null);

  const loadDownloads = useCallback(async () => {
    try {
      const res = await api.getClientDownloads();
      setConfig(res);
    } catch (err) {
      toast.error('读取客户端下载列表失败', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [api, toast]);

  useEffect(() => {
    loadDownloads();
  }, [loadDownloads]);

  const items = config?.items || [];
  const dockerImage = (
    config?.docker_client_image || 'ghcr.io/nexuswan/nexuswan-client:latest'
  )
    .replace(/[\r\n\0]+/g, '')
    .trim();

  // Partition items cleanly by platform & architecture
  const debX64 = items.filter((i) => i.platform === 'linux' && i.variant === 'debian_ubuntu' && i.arch.includes('x64'));
  const debArm64 = items.filter((i) => i.platform === 'linux' && i.variant === 'debian_ubuntu' && !i.arch.includes('x64'));
  const openwrtX64 = items.filter((i) => i.platform === 'linux' && i.variant === 'openwrt' && i.arch.includes('x64'));
  const openwrtArm64 = items.filter((i) => i.platform === 'linux' && i.variant === 'openwrt' && !i.arch.includes('x64'));
  const windowsX64 = items.filter((i) => i.platform === 'windows');
  const macArm64 = items.filter((i) => i.platform === 'macos' && i.arch.includes('ARM64'));
  const macIntel = items.filter((i) => i.platform === 'macos' && !i.arch.includes('ARM64'));
  const androidArm64 = items.filter((i) => i.platform === 'android');

  // Dynamic CLI command helpers
  const debCliX64Url = resolveFullDownloadUrl(
    items.find((i) => i.id === 'linux-deb-cli-x64')?.url || '',
    origin,
  );
  const debCliFilename = extractFilename(
    debCliX64Url,
    `nexuswan-cli_${NEXUSWAN_VERSION}_amd64.deb`,
  );

  const debianQuickInstallCmd = useMemo(() => {
    const dlLine = debCliX64Url
      ? `curl -fLO ${shellSingleQuote(debCliX64Url)}\nsudo dpkg -i ${shellSingleQuote(debCliFilename)}`
      : `# 下载对应架构的 .deb 安装包后执行：\nsudo dpkg -i nexuswan-cli_*.deb`;
    return `${dlLine}\n\n# 方式 1：使用面板生成的接入链接一键入网（自动开启开机自连）\nsudo nexuswan join 'nexuswan://enroll?server=...'\n\n# 方式 2：使用面板账号密码登录选网\nsudo nexuswan login --server ${shellSingleQuote(origin)} --user <用户名>`;
  }, [debCliFilename, debCliX64Url, origin]);

  const openwrtQuickInstallCmd = useMemo(() => {
    const owX64Url = resolveFullDownloadUrl(
      items.find((i) => i.id === 'linux-openwrt-x64')?.url || '',
      origin,
    );
    const owFile = extractFilename(owX64Url, 'nexuswan-cli-linux.tar.gz');
    if (owFile.endsWith('.ipk')) {
      const targetUrl = owX64Url || 'https://.../nexuswan.ipk';
      return `opkg update && opkg install kmod-tun ip-full\nwget -O /tmp/${owFile} ${shellSingleQuote(targetUrl)}\nopkg install /tmp/${owFile}\n\n# 注册并启动专网连接\nnexuswan join 'nexuswan://enroll?server=...'`;
    }
    const targetUrl = owX64Url || `${origin}/downloads/openwrt/nexuswan-cli.tar.gz`;
    return `# 1. 确保已安装 TUN 虚拟网卡模块\nopkg update && opkg install kmod-tun ip-full ca-bundle\n\n# 2. 下载并解压静态二进制至系统目录\nwget -O /tmp/${owFile} ${shellSingleQuote(targetUrl)}\ntar -xzf /tmp/${owFile} -C /tmp/\ninstall -m 0755 /tmp/nexuswan /usr/bin/nexuswan\ninstall -m 0755 /tmp/nexuswan-daemon /usr/sbin/nexuswan-daemon\n\n# 3. 写入 OpenWrt procd 开机自启服务并启动\ncat << 'EOF' > /etc/init.d/nexuswan\n#!/bin/sh /etc/rc.common\nSTART=95\nUSE_PROCD=1\nstart_service() {\n  procd_open_instance\n  procd_set_param command /usr/sbin/nexuswan-daemon\n  procd_set_param respawn\n  procd_close_instance\n}\nEOF\nchmod +x /etc/init.d/nexuswan && /etc/init.d/nexuswan enable && /etc/init.d/nexuswan start\n\n# 4. 使用接入链接一键入网\nnexuswan join 'nexuswan://enroll?server=...'`;
  }, [items, origin]);

  const dockerHostSnippet = useMemo(() => {
    if (dockerMode === 'compose') {
      return `services:\n  nexuswan-client:\n    image: ${JSON.stringify(dockerImage)}\n    container_name: nexuswan-client\n    restart: unless-stopped\n    network_mode: host\n    cap_add:\n      - NET_ADMIN\n      - NET_RAW\n    devices:\n      - /dev/net/tun:/dev/net/tun\n    volumes:\n      - nexuswan_state:/var/lib/nexuswan\n    environment:\n      # 可选：首次启动自动核销一次性接入链接并建立隧道\n      NEXUS_ENROLL_URI: "nexuswan://enroll?server=..."\n\nvolumes:\n  nexuswan_state:`;
    }
    return `docker run -d \\\n  --name nexuswan-client \\\n  --restart unless-stopped \\\n  --network host \\\n  --cap-add NET_ADMIN \\\n  --cap-add NET_RAW \\\n  --device /dev/net/tun:/dev/net/tun \\\n  -v nexuswan_state:/var/lib/nexuswan \\\n  -e NEXUS_ENROLL_URI="nexuswan://enroll?server=..." \\\n  ${shellSingleQuote(dockerImage)}`;
  }, [dockerImage, dockerMode]);

  const dockerBridgeGatewaySnippet = useMemo(() => {
    if (dockerMode === 'compose') {
      return `services:\n  nexuswan-client:\n    image: ${JSON.stringify(dockerImage)}\n    container_name: nexuswan-client\n    hostname: nexuswan-docker\n    restart: unless-stopped\n    cap_add:\n      - NET_ADMIN\n      - NET_RAW\n    devices:\n      - /dev/net/tun:/dev/net/tun\n    volumes:\n      - nexuswan_state:/var/lib/nexuswan\n    environment:\n      NEXUS_ENROLL_URI: "nexuswan://enroll?server=..."\n\nvolumes:\n  nexuswan_state:`;
    }
    return `docker run -d \\\n  --name nexuswan-client \\\n  --hostname nexuswan-docker \\\n  --restart unless-stopped \\\n  --cap-add NET_ADMIN \\\n  --cap-add NET_RAW \\\n  --device /dev/net/tun:/dev/net/tun \\\n  -v nexuswan_state:/var/lib/nexuswan \\\n  -e NEXUS_ENROLL_URI="nexuswan://enroll?server=..." \\\n  ${shellSingleQuote(dockerImage)}`;
  }, [dockerImage, dockerMode]);

  const dockerOpsCommands = `# 查看容器内守护进程、分配虚拟 IP、实时速率与子网路由状态\ndocker exec nexuswan-client nexuswan status\n\n# 若启动容器时未配置 NEXUS_ENROLL_URI，可随时在运行中手动接入专网\ndocker exec nexuswan-client nexuswan join 'nexuswan://enroll?server=...'\n\n# 或使用面板账号密码交互式登录选网（支持两步验证）\ndocker exec -it nexuswan-client nexuswan login --server ${shellSingleQuote(origin)} --user <用户名>\n\n# 探测同专网其他在线设备连通性与延迟\ndocker exec nexuswan-client nexuswan peers --ping`;

  const showLinux = platformTab === 'all' || platformTab === 'linux';
  const showMacos = platformTab === 'all' || platformTab === 'macos';
  const showWindows = platformTab === 'all' || platformTab === 'windows';
  const showAndroid = platformTab === 'all' || platformTab === 'android';

  return (
    <div className="space-y-6">
      <PageHeader
        title="客户端下载"
        actions={
          canModifySys && config ? (
            <Button size="sm" onClick={() => setEditModalOpen(true)}>
              <Settings2 className="h-3.5 w-3.5" />
              <span>自定义下载链接</span>
            </Button>
          ) : undefined
        }
      />

      <Tabs<PlatformTab>
        tabs={[
          { key: 'all', label: '全部平台' },
          {
            key: 'linux',
            label: 'Linux & Docker',
            badge: detectedPlatform === 'linux' ? '当前设备' : undefined,
          },
          {
            key: 'windows',
            label: 'Windows',
            badge: detectedPlatform === 'windows' ? '当前设备' : undefined,
          },
          {
            key: 'macos',
            label: 'macOS',
            badge: detectedPlatform === 'macos' ? '当前设备' : undefined,
          },
          {
            key: 'android',
            label: 'Android',
            badge: detectedPlatform === 'android' ? '当前设备' : undefined,
          },
        ]}
        activeKey={platformTab}
        onChange={setPlatformTab}
      />

      {loading ? (
        <div className="grid gap-6 lg:grid-cols-2">
          <Skeleton className="h-64 rounded-2xl" />
          <Skeleton className="h-64 rounded-2xl" />
        </div>
      ) : (
        <div className="space-y-6">
          {/* Linux & Docker Full-Width Card */}
          {showLinux && (
            <Card className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
                    <Terminal className="h-4.5 w-4.5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-50">
                        Linux 客户端与容器部署
                      </h2>
                      <Badge tone="neutral">x64 / ARM64</Badge>
                    </div>
                  </div>
                </div>

                <Tabs<LinuxDistroTab>
                  tabs={[
                    { key: 'debian_ubuntu', label: 'Debian / Ubuntu' },
                    { key: 'openwrt', label: 'OpenWrt' },
                    { key: 'docker', label: 'Docker 容器' },
                  ]}
                  activeKey={linuxTab}
                  onChange={setLinuxTab}
                />
              </div>

              {linuxTab === 'debian_ubuntu' && (
                <div className="space-y-4">
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                        <span>x64 架构</span>
                        <Badge tone="accent">amd64 / x86_64</Badge>
                      </div>
                      {debX64.map((item) => (
                        <DownloadItemRow key={item.id} item={item} origin={origin} />
                      ))}
                    </div>

                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                        <span>ARM 架构</span>
                        <Badge tone="accent">arm64 / aarch64</Badge>
                      </div>
                      {debArm64.map((item) => (
                        <DownloadItemRow key={item.id} item={item} origin={origin} />
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2 border-t border-zinc-200/70 pt-4 dark:border-zinc-800">
                    <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                      命令行安装与快速入网
                    </span>
                    <CopySnippet code={debianQuickInstallCmd} />
                  </div>
                </div>
              )}

              {linuxTab === 'openwrt' && (
                <div className="space-y-4">
                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                        <span>x64 软路由</span>
                        <Badge tone="accent">x86_64</Badge>
                      </div>
                      {openwrtX64.map((item) => (
                        <DownloadItemRow key={item.id} item={item} origin={origin} />
                      ))}
                    </div>

                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                        <span>ARM 软路由</span>
                        <Badge tone="accent">arm / aarch64</Badge>
                      </div>
                      {openwrtArm64.map((item) => (
                        <DownloadItemRow key={item.id} item={item} origin={origin} />
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2 border-t border-zinc-200/70 pt-4 dark:border-zinc-800">
                    <span className="text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                      OpenWrt 安装与自启服务配置
                    </span>
                    <CopySnippet code={openwrtQuickInstallCmd} />
                  </div>
                </div>
              )}

              {linuxTab === 'docker' && (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 px-3.5 py-3 sm:px-4 dark:border-zinc-800 dark:bg-zinc-950/60">
                    <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
                      <Container className="h-4 w-4 shrink-0 text-indigo-500" />
                      <span className="font-medium text-zinc-700 dark:text-zinc-300">客户端镜像：</span>
                      <code className="break-all rounded bg-white px-2 py-0.5 font-mono text-zinc-900 dark:bg-zinc-900 dark:text-zinc-100">
                        {dockerImage}
                      </code>
                      <Badge tone="success">支持 amd64 & arm64</Badge>
                    </div>

                    <Tabs<DockerModeTab>
                      tabs={[
                        { key: 'compose', label: 'Docker Compose' },
                        { key: 'run', label: 'Docker Run' },
                      ]}
                      activeKey={dockerMode}
                      onChange={setDockerMode}
                    />
                  </div>

                  <div className="grid gap-5 lg:grid-cols-2">
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                          方案一：宿主机网络模式（推荐服务器 / NAS 本机直通）
                        </span>
                        <Badge tone="accent">host 网络</Badge>
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        容器直接在宿主机创建虚拟网卡并维护专网路由，宿主机与容器内所有服务均可直接通过专网 IP 互访。
                      </p>
                      <CopySnippet code={dockerHostSnippet} />
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                          方案二：独立容器 / 局域网旁路子网网关模式
                        </span>
                        <Badge tone="neutral">零宿主机路由改动</Badge>
                      </div>
                      <p className="text-xs text-zinc-500 dark:text-zinc-400">
                        固定 <code className="font-mono">hostname</code> 确保升级容器后本地加密凭证持续有效；内置用户态子网转发，无需宿主机开启内核转发即可打通局域网段。
                      </p>
                      <CopySnippet code={dockerBridgeGatewaySnippet} />
                    </div>
                  </div>

                  <div className="space-y-2 border-t border-zinc-200/70 pt-4 dark:border-zinc-800">
                    <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                      容器日常运维与入网命令
                    </span>
                    <CopySnippet code={dockerOpsCommands} />
                  </div>
                </div>
              )}
            </Card>
          )}

          {/* macOS Card (Apple Silicon ARM64 & Intel x86_64) */}
          {showMacos && (
            <Card className="space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
                  <Laptop className="h-4.5 w-4.5" />
                </div>
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-50">macOS 客户端</h2>
                  <Badge tone="neutral">Apple Silicon / Intel</Badge>
                </div>
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <div className="space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                    <span>Apple Silicon 芯片</span>
                    <Badge tone="accent">ARM64</Badge>
                  </div>
                  {macArm64.map((item) => (
                    <DownloadItemRow key={item.id} item={item} origin={origin} />
                  ))}
                </div>

                <div className="space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-zinc-700 dark:text-zinc-300">
                    <span>Intel 芯片</span>
                    <Badge tone="accent">x86_64</Badge>
                  </div>
                  {macIntel.map((item) => (
                    <DownloadItemRow key={item.id} item={item} origin={origin} />
                  ))}
                </div>
              </div>
            </Card>
          )}

          {/* Windows (x64) & Android (arm64-v8a) Grid */}
          {(showWindows || showAndroid) && (
            <div className="grid gap-6 lg:grid-cols-2">
              {showWindows && (
                <Card className="space-y-4">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
                      <Monitor className="h-4.5 w-4.5" />
                    </div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-50">
                        Windows 客户端
                      </h2>
                      <Badge tone="accent">x64</Badge>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {windowsX64.map((item) => (
                      <DownloadItemRow key={item.id} item={item} origin={origin} />
                    ))}
                  </div>
                </Card>
              )}

              {showAndroid && (
                <Card className="space-y-4">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-600 dark:text-indigo-400">
                      <Smartphone className="h-4.5 w-4.5" />
                    </div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-50">
                        Android 客户端
                      </h2>
                      <Badge tone="accent">arm64-v8a</Badge>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {androidArm64.map((item) => (
                      <DownloadItemRow
                        key={item.id}
                        item={item}
                        origin={origin}
                        onShowQr={(url, title) => setQrModal({ url, title })}
                      />
                    ))}
                  </div>
                </Card>
              )}
            </div>
          )}
        </div>
      )}

      {/* Admin Customize Links Modal */}
      {canModifySys && config && (
        <Modal
          open={editModalOpen}
          onClose={() => setEditModalOpen(false)}
          title="自定义客户端下载链接"
          size="4xl"
        >
          <ClientDownloadsEditor
            config={config}
            canEdit={canModifySys}
            onSaved={(updated) => {
              setConfig(updated);
              setEditModalOpen(false);
            }}
          />
        </Modal>
      )}

      {/* Mobile QR Download Modal */}
      <Modal
        open={Boolean(qrModal)}
        onClose={() => setQrModal(null)}
        title={qrModal?.title || '扫码下载客户端'}
      >
        {qrModal && (
          <div className="flex flex-col items-center space-y-4 pt-2">
            <QRCodePanel content={qrModal.url} size={208} />
            <div className="w-full">
              <CopySnippet code={qrModal.url} />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
