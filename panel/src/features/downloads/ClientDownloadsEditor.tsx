import React, { useEffect, useState } from 'react';
import { RotateCcw, Save } from 'lucide-react';
import {
  NEXUSWAN_VERSION,
  sanitizeHttpUrl,
  type ClientDownloadItem,
  type ClientDownloadPlatform,
  type ClientDownloadsConfig,
} from '@nexuswan/shared';
import { Badge, Button, Input, useToast } from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { useAuth } from '../../context/AuthContext';

const BUILTIN_DEFAULT_URLS: Record<string, string> = {
  'linux-deb-cli-x64': `/downloads/linux-amd64/nexuswan-cli_${NEXUSWAN_VERSION}_amd64.deb`,
  'linux-deb-gui-x64': `/downloads/linux-amd64/nexuswan-client_${NEXUSWAN_VERSION}_amd64.deb`,
  'linux-openwrt-x64': `/downloads/linux-amd64/nexuswan-cli-${NEXUSWAN_VERSION}-linux-amd64.tar.gz`,
  'macos-dmg-arm64': `/downloads/macos-arm64/NexusWAN-${NEXUSWAN_VERSION}-macos-arm64.dmg`,
  'macos-pkg-arm64': `/downloads/macos-arm64/NexusWAN-${NEXUSWAN_VERSION}-macos-arm64.pkg`,
  'macos-dmg-intel': `/downloads/macos-x86_64/NexusWAN-${NEXUSWAN_VERSION}-macos-x86_64.dmg`,
  'macos-pkg-intel': `/downloads/macos-x86_64/NexusWAN-${NEXUSWAN_VERSION}-macos-x86_64.pkg`,
  'android-apk-arm64': `/downloads/android/NexusWAN-${NEXUSWAN_VERSION}-android.apk`,
};

const PLATFORM_TITLES: Array<{ key: ClientDownloadPlatform; title: string }> = [
  { key: 'linux', title: 'Linux（Debian / Ubuntu / OpenWrt）' },
  { key: 'windows', title: 'Windows（x64）' },
  { key: 'macos', title: 'macOS（Apple Silicon / Intel）' },
  { key: 'android', title: 'Android（arm64-v8a）' },
];

export function ClientDownloadsEditor({
  config,
  canEdit,
  onSaved,
}: {
  config: ClientDownloadsConfig;
  canEdit: boolean;
  onSaved: (updated: ClientDownloadsConfig) => void;
}) {
  const { api } = useAuth();
  const toast = useToast();

  const [version, setVersion] = useState(config.version || NEXUSWAN_VERSION);
  const [dockerImage, setDockerImage] = useState(
    config.docker_client_image || 'ghcr.io/nexuswan/nexuswan-client:latest',
  );
  const [items, setItems] = useState<ClientDownloadItem[]>(config.items || []);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setVersion(config.version || NEXUSWAN_VERSION);
    setDockerImage(config.docker_client_image || 'ghcr.io/nexuswan/nexuswan-client:latest');
    setItems(config.items || []);
  }, [config]);

  const updateItemField = (id: string, field: 'url' | 'version' | 'sha256', value: string) => {
    setItems((prev) =>
      prev.map((item) => (item.id === id ? { ...item, [field]: value } : item)),
    );
  };

  const applyGlobalVersionToAll = () => {
    const clean = version.trim();
    if (!clean) return;
    setItems((prev) => prev.map((item) => ({ ...item, version: clean })));
    toast.info(`已将全部安装包版本号同步为 ${clean}`);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canEdit) return;
    for (const it of items) {
      const trimmedUrl = (it.url || '').trim();
      if (trimmedUrl && !sanitizeHttpUrl(trimmedUrl)) {
        toast.error(`「${it.label}」下载链接仅支持 http(s):// 或站内 /... 路径`);
        return;
      }
    }
    setSaving(true);
    try {
      const updated = await api.updateClientDownloads({
        version: version.trim(),
        docker_client_image: dockerImage.trim(),
        items: items.map((it) => ({
          id: it.id,
          url: (it.url || '').trim(),
          version: (it.version || '').trim() || version.trim(),
          sha256: (it.sha256 || '').trim(),
        })),
      });
      onSaved(updated);
      toast.success('客户端下载链接配置已保存');
    } catch (err) {
      toast.error('保存配置失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-5">
      <div className="grid gap-4 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-4 sm:grid-cols-3 dark:border-zinc-800 dark:bg-zinc-950/60">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
              默认版本号
            </label>
            {canEdit && (
              <button
                type="button"
                onClick={applyGlobalVersionToAll}
                className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
              >
                同步至全部项
              </button>
            )}
          </div>
          <Input
            value={version}
            disabled={!canEdit}
            onChange={(e) => setVersion(e.target.value)}
            placeholder={NEXUSWAN_VERSION}
            required
          />
        </div>

        <div className="sm:col-span-2">
          <Input
            label="Docker 客户端容器镜像"
            value={dockerImage}
            disabled={!canEdit}
            onChange={(e) => setDockerImage(e.target.value)}
            placeholder="ghcr.io/nexuswan/nexuswan-client:latest"
            className="font-mono text-xs"
            required
          />
        </div>
      </div>

      {PLATFORM_TITLES.map((group) => {
        const groupItems = items.filter((i) => i.platform === group.key);
        if (groupItems.length === 0) return null;

        return (
          <div key={group.key} className="space-y-3">
            <h4 className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">{group.title}</h4>
            <div className="space-y-2.5">
              {groupItems.map((item) => {
                const builtinUrl = BUILTIN_DEFAULT_URLS[item.id];
                return (
                  <div
                    key={item.id}
                    className="space-y-2.5 rounded-xl border border-zinc-200/80 bg-white p-3.5 dark:border-zinc-800 dark:bg-zinc-900/60"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                          {item.label}
                        </span>
                        <Badge tone="accent">{item.arch}</Badge>
                        <Badge tone="neutral">{item.format}</Badge>
                      </div>

                      {canEdit && builtinUrl && item.url !== builtinUrl && (
                        <button
                          type="button"
                          onClick={() => updateItemField(item.id, 'url', builtinUrl)}
                          className="inline-flex items-center gap-1 text-xs text-indigo-600 hover:underline dark:text-indigo-400"
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>填入面板内置路径</span>
                        </button>
                      )}
                    </div>

                    <div className="grid gap-2.5 sm:grid-cols-12">
                      <div className="sm:col-span-7">
                        <Input
                          placeholder="留空则暂不显示下载按钮；支持 /downloads/... 或 https://..."
                          value={item.url}
                          disabled={!canEdit}
                          onChange={(e) => updateItemField(item.id, 'url', e.target.value)}
                          className="font-mono text-xs"
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <Input
                          placeholder="版本号"
                          value={item.version}
                          disabled={!canEdit}
                          onChange={(e) => updateItemField(item.id, 'version', e.target.value)}
                          className="font-mono text-xs"
                        />
                      </div>
                      <div className="sm:col-span-3">
                        <Input
                          placeholder="SHA256（可选）"
                          value={item.sha256 || ''}
                          disabled={!canEdit}
                          onChange={(e) => updateItemField(item.id, 'sha256', e.target.value)}
                          className="font-mono text-xs"
                        />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        );
      })}

      {canEdit && (
        <div className="flex justify-end pt-2">
          <Button type="submit" loading={saving} className="w-full sm:w-auto">
            <Save className="h-4 w-4" />
            <span>保存下载链接配置</span>
          </Button>
        </div>
      )}
    </form>
  );
}
