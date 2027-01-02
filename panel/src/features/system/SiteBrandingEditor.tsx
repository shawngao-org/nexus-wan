import React, { useEffect, useRef, useState } from 'react';
import {
  Eye,
  FileText,
  ImagePlus,
  Megaphone,
  Palette,
  RotateCcw,
  Save,
  Sparkles,
} from 'lucide-react';
import {
  sanitizeHttpUrl,
  sanitizeImageUrl,
  type AnnouncementTone,
  type SiteBrandingConfig,
} from '@nexuswan/shared';
import {
  AccentColorPicker,
  Badge,
  Button,
  Input,
  Select,
  Switch,
  Tabs,
  useTheme,
  useToast,
} from '@nexuswan/ui';
import { extractErrorMessage } from '../../components/PageHeader';
import { BrandLogo, SiteAnnouncementBar, SiteFooter } from '../../components/SiteBrandingBar';
import { useAuth } from '../../context/AuthContext';
import {
  DEFAULT_FAVICON_PATH,
  DEFAULT_LOGO_PATH,
  DEFAULT_SITE_BRANDING,
  useBranding,
} from '../../context/BrandingContext';

const DIRECT_PASSTHROUGH_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/x-icon',
  'image/vnd.microsoft.icon',
]);

async function readFileAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('读取本地图片失败'));
    reader.readAsDataURL(file);
  });
}

async function normalizeImageFileToSafeDataUri(file: File, maxSidePx: number): Promise<string> {
  if (file.size > 8 * 1024 * 1024) {
    throw new Error('所选图片超过 8MB，请选择更小的图片文件');
  }

  const rawDataUrl = await readFileAsDataUrl(file);
  if (DIRECT_PASSTHROUGH_MIMES.has(file.type) && file.size <= 220 * 1024) {
    return rawDataUrl;
  }

  // Rasterize SVG or downscale large images onto a high-DPI transparent PNG canvas
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const srcW = img.naturalWidth || maxSidePx;
      const srcH = img.naturalHeight || maxSidePx;
      const scale = Math.min(1, maxSidePx / Math.max(srcW, srcH));
      const dstW = Math.max(16, Math.round(srcW * scale));
      const dstH = Math.max(16, Math.round(srcH * scale));

      const canvas = document.createElement('canvas');
      canvas.width = dstW;
      canvas.height = dstH;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        reject(new Error('浏览器画布初始化失败'));
        return;
      }
      ctx.imageSmoothingEnabled = true;
      ctx.imageSmoothingQuality = 'high';
      ctx.clearRect(0, 0, dstW, dstH);
      ctx.drawImage(img, 0, 0, dstW, dstH);
      resolve(canvas.toDataURL('image/png'));
    };
    img.onerror = () => reject(new Error('无法解析所选图片文件'));
    img.src = rawDataUrl;
  });
}

export function SiteBrandingEditor({ canEdit }: { canEdit: boolean }) {
  const { api } = useAuth();
  const { branding, applyBranding } = useBranding();
  const { setSiteAccent } = useTheme();
  const toast = useToast();

  const [draft, setDraft] = useState<SiteBrandingConfig>(branding);
  const [saving, setSaving] = useState(false);

  const logoInputRef = useRef<HTMLInputElement | null>(null);
  const faviconInputRef = useRef<HTMLInputElement | null>(null);
  const savedAccentRef = useRef<string>(branding.accent_color);

  useEffect(() => {
    setDraft(branding);
    savedAccentRef.current = branding.accent_color;
  }, [branding]);

  // Live preview site accent color while editing, and restore saved accent if leaving unsaved
  useEffect(() => {
    setSiteAccent(draft.accent_color || 'indigo');
  }, [draft.accent_color, setSiteAccent]);

  useEffect(() => {
    return () => {
      setSiteAccent(savedAccentRef.current || 'indigo');
    };
  }, [setSiteAccent]);

  const patchDraft = (patch: Partial<SiteBrandingConfig>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
  };

  const handleUploadAsset = async (
    e: React.ChangeEvent<HTMLInputElement>,
    targetField: 'logo_url' | 'favicon_url',
    maxSide: number,
    label: string,
  ) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    try {
      const dataUri = await normalizeImageFileToSafeDataUri(file, maxSide);
      patchDraft({ [targetField]: dataUri });
      toast.success(`${label}已载入，点击下方保存后全站生效`);
    } catch (err) {
      toast.error(`${label}读取失败`, err instanceof Error ? err.message : '请更换图片重试');
    }
  };

  const handleResetDefaults = () => {
    setDraft(DEFAULT_SITE_BRANDING);
    toast.info('已填入默认配置，点击保存即可恢复出厂外观');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canEdit) return;
    if (draft.logo_url.trim() && !sanitizeImageUrl(draft.logo_url)) {
      toast.error('站点 Logo 地址仅支持 http(s)://、站内 /... 路径或本地图片上传');
      return;
    }
    if (draft.favicon_url.trim() && !sanitizeImageUrl(draft.favicon_url)) {
      toast.error('网页图标地址仅支持 http(s)://、站内 /... 路径或本地图片上传');
      return;
    }
    if (draft.icp_url.trim() && !sanitizeHttpUrl(draft.icp_url)) {
      toast.error('ICP 备案跳转链接仅支持 http:// 或 https:// 协议');
      return;
    }
    if (draft.police_url.trim() && !sanitizeHttpUrl(draft.police_url)) {
      toast.error('公安备案跳转链接仅支持 http:// 或 https:// 协议');
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateSiteBranding({
        ...draft,
        site_name: draft.site_name.trim() || 'NexusWAN',
      });
      savedAccentRef.current = updated.accent_color;
      applyBranding(updated);
      toast.success('站点个性化配置已保存并全站生效');
    } catch (err) {
      toast.error('保存失败', extractErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const isDataLogo = draft.logo_url.startsWith('data:image/');
  const isDataFavicon = draft.favicon_url.startsWith('data:image/');
  const previewLogo = draft.logo_url.trim() || DEFAULT_LOGO_PATH;
  const previewFavicon =
    draft.favicon_url.trim() || draft.logo_url.trim() || DEFAULT_FAVICON_PATH;
  const previewSiteName = draft.site_name.trim() || 'NexusWAN';
  const hasFooterPreview = Boolean(
    draft.footer_text.trim() || draft.icp_number.trim() || draft.police_number.trim(),
  );

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      {/* Real-Time WYSIWYG Preview Box */}
      <div className="overflow-hidden rounded-2xl border border-zinc-200/90 bg-zinc-50/80 dark:border-zinc-800 dark:bg-zinc-950/60">
        <div className="flex items-center justify-between border-b border-zinc-200/70 px-4 py-2.5 text-xs dark:border-zinc-800/80">
          <div className="flex items-center gap-1.5 font-medium text-zinc-600 dark:text-zinc-300">
            <Eye className="h-3.5 w-3.5 text-indigo-500" />
            <span>实时效果预览</span>
          </div>
          <Badge tone="accent">实时联动</Badge>
        </div>

        <SiteAnnouncementBar config={draft} preview />

        <div className="flex flex-wrap items-center justify-between gap-3 bg-white/80 px-4 py-4 dark:bg-zinc-900/60">
          <div className="flex min-w-0 items-center gap-3">
            <BrandLogo src={previewLogo} alt={previewSiteName} className="h-10 w-10 rounded-xl" />
            <div className="min-w-0">
              <div className="truncate text-base font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">
                {previewSiteName}
              </div>
              {draft.site_subtitle.trim() ? (
                <div className="truncate text-xs text-zinc-500 dark:text-zinc-400">
                  {draft.site_subtitle.trim()}
                </div>
              ) : (
                <div className="text-xs text-zinc-400 dark:text-zinc-500">虚拟专网管理控制台</div>
              )}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Badge tone="accent">主题标签</Badge>
            <Button type="button" size="sm" onClick={() => undefined}>
              <Sparkles className="h-3.5 w-3.5" />
              <span>主按钮样式</span>
            </Button>
          </div>
        </div>

        <div className="border-t border-zinc-200/70 px-4 py-3 dark:border-zinc-800/80">
          {hasFooterPreview ? (
            <SiteFooter config={draft} />
          ) : (
            <div className="text-center text-xs text-zinc-400 dark:text-zinc-500">
              页脚与备案号预留位（当前为空，未填写时页面底部自动隐藏）
            </div>
          )}
        </div>
      </div>

      {/* 1. Brand Identity & Custom Logo / Favicon */}
      <div className="space-y-4 rounded-2xl border border-zinc-200/80 bg-white p-4 sm:p-5 dark:border-zinc-800 dark:bg-zinc-900/50">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
          <ImagePlus className="h-4 w-4 text-indigo-500" />
          <span>品牌名称与自定义 Logo</span>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Input
            label="站点名称"
            placeholder="默认 NexusWAN"
            value={draft.site_name}
            disabled={!canEdit}
            maxLength={64}
            onChange={(e) => patchDraft({ site_name: e.target.value })}
          />
          <Input
            label="登录页欢迎副标题（可选）"
            placeholder="留空不显示，例如 内部研发组网平台"
            value={draft.site_subtitle}
            disabled={!canEdit}
            maxLength={120}
            onChange={(e) => patchDraft({ site_subtitle: e.target.value })}
          />
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          {/* Site Logo Picker */}
          <div className="space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">站点 Logo</span>
                <Badge tone={draft.logo_url ? 'accent' : 'neutral'}>
                  {draft.logo_url ? (isDataLogo ? '本地上传' : '自定义地址') : '默认 Logo'}
                </Badge>
              </div>
              {canEdit && draft.logo_url && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => patchDraft({ logo_url: '' })}
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>恢复默认</span>
                </Button>
              )}
            </div>

            <div className="flex items-center gap-3.5">
              <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-zinc-200 bg-white p-2 shadow-2xs dark:border-zinc-800 dark:bg-zinc-900">
                <BrandLogo src={previewLogo} alt="Logo 预览" className="h-10 w-10" />
              </div>

              <div className="min-w-0 flex-1 space-y-2">
                <input
                  ref={logoInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml,image/x-icon,.ico"
                  className="hidden"
                  onChange={(e) => void handleUploadAsset(e, 'logo_url', 256, '站点 Logo')}
                />
                {canEdit && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => logoInputRef.current?.click()}
                  >
                    <ImagePlus className="h-3.5 w-3.5" />
                    <span>上传本地图片</span>
                  </Button>
                )}
              </div>
            </div>

            <Input
              placeholder={
                isDataLogo
                  ? '当前已使用上传的本地图片（填写 URL 可覆盖）'
                  : '留空使用现有默认 /logo.png，或填入 https://... 图片地址'
              }
              value={isDataLogo ? '' : draft.logo_url}
              disabled={!canEdit}
              onChange={(e) => patchDraft({ logo_url: e.target.value })}
              className="font-mono text-xs"
            />
          </div>

          {/* Browser Favicon Picker */}
          <div className="space-y-3 rounded-xl border border-zinc-200/80 bg-zinc-50/70 p-3.5 dark:border-zinc-800 dark:bg-zinc-950/60">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-xs font-semibold text-zinc-800 dark:text-zinc-200">
                  网页标签页图标 (Favicon)
                </span>
                <Badge tone={draft.favicon_url ? 'accent' : 'neutral'}>
                  {draft.favicon_url
                    ? isDataFavicon
                      ? '本地上传'
                      : '自定义地址'
                    : draft.logo_url
                      ? '自动跟随 Logo'
                      : '默认图标'}
                </Badge>
              </div>
              {canEdit && draft.favicon_url && (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => patchDraft({ favicon_url: '' })}
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>恢复默认</span>
                </Button>
              )}
            </div>

            <div className="flex items-center gap-3.5">
              <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-zinc-200 bg-white p-2 shadow-2xs dark:border-zinc-800 dark:bg-zinc-900">
                <BrandLogo src={previewFavicon} alt="Favicon 预览" className="h-8 w-8" />
              </div>

              <div className="min-w-0 flex-1 space-y-2">
                <input
                  ref={faviconInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml,image/x-icon,.ico"
                  className="hidden"
                  onChange={(e) => void handleUploadAsset(e, 'favicon_url', 128, '网页图标')}
                />
                {canEdit && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={() => faviconInputRef.current?.click()}
                  >
                    <ImagePlus className="h-3.5 w-3.5" />
                    <span>单独上传图标</span>
                  </Button>
                )}
              </div>
            </div>

            <Input
              placeholder={
                isDataFavicon
                  ? '当前已使用上传的图标（填写 URL 可覆盖）'
                  : '留空默认跟随站点 Logo / 内置图标，或填入图标 URL'
              }
              value={isDataFavicon ? '' : draft.favicon_url}
              disabled={!canEdit}
              onChange={(e) => patchDraft({ favicon_url: e.target.value })}
              className="font-mono text-xs"
            />
          </div>
        </div>
      </div>

      {/* 2. Theme Accent Color & Default Appearance Mode */}
      <div className="space-y-4 rounded-2xl border border-zinc-200/80 bg-white p-4 sm:p-5 dark:border-zinc-800 dark:bg-zinc-900/50">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
          <Palette className="h-4 w-4 text-indigo-500" />
          <span>全站默认主题色与深浅外观</span>
        </div>

        <div className="space-y-2">
          <span className="text-xs font-medium text-zinc-700 dark:text-zinc-300">站点主题色</span>
          <AccentColorPicker
            value={draft.accent_color}
            onChange={(acc) => patchDraft({ accent_color: acc })}
            disabled={!canEdit}
          />
        </div>

        <div className="space-y-2 pt-1">
          <span className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
            新访客默认深浅模式
          </span>
          <Tabs<'dark' | 'light' | 'system'>
            tabs={[
              { key: 'dark', label: '默认深色' },
              { key: 'light', label: '默认浅色' },
              { key: 'system', label: '跟随访客系统' },
            ]}
            activeKey={draft.default_theme_mode}
            onChange={(mode) => {
              if (canEdit) patchDraft({ default_theme_mode: mode });
            }}
          />
        </div>
      </div>

      {/* 3. Global Top Announcement Banner */}
      <div className="space-y-4 rounded-2xl border border-zinc-200/80 bg-white p-4 sm:p-5 dark:border-zinc-800 dark:bg-zinc-900/50">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
            <Megaphone className="h-4 w-4 text-indigo-500" />
            <span>全局顶部公告栏</span>
          </div>
          <Switch
            checked={draft.announcement_enabled}
            disabled={!canEdit}
            onChange={(next) => patchDraft({ announcement_enabled: next })}
            label="启用公告"
          />
        </div>

        {draft.announcement_enabled && (
          <div className="grid gap-3 sm:grid-cols-4">
            <Select
              label="公告样式"
              value={draft.announcement_tone}
              disabled={!canEdit}
              onChange={(e) =>
                patchDraft({ announcement_tone: e.target.value as AnnouncementTone })
              }
              options={[
                { value: 'info', label: '常规提示 (主题色)' },
                { value: 'warning', label: '维护通知 (琥珀黄)' },
                { value: 'success', label: '恢复/发布 (翡翠绿)' },
              ]}
            />
            <div className="sm:col-span-3">
              <Input
                label="公告内容"
                placeholder="例如 本周六 02:00-02:30 香港节点例行内核升级，期间可能短暂重连"
                value={draft.announcement_text}
                disabled={!canEdit}
                maxLength={280}
                onChange={(e) => patchDraft({ announcement_text: e.target.value })}
              />
            </div>
          </div>
        )}
      </div>

      {/* 4. Compliance Filing Reservation Slots (ICP & Public Security) + Custom Footer */}
      <div className="space-y-4 rounded-2xl border border-zinc-200/80 bg-white p-4 sm:p-5 dark:border-zinc-800 dark:bg-zinc-900/50">
        <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
          <FileText className="h-4 w-4 text-indigo-500" />
          <span>页脚版权与备案号预留位</span>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Input
            label="ICP 备案号"
            placeholder="例如 京ICP备2026XXXXXX号-1（留空不显示）"
            value={draft.icp_number}
            disabled={!canEdit}
            maxLength={80}
            onChange={(e) => patchDraft({ icp_number: e.target.value })}
          />
          <Input
            label="ICP 备案跳转链接（可选）"
            placeholder="留空默认跳转 https://beian.miit.gov.cn/"
            value={draft.icp_url}
            disabled={!canEdit}
            onChange={(e) => patchDraft({ icp_url: e.target.value })}
            className="font-mono text-xs"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Input
            label="公安联网备案号"
            placeholder="例如 京公网安备110105020XXXXX号（留空不显示）"
            value={draft.police_number}
            disabled={!canEdit}
            maxLength={80}
            onChange={(e) => patchDraft({ police_number: e.target.value })}
          />
          <Input
            label="公安备案跳转链接（可选）"
            placeholder="留空自动提取备案号跳转公安部查询页"
            value={draft.police_url}
            disabled={!canEdit}
            onChange={(e) => patchDraft({ police_url: e.target.value })}
            className="font-mono text-xs"
          />
        </div>

        <Input
          label="自定义页脚文字 / 版权声明（可选）"
          placeholder="例如 © 2026 NexusWAN（留空不显示）"
          value={draft.footer_text}
          disabled={!canEdit}
          maxLength={160}
          onChange={(e) => patchDraft({ footer_text: e.target.value })}
        />
      </div>

      {canEdit && (
        <div className="flex flex-col-reverse justify-end gap-2.5 sm:flex-row sm:items-center">
          <Button
            type="button"
            variant="secondary"
            onClick={handleResetDefaults}
            className="w-full sm:w-auto"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>恢复默认配置</span>
          </Button>
          <Button type="submit" loading={saving} className="w-full sm:w-auto">
            <Save className="h-4 w-4" />
            <span>保存个性化设置</span>
          </Button>
        </div>
      )}
    </form>
  );
}
