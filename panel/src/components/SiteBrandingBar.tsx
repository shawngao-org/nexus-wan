import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldCheck, X } from 'lucide-react';
import { sanitizeHttpUrl, sanitizeImageUrl, type SiteBrandingConfig } from '@nexuswan/shared';
import { cn } from '@nexuswan/ui';
import { DEFAULT_LOGO_PATH, useBranding } from '../context/BrandingContext';

export function BrandLogo({
  src,
  alt,
  className,
}: {
  src?: string;
  alt?: string;
  className?: string;
}) {
  const resolvedSrc = sanitizeImageUrl(src, DEFAULT_LOGO_PATH);
  return (
    <img
      src={resolvedSrc}
      alt={alt || 'Logo'}
      onError={(e) => {
        if (!e.currentTarget.src.endsWith(DEFAULT_LOGO_PATH)) {
          e.currentTarget.src = DEFAULT_LOGO_PATH;
        }
      }}
      className={cn('shrink-0 object-contain', className)}
    />
  );
}

function resolvePoliceFilingUrl(policeNumber: string, customUrl: string): string {
  const safeCustom = sanitizeHttpUrl(customUrl);
  if (safeCustom) return safeCustom;
  const digits = policeNumber.replace(/\D+/g, '');
  if (digits.length >= 8) {
    return `https://beian.mps.gov.cn/#/query/webSearch?code=${digits}`;
  }
  return 'https://beian.mps.gov.cn/';
}

export function SiteAnnouncementBar({
  config,
  preview = false,
}: {
  config?: Pick<SiteBrandingConfig, 'announcement_enabled' | 'announcement_text' | 'announcement_tone'>;
  preview?: boolean;
}) {
  const { branding } = useBranding();
  const active = config ?? branding;
  const text = (active.announcement_text || '').trim();

  const dismissKey = `nexuswan_ann_dismissed:${text}`;
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    if (preview || typeof window === 'undefined' || !text) {
      setDismissed(false);
      return;
    }
    setDismissed(window.sessionStorage.getItem(dismissKey) === '1');
  }, [dismissKey, preview, text]);

  if (!active.announcement_enabled || !text || (!preview && dismissed)) {
    return null;
  }

  const tone = active.announcement_tone || 'info';

  return (
    <div
      className={cn(
        'flex items-center justify-between gap-3 border-b px-4 py-2 text-xs',
        tone === 'warning' &&
          'border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-200',
        tone === 'success' &&
          'border-emerald-500/25 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200',
        tone === 'info' &&
          'border-indigo-500/25 bg-indigo-500/10 text-indigo-800 dark:text-indigo-200',
      )}
    >
      <div className="mx-auto flex max-w-7xl flex-1 items-center gap-2">
        {tone === 'warning' ? (
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
        ) : tone === 'success' ? (
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
        ) : (
          <Info className="h-3.5 w-3.5 shrink-0" />
        )}
        <span className="leading-relaxed">{text}</span>
      </div>

      {!preview && (
        <button
          type="button"
          aria-label="关闭公告"
          onClick={() => {
            setDismissed(true);
            if (typeof window !== 'undefined') {
              window.sessionStorage.setItem(dismissKey, '1');
            }
          }}
          className="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md opacity-70 transition hover:bg-black/5 hover:opacity-100 dark:hover:bg-white/10"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}

export function SiteFooter({
  config,
  className,
}: {
  config?: Pick<
    SiteBrandingConfig,
    'footer_text' | 'icp_number' | 'icp_url' | 'police_number' | 'police_url'
  >;
  className?: string;
}) {
  const { branding } = useBranding();
  const active = config ?? branding;

  const footerText = (active.footer_text || '').trim();
  const icpNumber = (active.icp_number || '').trim();
  const icpHref = sanitizeHttpUrl(active.icp_url, 'https://beian.miit.gov.cn/');
  const policeNumber = (active.police_number || '').trim();
  const policeHref = resolvePoliceFilingUrl(policeNumber, active.police_url || '');

  if (!footerText && !icpNumber && !policeNumber) {
    return null;
  }

  return (
    <footer
      className={cn(
        'flex flex-wrap items-center justify-center gap-x-4 gap-y-1.5 text-center text-xs text-zinc-400 dark:text-zinc-500',
        className,
      )}
    >
      {footerText && <span>{footerText}</span>}

      {icpNumber && (
        <a
          href={icpHref}
          target="_blank"
          rel="noopener noreferrer"
          className="transition-colors hover:text-zinc-700 hover:underline dark:hover:text-zinc-300"
        >
          {icpNumber}
        </a>
      )}

      {policeNumber && (
        <a
          href={policeHref}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 transition-colors hover:text-zinc-700 hover:underline dark:hover:text-zinc-300"
        >
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-indigo-500/80" />
          <span>{policeNumber}</span>
        </a>
      )}
    </footer>
  );
}
