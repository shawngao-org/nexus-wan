import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { type PaginationMeta } from '@nexuswan/shared';
import { Button, Card } from './primitives';
import { useTheme, type ThemeMode } from './theme';
import { cn } from './utils';

// --- StatCard ---

export function StatCard({
  label,
  value,
  subtext,
  icon,
  accent = 'default',
}: {
  label: string;
  value: React.ReactNode;
  subtext?: React.ReactNode;
  icon?: React.ReactNode;
  accent?: 'default' | 'emerald' | 'indigo' | 'amber' | 'rose';
}) {
  return (
    <Card className="flex flex-col justify-between gap-2.5 p-4 sm:gap-3 sm:p-4.5">
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-zinc-500 dark:text-zinc-400">
        <span className="truncate">{label}</span>
        {icon && (
          <span
            className={cn(
              'flex h-7 w-7 shrink-0 items-center justify-center rounded-lg sm:h-8 sm:w-8',
              accent === 'default' && 'bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300',
              accent === 'emerald' && 'bg-emerald-500/10 text-emerald-500',
              accent === 'indigo' && 'bg-indigo-500/10 text-indigo-500',
              accent === 'amber' && 'bg-amber-500/10 text-amber-500',
              accent === 'rose' && 'bg-rose-500/10 text-rose-500',
            )}
          >
            {icon}
          </span>
        )}
      </div>
      <div>
        <div className="text-xl font-semibold tracking-tight text-zinc-900 tabular-nums sm:text-2xl dark:text-zinc-50">
          {value}
        </div>
        {subtext && <div className="mt-1 text-[11px] text-zinc-500 tabular-nums sm:text-xs dark:text-zinc-400">{subtext}</div>}
      </div>
    </Card>
  );
}

// --- Tabs ---

export interface TabOption<T extends string = string> {
  key: T;
  label: string;
  badge?: number | string;
}

export function Tabs<T extends string = string>({
  tabs,
  activeKey,
  onChange,
  className,
}: {
  tabs: TabOption<T>[];
  activeKey: T;
  onChange: (key: T) => void;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'inline-flex max-w-full items-center gap-1 overflow-x-auto rounded-xl border border-zinc-200/80 bg-zinc-100/80 p-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden dark:border-zinc-800 dark:bg-zinc-900/90',
        className,
      )}
    >
      {tabs.map((tab) => {
        const active = tab.key === activeKey;
        return (
          <button
            key={tab.key}
            type="button"
            onClick={() => onChange(tab.key)}
            className={cn(
              'inline-flex shrink-0 cursor-pointer select-none items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-all',
              active
                ? 'bg-white text-zinc-900 shadow-xs dark:bg-zinc-800 dark:text-zinc-50'
                : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200',
            )}
          >
            <span>{tab.label}</span>
            {tab.badge !== undefined && (
              <span
                className={cn(
                  'rounded-full px-1.5 py-0.2 text-[10px] tabular-nums',
                  active
                    ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400'
                    : 'bg-zinc-200/80 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400',
                )}
              >
                {tab.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

// --- PaginationBar ---

export function PaginationBar({
  pagination,
  onPageChange,
}: {
  pagination?: PaginationMeta | null;
  onPageChange: (page: number) => void;
}) {
  if (!pagination || pagination.total_pages <= 1) return null;
  return (
    <div className="mt-4 flex flex-col gap-2.5 border-t border-zinc-200/70 pt-3 text-xs text-zinc-500 sm:flex-row sm:items-center sm:justify-between dark:border-zinc-800 dark:text-zinc-400">
      <span className="tabular-nums">
        共 {pagination.total} 条记录 · 第 {pagination.page} / {pagination.total_pages} 页
      </span>
      <div className="grid grid-cols-2 gap-2 sm:flex sm:items-center">
        <Button
          variant="secondary"
          size="sm"
          disabled={pagination.page <= 1}
          onClick={() => onPageChange(pagination.page - 1)}
        >
          上一页
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={pagination.page >= pagination.total_pages}
          onClick={() => onPageChange(pagination.page + 1)}
        >
          下一页
        </Button>
      </div>
    </div>
  );
}

// --- ConfirmDialog ---

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = '确认执行',
  danger = true,
  loading = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  danger?: boolean;
  loading?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  useEffect(() => {
    if (!open || typeof window === 'undefined') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading) onCancel();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [loading, onCancel, open]);

  if (!open) return null;
  return (
    <div
      onClick={() => {
        if (!loading) onCancel();
      }}
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-0 backdrop-blur-xs sm:items-center sm:p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(e) => e.stopPropagation()}
        className="w-full rounded-t-2xl border border-zinc-200 bg-white p-5 shadow-2xl sm:max-w-md sm:rounded-2xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900"
      >
        <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">{title}</h3>
        <p className="mt-2 text-sm leading-relaxed text-zinc-600 dark:text-zinc-400">{description}</p>
        <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end [&>*]:w-full sm:[&>*]:w-auto">
          <Button variant="secondary" onClick={onCancel} disabled={loading}>
            取消
          </Button>
          <Button variant={danger ? 'danger' : 'primary'} loading={loading} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

// --- ThemeToggle ---

const THEME_OPTIONS: Array<{ value: ThemeMode; label: string }> = [
  { value: 'light', label: '浅色' },
  { value: 'dark', label: '深色' },
  { value: 'system', label: '自动' },
];

export function ThemeSwitcher() {
  const { theme, setTheme } = useTheme();
  return (
    <div className="inline-flex shrink-0 rounded-lg border border-zinc-200 bg-zinc-100 p-0.5 dark:border-zinc-800 dark:bg-zinc-900">
      {THEME_OPTIONS.map((opt) => (
        <button
          key={opt.value}
          type="button"
          onClick={() => setTheme(opt.value)}
          className={cn(
            'cursor-pointer whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition',
            theme === opt.value
              ? 'bg-white text-zinc-900 shadow-2xs dark:bg-zinc-800 dark:text-zinc-100'
              : 'text-zinc-500 hover:text-zinc-800 dark:text-zinc-400 dark:hover:text-zinc-200',
          )}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

// --- QRCodePanel (Pure Client-Side SVG QR Code Renderer for WireGuard Mobile Onboarding) ---

export function QRCodePanel({ content, size = 216 }: { content: string; size?: number }) {
  const [svgMarkup, setSvgMarkup] = useState<string>('');

  useEffect(() => {
    let active = true;
    QRCode.toString(content, {
      type: 'svg',
      margin: 1,
      width: size,
      errorCorrectionLevel: 'M',
      color: {
        dark: '#09090b',
        light: '#ffffff',
      },
    })
      .then((svg) => {
        if (active) setSvgMarkup(svg);
      })
      .catch(() => {
        if (active) setSvgMarkup('');
      });
    return () => {
      active = false;
    };
  }, [content, size]);

  if (!svgMarkup) {
    return (
      <div
        className="flex items-center justify-center rounded-2xl border border-zinc-200 bg-white text-xs text-zinc-400"
        style={{ width: size, height: size }}
      >
        生成二维码中...
      </div>
    );
  }

  return (
    <div
      className="inline-flex overflow-hidden rounded-2xl border border-zinc-200 bg-white p-3 shadow-sm"
      dangerouslySetInnerHTML={{ __html: svgMarkup }}
    />
  );
}
