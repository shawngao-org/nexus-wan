import React, { useEffect, useRef, useState } from 'react';
import { cn, copyToClipboard } from './utils';

// --- Button ---

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-subtle';
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'icon';
  loading?: boolean;
}

export function Button({
  variant = 'primary',
  size = 'md',
  loading = false,
  type = 'button',
  disabled,
  className,
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={cn(
        'inline-flex shrink-0 cursor-pointer select-none items-center justify-center whitespace-nowrap rounded-lg font-medium transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500/60 active:scale-[0.98] disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50',
        size === 'xs' && 'h-7 gap-1 px-2.5 text-xs',
        size === 'sm' && 'h-8 gap-1.5 px-3 text-xs',
        size === 'md' && 'h-9 gap-2 px-4 text-sm',
        size === 'lg' && 'h-11 gap-2 px-5 text-sm',
        size === 'icon' && 'h-8 w-8 p-0',
        variant === 'primary' && 'bg-indigo-600 text-white shadow-xs hover:bg-indigo-500',
        variant === 'secondary' &&
          'border border-zinc-200/90 bg-white text-zinc-800 shadow-2xs hover:border-zinc-300 hover:bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-100 dark:hover:border-zinc-700 dark:hover:bg-zinc-800/90',
        variant === 'ghost' &&
          'text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800/70 dark:hover:text-zinc-100',
        variant === 'danger' && 'bg-rose-600 text-white shadow-xs hover:bg-rose-500',
        variant === 'danger-subtle' &&
          'border border-rose-200/80 bg-rose-500/8 text-rose-600 hover:border-rose-300 hover:bg-rose-500/15 dark:border-rose-500/25 dark:bg-rose-500/10 dark:text-rose-400 dark:hover:border-rose-500/40 dark:hover:bg-rose-500/20',
        className,
      )}
      {...rest}
    >
      {loading && (
        <span className="h-3.5 w-3.5 shrink-0 animate-spin rounded-full border-2 border-current border-t-transparent" />
      )}
      {children}
    </button>
  );
}

// --- Card ---

export function Card({ className, children, ...rest }: React.ComponentPropsWithRef<'div'>) {
  return (
    <div
      className={cn(
        'rounded-2xl border border-zinc-200/80 bg-white p-4 shadow-xs sm:p-5 dark:border-zinc-800/90 dark:bg-zinc-900/70',
        className,
      )}
      {...rest}
    >
      {children}
    </div>
  );
}

// --- Badge & StatusDot ---

export type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'accent';

export function Badge({
  tone = 'neutral',
  className,
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium tabular-nums',
        tone === 'neutral' && 'bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300',
        tone === 'success' && 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
        tone === 'warning' && 'bg-amber-500/10 text-amber-600 dark:text-amber-400',
        tone === 'danger' && 'bg-rose-500/10 text-rose-600 dark:text-rose-400',
        tone === 'accent' && 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400',
        className,
      )}
    >
      {children}
    </span>
  );
}

export function StatusDot({ state }: { state: 'online' | 'warning' | 'offline' }) {
  return (
    <span className="relative inline-flex h-2.5 w-2.5">
      {state === 'online' && (
        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
      )}
      <span
        className={cn(
          'relative inline-flex h-2.5 w-2.5 rounded-full',
          state === 'online' && 'bg-emerald-500',
          state === 'warning' && 'bg-amber-500',
          state === 'offline' && 'bg-zinc-400 dark:bg-zinc-600',
        )}
      />
    </span>
  );
}

// --- Input, Select & Switch ---

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  hint?: string;
  error?: string;
}

export function Input({ label, hint, error, className, id, ...rest }: InputProps) {
  return (
    <div className="flex flex-col gap-1.5">
      {label && (
        <label htmlFor={id} className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
          {label}
        </label>
      )}
      <input
        id={id}
        className={cn(
          'h-9 w-full rounded-lg border border-zinc-200 bg-white px-3 text-sm text-zinc-900 placeholder:text-zinc-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-100 dark:placeholder:text-zinc-500',
          error && 'border-rose-500 focus:border-rose-500 focus:ring-rose-500/20',
          className,
        )}
        {...rest}
      />
      {error ? (
        <span className="text-xs text-rose-500">{error}</span>
      ) : (
        hint && <span className="text-xs text-zinc-500 dark:text-zinc-400">{hint}</span>
      )}
    </div>
  );
}

export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  options: Array<{ value: string; label: string }>;
}

export function Select({ label, options, className, id, ...rest }: SelectProps) {
  return (
    <div className="flex flex-col gap-1.5">
      {label && (
        <label htmlFor={id} className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
          {label}
        </label>
      )}
      <select
        id={id}
        className={cn(
          'h-9 w-full rounded-lg border border-zinc-200 bg-white px-3 text-sm text-zinc-900 focus:border-indigo-500 focus:outline-none dark:border-zinc-800 dark:bg-zinc-950/80 dark:text-zinc-100',
          className,
        )}
        {...rest}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <label className={cn('inline-flex cursor-pointer items-center gap-2.5', disabled && 'cursor-not-allowed opacity-50')}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cn(
          'relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors',
          checked ? 'bg-indigo-600' : 'bg-zinc-300 dark:bg-zinc-700',
        )}
      >
        <span
          className={cn(
            'pointer-events-none mt-0.5 inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform',
            checked ? 'translate-x-4.5' : 'translate-x-0.5',
          )}
        />
      </button>
      {label && <span className="text-sm text-zinc-700 dark:text-zinc-300">{label}</span>}
    </label>
  );
}

// --- ProgressBar ---

export function ProgressBar({ value, max, className }: { value: number; max: number; className?: string }) {
  const pct = max > 0 ? Math.min(100, Math.max(0, (value / max) * 100)) : 0;
  const barTone = pct >= 90 ? 'bg-rose-500' : pct >= 75 ? 'bg-amber-500' : 'bg-indigo-500';
  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800', className)}>
      <div className={cn('h-full rounded-full transition-all duration-300', barTone)} style={{ width: `${pct}%` }} />
    </div>
  );
}

// --- Modal & Slide-Over Drawer ---

export function Modal({
  open,
  onClose,
  title,
  size = 'lg',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  size?: 'md' | 'lg' | '2xl' | '4xl';
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open || typeof window === 'undefined') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open]);

  if (!open) return null;
  return (
    <div
      onClick={onClose}
      className="fixed inset-0 z-40 flex items-end justify-center bg-black/60 p-0 backdrop-blur-xs sm:items-center sm:p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(e) => e.stopPropagation()}
        className={cn(
          'flex max-h-[92dvh] w-full flex-col rounded-t-2xl border border-zinc-200 bg-white shadow-2xl sm:max-h-[90vh] sm:rounded-2xl dark:border-zinc-800 dark:bg-zinc-900',
          size === 'md' && 'sm:max-w-md',
          size === 'lg' && 'sm:max-w-lg',
          size === '2xl' && 'sm:max-w-2xl',
          size === '4xl' && 'sm:max-w-4xl',
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-zinc-200/70 px-4 pt-4 pb-3.5 sm:px-6 sm:pt-5 sm:pb-4 dark:border-zinc-800/80">
          <h3 className="min-w-0 truncate text-base font-semibold text-zinc-900 dark:text-zinc-100">{title}</h3>
          <button
            type="button"
            aria-label="关闭弹窗"
            onClick={onClose}
            className="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg text-zinc-400 transition-colors hover:bg-zinc-100 hover:text-zinc-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
          >
            ✕
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 pt-4 pb-5 sm:px-6 sm:pt-5 sm:pb-6">{children}</div>
      </div>
    </div>
  );
}

export function ModalFooter({
  align = 'end',
  className,
  children,
}: {
  align?: 'end' | 'between';
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        'flex flex-col-reverse gap-2 pt-2 sm:flex-row sm:items-center [&>*]:w-full sm:[&>*]:w-auto',
        align === 'between' ? 'sm:justify-between' : 'sm:justify-end',
        className,
      )}
    >
      {children}
    </div>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open || typeof window === 'undefined') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open]);

  if (!open) return null;
  return (
    <div onClick={onClose} className="fixed inset-0 z-40 flex justify-end bg-black/50 backdrop-blur-xs">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(e) => e.stopPropagation()}
        className="flex h-[100dvh] w-full max-w-md flex-col border-l border-zinc-200 bg-white p-4 shadow-2xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900"
      >
        <div className="mb-4 flex shrink-0 items-center justify-between gap-3 border-b border-zinc-200/70 pb-3.5 sm:mb-5 sm:pb-4 dark:border-zinc-800">
          <h3 className="min-w-0 truncate text-base font-semibold text-zinc-900 dark:text-zinc-100">{title}</h3>
          <button
            type="button"
            aria-label="关闭抽屉"
            onClick={onClose}
            className="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg text-zinc-400 transition-colors hover:bg-zinc-100 hover:text-zinc-700 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
          >
            ✕
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

// --- CopySnippet, EmptyState & Skeleton ---

export function CopySnippet({ code, className }: { code: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (timerRef.current !== undefined) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    const ok = await copyToClipboard(code);
    if (ok) {
      setCopied(true);
      if (timerRef.current !== undefined) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="relative overflow-hidden rounded-xl border border-zinc-200 bg-zinc-50 font-mono text-xs text-zinc-800 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-200">
      <div className={cn('w-full overflow-auto px-3.5 py-2.5 pr-20', className)}>
        <pre className="m-0 whitespace-pre-wrap break-all leading-relaxed">{code}</pre>
      </div>
      <button
        type="button"
        onClick={handleCopy}
        className={cn(
          'absolute top-2 right-3 z-10 cursor-pointer rounded-md border px-2.5 py-1 text-[11px] font-sans font-medium shadow-2xs transition',
          copied
            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
            : 'border-zinc-300 bg-white text-zinc-700 hover:bg-zinc-100 dark:border-zinc-700 dark:bg-zinc-800 dark:text-zinc-200 dark:hover:bg-zinc-700',
        )}
      >
        {copied ? '已复制 ✓' : '复制'}
      </button>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-zinc-200 px-6 py-12 text-center dark:border-zinc-800">
      <p className="text-sm font-medium text-zinc-800 dark:text-zinc-200">{title}</p>
      {description && <p className="mt-1 max-w-sm text-xs text-zinc-500 dark:text-zinc-400">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-lg bg-zinc-200/80 dark:bg-zinc-800/80', className)} />;
}
