import { useId } from 'react';
import { formatBytes, formatThroughputBps } from '@nexuswan/shared';
import { cn } from './utils';

export interface DualSeriesPoint {
  label: string;
  rx: number;
  tx: number;
}

/**
 * Shared responsive SVG dual-series (Rx / Tx) smooth area chart used across both
 * Web Panel (Cluster Live Throughput & Peer 24h/7d/30d History) and Tauri Desktop Client.
 */
export function TrafficAreaChart({
  data,
  mode = 'throughput',
  height = 180,
  className,
}: {
  data: DualSeriesPoint[];
  mode?: 'throughput' | 'volume';
  height?: number;
  className?: string;
}) {
  const uid = useId().replace(/:/g, '');
  const width = 640;
  const padTop = 14;
  const padBottom = 24;
  const plotHeight = height - padTop - padBottom;

  const safeData = data.length >= 2 ? data : [
    { label: '-', rx: 0, tx: 0 },
    ...(data.length === 1 ? data : [{ label: '现在', rx: 0, tx: 0 }]),
  ];

  const maxVal = Math.max(
    1024,
    ...safeData.map((d) => Math.max(d.rx, d.tx)),
  );

  const toX = (idx: number) => (idx / (safeData.length - 1)) * width;
  const toY = (val: number) => padTop + plotHeight - Math.min(1, Math.max(0, val / maxVal)) * plotHeight;

  const buildPath = (selector: (p: DualSeriesPoint) => number) => {
    return safeData
      .map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${toX(idx).toFixed(1)} ${toY(selector(pt)).toFixed(1)}`)
      .join(' ');
  };

  const buildArea = (selector: (p: DualSeriesPoint) => number) => {
    const line = buildPath(selector);
    const baseline = (padTop + plotHeight).toFixed(1);
    return `${line} L ${width} ${baseline} L 0 ${baseline} Z`;
  };

  const fmt = (v: number) => (mode === 'throughput' ? formatThroughputBps(v) : formatBytes(v));
  const latest = safeData[safeData.length - 1];

  return (
    <div className={cn('flex flex-col gap-2', className)}>
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-4 tabular-nums">
          <span className="inline-flex items-center gap-1.5 text-zinc-600 dark:text-zinc-300">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            下行 <strong className="font-semibold text-zinc-900 dark:text-zinc-100">{fmt(latest.rx)}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-zinc-600 dark:text-zinc-300">
            <span className="h-2 w-2 rounded-full bg-indigo-500" />
            上行 <strong className="font-semibold text-zinc-900 dark:text-zinc-100">{fmt(latest.tx)}</strong>
          </span>
        </div>
        <span className="font-mono text-[11px] text-zinc-400 tabular-nums">峰值 {fmt(maxVal)}</span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full overflow-visible select-none"
        style={{ height }}
        aria-label="Traffic chart"
      >
        <defs>
          <linearGradient id={`rxGrad_${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#10b981" stopOpacity="0.32" />
            <stop offset="100%" stopColor="#10b981" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id={`txGrad_${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" style={{ stopColor: 'var(--color-indigo-500)' }} stopOpacity="0.30" />
            <stop offset="100%" style={{ stopColor: 'var(--color-indigo-500)' }} stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {/* Horizontal subtle grid lines */}
        {[0, 0.5, 1].map((ratio) => {
          const y = padTop + plotHeight * ratio;
          return (
            <line
              key={ratio}
              x1={0}
              y1={y}
              x2={width}
              y2={y}
              stroke="currentColor"
              className="text-zinc-200/80 dark:text-zinc-800/90"
              strokeDasharray="3 3"
              strokeWidth={1}
            />
          );
        })}

        <path d={buildArea((d) => d.rx)} fill={`url(#rxGrad_${uid})`} />
        <path d={buildPath((d) => d.rx)} fill="none" stroke="#10b981" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />

        <path d={buildArea((d) => d.tx)} fill={`url(#txGrad_${uid})`} />
        <path d={buildPath((d) => d.tx)} fill="none" style={{ stroke: 'var(--color-indigo-500)' }} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />

        {/* X-axis first, middle, last labels */}
        <text x={0} y={height - 4} className="fill-zinc-400 text-[10px]" textAnchor="start">
          {safeData[0]?.label}
        </text>
        {safeData.length > 4 && (
          <text
            x={width / 2}
            y={height - 4}
            className="fill-zinc-400 text-[10px]"
            textAnchor="middle"
          >
            {safeData[Math.floor(safeData.length / 2)]?.label}
          </text>
        )}
        <text x={width} y={height - 4} className="fill-zinc-400 text-[10px]" textAnchor="end">
          {latest?.label}
        </text>
      </svg>
    </div>
  );
}
