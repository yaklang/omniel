import React, { useState } from 'react';
import type { TimelinePoint } from '../types';
import { formatBps, formatNumber, formatPps, formatShortTimeNs, formatTimeNs } from '../format';

interface TrafficChartProps {
  points: TimelinePoint[];
  showDrops: boolean;
}

export const TrafficChart: React.FC<TrafficChartProps> = ({ points, showDrops }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (!points || points.length === 0) {
    return <div className="empty-inline">暂无时间序列数据</div>;
  }

  const width = 680;
  const height = 220;
  const padL = 56;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxBps = Math.max(...points.map((p) => p.bps), 1) * 1.15;
  const maxDrops = showDrops ? Math.max(...points.map((p) => p.dropped_packets), 1) : 1;

  const xOf = (i: number) =>
    padL + (points.length === 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
  const yOfBps = (bps: number) => padT + plotH - (bps / maxBps) * plotH;

  const linePath = points
    .map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(i).toFixed(1)},${yOfBps(p.bps).toFixed(1)}`)
    .join(' ');
  const areaPath = `${linePath} L${xOf(points.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${xOf(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;

  const yTicks = [0, 0.25, 0.5, 0.75, 1];
  const xTickStep = Math.max(1, Math.floor(points.length / 6));

  // New points may be fewer than those hoverIdx was set for.
  const active = hoverIdx !== null && hoverIdx < points.length ? points[hoverIdx] : null;

  return (
    <div className="chart-box">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="chart-svg"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="omniel-bps-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--viz-1)" stopOpacity="0.32" />
            <stop offset="100%" stopColor="var(--viz-1)" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        {yTicks.map((ratio) => {
          const val = maxBps * ratio;
          const y = padT + plotH - ratio * plotH;
          return (
            <g key={ratio}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} className="chart-grid" />
              <text x={padL - 8} y={y + 3} textAnchor="end" className="chart-axis">
                {formatBps(val).replace(' Gbps', 'G').replace(' Mbps', 'M')}
              </text>
            </g>
          );
        })}

        <path d={areaPath} fill="url(#omniel-bps-fill)" />
        <path d={linePath} fill="none" stroke="var(--viz-1)" strokeWidth="2" />

        {showDrops && points.map((p, i) => {
          if (p.dropped_packets <= 0) return null;
          const barH = Math.max(4, (p.dropped_packets / maxDrops) * (plotH * 0.26));
          return (
            <rect
              key={`drop-${i}`}
              x={xOf(i) - 3}
              y={padT + plotH - barH}
              width={6}
              height={barH}
              rx={1}
              fill="var(--viz-2)"
              opacity={0.85}
            />
          );
        })}

        {points.map((p, i) => {
          if (i % xTickStep !== 0 && i !== points.length - 1) return null;
          return (
            <text
              key={`xt-${i}`}
              x={xOf(i)}
              y={height - 6}
              textAnchor="middle"
              className="chart-axis"
            >
              {formatShortTimeNs(p.ts_ns)}
            </text>
          );
        })}

        {hoverIdx !== null && active && (
          <g>
            <line
              x1={xOf(hoverIdx)}
              y1={padT}
              x2={xOf(hoverIdx)}
              y2={padT + plotH}
              stroke="var(--border-strong)"
              strokeDasharray="3 3"
            />
            <circle
              cx={xOf(hoverIdx)}
              cy={yOfBps(active.bps)}
              r={4}
              fill="var(--viz-1)"
              stroke="var(--surface)"
              strokeWidth={2}
            />
          </g>
        )}

        {points.map((_, i) => {
          const stepW = plotW / Math.max(points.length - 1, 1);
          return (
            <rect
              key={`hit-${i}`}
              x={xOf(i) - stepW / 2}
              y={padT}
              width={stepW}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
            />
          );
        })}
      </svg>

      <div className="chart-footer">
        <div className="chart-legend">
          <span>
            <i className="dot dot-teal" />
            吞吐速率 (bps)
          </span>
          {showDrops && (
            <span>
              <i className="dot dot-orange" />
              丢包事件 (packets)
            </span>
          )}
        </div>
        {active ? (
          <div className="chart-readout mono">
            <span>{formatTimeNs(active.ts_ns)}</span>
            <span className="text-teal">{formatBps(active.bps)}</span>
            <span>{formatPps(active.pps)}</span>
            {showDrops && (
              <span className={active.dropped_packets > 0 ? 'text-warn' : 'text-3'}>
                丢包 {formatNumber(active.dropped_packets)}
              </span>
            )}
          </div>
        ) : (
          <div className="chart-readout text-3">悬停曲线查看分桶明细</div>
        )}
      </div>
    </div>
  );
};
