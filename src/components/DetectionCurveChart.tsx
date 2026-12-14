import React, { useState } from 'react';

interface CurvePoint {
  k: number;
  theoF10: number;
  theoF20: number;
  theoF50: number;
}

interface DetectionCurveChartProps {
  data: CurvePoint[];
  activeK: number;
}

export const DetectionCurveChart: React.FC<DetectionCurveChartProps> = ({
  data,
  activeK,
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (!data || data.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center border border-slate-800 rounded-lg bg-[#0B0F17] text-sm text-slate-400">
        Run Experiment 001 to plot detection probability curves.
      </div>
    );
  }

  const width = 760;
  const height = 270;
  const padLeft = 52;
  const padRight = 24;
  const padTop = 20;
  const padBottom = 38;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const minK = data[0].k;
  const maxK = data[data.length - 1].k;
  const xScale = (k: number) =>
    padLeft + ((k - minK) / Math.max(1, maxK - minK)) * plotW;
  const yScale = (p: number) => padTop + (1 - p) * plotH;

  const buildPath = (accessor: (d: CurvePoint) => number) =>
    data
      .map(
        (d, idx) =>
          `${idx === 0 ? 'M' : 'L'} ${xScale(d.k).toFixed(1)} ${yScale(accessor(d)).toFixed(1)}`
      )
      .join(' ');

  const hovered = hoverIdx !== null ? data[hoverIdx] : null;
  const activePoint =
    data.reduce((prev, curr) =>
      Math.abs(curr.k - activeK) < Math.abs(prev.k - activeK) ? curr : prev
    ) ?? data[0];

  return (
    <div className="relative w-full">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">
            Theoretical Detection Probability Without Replacement
          </h4>
          <p className="text-xs text-slate-400">
            P(detection) = 1 - C(N - C, k) / C(N, k) across sample count k
          </p>
        </div>
        <div className="flex items-center gap-5 text-xs font-mono tabular-nums">
          <span className="flex items-center gap-2 text-cyan-400">
            <span className="inline-block w-3 h-0.5 bg-cyan-400" /> f = 50%
          </span>
          <span className="flex items-center gap-2 text-amber-400">
            <span className="inline-block w-3 h-0.5 bg-amber-400" /> f = 20%
          </span>
          <span className="flex items-center gap-2 text-slate-300">
            <span className="inline-block w-3 h-0.5 bg-slate-400" /> f = 10%
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto bg-[#0B0F17] border border-slate-800 rounded-lg cursor-crosshair select-none"
        onMouseLeave={() => setHoverIdx(null)}
      >
        {/* Horizontal Grid */}
        {[0, 0.25, 0.5, 0.75, 1].map((tick) => {
          const y = yScale(tick);
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="#1E293B"
                strokeWidth="1"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                className="fill-slate-400 text-[10px] font-mono"
              >
                {Math.round(tick * 100)}%
              </text>
            </g>
          );
        })}

        {/* Active k Marker */}
        <line
          x1={xScale(activePoint.k)}
          y1={padTop}
          x2={xScale(activePoint.k)}
          y2={height - padBottom}
          stroke="#06B6D4"
          strokeDasharray="4 4"
          strokeOpacity="0.45"
        />

        {/* Curves */}
        <path
          d={buildPath((d) => d.theoF10)}
          fill="none"
          stroke="#94A3B8"
          strokeWidth="2"
        />
        <path
          d={buildPath((d) => d.theoF20)}
          fill="none"
          stroke="#F59E0B"
          strokeWidth="2.2"
        />
        <path
          d={buildPath((d) => d.theoF50)}
          fill="none"
          stroke="#06B6D4"
          strokeWidth="2.4"
        />

        {/* X Axis Labels */}
        {data.map((d, idx) => {
          const x = xScale(d.k);
          const showLabel = idx % 2 === 0 || idx === data.length - 1;
          return (
            <g key={d.k}>
              {showLabel && (
                <text
                  x={x}
                  y={height - 12}
                  textAnchor="middle"
                  className="fill-slate-400 text-[10px] font-mono"
                >
                  k={d.k}
                </text>
              )}
              <rect
                x={x - plotW / (data.length * 2)}
                y={padTop}
                width={plotW / data.length}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(idx)}
              />
            </g>
          );
        })}

        {/* Hover Crosshair & Points */}
        {hovered && (
          <g>
            <line
              x1={xScale(hovered.k)}
              y1={padTop}
              x2={xScale(hovered.k)}
              y2={height - padBottom}
              stroke="#E2E8F0"
              strokeWidth="1"
              strokeOpacity="0.4"
            />
            <circle
              cx={xScale(hovered.k)}
              cy={yScale(hovered.theoF50)}
              r="4"
              fill="#06B6D4"
            />
            <circle
              cx={xScale(hovered.k)}
              cy={yScale(hovered.theoF20)}
              r="4"
              fill="#F59E0B"
            />
            <circle
              cx={xScale(hovered.k)}
              cy={yScale(hovered.theoF10)}
              r="4"
              fill="#94A3B8"
            />
          </g>
        )}
      </svg>

      {/* Monospace Crosshair HUD */}
      <div className="mt-2 flex flex-wrap items-center justify-between text-xs font-mono tabular-nums text-slate-400">
        <span>
          {hovered ? `Probe k = ${hovered.k}` : `Configured k = ${activePoint.k}`}
        </span>
        <div className="flex items-center gap-4">
          <span className="text-slate-300">
            10% corrupt: {((hovered ?? activePoint).theoF10 * 100).toFixed(1)}%
          </span>
          <span className="text-amber-400">
            20% corrupt: {((hovered ?? activePoint).theoF20 * 100).toFixed(1)}%
          </span>
          <span className="text-cyan-400">
            50% corrupt: {((hovered ?? activePoint).theoF50 * 100).toFixed(1)}%
          </span>
        </div>
      </div>
    </div>
  );
};
