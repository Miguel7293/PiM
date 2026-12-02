import { useId, useState, type KeyboardEvent } from 'react';
import { ChartTooltip, type TooltipRow } from './Tooltip';

export interface ScatterPoint {
  key: string;
  /** 0-1 (EPSS). */
  x: number;
  /** 0-10 (CVSS). */
  y: number;
  color: string;
  /** Draw a ring (e.g. actively exploited). */
  ring?: boolean;
  /** Direct label; give it only to the few points that need one. */
  label?: string;
  /** Accessible name and tooltip title. */
  title: string;
  details?: TooltipRow[];
}

export interface ScatterChartProps {
  label: string;
  points: ScatterPoint[];
  xTitle: string;
  yTitle: string;
  /** Upper-right "act now" zone: from these x and y values to the corner. */
  zone?: { x: number; y: number; label: string };
}

const W = 320;
const H = 236;
const X0 = 40;
const X1 = 310;
const Y0 = 190;
const Y1 = 10;

const px = (x: number) => X0 + Math.min(Math.max(x, 0), 1) * (X1 - X0);
const py = (y: number) => Y0 - (Math.min(Math.max(y, 0), 10) / 10) * (Y0 - Y1);

/** CVSS × EPSS dispersion; every point is focusable and has a tooltip. */
export function ScatterChart({ label, points, xTitle, yTitle, zone }: ScatterChartProps) {
  const [active, setActive] = useState(-1);
  const tooltipId = useId();
  const current = points[active];

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === 'Escape') setActive(-1);
  }

  return (
    <div className="pim-chart">
      <svg className="pim-chart__svg" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={label}>
        <g aria-hidden="true">
          {zone && (
            <>
              <rect className="pim-chart__zone" x={px(zone.x)} y={Y1} width={X1 - px(zone.x)} height={py(zone.y) - Y1} rx="4" />
              <text className="pim-chart__zone-label" x={X1 - 6} y={py(zone.y) - 8} textAnchor="end">
                {zone.label}
              </text>
            </>
          )}
          <line className="pim-chart__axis-line" x1={X0} x2={X1} y1={Y0} y2={Y0} />
          <line className="pim-chart__axis-line" x1={X0} x2={X0} y1={Y1} y2={Y0} />
          <line className="pim-chart__guide" x1={X0} x2={X1} y1={py(5)} y2={py(5)} />
          <line className="pim-chart__guide" x1={px(0.5)} x2={px(0.5)} y1={Y1} y2={Y0} />
          <text className="pim-chart__tick" x={X0 - 8} y={Y1 + 4} textAnchor="end">10</text>
          <text className="pim-chart__tick" x={X0 - 8} y={py(5) + 4} textAnchor="end">5</text>
          <text className="pim-chart__tick" x={X0 - 8} y={Y0 + 3} textAnchor="end">0</text>
          <text className="pim-chart__tick" x={X0} y={Y0 + 16}>0%</text>
          <text className="pim-chart__tick" x={X1} y={Y0 + 16} textAnchor="end">100%</text>
          <text className="pim-chart__axis-title" x={(X0 + X1) / 2} y={H - 10} textAnchor="middle">
            {xTitle}
          </text>
          <text className="pim-chart__axis-title" x={12} y={(Y0 + Y1) / 2} textAnchor="middle" transform={`rotate(-90 12 ${(Y0 + Y1) / 2})`}>
            {yTitle}
          </text>
        </g>
        {points.map((p, i) => (
          <circle
            key={p.key}
            className={p.ring ? 'pim-chart__point pim-chart__point--ring' : 'pim-chart__point'}
            cx={px(p.x)}
            cy={py(p.y)}
            r={p.ring ? 7 : 5.5}
            fill={p.color}
            tabIndex={0}
            role="img"
            aria-label={[p.title, ...(p.details ?? []).map((d) => `${d.label} ${d.value}`)].join(', ')}
            aria-describedby={active === i ? tooltipId : undefined}
            data-testid={`point-${p.key}`}
            onMouseEnter={() => setActive(i)}
            onMouseLeave={() => setActive(-1)}
            onFocus={() => setActive(i)}
            onBlur={() => setActive(-1)}
            onKeyDown={onKeyDown}
          />
        ))}
        {points
          .filter((p) => p.label)
          .map((p) => {
            const nearRight = px(p.x) > X1 - 70;
            return (
              <text
                key={`label-${p.key}`}
                className="pim-chart__label"
                x={px(p.x) + (nearRight ? -10 : 10)}
                y={py(p.y) + 16}
                textAnchor={nearRight ? 'end' : 'start'}
                aria-hidden="true"
              >
                {p.label}
              </text>
            );
          })}
      </svg>
      {current && (
        <ChartTooltip
          id={tooltipId}
          left={(px(current.x) / W) * 100}
          top={((py(current.y) + 12) / H) * 100}
          title={current.title}
          rows={current.details}
        />
      )}
    </div>
  );
}
