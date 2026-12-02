import { useId, useState, type KeyboardEvent } from 'react';
import { niceTicks } from './scale';
import { segmentsSummary, type Segment } from './SegmentedBar';
import { ChartTooltip } from './Tooltip';

export interface StackedColumn {
  key: string;
  label: string;
  /** Bottom to top. */
  segments: Segment[];
}

export interface StackedBarChartProps {
  /** Accessible name of the chart. */
  label: string;
  columns: StackedColumn[];
  /** Text for a column total, e.g. "26 findings". */
  totalLabel: (total: number) => string;
}

const W = 600;
const H = 230;
const LEFT = 36;
const RIGHT = 8;
const BASE = 200;
const TOP = 8;
const GAP = 2;

/**
 * Stacked columns with the total on top. Each column is focusable and shows
 * the same tooltip on hover and on keyboard focus.
 */
export function StackedBarChart({ label, columns, totalLabel }: StackedBarChartProps) {
  const [active, setActive] = useState(-1);
  const tooltipId = useId();
  const totals = columns.map((c) => c.segments.reduce((n, s) => n + s.value, 0));
  const ticks = niceTicks(Math.max(1, ...totals));
  const top = ticks[ticks.length - 1] ?? 1;
  const unit = (BASE - TOP - 16) / top;
  const step = (W - LEFT - RIGHT) / Math.max(columns.length, 1);
  const barWidth = Math.min(34, step * 0.6);
  const current = columns[active];

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === 'Escape') setActive(-1);
  }

  return (
    <div className="pim-chart">
      <svg className="pim-chart__svg" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={label}>
        {ticks.map((v) => (
          <g key={v} aria-hidden="true">
            <line className="pim-chart__grid" x1={LEFT} x2={W - RIGHT} y1={BASE - v * unit} y2={BASE - v * unit} />
            <text className="pim-chart__tick" x={LEFT - 8} y={BASE - v * unit + 4} textAnchor="end">
              {v}
            </text>
          </g>
        ))}
        {columns.map((column, i) => {
          const slot = LEFT + i * step;
          const x = slot + (step - barWidth) / 2;
          let y = BASE;
          const total = totals[i] ?? 0;
          return (
            <g key={column.key}>
              <rect
                className={active === i ? 'pim-chart__hover pim-chart__hover--active' : 'pim-chart__hover'}
                x={slot + 2}
                y={TOP}
                width={step - 4}
                height={BASE - TOP}
                rx="6"
                aria-hidden="true"
              />
              {column.segments.map((segment) => {
                const h = segment.value * unit;
                y -= h;
                if (segment.value <= 0) return null;
                return (
                  <rect
                    key={segment.key}
                    x={x}
                    y={y + GAP / 2}
                    width={barWidth}
                    height={Math.max(h - GAP, 1)}
                    rx="3"
                    fill={segment.color}
                    aria-hidden="true"
                  />
                );
              })}
              <text className="pim-chart__value" x={x + barWidth / 2} y={y - 6} textAnchor="middle" aria-hidden="true">
                {total}
              </text>
              <text className="pim-chart__tick" x={x + barWidth / 2} y={H - 10} textAnchor="middle" aria-hidden="true">
                {column.label}
              </text>
              <rect
                className="pim-chart__hit"
                x={slot + 2}
                y={0}
                width={step - 4}
                height={H}
                rx="6"
                tabIndex={0}
                role="img"
                aria-label={`${column.label}: ${totalLabel(total)}. ${segmentsSummary(column.segments)}`}
                aria-describedby={active === i ? tooltipId : undefined}
                data-testid={`column-${column.key}`}
                onMouseEnter={() => setActive(i)}
                onMouseLeave={() => setActive(-1)}
                onFocus={() => setActive(i)}
                onBlur={() => setActive(-1)}
                onKeyDown={onKeyDown}
              />
            </g>
          );
        })}
      </svg>
      {current && (
        <ChartTooltip
          id={tooltipId}
          left={((LEFT + active * step + step / 2) / W) * 100}
          top={2}
          title={`${current.label} · ${totalLabel(totals[active] ?? 0)}`}
          rows={[...current.segments].reverse().map((s) => ({ key: s.key, label: s.label, value: s.value, color: s.color }))}
        />
      )}
    </div>
  );
}
