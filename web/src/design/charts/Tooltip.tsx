export interface TooltipRow {
  key: string;
  label: string;
  value: string | number;
  color?: string;
}

export interface ChartTooltipProps {
  id: string;
  title: string;
  rows?: TooltipRow[];
  /** Anchor as a percentage of the chart box. */
  left: number;
  top: number;
}

export function ChartTooltip({ id, title, rows = [], left, top }: ChartTooltipProps) {
  // Keep the box inside the chart near the edges.
  const clamped = Math.min(Math.max(left, 14), 86);
  return (
    <div id={id} role="tooltip" className="pim-tooltip" style={{ left: `${clamped}%`, top: `${top}%` }}>
      <div className="pim-tooltip__title">{title}</div>
      {rows.map((row) => (
        <div key={row.key} className="pim-tooltip__row">
          {row.color ? (
            <span className="pim-legend__swatch" style={{ background: row.color }} aria-hidden="true" />
          ) : (
            <span aria-hidden="true" />
          )}
          <span>{row.label}</span>
          <span className="pim-tooltip__value">{row.value}</span>
        </div>
      ))}
    </div>
  );
}
