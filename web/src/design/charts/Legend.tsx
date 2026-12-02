export type LegendMark = 'solid' | 'dashed' | 'ring';

export interface LegendItem {
  label: string;
  /** CSS colour (a token var); ignored for dashed marks. */
  color?: string;
  mark?: LegendMark;
}

/** Text legend: charts never rely on colour alone. */
export function Legend({ label, items }: { label: string; items: LegendItem[] }) {
  return (
    <ul className="pim-legend" aria-label={label}>
      {items.map((item) => {
        const mark = item.mark ?? 'solid';
        return (
          <li key={item.label} className="pim-legend__item">
            <span
              className={mark === 'solid' ? 'pim-legend__swatch' : `pim-legend__swatch pim-legend__swatch--${mark}`}
              style={mark === 'solid' ? { background: item.color } : undefined}
              aria-hidden="true"
            />
            {item.label}
          </li>
        );
      })}
    </ul>
  );
}
