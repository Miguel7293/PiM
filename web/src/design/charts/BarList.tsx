export interface BarListRow {
  key: string;
  /** Short code shown before the bar, e.g. "A03". */
  code: string;
  name: string;
  value: number;
}

/** Horizontal bars with the name inside the track and the value at the end. */
export function BarList({ label, rows, max }: { label: string; rows: BarListRow[]; max?: number }) {
  const top = max ?? Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="pim-barlist" aria-label={label}>
      {rows.map((row) => (
        <li key={row.key} className="pim-barlist__row" title={`${row.code} ${row.name}: ${row.value}`}>
          <span className="pim-barlist__id">{row.code}</span>
          <span className="pim-barlist__track">
            {row.value > 0 && (
              <span
                className="pim-barlist__bar"
                style={{ width: `${Math.round((row.value / top) * 100)}%` }}
                aria-hidden="true"
              />
            )}
            <span className="pim-barlist__name">{row.name}</span>
          </span>
          <span className="pim-barlist__value">{row.value}</span>
        </li>
      ))}
    </ul>
  );
}
