export interface Segment {
  key: string;
  label: string;
  value: number;
  color: string;
}

export interface SegmentedBarProps {
  segments: Segment[];
  /** Accessible summary of the whole bar, e.g. "Critical 1, High 2". */
  label: string;
  /** Width of a full bar in data units; defaults to the sum of segments. */
  total?: number;
}

/** One bar split by category, with 2 px between segments. */
export function SegmentedBar({ segments, label, total }: SegmentedBarProps) {
  const visible = segments.filter((s) => s.value > 0);
  const sum = total ?? visible.reduce((n, s) => n + s.value, 0);
  if (visible.length === 0 || sum <= 0) {
    return <span className="pim-segbar pim-segbar--empty" role="img" aria-label={label} />;
  }
  return (
    <span className="pim-segbar" role="img" aria-label={label}>
      {visible.map((s) => (
        <span
          key={s.key}
          className="pim-segbar__seg"
          title={`${s.label}: ${s.value}`}
          style={{ width: `${((s.value / sum) * 100).toFixed(1)}%`, background: s.color }}
        />
      ))}
    </span>
  );
}

/** "Label value, Label value" summary for screen readers. */
export function segmentsSummary(segments: Segment[]): string {
  return segments
    .filter((s) => s.value > 0)
    .map((s) => `${s.label} ${s.value}`)
    .join(', ');
}
