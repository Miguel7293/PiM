const RADIUS = 40;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

export interface RingGaugeProps {
  value: number;
  max?: number;
  /** CSS colour (a token var) of the filled arc. */
  color: string;
  /** Accessible description, e.g. "Risk score 78 of 100". */
  label: string;
  size?: number;
}

export function RingGauge({ value, max = 100, color, label, size = 92 }: RingGaugeProps) {
  const ratio = Math.min(Math.max(value / max, 0), 1);
  const filled = Math.round(CIRCUMFERENCE * ratio);
  return (
    <svg className="pim-ring" width={size} height={size} viewBox="0 0 100 100" role="img" aria-label={label}>
      <circle className="pim-ring__track" cx="50" cy="50" r={RADIUS} strokeWidth="10" />
      <circle
        className="pim-ring__value"
        cx="50"
        cy="50"
        r={RADIUS}
        strokeWidth="10"
        stroke={color}
        strokeDasharray={`${filled} ${Math.ceil(CIRCUMFERENCE)}`}
        transform="rotate(-90 50 50)"
      />
      <text className="pim-ring__text" x="50" y="58" textAnchor="middle" aria-hidden="true">
        {Math.round(value)}
      </text>
    </svg>
  );
}
