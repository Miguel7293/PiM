const WIDTH = 120;
const HEIGHT = 26;
const PAD = 3;

/** Polyline points for values scaled into the sparkline box. */
export function sparklinePoints(values: number[]): string {
  if (values.length === 0) return '';
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const step = values.length > 1 ? WIDTH / (values.length - 1) : 0;
  return values
    .map((v, i) => {
      const y = max === min ? HEIGHT / 2 : PAD + ((max - v) / span) * (HEIGHT - PAD * 2);
      return `${round(i * step)},${round(y)}`;
    })
    .join(' ');
}

function round(n: number): number {
  return Math.round(n * 10) / 10;
}

/** Decorative trend line; the tile states the numbers in text. */
export function Sparkline({ values }: { values: number[] }) {
  const points = values.length === 1 ? `0,${HEIGHT / 2} ${WIDTH},${HEIGHT / 2}` : sparklinePoints(values);
  return (
    <svg className="pim-sparkline" viewBox={`0 0 ${WIDTH} ${HEIGHT}`} preserveAspectRatio="none" aria-hidden="true">
      <polyline points={points} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
