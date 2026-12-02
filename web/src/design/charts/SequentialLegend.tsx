/** Legend of the sequential scale: low label, the four steps, high label. */
export function SequentialLegend({ low, high }: { low: string; high: string }) {
  return (
    <span className="pim-seq-legend">
      <span>{low}</span>
      <span className="pim-seq-legend__steps" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <span key={step} className={`pim-seq-legend__step pim-seq-${step}`} />
        ))}
      </span>
      <span>{high}</span>
    </span>
  );
}
