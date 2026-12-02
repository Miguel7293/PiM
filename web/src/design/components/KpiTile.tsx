import type { ReactNode } from 'react';

export type KpiTone = 'neutral' | 'good' | 'bad';

export interface KpiTileProps {
  label: string;
  value: ReactNode;
  delta?: string;
  deltaTone?: KpiTone;
  /** CSS colour (a token var) for the swatch next to the label. */
  swatch?: string;
}

export function KpiTile({ label, value, delta, deltaTone = 'neutral', swatch }: KpiTileProps) {
  return (
    <div className="pim-kpi">
      <span className="pim-kpi__label">
        {swatch && <span className="pim-swatch" style={{ background: swatch }} aria-hidden="true" />}
        {label}
      </span>
      <span className="pim-kpi__value">{value}</span>
      {delta && <span className={`pim-kpi__delta pim-kpi__delta--${deltaTone}`}>{delta}</span>}
    </div>
  );
}
