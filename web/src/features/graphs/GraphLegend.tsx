import type { Severity } from '../../api/types';
import { severityColor } from '../../design/components/SeverityBadge';
import { useI18n } from '../../i18n/useI18n';

export type LegendShape =
  | 'start'
  | 'state'
  | 'goal'
  | 'selected'
  | 'dashed'
  | 'component'
  | 'entrypoint'
  | 'direct'
  | 'transitive'
  | 'dev';

export type GraphLegendItem = { label: string } & ({ mark: LegendShape } | { severity: Severity });

/** The graph's shapes and lines, drawn like the canvas and named in text. */
export function GraphLegend({ items, note }: { items: GraphLegendItem[]; note?: string }) {
  const { t } = useI18n();
  return (
    <div className="pim-graph-legend">
      <ul className="pim-legend" aria-label={t('chart.legend')}>
        {items.map((item) => (
          <li key={item.label} className="pim-legend__item">
            {'mark' in item ? <Shape mark={item.mark} /> : <SeverityMark severity={item.severity} />}
            {item.label}
          </li>
        ))}
      </ul>
      {note && <p className="pim-note">{note}</p>}
    </div>
  );
}

function SeverityMark({ severity }: { severity: Severity }) {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
      <circle cx="8" cy="8" r="5.5" fill="var(--color-text-muted)" stroke={severityColor[severity]} strokeWidth="3" />
    </svg>
  );
}

function Shape({ mark }: { mark: LegendShape }) {
  const stroke = 'var(--color-border-strong)';
  const fill = 'var(--color-surface)';
  let body;
  switch (mark) {
    case 'start':
      body = <ellipse cx="11" cy="8" rx="9" ry="6" fill={fill} stroke="var(--color-accent-bright)" strokeWidth="2" />;
      break;
    case 'state':
      body = <rect x="2" y="2" width="18" height="12" rx="3" fill={fill} stroke={stroke} strokeWidth="2" />;
      break;
    case 'goal':
      body = <polygon points="7,1 15,1 20,6 20,10 15,15 7,15 2,10 2,6" fill={fill} stroke="var(--sev-critical)" strokeWidth="2.5" />;
      break;
    case 'selected':
      body = <path d="M1 8h20" stroke="var(--color-accent-bright)" strokeWidth="3.5" />;
      break;
    case 'dashed':
      body = <path d="M1 8h20" stroke={stroke} strokeWidth="2" strokeDasharray="4 3" />;
      break;
    case 'component':
      body = <rect x="4" y="1" width="14" height="14" rx="3" fill="var(--color-accent-bright)" />;
      break;
    case 'entrypoint':
      body = <polygon points="11,1 18,8 11,15 4,8" fill="var(--color-ok)" />;
      break;
    case 'direct':
      body = <circle cx="11" cy="8" r="6" fill="var(--color-text-muted)" />;
      break;
    case 'transitive':
      body = <circle cx="11" cy="8" r="4" fill="var(--color-text-muted)" />;
      break;
    case 'dev':
      body = <circle cx="11" cy="8" r="6" fill="var(--color-text-muted)" opacity="0.4" />;
      break;
  }
  return (
    <svg width="22" height="16" viewBox="0 0 22 16" aria-hidden="true">
      {body}
    </svg>
  );
}
