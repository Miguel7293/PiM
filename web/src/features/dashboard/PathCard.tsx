import { Link } from 'react-router-dom';
import type { TopPath } from '../../api/dashboard';
import { Card } from '../../design/components/Card';
import { useI18n } from '../../i18n/useI18n';
import { stateName } from './labels';

interface PathRow {
  key: string;
  state: string;
  /** "package@version" of the finding the step relies on. */
  via: string;
  /** Full description of that finding, for the tooltip. */
  viaTitle?: string;
  technique?: string;
}

/** The highest-priority attack path as a list of steps. */
export function PathCard({ path, total }: { path: TopPath | null; total: number }) {
  const { t } = useI18n();
  const findings = new Map((path?.findings ?? []).map((f) => [f.id, f]));

  const rows: PathRow[] = [];
  if (path && path.states[0]) {
    rows.push({ key: path.states[0], state: stateName(t, path.states[0]), via: t('dashboard.pathStart') });
    for (const step of path.steps) {
      const finding = findings.get(step.attrs?.finding ?? '');
      rows.push({
        key: `${step.from}>${step.to}`,
        state: stateName(t, step.to),
        via: finding ? `${finding.package}@${finding.version}` : '',
        viaTitle: finding ? `${finding.package} ${finding.version} · ${finding.vuln_id}` : undefined,
        technique: step.attrs?.technique,
      });
    }
  }

  return (
    <Card title={t('dashboard.topPath')} className="pim-dash-path-card">
      {rows.length === 0 ? (
        <p className="pim-note">{t('dashboard.pathEmpty')}</p>
      ) : (
        <ol className="pim-dash-path">
          {rows.map((row, i) => (
            <li key={row.key} className="pim-dash-path__step">
              <span className="pim-dash-path__head">
                <span className="pim-dash-path__state">{row.state}</span>
                {row.technique && (
                  <span className="pim-dash-path__tech" title={t('dashboard.technique', { id: row.technique })}>
                    {row.technique}
                  </span>
                )}
              </span>
              {row.via && (
                <span className={i === 0 ? 'pim-dash-path__via' : 'pim-dash-path__via pim-dash-mono'} title={row.viaTitle}>
                  {row.via}
                </span>
              )}
            </li>
          ))}
        </ol>
      )}
      <p className="pim-dash-footnote">{t('dashboard.topPathNote')}</p>
      <Link to="/paths" className="pim-dash-more">
        {t('dashboard.openGraph', { count: total })}
      </Link>
    </Card>
  );
}
