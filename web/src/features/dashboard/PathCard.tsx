import { Link } from 'react-router-dom';
import type { TopPath } from '../../api/dashboard';
import { Card } from '../../design/components/Card';
import { severityColor } from '../../design/components/SeverityBadge';
import { useI18n } from '../../i18n/useI18n';
import { stateName } from './labels';

interface PathRow {
  key: string;
  state: string;
  via: string;
  technique?: string;
  color: string;
}

export function PathCard({ path, total }: { path: TopPath | null; total: number }) {
  const { t } = useI18n();
  const findings = new Map((path?.findings ?? []).map((f) => [f.id, f]));

  const rows: PathRow[] = [];
  if (path && path.states[0]) {
    rows.push({
      key: path.states[0],
      state: stateName(t, path.states[0]),
      via: t('dashboard.pathStart'),
      color: 'var(--color-accent-bright)',
    });
    for (const step of path.steps) {
      const finding = findings.get(step.attrs?.finding ?? '');
      rows.push({
        key: `${step.from}>${step.to}`,
        state: stateName(t, step.to),
        via: finding ? `${finding.package} ${finding.version} · ${finding.vuln_id}` : '',
        technique: step.attrs?.technique,
        color: finding ? severityColor[finding.severity] : severityColor.unknown,
      });
    }
  }
  const firstFix = findings.get(path?.steps[0]?.attrs?.finding ?? '');

  return (
    <Card
      title={t('dashboard.topPath')}
      className="pim-dash--n2"
      action={<Link to="/paths">{t('dashboard.pathsCount', { count: total })}</Link>}
    >
      {rows.length === 0 ? (
        <p className="pim-note">{t('dashboard.pathEmpty')}</p>
      ) : (
        <ol className="pim-dash-path">
          {rows.map((row, i) => (
            <li key={row.key} className="pim-dash-path__step">
              <span className="pim-dash-path__rail" aria-hidden="true">
                <span className="pim-dash-path__dot" style={{ borderColor: row.color }} />
                {i < rows.length - 1 && <span className="pim-dash-path__line" />}
              </span>
              <span className="pim-dash-path__body">
                <span className="pim-dash-path__state">{row.state}</span>
                {row.via && <span className="pim-dash-path__via">{row.via}</span>}
              </span>
              {row.technique && (
                <span className="pim-dash-path__tech" title={t('dashboard.technique', { id: row.technique })}>
                  {row.technique}
                </span>
              )}
            </li>
          ))}
        </ol>
      )}
      <p className="pim-note">
        {t('dashboard.topPathNote')}
        {firstFix && ` ${t('dashboard.pathFix', { package: firstFix.package })}`}
      </p>
    </Card>
  );
}
