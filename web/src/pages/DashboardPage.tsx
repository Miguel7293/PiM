import { Link } from 'react-router-dom';
import { getSampleScan } from '../api/sample';
import type { Severity } from '../api/types';
import { Card } from '../design/components/Card';
import { KpiTile } from '../design/components/KpiTile';
import { Notice } from '../design/components/Notice';
import { severityColor } from '../design/components/SeverityBadge';
import { useI18n } from '../i18n/useI18n';
import { FindingsTable } from './FindingsTable';
import { PageHeader } from './PageHeader';

const kpiSeverities: Severity[] = ['critical', 'high', 'medium', 'low'];

// Skeleton of the main dashboard (task 023 fills in charts and live data).
export function DashboardPage() {
  const { t } = useI18n();
  const scan = getSampleScan();
  const findings = scan.findings?.findings ?? [];
  const tactics = scan.coverage?.tactics ?? [];
  const topPath = scan.paths?.[0];
  const priority = [...findings]
    .sort((a, b) => (b.score.priority ?? 0) - (a.score.priority ?? 0))
    .slice(0, 5);

  return (
    <>
      <PageHeader title={t('dashboard.title')} subtitle={t('dashboard.subtitle')} />
      <Notice sampleData action={<Link to="/reports">{t('nav.reports')}</Link>} />

      <section aria-label={t('dashboard.kpis')} className="pim-row pim-row--tight">
        <KpiTile label={t('dashboard.kpiTotal')} value={findings.length} />
        {kpiSeverities.map((severity) => (
          <KpiTile
            key={severity}
            label={t(`severity.${severity}`)}
            swatch={severityColor[severity]}
            value={findings.filter((f) => f.severity === severity).length}
          />
        ))}
        <KpiTile label={t('dashboard.kpiKev')} value={findings.filter((f) => f.score.kev).length} />
        <KpiTile label={t('dashboard.kpiPaths')} value={scan.paths?.length ?? 0} />
      </section>

      <div className="pim-row">
        <Card
          title={t('dashboard.priority')}
          className="pim-card--wide"
          action={<Link to="/findings">{t('common.viewAll')}</Link>}
        >
          <FindingsTable caption={t('dashboard.priority')} findings={priority} />
        </Card>
        <Card
          title={t('dashboard.topPath')}
          className="pim-card--narrow"
          action={<Link to="/paths">{t('common.viewAll')}</Link>}
        >
          {topPath && (
            <ol className="pim-path">
              {topPath.steps.map((step) => (
                <li key={`${step.from}-${step.to}`}>
                  <span>{step.to.replace(/^state:/, '')}</span>
                  <span className="pim-mono">{step.attrs?.technique}</span>
                </li>
              ))}
            </ol>
          )}
          <p className="pim-note">{t('dashboard.topPathNote')}</p>
        </Card>
      </div>

      <Card
        title={t('dashboard.coverage')}
        action={
          <span className="pim-note">
            {t('dashboard.kpiCoverage')}:{' '}
            {t('dashboard.kpiCoverageValue', {
              reviewed: tactics.filter((c) => c.reviewed).length,
              total: tactics.length,
            })}
          </span>
        }
      >
        <ul className="pim-tactics">
          {tactics.map((tactic) => (
            <li key={tactic.id} className={tactic.reviewed ? 'pim-tactic' : 'pim-tactic pim-tactic--off'}>
              <span className="pim-tactic__name">{tactic.name}</span>
              <span className="pim-tactic__meta">
                <span className="pim-tactic__id">{tactic.id}</span>
                {tactic.reviewed ? (
                  <span className="pim-tactic__count">{tactic.findings}</span>
                ) : (
                  <span className="pim-tactic__off">{t('dashboard.coverageNotReviewed')}</span>
                )}
              </span>
            </li>
          ))}
        </ul>
      </Card>
    </>
  );
}
