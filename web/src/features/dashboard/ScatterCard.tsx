import { hasCvss, RATED_SEVERITIES, type RiskPoint } from '../../api/dashboard';
import { Legend } from '../../design/charts/Legend';
import { ScatterChart } from '../../design/charts/ScatterChart';
import { SeverityBadge, severityColor } from '../../design/components/SeverityBadge';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { useFormat } from './format';
import { severityLegend } from './severity';

/** Only this many points get a direct label, to keep the chart legible. */
const LABELLED = 2;

const isRated = (p: RiskPoint) => (RATED_SEVERITIES as readonly string[]).includes(p.severity);

export function ScatterCard({ points }: { points: RiskPoint[] }) {
  const { t } = useI18n();
  const f = useFormat();
  const title = t('dashboard.scatter.title');
  // Without CVSS a finding has no place on the vertical axis; drawing it at 0
  // would claim a score it does not have, so it is only counted below.
  const placed = points.filter(hasCvss);
  const unplaced = points.length - placed.length;
  const cvss = (p: RiskPoint) => (hasCvss(p) ? p.cvss.toFixed(1) : t('dashboard.scatter.noScore'));
  const labelled = new Set(
    [...placed]
      .sort((a, b) => b.priority - a.priority)
      .slice(0, LABELLED)
      .map((p) => p.finding_id),
  );

  const table = (
    <Table
      caption={title}
      minWidth={520}
      rows={[...points].sort((a, b) => b.priority - a.priority)}
      rowKey={(p) => p.finding_id}
      columns={[
        { key: 'pkg', header: t('table.package'), render: (p) => <span className="pim-dash-mono">{`${p.package}@${p.version}`}</span> },
        { key: 'vuln', header: t('table.vulnerability'), render: (p) => <span className="pim-dash-mono">{p.vuln_id}</span> },
        { key: 'sev', header: t('table.severity'), render: (p) => <SeverityBadge severity={p.severity} /> },
        { key: 'cvss', header: t('table.cvss'), align: 'right', render: cvss },
        { key: 'epss', header: t('table.epss'), align: 'right', render: (p) => f.percent(p.epss) },
        { key: 'kev', header: t('table.kev'), render: (p) => (p.kev ? t('common.yes') : t('common.no')) },
      ]}
    />
  );

  return (
    <ChartCard title={title} className="pim-dash-scatter" extra={<span className="pim-dash-axes">{t('dashboard.scatter.axes')}</span>} table={table}>
      <ScatterChart
        label={t('dashboard.scatter.aria')}
        xTitle={t('dashboard.scatter.x')}
        yTitle={t('dashboard.scatter.y')}
        zone={{ x: 0.5, y: 5, label: t('dashboard.scatter.zone') }}
        points={placed.map((p) => ({
          key: p.finding_id,
          x: p.epss,
          y: p.cvss,
          color: severityColor[p.severity],
          ring: p.kev,
          label: labelled.has(p.finding_id) ? p.package : undefined,
          title: `${p.package} ${p.version} · ${p.vuln_id}`,
          details: [
            { key: 'sev', label: t('table.severity'), value: t(`severity.${p.severity}`), color: severityColor[p.severity] },
            { key: 'cvss', label: t('table.cvss'), value: cvss(p) },
            { key: 'epss', label: t('table.epss'), value: f.percent(p.epss) },
            ...(p.kev ? [{ key: 'kev', label: t('table.kev'), value: t('common.yes') }] : []),
          ],
        }))}
      />
      <Legend
        label={t('chart.legend')}
        items={[...severityLegend(t, placed.some((p) => !isRated(p))), { label: t('dashboard.scatter.kevLegend'), mark: 'ring' }]}
      />
      <p className="pim-chart__note">{t('dashboard.scatter.kevNote')}</p>
      {unplaced > 0 && (
        <p className="pim-chart__note" data-testid="scatter-unplaced">
          {t('dashboard.scatter.unplaced', { count: unplaced })}
        </p>
      )}
    </ChartCard>
  );
}
