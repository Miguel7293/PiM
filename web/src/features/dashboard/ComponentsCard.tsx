import type { ComponentImpact } from '../../api/dashboard';
import { totalCount } from '../../api/dashboard';
import { Legend } from '../../design/charts/Legend';
import { SegmentedBar, segmentsSummary } from '../../design/charts/SegmentedBar';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { severityLegend, severitySegments } from './severity';

export function ComponentsCard({ components }: { components: ComponentImpact[] }) {
  const { t } = useI18n();
  const title = t('dashboard.components');
  const widest = Math.max(1, ...components.map((c) => totalCount(c.counts)));
  const kind = (c: ComponentImpact) => (c.direct ? t('dashboard.componentDirect') : t('dashboard.componentTransitive'));

  const table = (
    <Table
      caption={title}
      minWidth={480}
      rows={components}
      rowKey={(c) => c.component_id}
      columns={[
        { key: 'name', header: t('table.component'), render: (c) => <span className="pim-dash-mono">{`${c.name}@${c.version}`}</span> },
        { key: 'kind', header: t('table.dependency'), render: kind },
        { key: 'critical', header: t('severity.critical'), align: 'right', render: (c) => c.counts.critical },
        { key: 'high', header: t('severity.high'), align: 'right', render: (c) => c.counts.high },
        { key: 'medium', header: t('severity.medium'), align: 'right', render: (c) => c.counts.medium },
        { key: 'low', header: t('severity.low'), align: 'right', render: (c) => c.counts.low },
        { key: 'unknown', header: t('severity.unknown'), align: 'right', render: (c) => c.counts.unknown },
      ]}
    />
  );

  return (
    <ChartCard title={title} table={table}>
      <ul className="pim-dash-list">
        {components.map((c) => {
          const segments = severitySegments(t, c.counts);
          return (
            <li key={c.component_id} className="pim-dash-component">
              <span className="pim-dash-component__head">
                <span className="pim-dash-mono">{`${c.name}@${c.version}`}</span>
                <span className="pim-dash-component__kind">{kind(c)}</span>
              </span>
              <SegmentedBar segments={segments} total={widest} label={segmentsSummary(segments)} />
            </li>
          );
        })}
      </ul>
      <Legend label={t('chart.legend')} items={severityLegend(t)} />
    </ChartCard>
  );
}
