import type { HistoryEntry } from '../../api/dashboard';
import { totalCount } from '../../api/dashboard';
import { Legend } from '../../design/charts/Legend';
import { StackedBarChart } from '../../design/charts/StackedBarChart';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { useFormat } from './format';
import { severityLegend, severitySegments } from './severity';

export function HistoryCard({ history }: { history: HistoryEntry[] }) {
  const { t } = useI18n();
  const f = useFormat();
  const title = t('dashboard.history.title');
  const columns = history.map((entry) => ({
    key: entry.scan_id,
    label: f.shortDate(entry.started_at),
    segments: severitySegments(t, entry.counts),
  }));

  const table = (
    <Table
      caption={title}
      minWidth={420}
      rows={history}
      rowKey={(entry) => entry.scan_id}
      columns={[
        { key: 'date', header: t('table.scan'), render: (e) => f.shortDate(e.started_at) },
        { key: 'critical', header: t('severity.critical'), align: 'right', render: (e) => e.counts.critical },
        { key: 'high', header: t('severity.high'), align: 'right', render: (e) => e.counts.high },
        { key: 'medium', header: t('severity.medium'), align: 'right', render: (e) => e.counts.medium },
        { key: 'low', header: t('severity.low'), align: 'right', render: (e) => e.counts.low },
        { key: 'unknown', header: t('severity.unknown'), align: 'right', render: (e) => e.counts.unknown },
        { key: 'total', header: t('table.total'), align: 'right', render: (e) => totalCount(e.counts) },
      ]}
    />
  );

  return (
    <ChartCard
      title={title}
      className="pim-dash--w2"
      extra={<Legend label={t('chart.legend')} items={severityLegend(t)} />}
      table={table}
    >
      <StackedBarChart
        label={t('dashboard.history.aria', { count: history.length })}
        columns={columns}
        totalLabel={(count) => t('dashboard.history.total', { count })}
      />
    </ChartCard>
  );
}
