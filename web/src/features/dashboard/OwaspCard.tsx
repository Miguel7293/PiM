import type { OwaspCount } from '../../api/dashboard';
import { BarList } from '../../design/charts/BarList';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { owaspName } from './labels';

export function OwaspCard({ owasp }: { owasp: OwaspCount[] }) {
  const { t } = useI18n();
  const title = t('dashboard.owasp');
  const rows = owasp.map((o) => ({ key: o.id, code: o.id, name: owaspName(t, o.id), value: o.count }));

  const table = (
    <Table
      caption={title}
      minWidth={360}
      rows={rows}
      rowKey={(r) => r.key}
      columns={[
        { key: 'id', header: t('table.id'), render: (r) => <span className="pim-dash-mono">{r.code}</span> },
        { key: 'name', header: t('table.category'), render: (r) => r.name },
        { key: 'count', header: t('table.findings'), align: 'right', render: (r) => r.value },
      ]}
    />
  );

  return (
    <ChartCard title={title} className="pim-dash--n2" table={table}>
      <BarList label={title} rows={rows} />
    </ChartCard>
  );
}
