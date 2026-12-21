import type { OwaspCount } from '../../api/dashboard';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { owaspName } from './labels';

/** Categories with findings, most first; the table lists all ten. */
export function OwaspCard({ owasp }: { owasp: OwaspCount[] }) {
  const { t } = useI18n();
  const title = t('dashboard.owasp');
  const rows = owasp.map((o) => ({ key: o.id, code: o.id, name: owaspName(t, o.id), value: o.count }));
  const shown = rows.filter((r) => r.value > 0).sort((a, b) => b.value - a.value);
  const max = Math.max(1, ...shown.map((r) => r.value));

  const table = (
    <Table
      caption={title}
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
    <ChartCard title={title} table={table}>
      {shown.length === 0 ? (
        <p className="pim-note">{t('dashboard.owaspEmpty')}</p>
      ) : (
        <ul className="pim-dash-owasp" aria-label={title}>
          {shown.map((row) => (
            <li key={row.key} className="pim-dash-owasp__row" title={`${row.code} ${row.name}: ${row.value}`}>
              <span className="pim-dash-owasp__head">
                <span className="pim-dash-mono pim-dash-owasp__code">{row.code}</span>
                <span className="pim-dash-owasp__name">{row.name}</span>
                <span className="pim-dash-owasp__value">{row.value}</span>
              </span>
              <span className="pim-dash-owasp__track" aria-hidden="true">
                <span className="pim-dash-owasp__bar" style={{ width: `${Math.round((row.value / max) * 100)}%` }} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </ChartCard>
  );
}
