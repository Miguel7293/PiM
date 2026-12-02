import type { TacticCoverage } from '../../api/types';
import { sequentialStep } from '../../design/charts/scale';
import { SequentialLegend } from '../../design/charts/SequentialLegend';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { tacticName } from './labels';

/** ATT&CK tactics in the order the data lists them, however many arrive. */
export function CoverageCard({ tactics }: { tactics: TacticCoverage[] }) {
  const { t } = useI18n();
  const title = t('dashboard.coverage');
  const reviewed = tactics.filter((c) => c.reviewed).length;

  const table = (
    <Table
      caption={title}
      minWidth={420}
      rows={tactics}
      rowKey={(c) => c.id}
      columns={[
        { key: 'name', header: t('table.tactic'), render: (c) => tacticName(t, c.id, c.name) },
        { key: 'id', header: t('table.id'), render: (c) => <span className="pim-dash-mono">{c.id}</span> },
        { key: 'reviewed', header: t('table.reviewed'), render: (c) => (c.reviewed ? t('common.yes') : t('common.no')) },
        { key: 'findings', header: t('table.findings'), align: 'right', render: (c) => (c.reviewed ? c.findings : '—') },
      ]}
    />
  );

  return (
    <ChartCard
      title={title}
      className="pim-dash--w3"
      extra={<span className="pim-note">{t('dashboard.coverageSummary', { reviewed, total: tactics.length })}</span>}
      table={table}
    >
      <ul className="pim-dash-tactics">
        {tactics.map((c) => {
          const name = tacticName(t, c.id, c.name);
          const label = c.reviewed
            ? t('dashboard.coverageTactic', { name, count: c.findings })
            : `${name}: ${t('dashboard.coverageNotReviewed')}`;
          return (
            <li
              key={c.id}
              title={label}
              aria-label={label}
              className={
                c.reviewed
                  ? `pim-dash-tactic pim-seq-${sequentialStep(c.findings)}`
                  : 'pim-dash-tactic pim-dash-tactic--off pim-seq-0'
              }
            >
              <span className="pim-dash-tactic__name" aria-hidden="true">
                {name}
              </span>
              <span className="pim-dash-tactic__meta" aria-hidden="true">
                <span className="pim-dash-tactic__id">{c.id}</span>
                <span className="pim-dash-tactic__count">{c.reviewed ? c.findings : '—'}</span>
              </span>
            </li>
          );
        })}
      </ul>
      <div className="pim-dash-legend-row">
        <SequentialLegend low="0" high="6+" />
        <span className="pim-legend__item">
          <span className="pim-legend__swatch pim-legend__swatch--dashed" aria-hidden="true" />
          {t('dashboard.coverageLegendNotReviewed')}
        </span>
      </div>
    </ChartCard>
  );
}
