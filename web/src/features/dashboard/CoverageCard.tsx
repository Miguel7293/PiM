import type { TacticCoverage } from '../../api/types';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { tacticName } from './labels';

/**
 * Compact ATT&CK coverage: only the tactics with findings. The table view
 * keeps every tactic, reviewed or not, so nothing is hidden.
 */
export function CoverageCard({ tactics }: { tactics: TacticCoverage[] }) {
  const { t } = useI18n();
  const title = t('dashboard.coverage');
  const reviewed = tactics.filter((c) => c.reviewed).length;
  const hit = tactics.filter((c) => c.reviewed && c.findings > 0);

  const table = (
    <Table
      caption={title}
      rows={tactics}
      rowKey={(c) => c.id}
      columns={[
        { key: 'name', header: t('table.tactic'), render: (c) => tacticName(t, c.id, c.name) },
        { key: 'reviewed', header: t('table.reviewed'), render: (c) => (c.reviewed ? t('common.yes') : t('common.no')) },
        { key: 'findings', header: t('table.findings'), align: 'right', render: (c) => (c.reviewed ? c.findings : '—') },
      ]}
    />
  );

  return (
    <ChartCard title={title} table={table}>
      {hit.length === 0 ? (
        <p className="pim-note">{t('dashboard.coverageEmpty')}</p>
      ) : (
        <ul className="pim-dash-tactics">
          {hit.map((c) => {
            const name = tacticName(t, c.id, c.name);
            const label = t('dashboard.coverageTactic', { name, count: c.findings });
            return (
              <li key={c.id} className="pim-dash-tactic" title={label} aria-label={label}>
                <span className="pim-dash-tactic__name" aria-hidden="true">
                  {name}
                </span>
                <span className="pim-dash-tactic__meta" aria-hidden="true">
                  <span className="pim-dash-tactic__id">{c.id}</span>
                  <span className="pim-dash-tactic__count">{c.findings}</span>
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <p className="pim-dash-footnote">{t('dashboard.coverageSummary', { reviewed, total: tactics.length })}</p>
    </ChartCard>
  );
}
