import { useId, useState } from 'react';
import type { TacticCoverage } from '../../api/types';
import { Legend } from '../../design/charts/Legend';
import { ViewToggle } from '../../design/charts/ViewToggle';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { tacticName } from '../dashboard/labels';
import { tacticState } from './model';

/** Every ATT&CK tactic the scan reports, in its order, however many arrive. */
export function CoverageSection({ tactics }: { tactics: TacticCoverage[] }) {
  const { t } = useI18n();
  const [showTable, setShowTable] = useState(false);
  const bodyId = useId();
  const title = t('reports.coverage');
  const reviewed = tactics.filter((c) => c.reviewed).length;
  const stateLabel = (c: TacticCoverage) => {
    const state = tacticState(c);
    return state === 'hit' ? t('reports.coverage.hit', { count: c.findings }) : t(`reports.coverage.${state}`);
  };

  if (tactics.length === 0) {
    return (
      <Card title={title}>
        <EmptyState title={t('reports.coverage.empty')} />
      </Card>
    );
  }

  return (
    <Card
      title={title}
      action={
        <div className="pim-report-actions">
          <span className="pim-note">{t('reports.coverage.summary', { reviewed, total: tactics.length })}</span>
          <ViewToggle showTable={showTable} controls={bodyId} onToggle={() => setShowTable((v) => !v)} />
        </div>
      }
    >
      <div id={bodyId}>
        {showTable ? (
          <Table
            caption={title}
            minWidth={420}
            rows={tactics}
            rowKey={(c) => c.id}
            columns={[
              { key: 'name', header: t('table.tactic'), render: (c) => tacticName(t, c.id, c.name) },
              { key: 'id', header: t('table.id'), render: (c) => <span className="pim-mono">{c.id}</span> },
              { key: 'state', header: t('reports.coverage.state'), render: stateLabel },
              { key: 'findings', header: t('table.findings'), align: 'right', render: (c) => (c.reviewed ? c.findings : '—') },
            ]}
          />
        ) : (
          <ul className="pim-report-tactics" aria-label={title}>
            {tactics.map((c) => {
              const name = tacticName(t, c.id, c.name);
              const state = stateLabel(c);
              return (
                <li key={c.id} className={`pim-report-tactic pim-report-tactic--${tacticState(c)}`}>
                  <span className="pim-report-tactic__name">{name}</span>
                  <span className="pim-report-tactic__id">{c.id}</span>
                  <span className="pim-report-tactic__state">{state}</span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      <div className="pim-report-legend">
        <Legend
          label={t('chart.legend')}
          items={[
            { label: t('reports.coverage.legendHit'), color: 'var(--sev-high)' },
            { label: t('reports.coverage.legendClean'), color: 'var(--color-ok)' },
            { label: t('reports.coverage.legendOff'), mark: 'dashed' },
          ]}
        />
      </div>
    </Card>
  );
}
