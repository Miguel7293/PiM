import type { Gap } from '../../api/types';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { componentLabel, gapKind } from './model';

/** Components an agent could not assess, with why and how to fix it. */
export function GapsSection({ gaps }: { gaps: Gap[] }) {
  const { t } = useI18n();
  const title = t('reports.gaps');
  return (
    <Card title={title}>
      {gaps.length === 0 ? (
        <EmptyState title={t('reports.gaps.empty')} />
      ) : (
        <>
          <p className="pim-note pim-report-gaps__intro">{t('reports.gaps.intro')}</p>
          <Table
            caption={title}
            minWidth={560}
            rows={gaps}
            rowKey={(g) => `${g.agent}|${g.component_id}|${g.reason}`}
            columns={[
              {
                key: 'component',
                header: t('table.component'),
                render: (g) => (
                  <span className="pim-mono" title={g.component_id}>
                    {componentLabel(g.component_id)}
                  </span>
                ),
              },
              {
                key: 'reason',
                header: t('reports.gaps.reason'),
                render: (g) => {
                  const kind = gapKind(g.reason);
                  return kind === 'other' ? g.reason : t(`reports.gap.${kind}`);
                },
              },
              { key: 'fix', header: t('reports.gaps.fix'), render: (g) => t(`reports.gap.${gapKind(g.reason)}.fix`) },
            ]}
          />
        </>
      )}
    </Card>
  );
}
