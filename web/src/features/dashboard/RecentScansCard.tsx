import { Link } from 'react-router-dom';
import type { RecentScan } from '../../api/dashboard';
import { SegmentedBar, segmentsSummary } from '../../design/charts/SegmentedBar';
import { Card } from '../../design/components/Card';
import { Table, type Column } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ecosystemLabel } from '../scan/manifests';
import { useFormat } from './format';
import { severitySegments } from './severity';

export function RecentScansCard({ scans }: { scans: RecentScan[] }) {
  const { t } = useI18n();
  const f = useFormat();
  const title = t('dashboard.recent');

  const columns: Column<RecentScan>[] = [
    {
      key: 'project',
      header: t('table.project'),
      render: (s) => (
        <>
          <strong>{s.project}</strong>
          <span className="pim-dash-eco">{ecosystemLabel(s.ecosystem)}</span>
        </>
      ),
    },
    { key: 'date', header: t('table.date'), render: (s) => f.dateTime(s.started_at) },
    {
      key: 'ai',
      header: t('table.aiMode'),
      render: (s) => (s.ai_mode === 'none' ? t('ai.none') : t(`ai.${s.ai_mode}`, { provider: s.ai_provider ?? '—' })),
    },
    {
      key: 'distribution',
      header: t('table.distribution'),
      render: (s) => {
        const segments = severitySegments(t, s.counts);
        return (
          <span className="pim-dash-distribution">
            <SegmentedBar segments={segments} label={segmentsSummary(segments) || t('dashboard.noFindings')} />
          </span>
        );
      },
    },
    {
      key: 'outcome',
      header: t('table.status'),
      render: (s) => <span className={`pim-dash-outcome pim-dash-outcome--${s.outcome}`}>{t(`outcome.${s.outcome}`)}</span>,
    },
    {
      key: 'actions',
      header: t('table.actions'),
      hideHeader: true,
      align: 'right',
      render: (s) => (
        <Link to="/findings" aria-label={t('dashboard.recentOpenScan', { project: s.project })}>
          {t('dashboard.recentOpen')}
        </Link>
      ),
    },
  ];

  return (
    <Card title={title}>
      <Table caption={title} columns={columns} rows={scans} rowKey={(s) => s.id} minWidth={700} />
    </Card>
  );
}
