import { Link } from 'react-router-dom';
import { sampleProjects } from '../api/sample';
import { EmptyState } from '../design/components/EmptyState';
import { Notice } from '../design/components/Notice';
import { Dashboard } from '../features/dashboard/Dashboard';
import { useFormat } from '../features/dashboard/format';
import { useDashboard } from '../features/dashboard/useDashboard';
import { useI18n } from '../i18n/useI18n';
import { PageHeader } from './PageHeader';

// The top bar's project picker is not shared yet; the dashboard shows the
// first project until project selection is wired to the API (019).
const projectId = sampleProjects[0]?.id ?? '';

export function DashboardPage() {
  const { t } = useI18n();
  const f = useFormat();
  const state = useDashboard(projectId);

  const subtitle =
    state.status === 'ready'
      ? t('dashboard.lastScan', {
          date: f.dateTime(state.data.latest_scan.started_at),
          duration: f.duration(state.data.latest_scan.duration_ms),
        })
      : t('dashboard.subtitle');

  return (
    <>
      <PageHeader title={t('dashboard.title')} subtitle={subtitle} />
      <Notice sampleData action={<Link to="/reports">{t('dashboard.fullReport')}</Link>} />
      {state.status === 'loading' && (
        <p className="pim-note" role="status">
          {t('common.loading')}
        </p>
      )}
      {state.status === 'error' && (
        <EmptyState title={t('dashboard.loadError')} description={t('dashboard.loadErrorHint')} />
      )}
      {state.status === 'ready' && <Dashboard data={state.data} />}
    </>
  );
}
