import { Link } from 'react-router-dom';
import { buttonClass } from '../design/components/Button';
import { Card } from '../design/components/Card';
import { EmptyState } from '../design/components/EmptyState';
import { Notice } from '../design/components/Notice';
import { Dashboard } from '../features/dashboard/Dashboard';
import { useFormat } from '../features/dashboard/format';
import { useDashboard } from '../features/dashboard/useDashboard';
import { useI18n } from '../i18n/useI18n';
import { useProjects } from '../project/useProjects';
import { PageHeader } from './PageHeader';

export function DashboardPage() {
  const { t } = useI18n();
  const projects = useProjects();

  if (projects.status === 'ready' && projects.projects.length === 0) {
    return (
      <>
        <PageHeader title={t('dashboard.title')} subtitle={t('dashboard.subtitle')} />
        <Card>
          <EmptyState
            title={t('dashboard.noProjects')}
            description={t('dashboard.noProjectsHint')}
            action={
              <Link to="/scans/new" className={buttonClass('primary')}>
                {t('nav.newScan')}
              </Link>
            }
          />
        </Card>
      </>
    );
  }
  if (projects.status !== 'ready') {
    return (
      <>
        <PageHeader title={t('dashboard.title')} subtitle={t('dashboard.subtitle')} />
        {projects.status === 'loading' ? (
          <p className="pim-note" role="status">
            {t('common.loading')}
          </p>
        ) : (
          <EmptyState title={t('dashboard.loadError')} description={t('dashboard.loadErrorHint')} />
        )}
      </>
    );
  }
  return <ProjectDashboard key={projects.selected} projectId={projects.selected} />;
}

function ProjectDashboard({ projectId }: { projectId: string }) {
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
      <Notice action={<Link to="/reports">{t('dashboard.fullReport')}</Link>} />
      {state.status === 'loading' && (
        <p className="pim-note" role="status">
          {t('common.loading')}
        </p>
      )}
      {state.status === 'empty' && (
        <Card>
          <EmptyState
            title={t('dashboard.noScans')}
            description={t('dashboard.noScansHint')}
            action={
              <Link to="/activity" className={buttonClass('secondary')}>
                {t('nav.activity')}
              </Link>
            }
          />
        </Card>
      )}
      {state.status === 'error' && (
        <EmptyState title={t('dashboard.loadError')} description={t('dashboard.loadErrorHint')} />
      )}
      {state.status === 'ready' && <Dashboard data={state.data} />}
    </>
  );
}
