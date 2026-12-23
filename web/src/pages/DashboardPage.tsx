import { Link } from 'react-router-dom';
import { buttonClass } from '../design/components/Button';
import { Card } from '../design/components/Card';
import { EmptyState } from '../design/components/EmptyState';
import { Dashboard } from '../features/dashboard/Dashboard';
import { useDashboard } from '../features/dashboard/useDashboard';
import { useScanChecked } from '../features/findings/useScanChecked';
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
  const project = projects.projects.find((p) => p.id === projects.selected);
  return <ProjectDashboard key={projects.selected} projectId={projects.selected} target={project?.path || undefined} />;
}

function ProjectDashboard({ projectId, target }: { projectId: string; target?: string }) {
  const { t } = useI18n();
  const state = useDashboard(projectId);
  const checked = useScanChecked(state.status === 'ready' ? state.data.latest_scan.id : undefined);

  // The ready dashboard draws its own heading, next to the risk index.
  if (state.status === 'ready') return <Dashboard data={state.data} target={target} checked={checked} />;
  return (
    <>
      <PageHeader title={t('dashboard.title')} subtitle={t('dashboard.subtitle')} />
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
    </>
  );
}
