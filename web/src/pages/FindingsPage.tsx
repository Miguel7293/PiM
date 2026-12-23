import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { buttonClass } from '../design/components/Button';
import { Card } from '../design/components/Card';
import { EmptyState } from '../design/components/EmptyState';
import { Notice } from '../design/components/Notice';
import { useFormat } from '../features/dashboard/format';
import { FindingsView } from '../features/findings/FindingsView';
import { hasResults } from '../features/findings/model';
import { useLatestScan } from '../features/findings/useLatestScan';
import { useI18n } from '../i18n/useI18n';
import { useProjects } from '../project/useProjects';
import { PageHeader } from './PageHeader';

export function FindingsPage() {
  const { t } = useI18n();
  const projects = useProjects();
  const project = projects.projects.find((p) => p.id === projects.selected);

  if (projects.status === 'ready' && !project) {
    return (
      <Frame>
        <NoScans title={t('findings.noProjects')} />
      </Frame>
    );
  }
  if (projects.status !== 'ready' || !project) {
    return (
      <Frame>
        {projects.status === 'loading' ? (
          <Loading />
        ) : (
          <EmptyState title={t('findings.loadError')} description={t('findings.loadErrorHint')} />
        )}
      </Frame>
    );
  }
  return <ProjectFindings key={project.id} projectId={project.id} projectName={project.name} />;
}

function ProjectFindings({ projectId, projectName }: { projectId: string; projectName: string }) {
  const { t } = useI18n();
  const fmt = useFormat();
  const state = useLatestScan(projectId);

  const subtitle =
    state.status === 'ready'
      ? t('findings.summary', {
          count: state.scan.findings?.findings.length ?? 0,
          project: projectName,
          date: fmt.dateTime(state.view.started_at ?? state.view.created_at),
        })
      : undefined;

  return (
    <Frame subtitle={subtitle} checked={state.status === 'ready' && hasResults(state.scan)}>
      {state.status === 'loading' && <Loading />}
      {state.status === 'empty' && <NoScans title={t('findings.noScans')} />}
      {state.status === 'error' && (
        <EmptyState title={t('findings.loadError')} description={t('findings.loadErrorHint')} />
      )}
      {state.status === 'ready' && <FindingsView scan={state.scan} />}
    </Frame>
  );
}

function Frame({ subtitle, checked, children }: { subtitle?: string; checked?: boolean; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t('findings.title')} subtitle={subtitle ?? t('findings.subtitle')} />
      <Notice checked={checked} />
      {children}
    </>
  );
}

function Loading() {
  const { t } = useI18n();
  return (
    <p className="pim-note" role="status">
      {t('common.loading')}
    </p>
  );
}

function NoScans({ title }: { title: string }) {
  const { t } = useI18n();
  return (
    <Card>
      <EmptyState
        title={title}
        description={t('findings.noScansHint')}
        action={
          <Link to="/scans/new" className={buttonClass('primary')}>
            {t('nav.newScan')}
          </Link>
        }
      />
    </Card>
  );
}
