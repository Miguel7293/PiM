import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { Notice } from '../../design/components/Notice';
import { Tabs } from '../../design/components/Tabs';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useProjects } from '../../project/useProjects';
import { useFormat } from '../dashboard/format';
import { hasResults } from '../findings/model';
import { useLatestScan } from '../findings/useLatestScan';
import { AttackView } from './AttackView';
import '../../design/charts/charts.css';
import './graphs.css';
import { StructureView } from './StructureView';

type View = 'attack' | 'structure';

/** "Attack paths" (/paths): the attack graph and the structure graph of the latest scan. */
export function GraphsPage() {
  const { t } = useI18n();
  const projects = useProjects();
  const project = projects.projects.find((p) => p.id === projects.selected);

  if (projects.status === 'ready' && !project) {
    return (
      <Frame>
        <NoScans title={t('graphs.noProjects')} />
      </Frame>
    );
  }
  if (projects.status !== 'ready' || !project) {
    return (
      <Frame>
        {projects.status === 'loading' ? <Loading /> : <EmptyState title={t('graphs.loadError')} description={t('graphs.loadErrorHint')} />}
      </Frame>
    );
  }
  return <ProjectGraphs key={project.id} projectId={project.id} projectName={project.name} />;
}

function ProjectGraphs({ projectId, projectName }: { projectId: string; projectName: string }) {
  const { t } = useI18n();
  const fmt = useFormat();
  const state = useLatestScan(projectId);
  const [view, setView] = useState<View>('attack');

  const subtitle =
    state.status === 'ready'
      ? t((state.scan.paths?.length ?? 0) === 1 ? 'paths.summaryOne' : 'paths.summary', {
          count: state.scan.paths?.length ?? 0,
          project: projectName,
          date: fmt.dateTime(state.view.started_at ?? state.view.created_at),
        })
      : undefined;

  return (
    <Frame
      title={state.status === 'ready' ? t('paths.heading') : undefined}
      subtitle={subtitle}
      checked={state.status === 'ready' && hasResults(state.scan)}
    >
      {state.status === 'loading' && <Loading />}
      {state.status === 'empty' && <NoScans title={t('graphs.noScans')} />}
      {state.status === 'error' && <EmptyState title={t('graphs.loadError')} description={t('graphs.loadErrorHint')} />}
      {state.status === 'ready' && (
        <>
          <Tabs
            label={t('graphs.tabs')}
            value={view}
            onChange={(id) => setView(id === 'structure' ? 'structure' : 'attack')}
            tabs={[
              { id: 'attack', label: t('graphs.tab.attack') },
              { id: 'structure', label: t('graphs.tab.structure') },
            ]}
          />
          {view === 'attack' ? <AttackView scan={state.scan} /> : <StructureView scan={state.scan} />}
        </>
      )}
    </Frame>
  );
}

function Frame({ title, subtitle, checked, children }: { title?: string; subtitle?: string; checked?: boolean; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={title ?? t('paths.title')} subtitle={subtitle ?? t('paths.subtitle')} />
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
        description={t('graphs.noScansHint')}
        action={
          <Link to="/scans/new" className={buttonClass('primary')}>
            {t('nav.newScan')}
          </Link>
        }
      />
    </Card>
  );
}
