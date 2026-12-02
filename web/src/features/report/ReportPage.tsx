import { useEffect, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { getScanResult, listScans, type ScanView } from '../../api/scans';
import type { Scan } from '../../api/types';
import { buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { Select } from '../../design/components/Select';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useProjects } from '../../project/useProjects';
import { useFormat } from '../dashboard/format';
import '../../design/charts/charts.css';
import './report.css';
import { ReportView } from './ReportView';

// Scans come newest first; the selector offers this many recent ones.
const SCAN_WINDOW = 50;

type ListState =
  | { status: 'loading' }
  | { status: 'ready'; scans: ScanView[] }
  | { status: 'empty' }
  | { status: 'error' };

type ResultState = { status: 'ready'; id: string; scan: Scan } | { status: 'error'; id: string };

/** "Reports" (/reports): the report of one completed scan, the latest by default. */
export function ReportPage() {
  const { t } = useI18n();
  const projects = useProjects();
  const project = projects.projects.find((p) => p.id === projects.selected);

  if (projects.status === 'ready' && !project) {
    return (
      <Frame>
        <NoScans title={t('reports.noProjects')} />
      </Frame>
    );
  }
  if (projects.status !== 'ready' || !project) {
    return (
      <Frame>
        {projects.status === 'loading' ? <Loading /> : <LoadError />}
      </Frame>
    );
  }
  return <ProjectReports key={project.id} projectId={project.id} />;
}

function ProjectReports({ projectId }: { projectId: string }) {
  const { t } = useI18n();
  const fmt = useFormat();
  const [list, setList] = useState<ListState>({ status: 'loading' });
  const [selected, setSelected] = useState('');
  const [result, setResult] = useState<ResultState | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    listScans({ project: projectId, limit: SCAN_WINDOW }, controller.signal)
      .then((all) => {
        const scans = all.filter((s) => s.status === 'completed');
        if (scans.length === 0) return setList({ status: 'empty' });
        setList({ status: 'ready', scans });
        setSelected(scans[0]?.id ?? '');
      })
      .catch(() => {
        if (!controller.signal.aborted) setList({ status: 'error' });
      });
    return () => controller.abort();
  }, [projectId]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    getScanResult(selected, controller.signal)
      .then((scan) => setResult({ status: 'ready', id: selected, scan }))
      .catch(() => {
        if (!controller.signal.aborted) setResult({ status: 'error', id: selected });
      });
    return () => controller.abort();
  }, [selected]);

  if (list.status === 'loading') {
    return (
      <Frame>
        <Loading />
      </Frame>
    );
  }
  if (list.status === 'empty') {
    return (
      <Frame>
        <NoScans title={t('reports.noScans')} />
      </Frame>
    );
  }
  if (list.status === 'error') {
    return (
      <Frame>
        <LoadError />
      </Frame>
    );
  }

  const view = list.scans.find((s) => s.id === selected);
  // A result for another scan means the selected one is still loading.
  const current = result?.id === selected ? result : null;
  const selector = (
    <Select
      label={t('reports.scan')}
      value={selected}
      onChange={setSelected}
      options={list.scans.map((s) => ({
        value: s.id,
        label: t('reports.scanOption', {
          date: fmt.dateTime(s.started_at ?? s.created_at),
          count: s.summary?.findings ?? 0,
        }),
      }))}
    />
  );

  return (
    <Frame selector={selector}>
      {!current && <Loading />}
      {current?.status === 'error' && <LoadError />}
      {current?.status === 'ready' && view && <ReportView key={current.id} view={view} scan={current.scan} />}
    </Frame>
  );
}

function Frame({ selector, children }: { selector?: ReactNode; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <>
      <div className="pim-report-top">
        <PageHeader title={t('reports.title')} subtitle={t('reports.subtitle')} />
        {selector}
      </div>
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

function LoadError() {
  const { t } = useI18n();
  return <EmptyState title={t('reports.loadError')} description={t('reports.loadErrorHint')} />;
}

function NoScans({ title }: { title: string }) {
  const { t } = useI18n();
  return (
    <Card>
      <EmptyState
        title={title}
        description={t('reports.noScansHint')}
        action={
          <Link to="/scans/new" className={buttonClass('primary')}>
            {t('nav.newScan')}
          </Link>
        }
      />
    </Card>
  );
}
