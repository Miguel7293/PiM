import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { downloadReport, type ReportFormat, type ReportLang } from '../../api/reports';
import { cancelScan, getScan, isActive, type ScanView } from '../../api/scans';
import { Button, buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useProjects } from '../../project/useProjects';
import { useFormat } from '../dashboard/format';
import { agentName } from '../dashboard/labels';
import { useScanChecked } from '../findings/useScanChecked';
import { targetName } from './ActivityPage';
import { agentProgress, progressRatio } from './agents';
import { apiErrorMessage, errorText } from './apiErrors';
import { AgentStateBadge, ScanStatusBadge } from './ScanStatusBadge';
import { useScanEvents } from './useScanEvents';
import './scans.css';

const REPORTS: [ReportFormat, ReportLang][] = [
  ['md', 'es'],
  ['md', 'en'],
  ['json', 'es'],
  ['json', 'en'],
];

export function ScanProgressPage() {
  const { id = '' } = useParams();
  return <ScanProgress key={id} id={id} />;
}

function clock(iso: string): string {
  const d = new Date(iso);
  return [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, '0')).join(':');
}

function ScanProgress({ id }: { id: string }) {
  const { t } = useI18n();
  const f = useFormat();
  const navigate = useNavigate();
  const projects = useProjects();
  const live = useScanEvents(id);
  const [scan, setScan] = useState<ScanView | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [cancelling, setCancelling] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const { refresh } = projects;
  const checked = useScanChecked((live.endStatus ?? scan?.status) === 'completed' ? id : undefined);

  // Reloaded when the stream ends, for the final status and summary.
  useEffect(() => {
    const controller = new AbortController();
    getScan(id, controller.signal).then(setScan, (error: unknown) => {
      if (!controller.signal.aborted) setLoadError(error);
    });
    return () => controller.abort();
  }, [id, live.endStatus]);

  useEffect(() => {
    if (live.endStatus === 'completed') refresh();
  }, [live.endStatus, refresh]);

  if (loadError && !scan) {
    return (
      <>
        <PageHeader title={t('activity.title')} />
        <EmptyState title={apiErrorMessage(t, loadError)} action={<Link to="/activity">{t('progress.backToList')}</Link>} />
      </>
    );
  }
  if (!scan) {
    return (
      <p className="pim-note" role="status">
        {t('common.loading')}
      </p>
    );
  }

  const status = live.endStatus ?? (scan.status === 'queued' && live.events.length > 0 ? 'running' : scan.status);
  const final = isActive(status) ? undefined : status;
  const agents = agentProgress(live.events, final);
  const ratio = progressRatio(agents, final);
  const runningIndex = agents.findIndex((a) => a.state === 'running');
  const running = agents[runningIndex];

  const cancel = async () => {
    setCancelling(true);
    setActionError(null);
    try {
      await cancelScan(id);
    } catch (err) {
      setActionError(apiErrorMessage(t, err));
    } finally {
      setCancelling(false);
    }
  };

  const download = (format: ReportFormat, lang: ReportLang) => {
    setActionError(null);
    downloadReport(id, format, lang).catch((err: unknown) => setActionError(apiErrorMessage(t, err)));
  };

  const openDashboard = () => {
    projects.select(scan.project_id);
    navigate('/');
  };

  return (
    <>
      <div className="pim-progress__header">
        <PageHeader
          title={t('progress.title', { name: targetName(scan.target) })}
          subtitle={t('progress.subtitle', {
            date: f.dateTime(scan.created_at),
            ai: t(scan.ai_mode === 'none' ? 'newScan.ai.none' : 'newScan.ai.config'),
          })}
        />
        {isActive(status) && (
          <Button className="pim-button--danger" onClick={cancel} disabled={cancelling}>
            {t('progress.cancel')}
          </Button>
        )}
      </div>
      <p className="pim-note pim-mono">{scan.target}</p>

      {actionError && (
        <div className="pim-alert" role="alert">
          {actionError}
        </div>
      )}

      <Card>
        <div className="pim-progress__line">
          <span>
            {running
              ? t('progress.agentOf', { n: runningIndex + 1, total: agents.length, name: agentName(t, running.agent) })
              : t(`scanStatus.${status}`)}
          </span>
          <ScanStatusBadge status={status} />
        </div>
        <div
          className="pim-progress__bar"
          role="progressbar"
          aria-label={t('progress.overall')}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(ratio * 100)}
        >
          <div className="pim-progress__fill" style={{ width: `${Math.round(ratio * 100)}%` }} />
        </div>
      </Card>

      {final && (
        <Card title={t(final === 'completed' ? 'progress.doneTitle' : 'progress.failedTitle')}>
          {final === 'completed' ? (
            <>
              <p className="pim-wizard__text">
                {t('progress.doneSummary', { count: scan.summary?.findings ?? 0 })} {t(checked ? 'notice.checked' : 'notice.potential')}
              </p>
              <div className="pim-progress__actions">
                <button type="button" className={buttonClass('primary')} onClick={openDashboard}>
                  {t('progress.openDashboard')}
                </button>
                {REPORTS.map(([format, lang]) => (
                  <Button key={`${format}-${lang}`} onClick={() => download(format, lang)}>
                    {t('progress.download', { format: format === 'md' ? 'Markdown' : 'JSON', lang: lang.toUpperCase() })}
                  </Button>
                ))}
              </div>
            </>
          ) : (
            <p className="pim-wizard__text">{scan.error ? errorText(t, scan.error) : t('scanStatus.failed')}</p>
          )}
        </Card>
      )}

      <div className="pim-progress__grid">
        <Card title={t('progress.agents')}>
          <ol className="pim-agents">
            {agents.map((a) => (
              <li key={a.agent} className={`pim-agents__item pim-agents__item--${a.state}`}>
                <div className="pim-agents__head">
                  <span className="pim-agents__name">{agentName(t, a.agent)}</span>
                  <AgentStateBadge state={a.state} />
                </div>
                {a.message && <span className="pim-note">{a.message}</span>}
              </li>
            ))}
          </ol>
        </Card>
        <Card title={t('progress.log')} action={<span className="pim-note">{t(`connection.${live.connection}`)}</span>}>
          <div className="pim-log" role="log" aria-live="polite" tabIndex={0}>
            {live.events.length === 0 && <span className="pim-note">{t('progress.logEmpty')}</span>}
            {live.events.map((e, i) => (
              <div key={i} className="pim-log__line">
                <span className="pim-log__time">{clock(e.time)}</span>
                <span className="pim-log__agent">[{e.agent}]</span>
                <span>{e.message || t(`agentEvent.${e.kind}`)}</span>
              </div>
            ))}
          </div>
          <p className="pim-note">{t('progress.closeHint')}</p>
        </Card>
      </div>
    </>
  );
}
