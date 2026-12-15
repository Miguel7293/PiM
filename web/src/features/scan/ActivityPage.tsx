import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { isActive, listScans, type ScanView } from '../../api/scans';
import { Button, buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { EmptyState } from '../../design/components/EmptyState';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useFormat } from '../dashboard/format';
import { apiErrorMessage } from './apiErrors';
import { isManifestName } from './manifests';
import { ScanStatusBadge } from './ScanStatusBadge';
import './scans.css';

const PAGE_SIZE = 20;
// While a scan is queued or running the list refreshes on its own.
const POLL_MS = 5000;

type ListState = { status: 'loading' } | { status: 'ready'; scans: ScanView[] } | { status: 'error'; error: unknown };

/** Last path element of a target, "C:\lab\shop" -> "shop"; a manifest target names its folder. */
export function targetName(target: string): string {
  const parts = target.split(/[\\/]+/).filter(Boolean);
  const last = parts.at(-1) ?? target;
  const parent = parts.at(-2);
  return isManifestName(last) && parent ? parent : last;
}

export function ActivityPage() {
  const { t } = useI18n();
  const f = useFormat();
  const [state, setState] = useState<ListState>({ status: 'loading' });
  const [generation, setGeneration] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    listScans({ limit: PAGE_SIZE }, controller.signal).then(
      (scans) => setState({ status: 'ready', scans }),
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ status: 'error', error });
      },
    );
    return () => controller.abort();
  }, [generation]);

  const polling = state.status === 'ready' && state.scans.some((s) => isActive(s.status));
  useEffect(() => {
    if (!polling) return;
    const timer = setTimeout(() => setGeneration((n) => n + 1), POLL_MS);
    return () => clearTimeout(timer);
  }, [polling, generation]);

  return (
    <>
      <PageHeader title={t('activity.title')} subtitle={t('activity.subtitle')} />
      <Card
        title={t('activity.recent')}
        action={<Button onClick={() => setGeneration((n) => n + 1)}>{t('activity.refresh')}</Button>}
      >
        {state.status === 'loading' && (
          <p className="pim-note" role="status">
            {t('common.loading')}
          </p>
        )}
        {state.status === 'error' && (
          <div className="pim-alert" role="alert">
            {apiErrorMessage(t, state.error)}
          </div>
        )}
        {state.status === 'ready' && state.scans.length === 0 && (
          <EmptyState
            title={t('activity.empty')}
            description={t('activity.emptyHint')}
            action={
              <Link to="/scans/new" className={buttonClass('primary')}>
                {t('nav.newScan')}
              </Link>
            }
          />
        )}
        {state.status === 'ready' && state.scans.length > 0 && (
          <div className="pim-table-scroll" role="region" aria-label={t('activity.recent')} tabIndex={0}>
            <table className="pim-table">
              <thead>
                <tr>
                  <th scope="col">{t('activity.colTarget')}</th>
                  <th scope="col">{t('activity.colStatus')}</th>
                  <th scope="col">{t('activity.colCreated')}</th>
                  <th scope="col" className="pim-table__num">
                    {t('activity.colDuration')}
                  </th>
                  <th scope="col" className="pim-table__num">
                    {t('activity.colFindings')}
                  </th>
                </tr>
              </thead>
              <tbody>
                {state.scans.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <Link to={`/activity/${scan.id}`} title={scan.target}>
                        {targetName(scan.target)}
                      </Link>
                    </td>
                    <td>
                      <ScanStatusBadge status={scan.status} />
                    </td>
                    <td>{f.dateTime(scan.created_at)}</td>
                    <td className="pim-table__num">{scan.duration_ms !== undefined ? f.duration(scan.duration_ms) : '—'}</td>
                    <td className="pim-table__num">{scan.summary ? f.number(scan.summary.findings) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
