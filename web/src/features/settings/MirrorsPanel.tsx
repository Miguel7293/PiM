import { useEffect, useState } from 'react';
import {
  getMirrors,
  getMirrorUpdate,
  MIRROR_SOURCES,
  startMirrorUpdate,
  type MirrorSource,
  type MirrorsView,
  type MirrorUpdate,
  type MirrorView,
} from '../../api/settings';
import { Button } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { osvEcosystemLabel } from '../scan/manifests';
import { useFormat } from '../dashboard/format';
import { isConflict, settingsErrorText } from './errors';

type T = ReturnType<typeof useI18n>['t'];

export const DEFAULT_POLL_MS = 2000;

function sourceName(t: T, mirror: Pick<MirrorView, 'source' | 'ecosystem'>): string {
  if (mirror.source === 'osv' && mirror.ecosystem) return t('settings.mirrors.osvEcosystem', { ecosystem: osvEcosystemLabel(mirror.ecosystem) });
  return t(`settings.mirrors.source.${mirror.source}`);
}

export function MirrorsPanel({ pollMs = DEFAULT_POLL_MS }: { pollMs?: number }) {
  const { t } = useI18n();
  const f = useFormat();
  const [mirrors, setMirrors] = useState<MirrorsView | null>(null);
  const [update, setUpdate] = useState<MirrorUpdate | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const running = update?.state === 'running';

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([getMirrors(controller.signal), getMirrorUpdate(controller.signal)]).then(
      ([m, u]) => {
        setMirrors(m);
        setUpdate(u);
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setLoadError(error);
      },
    );
    return () => controller.abort();
  }, []);

  // While an update runs, each answer schedules the next poll. The mirror
  // list is re-read too: it reports each source's state and new counts.
  useEffect(() => {
    if (!running) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      Promise.all([getMirrorUpdate(controller.signal), getMirrors(controller.signal)]).then(
        ([u, m]) => {
          setUpdate(u);
          setMirrors(m);
        },
        (error: unknown) => {
          if (!controller.signal.aborted) setActionError(error);
        },
      );
    }, pollMs);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [running, update, pollMs]);

  const start = async (sources: readonly MirrorSource[]) => {
    if (busy || running) return;
    setBusy(true);
    setActionError(null);
    try {
      setUpdate(await startMirrorUpdate(sources));
    } catch (error) {
      setActionError(error);
      // Someone else's update is running: follow its progress instead.
      if (isConflict(error)) {
        try {
          setUpdate(await getMirrorUpdate());
        } catch {
          // The conflict message is already shown.
        }
      }
    } finally {
      setBusy(false);
    }
  };

  if (loadError) {
    return (
      <p className="pim-settings__alert" role="alert">
        {settingsErrorText(t, loadError)}
      </p>
    );
  }
  if (!mirrors || !update) {
    return (
      <p className="pim-note" role="status">
        {t('common.loading')}
      </p>
    );
  }

  const firstOfSource = new Set<MirrorView>();
  const seen = new Set<string>();
  for (const m of mirrors.mirrors) {
    if (!seen.has(m.source)) firstOfSource.add(m);
    seen.add(m.source);
  }
  const locked = busy || running;

  return (
    <div className="pim-settings__stack">
      <Card
        title={t('settings.mirrors.title')}
        action={
          <Button variant="primary" onClick={() => void start(MIRROR_SOURCES)} disabled={locked}>
            {t('settings.mirrors.updateAll')}
          </Button>
        }
      >
        <p className="pim-settings__hint">{t('settings.mirrors.publicOnly')}</p>
        <Table
          caption={t('settings.mirrors.title')}
          rows={mirrors.mirrors}
          rowKey={(m) => `${m.source}:${m.ecosystem ?? ''}`}
          minWidth={680}
          columns={[
            {
              key: 'source',
              header: t('settings.mirrors.colSource'),
              render: (m) => (
                <span className="pim-settings__cell">
                  <span className="pim-settings__name">{sourceName(t, m)}</span>
                  <span className="pim-settings__hint">{t(`mirror.${m.source}.desc`)}</span>
                </span>
              ),
            },
            {
              key: 'updated',
              header: t('settings.mirrors.colUpdated'),
              render: (m) => (m.updated_at ? f.dateTime(m.updated_at) : t('settings.mirrors.never')),
            },
            { key: 'records', header: t('settings.mirrors.colRecords'), align: 'right', render: (m) => f.number(m.records) },
            {
              key: 'status',
              header: t('settings.mirrors.colStatus'),
              render: (m) => (
                <span className={`pim-settings__pill pim-settings__pill--${m.status === 'ok' ? 'ok' : m.status === 'error' ? 'bad' : 'off'}`}>
                  {t(`settings.mirrors.status.${m.status}`)}
                </span>
              ),
            },
            {
              key: 'actions',
              header: t('settings.mirrors.colActions'),
              hideHeader: true,
              render: (m) =>
                firstOfSource.has(m) && (
                  <Button onClick={() => void start([m.source])} disabled={locked} aria-label={t('settings.mirrors.updateOne', { source: t(`settings.mirrors.source.${m.source}`) })}>
                    {t('settings.mirrors.update')}
                  </Button>
                ),
            },
          ]}
        />
        {actionError !== null && (
          <p className={isConflict(actionError) ? 'pim-settings__info' : 'pim-settings__alert'} role="alert">
            {settingsErrorText(t, actionError)}
          </p>
        )}
        <Progress update={update} />
      </Card>

      <Card title={t('settings.mirrors.embeddedTitle')}>
        <p className="pim-settings__hint">{t('settings.mirrors.embeddedHint')}</p>
        <ul className="pim-settings__list">
          {(mirrors.methodology ?? []).map((m) => (
            <li key={m.name} className="pim-settings__row">
              <span className="pim-settings__name">{m.name}</span>
              <span className="pim-settings__hint">{t('settings.mirrors.version', { version: m.version, date: m.date })}</span>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

function Progress({ update }: { update: MirrorUpdate }) {
  const { t } = useI18n();
  if (update.state === 'idle' || update.sources.length === 0) return null;
  const total = update.sources.length;
  const finished = update.sources.filter((s) => s.state === 'done' || s.state === 'error').length;
  const failed = update.sources.filter((s) => s.state === 'error');
  const label = t('settings.mirrors.progress', { done: finished, total });

  return (
    <div className="pim-settings__progress">
      <div className="pim-settings__row">
        <span className="pim-settings__name" role="status">
          {update.state === 'running'
            ? t('settings.mirrors.running')
            : failed.length > 0
              ? t('settings.mirrors.finishedErrors')
              : t('settings.mirrors.finished')}
        </span>
        <span className="pim-settings__hint">{label}</span>
      </div>
      <div className="pim-settings__bar" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={total} aria-valuenow={finished}>
        <div className="pim-settings__bar-fill" style={{ width: `${(finished / total) * 100}%` }} />
      </div>
      <ul className="pim-settings__steps">
        {update.sources.map((s) => (
          <li key={s.source}>
            <span className="pim-settings__name">{t(`settings.mirrors.source.${s.source}`)}</span>
            {': '}
            {t(`settings.mirrors.state.${s.state}`)}
            {s.state === 'error' && (
              <span className="pim-settings__hint">
                {' — '}
                {t('settings.mirrors.sourceFailed')} <code className="pim-mono">pim mirror update --source {s.source}</code>
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
