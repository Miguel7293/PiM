import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { createScan, listScans } from '../../api/scans';
import { getModels, type ModelsView } from '../../api/settings';
import { Button } from '../../design/components/Button';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useProjects } from '../../project/useProjects';
import { apiErrorMessage, isNoManifest, isTargetError } from './apiErrors';
import { PIPELINE_AGENTS } from './agents';
import { ECOSYSTEM_FILES, ECOSYSTEMS, ecosystemLabel } from './manifests';
import './scans.css';

const MAX_SCOPE = 1000;
/** Distinct recent targets offered under the folder field. */
const RECENT_TARGETS = 5;
// Enough scans to find that many distinct folders when one is scanned often.
const RECENT_SCANS = 50;

/** Most recent first, each folder once, as the list API returns them. */
export function recentTargets(targets: readonly string[], max = RECENT_TARGETS): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of targets) {
    const target = raw.trim();
    if (target === '' || seen.has(target)) continue;
    seen.add(target);
    out.push(target);
    if (out.length === max) break;
  }
  return out;
}

/**
 * What the form knows about the model configuration. "unknown": the settings
 * could not be read, so the option stays usable and the server decides.
 */
type ModelState = 'loading' | 'none' | 'invalid' | 'local' | 'cloud' | 'unknown';

const loopback = /^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?(\/|$)/i;

function modelState(view: ModelsView): ModelState {
  const models = Object.values(view.models ?? {});
  if (!view.configured || models.length === 0) return 'none';
  if (!view.valid) return 'invalid';
  // An Ollama on another machine also takes the summary off this one.
  const leaves = models.some((m) => m.provider !== 'ollama' || (m.base_url !== undefined && m.base_url !== '' && !loopback.test(m.base_url)));
  return leaves ? 'cloud' : 'local';
}

type Focusable = 'target' | 'auth' | null;

export function NewScanPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { refresh } = useProjects();
  const ids = {
    target: useId(),
    targetHelp: useId(),
    targetError: useId(),
    recent: useId(),
    recentHelp: useId(),
    files: useId(),
    phases: useId(),
    scope: useId(),
    scopeHelp: useId(),
    authError: useId(),
    source: useId(),
    sourceHelp: useId(),
    model: useId(),
    modelStatus: useId(),
  };
  const targetRef = useRef<HTMLInputElement>(null);
  const authRef = useRef<HTMLInputElement>(null);
  const filesRef = useRef<HTMLHeadingElement>(null);

  const [target, setTarget] = useState('');
  const [scope, setScope] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [readSource, setReadSource] = useState(true);
  const [useModel, setUseModel] = useState(false);
  const [models, setModels] = useState<ModelState>('loading');
  const [recent, setRecent] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [targetError, setTargetError] = useState<{ text: string; manifestLink: boolean } | null>(null);
  const [authError, setAuthError] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Focus moves after the render that wires aria-describedby to the error,
  // so a screen reader reads the new message with the field.
  const [focusRequest, setFocusRequest] = useState<{ field: Focusable }>({ field: null });

  useEffect(() => {
    const controller = new AbortController();
    getModels(controller.signal)
      .then((view) => setModels(modelState(view)))
      .catch(() => {
        if (!controller.signal.aborted) setModels('unknown');
      });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    // The list is a shortcut: if it cannot be read, the form works without it.
    listScans({ limit: RECENT_SCANS }, controller.signal)
      .then((scans) => setRecent(recentTargets(scans.map((s) => s.target))))
      .catch(() => undefined);
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (focusRequest.field === 'target') targetRef.current?.focus();
    if (focusRequest.field === 'auth') authRef.current?.focus();
  }, [focusRequest]);

  const modelAvailable = models === 'local' || models === 'cloud' || models === 'unknown';
  const showCloudWarning = useModel && modelAvailable && models !== 'local';

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    if (target.trim() === '') {
      setTargetError({ text: t('newScan.targetRequired'), manifestLink: false });
      setAuthError(!authorized);
      setFocusRequest({ field: 'target' });
      return;
    }
    if (!authorized) {
      setAuthError(true);
      setFocusRequest({ field: 'auth' });
      return;
    }
    setSubmitting(true);
    setTargetError(null);
    try {
      const ai = useModel && modelAvailable ? 'config' : 'none';
      const { id } = await createScan({ target: target.trim(), scope: scope.trim(), authorized, ai, source: readSource });
      refresh();
      navigate(`/activity/${id}`);
    } catch (err) {
      if (isTargetError(err)) {
        setTargetError({ text: apiErrorMessage(t, err), manifestLink: isNoManifest(err) });
        setFocusRequest({ field: 'target' });
      } else {
        setError(apiErrorMessage(t, err));
      }
      setSubmitting(false);
    }
  };

  const showFiles = () => {
    const heading = filesRef.current;
    if (!heading) return;
    heading.scrollIntoView?.({ block: 'start' });
    heading.focus();
  };

  // Only fills the field: starting still needs the button and authorization.
  const fillRecent = (value: string) => {
    setTarget(value);
    setTargetError(null);
    setFocusRequest({ field: 'target' });
  };

  const targetDescribedBy = targetError ? `${ids.targetError} ${ids.targetHelp}` : ids.targetHelp;

  return (
    <div className="pim-newscan">
      <PageHeader title={t('scans.newTitle')} subtitle={t('newScan.subtitle')} />

      <div className="pim-newscan__grid">
        <form className="pim-card pim-scan-form" onSubmit={submit} noValidate>
          <div className="pim-field">
            <label htmlFor={ids.target} className="pim-field__label">
              {t('newScan.targetLabel')}
            </label>
            <input
              ref={targetRef}
              id={ids.target}
              className="pim-input pim-mono"
              type="text"
              value={target}
              onChange={(e) => {
                setTarget(e.target.value);
                setTargetError(null);
              }}
              placeholder={t('newScan.targetPlaceholder')}
              aria-describedby={targetDescribedBy}
              aria-invalid={targetError ? true : undefined}
              autoComplete="off"
              spellCheck={false}
              required
            />
            {targetError && (
              <p id={ids.targetError} className="pim-field__error">
                {targetError.text}
                {targetError.manifestLink && (
                  <>
                    {' '}
                    <button type="button" className="pim-alert__link" onClick={showFiles}>
                      {t('apiError.noManifestHelp')}
                    </button>
                  </>
                )}
              </p>
            )}
            <p id={ids.targetHelp} className="pim-note">
              {t('newScan.targetHelp')}
            </p>
            {recent.length > 0 && (
              <div className="pim-newscan__recent">
                <h2 id={ids.recent} className="pim-newscan__label">
                  {t('newScan.recentTitle')}
                </h2>
                <p id={ids.recentHelp} className="pim-note">
                  {t('newScan.recentHelp')}
                </p>
                <ul aria-labelledby={ids.recent} aria-describedby={ids.recentHelp}>
                  {recent.map((value) => (
                    <li key={value}>
                      <button type="button" className="pim-newscan__recent-item pim-mono" onClick={() => fillRecent(value)}>
                        {value}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <fieldset className="pim-scan-form__auth">
            <legend className="pim-field__label">{t('newScan.authTitle')}</legend>
            <p className="pim-note">{t('newScan.authLaw')}</p>
            <div className="pim-field">
              <label htmlFor={ids.scope} className="pim-field__label">
                {t('newScan.scopeLabel')}
              </label>
              <textarea
                id={ids.scope}
                className="pim-input pim-input--area"
                rows={2}
                maxLength={MAX_SCOPE}
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                placeholder={t('newScan.scopePlaceholder')}
                aria-describedby={ids.scopeHelp}
              />
              <span id={ids.scopeHelp} className="pim-note">
                {t('newScan.scopeHelp')}
              </span>
            </div>
            <label className="pim-check">
              <input
                ref={authRef}
                type="checkbox"
                checked={authorized}
                onChange={(e) => {
                  setAuthorized(e.target.checked);
                  if (e.target.checked) setAuthError(false);
                }}
                aria-describedby={authError ? ids.authError : undefined}
                aria-invalid={authError ? true : undefined}
                required
              />
              <span>{t('newScan.authConfirm')}</span>
            </label>
            {authError && (
              <p id={ids.authError} className="pim-field__error">
                {t('newScan.authRequired')}
              </p>
            )}
          </fieldset>

          <div className="pim-scan-form__source">
            <input
              id={ids.source}
              type="checkbox"
              checked={readSource}
              onChange={(e) => setReadSource(e.target.checked)}
              aria-describedby={ids.sourceHelp}
            />
            <label htmlFor={ids.source}>{t('newScan.readSource')}</label>
            <span id={ids.sourceHelp} className="pim-note">
              {t('newScan.readSourceHelp')}
            </span>
          </div>

          <div className="pim-scan-form__model">
            <input
              id={ids.model}
              type="checkbox"
              checked={useModel && modelAvailable}
              disabled={!modelAvailable}
              onChange={(e) => setUseModel(e.target.checked)}
              aria-describedby={modelAvailable ? undefined : ids.modelStatus}
            />
            <label htmlFor={ids.model}>{t('newScan.useModel')}</label>
            {(models === 'none' || models === 'invalid') && (
              <span id={ids.modelStatus} className="pim-note">
                {t(models === 'none' ? 'newScan.modelNone' : 'newScan.modelInvalid')}{' '}
                <Link to="/settings">{t('newScan.modelSettings')}</Link>
              </span>
            )}
          </div>
          {showCloudWarning && (
            <div className="pim-warn" role="note">
              {t('newScan.cloudWarning')}
            </div>
          )}

          {error && (
            <div className="pim-alert" role="alert">
              {error}
            </div>
          )}

          <div className="pim-scan-form__actions">
            <Button variant="primary" type="submit" disabled={submitting}>
              {t(submitting ? 'newScan.starting' : 'newScan.start')}
            </Button>
          </div>
        </form>

        <div className="pim-newscan__ref">
          <section className="pim-card" aria-labelledby={ids.files}>
            <div className="pim-card__header">
              <h2 id={ids.files} ref={filesRef} tabIndex={-1} className="pim-card__title">
                {t('newScan.filesTitle')}
              </h2>
            </div>
            <div className="pim-table-scroll">
              <table className="pim-table pim-newscan__files" aria-labelledby={ids.files}>
                <thead>
                  <tr>
                    <th scope="col">{t('newScan.filesEcosystem')}</th>
                    <th scope="col">{t('newScan.filesFiles')}</th>
                    <th scope="col">{t('newScan.filesPrecision')}</th>
                  </tr>
                </thead>
                <tbody>
                  {ECOSYSTEMS.map((eco) => {
                    const files = ECOSYSTEM_FILES[eco];
                    return (
                      <tr key={eco}>
                        <th scope="row">{ecosystemLabel(eco)}</th>
                        <td className="pim-mono">
                          <div className="pim-newscan__filelist">
                            {[...files.manifests, ...files.lockfiles].map((name) => (
                              <span key={name} className="pim-newscan__file">
                                {name}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td>{t(`newScan.precision.${eco}`)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="pim-note">{t('newScan.filesNote')}</p>
          </section>

          <section className="pim-card" aria-labelledby={ids.phases}>
            <div className="pim-card__header">
              <h2 id={ids.phases} className="pim-card__title">
                {t('newScan.phasesTitle')}
              </h2>
            </div>
            <ol className="pim-newscan__phases">
              {PIPELINE_AGENTS.map((agent) => (
                <li key={agent}>
                  <span className="pim-newscan__phase-name">{t(`agent.${agent}`)}</span>
                  <span className="pim-note">{t(`newScan.phase.${agent}`)}</span>
                </li>
              ))}
            </ol>
            <p className="pim-note">{t('newScan.phasesNote')}</p>
          </section>
        </div>
      </div>
    </div>
  );
}
