import { useId, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { createScan, type AiChoice } from '../../api/scans';
import { Button } from '../../design/components/Button';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { PageHeader } from '../../pages/PageHeader';
import { useProjects } from '../../project/useProjects';
import { apiErrorMessage, isNoManifest } from './apiErrors';
import { ECOSYSTEMS } from './manifests';
import './scans.css';

const STEPS: MessageKey[] = ['newScan.stepTarget', 'newScan.stepAuth', 'newScan.stepAi'];
const AI_CHOICES: AiChoice[] = ['none', 'config'];
const MAX_SCOPE = 1000;

export function NewScanPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { refresh } = useProjects();
  const ids = { target: useId(), targetHelp: useId(), scope: useId(), scopeHelp: useId(), authHint: useId() };

  const [step, setStep] = useState(1);
  const [target, setTarget] = useState('');
  const [scope, setScope] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [ai, setAi] = useState<AiChoice>('none');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<{ text: string; noManifest: boolean } | null>(null);

  const canContinue = step === 1 ? target.trim() !== '' : step === 2 ? authorized : true;

  const next = () => {
    if (canContinue) setStep((s) => Math.min(3, s + 1));
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (step < 3) {
      next();
      return;
    }
    if (!authorized || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const { id } = await createScan({ target: target.trim(), scope: scope.trim(), authorized, ai });
      refresh();
      navigate(`/activity/${id}`);
    } catch (err) {
      setError({ text: apiErrorMessage(t, err), noManifest: isNoManifest(err) });
      setSubmitting(false);
    }
  };

  return (
    <div className="pim-wizard">
      <PageHeader title={t('scans.newTitle')} subtitle={t('newScan.subtitle')} />

      <ol className="pim-steps" aria-label={t('newScan.steps')}>
        {STEPS.map((label, i) => {
          const n = i + 1;
          const state = n < step ? 'done' : n === step ? 'current' : 'todo';
          return (
            <li key={label} className={`pim-steps__item pim-steps__item--${state}`} aria-current={n === step ? 'step' : undefined}>
              <span className="pim-steps__dot" aria-hidden="true">
                {state === 'done' ? '✓' : n}
              </span>
              <span>{t(label)}</span>
              {state === 'done' && <span className="pim-visually-hidden">{t('newScan.stepDone')}</span>}
            </li>
          );
        })}
      </ol>

      <form className="pim-card pim-wizard__panel" onSubmit={submit} noValidate>
        {step === 1 && (
          <div className="pim-wizard__step">
            <h2 className="pim-wizard__title">{t('newScan.targetTitle')}</h2>
            <div className="pim-field">
              <label htmlFor={ids.target} className="pim-field__label">
                {t('newScan.targetLabel')}
              </label>
              <input
                id={ids.target}
                className="pim-input pim-mono"
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={t('newScan.targetPlaceholder')}
                aria-describedby={ids.targetHelp}
                autoComplete="off"
                spellCheck={false}
                required
              />
            </div>
            <div id={ids.targetHelp} className="pim-note">
              <p className="pim-wizard__help">{t('newScan.targetHelp')}</p>
              <ul className="pim-wizard__ecosystems" aria-label={t('newScan.ecosystemsLabel')}>
                {ECOSYSTEMS.map((eco) => (
                  <li key={eco}>{t(`newScan.eco.${eco}`)}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="pim-wizard__step">
            <h2 className="pim-wizard__title">{t('newScan.authTitle')}</h2>
            <p className="pim-wizard__text">{t('newScan.authLaw')}</p>
            <div className="pim-field">
              <label htmlFor={ids.scope} className="pim-field__label">
                {t('newScan.scopeLabel')}
              </label>
              <textarea
                id={ids.scope}
                className="pim-input pim-input--area"
                rows={3}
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
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} required />
              <span>{t('newScan.authConfirm')}</span>
            </label>
            {!authorized && (
              <p id={ids.authHint} className="pim-note">
                {t('newScan.authRequired')}
              </p>
            )}
          </div>
        )}

        {step === 3 && (
          <div className="pim-wizard__step">
            <h2 className="pim-wizard__title">{t('newScan.aiTitle')}</h2>
            <p className="pim-wizard__text">{t('newScan.aiIntro')}</p>
            <fieldset className="pim-choices">
              <legend className="pim-visually-hidden">{t('newScan.aiLegend')}</legend>
              {AI_CHOICES.map((choice) => (
                <label key={choice} className="pim-choice">
                  <input type="radio" name="ai" value={choice} checked={ai === choice} onChange={() => setAi(choice)} />
                  <span className="pim-choice__title">{t(`newScan.ai.${choice}`)}</span>
                  <span className="pim-choice__desc">{t(`newScan.ai.${choice}.desc`)}</span>
                </label>
              ))}
            </fieldset>
            {ai === 'config' && (
              <div className="pim-warn" role="note">
                {t('newScan.cloudWarning')}
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="pim-alert" role="alert">
            {error.text}
            {error.noManifest && step !== 1 && (
              <>
                {' '}
                <button type="button" className="pim-alert__link" onClick={() => setStep(1)}>
                  {t('apiError.noManifestHelp')}
                </button>
              </>
            )}
          </div>
        )}

        <div className="pim-wizard__actions">
          <Button onClick={() => setStep((s) => Math.max(1, s - 1))} disabled={step === 1 || submitting}>
            {t('newScan.back')}
          </Button>
          {step < 3 ? (
            <Button
              variant="primary"
              type="submit"
              disabled={!canContinue}
              aria-describedby={step === 2 && !authorized ? ids.authHint : undefined}
            >
              {t('newScan.continue')}
            </Button>
          ) : (
            <Button variant="primary" type="submit" disabled={submitting}>
              {t(submitting ? 'newScan.starting' : 'newScan.start')}
            </Button>
          )}
        </div>
      </form>
    </div>
  );
}
