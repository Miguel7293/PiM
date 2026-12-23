import { useId } from 'react';
import type { Finding, Validation } from '../../api/types';
import { useI18n } from '../../i18n/useI18n';
import { validationResult } from './model';
import { validationDate, validationNote } from './validation';

/**
 * What happened when the finding was checked on a copy of the application. It
 * only shows the result: checks are never started from here. The values are only
 * ever rendered as text, isolated from right-to-left marks.
 */
export function ValidationSection({ finding, validation: v }: { finding: Finding; validation: Validation }) {
  const { t, lang } = useI18n();
  const titleId = useId();
  const result = validationResult(finding) ?? 'inconclusive';
  const note = validationNote(t, v);
  const facts = [
    { label: t('validation.reasonCode'), value: note.code, mono: true },
    { label: t('validation.at'), value: v.at && validationDate(lang, v.at) },
    { label: t('validation.authorizedBy'), value: v.authorized_by },
    { label: t('validation.check'), value: v.check, mono: true },
    { label: t('validation.image'), value: v.image_digest, mono: true },
    { label: t('validation.detail'), value: v.detail, mono: true },
  ].filter((f) => f.value);
  return (
    <section className="pim-finding-section" aria-labelledby={titleId}>
      <h3 id={titleId} className="pim-finding-section__title">
        {t('validation.title')}
      </h3>
      <div className={`pim-usage pim-validation--${result}`}>
        <p className="pim-usage__state">{t(`validation.state.${result}`)}</p>
        <p className="pim-usage__note">{note.text}</p>
        {facts.length > 0 && (
          <dl className="pim-usage__facts">
            {facts.map((f) => (
              <div key={f.label}>
                <dt>{f.label}</dt>
                <dd className={f.mono ? 'pim-mono' : undefined}>
                  <bdi>{f.value}</bdi>
                </dd>
              </div>
            ))}
          </dl>
        )}
        <p className="pim-usage__hint">
          {t('validation.scope')} {t('validation.hint')}
        </p>
      </div>
    </section>
  );
}
