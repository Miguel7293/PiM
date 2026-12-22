import { useId } from 'react';
import type { Finding, Usage } from '../../api/types';
import { useI18n } from '../../i18n/useI18n';
import { usageState } from './model';
import { hiddenLocations, usageNote } from './usage';

/**
 * Whether the project uses the vulnerable code, and where. Names and paths
 * come from the project: they are only ever rendered as text, never as links,
 * and isolated so that right-to-left marks cannot reorder the line number.
 */
export function UsageSection({ finding, usage }: { finding: Finding; usage: Usage }) {
  const { t } = useI18n();
  const titleId = useId();
  const state = usageState(finding) ?? 'unknown';
  const locations = usage.locations ?? [];
  const hidden = hiddenLocations(usage);
  return (
    <section className="pim-finding-section" aria-labelledby={titleId}>
      <h3 id={titleId} className="pim-finding-section__title">
        {t('usage.title')}
      </h3>
      <div className={`pim-usage pim-usage--${state}`}>
        <p className="pim-usage__state">{t(`usage.state.${state}`)}</p>
        <p className="pim-usage__note">{usageNote(t, usage)}</p>
        {(usage.function || usage.via || locations.length > 0) && (
          <dl className="pim-usage__facts">
            {usage.function && (
              <div>
                <dt>{t(state === 'function_used' ? 'usage.function' : 'usage.functions')}</dt>
                <dd className="pim-mono">
                  <bdi>{usage.function}</bdi>
                </dd>
              </div>
            )}
            {usage.via && (
              <div>
                <dt>{t('usage.via')}</dt>
                <dd className="pim-mono">
                  <bdi>{usage.via}</bdi>
                </dd>
              </div>
            )}
            {locations.length > 0 && (
              <div>
                <dt>{t('usage.locations')}</dt>
                {locations.map((l) => (
                  <dd key={`${l.file}:${l.line}`} className="pim-mono">
                    <bdi>{l.file}</bdi>:{l.line}
                  </dd>
                ))}
                {hidden > 0 && <dd>{t('usage.more', { count: hidden })}</dd>}
              </div>
            )}
          </dl>
        )}
        <p className="pim-usage__hint">{t('usage.hint')}</p>
      </div>
    </section>
  );
}
