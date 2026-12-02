import { forwardRef, useId } from 'react';
import { Link } from 'react-router-dom';
import type { Evidence, Finding } from '../../api/types';
import { buttonClass } from '../../design/components/Button';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { StatusBadge } from '../../design/components/StatusBadge';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from '../dashboard/format';
import { fixedIn, groupTechniques, type Relation } from './model';

export interface FindingDetailProps {
  finding: Finding;
  relation?: Relation;
  inPath: boolean;
  onClose: () => void;
}

/**
 * Everything PiM knows about one finding. The forwarded ref is the heading,
 * which takes focus when the detail opens.
 */
export const FindingDetail = forwardRef<HTMLHeadingElement, FindingDetailProps>(function FindingDetail(
  { finding: f, relation, inPath, onClose },
  headingRef,
) {
  const { t } = useI18n();
  const fmt = useFormat();
  const headingId = useId();
  const fix = fixedIn(f);
  const pkg = f.package ?? f.component_id;
  const pkgVersion = [f.package ?? f.component_id, f.version].filter(Boolean).join('@');
  const groups = groupTechniques(f.techniques);

  return (
    <section className="pim-finding-detail" aria-labelledby={headingId}>
      <div className="pim-finding-detail__bar">
        <button type="button" className={buttonClass('ghost')} onClick={onClose}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <path d="M15 6l-6 6 6 6" />
          </svg>
          {t('findings.back')}
        </button>
      </div>

      <div className="pim-finding-detail__head">
        <div className="pim-finding-detail__badges">
          <SeverityBadge severity={f.severity} />
          <StatusBadge status={f.status} />
          {f.score.kev && <span className="pim-kev pim-finding-kev">{t('findings.kevBadge')}</span>}
        </div>
        <h2 id={headingId} ref={headingRef} tabIndex={-1} className="pim-finding-detail__title pim-mono">
          {pkgVersion}
        </h2>
        {relation && (
          <p className="pim-finding-detail__relation">
            {t(relation.direct ? 'findings.relation.direct' : 'findings.relation.transitive')}
            {relation.dev && ` · ${t('findings.relation.dev')}`}
          </p>
        )}
        <p className="pim-finding-detail__ids pim-mono">
          {f.vuln_id}
          {f.aliases && f.aliases.length > 0 && (
            <>
              {' · '}
              <span className="pim-visually-hidden">{t('findings.aliases')}: </span>
              {f.aliases.join(', ')}
            </>
          )}
        </p>
        <p className="pim-finding-detail__summary">{f.summary || t('findings.noSummary')}</p>
        <p className="pim-note">
          {t(`severity.${f.severity}.help`)} {t('findings.potential')}
        </p>
      </div>

      <ul className="pim-finding-scores" aria-label={t('findings.scores')}>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.cvss')}</span>
          <span className="pim-finding-score__value">{f.score.cvss?.toFixed(1) ?? t('findings.noValue')}</span>
          {f.score.cvss_vector && <span className="pim-finding-score__vector pim-mono">{f.score.cvss_vector}</span>}
          <span className="pim-finding-score__help">{t('findings.cvssHelp')}</span>
        </li>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.epss')}</span>
          <span className="pim-finding-score__value">
            {f.score.epss === undefined ? t('findings.noValue') : fmt.percent(f.score.epss)}
          </span>
          <span className="pim-finding-score__help">{t('findings.epssHelp')}</span>
        </li>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.priority')}</span>
          <span className="pim-finding-score__value">{f.score.priority?.toFixed(1) ?? t('findings.noValue')}</span>
          <span className="pim-finding-score__help">{t('findings.priorityHelp')}</span>
        </li>
      </ul>

      <section className={`pim-finding-fix${fix ? '' : ' pim-finding-fix--none'}`} aria-label={t('findings.whatToDo')}>
        <h3 className="pim-finding-fix__title">{t('findings.whatToDo')}</h3>
        <p className="pim-finding-fix__text">
          {fix ? t('findings.fix', { package: pkg, version: fix }) : t('findings.noFix', { package: pkg })}
        </p>
      </section>

      <section className="pim-finding-section" aria-label={t('findings.evidence')}>
        <h3 className="pim-finding-section__title">{t('findings.evidence')}</h3>
        {f.evidence.length === 0 ? (
          <p className="pim-note">{t('findings.noEvidence')}</p>
        ) : (
          <ul className="pim-evidence">
            {f.evidence.map((e, i) => (
              <EvidenceItem key={`${e.kind}-${i}`} evidence={e} />
            ))}
          </ul>
        )}
      </section>

      <section className="pim-finding-section" aria-label={t('findings.techniques')}>
        <h3 className="pim-finding-section__title">{t('findings.techniques')}</h3>
        {groups.length === 0 ? (
          <p className="pim-note">{t('findings.noTechniques')}</p>
        ) : (
          <dl className="pim-techniques">
            {groups.map(([framework, list]) => (
              <div key={framework} className="pim-techniques__group">
                <dt className="pim-techniques__framework">{t(`framework.${framework}`)}</dt>
                {list.map((tech) => (
                  <dd key={tech.id} className="pim-techniques__item">
                    <span className="pim-mono">{tech.id}</span>
                    {tech.name && <span className="pim-techniques__name">{tech.name}</span>}
                  </dd>
                ))}
              </div>
            ))}
          </dl>
        )}
      </section>

      {inPath && <Link to={`/paths?f=${encodeURIComponent(f.id)}`}>{t('findings.viewInPaths')}</Link>}
    </section>
  );
});

function EvidenceItem({ evidence: e }: { evidence: Evidence }) {
  const { t } = useI18n();
  const model = e.kind === 'model';
  return (
    <li className={`pim-evidence__item${model ? ' pim-evidence__item--model' : ''}`}>
      <span className="pim-evidence__kind">{t(`evidence.${e.kind}`)}</span>
      <span className="pim-evidence__body">
        {model && (
          <span className="pim-evidence__model">{t('findings.modelOpinion')}</span>
        )}
        <span className="pim-evidence__detail">{e.detail}</span>
        <span className="pim-evidence__meta">
          {e.source && t('findings.evidenceSource', { source: e.source })}
          {e.source && e.location && ' · '}
          {e.location && t('findings.evidenceLocation', { location: e.location })}
        </span>
        {model && <span className="pim-evidence__meta">{t('findings.modelOpinionHelp')}</span>}
      </span>
    </li>
  );
}
