import { forwardRef, useId, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Evidence, EvidenceKind, Finding, Framework, Technique } from '../../api/types';
import { buttonClass } from '../../design/components/Button';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { StatusBadge } from '../../design/components/StatusBadge';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from '../dashboard/format';
import {
  externalURL,
  fixedIn,
  formatScore,
  groupTechniques,
  isDevOnly,
  layoutEvidence,
  packageVersion,
  type Relation,
  type ScoreSource,
} from './model';
import { UsageSection } from './UsageSection';
import { ValidationSection } from './ValidationSection';

export interface FindingDetailProps {
  finding: Finding;
  relation?: Relation;
  inPath: boolean;
  onClose: () => void;
}

// The mapping always shows these three columns, as in the design; CAPEC is
// added only when the finding has it, so no data is hidden.
const MAPPING_COLUMNS: readonly Framework[] = ['ATTACK', 'CWE', 'OWASP'];

// Kinds whose detail is a path, version or ID, so it reads in monospace.
const MONO_KINDS: readonly EvidenceKind[] = ['manifest', 'version_range'];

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
  const techniques = groupTechniques(f.techniques);
  const byFramework = new Map(techniques);
  const columns = [...MAPPING_COLUMNS, ...(byFramework.has('CAPEC') ? (['CAPEC'] as const) : [])];
  const evidence = layoutEvidence(f);
  const summary = f.summary?.trim();

  return (
    <section className="pim-finding-detail" aria-labelledby={headingId}>
      <div className="pim-finding-detail__top">
        <div className="pim-finding-detail__ids">
          <SeverityBadge severity={f.severity} />
          {f.aliases && f.aliases.length > 0 && (
            <span className="pim-mono pim-finding-detail__aliases">
              <span className="pim-visually-hidden">{t('findings.aliases')}: </span>
              {f.aliases.join(' ')}
            </span>
          )}
          <span className="pim-mono pim-finding-detail__vuln">{f.vuln_id}</span>
          {f.score.kev && <span className="pim-kev pim-finding-kev">{t('findings.kevBadge')}</span>}
        </div>
        <div className="pim-finding-detail__actions">
          <StatusBadge status={f.status} />
          <button
            type="button"
            className={`${buttonClass('ghost')} pim-finding-detail__close`}
            aria-label={t('findings.back')}
            title={t('findings.back')}
            onClick={onClose}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
        </div>
      </div>

      <div className="pim-finding-detail__head">
        <h2 id={headingId} ref={headingRef} tabIndex={-1} className="pim-finding-detail__title">
          {summary ? (
            <>
              {summary} {t('findings.titleIn')} <span className="pim-mono">{packageVersion(f)}</span>
            </>
          ) : (
            <span className="pim-mono">{packageVersion(f)}</span>
          )}
        </h2>
        {!summary && <p className="pim-finding-detail__lead">{t('findings.noSummary')}</p>}
        {relation && (
          <p className="pim-finding-detail__relation">
            {t(relation.direct ? 'findings.relation.direct' : 'findings.relation.transitive')}
            {relation.dev && ` · ${t('findings.relation.dev')}`}
          </p>
        )}
        <p className="pim-finding-detail__lead">
          {t(`severity.${f.severity}.help`)}{' '}
          {t(f.validation?.result === 'confirmed' ? 'validation.confirmedLead' : 'findings.potential')}
        </p>
      </div>

      <ul className="pim-finding-scores" aria-label={t('findings.scores')}>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.cvss')}</span>
          <span className="pim-finding-score__value">{formatScore(f.score.cvss, 1) ?? t('findings.noValue')}</span>
          {f.score.cvss_vector && <span className="pim-finding-score__vector pim-mono">{f.score.cvss_vector}</span>}
          <span className="pim-finding-score__help">{t('findings.cvssHelp')}</span>
          {evidence.cvssSource && <ScoreSourceLine source={evidence.cvssSource} />}
        </li>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.epss')}</span>
          <span className="pim-finding-score__value">
            {f.score.epss === undefined ? t('findings.noValue') : fmt.percent(f.score.epss)}
          </span>
          <span className="pim-finding-score__help">{t('findings.epssHelp')}</span>
          {evidence.epssSource && <ScoreSourceLine source={evidence.epssSource} />}
        </li>
        <li className="pim-finding-score">
          <span className="pim-finding-score__label">{t('findings.priority')}</span>
          <span className="pim-finding-score__value">{formatScore(f.score.priority, 1) ?? t('findings.noValue')}</span>
          <span className="pim-finding-score__help">{t('findings.priorityHelp')}</span>
        </li>
      </ul>

      <section className={`pim-finding-fix${fix ? '' : ' pim-finding-fix--none'}`} aria-label={t('findings.whatToDo')}>
        <h3 className="pim-finding-fix__title">{t('findings.whatToDo')}</h3>
        <p className="pim-finding-fix__text">
          {fix ? t('findings.fix', { package: pkg, version: fix }) : t('findings.noFix', { package: pkg })}
        </p>
      </section>

      {f.usage && <UsageSection finding={f} usage={f.usage} />}

      {f.validation && <ValidationSection finding={f} validation={f.validation} />}

      <section className="pim-finding-section" aria-label={t('findings.evidence')}>
        <h3 className="pim-finding-section__title">{t('findings.evidence')}</h3>
        {f.evidence.length === 0 ? (
          <p className="pim-note">{t('findings.noEvidence')}</p>
        ) : (
          <dl className="pim-evidence">
            {evidence.groups.map(([kind, list]) => (
              <EvidenceCell key={kind} kind={kind} list={list} />
            ))}
            {evidence.other.length > 0 && <OtherEvidenceCell list={evidence.other} />}
            <div className="pim-evidence__cell">
              <dt className="pim-evidence__kind">{t('evidence.fixed')}</dt>
              <dd className={`pim-evidence__detail${fix ? ' pim-mono' : ''}`}>
                {fix ? `>= ${fix}` : t('findings.rowNoFix')}
              </dd>
            </div>
          </dl>
        )}
      </section>

      <section className="pim-finding-section" aria-label={t('findings.techniques')}>
        <h3 className="pim-finding-section__title">{t('findings.techniques')}</h3>
        <dl className="pim-mapping">
          {columns.map((framework) => (
            <MappingColumn key={framework} framework={framework} list={byFramework.get(framework) ?? []} />
          ))}
        </dl>
      </section>

      {inPath && (
        <Link className="pim-finding-detail__link" to={`/paths?f=${encodeURIComponent(f.id)}`}>
          {t('findings.viewInPaths')}
        </Link>
      )}
    </section>
  );
});

/** "Source: NVD" under a score, linked to the URL its evidence gave. */
function ScoreSourceLine({ source }: { source: ScoreSource }) {
  const { t } = useI18n();
  const name = source.date ? `${source.source} (${source.date})` : source.source;
  return (
    <span className="pim-finding-score__source">
      {t('findings.scoreSource')}{' '}
      {source.url ? <ExternalLink href={source.url}>{name}</ExternalLink> : name}
    </span>
  );
}

function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a className="pim-evidence__link" href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  );
}

/** Source and location of one piece of evidence; with linkLocation, a URL location is a link. */
function EvidenceMeta({ e, linkLocation }: { e: Evidence; linkLocation: boolean }) {
  const { t } = useI18n();
  if (!e.source && !e.location) return null;
  const url = linkLocation ? externalURL(e.location) : undefined;
  return (
    <span className="pim-evidence__meta">
      {e.source && t('findings.evidenceSource', { source: e.source })}
      {e.source && e.location && ' · '}
      {url ? (
        <>
          {t('findings.evidenceLocationLabel')} <ExternalLink href={url}>{e.location}</ExternalLink>
        </>
      ) : (
        e.location && t('findings.evidenceLocation', { location: e.location })
      )}
    </span>
  );
}

/** The advisory: its ID, linked when the evidence carries the advisory's URL. */
function AdvisoryItem({ e }: { e: Evidence }) {
  const url = externalURL(e.location);
  return (
    <dd className="pim-evidence__item">
      <span className="pim-evidence__detail pim-mono">
        {url ? <ExternalLink href={url}>{e.detail}</ExternalLink> : e.detail}
      </span>
      <EvidenceMeta e={url ? { ...e, location: '' } : e} linkLocation={false} />
    </dd>
  );
}

function OtherEvidenceCell({ list }: { list: Evidence[] }) {
  const { t } = useI18n();
  return (
    <div className="pim-evidence__cell">
      <dt className="pim-evidence__kind">{t('evidence.other')}</dt>
      {list.map((e, i) => (
        <dd key={i} className="pim-evidence__item">
          <span className="pim-evidence__detail">{e.detail}</span>
          <EvidenceMeta e={e} linkLocation />
        </dd>
      ))}
    </div>
  );
}

function EvidenceCell({ kind, list }: { kind: EvidenceKind; list: Evidence[] }) {
  const { t } = useI18n();
  const model = kind === 'model';
  return (
    <div className={`pim-evidence__cell${model ? ' pim-evidence__cell--model' : ''}`}>
      <dt className="pim-evidence__kind">{t(isDevOnly(list) ? 'evidence.devOnly' : `evidence.${kind}`)}</dt>
      {model && (
        <dd className="pim-evidence__model">
          {t('findings.modelOpinion')}
          <span className="pim-evidence__meta">{t('findings.modelOpinionHelp')}</span>
        </dd>
      )}
      {list.map((e, i) =>
        kind === 'advisory' ? (
          <AdvisoryItem key={i} e={e} />
        ) : (
          <dd key={i} className="pim-evidence__item">
            <span className={`pim-evidence__detail${MONO_KINDS.includes(kind) ? ' pim-mono' : ''}`}>{e.detail}</span>
            <EvidenceMeta e={e} linkLocation={false} />
          </dd>
        ),
      )}
    </div>
  );
}

function MappingColumn({ framework, list }: { framework: Framework; list: Technique[] }) {
  const { t } = useI18n();
  return (
    <div className="pim-mapping__column">
      <dt className="pim-mapping__framework">{t(`framework.${framework}`)}</dt>
      {list.length === 0 ? (
        <dd className="pim-mapping__none">{t('findings.noValue')}</dd>
      ) : (
        list.map((tech) => (
          <dd key={tech.id} className="pim-mapping__item">
            <span className="pim-mono pim-mapping__id">{tech.id}</span>
            {tech.name && <span className="pim-mapping__name">{tech.name}</span>}
          </dd>
        ))
      )}
    </div>
  );
}
