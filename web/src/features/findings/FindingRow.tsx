import type { Finding } from '../../api/types';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { StatusBadge } from '../../design/components/StatusBadge';
import { useI18n } from '../../i18n/useI18n';
import { fixedIn, formatScore, packageVersion, usageState, validationResult } from './model';

export interface FindingRowProps {
  finding: Finding;
  current: boolean;
  onOpen: (f: Finding) => void;
}

/**
 * One compact entry of the list: severity and scores, package and ID, then
 * the fix and the real status. Each line is its own flex box so screen readers
 * hear the parts apart ("Crítica CVSS 9.8 ...").
 */
export function FindingRow({ finding: f, current, onOpen }: FindingRowProps) {
  const { t } = useI18n();
  const fix = fixedIn(f);
  const usage = usageState(f);
  const validation = validationResult(f);
  return (
    <button
      type="button"
      data-finding={f.id}
      className="pim-finding-row"
      aria-current={current ? 'true' : undefined}
      onClick={() => onOpen(f)}
    >
      <span className="pim-finding-row__line">
        <span className="pim-finding-row__sev">
          <SeverityBadge severity={f.severity} />
        </span>
        <span className="pim-finding-row__scores pim-mono">
          {t('findings.rowScores', {
            cvss: formatScore(f.score.cvss, 1) ?? t('findings.noValue'),
            epss: formatScore(f.score.epss, 2) ?? t('findings.noValue'),
          })}
        </span>
      </span>
      <span className="pim-finding-row__line">
        <span className="pim-finding-row__pkg pim-mono">{packageVersion(f)}</span>
        <span className="pim-finding-row__id pim-mono">{f.vuln_id}</span>
      </span>
      <span className="pim-finding-row__line">
        <span className={`pim-finding-row__fix${fix ? '' : ' pim-finding-row__fix--none'}`}>
          {fix ? t('findings.rowFix', { version: fix }) : t('findings.rowNoFix')}
        </span>
        <span className="pim-finding-row__tags">
          {f.score.kev && <span className="pim-kev">{t('table.kev')}</span>}
          <StatusBadge status={f.status} />
        </span>
      </span>
      {usage && (
        <span className="pim-finding-row__usage">
          {t('usage.title')}: <span className="pim-finding-row__usage-state">{t(`usage.state.${usage}`)}</span>
        </span>
      )}
      {validation && (
        <span className="pim-finding-row__usage">
          {t('validation.label')}:{' '}
          <span className="pim-finding-row__usage-state">{t(`validation.state.${validation}`)}</span>
        </span>
      )}
    </button>
  );
}
