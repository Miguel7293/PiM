import type { ReactNode } from 'react';
import type { CountedSeverity } from '../../api/dashboard';
import { Select } from '../../design/components/Select';
import { severityColor } from '../../design/components/SeverityBadge';
import { useI18n } from '../../i18n/useI18n';
import {
  FILTER_SEVERITIES,
  FILTER_STATUSES,
  FRAMEWORKS,
  SORT_KEYS,
  USAGE_STATES,
  VALIDATION_RESULTS,
  type FacetCounts,
  type Filters,
  type SortKey,
} from './model';

export interface FindingFiltersProps {
  filters: Filters;
  counts: FacetCounts;
  sort: SortKey;
  /** Whether some finding says how it is used; without it there is nothing to filter. */
  hasUsage: boolean;
  /** Whether some finding was checked on a copy of the application. */
  hasValidation: boolean;
  onFilters: (next: Filters) => void;
  onSort: (key: SortKey) => void;
  /** Shown at the end of the second row, e.g. how many findings are listed. */
  children?: ReactNode;
}

/**
 * The filters in two rows: the facets (severity chips, then status, KEV and
 * framework) and below them search, sort and the dismissed toggle. Severity
 * stays as chips because its counters are the first thing people read; the
 * other facets are selects so the row fits on one line.
 */
export function FindingFilters({ filters, counts, sort, hasUsage, hasValidation, onFilters, onSort, children }: FindingFiltersProps) {
  const { t } = useI18n();
  const set = <K extends keyof Filters>(key: K, value: Filters[K]) => onFilters({ ...filters, [key]: value });

  const statuses = filters.showDismissed ? FILTER_STATUSES : FILTER_STATUSES.filter((s) => s !== 'unsupported');
  const counted = (label: string, count: number) => `${label} (${count})`;
  const severities: { value: CountedSeverity | 'all'; label: string; count: number; swatch?: string }[] = [
    { value: 'all', label: t('findings.all'), count: counts.severity.all },
    ...FILTER_SEVERITIES.map((s) => ({
      value: s,
      label: t(`severity.${s}`),
      count: counts.severity[s],
      swatch: severityColor[s],
    })),
  ];
  const kevOn = filters.kev === 'kev';

  return (
    <div className="pim-finding-filters" role="search" aria-label={t('findings.filters')}>
      <div className="pim-finding-filters__row">
        <div role="group" aria-label={t('findings.filter')} className="pim-chips">
          {severities.map((o) => (
            <button
              key={o.value}
              type="button"
              className="pim-chip"
              aria-pressed={o.value === filters.severity}
              onClick={() => set('severity', o.value)}
            >
              {o.swatch && <span className="pim-swatch" style={{ background: o.swatch }} aria-hidden="true" />}
              {o.label}
              <span className="pim-chip__count">{o.count}</span>
            </button>
          ))}
        </div>

        <div className="pim-finding-filters__side">
          <Select
            label={t('findings.statusLabel')}
            value={filters.status}
            onChange={(v) => set('status', v as Filters['status'])}
            options={[
              { value: 'all', label: counted(t('findings.allStatuses'), counts.status.all) },
              ...statuses.map((s) => ({ value: s, label: counted(t(`status.${s}`), counts.status[s]) })),
            ]}
          />
          <button
            type="button"
            className="pim-chip"
            aria-pressed={kevOn}
            title={t('findings.kevBadge')}
            onClick={() => set('kev', kevOn ? 'all' : 'kev')}
          >
            {t('findings.kevOnly')}
            <span className="pim-chip__count">({counts.kev.kev})</span>
          </button>
          <Select
            label={t('findings.frameworkLabel')}
            value={filters.framework}
            onChange={(v) => set('framework', v as Filters['framework'])}
            options={[
              { value: 'all', label: counted(t('findings.allFrameworks'), counts.framework.all) },
              ...FRAMEWORKS.map((fw) => ({ value: fw, label: counted(t(`framework.${fw}`), counts.framework[fw]) })),
            ]}
          />
          {(hasUsage || filters.usage !== 'all') && (
            <Select
              label={t('usage.title')}
              value={filters.usage}
              onChange={(v) => set('usage', v as Filters['usage'])}
              options={[
                { value: 'all', label: counted(t('usage.all'), counts.usage.all) },
                ...USAGE_STATES.map((s) => ({ value: s, label: counted(t(`usage.state.${s}`), counts.usage[s]) })),
              ]}
            />
          )}
          {hasValidation && (
            <Select
              label={t('validation.label')}
              value={filters.validation}
              onChange={(v) => set('validation', v as Filters['validation'])}
              options={[
                { value: 'all', label: counted(t('validation.all'), counts.validation.all) },
                ...VALIDATION_RESULTS.map((r) => ({
                  value: r,
                  label: counted(t(`validation.state.${r}`), counts.validation[r]),
                })),
              ]}
            />
          )}
        </div>
      </div>
      <div className="pim-finding-filters__row">
        <label className="pim-finding-search">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
            <circle cx="11" cy="11" r="7" />
            <path d="M20 20l-4-4" />
          </svg>
          <span className="pim-visually-hidden">{t('findings.search')}</span>
          <input
            type="search"
            className="pim-finding-search__input"
            placeholder={t('findings.searchPlaceholder')}
            value={filters.query}
            onChange={(e) => set('query', e.target.value)}
          />
        </label>
        <Select
          label={t('findings.sort')}
          value={sort}
          onChange={(v) => onSort(v as SortKey)}
          options={SORT_KEYS.filter((key) => key !== 'usage' || hasUsage).map((key) => ({ value: key, label: t(`findings.sort.${key}`) }))}
        />
        <label className="pim-finding-toggle">
          <input
            type="checkbox"
            checked={filters.showDismissed}
            onChange={(e) =>
              onFilters({
                ...filters,
                showDismissed: e.target.checked,
                // The "dismissed" option disappears with the toggle.
                status: !e.target.checked && filters.status === 'unsupported' ? 'all' : filters.status,
              })
            }
          />
          {t('findings.showDismissed', { count: counts.dismissed })}
        </label>
        <span className="pim-finding-filters__end">{children}</span>
      </div>
    </div>
  );
}
