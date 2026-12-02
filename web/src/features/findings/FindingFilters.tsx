import type { CountedSeverity } from '../../api/dashboard';
import { Select } from '../../design/components/Select';
import { severityColor } from '../../design/components/SeverityBadge';
import { useI18n } from '../../i18n/useI18n';
import {
  FILTER_SEVERITIES,
  FILTER_STATUSES,
  FRAMEWORKS,
  SORT_KEYS,
  type FacetCounts,
  type Filters,
  type SortKey,
} from './model';

interface ChipOption<T extends string> {
  value: T;
  label: string;
  count: number;
  swatch?: string;
}

/** A row of toggle buttons where one option is pressed at a time. */
function ChipGroup<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: ChipOption<T>[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="pim-chips">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          className="pim-chip"
          aria-pressed={o.value === value}
          onClick={() => onChange(o.value)}
        >
          {o.swatch && <span className="pim-swatch" style={{ background: o.swatch }} aria-hidden="true" />}
          {o.label}
          <span className="pim-chip__count">{o.count}</span>
        </button>
      ))}
    </div>
  );
}

export interface FindingFiltersProps {
  filters: Filters;
  counts: FacetCounts;
  sort: SortKey;
  onFilters: (next: Filters) => void;
  onSort: (key: SortKey) => void;
}

export function FindingFilters({ filters, counts, sort, onFilters, onSort }: FindingFiltersProps) {
  const { t } = useI18n();
  const set = <K extends keyof Filters>(key: K, value: Filters[K]) => onFilters({ ...filters, [key]: value });

  const statuses = filters.showDismissed ? FILTER_STATUSES : FILTER_STATUSES.filter((s) => s !== 'unsupported');

  return (
    <div className="pim-finding-filters" role="search" aria-label={t('findings.filters')}>
      <div className="pim-finding-filters__top">
        <label className="pim-finding-search">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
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
          options={SORT_KEYS.map((key) => ({ value: key, label: t(`findings.sort.${key}`) }))}
        />
      </div>

      <ChipGroup<CountedSeverity | 'all'>
        label={t('findings.filter')}
        value={filters.severity}
        onChange={(v) => set('severity', v)}
        options={[
          { value: 'all', label: t('findings.all'), count: counts.severity.all },
          ...FILTER_SEVERITIES.map((s) => ({
            value: s,
            label: t(`severity.${s}`),
            count: counts.severity[s],
            swatch: severityColor[s],
          })),
        ]}
      />
      <div className="pim-finding-filters__row">
        <ChipGroup
          label={t('findings.filterStatus')}
          value={filters.status}
          onChange={(v) => set('status', v)}
          options={[
            { value: 'all', label: t('findings.allStatuses'), count: counts.status.all },
            ...statuses.map((s) => ({ value: s, label: t(`status.${s}`), count: counts.status[s] })),
          ]}
        />
        <ChipGroup
          label={t('findings.filterKev')}
          value={filters.kev}
          onChange={(v) => set('kev', v)}
          options={[
            { value: 'all', label: t('findings.anyKev'), count: counts.kev.all },
            { value: 'kev', label: t('findings.kevOnly'), count: counts.kev.kev },
          ]}
        />
      </div>
      <ChipGroup
        label={t('findings.filterFramework')}
        value={filters.framework}
        onChange={(v) => set('framework', v)}
        options={[
          { value: 'all', label: t('findings.allFrameworks'), count: counts.framework.all },
          ...FRAMEWORKS.map((fw) => ({ value: fw, label: t(`framework.${fw}`), count: counts.framework[fw] })),
        ]}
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
    </div>
  );
}
