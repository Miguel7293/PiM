import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { Finding, Scan } from '../../api/types';
import { EmptyState } from '../../design/components/EmptyState';
import { useI18n } from '../../i18n/useI18n';
import { FindingDetail } from './FindingDetail';
import { FindingFilters } from './FindingFilters';
import { FindingRow } from './FindingRow';
import './findings.css';
import {
  DEFAULT_FILTERS,
  facetCounts,
  filterFindings,
  filtersFromParams,
  findingsInPaths,
  relationOf,
  sortFindings,
  writeFilters,
  type Filters,
  type SortKey,
} from './model';

/** Query parameter that holds the selected finding, so the detail can be linked. */
export const SELECTED_PARAM = 'f';

function rowButtons(list: HTMLUListElement | null): HTMLButtonElement[] {
  return Array.from(list?.querySelectorAll<HTMLButtonElement>('[data-finding]') ?? []);
}

export function FindingsView({ scan }: { scan: Scan }) {
  const { t } = useI18n();
  const [params, setParams] = useSearchParams();
  // The URL is the only source of the filters, so links and reloads keep them.
  const paramsKey = params.toString();
  const [sort, setSort] = useState<SortKey>('priority');
  const headingRef = useRef<HTMLHeadingElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  // Set by user actions only, so opening a shared link does not steal focus:
  // 'detail' focuses the detail heading, a finding ID focuses its row.
  const pendingFocus = useRef<string | null>(null);

  const all = useMemo(() => scan.findings?.findings ?? [], [scan]);
  const hasValidation = useMemo(() => all.some((f) => f.validation), [all]);
  const filters = useMemo(() => {
    const wanted = filtersFromParams(new URLSearchParams(paramsKey));
    // Without results the filter is not shown, so a link must not leave it on.
    return hasValidation ? wanted : { ...wanted, validation: DEFAULT_FILTERS.validation };
  }, [paramsKey, hasValidation]);
  const hasUsage = useMemo(() => all.some((f) => f.usage), [all]);
  const counts = useMemo(() => facetCounts(all, filters), [all, filters]);
  const visible = useMemo(() => sortFindings(filterFindings(all, filters), sort), [all, filters, sort]);
  const inPaths = useMemo(() => findingsInPaths(scan.paths), [scan]);

  const selectedId = params.get(SELECTED_PARAM) ?? '';
  const selected = selectedId ? all.find((f) => f.id === selectedId) : undefined;

  useEffect(() => {
    const target = pendingFocus.current;
    pendingFocus.current = null;
    if (target === 'detail') headingRef.current?.focus();
    else if (target) rowButtons(listRef.current).find((b) => b.dataset.finding === target)?.focus();
  }, [selectedId]);

  function open(f: Finding) {
    if (f.id === selectedId) {
      headingRef.current?.focus();
      return;
    }
    pendingFocus.current = 'detail';
    setParams((p) => {
      p.set(SELECTED_PARAM, f.id);
      return p;
    });
  }

  function setFilters(next: Filters) {
    // Replace: typing a search should not fill the history with entries.
    setParams((p) => writeFilters(p, next), { replace: true });
  }

  function close() {
    pendingFocus.current = selectedId;
    setParams((p) => {
      p.delete(SELECTED_PARAM);
      return p;
    });
  }

  function onListKey(event: KeyboardEvent<HTMLUListElement>) {
    const rows = rowButtons(listRef.current);
    const index = rows.indexOf(document.activeElement as HTMLButtonElement);
    let next: number;
    switch (event.key) {
      case 'ArrowDown':
        next = Math.min(index + 1, rows.length - 1);
        break;
      case 'ArrowUp':
        next = Math.max(index - 1, 0);
        break;
      case 'Home':
        next = 0;
        break;
      case 'End':
        next = rows.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    rows[next]?.focus();
  }

  // On a phone the detail replaces the list while it is open.
  const detailOpen = selected !== undefined;
  return (
    <div className={`pim-findings${detailOpen ? ' pim-findings--open' : ''}`}>
      <div className="pim-findings__bar">
        <FindingFilters
          filters={filters}
          counts={counts}
          sort={sort}
          hasUsage={hasUsage}
          hasValidation={hasValidation}
          onFilters={setFilters}
          onSort={setSort}
        >
          <span className="pim-note" role="status">
            {t('findings.shown', { shown: visible.length, total: all.length })}
          </span>
        </FindingFilters>
      </div>
      <div className="pim-findings__main">
        {visible.length === 0 ? (
          <EmptyState title={t('findings.empty')} description={t('findings.emptyFilters')} />
        ) : (
          <ul
            ref={listRef}
            className="pim-finding-list"
            aria-label={t('findings.list')}
            aria-describedby="pim-finding-list-keys"
            onKeyDown={onListKey}
          >
            {visible.map((f) => (
              <li key={f.id}>
                <FindingRow finding={f} current={f.id === selectedId} onOpen={open} />
              </li>
            ))}
          </ul>
        )}
        <p id="pim-finding-list-keys" className="pim-visually-hidden">
          {t('findings.listKeys')}
        </p>
      </div>

      <aside
        className="pim-findings__detail"
        aria-label={t('findings.detail')}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && selected) close();
        }}
      >
        {selected ? (
          <FindingDetail
            ref={headingRef}
            finding={selected}
            relation={relationOf(scan.structure, selected.component_id)}
            inPath={inPaths.has(selected.id)}
            onClose={close}
          />
        ) : (
          <EmptyState title={selectedId ? t('findings.notFound') : t('findings.selectPrompt')} />
        )}
      </aside>
    </div>
  );
}
