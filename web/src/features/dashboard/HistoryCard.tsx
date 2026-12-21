import { useId, useState, type KeyboardEvent } from 'react';
import type { HistoryEntry } from '../../api/dashboard';
import { totalCount } from '../../api/dashboard';
import { Legend } from '../../design/charts/Legend';
import { segmentsSummary } from '../../design/charts/SegmentedBar';
import { ChartTooltip } from '../../design/charts/Tooltip';
import { Table } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { ChartCard } from './ChartCard';
import { useFormat } from './format';
import { severityLegend, severitySegments } from './severity';

/** One horizontal stacked bar per scan, oldest at the top, total at the end. */
function HistoryBars({ history, label }: { history: HistoryEntry[]; label: string }) {
  const { t } = useI18n();
  const f = useFormat();
  const [active, setActive] = useState(-1);
  const tooltipId = useId();
  const rows = history.map((entry) => ({
    entry,
    total: totalCount(entry.counts),
    segments: severitySegments(t, entry.counts),
  }));
  // Bars share one scale, so a shorter bar means fewer findings.
  const max = Math.max(1, ...rows.map((r) => r.total));
  const current = rows[active];

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === 'Escape') setActive(-1);
  }

  return (
    <div className="pim-chart pim-dash-history" role="group" aria-label={label}>
      {rows.map((row, i) => {
        const date = f.shortDate(row.entry.started_at);
        const totalText = t('dashboard.history.total', { count: row.total });
        return (
          <div
            key={row.entry.scan_id}
            className={i === rows.length - 1 ? 'pim-dash-history__row pim-dash-history__row--latest' : 'pim-dash-history__row'}
          >
            <span className="pim-dash-history__date" aria-hidden="true">
              {date}
            </span>
            <span
              className="pim-dash-history__track"
              role="img"
              tabIndex={0}
              aria-label={[`${date}: ${totalText}`, segmentsSummary(row.segments)].filter(Boolean).join(', ')}
              aria-describedby={active === i ? tooltipId : undefined}
              onMouseEnter={() => setActive(i)}
              onMouseLeave={() => setActive(-1)}
              onFocus={() => setActive(i)}
              onBlur={() => setActive(-1)}
              onKeyDown={onKeyDown}
            >
              <span className="pim-dash-history__bar" style={{ width: `${((row.total / max) * 100).toFixed(1)}%` }}>
                {row.segments
                  .filter((s) => s.value > 0)
                  .map((s) => (
                    <span
                      key={s.key}
                      className="pim-dash-history__seg"
                      data-severity={s.key}
                      style={{ flexGrow: s.value, background: s.color }}
                    />
                  ))}
              </span>
            </span>
            <span className="pim-dash-history__total" aria-hidden="true">
              {f.number(row.total)}
            </span>
          </div>
        );
      })}
      {current && (
        <ChartTooltip
          id={tooltipId}
          left={50}
          top={((active + 1) / rows.length) * 100}
          title={`${f.dateTime(current.entry.started_at)} · ${t('dashboard.history.total', { count: current.total })}`}
          rows={current.segments.map((s) => ({ key: s.key, label: s.label, value: s.value, color: s.color }))}
        />
      )}
    </div>
  );
}

export function HistoryCard({ history }: { history: HistoryEntry[] }) {
  const { t } = useI18n();
  const f = useFormat();
  const title = t('dashboard.history.title');

  const table = (
    <Table
      caption={title}
      minWidth={420}
      rows={history}
      rowKey={(entry) => entry.scan_id}
      columns={[
        { key: 'date', header: t('table.scan'), render: (e) => f.dateTime(e.started_at) },
        { key: 'critical', header: t('severity.critical'), align: 'right', render: (e) => e.counts.critical },
        { key: 'high', header: t('severity.high'), align: 'right', render: (e) => e.counts.high },
        { key: 'medium', header: t('severity.medium'), align: 'right', render: (e) => e.counts.medium },
        { key: 'low', header: t('severity.low'), align: 'right', render: (e) => e.counts.low },
        { key: 'unknown', header: t('severity.unknown'), align: 'right', render: (e) => e.counts.unknown },
        { key: 'total', header: t('table.total'), align: 'right', render: (e) => totalCount(e.counts) },
      ]}
    />
  );

  return (
    <ChartCard title={title} extra={<Legend label={t('chart.legend')} items={severityLegend(t)} />} table={table}>
      <HistoryBars history={history} label={t('dashboard.history.aria', { count: history.length })} />
    </ChartCard>
  );
}
