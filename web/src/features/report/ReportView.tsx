import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { downloadReport, REPORT_FORMATS, type ReportFormat, type ReportLang } from '../../api/reports';
import type { ScanView } from '../../api/scans';
import type { Scan } from '../../api/types';
import { Button, buttonClass } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import { Notice } from '../../design/components/Notice';
import { Select } from '../../design/components/Select';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { COUNTED_SEVERITIES } from '../../api/dashboard';
import { isLang } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from '../dashboard/format';
import { CoverageSection } from './CoverageSection';
import { GapsSection } from './GapsSection';
import { summarize, type ReportSummary } from './model';

/** Findings page with the verifier's dismissed findings shown. */
export const DISMISSED_LINK = '/findings?status=unsupported';

export function ReportView({ view, scan }: { view: ScanView; scan: Scan }) {
  const summary = useMemo(() => summarize(scan), [scan]);
  return (
    <div className="pim-report">
      <ReportHeader view={view} scan={scan} />
      <Notice checked={summary.checked} />
      <ExecutiveSummary summary={summary} />
      <CoverageSection tactics={scan.coverage?.tactics ?? []} />
      <GapsSection gaps={scan.findings?.gaps ?? []} />
      <DismissedCard count={summary.dismissed} />
    </div>
  );
}

function ReportHeader({ view, scan }: { view: ScanView; scan: Scan }) {
  const { t, lang: uiLang } = useI18n();
  const fmt = useFormat();
  const [lang, setLang] = useState<ReportLang>(uiLang);
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  const [failed, setFailed] = useState(false);

  async function download(format: ReportFormat) {
    setBusy(format);
    setFailed(false);
    try {
      await downloadReport(view.id, format, lang);
    } catch {
      setFailed(true);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card title={t('reports.heading', { target: scan.target || view.target })}>
      <dl className="pim-report-meta">
        <div>
          <dt>{t('reports.target')}</dt>
          <dd className="pim-mono">{scan.target || view.target}</dd>
        </div>
        <div>
          <dt>{t('reports.scope')}</dt>
          <dd>{scan.scope || view.scope || '—'}</dd>
        </div>
        <div>
          <dt>{t('reports.date')}</dt>
          <dd>{fmt.dateTime(view.started_at ?? scan.started_at ?? view.created_at)}</dd>
        </div>
      </dl>
      <div className="pim-report-export" role="group" aria-label={t('reports.export')}>
        <Select
          label={t('reports.lang')}
          value={lang}
          onChange={(v) => setLang(isLang(v) ? v : 'es')}
          options={[
            { value: 'es', label: t('reports.lang.es') },
            { value: 'en', label: t('reports.lang.en') },
          ]}
        />
        {REPORT_FORMATS.map((format) => (
          <Button
            key={format}
            variant={format === 'html' ? 'primary' : 'secondary'}
            disabled={busy !== null}
            aria-busy={busy === format}
            onClick={() => void download(format)}
          >
            {t(`reports.download.${format}`)}
          </Button>
        ))}
      </div>
      {failed && (
        <p className="pim-report-error" role="alert">
          {t('reports.downloadError')}
        </p>
      )}
    </Card>
  );
}

function ExecutiveSummary({ summary }: { summary: ReportSummary }) {
  const { t } = useI18n();
  const top = summary.top;
  let action: string;
  if (!top) action = t('reports.summary.noAction');
  else if (summary.topFix)
    action = t('reports.summary.actionUpgrade', { pkg: top.package ?? top.component_id, version: summary.topFix, vuln: top.vuln_id });
  else action = t('reports.summary.actionReview', { pkg: top.package ?? top.component_id, vuln: top.vuln_id });

  return (
    <Card title={t('reports.summary')}>
      <div className="pim-report-summary">
        <p>
          {summary.total === 0
            ? t('reports.summary.none')
            : t('reports.summary.found', { count: summary.total, critical: summary.counts.critical, high: summary.counts.high })}{' '}
          {summary.kev > 0 && `${t('reports.summary.kev', { count: summary.kev })} `}
          {summary.paths > 0 ? t('reports.summary.paths', { count: summary.paths }) : t('reports.summary.noPaths')}{' '}
          {summary.gaps > 0 && t('reports.summary.gaps', { count: summary.gaps })}
        </p>
        <p>
          <strong>{action}</strong>
        </p>
        <p className="pim-note">{t(summary.checked ? 'reports.summary.checked' : 'reports.summary.potential')}</p>
        <ul className="pim-report-counts" aria-label={t('reports.summary.counts')}>
          {COUNTED_SEVERITIES.map((s) => (
            <li key={s}>
              <SeverityBadge severity={s} />
              <span className="pim-report-counts__value">{summary.counts[s]}</span>
            </li>
          ))}
          <li>
            <span className="pim-report-counts__label">{t('reports.summary.kevLabel')}</span>
            <span className="pim-report-counts__value">{summary.kev}</span>
          </li>
          <li>
            <span className="pim-report-counts__label">{t('reports.summary.gapsLabel')}</span>
            <span className="pim-report-counts__value">{summary.gaps}</span>
          </li>
        </ul>
      </div>
    </Card>
  );
}

function DismissedCard({ count }: { count: number }) {
  const { t } = useI18n();
  return (
    <Card title={t('reports.dismissed')}>
      <div className="pim-report-dismissed">
        <p>
          <span className="pim-report-dismissed__count">{count}</span> {t('reports.dismissed.text')}
        </p>
        {count > 0 && (
          <Link to={DISMISSED_LINK} className={buttonClass('secondary')}>
            {t('reports.dismissed.link', { count })}
          </Link>
        )}
      </div>
    </Card>
  );
}
