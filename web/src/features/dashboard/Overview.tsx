import type { DashboardData } from '../../api/dashboard';
import { severityColor } from '../../design/components/SeverityBadge';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from './format';
import { riskLevel, riskScale } from './labels';

interface Tile {
  key: string;
  label: MessageKey;
  value: number;
  /** Severity colour, a dashed box for "unknown", or no swatch at all. */
  swatch: string | 'dashed' | null;
  note: string;
  help?: string;
}

/**
 * Page heading, project risk and the counters of the latest scan. The
 * heading lives in the same region as the counters because the risk index
 * sits on its line, as in the design.
 */
export function Overview({ data, target }: { data: DashboardData; target?: string }) {
  const { t } = useI18n();
  const f = useFormat();
  const { kpis } = data;
  const share = data.findings_total > 0 ? Math.round((kpis.fixable.value / data.findings_total) * 100) : 0;

  const tiles: Tile[] = [
    { key: 'critical', label: 'dashboard.kpi.critical', value: kpis.critical.value, swatch: severityColor.critical, note: t('severity.critical'), help: t('severity.critical.help') },
    { key: 'high', label: 'dashboard.kpi.high', value: kpis.high.value, swatch: severityColor.high, note: t('severity.high'), help: t('severity.high.help') },
    { key: 'kev', label: 'dashboard.kpi.kev', value: kpis.kev.value, swatch: null, note: t('dashboard.kpi.kevSource'), help: t('dashboard.kpi.kevHelp') },
    { key: 'fixable', label: 'dashboard.kpi.fixable', value: kpis.fixable.value, swatch: null, note: t('dashboard.kpi.fixableShare', { percent: share }) },
    { key: 'unassessed', label: 'dashboard.kpi.unassessed', value: kpis.unassessed.value, swatch: 'dashed', note: t('dashboard.kpi.unassessedHelp') },
  ];

  const level = riskLevel(kpis.risk.value);
  const riskHelp = `${t('dashboard.risk.help')} ${t('dashboard.risk.scale', { bands: riskScale(t) })}`;

  return (
    <section aria-label={t('dashboard.kpis')} className="pim-dash-overview">
      <div className="pim-dash-head">
        <div className="pim-dash-head__text">
          <h1 className="pim-dash-head__title">{t('dashboard.title')}</h1>
          <p className="pim-dash-head__meta">
            {target && (
              <>
                {t('dashboard.target')} <span className="pim-dash-mono pim-dash-head__target">{target}</span>
                {' · '}
              </>
            )}
            {t('dashboard.lastScan', {
              date: f.dateTime(data.latest_scan.started_at),
              duration: f.duration(data.latest_scan.duration_ms),
            })}
          </p>
        </div>
        <div
          className="pim-dash-risk"
          role="img"
          title={riskHelp}
          aria-label={`${t('dashboard.risk.aria', { score: kpis.risk.value })}, ${t(`dashboard.riskLevel.${level}`)}. ${riskHelp}`}
          data-testid="risk"
        >
          <span className="pim-dash-risk__label">{t('dashboard.risk.title')}</span>
          <span className="pim-dash-risk__value">{kpis.risk.value}</span>
          <span className="pim-dash-risk__level">
            <span className="pim-swatch" style={{ background: severityColor[level] }} />
            {t(`dashboard.riskLevel.${level}`)}
          </span>
        </div>
      </div>
      <div className="pim-dash-kpis">
        {tiles.map((tile) => (
          <div key={tile.key} className="pim-kpi pim-dash-kpi" data-testid={`kpi-${tile.key}`}>
            <span className="pim-kpi__label">
              {tile.swatch === 'dashed' ? (
                <span className="pim-swatch pim-dash-swatch--dashed" aria-hidden="true" />
              ) : (
                tile.swatch && <span className="pim-swatch" style={{ background: tile.swatch }} aria-hidden="true" />
              )}
              {t(tile.label)}
            </span>
            <span className="pim-dash-kpi__row">
              <span className="pim-kpi__value">{f.number(tile.value)}</span>
              <span className="pim-dash-kpi__note" title={tile.help}>
                {tile.note}
              </span>
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}
