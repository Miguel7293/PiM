import type { DashboardData, KpiSeries } from '../../api/dashboard';
import { RingGauge } from '../../design/charts/RingGauge';
import { Sparkline } from '../../design/charts/Sparkline';
import { severityColor } from '../../design/components/SeverityBadge';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from './format';
import { riskLevel, riskScale } from './labels';

type Tone = 'neutral' | 'good' | 'bad';

interface Tile {
  key: string;
  label: MessageKey;
  kpi: KpiSeries;
  swatch: string | null;
  note: string;
  tone: Tone;
}

export function KpiRow({ data }: { data: DashboardData }) {
  const { t } = useI18n();
  const f = useFormat();
  const { kpis } = data;
  const since = data.history[0]?.started_at ?? data.latest_scan.started_at;

  // Lower is better for every counter that uses a delta.
  function delta(kpi: KpiSeries, from: number, at: string): { note: string; tone: Tone } {
    const change = kpi.value - from;
    const date = f.shortDate(at);
    if (change < 0) return { note: t('dashboard.delta.down', { count: -change, date }), tone: 'good' };
    if (change > 0) return { note: t('dashboard.delta.up', { count: change, date }), tone: 'bad' };
    return { note: t('dashboard.delta.same', { date }), tone: 'neutral' };
  }

  const first = (kpi: KpiSeries) => kpi.series[0] ?? kpi.value;
  const share = data.findings_total > 0 ? Math.round((kpis.fixable.value / data.findings_total) * 100) : 0;

  const tiles: Tile[] = [
    { key: 'critical', label: 'dashboard.kpi.critical', kpi: kpis.critical, swatch: severityColor.critical, ...delta(kpis.critical, first(kpis.critical), since) },
    { key: 'high', label: 'dashboard.kpi.high', kpi: kpis.high, swatch: severityColor.high, ...delta(kpis.high, first(kpis.high), since) },
    { key: 'kev', label: 'dashboard.kpi.kev', kpi: kpis.kev, swatch: 'var(--color-text-strong)', ...delta(kpis.kev, first(kpis.kev), since) },
    { key: 'fixable', label: 'dashboard.kpi.fixable', kpi: kpis.fixable, swatch: 'var(--color-ok)', note: t('dashboard.kpi.fixableShare', { percent: share }), tone: 'neutral' },
    { key: 'unassessed', label: 'dashboard.kpi.unassessed', kpi: kpis.unassessed, swatch: null, note: t('dashboard.kpi.unassessedHelp'), tone: 'neutral' },
  ];

  const level = riskLevel(kpis.risk.value);
  const risk = delta(kpis.risk, kpis.risk.previous, kpis.risk.previous_at);

  return (
    <section aria-label={t('dashboard.kpis')} className="pim-dash-kpis">
      <div className="pim-kpi pim-dash-risk">
        <RingGauge
          value={kpis.risk.value}
          color={severityColor[level]}
          size={64}
          label={t('dashboard.risk.aria', { score: kpis.risk.value })}
        />
        <div className="pim-dash-risk__text">
          <span className="pim-kpi__label">{t('dashboard.risk.title')}</span>
          <span className="pim-dash-risk__level">{t(`dashboard.riskLevel.${level}`)}</span>
          <span className="pim-dash-help">{t('dashboard.risk.help')}</span>
          <span className="pim-dash-help" data-testid="risk-scale">
            {t('dashboard.risk.scale', { bands: riskScale(t) })}
          </span>
          <span className={`pim-kpi__delta pim-kpi__delta--${risk.tone}`}>{risk.note}</span>
        </div>
      </div>
      {tiles.map((tile) => (
        <div key={tile.key} className="pim-kpi" data-testid={`kpi-${tile.key}`}>
          <span className="pim-kpi__label">
            <span
              className={tile.swatch ? 'pim-swatch' : 'pim-swatch pim-dash-swatch--dashed'}
              style={tile.swatch ? { background: tile.swatch } : undefined}
              aria-hidden="true"
            />
            {t(tile.label)}
          </span>
          <span className="pim-kpi__value">{f.number(tile.kpi.value)}</span>
          <span className={`pim-kpi__delta pim-kpi__delta--${tile.tone}`}>{tile.note}</span>
          <Sparkline values={tile.kpi.series} />
        </div>
      ))}
    </section>
  );
}
