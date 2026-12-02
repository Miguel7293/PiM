import { describe, expect, it } from 'vitest';
import { catalogs } from '../i18n/catalogs';
import { totalCount } from './dashboard';
import { sampleDashboard } from './dashboardSample';

const getDashboard = async (id: string) => sampleDashboard(id);

describe('sample dashboard', () => {
  it('belongs to the requested project', async () => {
    expect((await getDashboard('pim')).project.id).toBe('pim');
  });

  it('is coherent across sections', async () => {
    const d = await getDashboard('juice-shop');
    const latest = d.history.at(-1)!;
    expect(latest.scan_id).toBe(d.latest_scan.id);
    expect(totalCount(latest.counts)).toBe(d.findings_total);
    expect(d.risk_points).toHaveLength(d.findings_total);
    expect(d.kpis.critical.value).toBe(latest.counts.critical);
    expect(d.kpis.high.value).toBe(latest.counts.high);
    expect(d.kpis.kev.value).toBe(d.risk_points.filter((p) => p.kev).length);
    expect(d.recent_scans[0]!.counts).toEqual(latest.counts);
    for (const kpi of [d.kpis.risk, d.kpis.critical, d.kpis.high, d.kpis.kev, d.kpis.fixable, d.kpis.unassessed]) {
      expect(kpi.series).toHaveLength(d.history.length);
      expect(kpi.series.at(-1)).toBe(kpi.value);
    }
    const ids = new Set(d.risk_points.map((p) => p.finding_id));
    for (const f of d.priority_findings) expect(ids.has(f.id)).toBe(true);
    for (const step of d.top_path!.steps) {
      expect(d.top_path!.findings.some((f) => f.id === step.attrs?.finding)).toBe(true);
    }
    expect(d.top_path!.states).toEqual([d.top_path!.steps[0]!.from, ...d.top_path!.steps.map((s) => s.to)]);
  });

  it('has the ATT&CK v20 tactics, including TA0112', async () => {
    const ids = (await getDashboard('x')).coverage.map((c) => c.id);
    expect(ids).toHaveLength(15);
    expect(ids).toContain('TA0112');
  });

  it('every ID it uses has a translation in both catalogs', async () => {
    const d = await getDashboard('x');
    const keys = [
      ...d.coverage.map((c) => `tactic.${c.id}`),
      ...d.owasp.map((o) => `owasp.${o.id}`),
      ...d.top_path!.states.map((s) => `attackState.${s.replace('state:', '')}`),
      ...d.agents.flatMap((a) => [`agent.${a.agent}`, `agent.${a.agent}.summary`]),
      ...d.mirrors.flatMap((m) => [`mirror.${m.id}`, `mirror.${m.id}.desc`]),
    ];
    for (const lang of ['es', 'en'] as const) {
      const missing = keys.filter((k) => !(k in catalogs[lang]));
      expect(missing, lang).toEqual([]);
    }
  });
});
