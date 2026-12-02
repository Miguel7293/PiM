// Translated names for IDs that arrive in the data. Unknown IDs fall back to
// what the API sent, so a newer server never shows a blank label.
import type { RatedSeverity } from '../../api/dashboard';
import { catalogs, type MessageKey } from '../../i18n/catalogs';
import type { I18nValue } from '../../i18n/I18nProvider';

type T = I18nValue['t'];

function isKey(key: string): key is MessageKey {
  return key in catalogs.es;
}

function lookup(t: T, key: string, fallback: string, vars?: Record<string, string | number>): string {
  return isKey(key) ? t(key, vars) : fallback;
}

export function tacticName(t: T, id: string, fallback: string): string {
  return lookup(t, `tactic.${id}`, fallback);
}

export function owaspName(t: T, id: string): string {
  return lookup(t, `owasp.${id}`, id);
}

/** Attack state ID ("state:code-exec") to its readable name. */
export function stateName(t: T, state: string): string {
  const id = state.replace(/^state:/, '');
  return lookup(t, `attackState.${id}`, id);
}

export function agentName(t: T, agent: string): string {
  return lookup(t, `agent.${agent}`, agent);
}

export function agentSummary(t: T, agent: string, metrics: Record<string, number>): string {
  return lookup(t, `agent.${agent}.summary`, '', metrics);
}

export function mirrorName(t: T, id: string): string {
  return lookup(t, `mirror.${id}`, id);
}

export function mirrorDescription(t: T, id: string): string {
  return lookup(t, `mirror.${id}.desc`, '');
}

/**
 * Documented bands of the 0-100 project risk, lowest first. The level word
 * under the ring and the scale printed next to it both come from here.
 */
export const RISK_BANDS: readonly { level: RatedSeverity; min: number; max: number }[] = [
  { level: 'low', min: 0, max: 39 },
  { level: 'medium', min: 40, max: 69 },
  { level: 'high', min: 70, max: 89 },
  { level: 'critical', min: 90, max: 100 },
];

/** Risk 0-100 to the level word shown under the ring. */
export function riskLevel(score: number): RatedSeverity {
  let level: RatedSeverity = 'low';
  for (const band of RISK_BANDS) if (score >= band.min) level = band.level;
  return level;
}

/** "0–39 Low · 40–69 Medium · …" in the current language. */
export function riskScale(t: T): string {
  return RISK_BANDS.map((band) =>
    t('dashboard.risk.band', { min: band.min, max: band.max, level: t(`dashboard.riskLevel.${band.level}`) }),
  ).join(' · ');
}
