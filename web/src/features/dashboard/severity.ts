import { RATED_SEVERITIES, type SeverityCounts } from '../../api/dashboard';
import type { Segment } from '../../design/charts/SegmentedBar';
import { severityColor } from '../../design/components/SeverityBadge';
import type { I18nValue } from '../../i18n/I18nProvider';

/** Severity counts as chart segments, critical first (bottom of a stack). */
export function severitySegments(t: I18nValue['t'], counts: SeverityCounts): Segment[] {
  return RATED_SEVERITIES.map((severity) => ({
    key: severity,
    label: t(`severity.${severity}`),
    value: counts[severity],
    color: severityColor[severity],
  }));
}

export function severityLegend(t: I18nValue['t']) {
  return RATED_SEVERITIES.map((severity) => ({ label: t(`severity.${severity}`), color: severityColor[severity] }));
}
