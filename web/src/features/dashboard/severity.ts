import { COUNTED_SEVERITIES, RATED_SEVERITIES, type SeverityCounts } from '../../api/dashboard';
import type { Segment } from '../../design/charts/SegmentedBar';
import { severityColor } from '../../design/components/SeverityBadge';
import type { I18nValue } from '../../i18n/I18nProvider';

/** Severity counts as chart segments, critical first (bottom of a stack), unknown last. */
export function severitySegments(t: I18nValue['t'], counts: SeverityCounts): Segment[] {
  return COUNTED_SEVERITIES.map((severity) => ({
    key: severity,
    label: t(`severity.${severity}`),
    value: counts[severity],
    color: severityColor[severity],
  }));
}

/** Legend of the severities a chart can show; `withUnknown` adds the grey series. */
export function severityLegend(t: I18nValue['t'], withUnknown = true) {
  const severities = withUnknown ? COUNTED_SEVERITIES : RATED_SEVERITIES;
  return severities.map((severity) => ({ label: t(`severity.${severity}`), color: severityColor[severity] }));
}
