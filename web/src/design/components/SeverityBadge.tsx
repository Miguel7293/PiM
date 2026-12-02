import type { Severity } from '../../api/types';
import { useI18n } from '../../i18n/useI18n';

export const severityColor: Record<Severity, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  none: 'var(--sev-unknown)',
  unknown: 'var(--sev-unknown)',
};

/** Severity is always shown as text; the colour swatch only reinforces it. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useI18n();
  return (
    <span className="pim-severity" title={t(`severity.${severity}.help`)}>
      <span className="pim-swatch" style={{ background: severityColor[severity] }} aria-hidden="true" />
      {t(`severity.${severity}`)}
    </span>
  );
}
