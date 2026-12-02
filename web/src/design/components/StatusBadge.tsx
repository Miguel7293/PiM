import type { FindingStatus } from '../../api/types';
import { useI18n } from '../../i18n/useI18n';

export function StatusBadge({ status }: { status: FindingStatus }) {
  const { t } = useI18n();
  return (
    <span className={`pim-status pim-status--${status}`} title={t(`status.${status}.help`)}>
      {t(`status.${status}`)}
    </span>
  );
}
