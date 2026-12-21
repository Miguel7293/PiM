import type { ReactNode } from 'react';
import { useI18n } from '../../i18n/useI18n';

export interface NoticeProps {
  /** Defaults to the "findings are potential" message. */
  children?: ReactNode;
  sampleData?: boolean;
  action?: ReactNode;
}

export function Notice({ children, sampleData = false, action }: NoticeProps) {
  const { t } = useI18n();
  return (
    <div className="pim-notice" role="note" aria-label={t('notice.label')}>
      <span>
        {children ?? t('notice.potential')}
        {sampleData && ` ${t('notice.sampleData')}`}
      </span>
      {action && <span className="pim-notice__action">{action}</span>}
    </div>
  );
}
