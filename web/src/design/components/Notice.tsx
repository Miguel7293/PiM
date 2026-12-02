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
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="pim-notice__icon" aria-hidden="true">
        <circle cx="12" cy="12" r="9" />
        <path d="M12 8h.01M11 12h1v4h1" />
      </svg>
      <span>
        {children ?? t('notice.potential')}
        {sampleData && ` ${t('notice.sampleData')}`}
      </span>
      {action && <span className="pim-notice__action">{action}</span>}
    </div>
  );
}
