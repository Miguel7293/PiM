import { Card } from '../design/components/Card';
import { EmptyState } from '../design/components/EmptyState';
import type { MessageKey } from '../i18n/catalogs';
import { useI18n } from '../i18n/useI18n';
import { PageHeader } from './PageHeader';

/** Titled skeleton for screens whose content arrives in later tasks. */
export function PlaceholderPage({ title, subtitle }: { title: MessageKey; subtitle: MessageKey }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t(title)} subtitle={t(subtitle)} />
      <Card>
        <EmptyState title={t('empty.noData')} description={t('common.comingSoon')} />
      </Card>
    </>
  );
}
