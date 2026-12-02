import { useState } from 'react';
import { getSampleScan } from '../api/sample';
import { Card } from '../design/components/Card';
import { EmptyState } from '../design/components/EmptyState';
import { Notice } from '../design/components/Notice';
import { Tabs } from '../design/components/Tabs';
import { useI18n } from '../i18n/useI18n';
import { FindingsTable } from './FindingsTable';
import { PageHeader } from './PageHeader';

const filters = ['all', 'critical', 'high', 'medium', 'low'] as const;
type Filter = (typeof filters)[number];

// Skeleton of the findings list (task 024 adds detail, search and evidence).
export function FindingsPage() {
  const { t } = useI18n();
  const [filter, setFilter] = useState<Filter>('all');
  const findings = getSampleScan().findings?.findings ?? [];
  const visible = filter === 'all' ? findings : findings.filter((f) => f.severity === filter);

  return (
    <>
      <PageHeader title={t('findings.title')} subtitle={t('findings.subtitle')} />
      <Notice sampleData />
      <Card>
        <Tabs
          label={t('findings.filter')}
          value={filter}
          onChange={(id) => setFilter(id as Filter)}
          tabs={filters.map((id) => ({ id, label: id === 'all' ? t('findings.all') : t(`severity.${id}`) }))}
        />
        {visible.length > 0 ? (
          <FindingsTable caption={t('findings.title')} findings={visible} />
        ) : (
          <EmptyState title={t('findings.empty')} description={t('findings.emptyHint')} />
        )}
      </Card>
    </>
  );
}
