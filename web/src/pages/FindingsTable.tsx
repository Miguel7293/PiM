import type { Finding } from '../api/types';
import { SeverityBadge } from '../design/components/SeverityBadge';
import { StatusBadge } from '../design/components/StatusBadge';
import { Table, type Column } from '../design/components/Table';
import { useI18n } from '../i18n/useI18n';

function percent(value: number | undefined): string {
  return value === undefined ? '—' : `${Math.round(value * 100)}%`;
}

export function FindingsTable({ caption, findings }: { caption: string; findings: Finding[] }) {
  const { t } = useI18n();
  const columns: Column<Finding>[] = [
    { key: 'severity', header: t('table.severity'), render: (f) => <SeverityBadge severity={f.severity} /> },
    {
      key: 'package',
      header: t('table.package'),
      render: (f) => <span className="pim-mono">{[f.package, f.version].filter(Boolean).join(' ')}</span>,
    },
    {
      key: 'vuln',
      header: t('table.vulnerability'),
      render: (f) => (
        <>
          <span className="pim-mono">{f.vuln_id}</span>
          {f.score.kev && <span className="pim-kev">{t('table.kev')}</span>}
        </>
      ),
    },
    { key: 'cvss', header: t('table.cvss'), align: 'right', render: (f) => f.score.cvss?.toFixed(1) ?? '—' },
    { key: 'epss', header: t('table.epss'), align: 'right', render: (f) => percent(f.score.epss) },
    { key: 'status', header: t('table.status'), render: (f) => <StatusBadge status={f.status} /> },
  ];
  return <Table caption={caption} columns={columns} rows={findings} rowKey={(f) => f.id} />;
}
