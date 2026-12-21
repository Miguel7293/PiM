import { Link } from 'react-router-dom';
import type { PriorityFinding } from '../../api/dashboard';
import { Card } from '../../design/components/Card';
import { SeverityBadge } from '../../design/components/SeverityBadge';
import { StatusBadge } from '../../design/components/StatusBadge';
import { Table, type Column } from '../../design/components/Table';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from './format';

/** The CVE an advisory is also known as, when vuln_id is not one already. */
export function cveAlias(finding: { vuln_id: string; aliases?: string[] }): string | undefined {
  if (finding.vuln_id.startsWith('CVE-')) return undefined;
  return finding.aliases?.find((a) => a.startsWith('CVE-'));
}

export function PriorityCard({ findings, total }: { findings: PriorityFinding[]; total: number }) {
  const { t } = useI18n();
  const f = useFormat();
  const title = t('dashboard.priority');
  const columns: Column<PriorityFinding>[] = [
    { key: 'severity', header: t('table.severity'), render: (r) => <SeverityBadge severity={r.severity} /> },
    {
      key: 'package',
      header: t('table.package'),
      render: (r) => <span className="pim-dash-mono">{[r.package, r.version].filter(Boolean).join('@')}</span>,
    },
    {
      key: 'vuln',
      header: t('table.vulnerability'),
      render: (r) => {
        const cve = cveAlias(r);
        return (
          <span className="pim-dash-vuln">
            <span className="pim-dash-mono pim-dash-vuln__id">{r.vuln_id}</span>
            {cve && <span className="pim-dash-mono pim-dash-vuln__alias">{cve}</span>}
            {r.score.kev && <span className="pim-kev">{t('table.kev')}</span>}
          </span>
        );
      },
    },
    { key: 'cvss', header: t('table.cvss'), align: 'right', render: (r) => r.score.cvss?.toFixed(1) ?? '—' },
    { key: 'epss', header: t('table.epss'), align: 'right', render: (r) => (r.score.epss === undefined ? '—' : f.percent(r.score.epss)) },
    {
      key: 'fix',
      header: t('table.fix'),
      render: (r) =>
        r.fixed_in ? (
          <span className="pim-dash-fix">{t('table.fixedIn', { version: r.fixed_in })}</span>
        ) : (
          <span className="pim-dash-fix pim-dash-fix--none">{t('table.noFix')}</span>
        ),
    },
    { key: 'status', header: t('table.status'), render: (r) => <StatusBadge status={r.status} /> },
  ];

  return (
    <Card
      title={title}
      className="pim-dash-priority"
      action={<Link to="/findings">{t('dashboard.viewAllFindings', { count: total })}</Link>}
    >
      <Table caption={title} columns={columns} rows={findings} rowKey={(r) => r.id} />
    </Card>
  );
}
