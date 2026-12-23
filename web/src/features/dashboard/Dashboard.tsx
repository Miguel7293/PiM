import { Link } from 'react-router-dom';
import type { DashboardData } from '../../api/dashboard';
import '../../design/charts/charts.css';
import { Notice } from '../../design/components/Notice';
import { useI18n } from '../../i18n/useI18n';
import { AgentsCard } from './AgentsCard';
import { ComponentsCard } from './ComponentsCard';
import { CoverageCard } from './CoverageCard';
import './dashboard.css';
import { HistoryCard } from './HistoryCard';
import { MirrorsCard } from './MirrorsCard';
import { OwaspCard } from './OwaspCard';
import { Overview } from './Overview';
import { PathCard } from './PathCard';
import { PriorityCard } from './PriorityCard';
import { RecentScansCard } from './RecentScansCard';
import { ScatterCard } from './ScatterCard';

/**
 * Every section of the main dashboard, in the design's order. Components,
 * agents and recent scans follow the design's blocks: they are part of the
 * main dashboard too, only further down.
 */
export function Dashboard({ data, target, checked }: { data: DashboardData; target?: string; checked?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="pim-dash">
      <Overview data={data} target={target} />
      <Notice checked={checked} action={<Link to="/reports">{t('dashboard.fullReport')}</Link>} />
      <div className="pim-dash-grid pim-dash-grid--2">
        <HistoryCard history={data.history} />
        <ScatterCard points={data.risk_points} />
      </div>
      <PriorityCard findings={data.priority_findings} total={data.findings_total} />
      <div className="pim-dash-grid pim-dash-grid--4">
        <PathCard path={data.top_path} total={data.paths_total} />
        <CoverageCard tactics={data.coverage} />
        <OwaspCard owasp={data.owasp} />
        <MirrorsCard mirrors={data.mirrors} now={data.generated_at} />
      </div>
      <div className="pim-dash-grid pim-dash-grid--2">
        <ComponentsCard components={data.components} />
        <AgentsCard agents={data.agents} />
      </div>
      <RecentScansCard scans={data.recent_scans} />
    </div>
  );
}
