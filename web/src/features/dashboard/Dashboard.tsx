import type { DashboardData } from '../../api/dashboard';
import '../../design/charts/charts.css';
import { AgentsCard } from './AgentsCard';
import { ComponentsCard } from './ComponentsCard';
import { CoverageCard } from './CoverageCard';
import './dashboard.css';
import { HistoryCard } from './HistoryCard';
import { KpiRow } from './KpiRow';
import { MirrorsCard } from './MirrorsCard';
import { OwaspCard } from './OwaspCard';
import { PathCard } from './PathCard';
import { PriorityCard } from './PriorityCard';
import { RecentScansCard } from './RecentScansCard';
import { ScatterCard } from './ScatterCard';

/** Every section of the main dashboard, in the prototype's order. */
export function Dashboard({ data }: { data: DashboardData }) {
  return (
    <>
      <KpiRow data={data} />
      <div className="pim-dash-row">
        <HistoryCard history={data.history} />
        <ScatterCard points={data.risk_points} />
      </div>
      <div className="pim-dash-row">
        <PriorityCard findings={data.priority_findings} total={data.findings_total} />
        <PathCard path={data.top_path} total={data.paths_total} />
      </div>
      <div className="pim-dash-row">
        <CoverageCard tactics={data.coverage} />
        <OwaspCard owasp={data.owasp} />
      </div>
      <div className="pim-dash-row">
        <ComponentsCard components={data.components} />
        <AgentsCard agents={data.agents} />
        <MirrorsCard mirrors={data.mirrors} now={data.generated_at} />
      </div>
      <RecentScansCard scans={data.recent_scans} />
    </>
  );
}
