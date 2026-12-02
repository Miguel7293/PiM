import { Link } from 'react-router-dom';
import type { AgentRun } from '../../api/dashboard';
import { Card } from '../../design/components/Card';
import { useI18n } from '../../i18n/useI18n';
import { useFormat } from './format';
import { agentName, agentSummary } from './labels';

const icons: Record<AgentRun['status'], string> = {
  done: 'M5 12l5 5 9-10',
  failed: 'M6 6l12 12M18 6L6 18',
  skipped: 'M5 12h14',
};

export function AgentsCard({ agents }: { agents: AgentRun[] }) {
  const { t } = useI18n();
  const f = useFormat();
  return (
    <Card title={t('dashboard.agents')} action={<Link to="/activity">{t('dashboard.agentsDetail')}</Link>}>
      <ul className="pim-dash-list">
        {agents.map((run) => {
          const summary = agentSummary(t, run.agent, run.metrics);
          return (
            <li key={run.agent} className="pim-dash-agent">
              <svg
                className={`pim-dash-agent__icon--${run.status}`}
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.6"
                role="img"
                aria-label={t(`agentStatus.${run.status}`)}
              >
                <path d={icons[run.status]} />
              </svg>
              <span className="pim-dash-agent__text">
                <span className="pim-dash-agent__name">{agentName(t, run.agent)}</span>
                {summary && (
                  <span className="pim-dash-agent__summary" title={summary}>
                    {summary}
                  </span>
                )}
              </span>
              <span className="pim-dash-agent__time">{f.duration(run.duration_ms)}</span>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
