import type { ScanStatus } from '../../api/scans';
import { useI18n } from '../../i18n/useI18n';
import type { AgentState } from './agents';

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useI18n();
  return <span className={`pim-scan-status pim-scan-status--${status}`}>{t(`scanStatus.${status}`)}</span>;
}

export function AgentStateBadge({ state }: { state: AgentState }) {
  const { t } = useI18n();
  return <span className={`pim-agent-state pim-agent-state--${state}`}>{t(`agentState.${state}`)}</span>;
}
