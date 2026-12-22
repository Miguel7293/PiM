import type { AgentEvent, ScanStatus } from '../../api/scans';

/** Agents of a scan in the order they run (internal/api/scans). */
export const PIPELINE_AGENTS = ['recon', 'osint', 'reach', 'prioritize', 'attackgraph', 'verifier'] as const;

export type AgentState = 'waiting' | 'running' | 'done' | 'failed';

export interface AgentProgress {
  agent: string;
  state: AgentState;
  /** Latest message the agent reported. */
  message: string;
}

/**
 * Folds the event stream into one entry per agent. Once the scan has a
 * final status, agents still marked running take that outcome, since a
 * cancelled scan may stop them without a last event.
 */
export function agentProgress(events: readonly AgentEvent[], final?: ScanStatus): AgentProgress[] {
  const agents = new Map<string, AgentProgress>(
    PIPELINE_AGENTS.map((agent) => [agent, { agent, state: 'waiting', message: '' }]),
  );
  for (const event of events) {
    let entry = agents.get(event.agent);
    if (!entry) {
      entry = { agent: event.agent, state: 'waiting', message: '' };
      agents.set(event.agent, entry);
    }
    entry.state = event.kind === 'finished' ? 'done' : event.kind === 'failed' ? 'failed' : 'running';
    if (event.message) entry.message = event.message;
  }
  const list = [...agents.values()];
  if (final === 'completed' || final === 'failed') {
    for (const entry of list) {
      if (entry.state === 'running') entry.state = final === 'completed' ? 'done' : 'failed';
    }
  }
  // A scan from before an agent existed has no events of it: it did not wait.
  return final === 'completed' ? list.filter((entry) => entry.state !== 'waiting') : list;
}

/** Share of agents that have finished, 0 to 1. */
export function progressRatio(agents: readonly AgentProgress[], final?: ScanStatus): number {
  if (final === 'completed') return 1;
  if (agents.length === 0) return 0;
  return agents.filter((a) => a.state === 'done' || a.state === 'failed').length / agents.length;
}
