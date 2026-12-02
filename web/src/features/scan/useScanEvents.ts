import { useEffect, useState } from 'react';
import { scanEventsPath, type AgentEvent, type ScanStatus } from '../../api/scans';
import { streamSSE } from '../../api/sse';

/** "lost": the stream could not be (re)opened; the scan itself may go on. */
export type Connection = 'connecting' | 'open' | 'retrying' | 'ended' | 'lost';

export interface ScanEvents {
  events: AgentEvent[];
  connection: Connection;
  /** Final status from the stream's "end" event. */
  endStatus?: ScanStatus;
}

function isStatus(value: unknown): value is ScanStatus {
  return value === 'queued' || value === 'running' || value === 'completed' || value === 'failed';
}

/** Live events of a scan. Callers remount per scan ID (key). */
export function useScanEvents(id: string, retryDelayMs?: number): ScanEvents {
  const [state, setState] = useState<ScanEvents>({ events: [], connection: 'connecting' });

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const update = (change: (prev: ScanEvents) => ScanEvents) => {
      if (!signal.aborted) setState(change);
    };
    streamSSE(scanEventsPath(id), {
      signal,
      retryDelayMs,
      onState: (connection) => update((prev) => ({ ...prev, connection })),
      onMessage: (message) => {
        if (message.event === 'agent') {
          try {
            const event = JSON.parse(message.data) as AgentEvent;
            update((prev) => ({ ...prev, events: [...prev.events, event] }));
          } catch {
            // A malformed event is skipped; the next ones still count.
          }
        } else if (message.event === 'end') {
          let endStatus: ScanStatus = 'failed';
          try {
            const body = JSON.parse(message.data) as { status?: unknown };
            if (isStatus(body.status)) endStatus = body.status;
          } catch {
            // Keep "failed".
          }
          update((prev) => ({ ...prev, connection: 'ended', endStatus }));
        }
      },
    }).then(
      (outcome) => {
        if (outcome === 'gave-up') update((prev) => ({ ...prev, connection: 'lost' }));
      },
      () => update((prev) => ({ ...prev, connection: 'lost' })),
    );
    return () => controller.abort();
  }, [id, retryDelayMs]);

  return state;
}
