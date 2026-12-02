import { useEffect, useState } from 'react';
import { getScanResult, listScans, type ScanView } from '../../api/scans';
import type { Scan } from '../../api/types';

export type LatestScanState =
  | { status: 'loading' }
  | { status: 'ready'; view: ScanView; scan: Scan }
  /** The project has no completed scan yet. */
  | { status: 'empty' }
  | { status: 'error'; error: unknown };

// Scans come newest first; a few recent ones are enough to skip any that
// are still running or failed.
const SCAN_WINDOW = 20;

/** The result of the newest completed scan of projectId. */
export function useLatestScan(projectId: string): LatestScanState {
  const [state, setState] = useState<LatestScanState>({ status: 'loading' });
  useEffect(() => {
    // Callers remount per project (key), so the state starts at loading.
    const controller = new AbortController();
    const { signal } = controller;
    (async () => {
      const scans = await listScans({ project: projectId, limit: SCAN_WINDOW }, signal);
      const view = scans.find((s) => s.status === 'completed');
      if (!view) return setState({ status: 'empty' });
      const scan = await getScanResult(view.id, signal);
      setState({ status: 'ready', view, scan });
    })().catch((error: unknown) => {
      if (!signal.aborted) setState({ status: 'error', error });
    });
    return () => controller.abort();
  }, [projectId]);
  return state;
}
