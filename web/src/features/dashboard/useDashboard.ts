import { useEffect, useState } from 'react';
import { ApiError } from '../../api/client';
import { getDashboard, type DashboardData } from '../../api/dashboard';

export type DashboardState =
  | { status: 'loading' }
  | { status: 'ready'; data: DashboardData }
  /** The project exists but has no completed scan yet. */
  | { status: 'empty' }
  | { status: 'error'; error: unknown };

export function useDashboard(projectId: string): DashboardState {
  const [state, setState] = useState<DashboardState>({ status: 'loading' });
  useEffect(() => {
    // Callers remount per project (key), so the state starts at loading.
    const controller = new AbortController();
    getDashboard(projectId, controller.signal).then(
      (data) => setState({ status: 'ready', data }),
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === 404) setState({ status: 'empty' });
        else setState({ status: 'error', error });
      },
    );
    return () => controller.abort();
  }, [projectId]);
  return state;
}
