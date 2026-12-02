import { useEffect, useState } from 'react';
import { getDashboard, type DashboardData } from '../../api/dashboard';

export type DashboardState =
  | { status: 'loading' }
  | { status: 'ready'; data: DashboardData }
  | { status: 'error' };

export function useDashboard(projectId: string): DashboardState {
  const [state, setState] = useState<DashboardState>({ status: 'loading' });
  useEffect(() => {
    let alive = true;
    getDashboard(projectId).then(
      (data) => alive && setState({ status: 'ready', data }),
      () => alive && setState({ status: 'error' }),
    );
    return () => {
      alive = false;
    };
  }, [projectId]);
  return state;
}
