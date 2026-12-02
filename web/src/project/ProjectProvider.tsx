import { createContext, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { listProjects, type Project } from '../api/scans';

export interface ProjectsValue {
  status: 'loading' | 'ready' | 'error';
  projects: Project[];
  /** ID of the project the dashboard shows; empty when there is none. */
  selected: string;
  select: (id: string) => void;
  /** Reloads the list, e.g. after a scan adds a project. */
  refresh: () => void;
}

export const ProjectsContext = createContext<ProjectsValue | null>(null);

export function ProjectProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<ProjectsValue['status']>('loading');
  const [projects, setProjects] = useState<Project[]>([]);
  const [selected, setSelected] = useState('');
  const [generation, setGeneration] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    listProjects(controller.signal).then(
      (list) => {
        setProjects(list);
        setSelected((current) => (list.some((p) => p.id === current) ? current : (list[0]?.id ?? '')));
        setStatus('ready');
      },
      () => {
        if (!controller.signal.aborted) setStatus('error');
      },
    );
    return () => controller.abort();
  }, [generation]);

  const refresh = useCallback(() => setGeneration((n) => n + 1), []);

  const value = useMemo<ProjectsValue>(
    () => ({ status, projects, selected, select: setSelected, refresh }),
    [status, projects, selected, refresh],
  );
  return <ProjectsContext.Provider value={value}>{children}</ProjectsContext.Provider>;
}
