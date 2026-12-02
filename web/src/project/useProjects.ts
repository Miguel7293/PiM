import { useContext } from 'react';
import { ProjectsContext, type ProjectsValue } from './ProjectProvider';

export function useProjects(): ProjectsValue {
  const value = useContext(ProjectsContext);
  if (!value) throw new Error('useProjects must be used inside ProjectProvider');
  return value;
}
