// Typed client for the scan API (internal/api/scans).
import { apiFetch, apiJSON } from './client';
import type { SeverityCounts } from './dashboard';
import type { Scan } from './types';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';

/** "none": local data only; "config": the model set up in PIM_MODELS. */
export type AiChoice = 'none' | 'config';

export interface ScanSummary {
  findings: number;
  counts: SeverityCounts;
  kev: number;
  gaps: number;
  paths: number;
}

export interface ScanView {
  id: string;
  project_id: string;
  target: string;
  scope: string;
  ai_mode: string;
  ai_provider?: string;
  status: ScanStatus;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  duration_ms?: number;
  error?: string;
  summary?: ScanSummary;
}

export interface Project {
  id: string;
  name: string;
  path: string;
  ecosystem: string;
  created_at: string;
}

export interface CreateScanRequest {
  target: string;
  scope: string;
  authorized: boolean;
  ai: AiChoice;
}

export type AgentEventKind = 'started' | 'progress' | 'finished' | 'failed';

/** orchestrator.Event, as the "agent" events of the stream carry it. */
export interface AgentEvent {
  time: string;
  scan_id: string;
  agent: string;
  kind: AgentEventKind;
  message: string;
}

export type ReportFormat = 'md' | 'json';
export type ReportLang = 'es' | 'en';

const scanPath = (id: string) => `/api/scans/${encodeURIComponent(id)}`;

export async function listProjects(signal?: AbortSignal): Promise<Project[]> {
  return (await apiJSON<{ projects: Project[] }>('/api/projects', { signal })).projects;
}

export async function createScan(request: CreateScanRequest): Promise<{ id: string; status: ScanStatus }> {
  return apiJSON('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
  });
}

export async function listScans(
  options: { limit?: number; offset?: number; project?: string } = {},
  signal?: AbortSignal,
): Promise<ScanView[]> {
  const query = new URLSearchParams();
  if (options.limit !== undefined) query.set('limit', String(options.limit));
  if (options.offset !== undefined) query.set('offset', String(options.offset));
  if (options.project) query.set('project', options.project);
  const qs = query.toString();
  return (await apiJSON<{ scans: ScanView[] }>(`/api/scans${qs ? `?${qs}` : ''}`, { signal })).scans;
}

export function getScan(id: string, signal?: AbortSignal): Promise<ScanView> {
  return apiJSON(scanPath(id), { signal });
}

export function getScanResult(id: string, signal?: AbortSignal): Promise<Scan> {
  return apiJSON(`${scanPath(id)}/result`, { signal });
}

export async function getReport(id: string, format: ReportFormat, lang: ReportLang): Promise<Blob> {
  const query = new URLSearchParams({ format, lang });
  const response = await apiFetch(`${scanPath(id)}/report?${query.toString()}`, { headers: { Accept: '*/*' } });
  return response.blob();
}

export async function cancelScan(id: string): Promise<void> {
  await apiFetch(scanPath(id), { method: 'DELETE' });
}

export function scanEventsPath(id: string): string {
  return `${scanPath(id)}/events`;
}

export function isActive(status: ScanStatus): boolean {
  return status === 'queued' || status === 'running';
}
