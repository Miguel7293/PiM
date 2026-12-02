// Typed client for the settings API (internal/api/settings). Secret values
// only travel in putSecret's request body; no call returns one.
import { apiFetch, apiJSON } from './client';

export type Provider = 'anthropic' | 'openai' | 'ollama';
export const PROVIDERS: readonly Provider[] = ['ollama', 'anthropic', 'openai'];

/** The only key each provider with a key may use (internal/api/settings/endpoints.go). */
export const PROVIDER_KEYS: Record<Exclude<Provider, 'ollama'>, string> = {
  anthropic: 'ANTHROPIC_API_KEY',
  openai: 'OPENAI_API_KEY',
};

/** One model as the settings screen sees it. */
export interface ModelView {
  provider: string;
  model: string;
  base_url?: string;
  key_env?: string;
  key_configured: boolean;
  max_tokens?: number;
  timeout_seconds?: number;
  max_response_bytes?: number;
}

export interface ModelsView {
  /** false: there is no model configuration file yet. */
  configured: boolean;
  /** false with configured: the saved file does not load (see error). */
  valid: boolean;
  error?: string;
  models: Record<string, ModelView>;
  agents: Record<string, string[]>;
  cooldown_seconds: number;
}

/** The body of PUT /api/settings/models: models.Config, without key state. */
export interface ModelConfig {
  provider: string;
  model: string;
  base_url?: string;
  key_env?: string;
  max_tokens?: number;
  timeout_seconds?: number;
  max_response_bytes?: number;
}

export interface ModelsConfig {
  models: Record<string, ModelConfig>;
  agents: Record<string, string[]>;
  cooldown_seconds?: number;
}

export type FailureKind =
  | 'timeout'
  | 'network'
  | 'rate_limited'
  | 'server_error'
  | 'missing_key'
  | 'http_status'
  | 'invalid_response'
  | 'canceled'
  | 'cooldown'
  | 'unknown';

export interface ModelTestResult {
  ok: boolean;
  failure?: FailureKind;
  status?: number;
}

export type MirrorSource = 'osv' | 'nvd' | 'kev' | 'epss';
export const MIRROR_SOURCES: readonly MirrorSource[] = ['osv', 'nvd', 'kev', 'epss'];

export type MirrorStatus = 'never' | 'ok' | 'partial' | 'updating' | 'error';

export interface MirrorView {
  source: MirrorSource;
  ecosystem?: string;
  updated_at: string | null;
  records: number;
  status: MirrorStatus;
}

export interface MethodologyView {
  name: string;
  version: string;
  date: string;
  url: string;
}

export interface MirrorsView {
  mirrors: MirrorView[];
  methodology: MethodologyView[] | null;
}

export type SourceState = 'pending' | 'running' | 'done' | 'error';

export interface SourceProgress {
  source: MirrorSource;
  state: SourceState;
  error?: string;
}

export interface MirrorUpdate {
  state: 'idle' | 'running' | 'done' | 'error';
  started_at?: string;
  finished_at?: string;
  sources: SourceProgress[];
}

const jsonInit = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

export function getModels(signal?: AbortSignal): Promise<ModelsView> {
  return apiJSON('/api/settings/models', { signal });
}

export function putModels(config: ModelsConfig): Promise<ModelsView> {
  return apiJSON('/api/settings/models', jsonInit('PUT', config));
}

export function testModel(name: string): Promise<ModelTestResult> {
  return apiJSON(`/api/settings/models/${encodeURIComponent(name)}/test`, { method: 'POST' });
}

export async function listSecrets(signal?: AbortSignal): Promise<string[]> {
  return (await apiJSON<{ names: string[] | null }>('/api/settings/secrets', { signal })).names ?? [];
}

export async function putSecret(name: string, value: string): Promise<void> {
  await apiFetch(`/api/settings/secrets/${encodeURIComponent(name)}`, jsonInit('PUT', { value }));
}

export async function deleteSecret(name: string): Promise<void> {
  await apiFetch(`/api/settings/secrets/${encodeURIComponent(name)}`, { method: 'DELETE' });
}

export function getMirrors(signal?: AbortSignal): Promise<MirrorsView> {
  return apiJSON('/api/settings/mirrors', { signal });
}

export function getMirrorUpdate(signal?: AbortSignal): Promise<MirrorUpdate> {
  return apiJSON('/api/settings/mirrors/update', { signal });
}

export function startMirrorUpdate(sources: readonly MirrorSource[]): Promise<MirrorUpdate> {
  return apiJSON('/api/settings/mirrors/update', jsonInit('POST', { sources }));
}
