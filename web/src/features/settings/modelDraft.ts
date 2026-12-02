// The model configuration as the form edits it, and the checks the API
// applies on PUT /api/settings/models (models.LoadConfig plus the endpoint
// rules of internal/api/settings/endpoints.go), run before sending.
import { PROVIDER_KEYS, PROVIDERS, type ModelsConfig, type ModelsView, type Provider } from '../../api/settings';
import type { MessageKey } from '../../i18n/catalogs';

export const DEFAULT_AGENT = 'default';
/** Agents shown even when the configuration has no list for them. */
export const KNOWN_AGENTS: readonly string[] = ['planner', 'verifier', 'attackgraph', DEFAULT_AGENT];

const MAX_CONFIG_BYTES = 1 << 20;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export interface DraftModel {
  name: string;
  provider: string;
  model: string;
  /** Only used by Ollama: keyed models always go to their official endpoint. */
  baseUrl: string;
  // Kept as loaded; the form does not edit them.
  maxTokens?: number;
  timeoutSeconds?: number;
  maxResponseBytes?: number;
}

export interface Draft {
  models: DraftModel[];
  /** Agent to its fallback chain; an empty chain means "use default". */
  agents: Record<string, string[]>;
  cooldown: string;
}

export interface Issue {
  key: MessageKey;
  vars?: Record<string, string | number>;
}

export function isProvider(value: string): value is Provider {
  return (PROVIDERS as readonly string[]).includes(value);
}

/** Whether a provider needs an API key (and so never takes a base URL). */
export function usesKey(provider: string): provider is keyof typeof PROVIDER_KEYS {
  return provider in PROVIDER_KEYS;
}

export function emptyDraft(): Draft {
  return { models: [], agents: Object.fromEntries(KNOWN_AGENTS.map((a) => [a, []])), cooldown: '' };
}

export function draftFromView(view: ModelsView): Draft {
  const draft = emptyDraft();
  draft.models = Object.entries(view.models)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, m]) => {
      return {
        name,
        provider: m.provider,
        model: m.model,
        baseUrl: m.base_url ?? '',
        maxTokens: m.max_tokens,
        timeoutSeconds: m.timeout_seconds,
        maxResponseBytes: m.max_response_bytes,
      };
    });
  for (const [agent, chain] of Object.entries(view.agents)) draft.agents[agent] = [...chain];
  draft.cooldown = view.cooldown_seconds ? String(view.cooldown_seconds) : '';
  return draft;
}

/** Agents in display order: the known ones, then any others from the file. */
export function agentOrder(draft: Draft): string[] {
  const others = Object.keys(draft.agents)
    .filter((a) => !KNOWN_AGENTS.includes(a))
    .sort();
  return [...KNOWN_AGENTS, ...others];
}

export function toConfig(draft: Draft): ModelsConfig {
  const config: ModelsConfig = { models: {}, agents: {} };
  for (const m of draft.models) {
    const out: ModelsConfig['models'][string] = { provider: m.provider, model: m.model.trim() };
    if (usesKey(m.provider)) out.key_env = PROVIDER_KEYS[m.provider];
    else if (m.baseUrl.trim()) out.base_url = m.baseUrl.trim();
    if (m.maxTokens) out.max_tokens = m.maxTokens;
    if (m.timeoutSeconds) out.timeout_seconds = m.timeoutSeconds;
    if (m.maxResponseBytes) out.max_response_bytes = m.maxResponseBytes;
    config.models[m.name] = out;
  }
  for (const [agent, chain] of Object.entries(draft.agents)) {
    if (chain.length > 0) config.agents[agent] = [...chain];
  }
  const cooldown = Number(draft.cooldown.trim() || '0');
  if (cooldown) config.cooldown_seconds = cooldown;
  return config;
}

/** A loopback http(s) URL with no credentials, query or fragment. */
export function isLoopbackUrl(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return (
    (url.protocol === 'http:' || url.protocol === 'https:') &&
    LOOPBACK_HOSTS.has(url.hostname.toLowerCase()) &&
    !url.username &&
    !url.password &&
    !url.search &&
    !url.hash
  );
}

/** A name for a new model: blank, or already in use. */
export function nameIssue(draft: Draft, name: string): Issue | null {
  const trimmed = name.trim();
  if (!trimmed) return { key: 'settings.models.errName' };
  if (draft.models.some((m) => m.name === trimmed)) return { key: 'settings.models.errDuplicate', vars: { name: trimmed } };
  return null;
}

/** Every problem the API would reject the draft for, in a stable order. */
export function validate(draft: Draft): Issue[] {
  const issues: Issue[] = [];
  if (draft.models.length === 0) issues.push({ key: 'settings.models.errNoModels' });
  const names = new Set(draft.models.map((m) => m.name));
  for (const m of draft.models) {
    const vars = { name: m.name };
    if (!isProvider(m.provider)) issues.push({ key: 'settings.models.errProvider', vars });
    if (!m.model.trim()) issues.push({ key: 'settings.models.errModel', vars });
    if (!usesKey(m.provider) && m.baseUrl.trim() && !isLoopbackUrl(m.baseUrl.trim())) {
      issues.push({ key: 'settings.models.errBaseUrl', vars });
    }
    if ([m.maxTokens, m.timeoutSeconds, m.maxResponseBytes].some((n) => n !== undefined && n < 0)) {
      issues.push({ key: 'settings.models.errLimits', vars });
    }
  }
  if ((draft.agents[DEFAULT_AGENT] ?? []).length === 0) issues.push({ key: 'settings.models.errDefault' });
  for (const agent of agentOrder(draft)) {
    for (const ref of draft.agents[agent] ?? []) {
      if (!names.has(ref)) issues.push({ key: 'settings.models.errUnknownRef', vars: { agent, name: ref } });
    }
  }
  const cooldown = draft.cooldown.trim();
  if (cooldown && !/^\d+$/.test(cooldown)) issues.push({ key: 'settings.models.errCooldown' });
  if (issues.length === 0 && new TextEncoder().encode(JSON.stringify(toConfig(draft))).length > MAX_CONFIG_BYTES) {
    issues.push({ key: 'settings.models.errTooLarge' });
  }
  return issues;
}

/** Moves the item at index by delta places, if it stays within the list. */
export function move<T>(list: readonly T[], index: number, delta: number): T[] {
  const target = index + delta;
  if (index < 0 || index >= list.length || target < 0 || target >= list.length) return [...list];
  const next = [...list];
  const [item] = next.splice(index, 1);
  next.splice(target, 0, item as T);
  return next;
}

/** The draft without a model, and without it in any chain. */
export function removeModel(draft: Draft, name: string): Draft {
  return {
    ...draft,
    models: draft.models.filter((m) => m.name !== name),
    agents: Object.fromEntries(Object.entries(draft.agents).map(([a, chain]) => [a, chain.filter((n) => n !== name)])),
  };
}
