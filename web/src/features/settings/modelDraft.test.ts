import { describe, expect, it } from 'vitest';
import type { ModelsView } from '../../api/settings';
import { draftFromView, emptyDraft, isLoopbackUrl, move, nameIssue, removeModel, toConfig, validate, type Draft } from './modelDraft';

const view: ModelsView = {
  configured: true,
  valid: true,
  models: {
    b: { provider: 'ollama', model: 'llama', base_url: 'http://127.0.0.1:11434', key_configured: false, timeout_seconds: 30 },
    a: { provider: 'anthropic', model: 'claude', key_env: 'ANTHROPIC_API_KEY', key_configured: true },
  },
  agents: { default: ['b'], verifier: ['a', 'b'] },
  cooldown_seconds: 60,
};

const keys = (draft: Draft) => validate(draft).map((i) => i.key);

describe('model draft', () => {
  it('round-trips a configuration without key state', () => {
    const draft = draftFromView(view);
    expect(draft.models.map((m) => m.name)).toEqual(['a', 'b']);
    expect(draft.agents.planner).toEqual([]);
    expect(toConfig(draft)).toEqual({
      models: {
        a: { provider: 'anthropic', model: 'claude', key_env: 'ANTHROPIC_API_KEY' },
        b: { provider: 'ollama', model: 'llama', base_url: 'http://127.0.0.1:11434', timeout_seconds: 30 },
      },
      agents: { default: ['b'], verifier: ['a', 'b'] },
      cooldown_seconds: 60,
    });
    expect(validate(draft)).toEqual([]);
  });

  it('never sends a base URL for a keyed provider', () => {
    const draft = draftFromView(view);
    draft.models[0] = { ...draft.models[0]!, baseUrl: 'http://localhost:9999' };
    expect(toConfig(draft).models.a).toEqual({ provider: 'anthropic', model: 'claude', key_env: 'ANTHROPIC_API_KEY' });
  });

  it.each([
    ['http://localhost:11434', true],
    ['https://127.0.0.1', true],
    ['http://[::1]:11434/', true],
    ['http://LOCALHOST:1', true],
    ['http://10.0.0.1:11434', false],
    ['ftp://localhost', false],
    ['http://user:pw@localhost', false],
    ['http://localhost/?q=1', false],
    ['http://localhost/#x', false],
    ['localhost:11434', false],
  ])('loopback check of %s is %s', (url, ok) => {
    expect(isLoopbackUrl(url)).toBe(ok);
  });

  it('reports what the API would reject', () => {
    expect(keys(emptyDraft())).toEqual(['settings.models.errNoModels', 'settings.models.errDefault']);
    const draft = draftFromView(view);
    draft.models[1] = { ...draft.models[1]!, model: ' ', baseUrl: 'http://example.test' };
    draft.agents.planner = ['ghost'];
    draft.cooldown = '-1';
    expect(keys(draft)).toEqual([
      'settings.models.errModel',
      'settings.models.errBaseUrl',
      'settings.models.errUnknownRef',
      'settings.models.errCooldown',
    ]);
    expect(keys({ ...draftFromView(view), models: [{ name: 'x', provider: 'gemini', model: 'm', baseUrl: '' }], agents: { default: ['x'] } })).toEqual([
      'settings.models.errProvider',
    ]);
  });

  it('checks names of new models', () => {
    const draft = draftFromView(view);
    expect(nameIssue(draft, ' ')?.key).toBe('settings.models.errName');
    expect(nameIssue(draft, 'a')?.key).toBe('settings.models.errDuplicate');
    expect(nameIssue(draft, 'c')).toBeNull();
  });

  it('removes a model from every chain', () => {
    const draft = removeModel(draftFromView(view), 'b');
    expect(draft.agents.default).toEqual([]);
    expect(draft.agents.verifier).toEqual(['a']);
    expect(keys(draft)).toEqual(['settings.models.errDefault']);
  });

  it('moves items within bounds', () => {
    expect(move(['a', 'b', 'c'], 0, 1)).toEqual(['b', 'a', 'c']);
    expect(move(['a', 'b', 'c'], 2, -2)).toEqual(['c', 'a', 'b']);
    expect(move(['a', 'b'], 0, -1)).toEqual(['a', 'b']);
  });
});
