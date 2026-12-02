import { useEffect, useId, useMemo, useState, type FormEvent } from 'react';
import {
  getModels,
  listSecrets,
  PROVIDER_KEYS,
  PROVIDERS,
  putModels,
  testModel,
  type ModelTestResult,
  type ModelsView,
  type Provider,
} from '../../api/settings';
import { Button } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { settingsErrorText } from './errors';
import {
  agentOrder,
  DEFAULT_AGENT,
  draftFromView,
  emptyDraft,
  isProvider,
  move,
  nameIssue,
  removeModel,
  toConfig,
  usesKey,
  validate,
  type Draft,
  type DraftModel,
} from './modelDraft';

type T = ReturnType<typeof useI18n>['t'];

type Load = { status: 'loading' } | { status: 'error'; error: unknown } | { status: 'ready' };

type TestState = { status: 'running' } | { status: 'done'; result: ModelTestResult } | { status: 'error'; error: unknown };

export function ModelsPanel() {
  const { t } = useI18n();
  const [load, setLoad] = useState<Load>({ status: 'loading' });
  const [view, setView] = useState<ModelsView | null>(null);
  const [secrets, setSecrets] = useState<string[]>([]);
  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [saving, setSaving] = useState(false);
  const [saveResult, setSaveResult] = useState<{ ok: true } | { ok: false; error: unknown } | null>(null);
  const [tests, setTests] = useState<Record<string, TestState>>({});

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([getModels(controller.signal), listSecrets(controller.signal)]).then(
      ([models, names]) => {
        setView(models);
        setSecrets(names);
        setDraft(draftFromView(models));
        setLoad({ status: 'ready' });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setLoad({ status: 'error', error });
      },
    );
    return () => controller.abort();
  }, []);

  const saved = useMemo(() => (view ? JSON.stringify(toConfig(draftFromView(view))) : ''), [view]);
  const dirty = JSON.stringify(toConfig(draft)) !== saved;
  const issues = validate(draft);

  const edit = (next: Draft) => {
    setDraft(next);
    setSaveResult(null);
  };

  const save = async () => {
    if (saving || issues.length > 0) return;
    setSaving(true);
    setSaveResult(null);
    try {
      const next = await putModels(toConfig(draft));
      setView(next);
      setDraft(draftFromView(next));
      setTests({});
      setSaveResult({ ok: true });
    } catch (error) {
      setSaveResult({ ok: false, error });
    } finally {
      setSaving(false);
    }
  };

  const runTest = async (name: string) => {
    setTests((all) => ({ ...all, [name]: { status: 'running' } }));
    let state: TestState;
    try {
      state = { status: 'done', result: await testModel(name) };
    } catch (error) {
      state = { status: 'error', error };
    }
    setTests((all) => ({ ...all, [name]: state }));
  };

  if (load.status === 'loading') {
    return (
      <p className="pim-note" role="status">
        {t('common.loading')}
      </p>
    );
  }
  if (load.status === 'error') {
    return (
      <p className="pim-settings__alert" role="alert">
        {settingsErrorText(t, load.error)}
      </p>
    );
  }

  const savedNames = new Set(Object.keys(view?.models ?? {}));

  return (
    <div className="pim-settings__stack">
      {view && !view.configured && <p className="pim-settings__info">{t('settings.models.notConfigured')}</p>}
      {view?.error && (
        <p className="pim-settings__alert" role="alert">
          {t('settings.models.savedInvalid', { detail: view.error })}
        </p>
      )}

      <div className="pim-settings__columns">
        <Providers secrets={secrets} />
        <Card title={t('settings.models.listTitle')}>
          <p className="pim-settings__hint">{t('settings.models.listHint')}</p>
          {draft.models.length === 0 ? (
            <p className="pim-note">{t('settings.models.none')}</p>
          ) : (
            <ul className="pim-settings__list">
              {draft.models.map((m) => (
                <ModelRow
                  key={m.name}
                  model={m}
                  canTest={!dirty && savedNames.has(m.name)}
                  test={tests[m.name]}
                  onTest={() => void runTest(m.name)}
                  onChange={(next) => edit({ ...draft, models: draft.models.map((x) => (x.name === m.name ? next : x)) })}
                  onRemove={() => edit(removeModel(draft, m.name))}
                />
              ))}
            </ul>
          )}
          {dirty && draft.models.length > 0 && <p className="pim-settings__hint">{t('settings.models.saveBeforeTest')}</p>}
          <AddModel draft={draft} onAdd={(m) => edit({ ...draft, models: [...draft.models, m] })} />
        </Card>
      </div>

      <Card title={t('settings.models.agentsTitle')}>
        <p className="pim-settings__hint">{t('settings.models.agentsHint')}</p>
        <div className="pim-settings__agents">
          {agentOrder(draft).map((agent) => (
            <AgentChain
              key={agent}
              agent={agent}
              chain={draft.agents[agent] ?? []}
              models={draft.models.map((m) => m.name)}
              onChange={(chain) => edit({ ...draft, agents: { ...draft.agents, [agent]: chain } })}
            />
          ))}
        </div>
        <Cooldown value={draft.cooldown} onChange={(cooldown) => edit({ ...draft, cooldown })} />
      </Card>

      <div className="pim-settings__actions">
        {issues.length > 0 && (
          <div className="pim-settings__issues" role="alert">
            <p>{t('settings.models.fixBeforeSave')}</p>
            <ul>
              {issues.map((issue, i) => (
                <li key={i}>{t(issue.key, issue.vars)}</li>
              ))}
            </ul>
          </div>
        )}
        {saveResult && (
          <p className={saveResult.ok ? 'pim-settings__ok' : 'pim-settings__alert'} role={saveResult.ok ? 'status' : 'alert'}>
            {saveResult.ok ? t('settings.models.saved') : settingsErrorText(t, saveResult.error)}
          </p>
        )}
        <div className="pim-settings__buttons">
          {dirty && view && (
            <Button onClick={() => edit(draftFromView(view))} disabled={saving}>
              {t('settings.models.discard')}
            </Button>
          )}
          <Button variant="primary" onClick={() => void save()} disabled={!dirty || saving || issues.length > 0}>
            {saving ? t('settings.saving') : t('settings.models.save')}
          </Button>
        </div>
      </div>
    </div>
  );
}

function Providers({ secrets }: { secrets: string[] }) {
  const { t } = useI18n();
  return (
    <Card title={t('settings.providers.title')}>
      <ul className="pim-settings__list">
        {PROVIDERS.map((provider) => {
          const key = usesKey(provider) ? PROVIDER_KEYS[provider] : null;
          const configured = key !== null && secrets.includes(key);
          return (
            <li key={provider} className="pim-settings__item">
              <div className="pim-settings__row">
                <span className="pim-settings__name">{t(`settings.provider.${provider}`)}</span>
                <span className={`pim-settings__pill pim-settings__pill--${key === null || configured ? 'ok' : 'off'}`}>
                  {t(key === null ? 'settings.providers.noKey' : configured ? 'settings.keys.configured' : 'settings.keys.missing')}
                </span>
              </div>
              <span className="pim-settings__hint">{t(`settings.provider.${provider}.desc`)}</span>
            </li>
          );
        })}
      </ul>
      <p className="pim-settings__hint">{t('settings.providers.note')}</p>
    </Card>
  );
}

function providerLabel(t: T, provider: string): string {
  return isProvider(provider) ? t(`settings.provider.${provider}`) : provider;
}

function ModelRow({
  model,
  canTest,
  test,
  onTest,
  onChange,
  onRemove,
}: {
  model: DraftModel;
  canTest: boolean;
  test?: TestState;
  onTest: () => void;
  onChange: (m: DraftModel) => void;
  onRemove: () => void;
}) {
  const { t } = useI18n();
  const ids = { provider: useId(), model: useId(), baseUrl: useId(), baseUrlHelp: useId() };
  const providers = isProvider(model.provider) ? PROVIDERS : [...PROVIDERS, model.provider];
  return (
    <li className="pim-settings__item">
      <div className="pim-settings__row">
        <span className="pim-settings__name pim-mono">{model.name}</span>
        <div className="pim-settings__buttons">
          <Button onClick={onTest} disabled={!canTest || test?.status === 'running'} aria-label={t('settings.models.testNamed', { name: model.name })}>
            {test?.status === 'running' ? t('settings.models.testing') : t('settings.models.test')}
          </Button>
          <Button variant="ghost" onClick={onRemove} aria-label={t('settings.models.removeNamed', { name: model.name })}>
            {t('settings.remove')}
          </Button>
        </div>
      </div>
      <div className="pim-settings__fields">
        <div className="pim-settings__field">
          <label htmlFor={ids.provider}>{t('settings.models.provider')}</label>
          <select
            id={ids.provider}
            className="pim-settings__control"
            value={model.provider}
            onChange={(e) => onChange({ ...model, provider: e.target.value, baseUrl: usesKey(e.target.value) ? '' : model.baseUrl })}
          >
            {providers.map((p) => (
              <option key={p} value={p}>
                {providerLabel(t, p)}
              </option>
            ))}
          </select>
        </div>
        <div className="pim-settings__field">
          <label htmlFor={ids.model}>{t('settings.models.model')}</label>
          <input
            id={ids.model}
            className="pim-settings__control pim-mono"
            value={model.model}
            onChange={(e) => onChange({ ...model, model: e.target.value })}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        {!usesKey(model.provider) && (
          <div className="pim-settings__field">
            <label htmlFor={ids.baseUrl}>{t('settings.models.baseUrl')}</label>
            <input
              id={ids.baseUrl}
              className="pim-settings__control pim-mono"
              value={model.baseUrl}
              placeholder={t('settings.models.baseUrlPlaceholder')}
              aria-describedby={ids.baseUrlHelp}
              onChange={(e) => onChange({ ...model, baseUrl: e.target.value })}
              autoComplete="off"
              spellCheck={false}
            />
            <span id={ids.baseUrlHelp} className="pim-settings__hint">
              {t('settings.models.baseUrlHelp')}
            </span>
          </div>
        )}
      </div>
      {usesKey(model.provider) && (
        <span className="pim-settings__hint">{t('settings.models.officialEndpoint', { key: PROVIDER_KEYS[model.provider] })}</span>
      )}
      <TestOutcome test={test} />
    </li>
  );
}

const failureKeys: Record<string, MessageKey> = {
  timeout: 'settings.test.timeout',
  network: 'settings.test.network',
  rate_limited: 'settings.test.rateLimited',
  server_error: 'settings.test.serverError',
  missing_key: 'settings.test.missingKey',
  invalid_response: 'settings.test.invalidResponse',
  canceled: 'settings.test.canceled',
  cooldown: 'settings.test.cooldown',
};

export function testMessage(t: T, result: ModelTestResult): string {
  if (result.ok) return t('settings.test.ok');
  if (result.failure === 'http_status') {
    if (result.status === 401 || result.status === 403) return t('settings.test.rejectedKey', { status: result.status });
    if (result.status === 404) return t('settings.test.notFound');
    return t('settings.test.httpStatus', { status: result.status ?? '?' });
  }
  const key = result.failure ? failureKeys[result.failure] : undefined;
  return t(key ?? 'settings.test.unknown');
}

function TestOutcome({ test }: { test?: TestState }) {
  const { t } = useI18n();
  if (!test || test.status === 'running') return null;
  const ok = test.status === 'done' && test.result.ok;
  const text = test.status === 'done' ? testMessage(t, test.result) : settingsErrorText(t, test.error);
  return (
    <p role="status" className={ok ? 'pim-settings__ok' : 'pim-settings__alert'}>
      <strong>{t(ok ? 'settings.test.okLabel' : 'settings.test.failLabel')}</strong> {text}
    </p>
  );
}

function AddModel({ draft, onAdd }: { draft: Draft; onAdd: (m: DraftModel) => void }) {
  const { t } = useI18n();
  const ids = { name: useId(), provider: useId(), model: useId(), error: useId() };
  const [name, setName] = useState('');
  const [provider, setProvider] = useState<Provider>('ollama');
  const [model, setModel] = useState('');
  const [error, setError] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const issue = nameIssue(draft, name);
    if (issue) return setError(t(issue.key, issue.vars));
    if (!model.trim()) return setError(t('settings.models.errModel', { name: name.trim() }));
    onAdd({ name: name.trim(), provider, model: model.trim(), baseUrl: '' });
    setName('');
    setModel('');
    setError(null);
  };

  return (
    <form className="pim-settings__add" onSubmit={submit} aria-label={t('settings.models.addTitle')} noValidate>
      <h3 className="pim-settings__subtitle">{t('settings.models.addTitle')}</h3>
      <div className="pim-settings__fields">
        <div className="pim-settings__field">
          <label htmlFor={ids.name}>{t('settings.models.name')}</label>
          <input
            id={ids.name}
            className="pim-settings__control pim-mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            aria-describedby={error ? ids.error : undefined}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="pim-settings__field">
          <label htmlFor={ids.provider}>{t('settings.models.provider')}</label>
          <select id={ids.provider} className="pim-settings__control" value={provider} onChange={(e) => isProvider(e.target.value) && setProvider(e.target.value)}>
            {PROVIDERS.map((p) => (
              <option key={p} value={p}>
                {t(`settings.provider.${p}`)}
              </option>
            ))}
          </select>
        </div>
        <div className="pim-settings__field">
          <label htmlFor={ids.model}>{t('settings.models.model')}</label>
          <input
            id={ids.model}
            className="pim-settings__control pim-mono"
            value={model}
            placeholder={t(`settings.models.modelPlaceholder.${provider}`)}
            onChange={(e) => setModel(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
      </div>
      {error && (
        <p id={ids.error} className="pim-settings__alert" role="alert">
          {error}
        </p>
      )}
      <div>
        <Button type="submit">{t('settings.models.add')}</Button>
      </div>
    </form>
  );
}

function agentLabel(t: T, agent: string): string {
  switch (agent) {
    case 'planner':
    case 'verifier':
    case 'attackgraph':
    case DEFAULT_AGENT:
      return t(`settings.agent.${agent}`);
  }
  return agent;
}

function agentHint(t: T, agent: string): string {
  switch (agent) {
    case 'planner':
    case 'verifier':
    case 'attackgraph':
    case DEFAULT_AGENT:
      return t(`settings.agent.${agent}.hint`);
  }
  return t('settings.agent.other.hint');
}

function AgentChain({
  agent,
  chain,
  models,
  onChange,
}: {
  agent: string;
  chain: string[];
  models: string[];
  onChange: (chain: string[]) => void;
}) {
  const { t } = useI18n();
  const selectId = useId();
  const headingId = useId();
  const available = models.filter((m) => !chain.includes(m));
  const [pick, setPick] = useState('');
  const choice = available.includes(pick) ? pick : (available[0] ?? '');
  const label = agentLabel(t, agent);

  return (
    <section className="pim-settings__agent" aria-labelledby={headingId}>
      <div>
        <h3 id={headingId} className="pim-settings__subtitle">
          {label}
        </h3>
        <span className="pim-settings__hint">{agentHint(t, agent)}</span>
      </div>
      {chain.length === 0 ? (
        <p className="pim-note">{agent === DEFAULT_AGENT ? t('settings.agent.emptyDefault') : t('settings.agent.usesDefault')}</p>
      ) : (
        <ol className="pim-settings__chain" aria-label={t('settings.agent.chainLabel', { agent: label })}>
          {chain.map((name, i) => (
            <li key={name} className="pim-settings__chain-item">
              <span className="pim-mono">{name}</span>
              <span className="pim-settings__hint">{i === 0 ? t('settings.agent.primary') : t('settings.agent.fallback', { n: i })}</span>
              <span className="pim-settings__buttons">
                <Button variant="ghost" onClick={() => onChange(move(chain, i, -1))} disabled={i === 0} aria-label={t('settings.agent.up', { name })}>
                  ↑
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => onChange(move(chain, i, 1))}
                  disabled={i === chain.length - 1}
                  aria-label={t('settings.agent.down', { name })}
                >
                  ↓
                </Button>
                <Button variant="ghost" onClick={() => onChange(chain.filter((n) => n !== name))} aria-label={t('settings.agent.drop', { name })}>
                  ✕
                </Button>
              </span>
            </li>
          ))}
        </ol>
      )}
      {available.length > 0 && (
        <div className="pim-settings__inline">
          <label htmlFor={selectId} className="pim-visually-hidden">
            {t('settings.agent.addLabel', { agent: label })}
          </label>
          <select id={selectId} className="pim-settings__control" value={choice} onChange={(e) => setPick(e.target.value)}>
            {available.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <Button onClick={() => choice && onChange([...chain, choice])}>{t('settings.agent.add')}</Button>
        </div>
      )}
    </section>
  );
}

function Cooldown({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useI18n();
  const id = useId();
  const help = useId();
  return (
    <div className="pim-settings__field pim-settings__field--narrow">
      <label htmlFor={id}>{t('settings.models.cooldown')}</label>
      <input
        id={id}
        className="pim-settings__control"
        inputMode="numeric"
        value={value}
        placeholder="0"
        aria-describedby={help}
        onChange={(e) => onChange(e.target.value)}
      />
      <span id={help} className="pim-settings__hint">
        {t('settings.models.cooldownHelp')}
      </span>
    </div>
  );
}
