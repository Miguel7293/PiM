import { useCallback, useEffect, useId, useState, type FormEvent } from 'react';
import { deleteSecret, listSecrets, PROVIDER_KEYS, putSecret } from '../../api/settings';
import { Button } from '../../design/components/Button';
import { Card } from '../../design/components/Card';
import type { MessageKey } from '../../i18n/catalogs';
import { useI18n } from '../../i18n/useI18n';
import { settingsErrorText } from './errors';

/** Keys PiM knows how to use, shown even before they are saved. */
export const KNOWN_KEYS: readonly string[] = [PROVIDER_KEYS.anthropic, PROVIDER_KEYS.openai, 'NVD_API_KEY'];

const MAX_VALUE_BYTES = 16 << 10;

const keyHelp: Record<string, MessageKey> = {
  ANTHROPIC_API_KEY: 'settings.keys.help.anthropic',
  OPENAI_API_KEY: 'settings.keys.help.openai',
  NVD_API_KEY: 'settings.keys.help.nvd',
};

type Load = { status: 'loading' } | { status: 'error'; error: unknown } | { status: 'ready'; names: string[] };

export function KeysPanel() {
  const { t } = useI18n();
  const [load, setLoad] = useState<Load>({ status: 'loading' });

  const refresh = useCallback((signal?: AbortSignal) => {
    listSecrets(signal).then(
      (names) => setLoad({ status: 'ready', names }),
      (error: unknown) => {
        if (!signal?.aborted) setLoad({ status: 'error', error });
      },
    );
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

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

  const names = [...KNOWN_KEYS, ...load.names.filter((n) => !KNOWN_KEYS.includes(n)).sort()];
  return (
    <Card title={t('settings.keys.title')}>
      <p className="pim-settings__hint">{t('settings.keys.intro')}</p>
      <ul className="pim-settings__list">
        {names.map((name) => (
          <KeyRow key={name} name={name} configured={load.names.includes(name)} onChanged={() => refresh()} />
        ))}
      </ul>
    </Card>
  );
}

function KeyRow({ name, configured, onChanged }: { name: string; configured: boolean; onChanged: () => void }) {
  const { t } = useI18n();
  const ids = { input: useId(), help: useId() };
  // The value lives only here, and only until the form is sent.
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [outcome, setOutcome] = useState<{ ok: MessageKey } | { error: unknown } | { invalid: true } | null>(null);
  const help = keyHelp[name];

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const sent = value;
    setValue('');
    if (sent === '' || new TextEncoder().encode(sent).length > MAX_VALUE_BYTES) {
      setOutcome({ invalid: true });
      return;
    }
    setBusy(true);
    setOutcome(null);
    try {
      await putSecret(name, sent);
      setOutcome({ ok: configured ? 'settings.keys.replaced' : 'settings.keys.saved' });
      onChanged();
    } catch (error) {
      setOutcome({ error });
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setOutcome(null);
    try {
      await deleteSecret(name);
      setConfirming(false);
      setOutcome({ ok: 'settings.keys.deleted' });
      onChanged();
    } catch (error) {
      setOutcome({ error });
    } finally {
      setBusy(false);
    }
  };

  return (
    <li className="pim-settings__item">
      <div className="pim-settings__row">
        <span className="pim-settings__name pim-mono">{name}</span>
        <span className={`pim-settings__pill pim-settings__pill--${configured ? 'ok' : 'off'}`}>
          {t(configured ? 'settings.keys.configured' : 'settings.keys.missing')}
        </span>
      </div>
      {help && <span className="pim-settings__hint">{t(help)}</span>}
      <form className="pim-settings__inline" onSubmit={(e) => void save(e)} noValidate>
        <label htmlFor={ids.input} className="pim-visually-hidden">
          {t('settings.keys.valueLabel', { name })}
        </label>
        <input
          id={ids.input}
          type="password"
          className="pim-settings__control pim-mono"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={t(configured ? 'settings.keys.replacePlaceholder' : 'settings.keys.pastePlaceholder')}
          autoComplete="off"
          spellCheck={false}
          disabled={busy}
        />
        <Button type="submit" disabled={busy}>
          {t(configured ? 'settings.keys.replace' : 'settings.keys.save')}
        </Button>
        {configured && !confirming && (
          <Button variant="ghost" onClick={() => setConfirming(true)} disabled={busy} aria-label={t('settings.keys.deleteNamed', { name })}>
            {t('settings.keys.delete')}
          </Button>
        )}
      </form>
      {confirming && (
        <div className="pim-settings__confirm" role="group" aria-label={t('settings.keys.confirmLabel', { name })}>
          <p>{t('settings.keys.confirm', { name })}</p>
          <div className="pim-settings__buttons">
            <Button variant="primary" className="pim-settings__danger" onClick={() => void remove()} disabled={busy}>
              {t('settings.keys.confirmDelete')}
            </Button>
            <Button onClick={() => setConfirming(false)} disabled={busy} autoFocus>
              {t('settings.cancel')}
            </Button>
          </div>
        </div>
      )}
      {outcome && 'ok' in outcome && (
        <p className="pim-settings__ok" role="status">
          {t(outcome.ok)}
        </p>
      )}
      {outcome && !('ok' in outcome) && (
        <p className="pim-settings__alert" role="alert">
          {'invalid' in outcome ? t('settings.keys.errValue') : settingsErrorText(t, outcome.error)}
        </p>
      )}
    </li>
  );
}
