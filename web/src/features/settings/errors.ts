// The settings API answers in stable English; known messages get a plain,
// translated explanation and the rest are shown as sent.
import { ApiError } from '../../api/client';
import type { MessageKey } from '../../i18n/catalogs';
import type { I18nValue } from '../../i18n/I18nProvider';

type T = I18nValue['t'];

const known: Record<string, MessageKey> = {
  'a mirror update is already running': 'settings.mirrors.busy',
  'the server is shutting down': 'apiError.closing',
  'no model configuration': 'settings.models.errNoConfig',
  'model not found': 'settings.models.errNotSaved',
  'the saved model configuration is invalid': 'settings.models.errSavedInvalid',
  'cannot save the model configuration': 'settings.errSaveFile',
  'cannot save the secret': 'settings.keys.errSave',
  'cannot delete the secret': 'settings.keys.errDelete',
  'cannot read the local mirrors': 'settings.mirrors.errRead',
  'invalid secret value: must be non-empty and at most 16384 bytes': 'settings.keys.errValue',
};

// Messages that start with these come from model validation and carry the
// model name; they keep their detail after a translated lead-in.
const prefixes: [prefix: string, key: MessageKey, strip: boolean][] = [
  ['load model config: ', 'settings.models.errRejected', true],
  ['model "', 'settings.models.errRejected', false],
  ['the settings screen cannot test this model: ', 'settings.models.errCannotTest', true],
];

export function settingsErrorText(t: T, error: unknown): string {
  if (!(error instanceof ApiError)) return t('apiError.network');
  const key = known[error.message];
  if (key) return t(key);
  for (const [prefix, prefixKey, strip] of prefixes) {
    if (error.message.startsWith(prefix)) {
      return t(prefixKey, { detail: strip ? error.message.slice(prefix.length) : error.message });
    }
  }
  return t('apiError.generic', { message: error.message });
}

export function isConflict(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409;
}
