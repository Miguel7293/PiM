// Texts for the result of a check. The API sends codes, never sentences.
import type { Validation } from '../../api/types';
import { catalogs, type Lang, type MessageKey } from '../../i18n/catalogs';
import type { I18nValue } from '../../i18n/I18nProvider';

function isKey(key: string): key is MessageKey {
  return Object.hasOwn(catalogs.es, key);
}

export interface ValidationNote {
  text: string;
  /** The reason as it came, only when it has no text because the server is newer. */
  code?: string;
}

export function validationNote(t: I18nValue['t'], v: Validation): ValidationNote {
  const parts: string[] = [];
  let code: string | undefined;
  const help = `validation.help.${v.result}`;
  if (isKey(help)) parts.push(t(help));
  if (v.reason) {
    const key = `validation.reason.${v.reason}`;
    if (!isKey(key)) code = v.reason;
    parts.push(isKey(key) ? t(key) : t('validation.otherReason'));
  }
  return { text: parts.length > 0 ? parts.join(' ') : t('validation.noReason'), code };
}

/** Date and time with the year, or the text as it came if it is not a date. */
export function validationDate(lang: Lang, iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(lang === 'es' ? 'es-ES' : 'en-US', { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}
