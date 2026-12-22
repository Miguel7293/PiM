// Texts for the usage of a finding. The API sends codes, never sentences.
import type { Usage } from '../../api/types';
import { catalogs, type MessageKey } from '../../i18n/catalogs';
import type { I18nValue } from '../../i18n/I18nProvider';

function isKey(key: string): key is MessageKey {
  return Object.hasOwn(catalogs.es, key);
}

/**
 * One sentence for the reason, or for the state when there is none. A code
 * without a text, from a newer server, is shown as it came.
 */
export function usageNote(t: I18nValue['t'], usage: Usage): string {
  if (usage.reason) {
    const key = `usage.reason.${usage.reason}`;
    return isKey(key) ? t(key) : t('usage.otherReason', { reason: usage.reason });
  }
  const key = `usage.help.${usage.state}`;
  return isKey(key) ? t(key) : t('usage.help.unknown');
}

/** How many locations were found but not listed. */
export function hiddenLocations(usage: Usage): number {
  return Math.max(0, (usage.locations_total ?? 0) - (usage.locations?.length ?? 0));
}
