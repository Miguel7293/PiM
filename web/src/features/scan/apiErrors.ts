// The API's error texts are English and stable; known ones get a translated,
// plain-language message and the rest are shown as sent.
import { ApiError } from '../../api/client';
import type { MessageKey } from '../../i18n/catalogs';
import type { I18nValue } from '../../i18n/I18nProvider';

const known: Record<string, MessageKey> = {
  'target does not exist': 'apiError.targetMissing',
  'target has no recognized manifest': 'apiError.noManifest',
  // Sent by v1.0 servers, before more ecosystems were supported.
  'target has no go.mod or package.json': 'apiError.noManifest',
  'authorized must be true: scan only targets you are allowed to assess': 'apiError.notAuthorized',
  'no model configuration is set (PIM_MODELS)': 'apiError.noModels',
  'the model configuration is invalid': 'apiError.badModels',
  'scope is too long': 'apiError.scopeTooLong',
  'too many scans waiting; try again later': 'apiError.queueFull',
  'the server is shutting down': 'apiError.closing',
  'scan not found': 'apiError.scanNotFound',
  'scan already finished': 'apiError.scanFinished',
  cancelled: 'apiError.cancelled',
  'internal error': 'apiError.internal',
};

/** Message for an error the API sent, or for a failed scan's error field. */
export function errorText(t: I18nValue['t'], message: string): string {
  const key = known[message];
  return key ? t(key) : t('apiError.generic', { message });
}

/** Whether error is the API's "no recognized manifest" answer. */
export function isNoManifest(error: unknown): boolean {
  return error instanceof ApiError && known[error.message] === 'apiError.noManifest';
}

/** Whether error is about the target path, so the form shows it on that field. */
export function isTargetError(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  const key = known[error.message];
  return key === 'apiError.noManifest' || key === 'apiError.targetMissing';
}

export function apiErrorMessage(t: I18nValue['t'], error: unknown): string {
  if (error instanceof ApiError) return errorText(t, error.message);
  return t('apiError.network');
}
