// Scan reports (GET /api/scans/{id}/report) and saving them as files.
import { apiFetch } from './client';

export type ReportFormat = 'html' | 'json' | 'md';
export type ReportLang = 'es' | 'en';

export const REPORT_FORMATS: readonly ReportFormat[] = ['html', 'json', 'md'];

export function reportPath(id: string, format: ReportFormat, lang: ReportLang): string {
  const query = new URLSearchParams({ format, lang });
  return `/api/scans/${encodeURIComponent(id)}/report?${query.toString()}`;
}

export function reportFileName(id: string, format: ReportFormat, lang: ReportLang): string {
  return `pim-report-${id.slice(0, 8)}-${lang}.${format}`;
}

export async function getReport(id: string, format: ReportFormat, lang: ReportLang): Promise<Blob> {
  const response = await apiFetch(reportPath(id, format, lang), { headers: { Accept: '*/*' } });
  return response.blob();
}

/**
 * Fetches a report with the session token in the Authorization header and
 * saves it through a blob link. A plain link would need the token in the
 * URL, which could leak through history or logs.
 */
export async function downloadReport(id: string, format: ReportFormat, lang: ReportLang): Promise<void> {
  const blob = await getReport(id, format, lang);
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = reportFileName(id, format, lang);
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Some browsers read the blob after click() returns.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
