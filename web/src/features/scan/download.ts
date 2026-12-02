import { getReport, type ReportFormat, type ReportLang } from '../../api/scans';

/**
 * Saves a scan report. The report needs the Authorization header, so a plain
 * link cannot fetch it: the file is fetched here and handed over as a blob.
 */
export async function downloadReport(id: string, format: ReportFormat, lang: ReportLang): Promise<void> {
  const blob = await getReport(id, format, lang);
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `pim-${id.slice(0, 8)}-${lang}.${format}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Some browsers read the blob after click() returns.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
