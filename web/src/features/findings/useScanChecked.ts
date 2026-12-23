import { useEffect, useState } from 'react';
import { getScanResult } from '../../api/scans';
import { hasResults } from './model';

/**
 * Whether some finding of a scan was checked on a copy of the application, for
 * pages that do not load its findings. False until it is known.
 */
export function useScanChecked(scanId: string | undefined): boolean {
  const [known, setKnown] = useState<{ id: string; checked: boolean }>();
  useEffect(() => {
    if (!scanId) return;
    const controller = new AbortController();
    getScanResult(scanId, controller.signal).then(
      (scan) => setKnown({ id: scanId, checked: hasResults(scan) }),
      () => {
        // The notice for scans with results is also true without them.
        if (!controller.signal.aborted) setKnown({ id: scanId, checked: true });
      },
    );
    return () => controller.abort();
  }, [scanId]);
  return known !== undefined && known.id === scanId && known.checked;
}
