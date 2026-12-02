import { describe, expect, it } from 'vitest';
import type { Scan } from '../../api/types';
import { catalogs } from '../../i18n/catalogs';
import { jwt } from '../findings/fixture';
import { reportFileName, reportPath } from './download';
import { gaps, reportScan } from './fixture';
import { componentLabel, GAP_KINDS, gapKind, summarize, tacticState } from './model';

describe('summarize', () => {
  it('counts what still stands and names the first action', () => {
    const s = summarize(reportScan);
    expect(s.total).toBe(5);
    expect(s.counts).toEqual({ critical: 2, high: 1, medium: 0, low: 1, unknown: 1 });
    expect(s.kev).toBe(1);
    expect(s.paths).toBe(1);
    expect(s.gaps).toBe(5);
    expect(s.dismissed).toBe(1);
    expect(s.top?.id).toBe(jwt.id);
    expect(s.topFix).toBe('4.2.2');
  });

  it('handles a scan without findings', () => {
    const empty: Scan = { id: 'x', target: 't', scope: '', started_at: '', structure: null, findings: null };
    const s = summarize(empty);
    expect(s.total).toBe(0);
    expect(s.top).toBeUndefined();
    expect(s.gaps).toBe(0);
  });
});

describe('gaps', () => {
  it('classifies the reasons the agents write', () => {
    expect(gaps.map((g) => gapKind(g.reason))).toEqual(['range', 'notMirrored', 'unsupportedEcosystem', 'noCwe', 'other']);
  });

  it('has a translated reason and fix for every kind, in both languages', () => {
    for (const lang of ['es', 'en'] as const) {
      for (const kind of GAP_KINDS) {
        expect(`reports.gap.${kind}.fix` in catalogs[lang], `${lang}:${kind}.fix`).toBe(true);
        if (kind !== 'other') expect(`reports.gap.${kind}` in catalogs[lang], `${lang}:${kind}`).toBe(true);
      }
    }
  });

  it('shortens dependency IDs', () => {
    expect(componentLabel('dependency:npm:file-type@^16')).toBe('file-type@^16');
    expect(componentLabel('component:frontend')).toBe('component:frontend');
  });
});

describe('coverage', () => {
  it('tells reviewed with findings, reviewed clean and not reviewed apart', () => {
    expect(tacticState({ id: 'a', name: 'a', reviewed: true, findings: 3 })).toBe('hit');
    expect(tacticState({ id: 'a', name: 'a', reviewed: true, findings: 0 })).toBe('clean');
    expect(tacticState({ id: 'a', name: 'a', reviewed: false, findings: 0 })).toBe('off');
  });
});

describe('report download', () => {
  it('builds the report URL without any token', () => {
    expect(reportPath('scan 1', 'html', 'en')).toBe('/api/scans/scan%201/report?format=html&lang=en');
    expect(reportFileName('0123456789', 'md', 'es')).toBe('pim-report-01234567-es.md');
  });
});
