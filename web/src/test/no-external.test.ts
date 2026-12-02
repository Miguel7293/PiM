import { describe, expect, it } from 'vitest';
import indexHtml from '../../index.html?raw';

// Source-level guard; scripts/check-external.mjs checks the built bundle.
const sources = import.meta.glob<string>(['../**/*.{ts,tsx,css}', '!../**/*.test.{ts,tsx}'], {
  query: '?raw',
  import: 'default',
  eager: true,
});
const allowed = ['http://www.w3.org/2000/svg'];

describe('no external resources', () => {
  it('scans the source tree', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(20);
  });

  it('source files reference no absolute URLs', () => {
    const offenders: string[] = [];
    for (const [file, text] of Object.entries(sources)) {
      for (const match of text.matchAll(/(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s'"`)]*/gi)) {
        if (!allowed.includes(match[0])) offenders.push(`${file}: ${match[0]}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it('index.html loads only local files', () => {
    expect(indexHtml).not.toMatch(/(?:src|href)\s*=\s*["']?(?:https?:)?\/\//i);
  });
});
