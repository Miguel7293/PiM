import { describe, expect, it } from 'vitest';
import { catalogs, translate } from './catalogs';

describe('catalogs', () => {
  it('es and en have exactly the same keys', () => {
    const es = Object.keys(catalogs.es).sort();
    const en = Object.keys(catalogs.en).sort();
    expect(es.filter((k) => !en.includes(k))).toEqual([]);
    expect(en.filter((k) => !es.includes(k))).toEqual([]);
  });

  it('has no empty messages', () => {
    for (const [lang, messages] of Object.entries(catalogs)) {
      for (const [key, text] of Object.entries(messages)) {
        expect(text.trim(), `${lang}:${key}`).not.toBe('');
      }
    }
  });

  it('uses the same placeholders in both languages', () => {
    const vars = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort();
    for (const key of Object.keys(catalogs.es) as (keyof typeof catalogs.es)[]) {
      expect(vars(catalogs.en[key]), key).toEqual(vars(catalogs.es[key]));
    }
  });

  it('interpolates variables', () => {
    expect(translate('es', 'dashboard.kpiCoverageValue', { reviewed: 6, total: 14 })).toBe('6 de 14');
    expect(translate('en', 'dashboard.kpiCoverageValue', { reviewed: 6, total: 14 })).toBe('6 of 14');
  });
});
