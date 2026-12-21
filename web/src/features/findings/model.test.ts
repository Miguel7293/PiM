import { describe, expect, it } from 'vitest';
import { allFindings, debug, expressJwt, fixtureScan, jwt, lodash, marked, minimist } from './fixture';
import {
  DEFAULT_FILTERS,
  compareVersions,
  externalURL,
  facetCounts,
  filterFindings,
  filtersFromParams,
  findingsInPaths,
  fixedIn,
  formatScore,
  groupEvidence,
  groupTechniques,
  layoutEvidence,
  packageVersion,
  relationOf,
  sortFindings,
  writeFilters,
  type Filters,
} from './model';

const ids = (list: { id: string }[]) => list.map((f) => f.id);
const with_ = (partial: Partial<Filters>): Filters => ({ ...DEFAULT_FILTERS, ...partial });

describe('filters', () => {
  it('hide findings the verifier dismissed by default', () => {
    expect(ids(filterFindings(allFindings, DEFAULT_FILTERS))).not.toContain(marked.id);
    expect(ids(filterFindings(allFindings, with_({ showDismissed: true })))).toContain(marked.id);
  });

  it('count every option, unknown severity included', () => {
    const c = facetCounts(allFindings, DEFAULT_FILTERS);
    expect(c.severity).toEqual({ all: 5, critical: 2, high: 1, medium: 0, low: 1, unknown: 1 });
    expect(c.status).toEqual({ all: 5, candidate: 4, supported: 1, unsupported: 0 });
    expect(c.kev).toEqual({ all: 5, kev: 1 });
    expect(c.framework).toEqual({ all: 5, CWE: 2, CAPEC: 1, ATTACK: 2, OWASP: 2 });
    expect(c.dismissed).toBe(1);
  });

  it('counts "none" severity as unknown', () => {
    const none = { ...minimist, id: 'none', severity: 'none' as const };
    expect(facetCounts([none], DEFAULT_FILTERS).severity.unknown).toBe(1);
    expect(ids(filterFindings([none], with_({ severity: 'unknown' })))).toEqual(['none']);
  });

  it('search matches package, ID and alias, case-insensitively', () => {
    expect(ids(filterFindings(allFindings, with_({ query: 'LODASH' })))).toEqual([lodash.id]);
    expect(ids(filterFindings(allFindings, with_({ query: 'ghsa-c7hr' })))).toEqual([jwt.id]);
    expect(ids(filterFindings(allFindings, with_({ query: 'CVE-2021-44906' })))).toEqual([minimist.id]);
  });

  it('combine filters and search, and count each facet against the others', () => {
    // "CVE-20" matches the aliases of jwt, lodash, minimist and express-jwt.
    const filters = with_({ query: 'CVE-20', severity: 'critical' });
    expect(ids(filterFindings(allFindings, filters)).sort()).toEqual([expressJwt.id, jwt.id].sort());
    let c = facetCounts(allFindings, filters);
    expect(c.severity).toEqual({ all: 4, critical: 2, high: 1, medium: 0, low: 0, unknown: 1 });
    expect(c.kev).toEqual({ all: 2, kev: 1 });
    expect(c.status).toMatchObject({ candidate: 1, supported: 1 });

    const narrowed = { ...filters, status: 'supported' as const };
    expect(ids(filterFindings(allFindings, narrowed))).toEqual([jwt.id]);
    c = facetCounts(allFindings, narrowed);
    expect(c.severity).toMatchObject({ all: 1, critical: 1 });
    expect(c.status).toMatchObject({ all: 2, candidate: 1, supported: 1 });
    expect(c.framework).toMatchObject({ all: 1, OWASP: 1, CWE: 1 });
  });

  it('dismissed counter follows the search and the other facets', () => {
    expect(facetCounts(allFindings, with_({ query: 'marked' })).dismissed).toBe(1);
    expect(facetCounts(allFindings, with_({ query: 'lodash' })).dismissed).toBe(0);
    expect(facetCounts(allFindings, with_({ severity: 'critical' })).dismissed).toBe(0);
  });

  it('framework and KEV filters', () => {
    expect(ids(filterFindings(allFindings, with_({ framework: 'ATTACK' }))).sort()).toEqual([jwt.id, lodash.id].sort());
    expect(ids(filterFindings(allFindings, with_({ kev: 'kev' })))).toEqual([jwt.id]);
  });
});

describe('sortFindings', () => {
  const visible = filterFindings(allFindings, DEFAULT_FILTERS);

  it('by priority (default), unknown last', () => {
    expect(ids(sortFindings(visible, 'priority'))).toEqual([jwt.id, expressJwt.id, lodash.id, debug.id, minimist.id]);
  });

  it('by CVSS, EPSS and package', () => {
    expect(ids(sortFindings(visible, 'cvss'))).toEqual([jwt.id, expressJwt.id, lodash.id, debug.id, minimist.id]);
    expect(ids(sortFindings(visible, 'epss'))).toEqual([minimist.id, jwt.id, expressJwt.id, lodash.id, debug.id]);
    expect(ids(sortFindings(visible, 'package'))).toEqual([debug.id, expressJwt.id, jwt.id, lodash.id, minimist.id]);
  });

  it('does not change its input', () => {
    const copy = [...visible];
    sortFindings(visible, 'package');
    expect(visible).toEqual(copy);
  });
});

describe('detail helpers', () => {
  it('fixedIn takes the lowest fixed version of the range evidence', () => {
    expect(fixedIn(jwt)).toBe('4.2.2');
    expect(fixedIn(lodash)).toBe('4.17.21');
    expect(fixedIn(debug)).toBeUndefined();
    expect(fixedIn(minimist)).toBeUndefined();
  });

  it('compareVersions orders numerically', () => {
    expect(compareVersions('4.17.21', '4.2.2')).toBeGreaterThan(0);
    expect(compareVersions('v1.10.0', '1.9.9')).toBeGreaterThan(0);
    expect(compareVersions('1.2', '1.2.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0', '1.0.0')).toBe(0);
  });

  it('relationOf reads direct, transitive and dev from the structure', () => {
    expect(relationOf(fixtureScan.structure, jwt.component_id)).toEqual({ direct: true, dev: false });
    expect(relationOf(fixtureScan.structure, lodash.component_id)).toEqual({ direct: false, dev: false });
    expect(relationOf(fixtureScan.structure, debug.component_id)).toEqual({ direct: true, dev: true });
    expect(relationOf(fixtureScan.structure, minimist.component_id)).toBeUndefined();
    expect(relationOf(null, jwt.component_id)).toBeUndefined();
  });

  it('findingsInPaths collects the findings path steps cite', () => {
    expect([...findingsInPaths(fixtureScan.paths)]).toEqual([jwt.id]);
    expect(findingsInPaths(undefined).size).toBe(0);
  });

  it('groupTechniques groups by framework in order, without duplicates', () => {
    expect(groupTechniques(jwt.techniques).map(([fw, list]) => [fw, list.map((t) => t.id)])).toEqual([
      ['CWE', ['CWE-327']],
      ['CAPEC', ['CAPEC-115']],
      ['ATTACK', ['T1550']],
      ['OWASP', ['A07']],
    ]);
    expect(groupTechniques(undefined)).toEqual([]);
  });
});

describe('filters in the URL', () => {
  const read = (query: string) => filtersFromParams(new URLSearchParams(query));

  it('reads every parameter, case-insensitively, and ignores unknown values', () => {
    expect(read('')).toEqual(DEFAULT_FILTERS);
    expect(read('severity=CRITICAL&status=supported&kev=1&framework=owasp&q=jwt')).toEqual(
      with_({ severity: 'critical', status: 'supported', kev: 'kev', framework: 'OWASP', query: 'jwt' }),
    );
    expect(read('severity=extreme&status=x&kev=0&framework=NIST')).toEqual(DEFAULT_FILTERS);
  });

  it('shows dismissed findings when asked for them', () => {
    expect(read('status=unsupported')).toEqual(with_({ status: 'unsupported', showDismissed: true }));
    expect(read('dismissed=1')).toEqual(with_({ showDismissed: true }));
  });

  it('writes only what differs from the defaults and keeps other parameters', () => {
    const params = new URLSearchParams('f=abc&severity=low');
    writeFilters(params, with_({ framework: 'CWE', kev: 'kev', query: 'lo' }));
    expect(params.toString()).toBe('f=abc&kev=1&framework=CWE&q=lo');
    writeFilters(params, with_({ status: 'unsupported', showDismissed: true }));
    expect(params.toString()).toBe('f=abc&status=unsupported');
  });

  it('round-trips', () => {
    const filters = with_({ severity: 'high', kev: 'kev', framework: 'ATTACK', query: 'a b&c', showDismissed: true });
    expect(read(writeFilters(new URLSearchParams(), filters).toString())).toEqual(filters);
  });
});

describe('display helpers', () => {
  it('joins package and version', () => {
    expect(packageVersion(jwt)).toBe('jsonwebtoken@0.4.0');
    expect(packageVersion({ ...jwt, package: undefined, version: undefined })).toBe(jwt.component_id);
  });

  it('formats scores with fixed decimals and leaves absent ones out', () => {
    expect(formatScore(0.7, 2)).toBe('0.70');
    expect(formatScore(9.75, 1)).toBe('9.8');
    expect(formatScore(undefined, 1)).toBeUndefined();
  });

  it('groups evidence by kind in a fixed order', () => {
    const groups = groupEvidence(jwt.evidence);
    expect(groups.map(([kind, list]) => [kind, list.length])).toEqual([
      ['manifest', 1],
      ['advisory', 1],
      ['version_range', 2],
      ['reachability', 1],
      ['model', 1],
    ]);
    expect(groupEvidence([])).toEqual([]);
  });

  it('externalURL accepts only absolute http(s) URLs', () => {
    expect(externalURL('https://www.first.org/epss/')).toBe('https://www.first.org/epss/');
    expect(externalURL('http://example.test/a')).toBe('http://example.test/a');
    expect(externalURL('javascript:alert(1)')).toBeUndefined();
    expect(externalURL('mirror')).toBeUndefined();
    expect(externalURL('')).toBeUndefined();
  });

  it('layoutEvidence moves NVD and EPSS under their scores and drops known CWE notes', () => {
    const f = {
      ...jwt,
      score: { cvss: 9.8, cvss_vector: 'CVSS:3.0/AV:N', epss: 0.08367 },
      evidence: [
        ...jwt.evidence,
        { kind: 'advisory' as const, source: 'OSV', detail: 'CWE segun OSV: CWE-327', location: '' },
        { kind: 'advisory' as const, source: 'NVD', detail: 'CVSS 9.8; vector CVSS:3.0/AV:N', location: 'https://nvd.test/x' },
        { kind: 'advisory' as const, source: 'EPSS', detail: 'probability 0.08367; date 2026-12-01', location: 'https://epss.test/' },
      ],
    };
    const layout = layoutEvidence(f);
    expect(layout.cvssSource).toEqual({ source: 'NVD', url: 'https://nvd.test/x' });
    expect(layout.epssSource).toEqual({ source: 'EPSS', url: 'https://epss.test/', date: '2026-12-01' });
    expect(layout.other).toEqual([]);
    expect(layout.groups.map(([kind, list]) => [kind, list.length])).toEqual([
      ['manifest', 1],
      ['advisory', 1],
      ['version_range', 2],
      ['reachability', 1],
      ['model', 1],
    ]);
  });

  it('layoutEvidence keeps as other evidence what the finding does not already show', () => {
    const odd = [
      { kind: 'advisory' as const, source: 'NVD', detail: 'CVSS 5.0; vector X', location: 'https://nvd.test/x' },
      { kind: 'advisory' as const, source: 'EPSS', detail: 'probability 0.5; date 2026-12-01', location: '' },
      { kind: 'advisory' as const, source: 'OSV', detail: 'CWE segun OSV: CWE-999', location: '' },
      { kind: 'advisory' as const, source: 'CISA KEV', detail: 'date added 2022-01-10', location: '' },
    ];
    const layout = layoutEvidence({ ...lodash, score: { cvss: 7.2, epss: 0.18 }, evidence: [...lodash.evidence, ...odd] });
    expect(layout.cvssSource).toBeUndefined();
    expect(layout.epssSource).toBeUndefined();
    expect(layout.other).toEqual(odd);
    expect(layout.groups.map(([kind]) => kind)).toEqual(['manifest', 'version_range']);
  });
});
