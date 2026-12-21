import { describe, expect, it } from 'vitest';
import { catalogs } from '../../i18n/catalogs';
import { ECOSYSTEM_FILES, ECOSYSTEMS, ecosystemLabel, isManifestName, MANIFEST_NAMES, osvEcosystemLabel } from './manifests';

describe('manifests', () => {
  it('recognizes the manifests recon registers, not their lockfiles', () => {
    for (const name of ['go.mod', 'package.json', 'pom.xml', 'gradle.lockfile', 'requirements.txt', 'Pipfile.lock', 'poetry.lock', 'uv.lock', 'Cargo.toml', 'composer.json']) {
      expect(isManifestName(name), name).toBe(true);
    }
    for (const name of ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'composer.lock', 'GO.MOD']) {
      expect(isManifestName(name), name).toBe(false);
    }
    expect(new Set(MANIFEST_NAMES).size).toBe(MANIFEST_NAMES.length);
  });

  it('names ecosystems readably from internal and OSV names', () => {
    expect(['go', 'Go', 'npm', 'pypi', 'PyPI', 'maven', 'cargo', 'crates.io', 'composer', 'Packagist'].map(ecosystemLabel)).toEqual([
      'Go',
      'Go',
      'npm',
      'Python',
      'Python',
      'Java',
      'Rust',
      'Rust',
      'PHP',
      'PHP',
    ]);
    expect(ecosystemLabel('NuGet')).toBe('NuGet');
  });

  it('keeps the registry name for OSV mirrors', () => {
    expect(['Go', 'npm', 'PyPI', 'Maven', 'crates.io', 'Packagist'].map(osvEcosystemLabel)).toEqual([
      'Go',
      'npm',
      'Python (PyPI)',
      'Java (Maven)',
      'Rust (crates.io)',
      'PHP (Packagist)',
    ]);
    expect(osvEcosystemLabel('Hex')).toBe('Hex');
  });

  it('has a precision line for every ecosystem in both languages', () => {
    for (const eco of ECOSYSTEMS) {
      expect(catalogs.es[`newScan.precision.${eco}`], eco).toBeTruthy();
      expect(catalogs.en[`newScan.precision.${eco}`], eco).toBeTruthy();
    }
  });

  it('lists every registered manifest once in the files table, and lockfiles apart', () => {
    const manifests = ECOSYSTEMS.flatMap((eco) => ECOSYSTEM_FILES[eco].manifests);
    expect([...manifests].sort()).toEqual([...MANIFEST_NAMES].sort());
    const lockfiles = ECOSYSTEMS.flatMap((eco) => ECOSYSTEM_FILES[eco].lockfiles);
    expect(lockfiles).toEqual(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'composer.lock']);
    for (const name of lockfiles) expect(isManifestName(name), name).toBe(false);
  });

  it('names only real manifests in the missing-manifest message', () => {
    for (const lang of ['es', 'en'] as const) {
      const named = catalogs[lang]['apiError.noManifest'].match(/[\w-]+\.(?:json|mod|txt|lock|xml|toml)\b/g) ?? [];
      expect(named.length, lang).toBeGreaterThanOrEqual(7);
      for (const name of named) expect(isManifestName(name), `${lang}: ${name}`).toBe(true);
    }
  });
});
