// Manifest file names recon registers today (git grep registerManifest
// internal/agents/recon). Lockfiles read next to a manifest, such as
// package-lock.json, Cargo.lock or composer.lock, are not manifests and do not
// belong here.
export const MANIFEST_NAMES: readonly string[] = [
  'go.mod',
  'package.json',
  'pom.xml',
  'gradle.lockfile',
  'requirements.txt',
  'Pipfile.lock',
  'poetry.lock',
  'uv.lock',
  'Cargo.toml',
  'composer.json',
];

const manifestSet = new Set(MANIFEST_NAMES);

export function isManifestName(name: string): boolean {
  return manifestSet.has(name);
}

/** Ecosystems in the order the help lists them; ids match the catalog keys. */
export const ECOSYSTEMS = ['go', 'npm', 'python', 'java', 'rust', 'php'] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];

export interface EcosystemFiles {
  /** Files recon registers as manifests (a subset of MANIFEST_NAMES). */
  manifests: readonly string[];
  /** Lockfiles recon reads next to a manifest for exact versions. */
  lockfiles: readonly string[];
}

// Python and Gradle lockfiles are manifests of their own; npm, Cargo and
// Composer lockfiles are only read beside their manifest.
export const ECOSYSTEM_FILES: Record<Ecosystem, EcosystemFiles> = {
  go: { manifests: ['go.mod'], lockfiles: [] },
  npm: { manifests: ['package.json'], lockfiles: ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'] },
  python: { manifests: ['poetry.lock', 'uv.lock', 'Pipfile.lock', 'requirements.txt'], lockfiles: [] },
  java: { manifests: ['gradle.lockfile', 'pom.xml'], lockfiles: [] },
  rust: { manifests: ['Cargo.toml'], lockfiles: ['Cargo.lock'] },
  php: { manifests: ['composer.json'], lockfiles: ['composer.lock'] },
};

type EcosystemNames = { label: string; registry?: string };

const names: Record<Ecosystem, EcosystemNames> = {
  go: { label: 'Go' },
  npm: { label: 'npm' },
  python: { label: 'Python', registry: 'PyPI' },
  java: { label: 'Java', registry: 'Maven' },
  rust: { label: 'Rust', registry: 'crates.io' },
  php: { label: 'PHP', registry: 'Packagist' },
};

// Both recon's internal names and the OSV ecosystem names reach the web.
const aliases: Record<string, Ecosystem> = {
  go: 'go',
  npm: 'npm',
  pypi: 'python',
  python: 'python',
  maven: 'java',
  java: 'java',
  cargo: 'rust',
  'crates.io': 'rust',
  rust: 'rust',
  composer: 'php',
  packagist: 'php',
  php: 'php',
};

function lookup(ecosystem: string): EcosystemNames | undefined {
  const id = aliases[ecosystem.trim().toLowerCase()];
  return id ? names[id] : undefined;
}

/** Readable ecosystem for tags and tables: "pypi" -> "Python", "cargo" -> "Rust". Unknown names pass through. */
export function ecosystemLabel(ecosystem: string): string {
  return lookup(ecosystem)?.label ?? ecosystem;
}

/** Readable OSV ecosystem that keeps the registry name: "crates.io" -> "Rust (crates.io)". */
export function osvEcosystemLabel(ecosystem: string): string {
  const found = lookup(ecosystem);
  if (!found) return ecosystem;
  return found.registry ? `${found.label} (${found.registry})` : found.label;
}
