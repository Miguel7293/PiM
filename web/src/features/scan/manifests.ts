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
