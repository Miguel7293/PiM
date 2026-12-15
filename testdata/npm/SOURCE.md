# Node lockfile fixtures

One tiny project per lockfile format, all declaring the same `package.json`
dependencies:

- `yarn-v1/yarn.lock`: classic Yarn (`# yarn lockfile v1`).
- `yarn-berry/yarn.lock`: Yarn Berry (lockfile `__metadata` version 8).
- `pnpm-v6/pnpm-lock.yaml`: pnpm lockfileVersion 6.0 (pnpm 8).
- `pnpm-v9/pnpm-lock.yaml`: pnpm lockfileVersion 9.0 (pnpm 9+, `snapshots`).

They follow the layout each tool writes, trimmed by hand: integrity hashes
are replaced with `sha512-stripped` or dropped, and `string-width` keeps only
its `strip-ansi` dependency. The resolved versions are deliberately old and
match published advisories:

| Package | Version | Advisory |
|---|---|---|
| lodash | 4.17.15 | GHSA-p6mc-m468-83gw, GHSA-35jh-r3h4-6jhm, GHSA-29mw-wpgm-hmr9 |
| minimist (via mkdirp 0.5.5) | 1.2.5 | GHSA-xvch-5gv4-984h |
| ansi-regex (via the `string-width-cjs` alias) | 5.0.0 | GHSA-93q8-gq69-wqmw |
| @babel/traverse (dev) | 7.20.0 | GHSA-67hx-6x53-jw92 |

The pnpm lockfiles also record the `supports-color` peer that pnpm resolved
for `debug`, which Yarn does not list as a dependency.
