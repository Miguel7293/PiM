# Vulnerable function catalog

`catalog.json` says, for some advisories, which exported functions of the
package are the vulnerable ones. It is defensive information: it helps decide
what to review first. It is embedded in the binary and never fetched.

**No entry does not mean no vulnerable function.** It means that nobody has
reviewed the advisory or that no source names the function. Never turn a missing
entry into "not affected".

## Rules for adding an entry

1. **Read a public source that names the function**: the advisory, the commit
   that fixes it or the documentation or source code of the project. Do not add
   anything from memory or by guessing. Without a source there is no entry.
2. **List every exported function that reaches the flaw, or add no entry.** An
   incomplete list makes PiM say that the function was not seen when it is used.
   Check the exports in every affected major version, not only the latest: names
   change (`fromBuffer`, `fileTypeFromBuffer`) and so do paths
   (`lodash/object/merge`, `lodash/merge`).
3. **Leave the advisory out if imports cannot show the use**: the flaw is in an
   internal class with no source that names the exports, or a framework loads the
   package without an import.
4. **Do not include or link exploit code.** If the advisory page has a proof of
   concept, link the commit that fixes the flaw and the source code instead. The
   regression tests of a fix are acceptable.
5. The advisory must be in `testdata/e2e/mirror/mirror.json` and affect the
   package. A test checks it.
6. Leave out withdrawn advisories: their page on GitHub says so.

## Fields

| Field | Content |
| --- | --- |
| `id` | GitHub advisory ID, `GHSA-...`. One entry per advisory and package. |
| `aliases` | CVE IDs of the same advisory. Optional. |
| `ecosystem` | `npm`. |
| `package` | Package name as published. |
| `functions[].name` | Exported name as imported: `merge`. If the module itself is called, as in `sanitizeHtml(...)`, it is `default`, as in `internal/jsimports`. |
| `functions[].subpaths` | Modules that are that function, without extension: `lodash/merge`. Optional. |
| `condition` | Short code in kebab case if the flaw needs an option or a certain use: `transform-tags`. It explains the result and never changes it. Optional. |
| `sources` | `https` URLs that, together, name all the functions. |
| `reviewed` | Day the sources were read, `YYYY-MM-DD`. |

Loading is strict: an unknown field, a malformed value or a duplicate rejects
the whole catalog.

## Using it

- A name counts in any module of the package: `merge` from `lodash` and from
  `lodash/fp`.
- Code may import a subpath with its extension: `lodash/merge.js`.
- Some functions of a package return the package or a wrapper with the same
  functions: `_.chain(a).merge(b)`, `_.noConflict().merge(a, b)`. They are not
  in the catalog, and `internal/jsimports` reports `chain` or `noConflict`, not
  `merge`. Treat them as "unknown", not as "function not seen".
