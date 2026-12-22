# OWASP Juice Shop end-to-end fixture

The files `package.json`, `package-lock.json` and `LICENSE` are from the
MIT-licensed OWASP Juice Shop release `v20.5.0` (commit `ab1f993`):

- https://github.com/juice-shop/juice-shop/tree/v20.5.0
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/package.json
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/package-lock.json
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/LICENSE

The reference set is a selected set of verified npm advisory/version pairs,
not a complete inventory of vulnerable dependencies. The lockfile contains
both `jsonwebtoken` 0.4.0 and 0.1.0 (the latter under `express-jwt`), as well
as `lodash` 2.4.2 under `sanitize-html`. The linked GitHub advisories cover
those exact versions. Their inclusion does not assert that these additional
vulnerabilities were deliberately introduced or exploitable in this app.

The official challenge solution identifies the intentional XSS in
`sanitize-html` 1.4.2, fixed in 1.4.3:
https://pwning.owasp-juice.shop/companion-guide/latest/appendix/solutions.html
The corresponding advisory identifies CVE-2016-1000237 / GHSA-3j7m-hmh3-9jmp:
https://github.com/advisories/GHSA-3j7m-hmh3-9jmp

Outside SCA scope: the application's own SQL injection used in the Login
Admin challenge is application code, not a dependency advisory:
https://pwning.owasp-juice.shop/companion-guide/latest/appendix/solutions.html

The offline snapshot detects all 4 of 4 expected package/version/advisory
pairs (recall 1.0); there are no missing expected entries. The other 146
findings are outside this selected reference, not proven false positives; 45
of them have status `unsupported`. They require individual review. The
snapshot has 150 findings, 1 coverage gap, 20 attack paths and ten ATT&CK
tactics with findings. Gaps and the full severity/status breakdown are
recorded in `metrics.golden.json`.

From the repository root, regenerate the snapshot using a real mirror:

    go run ./internal/e2e/gen --db PATH_TO_pim.db

Update the source mirror first: one downloaded with v1.1.1 or earlier still
contains withdrawn advisories. The generator reads the source database in
read-only mode. It extracts all OSV records for package names
in the lockfile and NVD, KEV and EPSS records for the CVE IDs in those records. Regeneration can change the measured results;
review the data and metrics before updating the golden files. To update them,
run `go test ./internal/e2e/...` with `PIM_E2E_UPDATE=1`. The ordinary test
runs without a network or an external mirror. To measure a full mirror instead,
set `PIM_E2E_DB` to its path and run the same test; it copies the database to
a temporary directory and prints metrics without comparing goldens.
