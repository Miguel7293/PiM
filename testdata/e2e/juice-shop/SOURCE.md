# OWASP Juice Shop end-to-end fixture

The files `package.json`, `package-lock.json` and `LICENSE` are from the
MIT-licensed OWASP Juice Shop release `v20.5.0` (commit `ab1f993`):

- https://github.com/juice-shop/juice-shop/tree/v20.5.0
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/package.json
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/package-lock.json
- https://raw.githubusercontent.com/juice-shop/juice-shop/v20.5.0/LICENSE

The official challenge solution identifies the intentional XSS in
`sanitize-html` 1.4.2, fixed in 1.4.3:
https://pwning.owasp-juice.shop/companion-guide/latest/appendix/solutions.html
The corresponding advisory identifies CVE-2016-1000237 / GHSA-3j7m-hmh3-9jmp:
https://github.com/advisories/GHSA-3j7m-hmh3-9jmp
This is the only entry verified as an intentional vulnerability in this
fixture; it is not an exhaustive list of all vulnerable dependencies.

The test requires a recall of 1.0 (1 of 1), measured against this deliberately
small reference. There are no missing expected entries. The other 158 findings
are outside that reference, not proven false positives; 46 of them have status
`unsupported`. They would need individual review to establish false positives.
The offline snapshot gives 159 findings, 2 coverage gaps, no attack paths and
nine ATT&CK tactics with findings. There are no findings mapped to initial
access (TA0001), which is required to start an attack path. Gaps and the full
severity/status breakdown are recorded in `metrics.golden.json`.
All 159 findings map to OWASP A06. OSV CWE IDs reduced the previous 13
"no CWE to map" gaps by 11; the remaining gaps are for jws and moment.

From the repository root, regenerate the snapshot using a real mirror:

    go run ./internal/e2e/gen --db PATH_TO_pim.db

The generator reads the source database in read-only mode. It extracts all OSV
records for package names in the lockfile and NVD, KEV and EPSS records for
the CVE IDs in those records. Regeneration can change the measured results;
review the data and metrics before updating the golden files. To update them,
run `go test ./internal/e2e/...` with `PIM_E2E_UPDATE=1`. The ordinary test
runs without a network or an external mirror. To measure a full mirror instead,
set `PIM_E2E_DB` to its path and run the same test; it copies the database to
a temporary directory and prints metrics without comparing goldens.
