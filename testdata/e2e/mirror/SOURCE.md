# Offline mirror snapshot

Extracted on 2026-12-02 from the local PiM mirror, read-only. The latest
recorded sync times in UTC are OSV npm 2026-12-02 12:17:05, KEV 2026-12-02
04:14:56 and EPSS 2026-12-02 04:15:01. EPSS scores are dated 2026-12-01.
NVD sync state records 2026-12-02 04:49:18 UTC. Source records are selected
by the Juice Shop v20.5.0 lockfile and their CVE identifiers; `mirror.json`
contains 513 OSV, 459 NVD, 1 KEV and 438 EPSS records (402,557 bytes).
OSV was reingested to retain `database_specific.cwe_ids`; older mirrors need
the same reingestion before they can provide those CWE IDs.

## Withdrawn advisories removed

On 2026-12-21 the 538 OSV IDs of the snapshot were checked at
`https://api.osv.dev/v1/vulns/<id>`, and the 25 that OSV marks as `withdrawn`
were removed. Nothing else was updated: the remaining OSV records and all NVD,
KEV and EPSS records are those of the original extraction, including records
for CVE IDs that only a removed advisory mentioned. None of the 25 is in the
reference set of `../juice-shop/expected.json`. Removed, with withdrawal date:

- GHSA-27h2-hvpr-p74q (2023-01-27)
- GHSA-3233-rgx3-c2wh (2020-06-16)
- GHSA-6r5x-hmgg-7h53 (2019-07-15)
- GHSA-7fhm-mqm4-2wp7 (2020-04-03)
- GHSA-8cp3-66vr-3r4c (2024-04-25)
- GHSA-8mwq-mj73-qv68 (2023-02-24)
- GHSA-9959-c6q6-6qp3 (2020-06-17)
- GHSA-ch52-4w7c-c8xp (2026-10-28)
- GHSA-crvj-3gj9-gm2p (2020-06-16)
- GHSA-fc5q-39xc-vjpf (2026-11-18)
- GHSA-fmr4-7g9q-7hc7 (2020-06-17)
- GHSA-g6f4-j6c2-w3p3 (2020-06-17)
- GHSA-gv7w-rqvm-qjhr (2026-06-17)
- GHSA-hg7c-66ff-9q8g (2020-07-31)
- GHSA-hp3w-g68c-fv3c (2026-10-22)
- GHSA-hxf5-mg84-pj4m (2020-06-17)
- GHSA-jcgq-xh2f-2hfm (2021-02-25)
- GHSA-mxq6-vrrr-ppmg (2023-11-08)
- GHSA-p3hm-x653-5rc6 (2026-10-22)
- GHSA-p5wg-g6qr-c7cg (2026-02-03)
- GHSA-pgv6-jrvv-75jp (2020-06-16)
- GHSA-pj86-cfqh-vqx6 (2025-12-02)
- GHSA-qmq6-f8pr-cx5x (2026-05-05)
- GHSA-qrg3-f6h6-vq8q (2020-08-19)
- GHSA-wx84-69jh-jjp2 (2020-08-03)

See `../juice-shop/SOURCE.md` for provenance, regeneration and interpretation.
