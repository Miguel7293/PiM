# Third-party data notice

`data.json` in this directory is derived from the MITRE catalogs listed below.
It contains only identifiers, names and the relationships between them
(CWE → OWASP Top Ten category, CAPEC → CWE, CAPEC → ATT&CK technique,
technique → tactic). The exact release of each source is recorded in the
`sources` field of `data.json` and returned by `methodology.Sources()`.

Regenerate it with `go generate ./internal/methodology` (or
`go run ./gen -out data.json` from this directory).

## CWE™ — Common Weakness Enumeration

- Source: <https://cwe.mitre.org/data/xml/cwec_latest.xml.zip>
- Terms of use: <https://cwe.mitre.org/about/termsofuse.html>

Copyright © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE
logo are trademarks of The MITRE Corporation. MITRE grants a non-exclusive,
royalty-free license to use CWE for research, development, and commercial
purposes; any copy of CWE must retain this attribution.

The OWASP Top Ten mapping comes from CWE view CWE-1344, "Weaknesses in OWASP
Top Ten (2021)", maintained by MITRE. OWASP® is a registered trademark of the
OWASP Foundation.

## CAPEC™ — Common Attack Pattern Enumeration and Classification

- Source: <https://capec.mitre.org/data/xml/capec_latest.xml>
- Terms of use: <https://capec.mitre.org/about/termsofuse.html>

Copyright © 2007–2026, The MITRE Corporation. CAPEC and the CAPEC logo are
trademarks of The MITRE Corporation. MITRE grants a non-exclusive,
royalty-free license to use CAPEC for research, development, and commercial
purposes; any copy of CAPEC must retain this attribution.

## MITRE ATT&CK® — Enterprise

- Source: <https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json>
- Terms of use: <https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>

© 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered
trademarks of The MITRE Corporation.

## Notes on how the data was extracted

- Deprecated CWE weaknesses, deprecated/obsolete CAPEC patterns, and revoked or
  deprecated ATT&CK objects are excluded.
- CWE 5.0 (schema 8) publishes categories as `<Grouping>` elements
  instead of `<Category>`; the generator reads both.
- CAPEC → ATT&CK mappings that point to a technique no longer active in
  ATT&CK are dropped, not remapped; the generator lists them when it runs.
- The ATT&CK release used (v20.1) has no Defense Evasion tactic; it has Stealth and Defense
  Impairment, so the Enterprise matrix has 15 tactics; their order is taken
  from the matrix object's `tactic_refs`.
