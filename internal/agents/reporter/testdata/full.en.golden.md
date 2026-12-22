# Vulnerability report

- **Target:** github.com/example/app
- **Authorized scope:** repositorio github.com/example/app \(solo análisis estático\)
- **Date:** 2026-11-30 14:15:00 UTC

> **Notice:** the findings in this report are **potential**: they are based on manifests, public advisories and version ranges, and have not been confirmed by exploitation.

## Executive summary

| Severity | Findings |
| --- | ---: |
| Critical | 2 |
| High | 2 |
| Medium | 0 |
| Low | 0 |
| None | 0 |
| Unknown | 1 |
| **Total** | 5 |

- **Actively exploited (KEV):** 1
- **Supported:** 1
- **Candidates:** 3
- **Unsupported:** 1

### Use in the project's code

| Use in the code | Findings |
| --- | ---: |
| Uses the vulnerable function | 1 |
| Uses the package | 0 |
| Comes through another dependency | 1 |
| Could not be determined | 1 |
| No use seen (this does not mean it is safe) | 1 |
| Without this analysis (npm only) | 1 |

For information only: it does not change the priority or confirm that the project is vulnerable or safe.

## Findings

### 1. golang.org/x/net@v0.6.0 — GO-2023-1571

- **Aliases:** CVE-2022-41723, GHSA-vvpx-j8f3-3w6h
- **Summary:** Denial of service via crafted HTTP/2 stream
- **Severity:** High
- **Priority:** 95.0
- **CVSS:** 7.5
- **EPSS:** 43.21 %
- **KEV:** **yes, actively exploited**
- **Status:** candidate
- **Techniques:**
  - CWE: CWE-400 (Uncontrolled Resource Consumption)
  - ATT&CK: T1190 (Exploit Public-Facing Application), T1499 (Endpoint Denial of Service)
- **Evidence:**
  - **[⚠ model opinion]** model — source: triage-model — detail: the vulnerable handler appears reachable
  - version\_range — source: osv — detail: introduced 0, fixed v0.7.0

### 2. lodash@4.17.15 — GHSA-p6mc-m468-83gw

- **Aliases:** CVE-2020-8203
- **Summary:** Prototype pollution in lodash
- **Severity:** High
- **Priority:** 44.9
- **CVSS:** 7.4 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H)
- **EPSS:** 1.23 %
- **KEV:** not listed
- **Status:** supported
- **Use in the code:** Uses the vulnerable function. The code uses a function that the advisory reports as vulnerable.
  - Vulnerable function: zipObjectDeep
  - Locations: src/lib/merge.js:12, src/routes/user.ts:3 and 3 more
- **Techniques:**
  - CWE: CWE-1321 (Prototype Pollution)
  - CAPEC: CAPEC-1 (Accessing Functionality Not Properly Constrained by ACLs)
  - OWASP: A03:2021 (Injection)
- **Evidence:**
  - advisory — source: osv — detail: affected &lt; 4.17.19
  - manifest — source: package-lock.json — detail: lodash 4.17.15
  - present in production — source: verifier — detail: produccion: app -&gt; lodash

### 3. qs@6.5.2 — GHSA-hrpp-h998-j3pp

- **Aliases:** —
- **Summary:** —
- **Severity:** Critical
- **Priority:** —
- **CVSS:** —
- **EPSS:** —
- **KEV:** not listed
- **Status:** candidate
- **Use in the code:** Comes through another dependency. The code uses a dependency that brings this package.
  - Comes through: express
  - Locations: app.js:1
- **Techniques:** —
- **Evidence:**
  - advisory — source: osv — detail: affected &lt; 6.5.3

### 4. left-pad@1.0.0 — EXAMPLE-0001

- **Aliases:** —
- **Summary:** —
- **Severity:** Unknown
- **Priority:** —
- **CVSS:** —
- **EPSS:** —
- **KEV:** not listed
- **Status:** candidate
- **Use in the code:** No use seen (this does not mean it is safe). Only tests import the package or a dependency that brings it.
- **Techniques:** —
- **Evidence:**
  - advisory — source: osv — detail: no CVSS score

## Attack paths

### Path 1 — Priority: 95.0

- **States:** state:none → state:impact
  1. state:none → state:impact — technique: T1499 — finding: golang.org/x/net@v0.6.0 — GO-2023-1571

### Path 2 — Priority: 44.9

- **States:** state:none → state:foothold → state:data
  1. state:none → state:foothold — technique: T1190 — finding: lodash@4.17.15 — GHSA-p6mc-m468-83gw
  2. state:foothold → state:data — technique: — — finding: unknown-finding

## ATT&CK coverage

| Tactic | Name | Reviewed | Findings |
| --- | --- | --- | ---: |
| TA0043 | Reconnaissance | no | 0 |
| TA0042 | Resource Development | no | 0 |
| TA0001 | Initial Access | yes | 2 |
| TA0002 | Execution | yes | 0 |
| TA0003 | Persistence | no | 0 |
| TA0004 | Privilege Escalation | yes | 0 |
| TA0005 | Defense Evasion | no | 0 |
| TA0006 | Credential Access | yes | 0 |
| TA0007 | Discovery | no | 0 |
| TA0008 | Lateral Movement | no | 0 |
| TA0009 | Collection | no | 0 |
| TA0011 | Command and Control | no | 0 |
| TA0010 | Exfiltration | no | 0 |
| TA0040 | Impact | yes | 1 |

## Not assessed

| Component | Agent | Reason |
| --- | --- | --- |
| pkg:npm/express | osv | unresolvable version range ^4 |
| pkg:pypi/requests | osv | ecosystem not mirrored |

## Discarded by the verifier

The verifier found no support for these findings; they do not count as active risk.

### 1. minimist@1.2.5 — GHSA-xvch-5gv4-984h

- **Aliases:** —
- **Summary:** —
- **Severity:** Critical
- **Priority:** 60.2
- **CVSS:** 9.8
- **EPSS:** —
- **KEV:** not listed
- **Status:** unsupported
- **Use in the code:** Could not be determined. The code loads modules whose name cannot be known without running it.
- **Techniques:** —
- **Evidence:**
  - advisory — source: osv — detail: affected &lt; 1.2.6
