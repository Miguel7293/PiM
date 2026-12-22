# Informe de vulnerabilidades

- **Objetivo:** github.com/example/app
- **Alcance autorizado:** repositorio github.com/example/app \(solo análisis estático\)
- **Fecha:** 2026-11-30 14:15:00 UTC

> **Aviso:** los hallazgos de este informe son **potenciales**: se basan en manifiestos, avisos públicos y rangos de versiones, y no han sido confirmados mediante explotación.

## Resumen ejecutivo

| Severidad | Hallazgos |
| --- | ---: |
| Crítica | 2 |
| Alta | 2 |
| Media | 0 |
| Baja | 0 |
| Ninguna | 0 |
| Desconocida | 1 |
| **Total** | 5 |

- **Explotados activamente (KEV):** 1
- **Respaldados:** 1
- **Candidatos:** 3
- **No respaldados:** 1

### Uso en el código del proyecto

| Uso en el código | Hallazgos |
| --- | ---: |
| Usa la función vulnerable | 1 |
| Usa el paquete | 0 |
| Llega por otra dependencia | 1 |
| No se pudo saber | 1 |
| No se vio uso (no significa que sea seguro) | 1 |
| Sin este análisis (solo se hace para npm) | 1 |

Dato informativo: no cambia la prioridad ni confirma que el proyecto sea vulnerable o seguro.

## Hallazgos

### 1. golang.org/x/net@v0.6.0 — GO-2023-1571

- **Alias:** CVE-2022-41723, GHSA-vvpx-j8f3-3w6h
- **Resumen:** Denial of service via crafted HTTP/2 stream
- **Severidad:** Alta
- **Prioridad:** 95.0
- **CVSS:** 7.5
- **EPSS:** 43.21 %
- **KEV:** **sí, explotada activamente**
- **Estado:** candidato
- **Técnicas:**
  - CWE: CWE-400 (Uncontrolled Resource Consumption)
  - ATT&CK: T1190 (Exploit Public-Facing Application), T1499 (Endpoint Denial of Service)
- **Evidencias:**
  - **[⚠ opinión del modelo]** model — fuente: triage-model — detalle: the vulnerable handler appears reachable
  - version\_range — fuente: osv — detalle: introduced 0, fixed v0.7.0

### 2. lodash@4.17.15 — GHSA-p6mc-m468-83gw

- **Alias:** CVE-2020-8203
- **Resumen:** Prototype pollution in lodash
- **Severidad:** Alta
- **Prioridad:** 44.9
- **CVSS:** 7.4 (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H)
- **EPSS:** 1.23 %
- **KEV:** no consta
- **Estado:** respaldado
- **Uso en el código:** Usa la función vulnerable. El código usa una función que el aviso señala como vulnerable.
  - Función vulnerable: zipObjectDeep
  - Ubicaciones: src/lib/merge.js:12, src/routes/user.ts:3 y 3 más
- **Técnicas:**
  - CWE: CWE-1321 (Prototype Pollution)
  - CAPEC: CAPEC-1 (Accessing Functionality Not Properly Constrained by ACLs)
  - OWASP: A03:2021 (Injection)
- **Evidencias:**
  - advisory — fuente: osv — detalle: affected &lt; 4.17.19
  - manifest — fuente: package-lock.json — detalle: lodash 4.17.15
  - presente en producción — fuente: verifier — detalle: produccion: app -&gt; lodash

### 3. qs@6.5.2 — GHSA-hrpp-h998-j3pp

- **Alias:** —
- **Resumen:** —
- **Severidad:** Crítica
- **Prioridad:** —
- **CVSS:** —
- **EPSS:** —
- **KEV:** no consta
- **Estado:** candidato
- **Uso en el código:** Llega por otra dependencia. El código usa una dependencia que trae este paquete.
  - Llega por: express
  - Ubicaciones: app.js:1
- **Técnicas:** —
- **Evidencias:**
  - advisory — fuente: osv — detalle: affected &lt; 6.5.3

### 4. left-pad@1.0.0 — EXAMPLE-0001

- **Alias:** —
- **Resumen:** —
- **Severidad:** Desconocida
- **Prioridad:** —
- **CVSS:** —
- **EPSS:** —
- **KEV:** no consta
- **Estado:** candidato
- **Uso en el código:** No se vio uso (no significa que sea seguro). Solo las pruebas importan el paquete o una dependencia que lo trae.
- **Técnicas:** —
- **Evidencias:**
  - advisory — fuente: osv — detalle: no CVSS score

## Rutas de ataque

### Ruta 1 — Prioridad: 95.0

- **Estados:** state:none → state:impact
  1. state:none → state:impact — técnica: T1499 — hallazgo: golang.org/x/net@v0.6.0 — GO-2023-1571

### Ruta 2 — Prioridad: 44.9

- **Estados:** state:none → state:foothold → state:data
  1. state:none → state:foothold — técnica: T1190 — hallazgo: lodash@4.17.15 — GHSA-p6mc-m468-83gw
  2. state:foothold → state:data — técnica: — — hallazgo: unknown-finding

## Cobertura ATT&CK

| Táctica | Nombre | Revisada | Hallazgos |
| --- | --- | --- | ---: |
| TA0043 | Reconnaissance | no | 0 |
| TA0042 | Resource Development | no | 0 |
| TA0001 | Initial Access | sí | 2 |
| TA0002 | Execution | sí | 0 |
| TA0003 | Persistence | no | 0 |
| TA0004 | Privilege Escalation | sí | 0 |
| TA0005 | Defense Evasion | no | 0 |
| TA0006 | Credential Access | sí | 0 |
| TA0007 | Discovery | no | 0 |
| TA0008 | Lateral Movement | no | 0 |
| TA0009 | Collection | no | 0 |
| TA0011 | Command and Control | no | 0 |
| TA0010 | Exfiltration | no | 0 |
| TA0040 | Impact | sí | 1 |

## No evaluado

| Componente | Agente | Motivo |
| --- | --- | --- |
| pkg:npm/express | osv | unresolvable version range ^4 |
| pkg:pypi/requests | osv | ecosystem not mirrored |

## Descartados por el verificador

El verificador no encontró respaldo para estos hallazgos; no cuentan como riesgo activo.

### 1. minimist@1.2.5 — GHSA-xvch-5gv4-984h

- **Alias:** —
- **Resumen:** —
- **Severidad:** Crítica
- **Prioridad:** 60.2
- **CVSS:** 9.8
- **EPSS:** —
- **KEV:** no consta
- **Estado:** no respaldado
- **Uso en el código:** No se pudo saber. El código carga módulos cuyo nombre no se puede saber sin ejecutarlo.
- **Técnicas:** —
- **Evidencias:**
  - advisory — fuente: osv — detalle: affected &lt; 1.2.6
