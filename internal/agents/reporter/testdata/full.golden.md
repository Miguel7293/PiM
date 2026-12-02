# Informe de vulnerabilidades

- **Objetivo:** github.com/example/app
- **Alcance autorizado:** repositorio github.com/example/app (solo análisis estático)
- **Fecha:** 2026-11-30 14:15:00 UTC

> **Aviso:** los hallazgos de este informe son **potenciales**: se basan en manifiestos, avisos públicos y rangos de versiones, y no han sido confirmados mediante explotación.

## Resumen

| Severidad | Hallazgos |
| --- | ---: |
| Crítica | 1 |
| Alta | 1 |
| Media | 1 |
| Baja | 0 |
| Ninguna | 0 |
| Desconocida | 1 |
| **Total** | 4 |

## Hallazgos

### 1. golang.org/x/net@v0.6.0 — GO-2023-1571

- **Alias:** CVE-2022-41723, GHSA-vvpx-j8f3-3w6h
- **Resumen:** Denial of service via crafted HTTP/2 stream
- **Severidad:** Crítica
- **Estado:** candidato
- **Evidencias:**
  - **[⚠ opinión del modelo]** model — fuente: triage-model — detalle: the vulnerable handler appears reachable
  - version_range — fuente: osv — detalle: introduced 0, fixed v0.7.0

### 2. lodash@4.17.15 — GHSA-p6mc-m468-83gw

- **Alias:** CVE-2020-8203
- **Resumen:** Prototype pollution in lodash
- **Severidad:** Alta
- **Estado:** respaldado
- **Evidencias:**
  - advisory — fuente: osv — detalle: affected < 4.17.19
  - manifest — fuente: package-lock.json — detalle: lodash 4.17.15

### 3. minimist@1.2.5 — GHSA-xvch-5gv4-984h

- **Alias:** —
- **Resumen:** —
- **Severidad:** Media
- **Estado:** no respaldado
- **Evidencias:**
  - advisory — fuente: osv — detalle: affected < 1.2.6

### 4. left-pad@1.0.0 — EXAMPLE-0001

- **Alias:** —
- **Resumen:** —
- **Severidad:** Desconocida
- **Estado:** candidato
- **Evidencias:**
  - advisory — fuente: osv — detalle: no CVSS score

## No evaluado

| Componente | Agente | Motivo |
| --- | --- | --- |
| pkg:npm/express | osv | unresolvable version range ^4 |
| pkg:pypi/requests | osv | ecosystem not mirrored |
