# How it works · Cómo funciona

[English](#english) · [Español](#español)

---

## English

### Agent pipeline

A scan is a fixed sequence of agents that share one scan object (structure
graph, findings set, attack graph). In v1 the planner/orchestrator is
deterministic code, not a model: it runs the agents in this order and reports
each one's progress as events (`[agent] started/finished`), which the CLI
prints to stderr and the web UI shows live.

```mermaid
flowchart LR
    R["recon"] --> O["osint"] --> P["prioritize"] --> A["attackgraph"] --> V{"verifier"}
    V -- "verdicts changed" --> A
    V --> PC["paths + coverage"] --> REP["reporter"]
```

| Agent | What it does |
|---|---|
| **recon** | Reads manifests statically (nothing is executed or downloaded) and builds the structure graph |
| **osint** | Looks up every dependency with an exact version in the local OSV mirror and creates one **candidate** finding per advisory |
| **prioritize** | Adds CVSS (NVD), EPSS and CISA KEV from the local mirrors, CWE and OWASP Top 10 mapping, and computes the priority |
| **attackgraph** | Turns findings into attack steps via CWE → CAPEC → ATT&CK and builds the attack graph |
| **verifier** | Decides with deterministic rules whether each finding is supported; optionally asks a model for a second opinion ([ai-models.md](ai-models.md)) |
| **reporter** | Writes the report in Markdown, JSON or HTML, in Spanish or English |

The attack graph is built before verification, when every finding is still a
candidate. If the verifier changes any status, the attack graph is rebuilt
from the verified statuses (at most two rounds).

### Supported ecosystems in v1.1

| Ecosystem | Files read | Versions |
|---|---|---|
| **Go** | `go.mod` (`require`, `replace`, `go` and `toolchain` directives) and the packages under the module root (`vendor/` and `testdata/` are ignored) | Module versions from `go.mod`; the Go standard library as a dependency whose version comes from `toolchain`, or from the `go` directive when there is no `toolchain` |
| **npm** | `package.json` and, next to it, the first of `package-lock.json` (**v1, v2 or v3**), `pnpm-lock.yaml` (v6, v9) or `yarn.lock` (classic and Berry) | Exact installed versions and transitive dependencies from the lockfile; `dependencies` vs. `devDependencies` scope (for pnpm and yarn a package is dev when no production dependency reaches it) |
| **PyPI** | One of `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` (that order of preference), plus `pyproject.toml` for the name and console scripts | Every package of the lockfile; in `requirements.txt` only `name==version` |
| **Maven** | `gradle.lockfile` (with the Gradle settings and build scripts) or else `pom.xml` | Every entry of the lockfile (test-only ones get `test` scope); in `pom.xml`, literal versions and those resolved from its own `<properties>` and `<dependencyManagement>` |
| **crates.io** | `Cargo.toml` and `Cargo.lock` | Exact versions of crates.io packages from `Cargo.lock` |
| **Packagist** | `composer.json` and `composer.lock` | Exact versions from `composer.lock` (`require` vs. `require-dev` scope) |

**Limitations**

- Recognized manifests are only looked up in the top folder of the target;
  monorepo subfolders must be scanned one by one.
- Anything whose exact version is unknown is not looked up and is recorded as
  a coverage gap ("version is a range, not an exact version", or the reason
  given by the parser), never as a clean result. That covers npm without a
  lockfile, `requirements.txt` lines without `==`, URL and editable
  requirements, `pom.xml` versions from a remote `<parent>`, an imported BOM
  or an outside property, Maven version ranges, and `composer.json` without
  `composer.lock`. Commit and scan the lockfile.
- Without `Cargo.lock` no Rust dependency is read; git, path and other
  registry crates are gaps.
- Nothing is resolved over the network: `-r`/`-c` includes and remote parents
  are never fetched.
- `build.gradle` alone is not recognized: generate a `gradle.lockfile`
  (`gradle dependencies --write-locks`).
- Go: a version taken from the `go` directive is only the **minimum** Go
  version, not necessarily the one used to build; such standard library
  findings are kept as **candidates**. Add a `toolchain` line for an exact
  analysis.
- Only dependencies are analyzed (software composition analysis). There is no
  analysis of your own source code, no network scanning and no black-box mode
  in v1.1.
- Entry points are inferred from Go `main` packages, npm `main`, `bin` and
  `node <file>` scripts, Python console scripts and well-known root files,
  Cargo `[[bin]]` targets and `src/main.rs`.

### The two graphs

**Structure graph** (recon). Nodes: the component (your project), its
dependencies and its entry points. Edges: `depends_on` (with npm `prod`/`dev`
scope) and the entry points the component exposes.

**Attack graph** (attackgraph). Nodes are the states an attacker could gain:

| State | Meaning |
|---|---|
| `state:none` | Internet, no access (start) |
| `state:foothold` | Initial access to the application |
| `state:privileged` | Credentials or elevated privileges |
| `state:code-exec` | Code execution on the server |
| `state:data` | Access to data (goal) |
| `state:impact` | Impact on availability or integrity (goal) |

Each finding's CWEs are mapped to CAPEC attack patterns and from there to
ATT&CK techniques (embedded MITRE dataset). The tactic of each technique
decides the step:

| Tactic | Step |
|---|---|
| Initial Access (TA0001) | none → foothold |
| Credential Access (TA0006), Privilege Escalation (TA0004), Stealth (TA0005), Defense Impairment (TA0112) | foothold → privileged |
| Execution (TA0002) | foothold or privileged → code-exec |
| Collection (TA0009), Exfiltration (TA0010) | code-exec → data |
| Impact (TA0040) | code-exec → impact |

In addition, a **supported** finding on a production dependency reachable
from a component that exposes an entry point adds a none → foothold step with
**T1190 (Exploit Public-Facing Application)**, basis "exposed dependency":
library CWEs almost never map to Initial Access on their own.

Findings that are unsupported or only in development dependencies add no
steps. A finding without CWE is recorded as a gap ("no CWE to map").

**Attack paths** go from `state:none` to a goal state, up to 6 steps, and the
top 20 are kept. A path's priority is the highest priority among the findings
that enable its steps; paths are ranked by priority, then by length.

### Verifier

The status of a finding comes **only from deterministic rules**, applied in
order:

1. It needs an advisory **and** a version range from a structured source (not
   from a model). Otherwise: **unsupported** ("no structured source").
2. Its node must be reachable through `depends_on` edges from a component
   **without** going through a development-only edge. If it is reachable only
   through dev edges: **unsupported** ("dev dependency only; does not reach
   production"); if not at all: **unsupported**.
3. Otherwise: **supported**, with the shortest chain recorded as reachability
   evidence (e.g. `produccion: component:… -> dependency:…`).
4. A supported finding whose version came from the Go `go` directive is
   downgraded to **candidate** (see limitations).

A configured model adds an opinion as evidence and never changes the status.

### Prioritization

```
priority = 100 × (0.6 × CVSS / 10 + 0.4 × EPSS)
```

- `CVSS`: base score from the NVD mirror (CVSS v3, or v4 when v3 is absent).
  Missing CVSS counts as **5.0** (CVSS/10 = 0.5).
- `EPSS`: exploitation probability (0–1) from the EPSS mirror; missing counts
  as 0.
- **CISA KEV**: a vulnerability known to be exploited raises the priority to
  **at least 95**.
- Rounded to one decimal. Severity uses FIRST's CVSS v3 thresholds; without
  CVSS it is `unknown`.

The NVD CWEs of each finding are also mapped to the OWASP Top 10 category.

### Coverage

The report lists every ATT&CK tactic of the embedded dataset with:

- **Reviewed**: whether PiM can review it. In v1 these are the nine tactics
  that have a transition in the attack graph (TA0001, TA0006, TA0004, TA0005,
  TA0112, TA0002, TA0009, TA0010, TA0040).
- **Findings**: how many findings that are not unsupported map to it.

Alongside, the **gaps** say what could not be checked and why: "unsupported
ecosystem", "version is a range, not an exact version", "ecosystem not
mirrored" (run `pim mirror update`), "no CWE to map". A report without
findings is not a clean bill of health if it has gaps.

### What "potential" means

Every finding in PiM is a **potential** vulnerability: a dependency at a
version that a public advisory lists as affected, in a place the structure
graph says reaches production. It has **not** been confirmed by exploitation,
and PiM does not know whether your code actually calls the vulnerable
function. The statuses mean:

| Status | Meaning |
|---|---|
| `supported` | Structured advisory + version range, reachable in production |
| `candidate` | Matched, but the evidence is weaker (e.g. Go version from the `go` directive) |
| `unsupported` | Kept for transparency, but without enough backing (dev only, unreachable, no structured source) |

Attack paths are hypotheses built from that evidence; nothing is executed.
Confirming them is the job of PoM, which is not implemented in v1.

### Reference result: OWASP Juice Shop

The end-to-end test scans the `package.json` and `package-lock.json` of OWASP
Juice Shop v20.5.0 against an offline snapshot of the mirror. From
[`testdata/e2e/juice-shop/metrics.golden.json`](../testdata/e2e/juice-shop/metrics.golden.json):

- 150 findings: 105 supported, 45 unsupported.
- By severity: 12 critical, 71 high, 54 medium, 7 low, 6 unknown.
- Recall 1.0 on the reference set (4 of 4: the intentional XSS in
  `sanitize-html` 1.4.2, and known advisories of `lodash` 2.4.2 and
  `jsonwebtoken` 0.1.0 and 0.4.0). The reference set is deliberately small;
  the other 146 findings are not proven true or false positives.
- 1 coverage gap ("no CWE to map": `jws`), 20 attack paths and 10
  ATT&CK tactics with findings.

See [`testdata/e2e/juice-shop/SOURCE.md`](../testdata/e2e/juice-shop/SOURCE.md)
for the source of the fixture and how to regenerate it.

---

## Español

### Pipeline de agentes

Un escaneo es una secuencia fija de agentes que comparten un mismo objeto de
escaneo (grafo de estructura, conjunto de hallazgos, grafo de ataque). En la
v1 el planificador/orquestador es código determinista, no un modelo: ejecuta
los agentes en este orden e informa del progreso de cada uno como eventos
(`[agente] started/finished`), que la CLI imprime en stderr y la interfaz web
muestra en vivo.

```mermaid
flowchart LR
    R["recon"] --> O["osint"] --> P["prioritize"] --> A["attackgraph"] --> V{"verifier"}
    V -- "cambian veredictos" --> A
    V --> PC["rutas + cobertura"] --> REP["reporter"]
```

| Agente | Qué hace |
|---|---|
| **recon** | Lee los manifiestos de forma estática (nada se ejecuta ni se descarga) y construye el grafo de estructura |
| **osint** | Busca cada dependencia con versión exacta en el espejo local de OSV y crea un hallazgo **candidato** por aviso |
| **prioritize** | Añade CVSS (NVD), EPSS y CISA KEV desde los espejos locales, el mapeo a CWE y OWASP Top 10, y calcula la prioridad |
| **attackgraph** | Convierte los hallazgos en pasos de ataque vía CWE → CAPEC → ATT&CK y construye el grafo de ataque |
| **verifier** | Decide con reglas deterministas si cada hallazgo tiene sustento; opcionalmente pide una segunda opinión a un modelo ([ai-models.md](ai-models.md)) |
| **reporter** | Escribe el informe en Markdown, JSON o HTML, en español o inglés |

El grafo de ataque se construye antes de verificar, cuando todos los
hallazgos son aún candidatos. Si el verificador cambia algún estado, el grafo
de ataque se reconstruye con los estados verificados (como máximo dos
rondas).

### Ecosistemas soportados en la v1.1

| Ecosistema | Archivos que lee | Versiones |
|---|---|---|
| **Go** | `go.mod` (directivas `require`, `replace`, `go` y `toolchain`) y los paquetes bajo la raíz del módulo (se ignoran `vendor/` y `testdata/`) | Versiones de módulos de `go.mod`; la biblioteca estándar de Go como dependencia con la versión de `toolchain`, o de la directiva `go` si no hay `toolchain` |
| **npm** | `package.json` y, a su lado, el primero de `package-lock.json` (**v1, v2 o v3**), `pnpm-lock.yaml` (v6, v9) o `yarn.lock` (clásico y Berry) | Versiones exactas instaladas y dependencias transitivas del lockfile; ámbito `dependencies` frente a `devDependencies` (en pnpm y yarn un paquete es de desarrollo si ninguna dependencia de producción llega a él) |
| **PyPI** | Uno de `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` (en ese orden de preferencia), más `pyproject.toml` para el nombre y los scripts de consola | Todos los paquetes del lockfile; en `requirements.txt` solo `nombre==versión` |
| **Maven** | `gradle.lockfile` (con los scripts de settings y build de Gradle) o, si no, `pom.xml` | Todas las entradas del lockfile (las solo de test reciben ámbito `test`); en `pom.xml`, las versiones literales y las resueltas con sus propias `<properties>` y `<dependencyManagement>` |
| **crates.io** | `Cargo.toml` y `Cargo.lock` | Versiones exactas de los paquetes de crates.io de `Cargo.lock` |
| **Packagist** | `composer.json` y `composer.lock` | Versiones exactas de `composer.lock` (ámbito `require` frente a `require-dev`) |

**Limitaciones**

- Los manifiestos se buscan solo en la carpeta superior del objetivo; las
  subcarpetas de un monorepo se escanean una a una.
- Lo que no tiene versión exacta conocida no se busca y queda como hueco de
  cobertura ("version is a range, not an exact version", o el motivo que da
  el parser), nunca como resultado limpio. Eso incluye npm sin lockfile, las
  líneas de `requirements.txt` sin `==`, los requisitos por URL o editables,
  las versiones de `pom.xml` que vienen de un `<parent>` remoto, un BOM
  importado o una propiedad externa, los rangos de versión de Maven y
  `composer.json` sin `composer.lock`. Versiona y escanea el lockfile.
- Sin `Cargo.lock` no se lee ninguna dependencia de Rust; los crates de git,
  de ruta local o de otro registro son huecos.
- Nada se resuelve por red: las inclusiones `-r`/`-c` y los parents remotos
  nunca se descargan.
- `build.gradle` solo no se reconoce: genera un `gradle.lockfile`
  (`gradle dependencies --write-locks`).
- Go: una versión tomada de la directiva `go` es solo la versión **mínima**
  de Go, no necesariamente la usada para compilar; esos hallazgos de la
  biblioteca estándar se quedan como **candidatos**. Añade una línea
  `toolchain` para un análisis exacto.
- Solo se analizan dependencias (análisis de composición de software). En la
  v1.1 no hay análisis de tu propio código, ni escaneo de red, ni modo de caja
  negra.
- Los puntos de entrada se infieren de los paquetes `main` de Go; de `main`,
  `bin` y los scripts `node <archivo>` de npm; de los scripts de consola y
  archivos raíz conocidos de Python; y de los `[[bin]]` y `src/main.rs` de
  Cargo.

### Los dos grafos

**Grafo de estructura** (recon). Nodos: el componente (tu proyecto), sus
dependencias y sus puntos de entrada. Aristas: `depends_on` (con el ámbito
`prod`/`dev` de npm) y los puntos de entrada que expone el componente.

**Grafo de ataque** (attackgraph). Los nodos son los estados que podría
ganar un atacante:

| Estado | Significado |
|---|---|
| `state:none` | Internet, sin acceso (inicio) |
| `state:foothold` | Acceso inicial a la aplicación |
| `state:privileged` | Credenciales o privilegios elevados |
| `state:code-exec` | Ejecución de código en el servidor |
| `state:data` | Acceso a datos (meta) |
| `state:impact` | Impacto en disponibilidad o integridad (meta) |

Los CWE de cada hallazgo se mapean a patrones de ataque CAPEC y de ahí a
técnicas de ATT&CK (conjunto de datos de MITRE incrustado). La táctica de
cada técnica decide el paso:

| Táctica | Paso |
|---|---|
| Initial Access (TA0001) | none → foothold |
| Credential Access (TA0006), Privilege Escalation (TA0004), Stealth (TA0005), Defense Impairment (TA0112) | foothold → privileged |
| Execution (TA0002) | foothold o privileged → code-exec |
| Collection (TA0009), Exfiltration (TA0010) | code-exec → data |
| Impact (TA0040) | code-exec → impact |

Además, un hallazgo **con sustento** en una dependencia de producción
alcanzable desde un componente que expone un punto de entrada añade un paso
none → foothold con **T1190 (Exploit Public-Facing Application)**, base
"exposed dependency": los CWE de bibliotecas casi nunca mapean por sí solos a
Initial Access.

Los hallazgos sin sustento o solo en dependencias de desarrollo no añaden
pasos. Un hallazgo sin CWE queda como hueco ("no CWE to map").

Las **rutas de ataque** van de `state:none` a un estado meta, con hasta 6
pasos, y se conservan las 20 mejores. La prioridad de una ruta es la mayor
prioridad entre los hallazgos que habilitan sus pasos; se ordenan por
prioridad y luego por longitud.

### Verificador

El estado de un hallazgo sale **solo de reglas deterministas**, aplicadas en
orden:

1. Necesita un aviso **y** un rango de versiones de una fuente estructurada
   (no de un modelo). Si no: **sin sustento** (`unsupported`).
2. Su nodo debe ser alcanzable por aristas `depends_on` desde un componente
   **sin** pasar por una arista solo de desarrollo. Si solo es alcanzable por
   aristas de desarrollo: **sin sustento** ("solo dependencia de desarrollo;
   no llega a produccion"); si no es alcanzable: **sin sustento**.
3. Si no: **con sustento** (`supported`), con la cadena más corta como
   evidencia de alcanzabilidad (p. ej. `produccion: component:… ->
   dependency:…`).
4. Un hallazgo con sustento cuya versión vino de la directiva `go` de Go baja
   a **candidato** (ver limitaciones).

Un modelo configurado añade una opinión como evidencia y nunca cambia el
estado.

### Priorización

```
prioridad = 100 × (0,6 × CVSS / 10 + 0,4 × EPSS)
```

- `CVSS`: puntuación base del espejo de NVD (CVSS v3, o v4 si falta la v3).
  Sin CVSS cuenta como **5,0** (CVSS/10 = 0,5).
- `EPSS`: probabilidad de explotación (0–1) del espejo de EPSS; si falta
  cuenta como 0.
- **CISA KEV**: una vulnerabilidad explotada activamente sube la prioridad a
  **al menos 95**.
- Se redondea a un decimal. La severidad usa los umbrales de CVSS v3 de
  FIRST; sin CVSS es `unknown`.

Los CWE de NVD de cada hallazgo también se mapean a su categoría del OWASP
Top 10.

### Cobertura

El informe lista cada táctica de ATT&CK del conjunto de datos incrustado con:

- **Revisada**: si PiM puede revisarla. En la v1 son las nueve tácticas con
  transición en el grafo de ataque (TA0001, TA0006, TA0004, TA0005, TA0112,
  TA0002, TA0009, TA0010, TA0040).
- **Hallazgos**: cuántos hallazgos que no son `unsupported` mapean a ella.

Junto a ella, los **huecos** dicen qué no se pudo revisar y por qué:
"unsupported ecosystem", "version is a range, not an exact version",
"ecosystem not mirrored" (ejecuta `pim mirror update`), "no CWE to map". Un
informe sin hallazgos no es un certificado de salud si tiene huecos.

### Qué significa "potencial"

Todo hallazgo de PiM es una vulnerabilidad **potencial**: una dependencia en
una versión que un aviso público lista como afectada, en un lugar que según
el grafo de estructura llega a producción. **No** ha sido confirmada mediante
explotación, y PiM no sabe si tu código llama realmente a la función
vulnerable. Los estados significan:

| Estado | Significado |
|---|---|
| `supported` (con sustento) | Aviso estructurado + rango de versiones, alcanzable en producción |
| `candidate` (candidato) | Coincide, pero la evidencia es más débil (p. ej. versión de Go de la directiva `go`) |
| `unsupported` (sin sustento) | Se conserva por transparencia, pero sin respaldo suficiente (solo desarrollo, inalcanzable, sin fuente estructurada) |

Las rutas de ataque son hipótesis construidas con esa evidencia; no se
ejecuta nada. Confirmarlas es tarea de PoM, que no está implementado en la
v1.

### Resultado de referencia: OWASP Juice Shop

La prueba de extremo a extremo escanea el `package.json` y el
`package-lock.json` de OWASP Juice Shop v20.5.0 contra una instantánea
offline del espejo. Según
[`testdata/e2e/juice-shop/metrics.golden.json`](../testdata/e2e/juice-shop/metrics.golden.json):

- 150 hallazgos: 105 con sustento, 45 sin sustento.
- Por severidad: 12 críticos, 71 altos, 54 medios, 7 bajos, 6 desconocidos.
- Recall 1,0 sobre el conjunto de referencia (4 de 4: el XSS intencional en
  `sanitize-html` 1.4.2 y avisos conocidos de `lodash` 2.4.2 y de
  `jsonwebtoken` 0.1.0 y 0.4.0). El conjunto de referencia es deliberadamente
  pequeño; los otros 146 hallazgos no están probados como verdaderos ni
  falsos positivos.
- 1 hueco de cobertura ("no CWE to map": `jws`), 20 rutas de
  ataque y 10 tácticas de ATT&CK con hallazgos.

Consulta [`testdata/e2e/juice-shop/SOURCE.md`](../testdata/e2e/juice-shop/SOURCE.md)
para el origen del fixture y cómo regenerarlo.
