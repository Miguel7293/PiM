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
    R["recon"] --> O["osint"] --> U["reach"] --> P["prioritize"] --> A["attackgraph"] --> V{"verifier"}
    V -- "verdicts changed" --> A
    V --> PC["paths + coverage"] --> REP["reporter"]
```

| Agent | What it does |
|---|---|
| **recon** | Reads manifests statically (nothing is executed or downloaded) and builds the structure graph |
| **osint** | Looks up every dependency with an exact version in the local OSV mirror and creates one **candidate** finding per advisory |
| **reach** | For npm findings, reads the project's code to say whether it uses the vulnerable package or function ([below](#use-in-the-projects-code-npm)). It can be turned off |
| **prioritize** | Adds CVSS (NVD), EPSS and CISA KEV from the local mirrors, CWE and OWASP Top 10 mapping, and computes the priority |
| **attackgraph** | Turns findings into attack steps via CWE → CAPEC → ATT&CK and builds the attack graph |
| **verifier** | Decides with deterministic rules whether each finding is supported; optionally asks a model for a second opinion ([ai-models.md](ai-models.md)) |
| **reporter** | Writes the report in Markdown, JSON or HTML, in Spanish or English |

The attack graph is built before verification, when every finding is still a
candidate. If the verifier changes any status, the attack graph is rebuilt
from the verified statuses (at most two rounds).

### Supported ecosystems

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
- Only vulnerabilities in dependencies are looked for (software composition
  analysis). The project's code is read only to say how it uses vulnerable npm
  packages: PiM does not look for flaws in it. There is no network scanning and
  no black-box mode.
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

In addition, a **supported** finding on a production dependency of a
component that exposes an entry point adds a none → foothold step with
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
2. The package must be present in production: a chain of `depends_on` edges
   must lead to it from a component **without** a development-only edge. If
   every chain has one: **unsupported** ("dev dependency only; does not reach
   production"); if there is no chain: **unsupported**.
3. Otherwise: **supported**, with the shortest chain recorded as evidence
   (e.g. `produccion: component:… -> dependency:…`). Its kind in the JSON is
   `reachability`, but it only says that the package is installed in
   production, not that the code uses it.
4. A supported finding whose version came from the Go `go` directive is
   downgraded to **candidate** (see limitations).

A configured model adds an opinion as evidence and never changes the status.

### Use in the project's code (npm)

For each npm finding, the **reach** agent reads the project's JavaScript and
TypeScript and says how the project uses the vulnerable package. The code is
parsed, never run. What is read, what is kept and the limits are in
[security.md](security.md#source-code-analysis).

| State | Meaning |
|---|---|
| `function_used` | The code uses a function that the advisory reports as vulnerable. Gives the function and the lines |
| `package_used` | The code imports the package, but no use of a vulnerable function is shown. Gives the lines of the imports |
| `via_dependency` | The code imports a direct dependency that brings the package. Gives that dependency and the lines of its imports |
| `not_found` | All the code was read and no use was seen. **It does not mean that the project is safe** |
| `unknown` | It could not be determined. Always gives the reason |

A short code gives the reason when there is one:

- **`package_used`**: no code if PiM has no record of the vulnerable functions
  of the advisory; `function_not_seen` if it has one and no use of them was
  seen; `function_not_traceable` if the package is used in a way that cannot be
  followed.
- **`not_found`**: `tests_only`, `types_only` or `tests_and_types_only` if the
  only uses are in tests or import types.
- **`unknown`**, by cause:
  - The code was not read: `source_disabled`, `target_unreadable`,
    `no_source_code`.
  - The package is named but not imported: `name_mentioned`,
    `dependency_mentioned`.
  - Something may load it without naming it: `implicit_use`,
    `dynamic_loading`, `script_command`.
  - It is not clear which package is loaded: `version_unresolved`,
    `builtin_name`, `undeclared_import`, `dependencies_unknown`.
  - Part of the project was not read: `scan_incomplete`, `code_unreadable`,
    `code_unsupported`, `output_folder`, `local_package`,
    `manifest_unreadable`.

The vulnerable functions come from a catalog reviewed by hand, included in the
binary. It covers **23 advisories of 9 packages**: `compression`,
`express-jwt`, `file-type`, `js-yaml`, `jsonwebtoken`, `lodash`, `morgan`,
`multer` and `sanitize-html`. Every other advisory can reach `package_used` at
most. The rules for its entries are in
[`internal/vulnfuncs/README.md`](../internal/vulnfuncs/README.md).

The result is informative: it changes neither the status nor the priority of a
finding, nor the attack paths. `function_used` does not confirm the
vulnerability either: PiM does not check whether the options or data that the
advisory requires are present.

**Known limits.** `not_found` can be wrong in these cases, besides those in
[security.md](security.md#source-code-analysis):

- A script without an extension and without a `#!` line is not read, even if it
  names the package.
- `const g = globalThis; g.require(name)`, `define(function (require) { … })`
  and `jest.mock(name)` are not recognized as ways to load a package. If the
  name is written in full, the result is `unknown` (`name_mentioned`). If it is
  built from parts, the result can be `not_found`.
- A name built from parts and passed to another function or command, as in
  `load(["lo", "dash"].join(""))`, is not seen. With a direct
  `require("lo" + "dash")` the result is `unknown` (`dynamic_loading`).

With Yarn, npm 6 (`package-lock.json` v1) or no lockfile, `not_found` almost
never appears: as soon as the code imports another package, the result is
`unknown` (`dependencies_unknown`).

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
version that a public advisory lists as affected, which the structure graph
says is present in production. It has **not** been confirmed by exploitation.
For npm, PiM also says [how your code uses the package](#use-in-the-projects-code-npm);
for the other ecosystems it does not know. The statuses mean:

| Status | Meaning |
|---|---|
| `supported` | Structured advisory + version range, present in production |
| `candidate` | Matched, but the evidence is weaker (e.g. Go version from the `go` directive) |
| `unsupported` | Kept for transparency, but without enough backing (dev only, no component depends on it, no structured source) |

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

#### Use in the code, measured

The end-to-end fixture has no source code, so there the use is always
`unknown`. This measurement scans the complete source of the same version
(commit `ab1f993`) with the same mirror snapshot:

| State | Findings |
|---|---:|
| `function_used` | 22 |
| `package_used` | 5 |
| `via_dependency` | 62 |
| `not_found` | 0 |
| `unknown` | 61 |

There is no `not_found` because the names of the remaining packages, or of
dependencies that bring them, appear in the code, scripts or configuration
(41 `name_mentioned`, 20 `dependency_mentioned`).

The 28 findings on direct dependencies (declared in `package.json`) were checked
by hand against the code. "Missed" are uses of the vulnerable function that PiM
does not list:

| Package | Findings | State and function | Lines given per finding | False | Missed |
|---|---:|---|---|---:|---:|
| `sanitize-html` 1.4.2 | 10 | `function_used`: default export | 2 | 0 | 0 |
| `jsonwebtoken` 0.4.0 | 4 | `function_used`: `verify` in 3, `sign, verify` in 1 | 3 and 5 | 0 | 0 |
| `js-yaml` 3.15.0 | 2 | `function_used`: `load, safeLoad` | 6 | 0 | **1** |
| `morgan` 1.11.0 | 2 | `function_used`: default export | 1 | 0 | 0 |
| `express-jwt` 0.1.3 | 1 | `function_used`: default export | 2 | 0 | 0 |
| `multer` 2.4.0 | 1 | `function_used`: default export | 2 | 0 | 0 |
| `compression` 1.8.1 | 1 | `function_used`: default export | 1 | 0 | 0 |
| `file-type` 16.5.4 | 1 | `function_used`: `fromBuffer` | 1 | 0 | 0 |
| `zod` 4.4.3 | 1 | `package_used` | 2 | 0 | – |
| `notevil` 1.3.3 | 1 | `package_used` | 1 | 0 | – |
| `marsdb` 0.6.11 | 1 | `package_used` | 1 | 0 | – |
| `@cyclonedx/cyclonedx-npm` 4.2.1 | 2 | `unknown`: `name_mentioned` | – | – | – |
| `hbs` 4.2.1 | 1 | `unknown`: `name_mentioned` | – | – | – |

- **Correct:** the 25 findings with a use have the right state and function,
  and their 58 locations are real.
- **Missed line:** `routes/fileUpload.ts:114` calls `yaml.load` inside a text
  that `vm.runInContext` runs. PiM does not analyze code inside texts. It
  affects both `js-yaml` findings, whose state is still right, and it is the
  line that parses files uploaded by users. The list of locations may be
  incomplete.
- **Not determined:** the project does use `hbs` and `@cyclonedx/cyclonedx-npm`,
  but without importing them: Express loads the first as its view engine
  (`server.ts:165`) and the `sbom` script runs the second.
- The other two `package_used` are of `jws` 0.2.6, which the code imports
  without declaring it. Their 3 import lines are right.

The 120 findings on other packages were not checked one by one. A single
project does not give an error rate for others.

To repeat it, from the root of this repository and with the Juice Shop source in
`../juice-shop` (on Windows, clone it with `git -c core.longpaths=true`, or files
will be missing):

```sh
git clone --depth 1 --branch v20.5.0 https://github.com/juice-shop/juice-shop ../juice-shop
go run ./internal/e2e/load --db ../juice-mirror.db
pim scan ../juice-shop --db ../juice-mirror.db --format json --out ../juice-report.json
```

Nothing of Juice Shop has to be installed. Then, for each finding whose package
is in its `package.json` with the version installed at the root of the lockfile:
search the whole source for the quoted package name, follow each imported name to
its uses, and compare them with `usage`.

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
    R["recon"] --> O["osint"] --> U["reach"] --> P["prioritize"] --> A["attackgraph"] --> V{"verifier"}
    V -- "cambian veredictos" --> A
    V --> PC["rutas + cobertura"] --> REP["reporter"]
```

| Agente | Qué hace |
|---|---|
| **recon** | Lee los manifiestos de forma estática (nada se ejecuta ni se descarga) y construye el grafo de estructura |
| **osint** | Busca cada dependencia con versión exacta en el espejo local de OSV y crea un hallazgo **candidato** por aviso |
| **reach** | En los hallazgos de npm, lee el código del proyecto para decir si usa el paquete o la función vulnerable ([más abajo](#uso-en-el-código-del-proyecto-npm)). Se puede desactivar |
| **prioritize** | Añade CVSS (NVD), EPSS y CISA KEV desde los espejos locales, el mapeo a CWE y OWASP Top 10, y calcula la prioridad |
| **attackgraph** | Convierte los hallazgos en pasos de ataque vía CWE → CAPEC → ATT&CK y construye el grafo de ataque |
| **verifier** | Decide con reglas deterministas si cada hallazgo tiene sustento; opcionalmente pide una segunda opinión a un modelo ([ai-models.md](ai-models.md)) |
| **reporter** | Escribe el informe en Markdown, JSON o HTML, en español o inglés |

El grafo de ataque se construye antes de verificar, cuando todos los
hallazgos son aún candidatos. Si el verificador cambia algún estado, el grafo
de ataque se reconstruye con los estados verificados (como máximo dos
rondas).

### Ecosistemas soportados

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
- Solo se buscan vulnerabilidades en las dependencias (análisis de composición
  de software). El código del proyecto se lee solo para decir cómo usa los
  paquetes npm vulnerables: PiM no busca fallos en él. No hay escaneo de red ni
  modo de caja negra.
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

Además, un hallazgo **con sustento** en una dependencia de producción de un
componente que expone un punto de entrada añade un paso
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
2. El paquete debe estar presente en producción: una cadena de aristas
   `depends_on` debe llegar a él desde un componente **sin** ninguna arista solo
   de desarrollo. Si todas las cadenas tienen una: **sin sustento** ("solo
   dependencia de desarrollo; no llega a produccion"); si no hay cadena: **sin
   sustento**.
3. Si no: **con sustento** (`supported`), con la cadena más corta como
   evidencia (p. ej. `produccion: component:… -> dependency:…`). Su tipo en el
   JSON es `reachability`, pero solo dice que el paquete está instalado en
   producción, no que el código lo use.
4. Un hallazgo con sustento cuya versión vino de la directiva `go` de Go baja
   a **candidato** (ver limitaciones).

Un modelo configurado añade una opinión como evidencia y nunca cambia el
estado.

### Uso en el código del proyecto (npm)

Por cada hallazgo de npm, el agente **reach** lee el JavaScript y TypeScript del
proyecto y dice cómo usa el proyecto el paquete vulnerable. El código se analiza,
nunca se ejecuta. Qué se lee, qué se guarda y los límites están en
[security.md](security.md#análisis-del-código-fuente).

| Estado | Significado |
|---|---|
| `function_used` | El código usa una función que el aviso señala como vulnerable. Da la función y las líneas |
| `package_used` | El código importa el paquete, pero no consta que use una función vulnerable. Da las líneas de las importaciones |
| `via_dependency` | El código importa una dependencia directa que trae el paquete. Da esa dependencia y las líneas de sus importaciones |
| `not_found` | Se leyó todo el código y no se vio ningún uso. **No significa que el proyecto sea seguro** |
| `unknown` | No se pudo saber. Siempre da el motivo |

Un código corto da el motivo, cuando lo hay:

- **`package_used`**: sin código si PiM no tiene registradas las funciones
  vulnerables del aviso; `function_not_seen` si las tiene y no se vio que se
  usen; `function_not_traceable` si el paquete se usa de una forma que no se
  puede seguir.
- **`not_found`**: `tests_only`, `types_only` o `tests_and_types_only` si los
  únicos usos están en pruebas o importan tipos.
- **`unknown`**, según la causa:
  - No se leyó el código: `source_disabled`, `target_unreadable`,
    `no_source_code`.
  - El paquete se nombra, pero no se importa: `name_mentioned`,
    `dependency_mentioned`.
  - Algo puede cargarlo sin nombrarlo: `implicit_use`, `dynamic_loading`,
    `script_command`.
  - No está claro qué paquete se carga: `version_unresolved`, `builtin_name`,
    `undeclared_import`, `dependencies_unknown`.
  - No se leyó una parte del proyecto: `scan_incomplete`, `code_unreadable`,
    `code_unsupported`, `output_folder`, `local_package`,
    `manifest_unreadable`.

Las funciones vulnerables salen de un catálogo revisado a mano e incluido en el
binario. Cubre **23 avisos de 9 paquetes**: `compression`, `express-jwt`,
`file-type`, `js-yaml`, `jsonwebtoken`, `lodash`, `morgan`, `multer` y
`sanitize-html`. Cualquier otro aviso llega como mucho a `package_used`. Las
reglas de sus entradas están en
[`internal/vulnfuncs/README.md`](../internal/vulnfuncs/README.md).

El resultado es informativo: no cambia ni el estado ni la prioridad de un
hallazgo, ni las rutas de ataque. `function_used` tampoco confirma la
vulnerabilidad: PiM no comprueba si se dan las opciones o los datos que exige el
aviso.

**Límites conocidos.** `not_found` puede equivocarse en estos casos, además de
los de [security.md](security.md#análisis-del-código-fuente):

- Un script sin extensión y sin línea `#!` no se lee, aunque nombre el paquete.
- `const g = globalThis; g.require(nombre)`, `define(function (require) { … })`
  y `jest.mock(nombre)` no se reconocen como formas de cargar un paquete. Si el
  nombre está escrito completo, el resultado es `unknown` (`name_mentioned`). Si
  se construye por partes, puede ser `not_found`.
- No se ve un nombre construido por partes que se pasa a otra función o comando,
  como en `load(["lo", "dash"].join(""))`. Con un `require("lo" + "dash")`
  directo, el resultado es `unknown` (`dynamic_loading`).

Con Yarn, npm 6 (`package-lock.json` v1) o sin lockfile, `not_found` casi nunca
aparece: en cuanto el código importa otro paquete, el resultado es `unknown`
(`dependencies_unknown`).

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
una versión que un aviso público lista como afectada y que, según el grafo de
estructura, está presente en producción. **No** ha sido confirmada mediante
explotación. En npm, PiM también dice
[cómo usa tu código el paquete](#uso-en-el-código-del-proyecto-npm); en los demás
ecosistemas no lo sabe. Los estados significan:

| Estado | Significado |
|---|---|
| `supported` (con sustento) | Aviso estructurado + rango de versiones, presente en producción |
| `candidate` (candidato) | Coincide, pero la evidencia es más débil (p. ej. versión de Go de la directiva `go`) |
| `unsupported` (sin sustento) | Se conserva por transparencia, pero sin respaldo suficiente (solo desarrollo, ningún componente depende de él, sin fuente estructurada) |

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

#### Uso en el código, medido

El fixture de extremo a extremo no tiene código fuente, así que en él el uso es
siempre `unknown`. Esta medición escanea el código completo de la misma versión
(commit `ab1f993`) con la misma instantánea del espejo:

| Estado | Hallazgos |
|---|---:|
| `function_used` | 22 |
| `package_used` | 5 |
| `via_dependency` | 62 |
| `not_found` | 0 |
| `unknown` | 61 |

No hay ningún `not_found` porque los nombres de los demás paquetes, o de
dependencias que los traen, aparecen en el código, en scripts o en la
configuración (41 `name_mentioned`, 20 `dependency_mentioned`).

Los 28 hallazgos de dependencias directas (declaradas en `package.json`) se
revisaron a mano contra el código. "Omitidas" son usos de la función vulnerable
que PiM no lista:

| Paquete | Hallazgos | Estado y función | Líneas por hallazgo | Falsas | Omitidas |
|---|---:|---|---|---:|---:|
| `sanitize-html` 1.4.2 | 10 | `function_used`: exportación por defecto | 2 | 0 | 0 |
| `jsonwebtoken` 0.4.0 | 4 | `function_used`: `verify` en 3, `sign, verify` en 1 | 3 y 5 | 0 | 0 |
| `js-yaml` 3.15.0 | 2 | `function_used`: `load, safeLoad` | 6 | 0 | **1** |
| `morgan` 1.11.0 | 2 | `function_used`: exportación por defecto | 1 | 0 | 0 |
| `express-jwt` 0.1.3 | 1 | `function_used`: exportación por defecto | 2 | 0 | 0 |
| `multer` 2.4.0 | 1 | `function_used`: exportación por defecto | 2 | 0 | 0 |
| `compression` 1.8.1 | 1 | `function_used`: exportación por defecto | 1 | 0 | 0 |
| `file-type` 16.5.4 | 1 | `function_used`: `fromBuffer` | 1 | 0 | 0 |
| `zod` 4.4.3 | 1 | `package_used` | 2 | 0 | – |
| `notevil` 1.3.3 | 1 | `package_used` | 1 | 0 | – |
| `marsdb` 0.6.11 | 1 | `package_used` | 1 | 0 | – |
| `@cyclonedx/cyclonedx-npm` 4.2.1 | 2 | `unknown`: `name_mentioned` | – | – | – |
| `hbs` 4.2.1 | 1 | `unknown`: `name_mentioned` | – | – | – |

- **Correcto:** los 25 hallazgos con uso tienen bien el estado y la función, y
  sus 58 ubicaciones son reales.
- **Línea omitida:** `routes/fileUpload.ts:114` llama a `yaml.load` dentro de un
  texto que ejecuta `vm.runInContext`. PiM no analiza el código que está dentro
  de textos. Afecta a los dos hallazgos de `js-yaml`, cuyo estado sigue siendo
  correcto, y es la línea que procesa los archivos que suben los usuarios. La
  lista de ubicaciones puede estar incompleta.
- **Sin determinar:** el proyecto sí usa `hbs` y `@cyclonedx/cyclonedx-npm`, pero
  sin importarlos: Express carga el primero como motor de vistas
  (`server.ts:165`) y el script `sbom` ejecuta el segundo.
- Los otros dos `package_used` son de `jws` 0.2.6, que el código importa sin
  declararlo. Sus 3 líneas de importación son correctas.

Los 120 hallazgos de otros paquetes no se revisaron uno a uno. Un solo proyecto
no permite dar una tasa de error para otros.

Para repetirlo, desde la raíz de este repositorio y con el código de Juice Shop
en `../juice-shop` (en Windows, clónalo con `git -c core.longpaths=true` o
faltarán archivos):

```sh
git clone --depth 1 --branch v20.5.0 https://github.com/juice-shop/juice-shop ../juice-shop
go run ./internal/e2e/load --db ../juice-mirror.db
pim scan ../juice-shop --db ../juice-mirror.db --format json --out ../juice-report.json
```

No hay que instalar nada de Juice Shop. Después, por cada hallazgo cuyo paquete
esté en su `package.json` con la versión instalada en la raíz del lockfile: busca
en todo el código el nombre del paquete entre comillas, sigue cada nombre
importado hasta sus usos y compáralos con `usage`.
