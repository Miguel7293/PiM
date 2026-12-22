<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="PiM — Potential-vulnerability Intelligence Mapper" src="assets/logo-light.svg" width="520">
</picture>

<br/>
<br/>

**Self-hosted vulnerability assessment, powered by specialized AI agents.**
<br/>
Maps the attack surface, cross-references it with known vulnerabilities and delivers a SOC-style report — without attacking anything and without your data leaving your environment.

<br/>

![Version](https://img.shields.io/badge/version-v1.2.0-2563EB?style=flat-square)
![Type](https://img.shields.io/badge/type-vulnerability%20assessment-2563EB?style=flat-square)
![Deployment](https://img.shields.io/badge/deployment-self--hosted-0F172A?style=flat-square)
[![License](https://img.shields.io/badge/license-AGPL--3.0-2563EB?style=flat-square)](LICENSE)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Miguel%20Llusca-1E3A8A?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/miguel-angel-llusca-surco/)

[Overview](#what-is-pim) ·
[Installation](#installation) ·
[Quick start](#quick-start) ·
[Docs](#documentation) ·
[Architecture](#multi-agent-architecture) ·
[PoM](#pom--offensive-validation-optional) ·
[Methodologies](#methodologies) ·
[Roadmap](#roadmap) ·
[Responsible use](#responsible-use) ·
**[Versión en español](#versión-en-español)**

</div>

---

## What is PiM

**PiM (Potential-vulnerability Intelligence Mapper)** is a platform that an
organization installs on its own infrastructure to **assess the potential
vulnerabilities** of its systems and software projects.

A team of AI agents, each with a narrowly scoped task, analyzes the structure of
the target, cross-references it with known vulnerability databases, builds the
possible attack paths, and produces a **SOC-style report** in which every
finding is mapped to a standard methodology (MITRE ATT&CK, CWE/CAPEC or OWASP).

> [!IMPORTANT]
> PiM performs **vulnerability assessment**, not penetration testing. It does
> not run exploits, it does not modify systems, and it does not send data
> outside your environment unless you configure it to.

### Why PiM?

| Problem | How PiM addresses it |
|---|---|
| Manual penetration testing is expensive and slow | Automates reconnaissance, CVE matching and prioritization |
| Offensive tools run real exploits (legal and operational risk) | Read and report only: **passive** analysis |
| Uploading your vulnerability map to a third-party cloud is unacceptable | **100% self-hosted**, with locally mirrored vulnerability databases and optional local AI |
| Automated reports don't say what was left unchecked | Measures **coverage** against the methodology: what was reviewed and what was not |

---

## Installation

PiM is a single binary with the web interface embedded. The full guide,
including how to verify a download, is [docs/install.md](docs/install.md).

**1. GitHub release (recommended).** Each
[release](https://github.com/Miguel7293/PiM/releases) ships
`pim-windows-amd64.exe`, `pim-linux-amd64`, `pim-linux-arm64`,
`pim-darwin-arm64` and a `SHA256SUMS` file. Check the hash, and optionally
the build provenance attestation, before running it:

```sh
sha256sum --ignore-missing -c SHA256SUMS               # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify pim-linux-amd64 --owner Miguel7293
```

**2. Docker.** The image `ghcr.io/miguel7293/pim` (`linux/amd64`,
`linux/arm64`) stores everything in the `/data` volume and runs `pim serve`.
**Publish the port only on loopback:**

```sh
docker run -d --name pim -p 127.0.0.1:8787:8787 -v pim-data:/data \
  -v "$PWD/my-app:/src/my-app:ro" ghcr.io/miguel7293/pim:1.2.0
docker exec pim /pim mirror update
docker logs pim
```

The server prints `http://0.0.0.0:8787/#token=…`: open it as
`http://127.0.0.1:8787/#token=…`. Projects to scan must be mounted into the
container (above, `/src/my-app`).

**3. Package managers (coming soon).** `brew`, `scoop` and `winget`
manifests are generated for every release, but they are not published in
those catalogs yet. Until they are, use the release binaries; the commands
that will work are in [docs/install.md](docs/install.md#package-managers).

**4. From source.** Requires Go 1.25+ and Node.js 22+.

```sh
cd web && npm ci && npm run build && cd ..
go build -o pim ./cmd/pim
```

Without the `npm run build` step the binary still works, but the web
interface only shows a page explaining how to build it. `./scripts/build.sh`
(or `.\scripts\build.ps1` on Windows) builds every platform into `dist/` with
the same `SHA256SUMS` as the release.

> [!TIP]
> The mirror, the encryption key and the model configuration live in the data
> directory: `%LOCALAPPDATA%\PiM` on Windows,
> `~/Library/Application Support/PiM` on macOS, `~/.local/share/pim` on Linux,
> or `PIM_DATA_DIR` if you set it. `pim version` prints it. Back up
> `secret.key` separately.

## Quick start

```sh
pim mirror update                  # 1. download OSV (six ecosystems), NVD, KEV and EPSS
pim scan ./my-app                  # 2. Markdown report on stdout
pim scan ./my-app --format html --lang en --out report.html
pim serve                          # 3. web interface
```

1. `pim mirror update` downloads the public databases into the local mirror.
   It sends no data about your projects. OSV alone is about 300 MB for the
   six ecosystems; `--ecosystem` limits it (see
   [docs/usage.md](docs/usage.md#pim-mirror-update)). Later runs refresh it.
2. `pim scan` analyzes a directory that contains one of the manifests below,
   prints each agent's progress on stderr and writes the report (`md`,
   `json` or `html`, in Spanish or English).
3. `pim serve` prints a line like
   `http://127.0.0.1:8787/#token=3f9c…`. Open **that exact URL** (it carries
   the session token, which changes on every start). From the interface you
   can start a scan of a local path, follow each agent live, browse findings
   with their evidence, see the attack paths, and configure AI models, keys
   and mirrors in **Settings**.

No AI model is needed: without one, every result comes from deterministic
rules. To add one, see [docs/ai-models.md](docs/ai-models.md).

### Supported in v1.1

| Ecosystem (OSV) | Manifest `pim scan` recognizes | Exact versions come from | Not evaluated (coverage gap) |
|---|---|---|---|
| **Go** | `go.mod` | `go.mod` (`require`, `replace`); Go standard library from `toolchain`, or the `go` directive as a minimum | — |
| **npm** | `package.json` | The first lockfile found: `package-lock.json` (v1–v3), `pnpm-lock.yaml` (v6, v9) or `yarn.lock` (classic and Berry), transitive dependencies included | npm without a lockfile: `package.json` only has ranges |
| **PyPI** | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` (one per folder, in that order of preference) | The lockfile; in `requirements.txt` only `name==version` | `requirements.txt` lines without `==`, URLs, `-e`, and `-r`/`-c` includes (never opened) |
| **Maven** | `gradle.lockfile`, `pom.xml` (the lockfile wins) | `gradle.lockfile`; in `pom.xml` literal versions, its own `<properties>` and `<dependencyManagement>` | `pom.xml` versions from a remote `<parent>`, an imported BOM or an outside property; version ranges; `build.gradle` without a lockfile |
| **crates.io** | `Cargo.toml` | `Cargo.lock` (crates.io packages only) | git, path and other-registry crates; without `Cargo.lock` no dependency is read |
| **Packagist** | `composer.json` | `composer.lock` | constraints of `composer.json` without a lockfile; `php` and `ext-*` are skipped |

Several ecosystems in one folder (e.g. `go.mod` and `package.json`) are all
analyzed. Only the top folder of the target is read, and lockfiles are only
read next to their manifest.

**Use in your code (npm):** for each npm finding, PiM reads the project's code and
says whether it uses the vulnerable function, the package or a dependency that
brings it, and on which lines. The code is read on your machine, is never run and
is not sent to any model; `--no-source` turns it off. "No use seen" does not mean
safe. See [docs/usage.md](docs/usage.md#use-in-the-code).

**Limitations:** only dependency analysis (SCA); PiM does not look for flaws in
your own code, and there is no network or black-box scanning. Whatever is "not evaluated" is
not looked up and appears in the report as a coverage gap, never as a clean
result. Findings are **potential**: they are not confirmed by exploitation.
Details in [docs/how-it-works.md](docs/how-it-works.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/install.md](docs/install.md) | Release downloads, checksum and attestation checks, package managers, container image |
| [docs/usage.md](docs/usage.md) | Every command and flag, exit codes, environment variables, web interface |
| [docs/ai-models.md](docs/ai-models.md) | `models.json`, providers, model per agent, failover, key rules, hardware for local models |
| [docs/security.md](docs/security.md) | Threat model, session token, what data leaves and when, what is read of your code, key backup, reporting vulnerabilities |
| [docs/how-it-works.md](docs/how-it-works.md) | Agent pipeline, graphs, verifier, use in the code and its limits, prioritization formula, coverage, Juice Shop reference result |
| [docs/releases/v1.2.0.md](docs/releases/v1.2.0.md) | What is new in v1.2.0: use of vulnerable npm packages in the code, and how to upgrade |
| [docs/releases/v1.1.1.md](docs/releases/v1.1.1.md) | What is new in v1.1.1: web interface and HTML report |
| [docs/releases/v1.1.0.md](docs/releases/v1.1.0.md) | What is new in v1.1.0, behavior changes and how to upgrade from v1.0 |

---

## Principles

- **Analyze and report only.** Never attacks, exploits or modifies the target.
- **Your data stays home.** Vulnerability databases are queried offline; the only
  data that may leave is what you choose to send to a cloud model.
- **Structured sources, never open web search.** CVEs come from official
  databases, not from a model that may invent them.
- **Every finding is backed by evidence.** A verifier agent reviews the evidence
  before anything reaches the report.
- **No vendor lock-in.** The AI model is a swappable component.

---

## Multi-agent architecture

No single agent analyzes everything: each one works with a focused context,
which reduces overload and errors.

```mermaid
flowchart LR
    IN(["Target<br/>+ authorized scope"])

    subgraph ENV["Client environment · self-hosted"]
        direction LR
        P["Planner /<br/>Orchestrator"]
        subgraph DISC["Discovery"]
            direction TB
            R["Recon agent"] --> GE[("Structure<br/>graph")] --> O["OSINT / CVE<br/>agent"]
        end
        subgraph ANA["Analysis"]
            direction TB
            A["Graph analysis<br/>agent"] --> GA[("Attack<br/>graph")] --> Z["Prioritization<br/>CVSS · EPSS · KEV"]
        end
        subgraph VAL["Validation"]
            direction TB
            V{"Verifier"} -- "evidence ok" --> I["Reporter"]
        end
        KB[("Local mirror<br/>NVD · OSV · GHSA<br/>KEV · EPSS")]
    end

    OUT(["SOC-style<br/>report"])

    IN --> P --> DISC --> ANA --> VAL --> OUT
    VAL -. "unsupported" .-> ANA
    KB -.-> DISC
    KB -.-> ANA

    classDef agent fill:#1E3A8A,stroke:#60A5FA,color:#F8FAFC
    classDef store fill:#334155,stroke:#94A3B8,color:#F8FAFC
    classDef io fill:#0F172A,stroke:#3B82F6,stroke-width:2px,color:#F8FAFC
    classDef check fill:#2563EB,stroke:#BFDBFE,stroke-width:2px,color:#FFFFFF
    class P,R,O,A,Z,I agent
    class GE,GA,KB store
    class IN,OUT io
    class V check
    style ENV fill:transparent,stroke:#2563EB,stroke-width:2px,stroke-dasharray:6 4
    style DISC fill:transparent,stroke:#64748B
    style ANA fill:transparent,stroke:#64748B
    style VAL fill:transparent,stroke:#64748B
```

<sub>Solid lines: workflow · dotted lines: data lookups and feedback · the dashed blue border marks everything that never leaves the client environment.</sub>

| Agent | Responsibility |
|---|---|
| **Planner / Orchestrator** | Turns the objective into techniques to review and distributes the work |
| **Reconnaissance** | Identifies technologies, versions, dependencies and entry points; builds the structure graph |
| **OSINT / CVE** | Matches each technology and version against vulnerability databases (software composition analysis) |
| **Graph analysis** | Combines structure and vulnerabilities to build the attack graph |
| **Prioritization** | Ranks findings using CVSS, EPSS and CISA KEV |
| **Verifier** | Confirms every finding is supported and reduces false positives |
| **Reporter** | Produces the SOC-style report mapped to the methodology |

### The two graphs

| | Structure graph | Attack graph |
|---|---|---|
| **Answers** | How is it built? | How would an attacker move? |
| **Nodes** | Components, services, dependencies, endpoints | States gained by the attacker (access, privileges) |
| **Edges** | Who talks to whom | Actions between states, labeled with their technique (ATT&CK / CAPEC) |
| **Output** | Attack surface | Chained attack paths |

The structure graph is built first; the attack graph is built on top of it.

---

## Methodologies

| What is being assessed | Methodology |
|---|---|
| Attack behavior in an environment or system | [MITRE ATT&CK](https://attack.mitre.org) |
| Linear explanation for non-technical audiences | Cyber Kill Chain |
| Flaws in a specific piece of software | [CWE](https://cwe.mitre.org) + [CAPEC](https://capec.mitre.org) |
| Web applications | [OWASP](https://owasp.org) Testing Guide / Top 10 |

Every finding and every attack path is tagged with its technique, and the report
shows the **coverage** of the assessment.

---

## Vulnerability sources

All of them are downloaded and queried as a **local mirror**, so nothing about
your stack goes out to the internet.

| Source | Use |
|---|---|
| [NVD / CVE](https://nvd.nist.gov) | Reference database |
| [OSV.dev](https://osv.dev) | Lookup by exact package and version |
| GitHub Security Advisories | Code dependencies |
| CISA KEV | Vulnerabilities known to be actively exploited |
| [EPSS](https://www.first.org/epss) + CVSS | Exploitation probability and severity |

> [!NOTE]
> Matching versions to CVEs naturally produces false positives. Reducing them
> (verifier + evidence for every finding) is a core part of the project.

---

## AI models

PiM talks to models through a **common interface**; each organization plugs in
the one it prefers at deployment time.

| Mode | Advantage | Trade-off |
|---|---|---|
| **Cloud** (your own Anthropic, OpenAI, etc. key) | Best reasoning | Data travels to a third party |
| **Local** (e.g. Ollama) | Nothing leaves the environment | Requires hardware; lower quality |
| **Hybrid** | Heavy reasoning in the cloud with abstracted data | Protects less than it seems; not suitable for highly sensitive environments |

To compensate for weaker local models:

- **Model per agent:** the strongest model for the planner and the verifier; a lightweight one for the collection agents.
- **Failover and rotation:** an ordered list of fallback models in case of errors or rate limits.
- **Documented requirements:** recommended local models and the hardware they need.

Configuration, failover and security rules: [docs/ai-models.md](docs/ai-models.md).

---

## Final report

- Findings classified by methodology technique.
- Evidence and score for every finding (CVSS / EPSS / KEV).
- Attack paths visualized on the graph.
- Coverage: which tactics and techniques were reviewed and which were not.

---

## PoM — offensive validation (optional)

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pom-logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/pom-logo-light.svg">
  <img alt="PoM — Proven-vulnerability Offensive Mapper" src="assets/pom-logo-light.svg" width="460">
</picture>
</div>

> [!WARNING]
> **PoM is OFF by default and must be enabled consciously.** While PiM only
> analyzes, PoM actually runs offensive tools to confirm whether a vulnerability
> is real. That crosses from *vulnerability assessment* into *penetration
> testing*, so it carries a heavier legal weight (in Peru, Law No. 30096) and
> requires explicit, scoped authorization for every target.

**PoM (Proven-vulnerability Offensive Mapper)** is a module inside PiM. It takes
the attack paths that PiM has already mapped and prioritized, and tries to
actually walk them — safely and in isolation — to separate real vulnerabilities
from false positives. A potential finding becomes **confirmed**, **refuted** or
**inconclusive**.

> PoM is designed to grow into a standalone program later. For now it lives as
> an opt-in module within PiM. **It is not implemented in v1** (see the
> [roadmap](#roadmap)).

### How PoM works

Everything happens inside **ephemeral, network-isolated sandboxes**: nothing is
run against the live production system. PoM provisions a disposable environment,
replays the validation there, collects the evidence, and tears it down.

```mermaid
flowchart LR
    PIM(["Attack path<br/>prioritized by PiM"])

    subgraph POM["PoM · optional offensive validation · OFF by default"]
        direction LR
        G{"Authorization<br/>gate<br/>scope + consent"}
        subgraph SBX["Ephemeral sandbox · network-isolated"]
            direction TB
            O["Sandbox<br/>orchestrator"] --> B["Target replica /<br/>safe clone"]
            X["Validation<br/>executor"] --> B
            B --> EV["Evidence<br/>collector"]
        end
        SEL["Exploit<br/>selector"]
        V["Verdict<br/>confirmed · refuted<br/>inconclusive"]
        KS["Scope guard /<br/>kill-switch"]
    end

    OUT(["Updated finding<br/>in PiM report"])

    PIM --> G
    G -- "authorized" --> SEL --> O
    G -. "denied" .-> STOP(["Abort"])
    EV --> V --> OUT
    KS -. "enforces bounds" .- SBX

    classDef agent fill:#7F1D1D,stroke:#F87171,color:#FEF2F2
    classDef store fill:#334155,stroke:#94A3B8,color:#F8FAFC
    classDef io fill:#0F172A,stroke:#DC2626,stroke-width:2px,color:#F8FAFC
    classDef gate fill:#DC2626,stroke:#FECACA,stroke-width:2px,color:#FFFFFF
    class O,X,SEL,EV agent
    class B store
    class PIM,OUT io
    class G,KS,V gate
    class STOP store
    style POM fill:transparent,stroke:#DC2626,stroke-width:2px,stroke-dasharray:6 4
    style SBX fill:transparent,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:3 3
```

<sub>Red dashed border: the whole module, off by default · gray dashed border: the isolated sandbox · the authorization gate blocks everything until scope and consent are verified.</sub>

| Component | Responsibility |
|---|---|
| **Authorization gate** | Verifies explicit, scoped authorization and consent before anything runs; denies and aborts otherwise |
| **Exploit selector** | Maps each prioritized PiM attack path to a safe validation module or proof-of-concept |
| **Sandbox orchestrator** | Provisions an ephemeral, network-isolated environment and a replica/safe clone of the target |
| **Validation executor** | Runs the offensive check *inside the sandbox only*, never against production |
| **Evidence collector** | Captures proof of success or failure for each attempt |
| **Verdict** | Marks the finding confirmed, refuted or inconclusive and feeds it back to the PiM report |
| **Scope guard / kill-switch** | Enforces the authorized boundaries and aborts immediately if anything goes out of scope |

### Design principles for PoM

- **Opt-in and off by default.** PiM never runs offensive actions unless the operator enables PoM for a specific, authorized scope.
- **Sandboxed, never against production.** Validation runs on a replica or clone inside an isolated environment with no path to the live target.
- **Fail-closed.** If authorization, scope or the sandbox cannot be guaranteed, PoM does not run.
- **Reversible and auditable.** Every run is logged, scoped and disposable; the sandbox is destroyed afterward.

---

## Deployment and security

- Self-hosted in the organization's own environment.
- Interface bound to `localhost` by default, protected by a per-session token
  and `Host`/`Origin` checks.
- Keys and secrets encrypted at rest; the encryption key is backed up separately.

Threat model, what data leaves and when, and how to report a vulnerability:
[docs/security.md](docs/security.md).

---

## Roadmap

PiM works end to end in **v1.2.0**: white-box analysis of Go, npm, PyPI,
Maven, crates.io and Packagist dependencies, from manifests to a SOC-style
report and a web interface. For npm it also says how the code uses each
vulnerable package.

**Done**

- [x] Define the license model (AGPL-3.0)
- [x] Choose the language and implementation stack (Go + embedded React web UI, SQLite)
- [x] White box first: static analysis of the project's manifests and lockfiles
- [x] Methodologies: MITRE ATT&CK, CWE + CAPEC and OWASP Top 10 mapping
- [x] Reconnaissance agent and structure graph (Go, npm)
- [x] Local mirror of OSV / NVD / KEV / EPSS
- [x] OSINT, prioritization (CVSS · EPSS · KEV), attack graph and verifier agents
- [x] Swappable AI models with model per agent and failover (Anthropic, OpenAI-compatible, Ollama)
- [x] End-to-end SOC-style report (Markdown, JSON, HTML; Spanish and English) with coverage
- [x] Test environment: end-to-end test against OWASP Juice Shop
- [x] Local web interface: dashboard, scans, findings, attack paths, reports, settings
- [x] v1.1: more ecosystems (PyPI, Maven/Gradle, crates.io, Packagist)
- [x] v1.1: `yarn.lock` and `pnpm-lock.yaml`
- [x] v1.1: CI, reproducible releases with checksums and provenance attestation
- [x] v1.1: container image on `ghcr.io`
- [x] v1.1: Homebrew, Scoop and winget manifests (publication in the catalogs coming soon)
- [x] v1.2: reachability for npm: whether your code uses the vulnerable package or function

**Pending**

- [ ] Black box: analysis of deployed systems without source code
- [ ] Reachability for Go, PyPI, Maven, crates.io and Packagist
- [ ] PoM — optional offensive validation in sandboxes

---

## Responsible use

PiM is a **defensive** tool, but it must only be used on systems you own or with
the **explicit authorization** of their owner. Scanning third-party systems
without permission may be a crime (in Peru, Law No. 30096 on Computer Crimes,
and equivalent laws in other countries). The authors are not responsible for
unauthorized use.

See also [docs/security.md](docs/security.md).

---

## About the name

**PiM** stands for *Potential-vulnerability Intelligence Mapper*: it maps
**potential** vulnerabilities (not confirmed by exploitation) with the help of
artificial **intelligence** agents.

The name also nods to Quechua: *pi* means "who?", and the suffix *-m* marks a
statement backed by direct evidence. Those are the two ideas behind the tool:
asking **who** could get in, and **backing** every finding with evidence.

---

## Author

**Miguel Angel Llusca Surco** · [LinkedIn](https://www.linkedin.com/in/miguel-angel-llusca-surco/)

## Contributing

The project is at an early stage. Ideas, architecture reviews and issues are welcome.

## License

PiM is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0).
`pim licenses` prints the notices of the third-party code and data it includes.

<br/>

---
---

<div align="center">

## Versión en español

<sub>[Back to English](#what-is-pim)</sub>

</div>

### Qué es PiM

**PiM (Potential-vulnerability Intelligence Mapper)** es una plataforma que una
organización instala en su propia infraestructura para **evaluar las
vulnerabilidades potenciales** de sus sistemas y proyectos de software.

Un equipo de agentes de IA, cada uno con una tarea acotada, analiza la estructura
del objetivo, la cruza con bases de vulnerabilidades conocidas, construye las
posibles rutas de ataque y genera un **informe estilo SOC** en el que cada
hallazgo queda mapeado a una metodología estándar (MITRE ATT&CK, CWE/CAPEC u
OWASP).

> [!IMPORTANT]
> PiM hace **evaluación de vulnerabilidades**, no *penetration testing*. No
> ejecuta exploits, no modifica sistemas y no envía datos fuera de tu entorno
> salvo que tú lo configures.

#### ¿Por qué PiM?

| Problema | Cómo lo aborda PiM |
|---|---|
| El pentesting manual es caro y lento | Automatiza el reconocimiento, el cruce con CVEs y la priorización |
| Las herramientas ofensivas ejecutan exploits reales (riesgo legal y operativo) | Solo lee y reporta: análisis **pasivo** |
| Subir tu mapa de vulnerabilidades a una nube de terceros es inaceptable | **100 % autoalojado**, con bases de vulnerabilidades en espejo local e IA local opcional |
| Los reportes automáticos no dicen qué quedó sin revisar | Mide la **cobertura** contra la metodología: qué se revisó y qué no |

### Instalación

PiM es un único binario con la interfaz web incrustada. La guía completa,
incluida la verificación de la descarga, está en
[docs/install.md](docs/install.md#español).

**1. Release de GitHub (recomendado).** Cada
[release](https://github.com/Miguel7293/PiM/releases) publica
`pim-windows-amd64.exe`, `pim-linux-amd64`, `pim-linux-arm64`,
`pim-darwin-arm64` y un archivo `SHA256SUMS`. Comprueba el hash y, si
quieres, la atestación de procedencia antes de ejecutarlo:

```sh
sha256sum --ignore-missing -c SHA256SUMS               # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify pim-linux-amd64 --owner Miguel7293
```

**2. Docker.** La imagen `ghcr.io/miguel7293/pim` (`linux/amd64`,
`linux/arm64`) guarda todo en el volumen `/data` y ejecuta `pim serve`.
**Publica el puerto solo en loopback:**

```sh
docker run -d --name pim -p 127.0.0.1:8787:8787 -v pim-data:/data \
  -v "$PWD/mi-app:/src/mi-app:ro" ghcr.io/miguel7293/pim:1.2.0
docker exec pim /pim mirror update
docker logs pim
```

El servidor imprime `http://0.0.0.0:8787/#token=…`: ábrela como
`http://127.0.0.1:8787/#token=…`. Los proyectos a escanear deben montarse en
el contenedor (arriba, `/src/mi-app`).

**3. Gestores de paquetes (próximamente).** Cada release genera los
manifiestos de `brew`, `scoop` y `winget`, pero aún no están publicados en
esos catálogos. Mientras tanto usa los binarios de la release; los comandos
que funcionarán están en
[docs/install.md](docs/install.md#gestores-de-paquetes).

**4. Desde el código fuente.** Requiere Go 1.25+ y Node.js 22+.

```sh
cd web && npm ci && npm run build && cd ..
go build -o pim ./cmd/pim
```

Sin el paso `npm run build` el binario funciona igual, pero la interfaz web
solo muestra una página que explica cómo compilarla. `./scripts/build.sh`
(o `.\scripts\build.ps1` en Windows) compila todas las plataformas en `dist/`
con el mismo `SHA256SUMS` que la release.

> [!TIP]
> El espejo, la llave de cifrado y la configuración de modelos viven en el
> directorio de datos: `%LOCALAPPDATA%\PiM` en Windows,
> `~/Library/Application Support/PiM` en macOS, `~/.local/share/pim` en
> Linux, o `PIM_DATA_DIR` si la defines. `pim version` lo muestra. Respalda
> `secret.key` por separado.

### Inicio rápido

```sh
pim mirror update                  # 1. descarga OSV (seis ecosistemas), NVD, KEV y EPSS
pim scan ./mi-app                  # 2. informe Markdown por stdout
pim scan ./mi-app --format html --lang es --out informe.html
pim serve                          # 3. interfaz web
```

1. `pim mirror update` descarga las bases públicas al espejo local. No envía
   ningún dato de tus proyectos. Solo OSV ocupa unos 300 MB para los seis
   ecosistemas; `--ecosystem` lo limita (ver
   [docs/usage.md](docs/usage.md#pim-mirror-update-1)). Las siguientes veces
   lo refresca.
2. `pim scan` analiza un directorio que contenga uno de los manifiestos de
   abajo, muestra el progreso de cada agente por stderr y escribe el informe
   (`md`, `json` o `html`, en español o inglés).
3. `pim serve` imprime una línea como
   `http://127.0.0.1:8787/#token=3f9c…`. Abre **esa URL exacta** (lleva el
   token de sesión, que cambia en cada arranque). Desde la interfaz puedes
   lanzar el escaneo de una ruta local, seguir cada agente en vivo, revisar
   los hallazgos con su evidencia, ver las rutas de ataque y configurar
   modelos de IA, claves y espejos en **Ajustes**.

No hace falta ningún modelo de IA: sin él, todos los resultados salen de
reglas deterministas. Para añadir uno, ver
[docs/ai-models.md](docs/ai-models.md).

#### Soportado en la v1.1

| Ecosistema (OSV) | Manifiesto que reconoce `pim scan` | De dónde salen las versiones exactas | No evaluado (hueco de cobertura) |
|---|---|---|---|
| **Go** | `go.mod` | `go.mod` (`require`, `replace`); la biblioteca estándar de Go de `toolchain`, o de la directiva `go` como mínimo | — |
| **npm** | `package.json` | El primer lockfile presente: `package-lock.json` (v1–v3), `pnpm-lock.yaml` (v6, v9) o `yarn.lock` (clásico y Berry), con dependencias transitivas | npm sin lockfile: `package.json` solo tiene rangos |
| **PyPI** | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` (uno por carpeta, en ese orden de preferencia) | El lockfile; en `requirements.txt` solo `nombre==versión` | Líneas de `requirements.txt` sin `==`, URLs, `-e` e inclusiones `-r`/`-c` (nunca se abren) |
| **Maven** | `gradle.lockfile`, `pom.xml` (gana el lockfile) | `gradle.lockfile`; en `pom.xml` versiones literales, sus propias `<properties>` y `<dependencyManagement>` | Versiones de `pom.xml` que vienen de un `<parent>` remoto, un BOM importado o una propiedad externa; rangos de versión; `build.gradle` sin lockfile |
| **crates.io** | `Cargo.toml` | `Cargo.lock` (solo paquetes de crates.io) | Crates de git, de ruta local o de otro registro; sin `Cargo.lock` no se lee ninguna dependencia |
| **Packagist** | `composer.json` | `composer.lock` | Restricciones de `composer.json` sin lockfile; se omiten `php` y `ext-*` |

Si una carpeta tiene varios ecosistemas (p. ej. `go.mod` y `package.json`),
se analizan todos. Solo se lee la carpeta superior del objetivo, y los
lockfiles solo junto a su manifiesto.

**Uso en tu código (npm):** por cada hallazgo de npm, PiM lee el código del
proyecto y dice si usa la función vulnerable, el paquete o una dependencia que lo
trae, y en qué líneas. El código se lee en tu equipo, nunca se ejecuta y no se
envía a ningún modelo; `--no-source` lo desactiva. "No se vio uso" no significa
seguro. Ver [docs/usage.md](docs/usage.md#uso-en-el-código).

**Limitaciones:** solo análisis de dependencias (SCA); PiM no busca fallos en tu
propio código, y no hay escaneo de red ni de caja negra. Lo "no evaluado" no se
busca y aparece en el informe como hueco de cobertura, nunca como resultado
limpio. Los hallazgos son **potenciales**: no están confirmados mediante
explotación. Detalles en [docs/how-it-works.md](docs/how-it-works.md).

### Documentación

| Documento | Contenido |
|---|---|
| [docs/install.md](docs/install.md#español) | Descarga de releases, verificación de checksum y atestación, gestores de paquetes, imagen de contenedor |
| [docs/usage.md](docs/usage.md) | Todos los comandos y flags, códigos de salida, variables de entorno, interfaz web |
| [docs/ai-models.md](docs/ai-models.md) | `models.json`, proveedores, modelo por agente, failover, reglas de claves, hardware para modelos locales |
| [docs/security.md](docs/security.md) | Modelo de amenazas, token de sesión, qué datos salen y cuándo, qué se lee de tu código, respaldo de la llave, reporte de vulnerabilidades |
| [docs/how-it-works.md](docs/how-it-works.md) | Pipeline de agentes, grafos, verificador, uso en el código y sus límites, fórmula de priorización, cobertura, resultado de referencia con Juice Shop |
| [docs/releases/v1.2.0.md](docs/releases/v1.2.0.md) | Novedades de la v1.2.0: uso en el código de los paquetes npm vulnerables, y cómo actualizar |
| [docs/releases/v1.1.1.md](docs/releases/v1.1.1.md) | Novedades de la v1.1.1: interfaz web e informe HTML |
| [docs/releases/v1.1.0.md](docs/releases/v1.1.0.md) | Novedades de la v1.1.0, cambios de comportamiento y cómo actualizar desde la v1.0 |

### Principios

- **Solo analiza y reporta.** Nunca ataca, explota ni modifica el objetivo.
- **Tus datos no salen.** Las bases de vulnerabilidades se consultan offline; el
  único dato que puede salir es el que tú decidas enviar a un modelo en la nube.
- **Fuentes estructuradas, nunca búsqueda web libre.** Los CVE vienen de bases
  oficiales, no de un modelo que puede inventarlos.
- **Cada hallazgo con sustento.** Un agente verificador revisa la evidencia antes
  de que algo llegue al informe.
- **Sin dependencia de proveedor.** El modelo de IA es una pieza intercambiable.

### Arquitectura multiagente

Ningún agente analiza todo: cada uno trabaja con un contexto enfocado, lo que
reduce la sobrecarga y los errores.

```mermaid
flowchart LR
    IN(["Objetivo<br/>+ alcance autorizado"])

    subgraph ENV["Entorno del cliente · autoalojado"]
        direction LR
        P["Planificador /<br/>Orquestador"]
        subgraph DISC["Descubrimiento"]
            direction TB
            R["Reconocimiento"] --> GE[("Grafo de<br/>estructura")] --> O["OSINT / CVE"]
        end
        subgraph ANA["Análisis"]
            direction TB
            A["Análisis<br/>de grafo"] --> GA[("Grafo de<br/>ataque")] --> Z["Priorización<br/>CVSS · EPSS · KEV"]
        end
        subgraph VAL["Validación"]
            direction TB
            V{"Verificador"} -- "con sustento" --> I["Reportero"]
        end
        KB[("Espejo local<br/>NVD · OSV · GHSA<br/>KEV · EPSS")]
    end

    OUT(["Informe<br/>estilo SOC"])

    IN --> P --> DISC --> ANA --> VAL --> OUT
    VAL -. "sin sustento" .-> ANA
    KB -.-> DISC
    KB -.-> ANA

    classDef agent fill:#1E3A8A,stroke:#60A5FA,color:#F8FAFC
    classDef store fill:#334155,stroke:#94A3B8,color:#F8FAFC
    classDef io fill:#0F172A,stroke:#3B82F6,stroke-width:2px,color:#F8FAFC
    classDef check fill:#2563EB,stroke:#BFDBFE,stroke-width:2px,color:#FFFFFF
    class P,R,O,A,Z,I agent
    class GE,GA,KB store
    class IN,OUT io
    class V check
    style ENV fill:transparent,stroke:#2563EB,stroke-width:2px,stroke-dasharray:6 4
    style DISC fill:transparent,stroke:#64748B
    style ANA fill:transparent,stroke:#64748B
    style VAL fill:transparent,stroke:#64748B
```

<sub>Línea continua: flujo de trabajo · línea punteada: consulta de datos y retroalimentación · el borde azul punteado marca lo que nunca sale del entorno del cliente.</sub>

| Agente | Responsabilidad |
|---|---|
| **Planificador / Orquestador** | Traduce el objetivo en técnicas a revisar y reparte el trabajo |
| **Reconocimiento** | Identifica tecnologías, versiones, dependencias y puntos de entrada; construye el grafo de estructura |
| **OSINT / CVE** | Cruza cada tecnología y versión con las bases de vulnerabilidades (análisis de composición de software) |
| **Análisis de grafo** | Combina estructura y vulnerabilidades para construir el grafo de ataque |
| **Priorización** | Ordena los hallazgos según CVSS, EPSS y CISA KEV |
| **Verificador** | Confirma que cada hallazgo tenga sustento y reduce falsos positivos |
| **Reportero** | Genera el informe estilo SOC mapeado a la metodología |

#### Los dos grafos

| | Grafo de estructura | Grafo de ataque |
|---|---|---|
| **Responde a** | ¿Cómo está construido? | ¿Cómo se movería un atacante? |
| **Nodos** | Componentes, servicios, dependencias, endpoints | Estados que gana el atacante (acceso, privilegios) |
| **Aristas** | Quién se comunica con quién | Acciones entre estados, etiquetadas con su técnica (ATT&CK / CAPEC) |
| **Resultado** | Superficie de ataque | Rutas de ataque encadenadas |

El grafo de estructura se construye primero; el de ataque se construye encima de él.

### Metodologías

| Objetivo evaluado | Metodología |
|---|---|
| Comportamiento de ataque en un entorno o sistema | [MITRE ATT&CK](https://attack.mitre.org) |
| Explicación lineal para audiencias no técnicas | Cyber Kill Chain |
| Fallos en un software específico | [CWE](https://cwe.mitre.org) + [CAPEC](https://capec.mitre.org) |
| Aplicaciones web | [OWASP](https://owasp.org) Testing Guide / Top 10 |

Cada hallazgo y cada ruta de ataque se etiqueta con su técnica, y el informe
muestra la **cobertura** de la evaluación.

### Fuentes de vulnerabilidades

Todas se descargan y se consultan **en espejo local**, para que nada sobre tu
stack salga a internet.

| Fuente | Uso |
|---|---|
| [NVD / CVE](https://nvd.nist.gov) | Base de referencia |
| [OSV.dev](https://osv.dev) | Búsqueda por paquete y versión exactos |
| GitHub Security Advisories | Dependencias de código |
| CISA KEV | Vulnerabilidades explotadas activamente |
| [EPSS](https://www.first.org/epss) + CVSS | Probabilidad de explotación y severidad |

> [!NOTE]
> El emparejamiento versión ↔ CVE genera falsos positivos de forma natural.
> Reducirlos (verificador + evidencia por hallazgo) es parte central del proyecto.

### Modelos de IA

PiM se comunica con los modelos a través de una **interfaz común**; cada
organización conecta el que prefiera al desplegar.

| Modo | Ventaja | Contrapartida |
|---|---|---|
| **Nube** (clave propia de Anthropic, OpenAI, etc.) | Mejor razonamiento | Los datos viajan a un tercero |
| **Local** (p. ej. Ollama) | Nada sale del entorno | Requiere hardware; menor calidad |
| **Híbrido** | Razonamiento pesado en la nube con datos abstraídos | Protege menos de lo que parece; no apto para entornos muy sensibles |

Para compensar modelos locales más débiles:

- **Modelo por agente:** el más potente en el planificador y el verificador; uno ligero en los agentes recolectores.
- **Failover y rotación:** lista ordenada de modelos de respaldo ante fallos o límites.
- **Requisitos documentados:** modelos locales recomendados y el hardware que necesitan.

Configuración, failover y reglas de seguridad: [docs/ai-models.md](docs/ai-models.md).

### Informe final

- Hallazgos clasificados por técnica de la metodología.
- Evidencia y puntuación de cada hallazgo (CVSS / EPSS / KEV).
- Rutas de ataque visualizadas sobre el grafo.
- Cobertura: tácticas y técnicas revisadas y no revisadas.

### PoM — validación ofensiva (opcional)

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pom-logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/pom-logo-light.svg">
  <img alt="PoM — Proven-vulnerability Offensive Mapper" src="assets/pom-logo-light.svg" width="460">
</picture>
</div>

> [!WARNING]
> **PoM está APAGADO por defecto y debe activarse conscientemente.** Mientras
> PiM solo analiza, PoM sí ejecuta herramientas ofensivas para confirmar si una
> vulnerabilidad es real. Eso pasa de *evaluación de vulnerabilidades* a
> *penetration testing*, por lo que tiene un peso legal mayor (en Perú, la Ley
> N.º 30096) y exige autorización explícita y acotada para cada objetivo.

**PoM (Proven-vulnerability Offensive Mapper)** es un módulo dentro de PiM. Toma
las rutas de ataque que PiM ya mapeó y priorizó, e intenta recorrerlas de verdad
— de forma segura y aislada — para separar las vulnerabilidades reales de los
falsos positivos. Un hallazgo potencial pasa a estar **confirmado**,
**descartado** o **no concluyente**.

> PoM está pensado para convertirse en un programa independiente más adelante.
> Por ahora vive como un módulo opcional dentro de PiM. **No está implementado
> en la v1** (ver la [hoja de ruta](#hoja-de-ruta)).

#### Cómo funciona PoM

Todo ocurre dentro de **sandboxes efímeros y aislados de la red**: nada se
ejecuta contra el sistema de producción real. PoM levanta un entorno
descartable, reproduce ahí la validación, recolecta la evidencia y lo destruye.

```mermaid
flowchart LR
    PIM(["Ruta de ataque<br/>priorizada por PiM"])

    subgraph POM["PoM · validación ofensiva opcional · APAGADO por defecto"]
        direction LR
        G{"Puerta de<br/>autorización<br/>alcance + consentimiento"}
        subgraph SBX["Sandbox efímero · aislado de red"]
            direction TB
            O["Orquestador<br/>de sandbox"] --> B["Réplica del objetivo /<br/>clon seguro"]
            X["Ejecutor de<br/>validación"] --> B
            B --> EV["Recolector de<br/>evidencia"]
        end
        SEL["Selector de<br/>exploit"]
        V["Veredicto<br/>confirmada · descartada<br/>no concluyente"]
        KS["Guardián de alcance /<br/>parada de emergencia"]
    end

    OUT(["Hallazgo actualizado<br/>en el informe de PiM"])

    PIM --> G
    G -- "autorizado" --> SEL --> O
    G -. "denegado" .-> STOP(["Abortar"])
    EV --> V --> OUT
    KS -. "impone límites" .- SBX

    classDef agent fill:#7F1D1D,stroke:#F87171,color:#FEF2F2
    classDef store fill:#334155,stroke:#94A3B8,color:#F8FAFC
    classDef io fill:#0F172A,stroke:#DC2626,stroke-width:2px,color:#F8FAFC
    classDef gate fill:#DC2626,stroke:#FECACA,stroke-width:2px,color:#FFFFFF
    class O,X,SEL,EV agent
    class B store
    class PIM,OUT io
    class G,KS,V gate
    class STOP store
    style POM fill:transparent,stroke:#DC2626,stroke-width:2px,stroke-dasharray:6 4
    style SBX fill:transparent,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:3 3
```

<sub>Borde rojo punteado: todo el módulo, apagado por defecto · borde gris punteado: el sandbox aislado · la puerta de autorización bloquea todo hasta verificar el alcance y el consentimiento.</sub>

| Componente | Responsabilidad |
|---|---|
| **Puerta de autorización** | Verifica autorización explícita y acotada y el consentimiento antes de ejecutar nada; de lo contrario deniega y aborta |
| **Selector de exploit** | Asocia cada ruta de ataque priorizada por PiM a un módulo de validación seguro o prueba de concepto |
| **Orquestador de sandbox** | Levanta un entorno efímero y aislado de red, y una réplica o clon seguro del objetivo |
| **Ejecutor de validación** | Corre la prueba ofensiva *solo dentro del sandbox*, nunca contra producción |
| **Recolector de evidencia** | Captura la prueba de éxito o fallo de cada intento |
| **Veredicto** | Marca el hallazgo como confirmado, descartado o no concluyente y lo devuelve al informe de PiM |
| **Guardián de alcance / parada de emergencia** | Impone los límites autorizados y aborta de inmediato si algo se sale del alcance |

#### Principios de diseño de PoM

- **Opcional y apagado por defecto.** PiM nunca ejecuta acciones ofensivas salvo que el operador habilite PoM para un alcance específico y autorizado.
- **En sandbox, nunca contra producción.** La validación corre sobre una réplica o clon en un entorno aislado sin ruta hacia el objetivo real.
- **Falla cerrado.** Si no se pueden garantizar la autorización, el alcance o el sandbox, PoM no se ejecuta.
- **Reversible y auditable.** Cada ejecución queda registrada, acotada y es descartable; el sandbox se destruye después.

### Despliegue y seguridad

- Autoalojado en el entorno de la organización.
- Interfaz enlazada solo a `localhost` por defecto, protegida con un token por
  sesión y comprobaciones de `Host`/`Origin`.
- Claves y secretos cifrados en reposo; la llave de cifrado se respalda por separado.

Modelo de amenazas, qué datos salen y cuándo, y cómo reportar una
vulnerabilidad: [docs/security.md](docs/security.md).

### Hoja de ruta

PiM funciona de extremo a extremo en la **v1.2.0**: análisis de caja blanca
de las dependencias de Go, npm, PyPI, Maven, crates.io y Packagist, desde los
manifiestos hasta un informe estilo SOC y una interfaz web. En npm también dice
cómo usa el código cada paquete vulnerable.

**Hecho**

- [x] Definir el modelo de licencia (AGPL-3.0)
- [x] Elegir lenguaje y stack de implementación (Go + interfaz web React incrustada, SQLite)
- [x] Caja blanca primero: análisis estático de manifiestos y lockfiles del proyecto
- [x] Metodologías: mapeo a MITRE ATT&CK, CWE + CAPEC y OWASP Top 10
- [x] Agente de reconocimiento y grafo de estructura (Go, npm)
- [x] Espejo local de OSV / NVD / KEV / EPSS
- [x] Agentes de OSINT, priorización (CVSS · EPSS · KEV), grafo de ataque y verificador
- [x] Modelos de IA intercambiables con modelo por agente y failover (Anthropic, compatibles con OpenAI, Ollama)
- [x] Informe estilo SOC de extremo a extremo (Markdown, JSON, HTML; español e inglés) con cobertura
- [x] Entorno de pruebas: prueba de extremo a extremo contra OWASP Juice Shop
- [x] Interfaz web local: panel, escaneos, hallazgos, rutas de ataque, informes, ajustes
- [x] v1.1: más ecosistemas (PyPI, Maven/Gradle, crates.io, Packagist)
- [x] v1.1: `yarn.lock` y `pnpm-lock.yaml`
- [x] v1.1: CI, releases reproducibles con checksums y atestación de procedencia
- [x] v1.1: imagen de contenedor en `ghcr.io`
- [x] v1.1: manifiestos de Homebrew, Scoop y winget (publicación en los catálogos próximamente)
- [x] v1.2: alcanzabilidad para npm: si tu código usa el paquete o la función vulnerable

**Pendiente**

- [ ] Caja negra: análisis de sistemas desplegados sin código fuente
- [ ] Alcanzabilidad para Go, PyPI, Maven, crates.io y Packagist
- [ ] PoM — validación ofensiva opcional en sandboxes

### Uso responsable

PiM es una herramienta **defensiva**, pero solo debe usarse sobre sistemas
propios o con **autorización expresa** de su titular. Analizar sistemas de
terceros sin permiso puede constituir delito (en Perú, Ley N.º 30096 de Delitos
Informáticos, y normativa equivalente en otros países). Los autores no se
responsabilizan por usos no autorizados.

Ver también [docs/security.md](docs/security.md).

### Sobre el nombre

**PiM** significa *Potential-vulnerability Intelligence Mapper*: mapea
vulnerabilidades **potenciales** (no confirmadas por explotación) con ayuda de
agentes de **inteligencia** artificial.

El nombre también tiene un guiño al quechua: *pi* significa "¿quién?", y el
sufijo *-m* marca algo que se afirma con evidencia directa. Son las dos ideas de
la herramienta: preguntarse **quién** podría entrar y **sustentar** cada
hallazgo.

### Autor

**Miguel Angel Llusca Surco** · [LinkedIn](https://www.linkedin.com/in/miguel-angel-llusca-surco/)

### Contribuir

El proyecto está en etapa temprana. Las ideas, la revisión de la arquitectura y
los issues son bienvenidos.

### Licencia

PiM se distribuye bajo la [Licencia Pública General Affero de GNU v3.0](LICENSE) (AGPL-3.0).
`pim licenses` muestra los avisos del código y los datos de terceros que incluye.

<div align="center">
<br/>
<img src="assets/icon.svg" width="40" alt="PiM"/>
<br/>
<sub>Made in Peru · Hecho en Perú</sub>
</div>
