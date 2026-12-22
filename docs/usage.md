# Usage · Uso

[English](#english) · [Español](#español)

---

## English

PiM is a single binary, `pim`. Run `pim help` (or `pim` with no arguments) to
print the command summary. CLI messages are in Spanish; reports can be
produced in Spanish or English (`--lang`).

### Data directory

Every command that stores something uses the data directory:

| File | Contents |
|---|---|
| `pim.db` | SQLite mirror of OSV, NVD, KEV and EPSS, plus the scans run from the web UI |
| `secret.key` | 32-byte encryption key of the secret store — **back it up separately** |
| `secrets.json` | API keys encrypted with AES-256-GCM |
| `models.json` | AI model configuration read by `pim serve` (see [ai-models.md](ai-models.md)) |

> [!IMPORTANT]
> `PIM_DATA_DIR` overrides the default: `%LOCALAPPDATA%\PiM` on Windows,
> `~/Library/Application Support/PiM` on macOS, or `$XDG_DATA_HOME/pim`
> (otherwise `~/.local/share/pim`) on Linux. `pim version` shows the data
> directory and key path.

### Commands

#### `pim version`

Prints the version, commit and build date embedded at build time. Takes no
arguments.

#### `pim licenses`

Prints the name, version, license and full license text of the third-party code,
fonts and data inside the binary. Works offline, without the data directory.
Takes no arguments.

#### `pim mirror update`

Downloads the public vulnerability databases into the local mirror. No data
about your projects is sent: only public files are downloaded.

| Flag | Default | Meaning |
|---|---|---|
| `--db PATH` | `$PIM_DATA_DIR/pim.db` | Mirror database file |
| `--ecosystem LIST` | `Go,npm,PyPI,Maven,crates.io,Packagist` | OSV ecosystems to download, by their exact OSV name (case-sensitive) |
| `--source LIST` | `osv,nvd,kev,epss` | Sources to update, in that order; no duplicates |
| `--osv-url URL` | OSV public bucket | Override the OSV download base URL (internal mirror) |
| `--nvd-url URL` | NVD API 2.0 | Override the NVD API URL |
| `--kev-url URL` | CISA KEV JSON feed | Override the KEV feed URL |
| `--epss-url URL` | EPSS daily CSV | Override the EPSS CSV URL |

The OSV download is about 300 MB for the six ecosystems (approximate sizes
of each archive in December 2026). `pim mirror update --help` prints them:

```
Uso: pim mirror update [--db PATH] [--ecosystem LISTA] [--source osv,nvd,kev,epss]
  --source osv descarga todos los ecosistemas OSV (~300 MB en total):
    Go ~13 MB, npm ~225 MB, PyPI ~39 MB, Maven ~11 MB, crates.io ~4 MB, Packagist ~12 MB
  --ecosystem limita la lista; p. ej. --source osv --ecosystem PyPI descarga solo PyPI
```

(`--help` then ends with `pim: flag: help requested` and exit code 1.)

For each source it prints `NAME: actualizado (DURATION)` or
`NAME: error (DURATION)` and stops at the first failure. An unknown name in
`--ecosystem` is refused before anything is downloaded. An NVD API key, if
stored as `NVD_API_KEY` (see `pim secrets`) or exported in the environment,
is sent only to the NVD API to raise its rate limit.

```sh
pim mirror update                                    # everything
pim mirror update --source osv                       # only OSV, all six ecosystems
pim mirror update --source osv --ecosystem PyPI,Maven
pim mirror update --source kev,epss                  # quick refresh of KEV and EPSS
```

A scan of an ecosystem that is not in the mirror reports the gap
"ecosystem not mirrored" and `pim scan` asks you to run `pim mirror update`.

Advisories that OSV has withdrawn (duplicates, mistakes, retractions) are not
stored, so they are never reported. **Mirrors downloaded with v1.1.1 or
earlier** still contain them and do not record which ones they are: after
upgrading, run `pim mirror update --source osv` once. The old mirror keeps
working until then, but it can report withdrawn advisories. Saved scans do not
change; scan again to refresh them.

The web UI can also update the mirrors from **Settings**; in v1.1 its OSV
update covers only Go and npm, so use `pim mirror update` for the other
ecosystems.

#### `pim scan TARGET`

Runs the full analysis on a local directory (or directly on one of its
manifests) and writes the report. `TARGET` must come **before** the flags.

Recognized manifests, looked up in the top folder of `TARGET` only:

| Ecosystem | Manifest | Read next to it |
|---|---|---|
| Go | `go.mod` | The packages under the module root |
| npm | `package.json` | `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock` (the first one present) |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` | `pyproject.toml` (name and console scripts). Only the most preferred one in the folder is used, in this order |
| Maven | `gradle.lockfile`, `pom.xml` | `settings.gradle(.kts)` and `build.gradle(.kts)` for a lockfile. A lockfile replaces a `pom.xml` in the same folder |
| crates.io | `Cargo.toml` | `Cargo.lock` |
| Packagist | `composer.json` | `composer.lock` |

Manifests of different ecosystems in one folder are all analyzed. A target
with none of them fails with `no recognized manifest` (the API answers
`target has no recognized manifest`). What each manifest leaves unevaluated
is listed in the [README](../README.md#supported-in-v11).

| Flag | Default | Meaning |
|---|---|---|
| `--db PATH` | `$PIM_DATA_DIR/pim.db` | Mirror database file |
| `--scope TEXT` | `analisis estatico local de TARGET` | Authorized scope written in the report |
| `--format md\|json\|html` | `md` | Report format |
| `--out FILE` | stdout | Write the report to a file (mode 0600) |
| `--models FILE` | `$PIM_MODELS` | Model configuration for the verifier's optional second opinion; without it no model is used |
| `--lang es\|en` | `es` | Report language |
| `--no-source` | off | Do not read the project's code. The use of npm findings is then `unknown` |

Agent progress (`[agent] event`) is printed to stderr. PiM also warns on
stderr when the NVD, KEV or EPSS mirror is empty, or when an ecosystem was
not mirrored, so that you run `pim mirror update` first.

The JSON format contains the report plus the `paths` (ranked attack paths) and
`coverage` (ATT&CK tactics) fields.

```sh
pim scan ./my-app
pim scan ./my-app --format html --lang en --out report.html
pim scan ./my-app/package.json --format json --scope "staging repo, ticket SEC-42"
pim scan ./my-app --no-source                        # without reading the code
```

##### Use in the code

For npm findings, the scan also reads the project's code and says whether it uses
the vulnerable package or function. The code is read on this machine, never run,
and not sent to any model. The end of stderr has a summary (in Spanish):

```
uso en el codigo (28 hallazgos npm): function_used 4, package_used 9, via_dependency 5, not_found 2, unknown 8
not_found no significa "seguro": solo que no se vio ningun uso en el codigo
```

In the Markdown and HTML reports, a table counts the findings by use, and each
finding has a **Use in the code** entry with the explanation, the function, the
dependency that brings the package and the lines, when known. In the JSON they
are in the optional `usage` field of the finding:

| Text in the report | `usage.state` | What to do |
|---|---|---|
| Uses the vulnerable function | `function_used` | Review it first: look at the lines given |
| Uses the package | `package_used` | Read the advisory and check whether your use is affected |
| Comes through another dependency | `via_dependency` | See whether updating that dependency brings a fixed version |
| Could not be determined | `unknown` | Read the reason. Treat it as a possible use |
| No use seen (this does not mean it is safe) | `not_found` | Update it anyway: the search can miss uses |

The other fields of `usage` are `function`, `via`, `locations` (`file` and
`line`, up to 20), `locations_total` (only if there are more) and `reason`.
Findings of other ecosystems, and scans saved with earlier versions, have no
`usage`.

The use changes neither the status nor the priority. States, reasons and known
limits are in
[how-it-works.md](how-it-works.md#use-in-the-projects-code-npm); what is read and
kept, in [security.md](security.md#source-code-analysis).

#### `pim secrets <set|list|delete|rotate|keypath> [--dir PATH]`

Manages the encrypted secret store (`--dir` defaults to the data directory). Names must match `^[A-Z][A-Z0-9_]{0,63}$`.

| Subcommand | Effect |
|---|---|
| `set NAME` | Reads the value **from a pipe** (an interactive terminal is refused, so the key is never echoed) and stores it encrypted |
| `list` | Prints the stored names, never the values |
| `delete NAME` | Removes a secret (deleting a missing one is not an error) |
| `rotate` | Generates a new key and re-encrypts every value |
| `keypath` | Prints the path of `secret.key`, the file you must back up |

```sh
printf '%s' "$ANTHROPIC_API_KEY" | pim secrets set ANTHROPIC_API_KEY
pim secrets list
pim secrets keypath
```

```powershell
Get-Content .\nvd-key.txt | pim secrets set NVD_API_KEY
```

#### `pim serve`

Starts the local web interface and its API. It prints one line with the URL
to open, which carries a fresh session token in the fragment:

```
http://127.0.0.1:8787/#token=<64 hex characters>
```

The token changes every time the server starts. Stop the server with Ctrl+C.
`pim serve` takes no flags; it is configured with the environment variables
below.

#### `pim help`

Prints the command summary.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (including `pim help` and `pim` with no arguments) |
| `1` | Runtime error: missing target, no recognized manifest, invalid flag value, mirror or network error, invalid model configuration… The message is printed to stderr as `pim: …` |
| `2` | Usage error: unknown command, unknown `--lang`, invalid `secrets` subcommand or arguments |

### Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `PIM_DATA_DIR` | all | Data directory (see above). Empty: per-user default |
| `PIM_ADDR` | `serve` | Listen address. Empty: `127.0.0.1:8787`; a bare `:PORT` also binds to `127.0.0.1`. Any host other than `127.0.0.1`, `localhost` or `::1` is refused unless `PIM_ALLOW_REMOTE=1` |
| `PIM_ALLOW_REMOTE` | `serve` | `1` allows a non-loopback `PIM_ADDR` (needed inside a container) and prints a warning. Any other value is ignored |
| `PIM_MODELS` | `scan`, `serve` | Path of the model configuration. `scan`: default of `--models` (unset means no model). `serve`: defaults to `$PIM_DATA_DIR/models.json` |
| `NVD_API_KEY` | `mirror update`, web mirror update | Optional NVD API key. The encrypted store takes precedence over the environment |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` | `scan`, `serve` | Provider keys, referenced from `models.json` by `key_env`. The encrypted store takes precedence; `pim serve` reads only these two names from the environment |

Variables used only by the test suite (`PIM_E2E_DB`, `PIM_E2E_UPDATE`) are
described in `testdata/e2e/juice-shop/SOURCE.md`.

### Web interface

After `pim serve`, open the printed URL. The interface offers:

- **Dashboard** of the selected project.
- **New scan** (`/scans/new`): starts a scan of a local path on the machine
  that runs `pim serve`, from a single form. The "Use configured model"
  checkbox is unchecked by default. "Read the code of the project" is checked by
  default; uncheck it for the same effect as `--no-source`.
- **Activity**: live progress of each agent and the list of past scans.
- **Findings**: filterable list with evidence, scores and techniques. For npm,
  "Use in your code" is a filter, a sort order and a section of each finding with
  the function and the lines.
- **Attack paths** (`/paths`): the ranked paths as chains of steps; the attack
  graph and a table are alternative views.
- **Settings**: models and failover, API keys (write-only), mirror status and
  update.

The report of a scan is also available from the API at
`GET /api/scans/{id}/report?format=md|json|html&lang=es|en` (with the session
token as `Authorization: Bearer`), and from the **Reports** page.

`POST /api/scans` accepts an optional `source` field: `false` starts the scan
without reading the project's code. If it is left out, the code is read:

```json
{"target": "/src/my-app", "authorized": true, "source": false}
```

---

## Español

PiM es un único binario, `pim`. Ejecuta `pim help` (o `pim` sin argumentos)
para ver el resumen de comandos. Los mensajes de la CLI están en español; los
informes pueden generarse en español o en inglés (`--lang`).

### Directorio de datos

Todo comando que guarda algo usa el directorio de datos:

| Archivo | Contenido |
|---|---|
| `pim.db` | Espejo SQLite de OSV, NVD, KEV y EPSS, y los escaneos lanzados desde la interfaz web |
| `secret.key` | Llave de cifrado de 32 bytes del almacén de secretos — **respáldala por separado** |
| `secrets.json` | Claves de API cifradas con AES-256-GCM |
| `models.json` | Configuración de modelos de IA que lee `pim serve` (ver [ai-models.md](ai-models.md)) |

> [!IMPORTANT]
> `PIM_DATA_DIR` cambia el valor por defecto: `%LOCALAPPDATA%\PiM` en
> Windows, `~/Library/Application Support/PiM` en macOS, o
> `$XDG_DATA_HOME/pim` (si no, `~/.local/share/pim`) en Linux.
> `pim version` muestra el directorio de datos y la ruta de la llave.

### Comandos

#### `pim version`

Muestra la versión, el commit y la fecha de compilación incrustados al
compilar. No admite argumentos.

#### `pim licenses`

Muestra el nombre, la versión, la licencia y su texto completo de cada
componente de terceros incluido en el binario: código, fuentes y datos. Funciona
sin red y sin el directorio de datos. No admite argumentos.

#### `pim mirror update`

Descarga las bases públicas de vulnerabilidades al espejo local. No se envía
ningún dato de tus proyectos: solo se descargan archivos públicos.

| Flag | Por defecto | Significado |
|---|---|---|
| `--db RUTA` | `$PIM_DATA_DIR/pim.db` | Archivo de la base del espejo |
| `--ecosystem LISTA` | `Go,npm,PyPI,Maven,crates.io,Packagist` | Ecosistemas OSV a descargar, con su nombre exacto de OSV (distingue mayúsculas) |
| `--source LISTA` | `osv,nvd,kev,epss` | Fuentes a actualizar, en ese orden; sin duplicados |
| `--osv-url URL` | bucket público de OSV | Cambia la URL base de descarga de OSV (espejo interno) |
| `--nvd-url URL` | API 2.0 de NVD | Cambia la URL de la API de NVD |
| `--kev-url URL` | feed JSON de CISA KEV | Cambia la URL del feed de KEV |
| `--epss-url URL` | CSV diario de EPSS | Cambia la URL del CSV de EPSS |

La descarga de OSV ocupa unos 300 MB para los seis ecosistemas (tamaños
aproximados de cada archivo en diciembre de 2026). `pim mirror update --help`
los muestra:

```
Uso: pim mirror update [--db PATH] [--ecosystem LISTA] [--source osv,nvd,kev,epss]
  --source osv descarga todos los ecosistemas OSV (~300 MB en total):
    Go ~13 MB, npm ~225 MB, PyPI ~39 MB, Maven ~11 MB, crates.io ~4 MB, Packagist ~12 MB
  --ecosystem limita la lista; p. ej. --source osv --ecosystem PyPI descarga solo PyPI
```

(`--help` termina después con `pim: flag: help requested` y código de salida 1.)

Por cada fuente imprime `NOMBRE: actualizado (DURACIÓN)` o
`NOMBRE: error (DURACIÓN)` y se detiene en el primer fallo. Un nombre
desconocido en `--ecosystem` se rechaza antes de descargar nada. La clave de
la API de NVD, si está guardada como `NVD_API_KEY` (ver `pim secrets`) o
exportada en el entorno, se envía solo a la API de NVD para subir su límite
de peticiones.

```sh
pim mirror update                                    # todo
pim mirror update --source osv                       # solo OSV, los seis ecosistemas
pim mirror update --source osv --ecosystem PyPI,Maven
pim mirror update --source kev,epss                  # refresco rápido de KEV y EPSS
```

Escanear un ecosistema que no está en el espejo deja el hueco "ecosystem not
mirrored" y `pim scan` pide ejecutar `pim mirror update`.

Los avisos que OSV ha retirado (duplicados, erróneos, retractados) no se
guardan, así que nunca se informan. **Los espejos descargados con la v1.1.1 o
anterior** todavía los contienen y no registran cuáles son: después de
actualizar PiM, ejecuta una vez `pim mirror update --source osv`. Hasta
entonces el espejo antiguo sigue funcionando, pero puede informar de avisos
retirados. Los escaneos guardados no cambian; vuelve a escanear para
actualizarlos.

La interfaz web también puede actualizar los espejos desde **Ajustes**; en la
v1.1 su actualización de OSV solo cubre Go y npm, así que usa
`pim mirror update` para los demás ecosistemas.

#### `pim scan OBJETIVO`

Ejecuta el análisis completo sobre un directorio local (o directamente sobre
uno de sus manifiestos) y escribe el informe. `OBJETIVO` va **antes** de los
flags.

Manifiestos reconocidos, buscados solo en la carpeta superior de `OBJETIVO`:

| Ecosistema | Manifiesto | Lo que se lee a su lado |
|---|---|---|
| Go | `go.mod` | Los paquetes bajo la raíz del módulo |
| npm | `package.json` | `package-lock.json`, `pnpm-lock.yaml` o `yarn.lock` (el primero presente) |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` | `pyproject.toml` (nombre y scripts de consola). Solo se usa el preferido de la carpeta, en este orden |
| Maven | `gradle.lockfile`, `pom.xml` | `settings.gradle(.kts)` y `build.gradle(.kts)` con el lockfile. Un lockfile sustituye a un `pom.xml` de la misma carpeta |
| crates.io | `Cargo.toml` | `Cargo.lock` |
| Packagist | `composer.json` | `composer.lock` |

Se analizan todos los manifiestos de ecosistemas distintos de una carpeta. Un
objetivo sin ninguno falla con `no recognized manifest` (la API responde
`target has no recognized manifest`). Lo que cada manifiesto deja sin evaluar
está en el [README](../README.md#soportado-en-la-v11).

| Flag | Por defecto | Significado |
|---|---|---|
| `--db RUTA` | `$PIM_DATA_DIR/pim.db` | Archivo de la base del espejo |
| `--scope TEXTO` | `analisis estatico local de OBJETIVO` | Alcance autorizado que figura en el informe |
| `--format md\|json\|html` | `md` | Formato del informe |
| `--out ARCHIVO` | stdout | Escribe el informe en un archivo (modo 0600) |
| `--models ARCHIVO` | `$PIM_MODELS` | Configuración de modelos para la segunda opinión opcional del verificador; sin ella no se usa ningún modelo |
| `--lang es\|en` | `es` | Idioma del informe |
| `--no-source` | desactivado | No leer el código del proyecto. El uso de los hallazgos de npm queda como `unknown` |

El progreso de los agentes (`[agente] evento`) se imprime en stderr. PiM
también avisa por stderr si el espejo de NVD, KEV o EPSS está vacío, o si un
ecosistema no está en el espejo, para que ejecutes antes `pim mirror update`.

El formato JSON contiene el informe más los campos `paths` (rutas de ataque
ordenadas) y `coverage` (tácticas de ATT&CK).

```sh
pim scan ./mi-app
pim scan ./mi-app --format html --lang en --out informe.html
pim scan ./mi-app/package.json --format json --scope "repo de staging, ticket SEC-42"
pim scan ./mi-app --no-source                        # sin leer el código
```

##### Uso en el código

En los hallazgos de npm, el escaneo también lee el código del proyecto y dice si
usa el paquete o la función vulnerable. El código se lee en este equipo, nunca se
ejecuta y no se envía a ningún modelo. Al final de stderr hay un resumen:

```
uso en el codigo (28 hallazgos npm): function_used 4, package_used 9, via_dependency 5, not_found 2, unknown 8
not_found no significa "seguro": solo que no se vio ningun uso en el codigo
```

En los informes Markdown y HTML, una tabla cuenta los hallazgos por uso, y cada
hallazgo tiene un apartado **Uso en el código** con la explicación, la función,
la dependencia que trae el paquete y las líneas, si se conocen. En el JSON están
en el campo opcional `usage` del hallazgo:

| Texto en el informe | `usage.state` | Qué hacer |
|---|---|---|
| Usa la función vulnerable | `function_used` | Revísalo primero: mira las líneas indicadas |
| Usa el paquete | `package_used` | Lee el aviso y comprueba si tu uso está afectado |
| Llega por otra dependencia | `via_dependency` | Mira si actualizar esa dependencia trae una versión corregida |
| No se pudo saber | `unknown` | Lee el motivo. Trátalo como un posible uso |
| No se vio uso (no significa que sea seguro) | `not_found` | Actualízalo igualmente: la búsqueda puede omitir usos |

Los demás campos de `usage` son `function`, `via`, `locations` (`file` y `line`,
hasta 20), `locations_total` (solo si hay más) y `reason`. Los hallazgos de otros
ecosistemas y los escaneos guardados con versiones anteriores no tienen `usage`.

El uso no cambia ni el estado ni la prioridad. Los estados, los motivos y los
límites conocidos están en
[how-it-works.md](how-it-works.md#uso-en-el-código-del-proyecto-npm); qué se lee y
qué se guarda, en [security.md](security.md#análisis-del-código-fuente).

#### `pim secrets <set|list|delete|rotate|keypath> [--dir RUTA]`

Gestiona el almacén cifrado de secretos (`--dir` por defecto es
el directorio de datos). Los nombres deben cumplir
`^[A-Z][A-Z0-9_]{0,63}$`.

| Subcomando | Efecto |
|---|---|
| `set NOMBRE` | Lee el valor **desde una tubería** (se rechaza una terminal interactiva, así la clave nunca se muestra) y lo guarda cifrado |
| `list` | Muestra los nombres guardados, nunca los valores |
| `delete NOMBRE` | Elimina un secreto (borrar uno inexistente no es error) |
| `rotate` | Genera una llave nueva y vuelve a cifrar todos los valores |
| `keypath` | Muestra la ruta de `secret.key`, el archivo que debes respaldar |

```sh
printf '%s' "$ANTHROPIC_API_KEY" | pim secrets set ANTHROPIC_API_KEY
pim secrets list
pim secrets keypath
```

```powershell
Get-Content .\nvd-key.txt | pim secrets set NVD_API_KEY
```

#### `pim serve`

Inicia la interfaz web local y su API. Imprime una línea con la URL a abrir,
que lleva un token de sesión nuevo en el fragmento:

```
http://127.0.0.1:8787/#token=<64 caracteres hexadecimales>
```

El token cambia cada vez que arranca el servidor. Detén el servidor con
Ctrl+C. `pim serve` no admite flags; se configura con las variables de entorno
de abajo.

#### `pim help`

Muestra el resumen de comandos.

### Códigos de salida

| Código | Significado |
|---|---|
| `0` | Éxito (incluye `pim help` y `pim` sin argumentos) |
| `1` | Error de ejecución: falta el objetivo, no hay manifiesto reconocido, valor de flag inválido, error del espejo o de red, configuración de modelos inválida… El mensaje sale por stderr como `pim: …` |
| `2` | Error de uso: comando desconocido, `--lang` desconocido, subcomando o argumentos de `secrets` inválidos |

### Variables de entorno

| Variable | La usa | Significado |
|---|---|---|
| `PIM_DATA_DIR` | todos | Directorio de datos (ver arriba). Vacía: directorio por usuario por defecto |
| `PIM_ADDR` | `serve` | Dirección de escucha. Vacía: `127.0.0.1:8787`; un `:PUERTO` solo también se enlaza a `127.0.0.1`. Cualquier host distinto de `127.0.0.1`, `localhost` o `::1` se rechaza salvo con `PIM_ALLOW_REMOTE=1` |
| `PIM_ALLOW_REMOTE` | `serve` | `1` permite un `PIM_ADDR` fuera de loopback (necesario dentro de un contenedor) e imprime una advertencia. Cualquier otro valor se ignora |
| `PIM_MODELS` | `scan`, `serve` | Ruta de la configuración de modelos. `scan`: valor por defecto de `--models` (sin definir, no hay modelo). `serve`: por defecto `$PIM_DATA_DIR/models.json` |
| `NVD_API_KEY` | `mirror update`, actualización desde la web | Clave opcional de la API de NVD. El almacén cifrado tiene prioridad sobre el entorno |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` | `scan`, `serve` | Claves de proveedor, referidas desde `models.json` con `key_env`. El almacén cifrado tiene prioridad; `pim serve` solo lee del entorno estos dos nombres |

Las variables que solo usa la batería de tests (`PIM_E2E_DB`,
`PIM_E2E_UPDATE`) se describen en `testdata/e2e/juice-shop/SOURCE.md`.

### Interfaz web

Tras `pim serve`, abre la URL impresa. La interfaz ofrece:

- **Panel** del proyecto seleccionado.
- **Nueva evaluación** (`/scans/new`): lanza el escaneo de una ruta local de la
  máquina donde corre `pim serve`, desde un solo formulario. La casilla "Usar
  modelo configurado" está desmarcada por defecto. "Leer el código del proyecto"
  está marcada por defecto; desmárcala para el mismo efecto que `--no-source`.
- **Actividad**: progreso en vivo de cada agente y lista de escaneos previos.
- **Hallazgos**: lista filtrable con evidencia, puntuaciones y técnicas. En npm,
  "Uso en tu código" es un filtro, un orden y una sección de cada hallazgo con la
  función y las líneas.
- **Rutas de ataque** (`/paths`): las rutas ordenadas, como cadenas de pasos; el
  grafo de ataque y una tabla son vistas alternativas.
- **Ajustes**: modelos y failover, claves de API (solo escritura), estado y
  actualización de los espejos.

El informe de un escaneo también se obtiene desde la API con
`GET /api/scans/{id}/report?format=md|json|html&lang=es|en` (con el token de
sesión como `Authorization: Bearer`), y desde la página **Informes**.

`POST /api/scans` acepta un campo opcional `source`: con `false`, el escaneo no
lee el código del proyecto. Si se omite, lo lee:

```json
{"target": "/src/mi-app", "authorized": true, "source": false}
```
