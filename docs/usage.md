# Usage · Uso

[English](#english) · [Español](#español)

---

## English

PiM is a single binary, `pim`. Run `pim help` (or `pim` with no arguments) to
print the command summary. CLI messages are in Spanish; reports can be
produced in Spanish or English (`--lang`).

### Data directory

Every command that stores something uses the directory in `PIM_DATA_DIR`:

| File | Contents |
|---|---|
| `pim.db` | SQLite mirror of OSV, NVD, KEV and EPSS, plus the scans run from the web UI |
| `secret.key` | 32-byte encryption key of the secret store — **back it up separately** |
| `secrets.json` | API keys encrypted with AES-256-GCM |
| `models.json` | AI model configuration read by `pim serve` (see [ai-models.md](ai-models.md)) |

> [!IMPORTANT]
> When `PIM_DATA_DIR` is unset, these files are created in the **current
> directory**. Set it to a fixed directory inside your user profile so the
> mirror, the key and the secrets are always the same ones.

### Commands

#### `pim version`

Prints the version, commit and build date embedded at build time. Takes no
arguments.

#### `pim mirror update`

Downloads the public vulnerability databases into the local mirror. No data
about your projects is sent: only public files are downloaded.

| Flag | Default | Meaning |
|---|---|---|
| `--db PATH` | `$PIM_DATA_DIR/pim.db` | Mirror database file |
| `--ecosystem LIST` | `Go,npm` | OSV ecosystems to download (only `Go` and `npm` are accepted) |
| `--source LIST` | `osv,nvd,kev,epss` | Sources to update, in that order; no duplicates |
| `--osv-url URL` | OSV public bucket | Override the OSV download base URL (internal mirror) |
| `--nvd-url URL` | NVD API 2.0 | Override the NVD API URL |
| `--kev-url URL` | CISA KEV JSON feed | Override the KEV feed URL |
| `--epss-url URL` | EPSS daily CSV | Override the EPSS CSV URL |

For each source it prints `NAME: actualizado (DURATION)` or
`NAME: error (DURATION)` and stops at the first failure. An NVD API key, if
stored as `NVD_API_KEY` (see `pim secrets`) or exported in the environment,
is sent only to the NVD API to raise its rate limit.

```sh
pim mirror update                      # everything
pim mirror update --source osv         # only OSV, Go and npm
pim mirror update --source kev,epss    # quick refresh of KEV and EPSS
```

The web UI can also update the mirrors from **Settings**.

#### `pim scan TARGET`

Runs the full analysis on a local directory (or directly on a `go.mod` or
`package.json`) and writes the report. `TARGET` must come **before** the flags.

| Flag | Default | Meaning |
|---|---|---|
| `--db PATH` | `$PIM_DATA_DIR/pim.db` | Mirror database file |
| `--scope TEXT` | `analisis estatico local de TARGET` | Authorized scope written in the report |
| `--format md\|json\|html` | `md` | Report format |
| `--out FILE` | stdout | Write the report to a file (mode 0600) |
| `--models FILE` | `$PIM_MODELS` | Model configuration for the verifier's optional second opinion; without it no model is used |
| `--lang es\|en` | `es` | Report language |

Agent progress (`[agent] event`) is printed to stderr. PiM also warns on
stderr when the NVD, KEV or EPSS mirror is empty, or when an ecosystem was
not mirrored, so that you run `pim mirror update` first.

The JSON format contains the report plus the `paths` (ranked attack paths) and
`coverage` (ATT&CK tactics) fields.

```sh
pim scan ./my-app
pim scan ./my-app --format html --lang en --out report.html
pim scan ./my-app/package.json --format json --scope "staging repo, ticket SEC-42"
```

#### `pim secrets <set|list|delete|rotate|keypath> [--dir PATH]`

Manages the encrypted secret store (`--dir` defaults to `PIM_DATA_DIR`, or the
current directory). Names must match `^[A-Z][A-Z0-9_]{0,63}$`.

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
| `PIM_DATA_DIR` | all | Data directory (see above). Empty: current directory |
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
  that runs `pim serve`.
- **Activity**: live progress of each agent and the list of past scans.
- **Findings**: filterable list with evidence, scores and techniques.
- **Attack paths** (`/paths`): the ranked paths over the attack graph.
- **Settings**: models and failover, API keys (write-only), mirror status and
  update.

The report of a scan is also available from the API at
`GET /api/scans/{id}/report?format=md|json|html&lang=es|en` (with the session
token as `Authorization: Bearer`). The **Reports** page is a placeholder in v1.

---

## Español

PiM es un único binario, `pim`. Ejecuta `pim help` (o `pim` sin argumentos)
para ver el resumen de comandos. Los mensajes de la CLI están en español; los
informes pueden generarse en español o en inglés (`--lang`).

### Directorio de datos

Todo comando que guarda algo usa el directorio de `PIM_DATA_DIR`:

| Archivo | Contenido |
|---|---|
| `pim.db` | Espejo SQLite de OSV, NVD, KEV y EPSS, y los escaneos lanzados desde la interfaz web |
| `secret.key` | Llave de cifrado de 32 bytes del almacén de secretos — **respáldala por separado** |
| `secrets.json` | Claves de API cifradas con AES-256-GCM |
| `models.json` | Configuración de modelos de IA que lee `pim serve` (ver [ai-models.md](ai-models.md)) |

> [!IMPORTANT]
> Si `PIM_DATA_DIR` no está definida, estos archivos se crean en el
> **directorio actual**. Fíjala a un directorio dentro de tu perfil de usuario
> para usar siempre el mismo espejo, la misma llave y los mismos secretos.

### Comandos

#### `pim version`

Muestra la versión, el commit y la fecha de compilación incrustados al
compilar. No admite argumentos.

#### `pim mirror update`

Descarga las bases públicas de vulnerabilidades al espejo local. No se envía
ningún dato de tus proyectos: solo se descargan archivos públicos.

| Flag | Por defecto | Significado |
|---|---|---|
| `--db RUTA` | `$PIM_DATA_DIR/pim.db` | Archivo de la base del espejo |
| `--ecosystem LISTA` | `Go,npm` | Ecosistemas OSV a descargar (solo se aceptan `Go` y `npm`) |
| `--source LISTA` | `osv,nvd,kev,epss` | Fuentes a actualizar, en ese orden; sin duplicados |
| `--osv-url URL` | bucket público de OSV | Cambia la URL base de descarga de OSV (espejo interno) |
| `--nvd-url URL` | API 2.0 de NVD | Cambia la URL de la API de NVD |
| `--kev-url URL` | feed JSON de CISA KEV | Cambia la URL del feed de KEV |
| `--epss-url URL` | CSV diario de EPSS | Cambia la URL del CSV de EPSS |

Por cada fuente imprime `NOMBRE: actualizado (DURACIÓN)` o
`NOMBRE: error (DURACIÓN)` y se detiene en el primer fallo. La clave de la API
de NVD, si está guardada como `NVD_API_KEY` (ver `pim secrets`) o exportada en
el entorno, se envía solo a la API de NVD para subir su límite de peticiones.

```sh
pim mirror update                      # todo
pim mirror update --source osv         # solo OSV, Go y npm
pim mirror update --source kev,epss    # refresco rápido de KEV y EPSS
```

La interfaz web también puede actualizar los espejos desde **Ajustes**.

#### `pim scan OBJETIVO`

Ejecuta el análisis completo sobre un directorio local (o directamente sobre
un `go.mod` o `package.json`) y escribe el informe. `OBJETIVO` va **antes** de
los flags.

| Flag | Por defecto | Significado |
|---|---|---|
| `--db RUTA` | `$PIM_DATA_DIR/pim.db` | Archivo de la base del espejo |
| `--scope TEXTO` | `analisis estatico local de OBJETIVO` | Alcance autorizado que figura en el informe |
| `--format md\|json\|html` | `md` | Formato del informe |
| `--out ARCHIVO` | stdout | Escribe el informe en un archivo (modo 0600) |
| `--models ARCHIVO` | `$PIM_MODELS` | Configuración de modelos para la segunda opinión opcional del verificador; sin ella no se usa ningún modelo |
| `--lang es\|en` | `es` | Idioma del informe |

El progreso de los agentes (`[agente] evento`) se imprime en stderr. PiM
también avisa por stderr si el espejo de NVD, KEV o EPSS está vacío, o si un
ecosistema no está en el espejo, para que ejecutes antes `pim mirror update`.

El formato JSON contiene el informe más los campos `paths` (rutas de ataque
ordenadas) y `coverage` (tácticas de ATT&CK).

```sh
pim scan ./mi-app
pim scan ./mi-app --format html --lang en --out informe.html
pim scan ./mi-app/package.json --format json --scope "repo de staging, ticket SEC-42"
```

#### `pim secrets <set|list|delete|rotate|keypath> [--dir RUTA]`

Gestiona el almacén cifrado de secretos (`--dir` por defecto es
`PIM_DATA_DIR`, o el directorio actual). Los nombres deben cumplir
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
| `PIM_DATA_DIR` | todos | Directorio de datos (ver arriba). Vacía: directorio actual |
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
- **Nuevo escaneo** (`/scans/new`): lanza el escaneo de una ruta local de la
  máquina donde corre `pim serve`.
- **Actividad**: progreso en vivo de cada agente y lista de escaneos previos.
- **Hallazgos**: lista filtrable con evidencia, puntuaciones y técnicas.
- **Rutas de ataque** (`/paths`): las rutas ordenadas sobre el grafo de ataque.
- **Ajustes**: modelos y failover, claves de API (solo escritura), estado y
  actualización de los espejos.

El informe de un escaneo también se obtiene desde la API con
`GET /api/scans/{id}/report?format=md|json|html&lang=es|en` (con el token de
sesión como `Authorization: Bearer`). La página **Informes** es un marcador de
posición en la v1.
