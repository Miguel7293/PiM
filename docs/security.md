# Security · Seguridad

[English](#english) · [Español](#español)

---

## English

### Threat model (summary)

PiM runs on the operator's own machine and holds sensitive material: a map of
the vulnerabilities of your projects and, optionally, AI provider keys. The
design assumes that **other local processes and web pages open in the same
browser are not trusted**, and that the operator is.

| Threat | Mitigation in v1.1 |
|---|---|
| Another machine on the network reaches the API | The server binds to `127.0.0.1:8787` by default and **refuses** any non-loopback `PIM_ADDR` unless `PIM_ALLOW_REMOTE=1`, which prints a warning |
| A local process or a web page calls the API | Every `/api/` request needs `Authorization: Bearer <token>`. The token is 32 random bytes, new on every `pim serve`, compared in constant time |
| The token leaks through logs, history or Referer | It travels in the URL **fragment** (`#token=…`), which the browser never sends to the server. The UI removes it from the address bar and keeps it in memory and `sessionStorage`, never in `localStorage` |
| DNS rebinding (a foreign domain resolving to 127.0.0.1) | The `Host` header must be `127.0.0.1`, `localhost` or `::1` **with the listening port**; anything else gets 403 |
| Cross-site requests (CSRF) | A request with an `Origin` other than this same origin, or with `Sec-Fetch-Site: cross-site`/`same-site`, gets 403 |
| Script injection or framing of the UI | Strict `Content-Security-Policy` (`'self'` only, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |
| Oversized requests | Body size limit on `/api/`, header limit (64 KiB) and server timeouts |
| A scan target that makes Windows authenticate to a remote host | UNC and device paths (`\\host\share`, `//host/share`, `\\?\…`) are refused before touching the file system; intermediate links are resolved locally, remote destinations and Windows rooted paths without a volume are rejected, and the resolved target is used by the CLI and API; manifest files must be regular files, symlinks are rejected, and reads are limited to 4 MiB (64 MiB for package-lock.json). Target reads use os.OpenRoot, Unix file opens are nonblocking, and Go source reads are limited to 64 KiB |
| A hostile manifest or lockfile in the scanned project (huge files, deep nesting, XML entities, links that lead elsewhere) | Every manifest has a read cap (4 MiB by default; 2 MiB for `pom.xml`; 64 MiB for npm, Python, `Cargo.lock` and `composer.lock` lockfiles; 1 MiB for Gradle scripts) and an oversized file is refused, not truncated. Parsers never use the network and never run anything: a remote Maven `<parent>`, an imported BOM, `requirements.txt` includes (`-r`, `-c`) and URL requirements are recorded as coverage gaps, never fetched or opened. Siblings are read only through the scan target's `os.OpenRoot`, so nothing outside that folder is read. `pom.xml` with entity declarations is refused. Requirement URLs are copied into the report as written (defanged, e.g. `hxxps://`), **including any credentials in them**: do not scan manifests with embedded tokens, or rotate them |
| A token holder exfiltrates keys or findings through the model settings | Keys only go to the provider's official endpoint and keyless `base_url` must be loopback (see [ai-models.md](ai-models.md#security-rules-of-the-settings-api)). The API never returns key values and never reads arbitrary environment variables |
| Keys at rest | Encrypted (see below) |

`GET /healthz` and the static UI files are served without a token; they
contain no data.

**Out of scope in v1.1:** multi-user access, TLS (not needed on loopback), and a
compromised operator account: a process running as your user can read
`secret.key` and `pim.db`.

### Docker

The image sets `PIM_ADDR=0.0.0.0:8787` and `PIM_ALLOW_REMOTE=1` because a
container must listen on its own interface. **Publish the port only on
loopback**:

```sh
docker run -p 127.0.0.1:8787:8787 …    # correct
docker run -p 8787:8787 …              # exposes PiM to your network: do not
```

Keep the host port equal to 8787: the `Host` check compares the port.

### Secrets and key backup

- API keys are stored in `secrets.json`, each encrypted with **AES-256-GCM**,
  its own random nonce, and its name as associated data (values cannot be
  swapped between names).
- The encryption key is `secret.key` (32 random bytes) in the same data
  directory. Files are written atomically with mode 0600. On Windows that mode
  only sets the read-only attribute: protection depends on the directory ACLs,
  so keep `PIM_DATA_DIR` inside your user profile.
- **Back up `secret.key` separately** from `secrets.json` (`pim secrets
  keypath` prints its path). Without it the stored keys cannot be recovered:
  PiM refuses to create a new key while encrypted data exists.
- `pim secrets rotate` re-encrypts everything with a new key; an interrupted
  rotation is completed or rolled back on the next start.
- `pim secrets set` refuses to read from an interactive terminal, so the key
  is never echoed; the UI's key fields are write-only.

### What data leaves your machine, and when

| When | Destination | What is sent |
|---|---|---|
| `pim mirror update` (or Settings → mirrors) | OSV bucket, NVD API, CISA KEV feed, EPSS CSV (or the URLs you override) | Ordinary download requests. **No project data.** The NVD key, if configured, only to the NVD API |
| A scan with a **cloud** model configured | Anthropic or OpenAI (official endpoints) | For each supported critical/high finding (max. 20 per scan): package, version, vulnerability ID, aliases, advisory summary and evidence details, with absolute paths replaced by `[path]`. Never source code, never evidence locations |
| A scan with a **local** model | Your loopback endpoint (e.g. Ollama) | The same, without leaving the machine |
| **Test** in Settings | The model being tested | The fixed prompt "Reply with the single word OK." |
| A scan with no model configured (the `pim scan` default) | Nobody | Nothing |

The mirror is queried offline: matching your dependencies against
vulnerabilities never involves the network.

### Source code analysis

For npm findings, PiM reads the project's code to say whether it uses the
vulnerable package or function. The code is treated as hostile: it is parsed,
never run, and nothing is downloaded. The result is informative and changes
neither the status nor the priority of a finding.

**What is read**, only inside the scan target and without following links or
junctions:

- JavaScript and TypeScript files, and scripts whose `#!` line runs Node.js,
  Bun or Deno.
- As text, looking only for package names: HTML pages, templates, stylesheets,
  shell scripts, Git hooks, CI workflows and tool settings such as `.babelrc`,
  including `.npmrc`. Values such as tokens are neither kept nor reported.
- `package.json`, `package-lock.json`, `pnpm-workspace.yaml` and `.gitignore`.
- The first 4 KiB of files without an extension (`.env` counts as one), to look
  for a `#!` line. The rest is read only if they are scripts.

**What is not read:** `node_modules`, `.git`, `bower_components`, and build
output such as `dist` when there is code outside it. Devices, FIFOs and
sockets are never read, and a file or folder replaced during the scan is
rejected.

**What is kept:** for each finding, a state, a reason code, the names of the
vulnerable function and of the direct dependency, and up to 20 relative paths
with a line number. They are stored with the scan and appear in its reports.
The code itself is never stored, written to logs or events, or sent to a model.
The paths and lines are not sent to a model either.

**Limits.** Reaching one gives `unknown`, never `not_found`:

| Limit | Value |
|---|---|
| Source file · configuration file or stylesheet | 1 MiB · 4 MiB |
| Files · total size · folder entries · depth | 20,000 · 256 MiB · 500,000 · 64 |
| Time per file · for reading all the sources | 15 s · 10 min |
| Memory of the parser per file (two large files at once) | 512 MiB |
| Memory of the results | about 256 MiB |

A cancelled scan stops between files and between steps. A single
`package-lock.json` is decoded in one step, which can take a few seconds near
its 64 MiB limit.

**How to turn it off:** `pim scan --no-source`, or the source code checkbox of a
new scan in the web interface. No source is opened and the use is `unknown`.

**Known limits of `not_found`.** It means that no use was seen, **not that the
project is safe**. It can be wrong when a package is used only:

- from a folder that is not read, such as code kept in `src/node_modules` or
  `bower_components`, or from an output folder that `.gitignore` lists or that
  only tools write;
- from a file format that PiM does not know, or a JSON or YAML file with an
  ordinary name that is not next to a `package.json`;
- by a command built while the program runs, as in ``exec(`npx ${name}`)``, or
  one that is written outside the project;
- by another package that loads it if it is installed, without declaring it. PiM
  knows only the most common cases, such as database drivers;
- in files that look like tests by their name or folder, which do not count.

Without a lockfile, or with those of Yarn and npm 6, PiM cannot know all that a
package loads, so any import of another package gives `unknown`.

### Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through the repository's GitHub *Security → Report a vulnerability*
form (private security advisory) or by contacting the author via
[LinkedIn](https://www.linkedin.com/in/miguel-angel-llusca-surco/). Include
the affected version (`pim version`), steps to reproduce and the impact you
expect. You will get an acknowledgement, and the fix will be coordinated
with you before any public disclosure.

---

## Español

### Modelo de amenazas (resumen)

PiM corre en la propia máquina del operador y maneja material sensible: un
mapa de las vulnerabilidades de tus proyectos y, opcionalmente, claves de
proveedores de IA. El diseño asume que **otros procesos locales y las páginas
web abiertas en el mismo navegador no son de confianza**, y que el operador
sí lo es.

| Amenaza | Mitigación en la v1.1 |
|---|---|
| Otra máquina de la red alcanza la API | El servidor escucha en `127.0.0.1:8787` por defecto y **rechaza** cualquier `PIM_ADDR` fuera de loopback salvo con `PIM_ALLOW_REMOTE=1`, que imprime una advertencia |
| Un proceso local o una página web llama a la API | Toda petición a `/api/` exige `Authorization: Bearer <token>`. El token son 32 bytes aleatorios, nuevo en cada `pim serve`, comparado en tiempo constante |
| El token se filtra por logs, historial o Referer | Viaja en el **fragmento** de la URL (`#token=…`), que el navegador nunca envía al servidor. La interfaz lo quita de la barra de direcciones y lo guarda en memoria y en `sessionStorage`, nunca en `localStorage` |
| DNS rebinding (un dominio ajeno que resuelve a 127.0.0.1) | La cabecera `Host` debe ser `127.0.0.1`, `localhost` o `::1` **con el puerto de escucha**; cualquier otra recibe 403 |
| Peticiones entre sitios (CSRF) | Una petición con un `Origin` distinto del propio, o con `Sec-Fetch-Site: cross-site`/`same-site`, recibe 403 |
| Inyección de scripts o incrustar la interfaz | `Content-Security-Policy` estricta (solo `'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` |
| Peticiones desmesuradas | Límite de tamaño del cuerpo en `/api/`, de cabeceras (64 KiB) y tiempos máximos del servidor |
| Un objetivo de escaneo que hace que Windows se autentique ante un host remoto | Las rutas UNC y de dispositivo (`\\host\share`, `//host/share`, `\\?\…`) se rechazan antes de tocar el sistema de archivos; se resuelven los enlaces simbólicos y puntos de reanálisis intermedios, se rechazan los destinos remotos y las rutas Windows con raíz sin volumen, y la CLI y la API usan el objetivo resuelto; los manifiestos deben ser archivos regulares, se rechazan los enlaces simbólicos y la lectura se limita a 4 MiB (64 MiB para package-lock.json). Las lecturas del objetivo usan os.OpenRoot, las aperturas en Unix son no bloqueantes y las de archivos Go se limitan a 64 KiB |
| Un manifiesto o lockfile hostil en el proyecto escaneado (archivos enormes, anidamiento profundo, entidades XML, enlaces que llevan a otro sitio) | Cada manifiesto tiene un tope de lectura (4 MiB por defecto; 2 MiB para `pom.xml`; 64 MiB para los lockfiles de npm, Python, `Cargo.lock` y `composer.lock`; 1 MiB para los scripts de Gradle) y un archivo que lo supera se rechaza, no se trunca. Los parsers nunca usan la red ni ejecutan nada: un `<parent>` remoto de Maven, un BOM importado, las inclusiones de `requirements.txt` (`-r`, `-c`) y los requisitos por URL quedan como huecos de cobertura, nunca se descargan ni se abren. Los archivos vecinos se leen solo a través del `os.OpenRoot` del objetivo, así que no se lee nada fuera de esa carpeta. Se rechaza un `pom.xml` con declaraciones de entidades. Las URL de los requisitos se copian en el informe tal como están escritas (neutralizadas, p. ej. `hxxps://`), **incluidas las credenciales que contengan**: no escanees manifiestos con tokens incrustados, o rótalos |
| Quien tiene el token exfiltra claves o hallazgos mediante la configuración de modelos | Las claves solo van al endpoint oficial del proveedor y un `base_url` sin clave debe ser loopback (ver [ai-models.md](ai-models.md#reglas-de-seguridad-de-la-api-de-ajustes)). La API nunca devuelve valores de claves ni lee variables de entorno arbitrarias |
| Claves en reposo | Cifradas (ver abajo) |

`GET /healthz` y los archivos estáticos de la interfaz se sirven sin token;
no contienen datos.

**Fuera del alcance de la v1.1:** acceso multiusuario, TLS (innecesario en
loopback) y una cuenta del operador comprometida: un proceso que corre con tu
usuario puede leer `secret.key` y `pim.db`.

### Docker

La imagen fija `PIM_ADDR=0.0.0.0:8787` y `PIM_ALLOW_REMOTE=1` porque un
contenedor debe escuchar en su propia interfaz. **Publica el puerto solo en
loopback**:

```sh
docker run -p 127.0.0.1:8787:8787 …    # correcto
docker run -p 8787:8787 …              # expone PiM a tu red: no lo hagas
```

Mantén el puerto del host en 8787: la comprobación de `Host` compara el
puerto.

### Secretos y respaldo de la llave

- Las claves de API se guardan en `secrets.json`, cada una cifrada con
  **AES-256-GCM**, su propio nonce aleatorio y su nombre como dato asociado
  (no se pueden intercambiar valores entre nombres).
- La llave de cifrado es `secret.key` (32 bytes aleatorios), en el mismo
  directorio de datos. Los archivos se escriben de forma atómica con modo
  0600. En Windows ese modo solo activa el atributo de solo lectura: la
  protección depende de las ACL del directorio, así que mantén `PIM_DATA_DIR`
  dentro de tu perfil de usuario.
- **Respalda `secret.key` por separado** de `secrets.json` (`pim secrets
  keypath` muestra su ruta). Sin ella las claves guardadas no se pueden
  recuperar: PiM se niega a crear una llave nueva mientras haya datos
  cifrados.
- `pim secrets rotate` vuelve a cifrar todo con una llave nueva; una rotación
  interrumpida se completa o se deshace en el siguiente arranque.
- `pim secrets set` se niega a leer de una terminal interactiva, así la clave
  nunca se muestra; los campos de claves de la interfaz son de solo escritura.

### Qué datos salen de tu máquina, y cuándo

| Cuándo | Destino | Qué se envía |
|---|---|---|
| `pim mirror update` (o Ajustes → espejos) | Bucket de OSV, API de NVD, feed de CISA KEV, CSV de EPSS (o las URL que cambies) | Peticiones de descarga normales. **Ningún dato del proyecto.** La clave de NVD, si existe, solo a la API de NVD |
| Un escaneo con un modelo **en la nube** | Anthropic u OpenAI (endpoints oficiales) | Por cada hallazgo con sustento crítico/alto (máx. 20 por escaneo): paquete, versión, ID de la vulnerabilidad, alias, resumen del aviso y detalle de la evidencia, con las rutas absolutas sustituidas por `[path]`. Nunca código fuente ni ubicaciones de evidencia |
| Un escaneo con un modelo **local** | Tu endpoint de loopback (p. ej. Ollama) | Lo mismo, sin salir de la máquina |
| **Probar** en Ajustes | El modelo que se prueba | El prompt fijo "Reply with the single word OK." |
| Un escaneo sin modelo configurado (lo normal en `pim scan`) | Nadie | Nada |

El espejo se consulta offline: cruzar tus dependencias con las
vulnerabilidades nunca usa la red.

### Análisis del código fuente

En los hallazgos de npm, PiM lee el código del proyecto para decir si usa el
paquete o la función vulnerable. El código se trata como hostil: se analiza,
nunca se ejecuta, y no se descarga nada. El resultado es informativo y no cambia
ni el estado ni la prioridad de un hallazgo.

**Qué se lee**, solo dentro del objetivo del escaneo y sin seguir enlaces ni
junctions:

- Archivos JavaScript y TypeScript, y los scripts cuya línea `#!` ejecuta
  Node.js, Bun o Deno.
- Como texto, buscando solo nombres de paquetes: páginas HTML, plantillas, hojas
  de estilo, scripts de shell, hooks de Git, flujos de CI y ajustes de
  herramientas como `.babelrc`, incluido `.npmrc`. Los valores, como los tokens,
  ni se guardan ni se muestran.
- `package.json`, `package-lock.json`, `pnpm-workspace.yaml` y `.gitignore`.
- Los primeros 4 KiB de los archivos sin extensión (`.env` cuenta como uno), para
  buscar una línea `#!`. El resto solo se lee si son scripts.

**Qué no se lee:** `node_modules`, `.git`, `bower_components` y las salidas de
compilación como `dist` cuando hay código fuera de ellas. Nunca se leen
dispositivos, FIFO ni sockets, y se rechaza un archivo o carpeta reemplazado
durante el escaneo.

**Qué se guarda:** por cada hallazgo, un estado, un código de motivo, los nombres
de la función vulnerable y de la dependencia directa, y hasta 20 rutas relativas
con su número de línea. Se guardan con el escaneo y aparecen en sus informes. El
código nunca se guarda, ni se escribe en logs o eventos, ni se envía a un modelo.
Las rutas y las líneas tampoco se envían a un modelo.

**Límites.** Alcanzar uno da `unknown`, nunca `not_found`:

| Límite | Valor |
|---|---|
| Archivo de código · de configuración u hoja de estilo | 1 MiB · 4 MiB |
| Archivos · tamaño total · entradas de carpetas · profundidad | 20 000 · 256 MiB · 500 000 · 64 |
| Tiempo por archivo · para leer todo el código | 15 s · 10 min |
| Memoria del analizador por archivo (dos archivos grandes a la vez) | 512 MiB |
| Memoria de los resultados | unos 256 MiB |

Un escaneo cancelado se detiene entre archivos y entre pasos. Un
`package-lock.json` se decodifica en un solo paso, que puede tardar unos segundos
cerca de su límite de 64 MiB.

**Cómo desactivarlo:** `pim scan --no-source`, o la casilla del código fuente de
un escaneo nuevo en la interfaz web. No se abre ningún código y el uso queda como
`unknown`.

**Límites conocidos de `not_found`.** Significa que no se vio ningún uso, **no que
el proyecto sea seguro**. Puede equivocarse cuando un paquete se usa solo:

- desde una carpeta que no se lee, como código guardado en `src/node_modules` o
  `bower_components`, o desde una carpeta de salida que figura en `.gitignore` o
  que solo escriben herramientas;
- desde un formato de archivo que PiM no conoce, o un JSON o YAML con un nombre
  corriente que no está junto a un `package.json`;
- con un comando construido durante la ejecución, como en
  ``exec(`npx ${name}`)``, o escrito fuera del proyecto;
- por otro paquete que lo carga si está instalado, sin declararlo. PiM solo conoce
  los casos más comunes, como los controladores de bases de datos;
- en archivos que parecen pruebas por su nombre o carpeta, que no cuentan.

Sin lockfile, o con los de Yarn y npm 6, PiM no puede saber todo lo que carga un
paquete, así que cualquier importación de otro paquete da `unknown`.

### Cómo reportar una vulnerabilidad

Por favor **no abras un issue público** para problemas de seguridad.
Repórtalos en privado mediante el formulario *Security → Report a
vulnerability* del repositorio en GitHub (aviso de seguridad privado) o
contactando al autor por
[LinkedIn](https://www.linkedin.com/in/miguel-angel-llusca-surco/). Incluye
la versión afectada (`pim version`), los pasos para reproducirlo y el impacto
que esperas. Recibirás un acuse de recibo, y la corrección se coordinará
contigo antes de cualquier divulgación pública.
