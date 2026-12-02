# AI models · Modelos de IA

[English](#english) · [Español](#español)

---

## English

### What the model does in v1

PiM works **without any AI model**: findings, statuses, scores, attack paths
and coverage all come from deterministic rules over the local mirror and the
structure graph. In v1 a model is consulted by a single agent, the
**verifier**, and only as a **second opinion**:

- Only findings that the rules already marked **supported** and whose severity
  is **critical** or **high** are sent, at most **20 per scan**, with a
  **30-second** limit per call.
- The answer is stored as evidence of kind `model` (`likely`, `unlikely` or
  `inconclusive`, plus a short reason). It **never changes the status** of a
  finding.
- An answer that mentions a vulnerability or weakness identifier absent from
  the input is discarded, and an unavailable model yields `inconclusive`.

What is sent: package name, version, vulnerability ID, aliases, advisory
summary and the evidence lines (kind, source and detail). Absolute paths are
replaced with `[path]`, and evidence locations are never sent. Source code is
never sent.

### `models.json`

`pim serve` reads `$PIM_MODELS`, or `$PIM_DATA_DIR/models.json` when that is
unset; **Settings** in the web UI edits the same file and the next scan uses
it. `pim scan` uses a model only with `--models FILE` (or `PIM_MODELS`).

```json
{
  "models": {
    "claude": {
      "provider": "anthropic",
      "model": "MODEL_ID",
      "key_env": "ANTHROPIC_API_KEY"
    },
    "gpt": {
      "provider": "openai",
      "model": "MODEL_ID",
      "key_env": "OPENAI_API_KEY"
    },
    "local": {
      "provider": "ollama",
      "model": "MODEL_TAG",
      "timeout_seconds": 120
    }
  },
  "agents": {
    "default": ["local"],
    "verifier": ["claude", "gpt", "local"]
  },
  "cooldown_seconds": 60
}
```

Replace `MODEL_ID` / `MODEL_TAG` with the model your provider or your Ollama
installation offers.

#### `models` — one entry per configured model

| Field | Required | Meaning |
|---|---|---|
| `provider` | yes | `anthropic` (Messages API), `openai` (OpenAI or any server with the same chat completions API) or `ollama` |
| `model` | yes | Model name sent to the provider |
| `base_url` | no | Endpoint root. Defaults: `https://api.anthropic.com`, `https://api.openai.com`, `http://localhost:11434`. `http` or `https`, without user, query or fragment |
| `key_env` | `anthropic`: yes · `openai`: optional · `ollama`: not allowed | **Name** of the variable that holds the key, never the key itself |
| `max_tokens` | no | Anthropic only; default 4096 |
| `timeout_seconds` | no | Per-request timeout; default 60 |
| `max_response_bytes` | no | Response size cap; default 4 MiB |

#### `agents` — model per agent, in failover order

Each key is an agent name and its value an ordered list of model names. The
`default` list is **required** and is used by any agent without its own entry.
In v1 only `verifier` consults a model, so `verifier` (or `default`) is the
list that matters; other agent names are accepted for future use.

#### `cooldown_seconds`

How long a model that answered "rate limited" (HTTP 429) is skipped. Default
60.

#### Validation

- Unknown fields are rejected, and the file is limited to 1 MiB.
- A field named like a secret (`key`, `api_key`, `token`, `secret`,
  `password`, `authorization`, `bearer`…) is rejected: keys go in the
  encrypted store, referenced by `key_env`.
- Errors never quote the file's values.

### Failover

For each call the verifier's list is tried in order:

- **Move on to the next model** on: timeout, network error, rate limit (which
  also starts the cooldown), server error (HTTP 5xx) or missing key.
- **Stop** on: another HTTP error status (e.g. 401, 400) or an invalid
  response; these are configuration problems that another model would not fix.
- Models in cooldown are skipped. When every model fails, the finding gets an
  `inconclusive` opinion and the scan continues.
- Redirects are never followed, so keys and prompts stay at the configured
  endpoint.

### Keys

Store keys encrypted, never in `models.json`:

```sh
printf '%s' "$KEY" | pim secrets set ANTHROPIC_API_KEY
```

or paste them in **Settings → API keys** (write-only: the UI shows only
whether a key is configured). The encrypted store takes precedence over the
environment. `pim serve` reads from the environment only `ANTHROPIC_API_KEY`
and `OPENAI_API_KEY`, so a configuration cannot point `key_env` at an
arbitrary process variable.

### Security rules of the settings API

Whoever holds the session token must not be able to send a key, or the data
a scan summarizes, to a server of their choice. So a configuration saved
through **Settings** (`PUT /api/settings/models`) must follow these rules, and
the **Test** button applies them too:

1. A model with `key_env` must use its provider's key — `ANTHROPIC_API_KEY`
   for `anthropic`, `OPENAI_API_KEY` for `openai` — and **no `base_url`**: keys
   only go to the provider's official endpoint.
2. A model without a key may set `base_url` only to a **loopback** host
   (`127.0.0.1`, `localhost` or `::1`), e.g. a local Ollama or an
   OpenAI-compatible local server.

A `models.json` edited by hand is trusted and not held to these rules (for
example, an internal gateway). The **Test** button sends the fixed prompt
"Reply with the single word OK." with a 15-second limit and reports only
whether it worked.

### Local models: orientative hardware

> [!NOTE]
> These figures are **orientative**, not measured by this project. They are
> common rules of thumb for 4-bit quantized models (e.g. Ollama's default
> tags); actual needs depend on the model, quantization, context length and
> runtime.

| Model size | Memory (RAM or VRAM), orientative | Notes |
|---|---|---|
| ~3–4 B parameters | 4–6 GB | Runs on CPU; weakest second opinions |
| ~7–8 B | 8 GB | Reasonable minimum on a laptop |
| ~13–14 B | 12–16 GB | Better JSON adherence |
| ~30–34 B | 24–32 GB | Practical with a GPU of 24 GB |
| ~70 B | 48 GB or more | Workstation or server GPU |

On CPU expect calls of tens of seconds: raise `timeout_seconds` (the verifier
still caps each call at 30 seconds). Because the opinion never changes a
status, a weak local model costs you quality of the explanation, not
correctness of the findings.

---

## Español

### Qué hace el modelo en la v1

PiM funciona **sin ningún modelo de IA**: hallazgos, estados, puntuaciones,
rutas de ataque y cobertura salen de reglas deterministas sobre el espejo
local y el grafo de estructura. En la v1 consulta un modelo un único agente,
el **verificador**, y solo como **segunda opinión**:

- Solo se envían los hallazgos que las reglas ya marcaron como **con
  sustento** (`supported`) y de severidad **crítica** o **alta**, como máximo
  **20 por escaneo**, con un límite de **30 segundos** por llamada.
- La respuesta se guarda como evidencia de tipo `model` (`likely`, `unlikely`
  o `inconclusive`, más una razón breve). **Nunca cambia el estado** del
  hallazgo.
- Se descarta una respuesta que mencione un identificador de vulnerabilidad o
  debilidad ausente de la entrada, y un modelo no disponible da
  `inconclusive`.

Qué se envía: nombre del paquete, versión, ID de la vulnerabilidad, alias,
resumen del aviso y las líneas de evidencia (tipo, fuente y detalle). Las
rutas absolutas se sustituyen por `[path]` y la ubicación de la evidencia
nunca se envía. El código fuente nunca se envía.

### `models.json`

`pim serve` lee `$PIM_MODELS`, o `$PIM_DATA_DIR/models.json` si no está
definida; **Ajustes** en la interfaz web edita ese mismo archivo y el
siguiente escaneo lo usa. `pim scan` usa un modelo solo con `--models ARCHIVO`
(o `PIM_MODELS`).

```json
{
  "models": {
    "claude": {
      "provider": "anthropic",
      "model": "ID_DEL_MODELO",
      "key_env": "ANTHROPIC_API_KEY"
    },
    "gpt": {
      "provider": "openai",
      "model": "ID_DEL_MODELO",
      "key_env": "OPENAI_API_KEY"
    },
    "local": {
      "provider": "ollama",
      "model": "ETIQUETA_DEL_MODELO",
      "timeout_seconds": 120
    }
  },
  "agents": {
    "default": ["local"],
    "verifier": ["claude", "gpt", "local"]
  },
  "cooldown_seconds": 60
}
```

Sustituye `ID_DEL_MODELO` / `ETIQUETA_DEL_MODELO` por el modelo que ofrezca
tu proveedor o tu instalación de Ollama.

#### `models` — una entrada por modelo configurado

| Campo | Obligatorio | Significado |
|---|---|---|
| `provider` | sí | `anthropic` (API Messages), `openai` (OpenAI o cualquier servidor con la misma API de chat completions) u `ollama` |
| `model` | sí | Nombre del modelo que se envía al proveedor |
| `base_url` | no | Raíz del endpoint. Por defecto: `https://api.anthropic.com`, `https://api.openai.com`, `http://localhost:11434`. `http` o `https`, sin usuario, query ni fragmento |
| `key_env` | `anthropic`: sí · `openai`: opcional · `ollama`: no permitido | **Nombre** de la variable que guarda la clave, nunca la clave |
| `max_tokens` | no | Solo Anthropic; por defecto 4096 |
| `timeout_seconds` | no | Tiempo máximo por petición; por defecto 60 |
| `max_response_bytes` | no | Tamaño máximo de la respuesta; por defecto 4 MiB |

#### `agents` — modelo por agente, en orden de failover

Cada clave es un nombre de agente y su valor una lista ordenada de modelos.
La lista `default` es **obligatoria** y la usa cualquier agente sin entrada
propia. En la v1 solo `verifier` consulta un modelo, así que la lista que
importa es `verifier` (o `default`); otros nombres de agente se aceptan para
uso futuro.

#### `cooldown_seconds`

Cuánto tiempo se salta un modelo que respondió "límite de peticiones"
(HTTP 429). Por defecto 60.

#### Validación

- Se rechazan los campos desconocidos, y el archivo se limita a 1 MiB.
- Se rechaza un campo con nombre de secreto (`key`, `api_key`, `token`,
  `secret`, `password`, `authorization`, `bearer`…): las claves van en el
  almacén cifrado, referidas por `key_env`.
- Los errores nunca citan valores del archivo.

### Failover

En cada llamada se prueba la lista del verificador en orden:

- **Pasa al siguiente modelo** ante: tiempo agotado, error de red, límite de
  peticiones (que además inicia el enfriamiento), error del servidor
  (HTTP 5xx) o clave ausente.
- **Se detiene** ante: otro código HTTP de error (p. ej. 401, 400) o una
  respuesta inválida; son problemas de configuración que otro modelo no
  arreglaría.
- Se saltan los modelos en enfriamiento. Si todos fallan, el hallazgo recibe
  una opinión `inconclusive` y el escaneo continúa.
- Nunca se siguen redirecciones, así las claves y los prompts no salen del
  endpoint configurado.

### Claves

Guarda las claves cifradas, nunca en `models.json`:

```sh
printf '%s' "$CLAVE" | pim secrets set ANTHROPIC_API_KEY
```

o pégalas en **Ajustes → Claves de API** (solo escritura: la interfaz solo
muestra si la clave está configurada). El almacén cifrado tiene prioridad
sobre el entorno. `pim serve` solo lee del entorno `ANTHROPIC_API_KEY` y
`OPENAI_API_KEY`, para que una configuración no pueda apuntar `key_env` a una
variable cualquiera del proceso.

### Reglas de seguridad de la API de ajustes

Quien tenga el token de sesión no debe poder enviar una clave, ni los datos
que resume un escaneo, a un servidor de su elección. Por eso una
configuración guardada desde **Ajustes** (`PUT /api/settings/models`) debe
cumplir estas reglas, que también aplica el botón **Probar**:

1. Un modelo con `key_env` debe usar la clave de su proveedor —
   `ANTHROPIC_API_KEY` para `anthropic`, `OPENAI_API_KEY` para `openai` — y
   **sin `base_url`**: las claves solo van al endpoint oficial del proveedor.
2. Un modelo sin clave solo puede fijar `base_url` a un host de **loopback**
   (`127.0.0.1`, `localhost` o `::1`), p. ej. un Ollama local o un servidor
   local compatible con OpenAI.

Un `models.json` editado a mano se considera de confianza y no está sujeto a
estas reglas (por ejemplo, una pasarela interna). El botón **Probar** envía
el prompt fijo "Reply with the single word OK." con un límite de 15 segundos
y solo informa si funcionó.

### Modelos locales: hardware orientativo

> [!NOTE]
> Estas cifras son **orientativas**, no medidas por este proyecto. Son reglas
> prácticas habituales para modelos cuantizados a 4 bits (p. ej. las
> etiquetas por defecto de Ollama); la necesidad real depende del modelo, la
> cuantización, la longitud de contexto y el runtime.

| Tamaño del modelo | Memoria (RAM o VRAM), orientativa | Notas |
|---|---|---|
| ~3–4 B parámetros | 4–6 GB | Corre en CPU; las segundas opiniones más débiles |
| ~7–8 B | 8 GB | Mínimo razonable en un portátil |
| ~13–14 B | 12–16 GB | Mejor apego al formato JSON |
| ~30–34 B | 24–32 GB | Práctico con una GPU de 24 GB |
| ~70 B | 48 GB o más | GPU de estación de trabajo o servidor |

En CPU espera llamadas de decenas de segundos: sube `timeout_seconds` (el
verificador igual limita cada llamada a 30 segundos). Como la opinión nunca
cambia un estado, un modelo local débil te cuesta calidad en la explicación,
no corrección en los hallazgos.
