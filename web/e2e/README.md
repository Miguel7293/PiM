# Prueba de humo de la interfaz (Playwright)

Recorre la interfaz completa en un navegador real contra un `pim serve` real,
sin red: el espejo de vulnerabilidades sale del fixture
`testdata/e2e/mirror/mirror.json`.

## Ejecutar

```
cd web
npm ci
npm run build      # pim embebe web/dist: compílalo antes
npm run test:e2e
```

Requisitos: Go en el `PATH` y Microsoft Edge o Google Chrome instalado.
**No se descargan navegadores** (no ejecutes `npx playwright install`).

## Otra máquina

- Usa Edge por defecto (`channel: 'msedge'`). Para usar Chrome:
  `PIM_E2E_CHANNEL=chrome npm run test:e2e` (PowerShell:
  `$env:PIM_E2E_CHANNEL='chrome'; npm run test:e2e`).
- Para probar un binario ya compilado en vez de compilar `./cmd/pim`:
  `PIM_E2E_BIN=/ruta/a/pim`. Ese binario debe llevar embebida la UI.
- Si `npm ci` intenta descargar navegadores en un entorno sin red, define
  `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`.

## Qué hace

1. `global-setup.ts` crea una carpeta temporal y la usa como `PIM_DATA_DIR`
   para cada proceso de `pim`. Allí carga el fixture con
   `go run ./internal/e2e/load` y guarda una clave de prueba (para comprobar
   que Ajustes nunca la muestra). Luego arranca `pim serve` en un puerto libre
   de `127.0.0.1` y lee de su salida la URL con el token.
2. `smoke.spec.ts` recorre los escenarios en orden: dashboard vacío, nueva
   evaluación de `testdata/e2e/juice-shop` con progreso en vivo, dashboard,
   hallazgos, rutas, informes, ajustes, acceso sin token, y cambio a inglés
   y tema claro. Después, `usage.spec.ts` evalúa `usage-app/`, un proyecto
   pequeño con código que nunca se instala ni se ejecuta: uso en el código,
   informe a 375, 768 y 1280 px, y evaluación sin leer el código.
   Por último, `validation.spec.ts` guarda en esa evaluación, con
   `go run ./web/e2e/results`, tres resultados de comprobación inventados (no
   ejecuta ninguna comprobación) y revisa la lista, el filtro, el detalle y el
   informe.
3. Cada prueba falla si la página pide algo a un origen distinto del de
   `pim serve` (`fixtures.ts`).
4. `global-teardown.ts` detiene el servidor y borra la carpeta temporal.

Las capturas de cada pantalla, el HTML descargado, las trazas y el informe
quedan en `web/e2e/.results/`, que está fuera de git. Para ver el informe:
`npx playwright show-report e2e/.results/report`.
