# Install · Instalación

[English](#english) · [Español](#español)

---

## English

Each release on GitHub ships one binary per platform (`pim-windows-amd64.exe`,
`pim-linux-amd64`, `pim-linux-arm64`, `pim-darwin-arm64`), a `SHA256SUMS`
file, and a container image at `ghcr.io/miguel7293/pim` for `linux/amd64`
and `linux/arm64`.

### Verify a release

Download the binary and `SHA256SUMS` into the same folder, then check the
hash:

```sh
sha256sum --ignore-missing -c SHA256SUMS          # Linux
shasum -a 256 --ignore-missing -c SHA256SUMS      # macOS
```

```powershell
# Windows: compare with the line for your file in SHA256SUMS
(Get-FileHash -Algorithm SHA256 .\pim-windows-amd64.exe).Hash.ToLower()
```

The checksum proves the download is intact. To prove the binary was built by
this repository's release workflow from the tagged commit, verify its build
provenance attestation with the [GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify pim-linux-amd64 --owner Miguel7293
```

The same works for the image:

```sh
gh attestation verify oci://ghcr.io/miguel7293/pim:1.1.0 --owner Miguel7293
```

The command fails if the file or image was not produced by a workflow in the
`Miguel7293` account. Releases are reproducible: `scripts/build.sh` and
`scripts/build.ps1` give the same `SHA256SUMS` for the same tag, and the
release workflow refuses to publish otherwise.

### Run the container image

Image tags are the version without the leading `v` (`1.1.0`) and `latest`
for the newest stable release.

```sh
docker run -d --name pim \
  -p 127.0.0.1:8787:8787 \
  -v pim-data:/data \
  ghcr.io/miguel7293/pim:1.1.0
docker logs pim
```

> [!IMPORTANT]
> Publish the port **only on loopback** (`-p 127.0.0.1:8787:8787`) and keep
> the host port at 8787. See [security.md](security.md#docker).

`docker logs pim` prints a line like `http://0.0.0.0:8787/#token=…`. Open it
in your browser as `http://127.0.0.1:8787/#token=…` (same token). A new token
is generated each time the container starts.

The volume at `/data` is the data directory: it holds the mirror, the scans,
`models.json` and the encrypted secrets with their key, so back it up as
described in [security.md](security.md). The image runs as a non-root user
(uid 65532) and has no shell; run other commands through the binary:

```sh
docker exec pim /pim mirror update
docker exec -i pim /pim secrets set NVD_API_KEY     # reads the value from stdin
```

---

## Español

Cada release en GitHub publica un binario por plataforma
(`pim-windows-amd64.exe`, `pim-linux-amd64`, `pim-linux-arm64`,
`pim-darwin-arm64`), un archivo `SHA256SUMS` y una imagen de contenedor en
`ghcr.io/miguel7293/pim` para `linux/amd64` y `linux/arm64`.

### Verificar una release

Descarga el binario y `SHA256SUMS` en la misma carpeta y comprueba el hash:

```sh
sha256sum --ignore-missing -c SHA256SUMS          # Linux
shasum -a 256 --ignore-missing -c SHA256SUMS      # macOS
```

```powershell
# Windows: compáralo con la línea de tu archivo en SHA256SUMS
(Get-FileHash -Algorithm SHA256 .\pim-windows-amd64.exe).Hash.ToLower()
```

El checksum prueba que la descarga está íntegra. Para probar que el binario
lo compiló el workflow de release de este repositorio a partir del commit
etiquetado, verifica su atestación de procedencia con la
[CLI de GitHub](https://cli.github.com/):

```sh
gh attestation verify pim-linux-amd64 --owner Miguel7293
```

Lo mismo sirve para la imagen:

```sh
gh attestation verify oci://ghcr.io/miguel7293/pim:1.1.0 --owner Miguel7293
```

El comando falla si el archivo o la imagen no salieron de un workflow de la
cuenta `Miguel7293`. Las releases son reproducibles: `scripts/build.sh` y
`scripts/build.ps1` dan el mismo `SHA256SUMS` para la misma etiqueta, y el
workflow de release no publica si no coinciden.

### Ejecutar la imagen de contenedor

Las etiquetas de la imagen son la versión sin la `v` inicial (`1.1.0`) y
`latest` para la release estable más reciente.

```sh
docker run -d --name pim \
  -p 127.0.0.1:8787:8787 \
  -v pim-data:/data \
  ghcr.io/miguel7293/pim:1.1.0
docker logs pim
```

> [!IMPORTANT]
> Publica el puerto **solo en loopback** (`-p 127.0.0.1:8787:8787`) y deja el
> puerto del host en 8787. Ver [security.md](security.md#docker-1).

`docker logs pim` muestra una línea como `http://0.0.0.0:8787/#token=…`.
Ábrela en el navegador como `http://127.0.0.1:8787/#token=…` (el mismo
token). Cada arranque del contenedor genera un token nuevo.

El volumen en `/data` es el directorio de datos: guarda el espejo, las
evaluaciones, `models.json` y los secretos cifrados con su llave, así que
respáldalo como explica [security.md](security.md). La imagen corre con un
usuario no root (uid 65532) y no tiene shell; ejecuta otros comandos a través
del binario:

```sh
docker exec pim /pim mirror update
docker exec -i pim /pim secrets set NVD_API_KEY     # lee el valor de stdin
```
