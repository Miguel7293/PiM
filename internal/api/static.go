package api

import (
	"bytes"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// securityHeaders applies to every response. The CSP allows nothing but the
// server's own origin, so the UI cannot load fonts, scripts or images from a
// CDN even by mistake.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "+
			"img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; "+
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

const notBuiltPage = `<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>PiM</title></head>
<body>
<h1>PiM</h1>
<p>La interfaz web no está compilada: ejecuta "npm run build" en web/ y vuelve a compilar PiM.</p>
<p lang="en">The web UI is not built: run "npm run build" in web/ and rebuild PiM.</p>
</body>
</html>
`

// uiHandler serves the compiled single-page app. Paths that are not files fall
// back to index.html so client-side routes (/findings, /scans/new) load the
// app; paths that look like files or API calls get a real 404 instead.
type uiHandler struct {
	files fs.FS // nil when the UI could not be opened
}

func (u uiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clean := path.Clean("/" + r.URL.Path)
	if clean == "/api" || strings.HasPrefix(clean, "/api/") || strings.HasPrefix(clean, "/healthz/") {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimPrefix(clean, "/")
	switch {
	case hidden(name):
		http.NotFound(w, r)
	case name == "" || name == "index.html":
		u.serveIndex(w, r)
	case u.serveFile(w, r, name):
	case path.Ext(name) != "":
		http.NotFound(w, r)
	default:
		u.serveIndex(w, r)
	}
}

// hidden reports whether any path segment starts with a dot (dist/.keep).
func hidden(name string) bool {
	for _, segment := range strings.Split(name, "/") {
		if strings.HasPrefix(segment, ".") {
			return true
		}
	}
	return false
}

func (u uiHandler) serveFile(w http.ResponseWriter, r *http.Request, name string) bool {
	if u.files == nil {
		return false
	}
	info, err := fs.Stat(u.files, name)
	if err != nil || info.IsDir() {
		return false
	}
	if strings.HasPrefix(name, "assets/") {
		// Vite puts a content hash in every file name under assets/.
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeFileFS(w, r, u.files, name)
	return true
}

func (u uiHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	var index []byte
	var err error
	if u.files != nil {
		index, err = fs.ReadFile(u.files, "index.html")
	}
	if u.files == nil || errors.Is(err, fs.ErrNotExist) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(notBuiltPage))
		return
	}
	if err != nil {
		http.Error(w, "read web UI index", http.StatusInternalServerError)
		return
	}
	http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index))
}
