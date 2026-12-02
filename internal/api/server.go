package api

import (
	"io/fs"
	"net"
	"net/http"
	"time"

	"github.com/Miguel7293/PiM/web"
)

// NewServer constructs an HTTP server ready to start with ListenAndServe.
// An empty addr defaults to 127.0.0.1:8787; a port without a host also
// binds to loopback. Callers may pass os.Getenv("PIM_ADDR") as addr.
func NewServer(addr string) *http.Server {
	if addr == "" {
		addr = "127.0.0.1:8787"
	} else if host, port, err := net.SplitHostPort(addr); err == nil && host == "" {
		addr = net.JoinHostPort("127.0.0.1", port)
	}

	// Dist returns a nil FS on error; the API still serves and the UI handler
	// answers with a page explaining how to build the UI.
	ui, _ := web.Dist()

	return &http.Server{
		Addr:              addr,
		Handler:           newHandler(ui),
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func newHandler(ui fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("GET /", uiHandler{files: ui})
	return securityHeaders(mux)
}
