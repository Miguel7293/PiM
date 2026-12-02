package api

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Miguel7293/PiM/web"
)

// Config holds what the handler needs besides the web UI.
type Config struct {
	// Token is the session token every /api/ request must present as
	// "Authorization: Bearer <token>". Empty rejects every API request.
	Token string
	// API serves the routes under /api/ once a request has passed the
	// checks; nil answers them with 404.
	API http.Handler
	// Settings serves /api/settings and below, behind the same checks as
	// API; nil leaves those paths to API.
	Settings http.Handler
	// AllowRemote permits binding to an address other than loopback, as a
	// container needs; "pim serve" sets it only when PIM_ALLOW_REMOTE=1.
	AllowRemote bool
	// Warn receives the warning printed when AllowRemote is used; nil
	// discards it.
	Warn io.Writer
}

// ErrRemoteAddr means the address is not on loopback and Config.AllowRemote
// is not set.
var ErrRemoteAddr = errors.New("PIM_ADDR must be 127.0.0.1, localhost or ::1; set PIM_ALLOW_REMOTE=1 to bind elsewhere")

// NewServer constructs an HTTP server ready to start with Serve. An empty
// addr defaults to 127.0.0.1:8787; a port without a host also binds to
// loopback. Callers may pass os.Getenv("PIM_ADDR") as addr. Any other host
// is refused with ErrRemoteAddr unless cfg.AllowRemote is set.
func NewServer(addr string, cfg Config) (*http.Server, error) {
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}
	if host == "" {
		addr = net.JoinHostPort("127.0.0.1", port)
	} else if !loopbackNames[strings.ToLower(host)] {
		if !cfg.AllowRemote {
			return nil, ErrRemoteAddr
		}
		if cfg.Warn != nil {
			fmt.Fprintf(cfg.Warn, "ADVERTENCIA: PIM_ALLOW_REMOTE=1: la API escucha en %s, fuera de loopback, y queda expuesta a la red.\n"+
				"Publica el puerto solo como 127.0.0.1:%s (por ejemplo, docker run -p 127.0.0.1:%s:%s); nunca en 0.0.0.0.\n", addr, port, port, port)
		}
	}

	// Dist returns a nil FS on error; the API still serves and the UI handler
	// answers with a page explaining how to build the UI.
	ui, _ := web.Dist()

	server := &http.Server{
		Addr:              addr,
		Handler:           newHandler(ui, cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Event streams lift this deadline for themselves.
		WriteTimeout:   60 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	unused := &unusedConns{conns: map[net.Conn]bool{}}
	server.ConnState = unused.track
	server.RegisterOnShutdown(unused.closeAll)
	return server, nil
}

// unusedConns tracks connections that have not sent a request yet. Shutdown
// counts them as busy until they are 5 seconds old, and clients open such
// connections routinely (a transport dialing a spare one, a browser
// preconnecting), so stopping the server would stall for seconds.
type unusedConns struct {
	mu    sync.Mutex
	conns map[net.Conn]bool
}

func (u *unusedConns) track(c net.Conn, state http.ConnState) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if state == http.StateNew {
		u.conns[c] = true
	} else {
		delete(u.conns, c)
	}
}

// closeAll runs once Shutdown has closed the listeners, so no new
// connection can arrive; a request that was about to start is refused, as
// Shutdown would refuse it anyway.
func (u *unusedConns) closeAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for c := range u.conns {
		_ = c.Close()
		delete(u.conns, c)
	}
}

func newHandler(ui fs.FS, cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	api := cfg.API
	if api == nil {
		api = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "not found")
		})
	}
	if cfg.Settings != nil {
		settings, rest := cfg.Settings, api
		api = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/settings" || strings.HasPrefix(r.URL.Path, "/api/settings/") {
				settings.ServeHTTP(w, r)
				return
			}
			rest.ServeHTTP(w, r)
		})
	}
	mux.Handle("GET /", uiHandler{files: ui})
	guarded := requireToken(cfg.Token, limitBody(api))
	// /api is routed before the mux, whose "GET /" would otherwise claim
	// API paths for other methods' 405 answers.
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			guarded.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	return securityHeaders(checkHost(checkOrigin(root)))
}
