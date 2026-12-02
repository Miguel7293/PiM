// Package settings serves the local API behind the settings screen: model
// configuration, encrypted API keys and the local vulnerability mirrors.
// Authentication and the other request checks are the caller's job (see
// package api). No handler logs request bodies or returns a secret value.
package settings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Miguel7293/PiM/internal/secrets"
	"github.com/Miguel7293/PiM/internal/store"
)

// Options configures a Service. Store, DBPath, Secrets and ModelsPath are
// required.
type Options struct {
	// Store receives mirror updates.
	Store *store.SQLiteStore
	// DBPath is Store's database file, read through a separate read-only
	// connection so status requests do not wait for a running update.
	DBPath string
	// Secrets holds the API keys.
	Secrets *secrets.Store
	// ModelsPath is the model configuration file the scan runner reads.
	ModelsPath string
	// Ecosystems are the OSV ecosystems to mirror (default Go and npm).
	Ecosystems []string
	// Source URLs; empty selects each client's public default. Tests point
	// them at local servers.
	OSVURL, NVDURL, KEVURL, EPSSURL string
	Now                             func() time.Time
}

// Service serves /api/settings. Call Close before closing Store.
type Service struct {
	store      *store.SQLiteStore
	db         *sql.DB
	secrets    *secrets.Store
	modelsPath string
	ecosystems []string
	urls       sourceURLs
	now        func() time.Time

	modelsMu sync.Mutex // serializes writes of the model configuration

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	mu     sync.Mutex
	update *updateJob // the running or last update; nil before the first
}

type sourceURLs struct{ osv, nvd, kev, epss string }

// New opens the read-only connection to the mirror database.
func New(opts Options) (*Service, error) {
	switch {
	case opts.Store == nil:
		return nil, errors.New("settings service: store is required")
	case opts.DBPath == "":
		return nil, errors.New("settings service: database path is required")
	case opts.Secrets == nil:
		return nil, errors.New("settings service: secret store is required")
	case opts.ModelsPath == "":
		return nil, errors.New("settings service: model configuration path is required")
	}
	if len(opts.Ecosystems) == 0 {
		opts.Ecosystems = []string{"Go", "npm"}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	db, err := openReadOnly(opts.DBPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		store:      opts.Store,
		db:         db,
		secrets:    opts.Secrets,
		modelsPath: opts.ModelsPath,
		ecosystems: append([]string(nil), opts.Ecosystems...),
		urls:       sourceURLs{osv: opts.OSVURL, nvd: opts.NVDURL, kev: opts.KEVURL, epss: opts.EPSSURL},
		now:        func() time.Time { return opts.Now().UTC() },
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

// Close stops a running mirror update, waits for it and closes the
// read-only connection. Later calls do nothing.
func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.wg.Wait()
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

// Handler serves /api/settings. Methods are checked here so that every
// error, 404 and 405 included, is JSON.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, methods map[string]http.HandlerFunc, allow string) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if h, ok := methods[r.Method]; ok {
				h(w, r)
				return
			}
			w.Header().Set("Allow", allow)
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		})
	}
	route("/api/settings/models", map[string]http.HandlerFunc{
		http.MethodGet: s.getModels, http.MethodPut: s.putModels,
	}, "GET, PUT")
	route("/api/settings/models/{name}/test", map[string]http.HandlerFunc{
		http.MethodPost: s.testModel,
	}, "POST")
	route("/api/settings/secrets", map[string]http.HandlerFunc{
		http.MethodGet: s.listSecrets,
	}, "GET")
	route("/api/settings/secrets/{name}", map[string]http.HandlerFunc{
		http.MethodPut: s.putSecret, http.MethodDelete: s.deleteSecret,
	}, "PUT, DELETE")
	route("/api/settings/mirrors", map[string]http.HandlerFunc{
		http.MethodGet: s.mirrors,
	}, "GET")
	route("/api/settings/mirrors/update", map[string]http.HandlerFunc{
		http.MethodGet: s.updateStatus, http.MethodPost: s.startUpdate,
	}, "GET, POST")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func writeError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

// decodeBody decodes one strict JSON object. Its errors never quote the
// body, which may hold a secret.
func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return errBodyTooLarge
		}
		return errBadBody
	}
	if dec.More() {
		return errBadBody
	}
	return nil
}

var (
	errBadBody      = errors.New("invalid JSON body")
	errBodyTooLarge = errors.New("request body too large")
)

func bodyError(w http.ResponseWriter, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}
