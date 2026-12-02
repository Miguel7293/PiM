package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func mustServer(t *testing.T, addr string, cfg Config) *http.Server {
	t.Helper()
	server, err := NewServer(addr, cfg)
	if err != nil {
		t.Fatalf("NewServer(%q): %v", addr, err)
	}
	return server
}

func TestNewServerAddress(t *testing.T) {
	for _, tt := range []struct {
		name string
		addr string
		want string
	}{
		{name: "default", want: "127.0.0.1:8787"},
		{name: "port only", addr: ":9090", want: "127.0.0.1:9090"},
		{name: "configured", addr: "127.0.0.1:9000", want: "127.0.0.1:9000"},
		{name: "localhost", addr: "LocalHost:9000", want: "LocalHost:9000"},
		{name: "IPv6 loopback", addr: "[::1]:9000", want: "[::1]:9000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := mustServer(t, tt.addr, Config{})
			if server.Addr != tt.want {
				t.Fatalf("Addr = %q, want %q", server.Addr, tt.want)
			}
		})
	}
}

func TestNewServerRefusesRemoteAddress(t *testing.T) {
	remote := []string{"0.0.0.0:8787", "[::]:8787", "192.168.1.10:8787", "example.com:8787", "127.0.0.2:8787", "localhost.example.com:8787"}
	for _, addr := range remote {
		var warn bytes.Buffer
		if server, err := NewServer(addr, Config{Warn: &warn}); !errors.Is(err, ErrRemoteAddr) || server != nil {
			t.Errorf("NewServer(%q) = %v, %v; want ErrRemoteAddr", addr, server, err)
		}
		if warn.Len() != 0 {
			t.Errorf("%s: warned although refused: %q", addr, warn.String())
		}
	}
	for _, addr := range []string{"8787", "127.0.0.1"} {
		if _, err := NewServer(addr, Config{}); err == nil {
			t.Errorf("NewServer(%q) accepted an address without host:port", addr)
		}
	}
}

func TestNewServerAllowRemoteWarns(t *testing.T) {
	var warn bytes.Buffer
	server, err := NewServer("0.0.0.0:8787", Config{AllowRemote: true, Warn: &warn})
	if err != nil || server.Addr != "0.0.0.0:8787" {
		t.Fatalf("NewServer = %v, %v", server, err)
	}
	if msg := warn.String(); !strings.Contains(msg, "expuesta") || !strings.Contains(msg, "127.0.0.1:8787") {
		t.Fatalf("warning = %q, want exposure notice and loopback publishing advice", msg)
	}
	// Loopback needs no permission and prints nothing.
	warn.Reset()
	if _, err := NewServer("127.0.0.1:8787", Config{AllowRemote: true, Warn: &warn}); err != nil || warn.Len() != 0 {
		t.Fatalf("loopback with AllowRemote: %v, %q", err, warn.String())
	}
	if _, err := NewServer("0.0.0.0:8787", Config{AllowRemote: true}); err != nil {
		t.Fatalf("nil Warn: %v", err)
	}
}

func TestNewServerAddressFromEnvironment(t *testing.T) {
	t.Setenv("PIM_ADDR", "127.0.0.1:9091")
	server := mustServer(t, os.Getenv("PIM_ADDR"), Config{})
	if server.Addr != "127.0.0.1:9091" {
		t.Fatalf("Addr = %q, want configured environment address", server.Addr)
	}
}

func TestHealthz(t *testing.T) {
	server := httptest.NewServer(mustServer(t, "", Config{}).Handler)
	defer server.Close()

	resp, err := server.Client().Get(server.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read health response: %v", err)
	}
	if string(body) != `{"status":"ok"}` {
		t.Errorf("body = %q, want health status JSON", body)
	}
}

func TestServerRouting(t *testing.T) {
	for _, tt := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{http.MethodGet, "/missing.js", http.StatusNotFound},
		{http.MethodGet, "/healthz/extra", http.StatusNotFound},
		{http.MethodGet, "/api/unknown", http.StatusUnauthorized},
		{http.MethodPost, "/findings", http.StatusMethodNotAllowed},
	} {
		t.Run(tt.method+tt.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			mustServer(t, "", Config{}).Handler.ServeHTTP(recorder, localRequest(tt.method, tt.path, nil))
			if recorder.Code != tt.want {
				t.Errorf("status = %d, want %d", recorder.Code, tt.want)
			}
		})
	}
}
