package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/Miguel7293/PiM/internal/api/scans"
)

func writeError(w http.ResponseWriter, status int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

var loopbackNames = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}

// checkHost rejects requests whose Host is not a loopback name with the
// port the server is listening on. A web page on another domain that
// resolves to 127.0.0.1 (DNS rebinding) still sends its own name as Host.
func checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r) {
			writeError(w, http.StatusForbidden, "forbidden host")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedHost(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	_, localPort, err := net.SplitHostPort(local.String())
	if err != nil {
		return false
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		// No port means the default one, which the server never listens on
		// unless told to.
		host, port = r.Host, "80"
	}
	return loopbackNames[strings.ToLower(host)] && port == localPort
}

// checkOrigin blocks cross-site requests (CSRF): a browser request that
// carries Origin must come from this same origin, and one marked by the
// browser as cross-site or same-site (another port) is refused outright.
func checkOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			writeError(w, http.StatusForbidden, "forbidden origin")
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
			writeError(w, http.StatusForbidden, "forbidden origin")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireToken demands "Authorization: Bearer <token>". Both sides are hashed
// first so the comparison takes the same time whatever their lengths.
func requireToken(token string, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, given, found := strings.Cut(r.Header.Get("Authorization"), " ")
		got := sha256.Sum256([]byte(given))
		valid := token != "" && found && strings.EqualFold(scheme, "Bearer") &&
			subtle.ConstantTimeCompare(got[:], want[:]) == 1
		if !valid {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "missing or invalid token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// limitBody refuses bodies over scans.MaxBodyBytes before reading them and
// caps the reader for bodies of unknown length.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > scans.MaxBodyBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, scans.MaxBodyBytes)
		next.ServeHTTP(w, r)
	})
}
