package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

// A client may open a connection and never send a request on it (an HTTP
// transport dialing a spare connection, a browser preconnecting). Shutdown
// must not wait for such connections to age out.
func TestShutdownClosesUnusedConnections(t *testing.T) {
	server := mustServer(t, "127.0.0.1:0", Config{})
	accepted := make(chan struct{}, 1)
	track := server.ConnState
	server.ConnState = func(c net.Conn, state http.ConnState) {
		track(c, state)
		if state == http.StateNew {
			accepted <- struct{}{}
		}
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not accepted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown after %s: %v", time.Since(start), err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve = %v", err)
	}
	// The server closed its side: the idle client reads EOF.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("unused connection still open after Shutdown")
	}
}
