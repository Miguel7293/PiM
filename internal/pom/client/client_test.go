package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/pom/checks"
)

var markers = checks.Markers{Control: "pim" + strings.Repeat("0", 32), Check: "pim" + strings.Repeat("1", 32)}

func plan(port int) Plan {
	return Plan{
		Port: port, Route: "/api/a%20b", Markers: markers,
		Control: checks.Request{Method: "POST", ContentType: "text/plain", Body: "control " + checks.Placeholder},
		Check:   checks.Request{Method: "GET", Headers: []checks.Header{{Name: "User-Agent", Value: "check " + checks.Placeholder}}},
	}
}

func portOf(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

func serve(t *testing.T, h http.HandlerFunc) int {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return portOf(s.Listener)
}

func TestSend(t *testing.T) {
	// Neither a proxy nor a redirection may take the requests elsewhere.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	var requests []string
	port := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, fmt.Sprintf("%s %s %s %q %q", r.Method, r.RequestURI, r.Header.Get("Content-Type"), r.UserAgent(), body))
		if r.Method == "GET" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
		w.Write(body)
	})
	r, err := send(t.Context(), plan(port), time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Ready || r.Control == nil || *r.Control != (checks.Response{Status: 201, Marker: true, ControlMarker: true}) ||
		r.Check == nil || *r.Check != (checks.Response{Status: 302}) {
		t.Errorf("report = %+v %+v %+v", r, r.Control, r.Check)
	}
	want := []string{
		`POST /api/a%20b text/plain "Go-http-client/1.1" "control ` + markers.Control + `"`,
		`GET /api/a%20b  "check ` + markers.Check + `" ""`,
	}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests = %q", requests)
	}
}

// Each response says apart whether it has its own marker and the one of the
// control.
func TestMarkersAreNotMixed(t *testing.T) {
	for name, c := range map[string]struct {
		control, check         string
		wantControl, wantCheck checks.Response
	}{
		"own":     {markers.Control, markers.Check, checks.Response{Status: 200, Marker: true, ControlMarker: true}, checks.Response{Status: 200, Marker: true}},
		"control": {markers.Control, markers.Control, checks.Response{Status: 200, Marker: true, ControlMarker: true}, checks.Response{Status: 200, ControlMarker: true}},
		"check":   {markers.Check, markers.Check, checks.Response{Status: 200}, checks.Response{Status: 200, Marker: true}},
		"swapped": {markers.Check, markers.Control, checks.Response{Status: 200}, checks.Response{Status: 200, ControlMarker: true}},
		"both": {markers.Control, markers.Control + markers.Check, checks.Response{Status: 200, Marker: true, ControlMarker: true},
			checks.Response{Status: 200, Marker: true, ControlMarker: true}},
	} {
		port := serve(t, func(w http.ResponseWriter, r *http.Request) {
			answer := c.control
			if r.Method == "GET" {
				answer = c.check
			}
			io.WriteString(w, answer)
		})
		r, err := send(t.Context(), plan(port), time.Second, 5*time.Second)
		if err != nil || r.Control == nil || r.Check == nil || *r.Control != c.wantControl || *r.Check != c.wantCheck {
			t.Errorf("%s: %+v %+v, %v", name, r.Control, r.Check, err)
		}
	}
}

// None of these may be summarized as a response without the marker.
func TestDoubtfulResponsesAreMissing(t *testing.T) {
	raw := func(response string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			io.WriteString(conn, response)
		}
	}
	header := func(name, value string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(name, value)
			io.WriteString(w, "text")
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"shorter than its length": raw("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\ntext"),
		"cut chunks":              raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntext\r\n"),
		"no length":               raw("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntext"),
		"closed":                  raw(""),
		"not HTTP":                raw("hello\r\n\r\n"),
		"compressed":              header("Content-Encoding", "gzip"),
		"another charset":         header("Content-Type", "text/plain; charset=utf-16"),
		"two types":               raw("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Type: text/plain\r\nContent-Type: text/plain; charset=ibm037\r\n\r\ntext"),
		"malformed type":          header("Content-Type", "text/plain; charset"),
		"wide text":               func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("t\x00e\x00")) },
		"too large":               func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, maxBody+1)) },
		"huge headers":            header("X-Long", strings.Repeat("a", 2*maxHeaders)),
		"slow": func(w http.ResponseWriter, r *http.Request) {
			// The server only notices that the client left once this is read.
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Length", "100")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
	} {
		t.Run(name, func(t *testing.T) {
			var sent atomic.Int32
			port := serve(t, func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				h(w, r)
			})
			r, err := send(t.Context(), plan(port), time.Second, 500*time.Millisecond)
			if err != nil || !r.Ready || r.Control != nil || r.Check != nil {
				t.Errorf("report = %+v %+v, %v", r, r.Control, err)
			}
			if n := sent.Load(); n != 1 {
				t.Errorf("%d requests, want only the control", n)
			}
		})
	}
	port := serve(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "text") })
	if r, err := send(t.Context(), plan(port), time.Second, time.Second); err != nil || r.Check == nil || *r.Check != (checks.Response{Status: 200}) {
		t.Errorf("a normal response: %+v, %v", r, err)
	}
}

func TestNotReady(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portOf(l)
	l.Close()
	if r, err := send(t.Context(), plan(port), 300*time.Millisecond, time.Second); err != nil || r != (Report{}) {
		t.Errorf("report = %+v, %v", r, err)
	}
}

func TestPlanRejects(t *testing.T) {
	for name, change := range map[string]func(*Plan){
		"port":       func(p *Plan) { p.Port = 0 },
		"large port": func(p *Plan) { p.Port = 65536 },
		"host":       func(p *Plan) { p.Route = "//example.com/" },
		"user":       func(p *Plan) { p.Route = "@example.com/" },
		"query":      func(p *Plan) { p.Route = "/a?b" },
		"method":     func(p *Plan) { p.Check.Method = "DELETE" },
		"marker":     func(p *Plan) { p.Markers.Control = "x" },
		"no marker":  func(p *Plan) { p.Markers.Check = "" },
		"one marker": func(p *Plan) { p.Markers.Check = p.Markers.Control },
	} {
		p := plan(3000)
		change(&p)
		if _, err := p.Args(); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if _, err := send(context.Background(), p, time.Second, time.Second); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if args, err := plan(3000).Args(); err != nil || len(args) != 1 {
		t.Errorf("args = %q, %v", args, err)
	}
}

func TestParseReport(t *testing.T) {
	for _, r := range []Report{{}, {Ready: true}, {Ready: true, Control: &checks.Response{Status: 200}}, {Ready: true, Control: &checks.Response{Status: 200, Marker: true, ControlMarker: true}, Check: &checks.Response{Status: 404, ControlMarker: true}}} {
		raw, err := encode(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseReport(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	const response = `{"Status":200,"Marker":true,"ControlMarker":true}`
	const unsaid = `{"Status":200,"Marker":true}` // Nothing about the marker of the control.
	for _, raw := range []string{
		"", "null\n", "{}\n", "[]\n",
		`{"ready":true,"control":` + response + `,"check":` + response + `}`, // No final line break.
		`{"ready":true,"control":` + response + `,"check":` + response + `}` + "\n\n",
		`{"ready":true,"control":` + response + `,"check":` + response + `,"x":1}` + "\n",
		`{"ready":true,"control":null,"control":` + response + `,"check":null}` + "\n",
		`{"READY":true,"control":null,"check":null}` + "\n",
		`{"ready":true,"control":{"Status":200},"check":null}` + "\n",
		`{"ready":true,"control":{"Status":99,"Marker":true,"ControlMarker":true},"check":null}` + "\n",
		`{"ready":true,"control":{"Status":600,"Marker":true,"ControlMarker":true},"check":null}` + "\n",
		`{"ready":true,"control":` + unsaid + `,"check":` + response + `}` + "\n",
		`{"ready":true,"control":` + response + `,"check":` + unsaid + `}` + "\n",
		`{"ready":true,"control":` + response + `,"check":{"Status":200,"Marker":false,"ControlMarker":null}}` + "\n",
		`{"ready":true,"control":{"Status":200,"Marker":true,"ControlMarker":false},"check":` + response + `}` + "\n",
		`{"ready":true,"control":{"Status":200,"Marker":false,"ControlMarker":true},"check":` + response + `}` + "\n",
		`{"ready":true,"control":null,"check":` + response + `}` + "\n",
		`{"ready":false,"control":` + response + `,"check":null}` + "\n",
	} {
		if r, err := ParseReport([]byte(raw)); err == nil || r != (Report{}) {
			t.Errorf("%q = %+v, %v", raw, r, err)
		}
	}
}

func TestMain(m *testing.M) {
	if plan := os.Getenv("PIM_POM_TEST_PLAN"); plan != "" {
		if err := Main(context.Background(), []string{"--limit=1m", plan}, os.Stdout); err != nil {
			fmt.Fprint(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRefusesOutsideContainer(t *testing.T) {
	if err := Main(t.Context(), []string{"{}"}, io.Discard); err == nil || !strings.Contains(err.Error(), "time limit") {
		t.Errorf("without a limit: %v", err)
	}
	args, err := plan(3000).Args()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		t.Skip("these tests run in a container")
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "PIM_POM_TEST_PLAN="+args[0])
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "inside its container") {
		t.Errorf("err = %v: %s", err, out)
	}
}
