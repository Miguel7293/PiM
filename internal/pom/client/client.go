// Package client is what runs inside the client container of a PoM run. It
// sends the two requests of a check to the copy, which shares its network, and
// prints a summary of each response: never a body or a header.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/pom/sandbox"
)

const (
	address = "127.0.0.1"

	readyTime    = 90 * time.Second
	responseTime = 15 * time.Second
	maxBody      = 4 << 20
	maxHeaders   = 64 << 10

	// MaxTime is enough for the client to end by itself.
	MaxTime = readyTime + 2*responseTime + 15*time.Second
)

// Plan is what the client has to send. It has a port and a path, not an
// address: that one is fixed.
type Plan struct {
	Port    int            `json:"port"`
	Route   string         `json:"route"`
	Markers checks.Markers `json:"markers"`
	Control checks.Request `json:"control"`
	Check   checks.Request `json:"check"`
}

// Report is the answer of the client. A nil response is one that did not arrive
// or cannot be trusted to be whole.
type Report struct {
	// Ready says that the copy accepted a connection.
	Ready   bool             `json:"ready"`
	Control *checks.Response `json:"control"`
	Check   *checks.Response `json:"check"`
}

// Args validates the plan and returns the arguments that give it to the client.
func (p Plan) Args() ([]string, error) {
	if _, _, err := p.requests(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode plan: %w", err)
	}
	return []string{string(raw)}, nil
}

func (p Plan) requests() (control, check checks.Request, err error) {
	if p.Port < 1 || p.Port > 65535 || !authz.ValidRoute(p.Route) {
		return control, check, errors.New("the port or the route is not valid")
	}
	for _, r := range []checks.Request{p.Control, p.Check} {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			return control, check, errors.New("the method is not valid")
		}
	}
	if err := p.Markers.Validate(); err != nil {
		return control, check, err
	}
	if control, err = p.Control.Fill(p.Markers.Control); err != nil {
		return control, check, err
	}
	check, err = p.Check.Fill(p.Markers.Check)
	return control, check, err
}

// ParseReport reads the output of the client as hostile input: only the exact
// bytes that Main would write are accepted.
func ParseReport(raw []byte) (Report, error) {
	invalid := errors.New("the report of the client is not valid")
	var r Report
	if json.Unmarshal(raw, &r) != nil {
		return Report{}, invalid
	}
	if again, err := encode(r); err != nil || !bytes.Equal(raw, again) {
		return Report{}, invalid
	}
	for _, response := range []*checks.Response{r.Control, r.Check} {
		if response != nil && (!r.Ready || response.Status < 200 || response.Status > 599) {
			return Report{}, invalid
		}
	}
	// They are the same marker.
	if r.Control != nil && r.Control.Marker != r.Control.ControlMarker {
		return Report{}, invalid
	}
	if r.Control == nil && r.Check != nil {
		return Report{}, invalid
	}
	return r, nil
}

func encode(r Report) ([]byte, error) {
	raw, err := json.Marshal(r)
	return append(raw, '\n'), err
}

// Main is the whole client. args are the ones after sandbox.ClientCommand.
func Main(ctx context.Context, args []string, stdout io.Writer) error {
	rest, err := sandbox.LimitClient(args)
	if err != nil {
		return err
	}
	if !sandbox.InContainer() {
		return errors.New("the PoM client only runs inside its container")
	}
	if len(rest) != 1 {
		return errors.New("the client needs exactly one plan")
	}
	dec := json.NewDecoder(strings.NewReader(rest[0]))
	dec.DisallowUnknownFields()
	var plan Plan
	if err := dec.Decode(&plan); err != nil {
		return errors.New("the plan is not readable")
	}
	report, err := send(ctx, plan, readyTime, responseTime)
	if err != nil {
		return err
	}
	raw, err := encode(report)
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	_, err = stdout.Write(raw)
	return err
}

func send(ctx context.Context, p Plan, ready, response time.Duration) (Report, error) {
	control, check, err := p.requests()
	if err != nil {
		return Report{}, err
	}
	target := net.JoinHostPort(address, strconv.Itoa(p.Port))
	if !waitFor(ctx, target, ready) {
		return Report{}, nil
	}
	s := sender{url: "http://" + target + p.Route, timeout: response, control: p.Markers.Control, transport: &http.Transport{
		// Whatever the URL says, there is only one place to connect to.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaders,
	}}
	r := Report{Ready: true}
	// Without a control the check proves nothing, so it is not sent.
	if r.Control = s.send(ctx, control, p.Markers.Control); r.Control != nil {
		r.Check = s.send(ctx, check, p.Markers.Check)
	}
	return r, nil
}

// waitFor only opens a connection: a request could already have an effect.
func waitFor(ctx context.Context, target string, limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for {
		if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target); err == nil {
			conn.Close()
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
}

type sender struct {
	url       string
	timeout   time.Duration
	control   string // The marker of the control.
	transport *http.Transport
}

// send returns nil unless the whole response was read and understood. It looks
// for marker, the one of this request, and for the one of the control. It uses
// the transport directly, which follows no redirect and keeps no cookie.
func (s sender) send(ctx context.Context, r checks.Request, marker string) *checks.Response {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, r.Method, s.url, strings.NewReader(r.Body))
	if err != nil {
		return nil
	}
	for _, h := range r.Headers {
		request.Header.Set(h.Name, h.Value)
	}
	if r.ContentType != "" {
		request.Header.Set("Content-Type", r.ContentType)
	}
	response, err := s.transport.RoundTrip(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil || len(body) > maxBody || response.StatusCode < 200 || !readable(response, body) {
		return nil
	}
	summary := checks.Summarize(response.StatusCode, body, marker, s.control)
	return &summary
}

// readable reports whether a marker that is not in body is really absent.
func readable(r *http.Response, body []byte) bool {
	// Without a length or chunks, a response that was cut looks complete.
	if r.ContentLength < 0 && len(r.TransferEncoding) == 0 {
		return false
	}
	for _, encoding := range r.Header.Values("Content-Encoding") {
		if encoding != "" && !strings.EqualFold(encoding, "identity") {
			return false
		}
	}
	types := r.Header.Values("Content-Type")
	if len(types) > 1 {
		return false
	}
	if content := strings.Join(types, ""); content != "" {
		_, params, err := mime.ParseMediaType(content)
		charset := strings.ToLower(params["charset"])
		if err != nil || !slices.Contains([]string{"", "utf-8", "us-ascii", "iso-8859-1", "windows-1252"}, charset) {
			return false
		}
	}
	// Wide encodings that are not declared.
	return bytes.IndexByte(body, 0) < 0
}
