// Package nvd mirrors the public NVD CVE feed.
package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/store"
)

const DefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
const pageSize = 2000

type Clock interface {
	Now() time.Time
	Sleep(context.Context, time.Duration) error
}
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type Store interface {
	NVDState(context.Context) (store.NVDSyncState, error)
	SaveNVDPage(context.Context, []store.NVDRecord, store.NVDSyncState) error
}
type Client struct {
	URL        string
	HTTPClient *http.Client
	Clock      Clock
	// MaxRetries is the number of retries; zero defaults to eight and negative disables retries.
	MaxRetries       int
	MaxResponseBytes int64
}
type cursor struct {
	Full              bool
	Start, End, Until time.Time
	Index             int
}
type metric struct {
	Source, Type string
	Data         struct {
		BaseScore *float64 `json:"baseScore"`
		Vector    string   `json:"vectorString"`
		Severity  string   `json:"baseSeverity"`
	} `json:"cvssData"`
}
type response struct {
	StartIndex, ResultsPerPage, TotalResults int
	Vulnerabilities                          []struct {
		CVE struct {
			ID, Published, LastModified string
			Metrics                     struct {
				V31 []metric `json:"cvssMetricV31"`
				V30 []metric `json:"cvssMetricV30"`
				V40 []metric `json:"cvssMetricV40"`
			}
			Weaknesses []struct{ Description []struct{ Value string } }
		}
	}
}

func pick(ms []metric) *metric {
	for i := range ms {
		if ms[i].Type == "Primary" && strings.EqualFold(ms[i].Source, "nvd@nist.gov") {
			return &ms[i]
		}
	}
	for i := range ms {
		if ms[i].Type == "Secondary" {
			return &ms[i]
		}
	}
	return nil
}
func records(p response) []store.NVDRecord {
	out := make([]store.NVDRecord, 0, len(p.Vulnerabilities))
	for _, v := range p.Vulnerabilities {
		c := v.CVE
		r := store.NVDRecord{CVEID: c.ID, Published: c.Published, LastModified: c.LastModified}
		m := pick(c.Metrics.V31)
		if m == nil {
			m = pick(c.Metrics.V30)
		}
		if m != nil {
			r.CVSS3Score = m.Data.BaseScore
			r.CVSS3Vector = m.Data.Vector
			r.CVSS3Severity = m.Data.Severity
		}
		if m = pick(c.Metrics.V40); m != nil {
			r.CVSS4Score = m.Data.BaseScore
			r.CVSS4Vector = m.Data.Vector
			r.CVSS4Severity = m.Data.Severity
		}
		seen := map[string]bool{}
		for _, w := range c.Weaknesses {
			for _, d := range w.Description {
				if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
					seen[d.Value] = true
					r.CWEIDs = append(r.CWEIDs, d.Value)
				}
			}
		}
		sort.Strings(r.CWEIDs)
		out = append(out, r)
	}
	return out
}
func (c Client) Ingest(ctx context.Context, dst Store) error {
	if c.MaxResponseBytes < 0 {
		return errors.New("invalid NVD limits")
	}
	if c.MaxRetries == 0 {
		c.MaxRetries = 8
	} else if c.MaxRetries < 0 {
		c.MaxRetries = 0
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = 64 << 20
	}
	if c.URL == "" {
		c.URL = DefaultURL
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if c.Clock == nil {
		c.Clock = realClock{}
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("invalid NVD URL")
	}
	state, err := dst.NVDState(ctx)
	if err != nil {
		return fmt.Errorf("read NVD state: %w", err)
	}
	var cur cursor
	if state.Cursor != "" {
		if err = json.Unmarshal([]byte(state.Cursor), &cur); err != nil {
			return fmt.Errorf("decode NVD cursor: %w", err)
		}
	} else {
		cur.Until = c.Clock.Now().UTC()
		if state.SyncedUntil == "" {
			cur.Full = true
		} else {
			cur.Start, err = time.Parse(time.RFC3339Nano, state.SyncedUntil)
			if err != nil {
				return fmt.Errorf("parse NVD sync time: %w", err)
			}
			if !cur.Start.Before(cur.Until) {
				return nil
			}
			cur.End = windowEnd(cur.Start, cur.Until)
		}
	}
	key := os.Getenv("NVD_API_KEY")
	limit := 5
	if key != "" {
		limit = 50
	}
	var requests []time.Time
	for {
		var p response
		for attempt := 0; ; attempt++ {
			p = response{}
			now := c.Clock.Now()
			for len(requests) > 0 && !requests[0].Add(30*time.Second).After(now) {
				requests = requests[1:]
			}
			if len(requests) >= limit {
				if err = c.Clock.Sleep(ctx, requests[0].Add(30*time.Second).Sub(now)); err != nil {
					return err
				}
				requests = requests[1:]
			}
			requests = append(requests, c.Clock.Now())
			q := u.Query()
			q.Set("startIndex", strconv.Itoa(cur.Index))
			q.Set("resultsPerPage", strconv.Itoa(pageSize))
			if !cur.Full {
				q.Set("lastModStartDate", cur.Start.Format(time.RFC3339))
				q.Set("lastModEndDate", cur.End.Format(time.RFC3339))
			}
			requestURL := *u
			requestURL.RawQuery = q.Encode()
			req, e := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
			if e != nil {
				return errors.New("create NVD request failed")
			}
			if key != "" {
				req.Header.Set("apiKey", key)
			}
			resp, e := c.HTTPClient.Do(req)
			var failure string
			var retryAfter time.Duration
			retry := e != nil
			if e != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				var netErr net.Error
				if errors.As(e, &netErr) && netErr.Timeout() {
					failure = "NVD network timeout"
				} else {
					failure = "NVD network connection error"
				}
			}
			if e == nil {
				if resp.StatusCode == http.StatusOK {
					body, readErr := io.ReadAll(io.LimitReader(resp.Body, c.MaxResponseBytes+1))
					resp.Body.Close()
					if readErr != nil {
						if ctx.Err() != nil {
							return ctx.Err()
						}
						failure, retry = "NVD read body failed", true
					} else if int64(len(body)) > c.MaxResponseBytes {
						return errors.New("NVD response exceeds size limit")
					} else if e = json.Unmarshal(body, &p); e != nil {
						failure = "NVD decode failed"
						var syntaxErr *json.SyntaxError
						retry = errors.As(e, &syntaxErr) && syntaxErr.Error() == "unexpected end of JSON input"
					} else {
						break
					}
				} else {
					retry = resp.StatusCode == 403 || resp.StatusCode == 429 || resp.StatusCode == 503
					failure = fmt.Sprintf("NVD HTTP %d", resp.StatusCode)
					retryAfter = retryAfterDelay(resp.Header.Get("Retry-After"), c.Clock.Now())
					resp.Body.Close()
				}
			}
			if !retry || attempt >= c.MaxRetries {
				return fmt.Errorf("%s after %d attempts", failure, attempt+1)
			}
			delay := time.Second * time.Duration(1<<min(attempt, 6))
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
			if retryAfter > delay {
				delay = retryAfter
			}
			if err = c.Clock.Sleep(ctx, delay); err != nil {
				return err
			}
		}
		if p.StartIndex != cur.Index || p.TotalResults < 0 || len(p.Vulnerabilities) > pageSize || (len(p.Vulnerabilities) == 0 && cur.Index < p.TotalResults) {
			return errors.New("invalid NVD pagination")
		}
		next := cur.Index + len(p.Vulnerabilities)
		done := next >= p.TotalResults
		if !done {
			cur.Index = next
		} else if !cur.Full && cur.End.Before(cur.Until) {
			cur.Start = cur.End
			cur.End = windowEnd(cur.Start, cur.Until)
			cur.Index = 0
			done = false
		}
		if done {
			state.Cursor = ""
			state.SyncedUntil = cur.Until.Format(time.RFC3339Nano)
		} else {
			b, e := json.Marshal(cur)
			if e != nil {
				return e
			}
			state.Cursor = string(b)
		}
		if err = dst.SaveNVDPage(ctx, records(p), state); err != nil {
			return fmt.Errorf("save NVD page: %w", err)
		}
		if done {
			return nil
		}
	}
}
func windowEnd(start, until time.Time) time.Time {
	end := start.Add(120 * 24 * time.Hour)
	if end.After(until) {
		return until
	}
	return end
}

func retryAfterDelay(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		if seconds > int64((1<<63-1)/int64(time.Second)) {
			return time.Duration(1<<63 - 1)
		}
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil && date.After(now) {
		return date.Sub(now)
	}
	return 0
}
