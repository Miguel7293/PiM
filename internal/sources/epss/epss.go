// Package epss mirrors the daily EPSS exploit-probability scores.
//
// The scores file is public and identical for every caller: ingestion
// downloads it whole and never sends client packages, versions or findings.
// Scans must only read the local mirror.
package epss

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/store"
)

const (
	DefaultURL                  = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	DefaultMaxDownloadBytes     = 64 << 20
	DefaultMaxDecompressedBytes = 512 << 20
	DefaultTimeout              = 10 * time.Minute
)

// ErrLimit reports a download or decompressed size above the configured limit.
var ErrLimit = errors.New("EPSS feed exceeds size limit")

// Store receives the scores; *store.SQLiteStore implements it.
type Store interface {
	ReplaceEPSS(context.Context, string, func(func(store.EPSSScore) error) error) error
}

// Client's zero value downloads DefaultURL with default limits. Zero limits
// select the defaults; negative values are rejected. HTTPClient's own timeout
// applies when it is set, otherwise DefaultTimeout.
type Client struct {
	HTTPClient           *http.Client
	URL                  string
	MaxDownloadBytes     int64
	MaxDecompressedBytes int64
}

// Ingest streams the gzip CSV row by row into a single store transaction, so
// any invalid row, exceeded limit or transport error keeps the old snapshot.
func (c Client) Ingest(ctx context.Context, dst Store) error {
	if c.MaxDownloadBytes < 0 || c.MaxDecompressedBytes < 0 {
		return errors.New("EPSS limits must be nonnegative")
	}
	if c.MaxDownloadBytes == 0 {
		c.MaxDownloadBytes = DefaultMaxDownloadBytes
	}
	if c.MaxDecompressedBytes == 0 {
		c.MaxDecompressedBytes = DefaultMaxDecompressedBytes
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	url := c.URL
	if url == "" {
		url = DefaultURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create EPSS request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download EPSS scores: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download EPSS scores: HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(&limitedReader{r: resp.Body, remaining: c.MaxDownloadBytes})
	if err != nil {
		return fmt.Errorf("open EPSS gzip: %w", err)
	}
	defer gz.Close()
	body := bufio.NewReader(&limitedReader{r: gz, remaining: c.MaxDecompressedBytes})
	scoreDate, err := readPreamble(body)
	if err != nil {
		return err
	}
	rows := csv.NewReader(body)
	rows.FieldsPerRecord = 3
	rows.ReuseRecord = true
	header, err := rows.Read()
	if err != nil {
		return fmt.Errorf("read EPSS header: %w", err)
	}
	if header[0] != "cve" || header[1] != "epss" || header[2] != "percentile" {
		return fmt.Errorf("unexpected EPSS header %q", header)
	}
	return dst.ReplaceEPSS(ctx, scoreDate, func(emit func(store.EPSSScore) error) error {
		count := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			record, err := rows.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return fmt.Errorf("read EPSS row: %w", err)
			}
			line, _ := rows.FieldPos(0)
			score, err := parseUnit(record[1])
			if err != nil {
				return fmt.Errorf("EPSS line %d: score: %w", line, err)
			}
			percentile, err := parseUnit(record[2])
			if err != nil {
				return fmt.Errorf("EPSS line %d: percentile: %w", line, err)
			}
			if err := emit(store.EPSSScore{CVEID: record[0], Score: score, Percentile: percentile}); err != nil {
				return fmt.Errorf("EPSS line %d: %w", line, err)
			}
			count++
		}
		if count == 0 {
			return errors.New("EPSS feed has no scores")
		}
		return nil
	})
}

// readPreamble parses the leading comment, e.g.
// "#model_version:v2025.03.14,score_date:2026-11-30T12:55:00Z", and returns
// the score date as YYYY-MM-DD.
func readPreamble(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read EPSS preamble: %w", err)
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "#") {
		return "", errors.New("EPSS preamble comment missing")
	}
	for _, field := range strings.Split(line[1:], ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(field), ":")
		if !ok || key != "score_date" {
			continue
		}
		if len(value) < len(time.DateOnly) {
			break
		}
		date := value[:len(time.DateOnly)]
		if _, err := time.Parse(time.DateOnly, date); err != nil {
			return "", fmt.Errorf("invalid EPSS score_date %q", value)
		}
		return date, nil
	}
	return "", fmt.Errorf("EPSS preamble has no valid score_date: %q", line)
}

func parseUnit(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if !(v >= 0 && v <= 1) {
		return 0, fmt.Errorf("value %s out of range [0,1]", s)
	}
	return v, nil
}

// limitedReader fails instead of truncating, so an oversized feed is an error
// rather than a silently shortened snapshot.
type limitedReader struct {
	r         io.Reader
	remaining int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if int64(len(p)) > l.remaining+1 {
		p = p[:l.remaining+1]
	}
	n, err := l.r.Read(p)
	if int64(n) > l.remaining {
		return 0, ErrLimit
	}
	l.remaining -= int64(n)
	return n, err
}
