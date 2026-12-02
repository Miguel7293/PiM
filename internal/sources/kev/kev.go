// Package kev mirrors the CISA Known Exploited Vulnerabilities catalog.
//
// The catalog is a public file that is identical for every caller: ingestion
// downloads it whole and never sends client packages, versions or findings.
// Scans must only read the local mirror.
package kev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/store"
)

const (
	DefaultURL              = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultMaxDownloadBytes = 64 << 20
	DefaultTimeout          = 2 * time.Minute
)

// Store receives the catalog; *store.SQLiteStore implements it.
type Store interface {
	ReplaceKEV(context.Context, func(func(store.KEVEntry) error) error) error
}

// Client's zero value downloads DefaultURL with default limits. A zero
// MaxDownloadBytes selects the default; negative values are rejected.
// HTTPClient's own timeout applies when it is set, otherwise DefaultTimeout.
type Client struct {
	HTTPClient       *http.Client
	URL              string
	MaxDownloadBytes int64
}

type catalog struct {
	Count           *int     `json:"count"`
	Vulnerabilities []record `json:"vulnerabilities"`
}

type record struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	Notes                      string `json:"notes"`
}

// Ingest downloads and validates the whole catalog before replacing the local
// snapshot, so any failure leaves the previous snapshot intact.
func (c Client) Ingest(ctx context.Context, dst Store) error {
	if c.MaxDownloadBytes < 0 {
		return errors.New("KEV download limit must be nonnegative")
	}
	limit := c.MaxDownloadBytes
	if limit == 0 {
		limit = DefaultMaxDownloadBytes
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
		return fmt.Errorf("create KEV request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download KEV catalog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download KEV catalog: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("download KEV catalog: %w", err)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("KEV catalog exceeds size limit of %d bytes", limit)
	}
	entries, err := parse(data)
	if err != nil {
		return err
	}
	return dst.ReplaceKEV(ctx, func(emit func(store.KEVEntry) error) error {
		for _, e := range entries {
			if err := emit(e); err != nil {
				return err
			}
		}
		return nil
	})
}

func parse(data []byte) ([]store.KEVEntry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var cat catalog
	if err := dec.Decode(&cat); err != nil {
		return nil, fmt.Errorf("decode KEV catalog: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("decode KEV catalog: trailing data")
	}
	if len(cat.Vulnerabilities) == 0 {
		return nil, errors.New("KEV catalog has no vulnerabilities")
	}
	if cat.Count != nil && *cat.Count != len(cat.Vulnerabilities) {
		return nil, fmt.Errorf("KEV catalog count %d does not match %d vulnerabilities", *cat.Count, len(cat.Vulnerabilities))
	}
	entries := make([]store.KEVEntry, 0, len(cat.Vulnerabilities))
	for i, r := range cat.Vulnerabilities {
		if strings.TrimSpace(r.CVEID) == "" {
			return nil, fmt.Errorf("KEV vulnerability %d has no cveID", i)
		}
		entries = append(entries, store.KEVEntry{
			CVEID:           r.CVEID,
			Vendor:          r.VendorProject,
			Product:         r.Product,
			Name:            r.VulnerabilityName,
			DateAdded:       r.DateAdded,
			DueDate:         r.DueDate,
			KnownRansomware: strings.EqualFold(r.KnownRansomwareCampaignUse, "Known"),
			Notes:           r.Notes,
		})
	}
	return entries, nil
}
