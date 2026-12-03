// Package e2e contains the offline Juice Shop mirror fixture format.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/Miguel7293/PiM/internal/store"
)

type Mirror struct {
	OSV      []store.Vuln      `json:"osv"`
	NVD      []store.NVDRecord `json:"nvd"`
	KEV      []store.KEVEntry  `json:"kev"`
	EPSS     []store.EPSSScore `json:"epss"`
	EPSSDate string            `json:"epss_date"`
	Runs     []Run             `json:"runs"`
}
type Run struct {
	Source    string `json:"source"`
	Ecosystem string `json:"ecosystem"`
	FetchedAt string `json:"fetched_at"`
}

// LoadMirror reads the fixture at path and replaces the npm OSV, NVD, KEV and
// EPSS mirrors in st with its contents.
func LoadMirror(ctx context.Context, st *store.SQLiteStore, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read mirror fixture: %w", err)
	}
	var m Mirror
	// The fixture may have been written by tools that add a UTF-8 BOM.
	if err = json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &m); err != nil {
		return fmt.Errorf("parse mirror fixture: %w", err)
	}
	if err = st.ReplaceOSV(ctx, "npm", func(add func(store.Vuln) error) error {
		for _, v := range m.OSV {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("load osv: %w", err)
	}
	if err = st.SaveNVDPage(ctx, m.NVD, store.NVDSyncState{}); err != nil {
		return fmt.Errorf("load nvd: %w", err)
	}
	if err = st.ReplaceKEV(ctx, func(add func(store.KEVEntry) error) error {
		for _, v := range m.KEV {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("load kev: %w", err)
	}
	if err = st.ReplaceEPSS(ctx, m.EPSSDate, func(add func(store.EPSSScore) error) error {
		for _, v := range m.EPSS {
			if err := add(v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("load epss: %w", err)
	}
	return nil
}
