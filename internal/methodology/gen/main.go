// Command gen downloads the official MITRE CWE, CAPEC and ATT&CK catalogs,
// extracts the fields the methodology package needs and writes them as a
// compact, deterministic JSON file meant to be committed and embedded.
//
// Usage (from internal/methodology):
//
//	go run ./gen -out data.json
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
)

const (
	defaultCWEURL    = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
	defaultCAPECURL  = "https://capec.mitre.org/data/xml/capec_latest.xml"
	defaultATTACKURL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

	// Size caps: the real files are roughly 2 MiB (CWE zip, ~20 MiB
	// unpacked), 4 MiB (CAPEC) and 55 MiB (ATT&CK); the caps leave room for
	// growth while refusing anything absurd.
	maxCWEZip    = 64 << 20
	maxCWEXML    = 256 << 20
	maxCAPECXML  = 128 << 20
	maxATTACKDoc = 512 << 20
)

type config struct {
	cweURL    string
	capecURL  string
	attackURL string
	out       string
	client    *http.Client
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("methodology/gen: ")

	cfg := config{client: &http.Client{Timeout: 5 * time.Minute}}
	flag.StringVar(&cfg.cweURL, "cwe-url", defaultCWEURL, "CWE XML catalog (zip)")
	flag.StringVar(&cfg.capecURL, "capec-url", defaultCAPECURL, "CAPEC XML catalog")
	flag.StringVar(&cfg.attackURL, "attack-url", defaultATTACKURL, "ATT&CK Enterprise STIX bundle")
	flag.StringVar(&cfg.out, "out", "data.json", "output file")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := run(ctx, cfg, os.Stderr); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, cfg config, logw io.Writer) error {
	ds, err := generate(ctx, cfg, logw)
	if err != nil {
		return err
	}
	out, err := encode(ds)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfg.out, out, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", cfg.out, err)
	}
	fmt.Fprintf(logw, "wrote %s (%d bytes): %d CWE, %d OWASP, %d CAPEC, %d tactics, %d techniques\n",
		cfg.out, len(out), len(ds.CWEs), len(ds.OWASP), len(ds.CAPECs), len(ds.Tactics), len(ds.Techniques))
	return nil
}

func generate(ctx context.Context, cfg config, logw io.Writer) (*dataset, error) {
	cweZip, err := fetch(ctx, cfg.client, cfg.cweURL, maxCWEZip)
	if err != nil {
		return nil, err
	}
	cweXML, err := unzipSingleXML(cweZip, maxCWEXML)
	if err != nil {
		return nil, fmt.Errorf("cwe: %w", err)
	}
	cwe, err := parseCWE(bytes.NewReader(cweXML))
	if err != nil {
		return nil, fmt.Errorf("cwe: %w", err)
	}

	capecXML, err := fetch(ctx, cfg.client, cfg.capecURL, maxCAPECXML)
	if err != nil {
		return nil, err
	}
	capec, err := parseCAPEC(bytes.NewReader(capecXML))
	if err != nil {
		return nil, fmt.Errorf("capec: %w", err)
	}

	attackDoc, err := fetch(ctx, cfg.client, cfg.attackURL, maxATTACKDoc)
	if err != nil {
		return nil, err
	}
	attack, err := parseATTACK(bytes.NewReader(attackDoc))
	if err != nil {
		return nil, fmt.Errorf("attack: %w", err)
	}

	cwe.source.URL = cfg.cweURL
	capec.source.URL = cfg.capecURL
	attack.source.URL = cfg.attackURL
	return assemble(cwe, capec, attack, logw), nil
}

// fetch downloads url, refusing bodies larger than limit bytes.
func fetch(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: unexpected status %s", url, resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("fetch %s: body of %d bytes %w of %d", url, resp.ContentLength, errTooLarge, limit)
	}
	body, err := readLimited(resp.Body, limit)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	return body, nil
}

var errTooLarge = errors.New("exceeds size limit")

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w of %d bytes", errTooLarge, limit)
	}
	return b, nil
}

// unzipSingleXML returns the only .xml entry of the archive. The CWE zip names
// its entry after the release (cwec_vX.Y.xml), so the name is not fixed.
func unzipSingleXML(archive []byte, limit int64) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	var entry *zip.File
	for _, f := range zr.File {
		if strings.EqualFold(path.Ext(f.Name), ".xml") {
			if entry != nil {
				return nil, fmt.Errorf("zip has more than one xml entry (%s, %s)", entry.Name, f.Name)
			}
			entry = f
		}
	}
	if entry == nil {
		return nil, errors.New("zip has no xml entry")
	}
	rc, err := entry.Open()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", entry.Name, err)
	}
	defer rc.Close()
	b, err := readLimited(rc, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", entry.Name, err)
	}
	return b, nil
}

func encode(ds *dataset) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	if err := enc.Encode(ds); err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return buf.Bytes(), nil
}
