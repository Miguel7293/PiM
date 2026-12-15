// Command gen writes the winget, Scoop and Homebrew manifests for a PiM
// release from its SHA256SUMS file.
//
//	go run ./packaging/gen --version v1.0.0 --sums dist/SHA256SUMS --out packaging/out
package main

import (
	"bufio"
	"bytes"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

//go:embed templates/*.tmpl
var templates embed.FS

const (
	defaultRepo   = "Miguel7293/PiM"
	wingetSchema  = "1.10.0"
	license       = "AGPL-3.0-only"
	descriptionEN = "Finds known vulnerabilities in your projects and ranks which to fix first"
	descriptionES = "Encuentra vulnerabilidades conocidas en tus proyectos y prioriza cuáles arreglar primero"
)

// assets are the release files the manifests point to; every one must be in
// SHA256SUMS.
var assets = []string{"pim-windows-amd64.exe", "pim-linux-amd64", "pim-linux-arm64", "pim-darwin-arm64"}

var tagPattern = regexp.MustCompile(`^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$`)

// release holds what the templates need.
type release struct {
	Tag           string // v1.0.0
	Version       string // 1.0.0
	Owner         string
	Repo          string
	Homepage      string
	WingetID      string
	WingetSchema  string
	License       string
	DescriptionEN string
	DescriptionES string
	sums          map[string]string
}

// URL is the download URL of a release asset.
func (r release) URL(asset string) string {
	return fmt.Sprintf("%s/releases/download/%s/%s", r.Homepage, r.Tag, asset)
}

// Hash is the lowercase SHA-256 of a release asset.
func (r release) Hash(asset string) string { return r.sums[asset] }

func newRelease(tag, repo string, sums map[string]string) (release, error) {
	m := tagPattern.FindStringSubmatch(tag)
	if m == nil {
		return release{}, fmt.Errorf("version %q is not a tag like v1.2.3", tag)
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return release{}, fmt.Errorf("repo %q is not owner/name", repo)
	}
	for _, a := range assets {
		if _, ok := sums[a]; !ok {
			return release{}, fmt.Errorf("SHA256SUMS has no entry for %s", a)
		}
	}
	return release{
		Tag:           tag,
		Version:       m[1],
		Owner:         owner,
		Repo:          repo,
		Homepage:      "https://github.com/" + repo,
		WingetID:      owner + "." + name,
		WingetSchema:  wingetSchema,
		License:       license,
		DescriptionEN: descriptionEN,
		DescriptionES: descriptionES,
		sums:          sums,
	}, nil
}

// parseSums reads the output of sha256sum: "<hex>  <file>" per line, with an
// optional "*" before the name for binary mode.
func parseSums(r io.Reader) (map[string]string, error) {
	sums := map[string]string{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, " ")
		name = strings.TrimPrefix(strings.TrimSpace(name), "*")
		if !ok || name == "" {
			return nil, fmt.Errorf("line %d: want \"<sha256>  <file>\"", n)
		}
		if b, err := hex.DecodeString(sum); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("line %d: %q is not a SHA-256", n, sum)
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("line %d: %s listed twice", n, name)
		}
		sums[name] = strings.ToLower(sum)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read sums: %w", err)
	}
	return sums, nil
}

type scoopManifest struct {
	Version     string          `json:"version"`
	Description string          `json:"description"`
	Homepage    string          `json:"homepage"`
	License     string          `json:"license"`
	URL         string          `json:"url"`
	Hash        string          `json:"hash"`
	Bin         string          `json:"bin"`
	Checkver    scoopCheckver   `json:"checkver"`
	Autoupdate  scoopAutoupdate `json:"autoupdate"`
}

type scoopCheckver struct {
	GitHub string `json:"github"`
}

type scoopAutoupdate struct {
	URL  string    `json:"url"`
	Hash scoopHash `json:"hash"`
}

type scoopHash struct {
	URL string `json:"url"`
}

func scoop(r release) ([]byte, error) {
	// "#/pim.exe" makes Scoop save the download as pim.exe, so the shim is
	// called pim.
	m := scoopManifest{
		Version:     r.Version,
		Description: r.DescriptionEN,
		Homepage:    r.Homepage,
		License:     r.License,
		URL:         r.URL("pim-windows-amd64.exe") + "#/pim.exe",
		Hash:        r.Hash("pim-windows-amd64.exe"),
		Bin:         "pim.exe",
		Checkver:    scoopCheckver{GitHub: r.Homepage},
		Autoupdate: scoopAutoupdate{
			URL:  r.Homepage + "/releases/download/v$version/pim-windows-amd64.exe#/pim.exe",
			Hash: scoopHash{URL: "$baseurl/SHA256SUMS"},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("encode scoop manifest: %w", err)
	}
	return buf.Bytes(), nil
}

// render returns every generated file keyed by its path relative to the
// output directory, always with forward slashes.
func render(r release) (map[string][]byte, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{"upper": strings.ToUpper}).ParseFS(templates, "templates/*.tmpl")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	// winget-pkgs keeps manifests under manifests/<first letter>/<publisher>/<name>/<version>.
	owner, name, _ := strings.Cut(r.Repo, "/")
	wingetDir := fmt.Sprintf("winget/manifests/%s/%s/%s/%s/", strings.ToLower(owner[:1]), owner, name, r.Version)
	files := map[string]string{
		wingetDir + r.WingetID + ".yaml":              "version.yaml.tmpl",
		wingetDir + r.WingetID + ".installer.yaml":    "installer.yaml.tmpl",
		wingetDir + r.WingetID + ".locale.en-US.yaml": "locale.en-US.yaml.tmpl",
		wingetDir + r.WingetID + ".locale.es-ES.yaml": "locale.es-ES.yaml.tmpl",
		"homebrew/Formula/pim.rb":                     "pim.rb.tmpl",
	}
	out := map[string][]byte{}
	for path, name := range files {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, name, r); err != nil {
			return nil, fmt.Errorf("render %s: %w", path, err)
		}
		out[path] = buf.Bytes()
	}
	js, err := scoop(r)
	if err != nil {
		return nil, err
	}
	out["scoop/pim.json"] = js
	return out, nil
}

func write(dir string, files map[string][]byte) error {
	for path, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", filepath.Dir(full), err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", full, err)
		}
	}
	return nil
}

func run(args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("gen", flag.ContinueOnError)
	f.SetOutput(stderr)
	version := f.String("version", "", "release tag, e.g. v1.0.0")
	sumsPath := f.String("sums", "dist/SHA256SUMS", "SHA256SUMS of the release")
	out := f.String("out", "packaging/out", "output directory")
	repo := f.String("repo", defaultRepo, "GitHub repository owner/name")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	if *version == "" {
		return errors.New("--version is required")
	}
	fh, err := os.Open(*sumsPath)
	if err != nil {
		return fmt.Errorf("open sums: %w", err)
	}
	defer fh.Close()
	sums, err := parseSums(fh)
	if err != nil {
		return fmt.Errorf("%s: %w", *sumsPath, err)
	}
	r, err := newRelease(*version, *repo, sums)
	if err != nil {
		return err
	}
	files, err := render(r)
	if err != nil {
		return err
	}
	return write(*out, files)
}

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "gen:", err)
		}
		os.Exit(2)
	}
}
