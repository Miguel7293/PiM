package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/agents/reporter"
	"github.com/Miguel7293/PiM/internal/api"
	"github.com/Miguel7293/PiM/internal/api/scans"
	"github.com/Miguel7293/PiM/internal/api/settings"
	"github.com/Miguel7293/PiM/internal/datadir"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/models"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/scanrun"
	"github.com/Miguel7293/PiM/internal/secrets"
	"github.com/Miguel7293/PiM/internal/sources"
	"github.com/Miguel7293/PiM/internal/sources/epss"
	"github.com/Miguel7293/PiM/internal/sources/kev"
	"github.com/Miguel7293/PiM/internal/sources/nvd"
	"github.com/Miguel7293/PiM/internal/store"
	"github.com/Miguel7293/PiM/internal/version"
)

var errUsage = errors.New("comando desconocido")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pim:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func help(w io.Writer) {
	fmt.Fprintln(w, "Uso: pim <comando>\n  version\n  licenses\n  mirror update [--db PATH] [--ecosystem LISTA] [--source osv,nvd,kev,epss]\n  scan TARGET [--db PATH] [--scope TEXTO] [--format md|json|html] [--out ARCHIVO] [--models ARCHIVO] [--lang es|en] [--no-source]\n  secrets <set|list|delete|rotate|keypath> [--dir PATH]\n  pom <enable|disable|authorize|revoke|status|log|run|stop>  (comprobar hallazgos en una copia desechable; el catalogo de comprobaciones esta vacio)\n  serve\n  help")
}
func flags(name string, stderr io.Writer) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(stderr)
	return f
}
func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" {
		help(stdout)
		return nil
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			return fmt.Errorf("version: argumentos inesperados")
		}
		dir, err := datadir.Resolve()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "version: %s\ncommit: %s\ndate: %s\ndata: %s\nkey: %s\n", version.Version, version.Commit, version.Date, dir, filepath.Join(dir, "secret.key"))
		return err
	case "licenses":
		return licenses(args[1:], stdout)
	case "mirror":
		if len(args) < 2 || args[1] != "update" {
			help(stderr)
			return errUsage
		}
		return mirror(ctx, args[2:], stdout, stderr)
	case "secrets":
		return secretsCommand(args[1:], os.Stdin, stdout, stderr)
	case "pom":
		return pomCommand(ctx, args[1:], os.Stdin, stdout, stderr, atTerminal(os.Stdin, stdout))
	case pomClientCommand:
		return pomClient(ctx, args[1:], stdout)
	case "scan":
		return scan(ctx, args[1:], stdout, stderr)
	case "serve":
		if len(args) != 1 {
			return fmt.Errorf("serve: argumentos inesperados")
		}
		return serve(ctx, stdout)
	default:
		help(stderr)
		return fmt.Errorf("%w: %s", errUsage, args[0])
	}
}

// mirrorUsage lists the OSV ecosystems with the approximate size of each
// archive (December 2026), since the full download is large.
const mirrorUsage = `Uso: pim mirror update [--db PATH] [--ecosystem LISTA] [--source osv,nvd,kev,epss]
  --source osv descarga todos los ecosistemas OSV (~300 MB en total):
    Go ~13 MB, npm ~225 MB, PyPI ~39 MB, Maven ~11 MB, crates.io ~4 MB, Packagist ~12 MB
  --ecosystem limita la lista; p. ej. --source osv --ecosystem PyPI descarga solo PyPI`

func mirror(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f := flags("mirror update", stderr)
	db := f.String("db", "", "ruta de la base")
	ecosystems := f.String("ecosystem", strings.Join(sources.Ecosystems, ","), "ecosistemas OSV")
	url := f.String("osv-url", "", "")
	source := f.String("source", "osv,nvd,kev,epss", "fuentes")
	nvdURL := f.String("nvd-url", "", "")
	kevURL := f.String("kev-url", "", "")
	epssURL := f.String("epss-url", "", "")
	f.Usage = func() {
		fmt.Fprintln(stderr, mirrorUsage)
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("mirror update: argumentos inesperados")
	}
	names := strings.Split(*ecosystems, ",")
	for i, name := range names {
		names[i] = strings.TrimSpace(name)
		if !slices.Contains(sources.Ecosystems, names[i]) {
			return fmt.Errorf("ecosistema desconocido: %s", name)
		}
	}
	selected := strings.Split(*source, ",")
	seen := map[string]bool{}
	for i, name := range selected {
		name = strings.TrimSpace(strings.ToLower(name))
		if name != "osv" && name != "nvd" && name != "kev" && name != "epss" {
			return fmt.Errorf("fuente desconocida: %s", name)
		}
		if seen[name] {
			return fmt.Errorf("fuente duplicada: %s", name)
		}
		seen[name] = true
		selected[i] = name
	}
	var nvdKey string
	if seen["nvd"] {
		secretStore, err := secrets.Open("")
		if err != nil {
			return fmt.Errorf("abrir almacen de secretos: %w", err)
		}
		nvdKey = secretStore.Getenv("NVD_API_KEY")
	}
	s, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Fprintln(stderr, "Solo se descarga la base pública; no se envía ningún dato del proyecto.")
	for _, sourceName := range selected {
		start := time.Now()
		var err error
		switch sourceName {
		case "osv":
			for _, name := range names {
				if err = (sources.OSVBulk{BaseURL: *url}).Ingest(ctx, s, name); err != nil {
					break
				}
			}
		case "nvd":
			err = (nvd.Client{URL: *nvdURL, HTTPClient: &http.Client{Timeout: 2 * time.Minute, Transport: nvdTransport{key: nvdKey}}}).Ingest(ctx, s)
		case "kev":
			err = (kev.Client{URL: *kevURL}).Ingest(ctx, s)
		case "epss":
			err = (epss.Client{URL: *epssURL}).Ingest(ctx, s)
		}
		if err != nil {
			fmt.Fprintf(stdout, "%s: error (%s)\n", sourceName, time.Since(start).Round(time.Millisecond))
			return fmt.Errorf("actualizar %s: %w", sourceName, err)
		}
		fmt.Fprintf(stdout, "%s: actualizado (%s)\n", sourceName, time.Since(start).Round(time.Millisecond))
	}
	return nil
}

type eventSink struct{ w io.Writer }

func (s eventSink) Emit(e orchestrator.Event) {
	fmt.Fprintf(s.w, "[%s] %s", e.Agent, e.Kind)
	if e.Message != "" {
		fmt.Fprintf(s.w, " %s", e.Message)
	}
	fmt.Fprintln(s.w)
}
func scan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("scan: falta TARGET")
	}
	target := args[0]
	f := flags("scan", stderr)
	db := f.String("db", "", "ruta de la base")
	scope := f.String("scope", "", "alcance")
	format := f.String("format", "md", "formato")
	out := f.String("out", "", "archivo de salida")
	modelFile := f.String("models", os.Getenv("PIM_MODELS"), "configuracion de modelos")
	lang := f.String("lang", "es", "idioma del informe: es o en")
	noSource := f.Bool("no-source", false, "no leer el codigo fuente del proyecto")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("scan: argumentos inesperados")
	}
	if *lang != "es" && *lang != "en" {
		return fmt.Errorf("%w: idioma desconocido: %s", errUsage, *lang)
	}
	if *format != "md" && *format != "json" && *format != "html" {
		return fmt.Errorf("formato desconocido: %s", *format)
	}
	absolute, err := scanrun.ResolveTarget(target)
	if err != nil {
		return fmt.Errorf("resolver objetivo: %w", err)
	}
	structure, err := recon.Scan(ctx, absolute)
	if err != nil {
		return err
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return fmt.Errorf("generar ID: %w", err)
	}
	if *scope == "" {
		*scope = "analisis estatico local de " + target
	}
	s, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer s.Close()
	result := &orchestrator.Scan{ID: hex.EncodeToString(id), Target: absolute, Scope: *scope, StartedAt: time.Now().UTC(), Structure: structure, Findings: &findings.Set{}}
	var model models.Model
	if *modelFile != "" {
		file, err := os.Open(*modelFile)
		if err != nil {
			return fmt.Errorf("abrir configuracion de modelos: %w", err)
		}
		cfg, err := models.LoadConfig(file)
		file.Close()
		if err != nil {
			return fmt.Errorf("configuracion de modelos: %w", err)
		}
		secretStore, err := secrets.Open("")
		if err != nil {
			return fmt.Errorf("abrir almacen de secretos: %w", err)
		}
		registry, err := models.NewRegistry(cfg, models.RegistryOptions{Getenv: secretStore.Getenv})
		if err != nil {
			return fmt.Errorf("configuracion de modelos: %w", err)
		}
		model = registry.For("verifier")
	}
	var opts []scanrun.Option
	if *noSource {
		opts = append(opts, scanrun.WithoutSource())
	}
	if err = scanrun.Pipeline(s, model, opts...).Run(ctx, result, eventSink{stderr}); err != nil {
		return err
	}
	usageSummary(stderr, result.Findings.All())
	path := *db
	if path == "" {
		dir, err := datadir.Resolve()
		if err != nil {
			return err
		}
		path = filepath.Join(dir, "pim.db")
	}
	connection, err := sql.Open("sqlite", path)
	if err != nil {
		return fmt.Errorf("abrir espejos: %w", err)
	}
	defer connection.Close()
	for _, table := range []string{"nvd", "kev", "epss"} {
		var populated bool
		if err := connection.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+" LIMIT 1)").Scan(&populated); err != nil {
			return fmt.Errorf("consultar espejo %s: %w", table, err)
		}
		if !populated {
			fmt.Fprintf(stderr, "espejo %s vacio; ejecuta \"pim mirror update\"\n", table)
		}
	}
	for _, gap := range result.Findings.Gaps() {
		if gap.Reason == "ecosystem not mirrored" {
			fmt.Fprintln(stderr, `ejecuta "pim mirror update" primero`)
			break
		}
	}
	if *out != "" {
		file, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return fmt.Errorf("crear informe: %w", err)
		}
		defer file.Close()
		stdout = file
	}
	if *format == "html" {
		if *out == "" {
			fmt.Fprintln(stderr, "el informe HTML se escribe en stdout")
		}
		return reporter.WriteHTML(stdout, result, reporter.Lang(*lang))
	}
	if *format == "json" {
		var report bytes.Buffer
		if err := reporter.WriteJSONLang(&report, result, reporter.Lang(*lang)); err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(report.Bytes(), &fields); err != nil {
			return fmt.Errorf("leer informe: %w", err)
		}
		paths, err := json.Marshal(result.Paths)
		if err != nil {
			return fmt.Errorf("serializar rutas: %w", err)
		}
		coverage, err := json.Marshal(result.Coverage)
		if err != nil {
			return fmt.Errorf("serializar cobertura: %w", err)
		}
		fields["paths"], fields["coverage"] = paths, coverage
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(fields)
	}
	return reporter.WriteMarkdownLang(stdout, result, reporter.Lang(*lang))
}

// usageSummary counts the findings by how the code uses the package. It goes to
// stderr because stdout may be the report.
func usageSummary(w io.Writer, all []findings.Finding) {
	count := map[findings.UsageState]int{}
	total := 0
	for _, f := range all {
		if f.Usage != nil {
			count[f.Usage.State]++
			total++
		}
	}
	if total == 0 {
		return
	}
	fmt.Fprintf(w, "uso en el codigo (%d hallazgos npm):", total)
	for i, state := range []findings.UsageState{findings.FunctionUsed, findings.PackageUsed, findings.ViaDependency, findings.NotFound, findings.UsageUnknown} {
		if i > 0 {
			fmt.Fprint(w, ",")
		}
		fmt.Fprintf(w, " %s %d", state, count[state])
	}
	fmt.Fprintln(w, "\nnot_found no significa \"seguro\": solo que no se vio ningun uso en el codigo")
}
func serve(ctx context.Context, stdout io.Writer) error {
	dir, err := datadir.Resolve()
	if err != nil {
		return err
	}
	db, err := store.Open("")
	if err != nil {
		return err
	}
	defer db.Close()
	secretStore, err := secrets.Open("")
	if err != nil {
		return fmt.Errorf("abrir almacen de secretos: %w", err)
	}
	// The settings screen edits the same file the scans read, so a saved
	// configuration applies to the next scan.
	modelsPath := os.Getenv("PIM_MODELS")
	if modelsPath == "" {
		modelsPath = filepath.Join(dir, "models.json")
	}
	// Scans read keys from the encrypted store, and from the environment
	// only for the two provider key names.
	runner, err := scans.New(scans.Options{Store: db, ModelsPath: modelsPath, Getenv: scanrun.KeyLookup(secretStore)})
	if err != nil {
		return err
	}
	defer runner.Close()
	settingsService, err := settings.New(settings.Options{
		Store:      db,
		DBPath:     filepath.Join(dir, "pim.db"),
		Secrets:    secretStore,
		ModelsPath: modelsPath,
	})
	if err != nil {
		return err
	}
	defer settingsService.Close()
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return fmt.Errorf("generar token: %w", err)
	}
	token := hex.EncodeToString(secret)
	server, err := api.NewServer(os.Getenv("PIM_ADDR"), api.Config{
		Token:       token,
		API:         runner.Handler(),
		Settings:    settingsService.Handler(),
		AllowRemote: os.Getenv("PIM_ALLOW_REMOTE") == "1",
		Warn:        os.Stderr,
	})
	if err != nil {
		return fmt.Errorf("iniciar servidor: %w", err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("iniciar servidor: %w", err)
	}
	// The token travels in the fragment, which the browser never sends.
	fmt.Fprintf(stdout, "http://%s/#token=%s\n", listener.Addr(), token)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		// Stopping the scans first ends their event streams, which Shutdown
		// would otherwise wait for.
		runner.Close()
		settingsService.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("cerrar servidor: %w", err)
		}
		err = <-done
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
