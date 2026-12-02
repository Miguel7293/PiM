package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/osint"
	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/agents/reporter"
	"github.com/Miguel7293/PiM/internal/api"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/sources"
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
	fmt.Fprintln(w, "Uso: pim <comando>\n  version\n  mirror update [--db PATH] [--ecosystem Go,npm]\n  scan TARGET [--db PATH] [--scope TEXTO] [--format md|json] [--out ARCHIVO]\n  serve\n  help")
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
		_, err := fmt.Fprintln(stdout, version.Version)
		return err
	case "mirror":
		if len(args) < 2 || args[1] != "update" {
			help(stderr)
			return errUsage
		}
		return mirror(ctx, args[2:], stdout, stderr)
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
func mirror(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	f := flags("mirror update", stderr)
	db := f.String("db", "", "ruta de la base")
	ecosystems := f.String("ecosystem", "Go,npm", "ecosistemas")
	url := f.String("osv-url", "", "")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("mirror update: argumentos inesperados")
	}
	names := strings.Split(*ecosystems, ",")
	for i, name := range names {
		names[i] = strings.TrimSpace(name)
		if names[i] != "Go" && names[i] != "npm" {
			return fmt.Errorf("ecosistema desconocido: %s", name)
		}
	}
	s, err := store.Open(*db)
	if err != nil {
		return err
	}
	defer s.Close()
	fmt.Fprintln(stderr, "Solo se descarga la base pública; no se envía ningún dato del proyecto.")
	for _, name := range names {
		start := time.Now()
		err := (sources.OSVBulk{BaseURL: *url}).Ingest(ctx, s, name)
		if err != nil {
			fmt.Fprintf(stdout, "%s: error (%s)\n", name, time.Since(start).Round(time.Millisecond))
			return fmt.Errorf("actualizar %s: %w", name, err)
		}
		fmt.Fprintf(stdout, "%s: actualizado (%s)\n", name, time.Since(start).Round(time.Millisecond))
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
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("scan: argumentos inesperados")
	}
	if *format != "md" && *format != "json" {
		return fmt.Errorf("formato desconocido: %s", *format)
	}
	absolute, err := filepath.Abs(target)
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
	if err = orchestrator.RunSequential(ctx, result, eventSink{stderr}, osint.New(s)); err != nil {
		return err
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
	if *format == "json" {
		return reporter.WriteJSON(stdout, result)
	}
	return reporter.WriteMarkdown(stdout, result)
}
func serve(ctx context.Context, stdout io.Writer) error {
	server := api.NewServer(os.Getenv("PIM_ADDR"))
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("iniciar servidor: %w", err)
	}
	fmt.Fprintf(stdout, "http://%s\n", listener.Addr())
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err = <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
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
