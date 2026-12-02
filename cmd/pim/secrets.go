package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Miguel7293/PiM/internal/secrets"
)

type nvdTransport struct{ key string }

func (t nvdTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Del("apiKey")
	if t.key != "" {
		req.Header.Set("apiKey", t.key)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func secretsCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: falta subcomando secrets", errUsage)
	}
	command := args[0]
	if command != "set" && command != "list" && command != "delete" && command != "rotate" && command != "keypath" {
		return fmt.Errorf("%w: subcomando secrets desconocido", errUsage)
	}
	// The standard flag parser stops at the first positional argument.
	// Accept --dir on either side of the name.
	var name string
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		name, rest = rest[0], rest[1:]
	}
	f := flags("secrets "+command, stderr)
	dir := f.String("dir", "", "directorio de datos")
	if err := f.Parse(rest); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if f.NArg() > 0 {
		if name != "" || f.NArg() != 1 {
			return fmt.Errorf("%w: argumentos inesperados", errUsage)
		}
		name = f.Arg(0)
	}
	if (command == "set" || command == "delete") != (name != "") {
		return fmt.Errorf("%w: argumentos de secrets invalidos", errUsage)
	}
	store, err := secrets.Open(*dir)
	if err != nil {
		return fmt.Errorf("abrir almacen de secretos: %w", err)
	}
	switch command {
	case "set":
		if file, ok := stdin.(*os.File); ok {
			if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				return errors.New("use una tuberia para proporcionar el valor sin eco")
			}
		}
		value, err := io.ReadAll(io.LimitReader(stdin, secrets.MaxValueSize+2))
		if err != nil {
			return fmt.Errorf("leer secreto: %w", err)
		}
		value = []byte(strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r"))
		if err := store.Set(name, string(value)); err != nil {
			return fmt.Errorf("guardar secreto: %w", err)
		}
	case "list":
		for _, name := range store.Names() {
			if _, err := fmt.Fprintln(stdout, name); err != nil {
				return err
			}
		}
	case "delete":
		if err := store.Delete(name); err != nil {
			return fmt.Errorf("eliminar secreto: %w", err)
		}
	case "rotate":
		if err := store.Rotate(); err != nil {
			return fmt.Errorf("rotar llave: %w", err)
		}
	case "keypath":
		_, err = fmt.Fprintf(stdout, "%s\nRespalda esta llave por separado.\n", store.KeyPath())
		return err
	}
	return nil
}
