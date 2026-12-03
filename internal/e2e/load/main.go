// Command load fills a PiM database with the offline Juice Shop mirror
// fixture, so the web smoke test can run against a real "pim serve".
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Miguel7293/PiM/internal/e2e"
	"github.com/Miguel7293/PiM/internal/store"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("load", flag.ContinueOnError)
	f.SetOutput(stderr)
	db := f.String("db", "", "path to the database to create or update")
	mirror := f.String("mirror", "testdata/e2e/mirror/mirror.json", "path to the mirror fixture")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	// An empty path would make store.Open fall back to the default data
	// directory, which must never be touched by a fixture load.
	if *db == "" {
		return errors.New("--db is required")
	}
	st, err := store.Open(*db)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	if err = e2e.LoadMirror(ctx, st, *mirror); err != nil {
		st.Close()
		return err
	}
	if err = st.Close(); err != nil {
		return fmt.Errorf("close database: %w", err)
	}
	return nil
}
