package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLicenses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	t.Setenv("PIM_DATA_DIR", dir)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"licenses"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"modernc.org/sqlite", "Go standard library", "react-dom", "cytoscape", "SIL OPEN FONT LICENSE", "ATT&CK",
		"Permission is hereby granted, free of charge",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("pim licenses does not print %q", want)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("pim licenses touched the data directory: %v", err)
	}
	if err := run(context.Background(), []string{"licenses", "extra"}, io.Discard, io.Discard); err == nil {
		t.Error("an extra argument was accepted")
	}
}

// The test lives here because the test cache then notices any new import of
// the command.
func TestLinkedModulesHaveNotices(t *testing.T) {
	data, err := os.ReadFile("../../internal/notices/inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Linked map[string]string `json:"linked_modules"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v: %s", err, stderr.String())
	}
	modules := 0
	for line := range strings.Lines(string(out)) {
		path, version, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		modules++
		if recorded.Linked[path] != version {
			t.Errorf("%s %s is linked but has no notice: run go generate ./internal/notices", path, version)
		}
	}
	if modules == 0 {
		t.Error("go list returned no modules")
	}
}
