package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const root = "../../.."

// TestUpToDate fails when a dependency changes without regenerating the
// notices. It uses neither the network nor node_modules.
func TestUpToDate(t *testing.T) {
	var recorded inputs
	if err := readJSON("../inputs.json", &recorded); err != nil {
		t.Fatal(err)
	}
	current, err := readInputs(root)
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile("../THIRD_PARTY_NOTICES.txt")
	if err != nil {
		t.Fatal(err)
	}
	current.SHA256 = digest(string(text))
	// Package cmd/pim checks the linked modules.
	current.Linked = recorded.Linked
	if !reflect.DeepEqual(current, recorded) {
		got, _ := json.MarshalIndent(current, "", "  ")
		t.Errorf("dependencies changed: run npm ci in web and go generate ./internal/notices\ninputs now: %s", got)
	}
	for path, version := range recorded.Linked {
		if recorded.Required[path] != version {
			t.Errorf("%s: notices are for %s, go.mod has %s", path, version, recorded.Required[path])
		}
		if !strings.Contains(string(text), "\n"+path+"\nVersion: "+version+"\n") {
			t.Errorf("no notice for %s %s", path, version)
		}
	}
	if strings.Contains(string(text), "\r") {
		t.Error("the notices have CR line endings")
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func readText(t *testing.T, name string) string {
	t.Helper()
	data, err := texts.ReadFile("texts/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInputsFollowDependencies(t *testing.T) {
	read := func(gomod, lock string) inputs {
		dir := t.TempDir()
		writeFiles(t, dir, map[string]string{
			"go.mod":                         gomod,
			"web/package-lock.json":          lock,
			"scripts/build.sh":               "for target in linux/amd64 windows/amd64; do\n",
			"internal/methodology/data.json": `{"sources":[{"name":"CWE","version":"1"}]}`,
		})
		in, err := readInputs(dir)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	const mod = "module m\n\ngo 1.25.0\n\ntoolchain go1.27.4\n\nrequire example.com/a v1.0.0\n"
	const lock = `{"packages":{
		"":{"dependencies":{"a":"1"}},
		"node_modules/a":{"version":"1.0.0","dependencies":{"b":"1"}},
		"node_modules/b":{"version":"1.0.0"},
		"node_modules/a/node_modules/b":{"version":"2.0.0"},
		"node_modules/eslint":{"version":"1.0.0"},
		"node_modules/vite":{"version":"3.0.0"},
		"node_modules/rolldown":{"version":"4.0.0"}}}`
	base := read(mod, lock)
	if !slices.Equal(base.Targets, []string{"linux/amd64", "windows/amd64"}) {
		t.Errorf("targets = %v", base.Targets)
	}
	if got := sortedKeys(base.NPM); !slices.Equal(got, []string{"node_modules/a", "node_modules/a/node_modules/b", "node_modules/rolldown", "node_modules/vite"}) {
		t.Errorf("npm packages = %v", got)
	}
	for name, changed := range map[string]inputs{
		"module":         read(strings.Replace(mod, "a v1.0.0", "a v1.0.1", 1), lock),
		"replace":        read(mod+"\nreplace example.com/a => example.com/b v1.0.0\n", lock),
		"toolchain":      read(strings.Replace(mod, "1.27.4", "1.27.5", 1), lock),
		"transitive npm": read(mod, strings.Replace(lock, "2.0.0", "2.0.1", 1)),
		"bundler":        read(mod, strings.Replace(lock, "3.0.0", "3.0.1", 1)),
	} {
		if reflect.DeepEqual(base, changed) {
			t.Errorf("%s: the change was not noticed", name)
		}
	}
	if !reflect.DeepEqual(base, read(mod, strings.Replace(lock, `eslint":{"version":"1.0.0"`, `eslint":{"version":"1.0.1"`, 1))) {
		t.Error("a development tool that is not in the bundle changed the inputs")
	}
}

func TestMissingLicenseFails(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"a.go":         "package a\n",
		"b/b.go":       "package b\n",
		"b/LICENSE":    readText(t, "heap.txt"),
		"web/x/x.json": "{}",
	})
	u := &unit{path: "example.com/a", dir: dir, dirs: map[string]bool{".": true}, files: map[string]bool{"a.go": true}}
	// The only license belongs to a package that is not linked.
	if _, err := u.component(); err == nil || !strings.Contains(err.Error(), "no license file") {
		t.Errorf("module without a license: err = %v", err)
	}
	writeFiles(t, dir, map[string]string{"LICENSE": "Ask me first."})
	if _, err := u.component(); err == nil || !strings.Contains(err.Error(), "unrecognized license") {
		t.Errorf("module with an unknown license: err = %v", err)
	}

	writeFiles(t, dir, map[string]string{"node_modules/p/package.json": `{"name":"p","version":"1.0.0","license":"MIT"}`})
	p := lockPackage{Version: "1.0.0"}
	if _, err := npmPackage(dir, "node_modules/p", p, nil); err == nil {
		t.Error("npm package without a license file was accepted")
	}
	writeFiles(t, dir, map[string]string{"node_modules/p/LICENSE": readText(t, "heap.txt")})
	if _, err := npmPackage(dir, "node_modules/p", p, nil); err != nil {
		t.Errorf("npm package with a license: %v", err)
	}
	if _, err := npmPackage(dir, "node_modules/p", lockPackage{Version: "2.0.0"}, nil); err == nil {
		t.Error("a version other than the locked one was accepted")
	}
}

func TestUnitComponent(t *testing.T) {
	dir := t.TempDir()
	mit := readText(t, "heap.txt")
	writeFiles(t, dir, map[string]string{
		"LICENSE":        mit,
		"NOTICE":         "Portions by Someone.\r\n",
		"a.go":           "// Copyright 2020 A. Use is governed by a license\n// that can be found in the LICENSE file.\n\npackage a\n\n/* Copyright (c) 1993 Sun */\n",
		"m.s":            "// Copyright (c) 1994 Lucent\n// All rights reserved.\n\nTEXT x\n",
		"other/LICENSE":  "not linked",
		"in/LICENSE.txt": mit,
		"in/in.go":       "package in\n",
	})
	u := &unit{path: "example.com/a", version: "v1", dir: dir,
		dirs:  map[string]bool{".": true, "in": true},
		files: map[string]bool{"a.go": true, "m.s": true, "in/in.go": true}}
	c, err := u.component()
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, s := range c.texts {
		titles = append(titles, s.title)
	}
	want := []string{"LICENSE", "in/LICENSE.txt", "NOTICE", "notice in a.go", "notice in m.s"}
	if c.license != "MIT" || !slices.Equal(titles, want) {
		t.Errorf("license %q, texts %q; want MIT, %q", c.license, titles, want)
	}
	text := render([]component{c})
	for _, want := range []string{"Portions by Someone.\n", "Copyright (c) 1993 Sun", "Copyright (c) 1994 Lucent\nAll rights reserved."} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered notices lack %q", want)
		}
	}
	if strings.Contains(text, "\r") {
		t.Error("rendered notices have CR")
	}
}

func TestClassify(t *testing.T) {
	for name, want := range map[string]string{
		"heap.txt": "MIT", "lodash.txt": "MIT", "gl-matrix.txt": "MIT",
		"cwe.txt": "MITRE terms of use", "capec.txt": "MITRE terms of use", "attack.txt": "MITRE terms of use",
	} {
		if got, err := classify(readText(t, name)); err != nil || !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v, %v; want %s", name, got, err, want)
		}
	}
	if _, err := expression([]string{"MIT", "SSPL-1.0"}); err == nil {
		t.Error("a license that was not reviewed was accepted")
	}
	if got, _ := expression([]string{"MIT", "Apache-2.0 OR MIT", "MIT"}); got != "(Apache-2.0 OR MIT) AND MIT" {
		t.Errorf("expression = %q", got)
	}
}

func TestReferences(t *testing.T) {
	got, err := references("subject to the Apple Public Source License\n Version 2.0 (the 'License')")
	if err != nil || !slices.Equal(got, []string{"APSL-2.0"}) {
		t.Errorf("references = %v, %v", got, err)
	}
	if _, err := references("under the terms of the GNU General Public License version 2"); err == nil {
		t.Error("a copyleft notice that was not reviewed was accepted")
	}
}

// TestGrammars covers gotreesitter, whose grammars have licenses of their own,
// before the command links it.
func TestGrammars(t *testing.T) {
	components, _, err := goComponents(root, []string{runtime.GOOS + "/" + runtime.GOARCH}, "./internal/jsimports")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(components, func(c component) bool { return c.name == grammarModule })
	if i < 0 {
		t.Fatalf("%s is not linked by internal/jsimports", grammarModule)
	}
	c := components[i]
	for _, want := range []string{"javascript (MIT)", "tsx (MIT)", "typescript (MIT)"} {
		if !strings.Contains(c.note, want) {
			t.Errorf("note %q lacks %s", c.note, want)
		}
	}
	for _, want := range []string{"MIT", "GPL-3.0", "MPL-2.0"} {
		if !strings.Contains(c.license, want) {
			t.Errorf("license %q lacks %s", c.license, want)
		}
	}
	if !slices.ContainsFunc(c.texts, func(s section) bool {
		return s.title == "THIRD_PARTY_NOTICES" && strings.Contains(s.text, "GNU GENERAL PUBLIC LICENSE")
	}) {
		t.Error("the notices of the grammars are missing")
	}
}
