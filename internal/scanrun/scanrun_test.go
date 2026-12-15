package scanrun

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/agents/recon"
	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/orchestrator"
	"github.com/Miguel7293/PiM/internal/store"
)

func npmProject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{
		"package.json":      `{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}}`,
		"package-lock.json": `{"name":"demo","lockfileVersion":2,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"example":"1.0.0"}},"node_modules/example":{"version":"1.0.0"}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// resolvedPath is what ResolveTarget returns for path: the temp dir may sit
// behind a link (/var -> /private/var on macOS).
func resolvedPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestResolveTarget(t *testing.T) {
	project := resolvedPath(t, npmProject(t))
	if got, err := ResolveTarget(project); err != nil || got != project {
		t.Fatalf("project dir = %q, %v", got, err)
	}
	manifest := filepath.Join(project, "package.json")
	if got, err := ResolveTarget(manifest); err != nil || got != manifest {
		t.Fatalf("manifest = %q, %v", got, err)
	}
	empty := t.TempDir()
	if _, err := ResolveTarget(empty); !errors.Is(err, recon.ErrNoManifest) {
		t.Fatalf("empty dir: %v", err)
	}
	if _, err := ResolveTarget(filepath.Join(project, "package-lock.json")); !errors.Is(err, recon.ErrNoManifest) {
		t.Fatalf("other file: %v", err)
	}
	missing := filepath.Join(empty, "missing")
	_, err := ResolveTarget(missing)
	if !errors.Is(err, ErrNoTarget) || strings.Contains(err.Error(), empty) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := ResolveTarget(""); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("empty target: %v", err)
	}
}

func TestResolveTargetRejectsUNCPaths(t *testing.T) {
	// The host name is reserved (.invalid): even if the check regressed, the
	// test could not reach a real SMB server.
	for _, target := range []string{
		`\\pim-test.invalid\share`,
		`\\pim-test.invalid\share\project`,
		`\\?\UNC\pim-test.invalid\share\project`,
		`\\?\C:\project`,
		`\\.\pipe\pim-test`,
		`\\.\C:\project`,
		`//pim-test.invalid/share/project`,
		`/\pim-test.invalid\share`,
		`\/pim-test.invalid/share`,
	} {
		t.Run(target, func(t *testing.T) {
			_, err := ResolveTarget(target)
			if !errors.Is(err, ErrNoTarget) || strings.Contains(err.Error(), "pim-test") {
				t.Fatalf("ResolveTarget(%q) = %v, want ErrNoTarget", target, err)
			}
		})
	}
	for _, path := range []string{`C:\project`, `/home/user/project`, `project`, `.\project`, `/`} {
		if remotePath(path) {
			t.Errorf("remotePath(%q) = true for a local path", path)
		}
	}
}

type events struct{ list []orchestrator.Event }

func (e *events) Emit(ev orchestrator.Event) { e.list = append(e.list, ev) }

func TestRunWithFixtureMirror(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "pim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.ReplaceOSV(context.Background(), "npm", func(emit func(store.Vuln) error) error {
		return emit(store.Vuln{ID: "OSV-TEST-1", Affected: []store.Affected{{Package: store.Package{Ecosystem: "npm", Name: "example"}, Versions: []string{"1.0.0"}}}})
	})
	if err != nil {
		t.Fatal(err)
	}
	scan := &orchestrator.Scan{ID: "s1", Target: npmProject(t), StartedAt: time.Now(), Findings: &findings.Set{}}
	sink := &events{}
	if err := Run(context.Background(), scan, s, nil, sink); err != nil {
		t.Fatal(err)
	}
	if scan.Structure == nil || len(scan.Findings.All()) != 1 || scan.Coverage == nil {
		t.Fatalf("scan = %+v", scan)
	}
	if len(sink.list) == 0 || sink.list[0].Agent != "recon" || sink.list[0].Kind != orchestrator.Started {
		t.Fatalf("events = %+v", sink.list)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, &orchestrator.Scan{Target: scan.Target, Findings: &findings.Set{}}, s, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled run: %v", err)
	}
	if err := Run(context.Background(), &orchestrator.Scan{}, s, nil, nil); err == nil {
		t.Fatal("accepted a scan without findings set")
	}
}

func TestLoadModel(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tt := range []struct {
		config string
		want   AI
	}{
		{`{"models":{"local":{"provider":"ollama","model":"m","base_url":"http://127.0.0.1:1"}},"agents":{"default":["local"]}}`, AI{"local", "Ollama"}},
		{`{"models":{"c":{"provider":"anthropic","model":"m","key_env":"PIM_TEST_KEY"}},"agents":{"verifier":["c"],"default":["c"]}}`, AI{"cloud", "Anthropic"}},
	} {
		model, ai, err := LoadModel(write("models.json", tt.config), nil)
		if err != nil || model == nil || ai != tt.want {
			t.Fatalf("LoadModel = %v, %+v, %v; want %+v", model, ai, err, tt.want)
		}
	}
	secret := write("secret.json", `{"models":{"key":"secret-value"}}`)
	if _, _, err := LoadModel(secret, nil); err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("secret config: %v", err)
	}
	if _, _, err := LoadModel(filepath.Join(dir, "missing.json"), nil); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("missing config: %v", err)
	}
}

func TestResolveTargetRejectsSymlinkManifest(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(t.TempDir(), "secret-destination")
	if err := os.WriteFile(dest, []byte("module example/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "go.mod")
	if err := os.Symlink(dest, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, target := range []string{root, path} {
		_, err := ResolveTarget(target)
		if err == nil || strings.Contains(err.Error(), dest) {
			t.Fatalf("unsafe target: %v", err)
		}
	}
}

func TestResolveTargetIntermediateSymlinks(t *testing.T) {
	root := resolvedPath(t, t.TempDir())
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte("module example/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	link("project", "local")
	if got, err := ResolveTarget(filepath.Join(root, "local", "go.mod")); err != nil || got != filepath.Join(project, "go.mod") {
		t.Fatalf("local link: %q, %v", got, err)
	}
	link(`\\pim-test.invalid\share`, "remote")
	link("remote", "chain")
	link("loop2", "loop1")
	link("loop1", "loop2")
	for _, name := range []string{"remote", "chain", "loop1"} {
		t.Run(name, func(t *testing.T) {
			_, err := ResolveTarget(filepath.Join(root, name, "go.mod"))
			if !errors.Is(err, ErrNoTarget) || strings.Contains(err.Error(), "pim-test") {
				t.Fatalf("unsafe target: %v", err)
			}
		})
	}
}

func TestResolveTargetJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junctions require Windows")
	}
	root := t.TempDir()
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte("module example/app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(root, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, project).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if got, err := ResolveTarget(junction); err != nil || got != project {
		t.Fatalf("final junction: %q, %v", got, err)
	}
	manifestLink := filepath.Join(root, "go.mod")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", manifestLink, project).CombinedOutput(); err != nil {
		t.Fatalf("mklink manifest: %v: %s", err, out)
	}
	for _, name := range []string{"go.mod", "GO.MOD", "go.mod::$INDEX_ALLOCATION"} {
		got, err := ResolveTarget(filepath.Join(root, name))
		if err != nil || got != project {
			t.Fatalf("junction %s: %q, %v", name, got, err)
		}
	}
	fileLink := filepath.Join(root, "file-link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", fileLink, filepath.Join(project, "go.mod")).CombinedOutput(); err != nil {
		t.Fatalf("mklink file: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(fileLink); _ = os.Remove(manifestLink); _ = os.Remove(junction) })
	if _, err := ResolveTarget(fileLink); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("linked file: %v", err)
	}
	got, err := ResolveTarget(filepath.Join(junction, "go.mod"))
	if err != nil || got != filepath.Join(project, "go.mod") {
		t.Fatalf("junction: %q, %v", got, err)
	}
}

func TestResolveTargetWindowsRootedLinks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows paths")
	}
	for _, dest := range []string{`\a\b`, `\Device\Mup\h\s`} {
		t.Run(dest, func(t *testing.T) {
			root := t.TempDir()
			link := filepath.Join(root, "link")
			if err := os.Symlink(dest, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			_, err := ResolveTarget(filepath.Join(link, "go.mod"))
			if !errors.Is(err, ErrNoTarget) {
				t.Fatalf("rooted link: %v", err)
			}
		})
	}
}

func TestInvalidDriveRelativeLinkDestination(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows paths")
	}
	if !invalidLinkDestination(`D:foo`) {
		t.Fatal("drive-relative destination accepted")
	}
}
