package runner

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Miguel7293/PiM/internal/findings"
	"github.com/Miguel7293/PiM/internal/pom/authz"
	"github.com/Miguel7293/PiM/internal/pom/checks"
	"github.com/Miguel7293/PiM/internal/store"
)

// The variables and the label are the ones of the tests of the sandbox.
const (
	dockerVar   = "PIM_POM_DOCKER_TEST"
	requiredVar = "PIM_POM_DOCKER_REQUIRED"
	pimImageVar = "PIM_POM_DOCKER_PIM_IMAGE"
	testLabel   = "pim.pom.test"
	runLabel    = "pim.pom.run"

	helperVar = "PIM_POM_RUNNER_HELPER"
	// lockAddress keeps the Docker tests of two packages from running at once:
	// those of the sandbox check that the engine does not change.
	lockAddress = "127.0.0.1:47098"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(helperVar); dir != "" {
		if err := helperMain(dir); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func unavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv(requiredVar) == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

func TestDockerRequired(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestDockerResults$", "-test.v")
	cmd.Env = append(os.Environ(), dockerVar+"=", requiredVar+"=1")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "--- FAIL") {
		t.Errorf("err = %v, want a failure:\n%s", err, out)
	}
}

func docker(t *testing.T, stdin io.Reader, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

type images struct {
	client string
	app    []byte
}

// openDocker waits for its turn, builds the programs, and checks at the end that
// no container or volume is left.
func openDocker(t *testing.T) images {
	t.Helper()
	if os.Getenv(dockerVar) != "1" {
		unavailable(t, "set %s=1 to use the Docker engine of this computer", dockerVar)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		unavailable(t, "docker is not in the PATH")
	}
	for deadline := time.Now().Add(8 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		l, err := net.Listen("tcp", lockAddress)
		if err == nil {
			t.Cleanup(func() { l.Close() })
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("other Docker tests did not finish: %v", err)
		}
	}
	inventory := func() string {
		containers := strings.Fields(docker(t, nil, "ps", "--all", "--quiet"))
		volumes := strings.Fields(docker(t, nil, "volume", "ls", "--quiet"))
		slices.Sort(containers)
		slices.Sort(volumes)
		return fmt.Sprint(containers, volumes)
	}
	before := inventory()
	t.Cleanup(func() {
		if after := inventory(); after != before {
			t.Errorf("the engine changed\nbefore: %s\nafter:  %s", before, after)
		}
	})
	i := images{client: os.Getenv(pimImageVar), app: build(t, "./testdata/app")}
	if i.client == "" {
		i.client = importImage(t, map[string][]byte{"pim": build(t, "../../../cmd/pim")}, "VOLUME /data", `ENTRYPOINT ["/pim","serve"]`)
	}
	return i
}

func build(t *testing.T, source string) []byte {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "program")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, source)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+docker(t, nil, "version", "--format", "{{.Server.Arch}}"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", source, err, out)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func importImage(t *testing.T, files map[string][]byte, changes ...string) string {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o555, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"import"}
	// The label makes every image unique, so removing it affects nobody else.
	for _, c := range append(changes, "USER 65532:65532", "LABEL "+testLabel+"="+strconv.FormatInt(time.Now().UnixNano(), 10)) {
		args = append(args, "--change", c)
	}
	id := docker(t, &archive, append(args, "-")...)
	t.Cleanup(func() { docker(t, nil, "image", "rm", id) })
	return id
}

func (i images) copy(t *testing.T, mode, version string) string {
	t.Helper()
	program := "/app"
	if mode == "absent" {
		program = "/absent"
	}
	return importImage(t, map[string][]byte{"app": i.app, manifest[1:]: []byte(`{"name":"` + pkg + `","version":"` + version + `"}`)},
		"EXPOSE 3000", `ENTRYPOINT ["`+program+`","`+mode+`"]`)
}

func (i images) request(app string) Request {
	r := request()
	r.Image, r.ClientImage = app, i.client
	return r
}

func TestDockerResults(t *testing.T) {
	i := openDocker(t)
	for _, c := range []struct {
		name, mode, version string
		change              func(*Request)
		result              findings.ValidationResult
		reason              string
		catalog             func(testing.TB) *checks.Catalog
	}{
		{"confirmed", "both", "0.0.1", nil, findings.Confirmed, "", example},
		{"refuted", "text", "0.0.1", nil, findings.Refuted, "", example},
		{"control repeated in the check", "repeat", "0.0.1", nil, findings.Inconclusive, checks.ReasonCheckRepeatsControl, example},
		{"control repeated, marker expected absent", "repeat", "0.0.1", nil, findings.Inconclusive, checks.ReasonCheckRepeatsControl, exampleAbsent},
		{"confirmed by absence", "text", "0.0.1", nil, findings.Confirmed, "", exampleAbsent},
		{"wrong route", "text", "0.0.1", func(r *Request) { r.Route = "/absent" }, findings.Inconclusive, checks.ReasonControlUnexpectedStatus, example},
		{"wrong manifest", "text", "0.0.1", func(r *Request) { r.Manifest = "/absent" + manifest }, findings.Inconclusive, ReasonVersionUnreadable, example},
		{"cut response", "cut", "0.0.1", nil, findings.Inconclusive, checks.ReasonCheckMissing, example},
		{"another version", "both", "0.0.2", nil, findings.Inconclusive, ReasonVersionMismatch, example},
		{"copy that ends", "exit", "0.0.1", nil, findings.Inconclusive, ReasonCopyNotRunning, example},
		{"copy that does not start", "absent", "0.0.1", nil, findings.Inconclusive, ReasonCopyNotRunning, example},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := i.request(i.copy(t, c.mode, c.version))
			if c.change != nil {
				c.change(&req)
			}
			dir := t.TempDir()
			s, a, _ := setup(t, filepath.Join(dir, "pim.db"), req.Image)
			if req.Route != route {
				// Authorized, but not a route of the application.
				if _, err := a.Authorize(t.Context(), authz.GrantRequest{ProjectID: project, AuthorizedBy: "ana", ImageDigest: req.Image,
					FindingIDs: []string{findingID}, Route: req.Route, TTL: time.Hour}); err != nil {
					t.Fatal(err)
				}
			}
			out, err := New(s, c.catalog(t), dir).Run(t.Context(), req)
			if err != nil || out.Validation == nil || out.Validation.Result != c.result || out.Validation.Reason != c.reason {
				t.Fatalf("validation = %+v, %v; want %s %s", out.Validation, err, c.result, c.reason)
			}
			if v := saved(t, s); v == nil || v.Result != c.result || v.ImageDigest != req.Image {
				t.Errorf("saved = %+v", v)
			}
		})
	}
}

// waitForBoth returns once the copy and the client of a run are up.
func waitForBoth(t *testing.T, id string) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if len(strings.Fields(docker(t, nil, "ps", "--quiet", "--filter", "label="+runLabel+"="+id))) == 2 {
			return
		}
	}
	t.Fatal("the run did not start")
}

func TestDockerCancel(t *testing.T) {
	i := openDocker(t)
	dir := t.TempDir()
	req := i.request(i.copy(t, "silent", "0.0.1"))
	s, a, _ := setup(t, filepath.Join(dir, "pim.db"), req.Image)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ids := make(chan string, 1)
	req.OnRun = func(id string) { ids <- id }
	done := make(chan error, 1)
	go func() {
		_, err := New(s, example(t), dir).Run(ctx, req)
		done <- err
	}()
	select {
	case id := <-ids:
		waitForBoth(t, id)
	case err := <-done:
		t.Fatalf("the run ended: %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, ErrStopped) {
		t.Errorf("err = %v, want ErrStopped", err)
	}
	if got := events(t, a); got != "started stopped" || saved(t, s) != nil {
		t.Errorf("events = %s, saved = %+v", got, saved(t, s))
	}
}

func TestDockerStopFromAnotherProcess(t *testing.T) {
	i := openDocker(t)
	dir := t.TempDir()
	req := i.request(i.copy(t, "silent", "0.0.1"))
	s, a, _ := setup(t, filepath.Join(dir, "pim.db"), req.Image)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = append(os.Environ(), helperVar+"="+dir, "PIM_POM_TEST_COPY="+req.Image, "PIM_POM_TEST_CLIENT="+req.ClientImage)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var id string
	if _, err := fmt.Fscanf(out, "run %s\n", &id); err != nil {
		t.Fatalf("the other process did not start: %v", err)
	}
	waitForBoth(t, id)
	r := New(s, example(t), dir)
	if stopped, err := r.Stop(t.Context(), "leo", id); err != nil || !slices.Equal(stopped, []string{id}) {
		t.Errorf("stopped = %v, %v", stopped, err)
	}
	rest, _ := io.ReadAll(out)
	if err := cmd.Wait(); err != nil {
		t.Errorf("the owner of the run: %v: %s", err, rest)
	}
	if got := events(t, a); got != "started stopped" || saved(t, s) != nil {
		t.Errorf("events = %s, saved = %+v", got, saved(t, s))
	}
	if _, err := r.Stop(t.Context(), "leo", id); !errors.Is(err, ErrUnknownRun) {
		t.Errorf("a finished run: %v", err)
	}
}

// helperMain is another PiM, whose run must be stopped from outside.
func helperMain(dir string) error {
	s, err := store.Open(filepath.Join(dir, "pim.db"))
	if err != nil {
		return err
	}
	defer s.Close()
	raw, err := os.ReadFile(filepath.Join("..", "checks", "testdata", "example.json"))
	if err != nil {
		return err
	}
	catalog, err := checks.Parse(raw)
	if err != nil {
		return err
	}
	req := request()
	req.Image, req.ClientImage = os.Getenv("PIM_POM_TEST_COPY"), os.Getenv("PIM_POM_TEST_CLIENT")
	req.OnRun = func(id string) { fmt.Println("run", id) }
	if _, err := New(s, catalog, dir).Run(context.Background(), req); !errors.Is(err, ErrStopped) {
		return fmt.Errorf("the run was not stopped: %w", err)
	}
	return nil
}
