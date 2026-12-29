package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunInOrder(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	r := f.run()
	if _, err := r.InstalledVersion("example", "/app/package.json"); err == nil {
		t.Error("a version was read before Prepare")
	}
	if err := r.Prepare(f.spec()); err != nil {
		t.Fatal(err)
	}
	if v, err := r.InstalledVersion("example", "/app/package.json"); err != nil || v != "1.2.3" {
		t.Errorf("version = %q, %v", v, err)
	}
	out, err := r.Execute()
	if err != nil || string(out) != "started client\n" {
		t.Errorf("output = %q, %v", out, err)
	}
	if state, err := r.CopyState(); err != nil || !state.Running {
		t.Errorf("copy = %+v, %v", state, err)
	}
	if _, err := r.InstalledVersion("example", "/app/package.json"); err == nil {
		t.Error("a version was read after the start")
	}
	if _, err := r.Execute(); err == nil {
		t.Error("the run was executed twice")
	}
	if err := errors.Join(r.Stop(), r.Stop()); err != nil {
		t.Error(err)
	}
	f.wantNothingLeft()

	// Both containers are created and verified before either starts.
	want := []string{"info", "image", "image", "create", "inspect", "create", "inspect", "cp", "start", "start", "inspect"}
	if got := f.commands(); len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Errorf("commands = %q, want them to start with %q", got, want)
	}
	for _, c := range f.calls() {
		if c.Args[0] != "--config" || c.Args[1] != f.config || c.Args[2] != "--host" || c.Args[3] != fakeEndpoint {
			t.Errorf("global options = %q", c.Args[:4])
		}
		if slices.ContainsFunc(c.Env, func(v string) bool { return strings.HasPrefix(v, "DOCKER_") }) {
			t.Error("a DOCKER_ variable reached the CLI")
		}
		if slices.Contains(c.Args, "prune") {
			t.Errorf("prune was used: %q", c.Args)
		}
	}
}

func TestNothingStartsAfterAFailure(t *testing.T) {
	t.Parallel()
	weak := map[string]any{"HostConfig.Privileged": true}
	leak := "invalid value " + secret
	for name, tc := range map[string]struct {
		script script
		want   error
	}{
		"weak copy":                 {script{Set: map[string]map[string]any{roleCopy: weak}}, ErrRejected},
		"weak client":               {script{Set: map[string]map[string]any{roleClient: weak}}, ErrRejected},
		"client on another network": {script{Set: map[string]map[string]any{roleClient: {"HostConfig.NetworkMode": "bridge"}}}, ErrRejected},
		"create copy":               {script{Fail: map[string]string{"create copy": leak}}, nil},
		"create client":             {script{Fail: map[string]string{"create client": leak}}, nil},
		"create leaves the copy":    {script{FailAfter: map[string]string{"create copy": leak}}, nil},
		"create leaves the client":  {script{FailAfter: map[string]string{"create client": leak}}, nil},
		"inspect client":            {script{Fail: map[string]string{"inspect client": leak}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, tc.script)
			r := f.run()
			err := r.Prepare(f.spec())
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("the error contains a variable of the image: %v", err)
			}
			if _, err := r.Execute(); err == nil {
				t.Error("a failed run was executed")
			}
			if slices.Contains(f.commands(), "start") {
				t.Error("a container was started")
			}
			f.wantNothingLeft()
		})
	}
}

func TestStartErrorsHideTheImage(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"start copy", "start client"} {
		f := newFake(t, script{Fail: map[string]string{key: "exec: " + secret + ": executable file not found"}})
		r := f.run()
		if err := r.Prepare(f.spec()); err != nil {
			t.Fatal(err)
		}
		_, err := r.Execute()
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("%s: err = %v", key, err)
		}
		if err := r.Stop(); err != nil {
			t.Error(err)
		}
		f.wantNothingLeft()
	}
}

func TestInvalidSpecCreatesNothing(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	good := f.spec()
	for name, change := range map[string]func(*Spec){
		"no copy":        func(s *Spec) { s.Copy = Image{} },
		"no client":      func(s *Spec) { s.Client = Image{} },
		"no client time": func(s *Spec) { s.ClientTime = 0 },
		"long client":    func(s *Spec) { s.ClientTime = time.Hour },
		"copy limits":    func(s *Spec) { s.CopyLimits.MemoryBytes = 1 },
		"client limits":  func(s *Spec) { s.ClientLimits.Processes = -1 },
		"copy volume":    func(s *Spec) { s.Copy = s.Client },
	} {
		s := good
		change(&s)
		if err := f.run().Prepare(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if slices.Contains(f.commands(), "create") {
		t.Error("a container was created")
	}
	for _, limit := range []time.Duration{0, -1, time.Hour} {
		if _, err := f.NewRun(t.Context(), limit); err == nil {
			t.Errorf("a limit of %s was accepted", limit)
		}
	}
	f.wantNothingLeft()
}

func TestCancelledRunIsDestroyed(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{Sleep: map[string]bool{"start client": true}})
	ctx, cancel := context.WithCancel(t.Context())
	r, err := f.NewRun(ctx, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Prepare(f.spec()); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, cancel)
	if _, err := r.Execute(); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the cancellation", err)
	}
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	f.wantNothingLeft()
}

func TestTimeLimitDestroysWithoutTheCaller(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	spec := f.spec()
	r, err := f.NewRun(t.Context(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Written directly, so a slow computer cannot use up the time first.
	f.seed(r.ID())
	for deadline := time.Now().Add(30 * time.Second); f.left("containers") > 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	if n := f.left("containers"); n != 0 {
		t.Errorf("%d containers after the time limit", n)
	}
	if err := r.Prepare(spec); !errors.Is(err, ErrTimeLimit) {
		t.Errorf("err = %v, want the time limit", err)
	}
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	f.wantNothingLeft()
}

func TestStopCanBeRepeatedAfterAnError(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	r := f.run()
	if err := r.Prepare(f.spec()); err != nil {
		t.Fatal(err)
	}
	f.script(script{Fail: map[string]string{"ps": "Cannot connect to the Docker daemon"}})
	if err := r.Stop(); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("err = %v", err)
	}
	if ids, _ := f.state.list(); len(ids) != 1 {
		t.Error("a run with remains was forgotten")
	}
	f.script(script{})
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	f.wantNothingLeft()
}

func TestStopReportsWhatItCannotRemove(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{Fail: map[string]string{"rm copy": "device busy"}})
	r := f.run()
	if err := r.Prepare(f.spec()); err != nil {
		t.Fatal(err)
	}
	if err := r.Stop(); err == nil || !strings.Contains(err.Error(), "still present") {
		t.Errorf("err = %v", err)
	}
	// A volume that survives its container is removed by name.
	f.script(script{KeepVol: true})
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	if f.left("containers") != 0 {
		t.Error("the copy is still present")
	}
}

func TestVolumeOutlivesItsContainer(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{KeepVol: true})
	r := f.run()
	if err := errors.Join(r.Prepare(f.spec()), r.Stop()); err != nil {
		t.Error(err)
	}
	f.wantNothingLeft()
}

func TestOpenRefuses(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	ok := f.host()
	used := t.TempDir()
	if err := os.MkdirAll(filepath.Join(used, "docker-config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(used, "docker-config", "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(f.calls())
	for name, tc := range map[string]struct {
		dir string
		h   host
	}{
		"inside a container": {t.TempDir(), host{ok.lookPath, ok.getenv, ok.environ, func() []string { return []string{"/.dockerenv"} }}},
		"no docker":          {t.TempDir(), host{func(string) (string, error) { return "", errors.New("not found") }, ok.getenv, ok.environ, ok.signs}},
		"remote engine":      {t.TempDir(), host{ok.lookPath, func(string) string { return "tcp://127.0.0.1:2375" }, ok.environ, ok.signs}},
		"used configuration": {used, ok},
	} {
		if _, err := open(t.Context(), tc.dir, tc.h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := len(f.calls()) - before; n != 0 {
		t.Errorf("docker was called %d times", n)
	}
	f.script(script{Info: `{"OSType":"windows"}`})
	if _, err := open(t.Context(), t.TempDir(), ok); err == nil {
		t.Error("an engine that does not meet the requirements was accepted")
	}
}

func TestImageReferences(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	before := len(f.calls())
	digest := strings.Repeat("a", 64)
	for _, ref := range []string{"", "app", "app:latest", "app:1@sha256:" + digest, digest, "sha256:abc", "--help", "-x@sha256:" + digest} {
		if _, err := f.Image(t.Context(), ref); err == nil {
			t.Errorf("%q was accepted", ref)
		}
	}
	if len(f.calls()) != before {
		t.Error("docker was called with an invalid reference")
	}
	for _, ref := range []string{"app@sha256:" + digest, "localhost:5000/team/app@sha256:" + digest} {
		if !imageDigest.MatchString(ref) {
			t.Errorf("%q was refused", ref)
		}
	}
	if _, err := f.Image(t.Context(), "sha256:"+digest); err == nil || !strings.Contains(err.Error(), "not on this computer") {
		t.Errorf("err = %v", err)
	}
}

// dead registers a run whose PiM no longer exists.
func (f fake) dead(endpoint string) string {
	f.t.Helper()
	id, lock, err := f.state.create(endpoint)
	if err != nil {
		f.t.Fatal(err)
	}
	lock.Close()
	return id
}

func TestOfficialImage(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	if image, err := f.OfficialImage(t.Context(), "1.2.3"); err != nil || image.ID() != clientImage {
		t.Errorf("image = %q, %v", image.ID(), err)
	}
	for _, version := range []string{"", "9.9.9", "latest@x", "1.2.3+dirty", "--help"} {
		if _, err := f.OfficialImage(t.Context(), version); err == nil {
			t.Errorf("%q was accepted", version)
		}
	}
	if slices.Contains(f.commands(), "pull") {
		t.Error("an image was downloaded")
	}
}

func TestCleanStale(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	active := f.run()
	if err := active.Prepare(f.spec()); err != nil {
		t.Fatal(err)
	}
	dead, empty, elsewhere := f.dead(fakeEndpoint), f.dead(fakeEndpoint), f.dead("unix:///other.sock")
	f.seed(dead)
	f.seed(elsewhere)
	f.seed(strings.Repeat("f", 32))
	f.seed("not a run")

	result, err := f.CleanStale(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Removed, []string{dead}) {
		t.Errorf("removed = %v, want %s", result.Removed, dead)
	}
	if len(result.Warnings) != 3 {
		t.Errorf("warnings = %q, want 3", result.Warnings)
	}
	if n := f.left("containers"); n != 5 {
		t.Errorf("%d containers left, want the 2 active and the 3 in doubt", n)
	}
	ids, err := f.state.list()
	if err != nil || slices.Contains(ids, dead) || slices.Contains(ids, empty) || !slices.Contains(ids, elsewhere) || !slices.Contains(ids, active.ID()) {
		t.Errorf("run files = %v, %v", ids, err)
	}
	if out, err := active.Execute(); err != nil || len(out) == 0 {
		t.Errorf("the active run was affected: %v", err)
	}
	if err := active.Stop(); err != nil {
		t.Error(err)
	}
}

func TestCleanStaleKeepsTheRecordOnError(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{Fail: map[string]string{"rm copy": "busy"}})
	f.seed(f.dead(fakeEndpoint))
	if _, err := f.CleanStale(t.Context()); err == nil {
		t.Error("no error")
	}
	f.script(script{})
	if result, err := f.CleanStale(t.Context()); err != nil || len(result.Removed) != 1 {
		t.Errorf("second attempt: %+v, %v", result, err)
	}
	f.wantNothingLeft()
}

func TestRunsStartWhileOthersClean(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	spec := f.spec()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r, err := f.NewRun(t.Context(), time.Minute)
			if err != nil {
				t.Error(err)
				return
			}
			if err := r.Prepare(spec); err != nil {
				t.Error(err)
			}
			if _, err := r.Execute(); err != nil {
				t.Error(err)
			}
			if err := r.Stop(); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if result, err := f.CleanStale(t.Context()); err != nil || len(result.Removed) != 0 {
				t.Errorf("result = %+v, %v", result, err)
			}
		})
	}
	wg.Wait()
	f.wantNothingLeft()
}

func TestStopRun(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{Sleep: map[string]bool{"start client": true}})
	r, other := f.run(), f.run()
	if err := errors.Join(r.Prepare(f.spec()), other.Prepare(f.spec())); err != nil {
		t.Fatal(err)
	}
	if err := f.StopRun(t.Context(), r.ID()); err != nil {
		t.Fatal(err)
	}
	if n := f.left("containers"); n != 2 {
		t.Errorf("%d containers left, want the 2 of the other run", n)
	}
	if _, err := r.Execute(); !errors.Is(err, ErrStopped) {
		t.Errorf("err = %v, want ErrStopped", err)
	}
	if err := errors.Join(r.Stop(), other.Stop()); err != nil {
		t.Error(err)
	}

	early := f.run()
	if ids, err := f.Runs(); err != nil || !slices.Equal(ids, []string{early.ID()}) || early.Err() != nil {
		t.Errorf("runs = %v, %v, reason %v", ids, err, early.Err())
	}
	if err := f.StopRun(t.Context(), early.ID()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(early.Err(), ErrStopped) {
		t.Errorf("reason = %v, want ErrStopped", early.Err())
	}
	if err := early.Prepare(f.spec()); !errors.Is(err, ErrStopped) {
		t.Errorf("err = %v, want ErrStopped", err)
	}

	dead := f.dead(fakeEndpoint)
	f.seed(dead)
	if err := f.StopRun(t.Context(), dead); err != nil {
		t.Error(err)
	}
	for _, id := range []string{"", "x", "../guard", strings.Repeat("a", 32), dead} {
		if err := f.StopRun(t.Context(), id); err == nil {
			t.Errorf("%q was accepted", id)
		}
	}
	f.wantNothingLeft()
}

func TestOutputLimit(t *testing.T) {
	t.Parallel()
	c := &capped{limit: 4, strict: true}
	if _, err := c.Write([]byte("12345")); !errors.Is(err, errTooLarge) || c.buf.String() != "1234" {
		t.Errorf("%q, %v", c.buf.String(), err)
	}
	f := newFake(t, script{})
	if _, err := f.dockerMax(t.Context(), 10, "info"); !errors.Is(err, errTooLarge) {
		t.Errorf("err = %v, want errTooLarge", err)
	}
}

// An image made from a copy with docker commit keeps its labels, and so does any
// container that the operator starts from it.
func TestContainersOfOthersAreNotTouched(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	stopped, asked := f.run(), f.run()
	dead := f.dead(fakeEndpoint)
	f.seed(dead)
	if err := errors.Join(stopped.Prepare(f.spec()), asked.Prepare(f.spec())); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{stopped.ID(), asked.ID(), dead} {
		f.seedNamed(id, "debugging")
		f.seedNamed(id, "pim-pom-"+id+"-copy-2")
	}
	if err := errors.Join(stopped.Stop(), f.StopRun(t.Context(), asked.ID()), asked.Stop()); err != nil {
		t.Error(err)
	}
	if result, err := f.CleanStale(t.Context()); err != nil || !slices.Equal(result.Removed, []string{dead}) {
		t.Errorf("result = %+v, %v", result, err)
	}
	if n := f.left("containers"); n != 6 {
		t.Errorf("%d containers left, want the 6 that PoM did not create", n)
	}
	// They are not hidden: the next time they belong to no known run.
	if result, err := f.CleanStale(t.Context()); err != nil || len(result.Warnings) != 6 {
		t.Errorf("result = %+v, %v", result, err)
	}
}

func TestErrorsHideTheFolders(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	const private = "private-folder"
	folder := func(blocked string) string {
		dir := filepath.Join(t.TempDir(), private)
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, blocked)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, blocked), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	hidden := func(name string, err error) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), private) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for _, blocked := range []string{"runs", "docker-config", "docker-config/config.json"} {
		_, err := open(t.Context(), folder(blocked), f.host())
		hidden(blocked, err)
	}

	h := f.host()
	program := filepath.Join(folder("docker.txt"), "docker.txt")
	h.lookPath = func(string) (string, error) { return program, nil }
	_, err := open(t.Context(), t.TempDir(), h)
	hidden("docker", err)

	dir := filepath.Join(t.TempDir(), private)
	e, err := open(t.Context(), dir, f.host())
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	if err := os.Mkdir(e.state.lockPath(id), 0o700); err != nil {
		t.Fatal(err)
	}
	hidden("run file", e.StopRun(t.Context(), id))
	if result, err := e.CleanStale(t.Context()); err != nil || len(result.Warnings) != 1 || strings.Contains(result.Warnings[0], private) {
		t.Errorf("result = %+v, %v", result, err)
	}
	if err := os.RemoveAll(filepath.Join(string(e.state), "guard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(string(e.state), "guard"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = e.NewRun(t.Context(), time.Minute)
	hidden("guard", err)
}
