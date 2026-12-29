package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests use the Docker engine of the computer. They only touch what they
// create, and check at the end that nothing of it is left.

const (
	helperVar = "PIM_POM_TEST_HELPER"
	juiceShop = "bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09"
	testLabel = "pim.pom.test"

	dockerVar   = "PIM_POM_DOCKER_TEST"
	requiredVar = "PIM_POM_DOCKER_REQUIRED"
	// pimImageVar holds the ID of an image built from the Dockerfile of PiM.
	pimImageVar = "PIM_POM_DOCKER_PIM_IMAGE"

	// lockAddress keeps these tests and the ones of the runner from using the
	// engine at the same time. It is the same in both packages.
	lockAddress = "127.0.0.1:47098"
)

func dockerRequired() bool { return os.Getenv(requiredVar) == "1" }

// unavailable skips the test, or fails it where the Docker tests are mandatory:
// there, a skipped test would look like a proof of the isolation.
func unavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if dockerRequired() {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

type realDocker struct {
	*Engine
	dir          string
	copy, client Image
}

func openReal(t *testing.T) realDocker {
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
	dir := t.TempDir()
	e, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	d := realDocker{Engine: e, dir: dir}
	before := d.inventory(t)
	t.Cleanup(func() {
		if after := d.inventory(t); after != before {
			t.Errorf("the engine changed\nbefore: %s\nafter:  %s", before, after)
		}
	})
	program := buildProgram(t, d, "./testdata/probe")
	d.copy = d.importImage(t, program, `USER 65532:65532`, `ENV PROBE_SECRET=copy-secret-value`)
	d.client = d.importImage(t, program, `USER 65532:65532`, `VOLUME /data`)
	return d
}

func (d realDocker) must(t *testing.T, args ...string) string {
	t.Helper()
	out, err := d.docker(context.Background(), args...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func (d realDocker) inventory(t *testing.T) string {
	t.Helper()
	var all []string
	for _, args := range [][]string{
		{"ps", "--all", "--quiet", "--no-trunc"}, {"volume", "ls", "--quiet"},
		{"image", "ls", "--all", "--quiet", "--no-trunc"}, {"network", "ls", "--quiet", "--no-trunc"},
	} {
		ids := strings.Fields(d.must(t, args...))
		slices.Sort(ids)
		all = append(all, args[0]+"="+strings.Join(ids, ","))
	}
	return strings.Join(all, " ")
}

func buildProgram(t *testing.T, d realDocker, source string) []byte {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "pim")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, source)
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+d.must(t, "version", "--format", "{{.Server.Arch}}"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", source, err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// importImage makes an untagged image with a single file.
func (d realDocker) importImage(t *testing.T, program []byte, changes ...string) Image {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "pim", Mode: 0o555, Size: int64(len(program))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(program); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"--config", d.config, "--host", d.endpoint, "import"}
	// The label makes every image unique, so removing it affects nobody else.
	changes = append(changes, `ENTRYPOINT ["/pim","serve"]`, "LABEL "+testLabel+"="+strconv.FormatInt(time.Now().UnixNano(), 10))
	for _, c := range changes {
		args = append(args, "--change", c)
	}
	cmd := exec.Command(d.bin, append(args, "-")...)
	cmd.Env, cmd.Stdin = d.env, &archive
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("import image: %v", err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { d.must(t, "image", "rm", id) })
	image, err := d.Image(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func (d realDocker) prepared(t *testing.T, s Spec) *Run {
	t.Helper()
	r, err := d.NewRun(t.Context(), 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Stop(); err != nil {
			t.Error(err)
		}
	})
	if s.ClientTime == 0 {
		s.ClientTime = time.Minute
	}
	if s.Copy.id == "" {
		s.Copy = d.copy
	}
	if s.Client.id == "" {
		s.Client = d.client
	}
	if err := r.Prepare(s); err != nil {
		t.Fatal(err)
	}
	return r
}

type probeReport struct {
	Reached         map[string]string
	Interfaces      []string
	Process, Limits map[string]string
	Env             []string
}

func parseReport(t *testing.T, raw []byte) probeReport {
	t.Helper()
	var r probeReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("read report: %v", err)
	}
	return r
}

func TestDockerRequired(t *testing.T) {
	for _, c := range []struct {
		name, docker, required, output string
		fails                          bool
	}{
		{"optional and not requested", "", "", "--- SKIP", false},
		{"optional without docker", "1", "", "--- SKIP", false},
		{"required but not requested", "", "1", "--- FAIL", true},
		{"required without docker", "1", "1", "docker is not in the PATH", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDockerJuiceShop$", "-test.v")
			cmd.Env = append(os.Environ(), "PATH=", dockerVar+"="+c.docker, requiredVar+"="+c.required)
			out, err := cmd.CombinedOutput()
			if (err != nil) != c.fails || !strings.Contains(string(out), c.output) {
				t.Errorf("err = %v, want failure %t with %q:\n%s", err, c.fails, c.output, out)
			}
		})
	}
}

func TestDockerIsolation(t *testing.T) {
	d := openReal(t)
	t.Setenv("PIM_OPERATOR_VARIABLE", "operator-value")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	// A neighbour and a control on the normal network show that the targets
	// answer when there is no isolation.
	neighbour := d.must(t, "run", "--detach", "--pull", "never", "--label", testLabel, d.copy.id)
	t.Cleanup(func() { d.must(t, "rm", "--force", "--volumes", neighbour) })
	address := d.must(t, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", neighbour)
	targets, err := json.Marshal(map[string]string{
		"neighbour": net.JoinHostPort(address, "3000"),
		"host":      net.JoinHostPort("host.docker.internal", port),
		"internet":  "1.1.1.1:443",
		"dns":       "example.com:443",
		"metadata":  "169.254.169.254:80",
	})
	if err != nil {
		t.Fatal(err)
	}
	control := parseReport(t, []byte(d.must(t, "run", "--rm", "--pull", "never", "--label", testLabel,
		"--entrypoint", "/pim", d.copy.id, "dial", string(targets))))
	t.Logf("control: %v", control.Reached)
	if control.Reached["neighbour"] != "connected" {
		t.Fatalf("the control container reached nothing: %v", control.Reached)
	}

	check := func(who string, r probeReport, memory string) {
		t.Helper()
		t.Logf("%s: %v %v %v", who, r.Reached, r.Process, r.Limits)
		if len(r.Reached) != 5 {
			t.Errorf("%s tried %d targets", who, len(r.Reached))
		}
		for name, result := range r.Reached {
			if result != "no-route" && result != "no-dns" {
				t.Errorf("%s: %s = %s", who, name, result)
			}
		}
		if !slices.Equal(r.Interfaces, []string{"lo"}) {
			t.Errorf("%s has interfaces %v", who, r.Interfaces)
		}
		for key, want := range map[string]string{
			"CapEff": "0000000000000000", "CapBnd": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2",
			"Uid": "65532 65532 65532 65532",
		} {
			if r.Process[key] != want {
				t.Errorf("%s: %s = %q, want %q", who, key, r.Process[key], want)
			}
		}
		if len(r.Limits) == 0 && dockerRequired() {
			t.Errorf("%s: its limits could not be read", who)
		}
		for key, want := range map[string]string{
			"memory.max": memory, "memory.swap.max": "0", "pids.max": "128", "cpu.max": "100000 100000",
		} {
			// Only cgroup v2 has these files.
			if len(r.Limits) > 0 && r.Limits[key] != want {
				t.Errorf("%s: %s = %q, want %q", who, key, r.Limits[key], want)
			}
		}
		for _, v := range r.Env {
			if strings.Contains(v, "operator-value") {
				t.Errorf("%s has a variable of the operator", who)
			}
		}
	}

	out, err := d.prepared(t, Spec{ClientArgs: []string{"report", string(targets)}}).Execute()
	if err != nil {
		t.Fatal(err)
	}
	check("client", parseReport(t, out), "134217728")

	query := "http://127.0.0.1:3000/report?targets=" + strings.NewReplacer("{", "%7B", "}", "%7D", `"`, "%22").Replace(string(targets))
	if out, err = d.prepared(t, Spec{ClientArgs: []string{"get", query}}).Execute(); err != nil {
		t.Fatal(err)
	}
	check("copy", parseReport(t, out), "805306368")
}

// docker commit copies the labels of PoM to the new image and its containers.
func TestDockerCommittedCopyIsLeftAlone(t *testing.T) {
	d := openReal(t)
	r := d.prepared(t, Spec{ClientArgs: []string{"idle"}})
	image := d.must(t, "commit", r.copyID)
	// Its parent has no tag either, and is removed by its own test helper.
	t.Cleanup(func() { d.must(t, "image", "rm", "--no-prune", image) })
	other := d.must(t, "create", "--pull", "never", "--network", "none", "--label", testLabel, image)
	t.Cleanup(func() { d.must(t, "rm", "--force", "--volumes", other) })
	if run := d.must(t, "inspect", "--format", `{{index .Config.Labels "`+runLabel+`"}}`, other); run != r.ID() {
		t.Fatalf("the container has the run label %q, so this test proves nothing", run)
	}
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	if left := d.must(t, "ps", "--all", "--quiet", "--no-trunc", "--filter", "label="+runLabel+"="+r.ID()); left != other {
		t.Errorf("left = %q, want only the container of the operator", left)
	}
}

func TestDockerClientTimeLimit(t *testing.T) {
	d := openReal(t)
	r := d.prepared(t, Spec{ClientTime: time.Second, ClientArgs: []string{"idle"}})
	if _, err := r.Execute(); !errors.Is(err, ErrClientTimeLimit) {
		t.Errorf("err = %v, want the time limit of the client", err)
	}
}

func TestDockerRunTimeLimit(t *testing.T) {
	d := openReal(t)
	r, err := d.NewRun(t.Context(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if err := r.Prepare(Spec{Copy: d.copy, Client: d.client, ClientTime: time.Minute, ClientArgs: []string{"idle"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Execute(); !errors.Is(err, ErrTimeLimit) {
		t.Errorf("err = %v, want the time limit", err)
	}
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	if left, err := d.owned(context.Background(), r.id); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
}

// Each weakened container must be rejected by comparing it with the real answer
// of the engine, not only with a fixture.
func TestDockerRejectsWeakContainers(t *testing.T) {
	d := openReal(t)
	limits, _ := Limits{}.withDefaults(clientMemory)
	c := container{run: strings.Repeat("0", 32), role: roleCopy, network: "none", image: d.copy, limits: limits}
	try := func(extra ...string) error {
		args := c.createArgs()
		at := slices.Index(args, c.image.id)
		id := d.must(t, slices.Concat(args[:at], extra, args[at:])...)
		defer d.must(t, "rm", "--force", "--volumes", id)
		return c.verify([]byte(d.must(t, "inspect", "--type", "container", id)))
	}
	if err := try(); err != nil {
		t.Fatalf("a correct container was rejected: %v", err)
	}
	for _, extra := range [][]string{
		{"--cap-add", "NET_RAW"},
		{"--privileged"},
		{"--security-opt", "seccomp=unconfined"},
		{"--security-opt", "systempaths=unconfined"},
		{"--security-opt", "apparmor=unconfined"},
		{"--env", "EXTRA=1"},
		{"--tmpfs", "/scratch"},
		{"--volume", "/scratch"},
		{"--publish", "127.0.0.1::3000"},
		{"--pid", "host"},
		{"--ipc", "host"},
		{"--uts", "host"},
		{"--user", "0:0"},
		{"--group-add", "0"},
		{"--pids-limit", "-1"},
		{"--device", "/dev/null"},
		{"--add-host", "a:127.0.0.1"},
		{"--restart", "always"},
		{"--sysctl", "net.ipv4.ip_forward=1"},
		{"--workdir", "/tmp"},
		{"--interactive"},
	} {
		if err := try(extra...); !errors.Is(err, ErrRejected) {
			t.Errorf("%v: err = %v, want a rejection", extra, err)
		}
	}
}

func TestDockerProxiesOfOperator(t *testing.T) {
	d := openReal(t)
	config := t.TempDir()
	const settings = `{"proxies":{"default":{"httpProxy":"http://user:password@proxy.invalid"}}}`
	if err := os.WriteFile(filepath.Join(config, "config.json"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", config)
	t.Setenv("DOCKER_HOST", d.endpoint)
	e, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{Copy: d.copy, Client: d.client, ClientTime: time.Minute, ClientArgs: []string{"idle"}}
	prepare := func() error {
		r, err := e.NewRun(t.Context(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return errors.Join(r.Prepare(spec), r.Stop())
	}
	if err := prepare(); err != nil {
		t.Errorf("the configuration of the operator was used: %v", err)
	}
	// If it were used anyway, the check of Env has to notice.
	e.config = config
	if err := prepare(); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "Config.Env") || strings.Contains(err.Error(), "password") {
		t.Errorf("err = %v, want Config.Env rejected", err)
	}
}

func TestDockerLeftovers(t *testing.T) {
	d := openReal(t)
	active := d.startHelper(t)
	killed := d.startHelper(t)
	if err := killed.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = killed.cmd.Wait()
	if left, err := d.owned(t.Context(), killed.run); err != nil || len(left) != 2 {
		t.Fatalf("after killing PiM there are %d containers, %v; want 2", len(left), err)
	}

	result, err := d.CleanStale(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.Removed, []string{killed.run}) || len(result.Warnings) != 0 {
		t.Errorf("result = %+v", result)
	}
	if left, err := d.owned(t.Context(), killed.run); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	running := d.must(t, "ps", "--quiet", "--filter", "label="+runLabel+"="+active.run)
	if n := len(strings.Fields(running)); n != 2 {
		t.Errorf("the active run has %d running containers, want 2", n)
	}

	// Another process can stop it by its identifier, and its owner notices.
	if err := d.StopRun(t.Context(), active.run); err != nil {
		t.Fatal(err)
	}
	if err := active.cmd.Wait(); err != nil {
		t.Errorf("the owner of the stopped run: %v", err)
	}
	if files, err := d.state.list(); err != nil || len(files) != 0 {
		t.Errorf("run files left: %v, %v", files, err)
	}
}

func TestDockerClientExitsWithoutPiM(t *testing.T) {
	d := openReal(t)
	h := d.startHelper(t, "PIM_POM_TEST_CLIENT_TIME=8s")
	if err := h.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = h.cmd.Wait()
	client := d.must(t, "ps", "--all", "--quiet", "--filter", "label="+runLabel+"="+h.run, "--filter", "label="+roleLabel+"="+roleClient)
	state := ""
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if state = d.must(t, "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", client); state == "exited 124" {
			break
		}
	}
	if state != "exited 124" {
		t.Errorf("client = %q, want it ended by its own deadline", state)
	}
	if _, err := d.CleanStale(t.Context()); err != nil {
		t.Error(err)
	}
}

type helper struct {
	cmd *exec.Cmd
	run string
}

// startHelper runs another PiM: a process with a run whose client is idle.
func (d realDocker) startHelper(t *testing.T, env ...string) helper {
	t.Helper()
	log := filepath.Join(t.TempDir(), "helper.log")
	out, err := os.Create(log)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(append(os.Environ(), helperVar+"="+d.dir, "PIM_POM_TEST_COPY="+d.copy.id, "PIM_POM_TEST_CLIENT="+d.client.id), env...)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := helper{cmd: cmd}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		if h.run != "" {
			if _, err := d.destroy(context.Background(), h.run); err != nil {
				t.Error(err)
			}
		}
	})
	ready := regexp.MustCompile(`run ([0-9a-f]{32})\n`)
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		raw, _ := os.ReadFile(log)
		if m := ready.FindSubmatch(raw); m != nil {
			h.run = string(m[1])
			running := d.must(t, "ps", "--quiet", "--filter", "label="+runLabel+"="+h.run)
			if len(strings.Fields(running)) == 2 {
				return h
			}
		}
	}
	raw, _ := os.ReadFile(log)
	t.Fatalf("the helper did not start: %s", raw)
	return h
}

func helperMain(dir string) error {
	ctx := context.Background()
	e, err := Open(ctx, dir)
	if err != nil {
		return err
	}
	app, err := e.Image(ctx, os.Getenv("PIM_POM_TEST_COPY"))
	if err != nil {
		return err
	}
	client, err := e.Image(ctx, os.Getenv("PIM_POM_TEST_CLIENT"))
	if err != nil {
		return err
	}
	limit := 2 * time.Minute
	if v := os.Getenv("PIM_POM_TEST_CLIENT_TIME"); v != "" {
		if limit, err = time.ParseDuration(v); err != nil {
			return err
		}
	}
	r, err := e.NewRun(ctx, 5*time.Minute)
	if err != nil {
		return err
	}
	if err := r.Prepare(Spec{Copy: app, Client: client, ClientTime: limit, ClientArgs: []string{"idle"}}); err != nil {
		return err
	}
	os.Stdout.WriteString("run " + r.ID() + "\n")
	if _, err := r.Execute(); !errors.Is(err, ErrStopped) {
		return errors.Join(errors.New("the run was not stopped"), err, r.Stop())
	}
	return r.Stop()
}

func TestDockerJuiceShop(t *testing.T) {
	d := openReal(t)
	app, err := d.Image(t.Context(), juiceShop)
	if err != nil {
		unavailable(t, "Juice Shop is not available: %v", err)
	}
	r := d.prepared(t, Spec{Copy: app, ClientArgs: []string{"get", "http://127.0.0.1:3000/"}})
	for path, want := range map[string]string{
		"/juice-shop/node_modules/jsonwebtoken/package.json":                          "0.4.0",
		"/juice-shop/node_modules/express-jwt/node_modules/jsonwebtoken/package.json": "0.1.0",
	} {
		if got, err := r.InstalledVersion("jsonwebtoken", path); err != nil || got != want {
			t.Errorf("%s = %q, %v; want %s", path, got, err, want)
		}
	}
	if _, err := r.InstalledVersion("jsonwebtoken", "/juice-shop/node_modules/absent/package.json"); err == nil {
		t.Error("an absent package has a version")
	}
	if state, err := r.CopyState(); err != nil || state.Running {
		t.Errorf("copy = %+v, %v; want it not started", state, err)
	}
	out, err := r.Execute()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "OWASP Juice Shop") {
		t.Errorf("unexpected answer of %d bytes", len(out))
	}
}

// The official image runs nothing here: the tests of the runner execute it.
func TestDockerOfficialClient(t *testing.T) {
	d := openReal(t)
	id := os.Getenv(pimImageVar)
	if id == "" {
		unavailable(t, "set %s to the ID of an image built from the Dockerfile", pimImageVar)
	}
	client, err := d.Image(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.config.Volumes[clientVolume]; !ok || len(client.config.Volumes) != 1 {
		t.Fatalf("the image declares the volumes %v, want only %s", client.config.Volumes, clientVolume)
	}
	r := d.prepared(t, Spec{Client: client})
	volume := d.must(t, "inspect", "--type", "container", "--format", "{{range .Mounts}}{{.Name}}{{end}}", r.clientID)
	if !anonymousVolume.MatchString(volume) {
		t.Fatalf("the client has the volume %q, want one anonymous volume", volume)
	}
	present := func() bool {
		return slices.Contains(strings.Fields(d.must(t, "volume", "ls", "--quiet")), volume)
	}
	if !present() {
		t.Error("the volume of the client is not listed")
	}
	if err := r.Stop(); err != nil {
		t.Fatal(err)
	}
	if left, err := d.owned(t.Context(), r.id); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	if present() {
		t.Error("the volume of the client is still present")
	}
}
