package sandbox

import (
	"archive/tar"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	fakeEndpoint = "unix:///fake/docker.sock"
	secret       = "copy-secret-value"
	copyImage    = "sha256:9ad2b1bf2a7d93a3331c91845fa9d7b7ff56e6af7ece67d0372fcc88a3dfec08"
	clientImage  = "sha256:b9ac5d746950b7056ae7f67df8f83f24334e734b10c16d900d4b31657066b762"
	goodInfo     = `{"OSType":"linux","SecurityOptions":["name=seccomp,profile=builtin"],"CgroupDriver":"systemd","MemoryLimit":true,"SwapLimit":true,"PidsLimit":true,"CpuCfsQuota":true}`
)

// fake is a Docker CLI whose engine is a folder. testdata/copy.json and
// testdata/client.json are answers of a real engine to the arguments of
// createArgs.
type fake struct {
	*Engine
	t   *testing.T
	dir string
}

// script changes what the fake does. Keys are a command, followed by the role
// when it acts on one container: "create client", "start copy".
type script struct {
	Info      string
	Fail      map[string]string         // error text, without doing it
	FailAfter map[string]string         // error text, after doing it
	Set       map[string]map[string]any // role: field of docker inspect: value
	Sleep     map[string]bool
	KeepVol   bool
}

type fakeCall struct {
	Args []string
	Env  []string
}

type fakeContainer struct {
	Run, Role, Name, Volume string
	Started                 bool
	Inspect                 map[string]any
}

func newFake(t *testing.T, s script) fake {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"calls", "containers", "volumes"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f := fake{t: t, dir: dir}
	f.script(s)
	var err error
	if f.Engine, err = open(t.Context(), t.TempDir(), f.host()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fake) host() host {
	return host{
		lookPath: func(string) (string, error) { return os.Executable() },
		getenv:   func(name string) string { return map[string]string{"DOCKER_HOST": fakeEndpoint}[name] },
		environ: func() []string {
			return append(os.Environ(), fakeVar+"="+f.dir, "DOCKER_HOST="+fakeEndpoint, "DOCKER_DEFAULT_PLATFORM=linux/other")
		},
		signs: func() []string { return nil },
	}
}

func (f fake) script(s script) {
	f.t.Helper()
	if s.Info == "" {
		s.Info = goodInfo
	}
	writeJSON(f.t, filepath.Join(f.dir, "script.json"), s)
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fake) calls() []fakeCall {
	f.t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.dir, "calls"))
	if err != nil {
		f.t.Fatal(err)
	}
	var calls []fakeCall
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(f.dir, "calls", entry.Name()))
		if err != nil {
			f.t.Fatal(err)
		}
		var c fakeCall
		if err := json.Unmarshal(raw, &c); err != nil {
			f.t.Fatal(err)
		}
		calls = append(calls, c)
	}
	return calls
}

// commands returns the first words of every call after the global options.
func (f fake) commands() []string {
	var names []string
	for _, c := range f.calls() {
		names = append(names, c.Args[4])
	}
	return names
}

func (f fake) left(kind string) int {
	f.t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.dir, kind))
	if err != nil {
		f.t.Fatal(err)
	}
	return len(entries)
}

func (f fake) seed(run string) {
	f.t.Helper()
	f.seedNamed(run, "pim-pom-"+run+"-"+roleCopy)
}

func (f fake) seedNamed(run, name string) {
	f.t.Helper()
	writeJSON(f.t, filepath.Join(f.dir, "containers", randomID()), fakeContainer{Run: run, Role: roleCopy, Name: name, Started: true})
}

func (f fake) wantNothingLeft() {
	f.t.Helper()
	if c, v := f.left("containers"), f.left("volumes"); c != 0 || v != 0 {
		f.t.Errorf("left %d containers and %d volumes", c, v)
	}
	if ids, err := f.state.list(); err != nil || len(ids) != 0 {
		f.t.Errorf("run files left: %v, %v", ids, err)
	}
}

func (f fake) spec() Spec {
	f.t.Helper()
	var images []Image
	for _, id := range []string{copyImage, clientImage} {
		image, err := f.Image(f.t.Context(), id)
		if err != nil {
			f.t.Fatal(err)
		}
		images = append(images, image)
	}
	return Spec{Copy: images[0], Client: images[1], ClientTime: time.Minute, ClientArgs: []string{"idle"}}
}

func (f fake) run() *Run {
	f.t.Helper()
	r, err := f.NewRun(f.t.Context(), time.Minute)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func randomID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func fakeMain(dir string, args []string) error {
	raw, err := json.Marshal(fakeCall{args, os.Environ()})
	if err != nil {
		return err
	}
	// The clock is not precise enough on Windows to be unique by itself.
	name := fmt.Sprintf("%020d-%d", time.Now().UnixNano(), os.Getpid())
	if err := os.WriteFile(filepath.Join(dir, "calls", name), raw, 0o600); err != nil {
		return err
	}
	var s script
	if raw, err = os.ReadFile(filepath.Join(dir, "script.json")); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	if len(args) < 5 || args[0] != "--config" || args[2] != "--host" {
		return errors.New("missing global options")
	}
	return fakeEngine{dir, s}.do(args[4], args[5:])
}

type fakeEngine struct {
	dir    string
	script script
}

func (e fakeEngine) path(id string) string { return filepath.Join(e.dir, "containers", id) }

func (e fakeEngine) load(id string) (c fakeContainer, err error) {
	raw, err := os.ReadFile(e.path(id))
	if err != nil {
		return c, errors.New("Error: No such container")
	}
	return c, json.Unmarshal(raw, &c)
}

func (e fakeEngine) save(id string, c fakeContainer) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(e.path(id), raw, 0o600)
}

func (e fakeEngine) do(command string, args []string) error {
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	key, id := command, last
	var c fakeContainer
	switch command {
	case "create":
		c.Role = strings.TrimPrefix(args[slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, roleLabel) })], roleLabel+"=")
		key += " " + c.Role
	case "cp":
		id, _, _ = strings.Cut(args[0], ":")
		fallthrough
	case "inspect", "start", "rm":
		var err error
		if c, err = e.load(id); err != nil {
			return err
		}
		key += " " + c.Role
	}
	if text, ok := e.script.Fail[key]; ok {
		return errors.New(text)
	}
	if err := e.act(command, id, c, args); err != nil {
		return err
	}
	if e.script.Sleep[key] {
		time.Sleep(time.Minute)
	}
	if text, ok := e.script.FailAfter[key]; ok {
		return errors.New(text)
	}
	return nil
}

func (e fakeEngine) act(command, id string, c fakeContainer, args []string) error {
	switch command {
	case "info":
		fmt.Println(e.script.Info)
	case "image":
		if id == officialImage+"1.2.3" {
			fmt.Println(clientImage)
			return nil
		}
		role := map[string]string{copyImage: roleCopy, clientImage: roleClient}[id]
		if role == "" {
			return errors.New("Error response from daemon: No such image")
		}
		image, err := fixtureImage(role)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode([]any{map[string]any{"Id": id, "Config": image.config}})
	case "create":
		return e.create(c, args)
	case "inspect":
		var out any = []any{c.Inspect}
		if slices.Contains(args, "{{json .Mounts}}") {
			out = c.Inspect["Mounts"]
		} else if slices.Contains(args, "{{json .State}}") {
			out = map[string]any{"Running": c.Started}
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	case "start":
		c.Started = true
		fmt.Println("started", c.Role)
		return e.save(id, c)
	case "cp":
		tw := tar.NewWriter(os.Stdout)
		body := `{"name":"example","version":"1.2.3"}`
		if err := tw.WriteHeader(&tar.Header{Name: "package.json", Mode: 0o644, Size: int64(len(body))}); err != nil {
			return err
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			return err
		}
		return tw.Close()
	case "rm":
		if c.Volume != "" && !e.script.KeepVol {
			if err := os.Remove(filepath.Join(e.dir, "volumes", c.Volume)); err != nil {
				return err
			}
		}
		return os.Remove(e.path(id))
	case "volume":
		file := filepath.Join(e.dir, "volumes", strings.TrimPrefix(id, "name="))
		if args[0] == "rm" {
			return os.Remove(file)
		}
		if _, err := os.Stat(file); err == nil {
			fmt.Println(filepath.Base(file))
		}
	case "ps":
		return e.list(args)
	default:
		return fmt.Errorf("unexpected command %s", command)
	}
	return nil
}

func (e fakeEngine) list(args []string) error {
	filter := strings.TrimPrefix(args[slices.Index(args, "--filter")+1], "label="+runLabel)
	entries, err := os.ReadDir(filepath.Join(e.dir, "containers"))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		c, err := e.load(entry.Name())
		if err != nil {
			continue // Another process has just removed it.
		}
		if filter == "" {
			fmt.Printf(`{"ID":%q,"Run":%q}`+"\n", entry.Name(), c.Run)
		} else if filter == "="+c.Run {
			fmt.Printf(`{"ID":%q,"Name":%q}`+"\n", entry.Name(), c.Name)
		}
	}
	return nil
}

func (e fakeEngine) create(c fakeContainer, args []string) error {
	value := func(flag string) string { return args[slices.Index(args, flag)+1] }
	id := randomID()
	c.Run, c.Name = strings.TrimPrefix(value("--label"), runLabel+"="), value("--name")
	raw, err := os.ReadFile(filepath.Join("testdata", c.Role+".json"))
	if err != nil {
		return err
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	c.Inspect = list[0]
	setField(c.Inspect, "Id", id)
	setField(c.Inspect, "HostConfig.NetworkMode", value("--network"))
	c.Inspect["Config"].(map[string]any)["Labels"].(map[string]any)[runLabel] = c.Run
	for field, v := range e.script.Set[c.Role] {
		setField(c.Inspect, field, v)
	}
	if c.Role == roleClient {
		c.Volume = randomID()
		c.Inspect["Mounts"].([]any)[0].(map[string]any)["Name"] = c.Volume
		if err := os.WriteFile(filepath.Join(e.dir, "volumes", c.Volume), nil, 0o600); err != nil {
			return err
		}
	}
	fmt.Println(id)
	return e.save(id, c)
}

// setField changes one field of docker inspect; a nil value deletes it.
func setField(inspect map[string]any, path string, value any) {
	section, field, nested := strings.Cut(path, ".")
	if !nested {
		inspect[path] = value
		return
	}
	m := inspect[section].(map[string]any)
	if value == nil {
		delete(m, field)
		return
	}
	m[field] = value
}

// fixtureImage describes the image from which testdata/ROLE.json was created.
func fixtureImage(role string) (Image, error) {
	config := imageConfig{User: "65532:65532", Entrypoint: []string{"/pim", "serve"}}
	switch role {
	case roleCopy:
		config.Env = []string{"PROBE_SECRET=" + secret}
		return Image{copyImage, config}, nil
	case roleClient:
		config.Volumes = map[string]struct{}{"/data": {}}
		return Image{clientImage, config}, nil
	}
	return Image{}, errors.New("unknown role")
}
