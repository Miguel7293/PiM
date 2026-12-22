package sandbox

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestLocalEndpoint(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		"unix:///var/run/docker.sock":                 true,
		"npipe:////./pipe/docker_engine":              true,
		`npipe://\\.\pipe\docker_engine`:              true,
		"":                                            false,
		"unix://":                                     false,
		"unix://relative.sock":                        false,
		"unix:///run/../docker.sock":                  false,
		"npipe:////./pipe/":                           false,
		"npipe:////server/pipe/docker_engine":         false,
		"npipe:////./pipe/../../server/pipe/docker":   false,
		"tcp://127.0.0.1:2375":                        false,
		"tcp://user-name@10.0.0.1:2376":               false,
		"ssh://user-name@localhost":                   false,
		"http://127.0.0.1":                            false,
		"/var/run/docker.sock":                        false,
		"fd://":                                       false,
		"unix:///var/run/docker.sock,tcp://10.0.0.1/": false,
	} {
		err := localEndpoint(endpoint)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v", endpoint, err)
		}
		if err != nil && strings.Contains(err.Error(), "user-name") {
			t.Errorf("the error contains the endpoint: %v", err)
		}
	}
}

func TestInsideContainer(t *testing.T) {
	none := func(string) string { return "" }
	missing := func(string) bool { return false }
	for name, signs := range map[string][]string{
		"docker":     insideContainer(func(p string) bool { return p == "/.dockerenv" }, none, ""),
		"podman":     insideContainer(func(p string) bool { return p == "/run/.containerenv" }, none, ""),
		"kubernetes": insideContainer(missing, func(k string) string { return map[string]string{"KUBERNETES_SERVICE_HOST": "x"}[k] }, ""),
		"nspawn":     insideContainer(missing, func(k string) string { return map[string]string{"container": "x"}[k] }, ""),
		"cgroup":     insideContainer(missing, none, "0::/docker/abc"),
	} {
		if len(signs) != 1 {
			t.Errorf("%s: signs = %v", name, signs)
		}
	}
	if signs := insideContainer(missing, none, "0::/init.scope\n"); len(signs) != 0 {
		t.Errorf("signs on a normal computer: %v", signs)
	}
}

func TestCheckInfo(t *testing.T) {
	if err := checkInfo([]byte(goodInfo)); err != nil {
		t.Error(err)
	}
	for _, change := range [][2]string{
		{`"linux"`, `"windows"`}, {"profile=builtin", "profile=/custom.json"}, {"name=seccomp,profile=builtin", ""},
		{`"systemd"`, `"none"`}, {`"MemoryLimit":true`, `"MemoryLimit":false`}, {`"SwapLimit":true`, `"SwapLimit":false`},
		{`"PidsLimit":true`, `"PidsLimit":false`}, {`"CpuCfsQuota":true`, `"CpuCfsQuota":false`}, {"{", "["},
	} {
		if checkInfo([]byte(strings.Replace(goodInfo, change[0], change[1], 1))) == nil {
			t.Errorf("accepted after changing %s", change[0])
		}
	}
}

func TestCheckUser(t *testing.T) {
	for user, ok := range map[string]bool{
		"65532": true, "1000:1000": true,
		"": false, "root": false, "node": false, "0": false, "00": false, "0:1000": false, "1000:0": false,
		"1000:": false, "1000:staff": false, "-1": false, "+1": false, "4294967296": false, "1000:1:1": false,
	} {
		if err := checkUser(user); (err == nil) != ok {
			t.Errorf("%q: err = %v", user, err)
		}
	}
}

func archive(t *testing.T, h tar.Header, body string) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	h.Name, h.Mode = "package.json", 0o644
	if h.Typeflag == tar.TypeReg {
		h.Size = int64(len(body))
	}
	if err := tw.WriteHeader(&h); err != nil {
		t.Fatal(err)
	}
	if h.Typeflag == tar.TypeReg {
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestReadManifest(t *testing.T) {
	file := tar.Header{Typeflag: tar.TypeReg}
	version, err := readManifest(archive(t, file, `{"VERSION":"9.9.9","name":"a","version":"1.2.3-rc.1"}`), "a")
	if err != nil || version != "1.2.3-rc.1" {
		t.Errorf("version = %q, %v", version, err)
	}
	for name, raw := range map[string][]byte{
		"empty":          nil,
		"not a tar":      []byte("hostile-text"),
		"folder":         archive(t, tar.Header{Typeflag: tar.TypeDir}, ""),
		"link":           archive(t, tar.Header{Typeflag: tar.TypeSymlink, Linkname: "/etc/hostile-text"}, ""),
		"cut":            archive(t, file, `{"name":"a","version":"1.0.0"}`)[:520],
		"too large":      archive(t, file, `{"name":"a","version":"1.0.0"}`+strings.Repeat(" ", maxManifest)),
		"not json":       archive(t, file, "hostile-text"),
		"other package":  archive(t, file, `{"name":"hostile-text","version":"1.0.0"}`),
		"no version":     archive(t, file, `{"name":"a"}`),
		"version type":   archive(t, file, `{"name":"a","version":{"hostile-text":1}}`),
		"version text":   archive(t, file, `{"name":"a","version":"hostile-text\u001b[31m"}`),
		"version length": archive(t, file, `{"name":"a","version":"`+strings.Repeat("1", 200)+`"}`),
	} {
		if v, err := readManifest(raw, "a"); err == nil || strings.Contains(err.Error(), "hostile-text") {
			t.Errorf("%s: version = %q, %v", name, v, err)
		}
	}
}

func TestCheckManifestPath(t *testing.T) {
	for p, ok := range map[string]bool{
		"/app/node_modules/@scope/a/package.json": true,
		"app/package.json":                        false,
		"/app/../etc/package.json":                false,
		"/app//package.json":                      false,
		"/app/index.js":                           false,
		"/app\\package.json":                      false,
		"/app/a\n/package.json":                   false,
		"":                                        false,
	} {
		if err := checkManifestPath(p); (err == nil) != ok {
			t.Errorf("%q: err = %v", p, err)
		}
	}
}

func TestLimitClient(t *testing.T) {
	for _, args := range [][]string{nil, {"idle"}, {"--limit="}, {"--limit=x"}, {"--limit=0s"}, {"--limit=-1s"}, {"--limit=24h"}} {
		if _, err := LimitClient(args); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
	if rest, err := LimitClient([]string{"--limit=10m", "a", "b"}); err != nil || strings.Join(rest, " ") != "a b" {
		t.Errorf("rest = %q, %v", rest, err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), clientVar+"=--limit=100ms")
	var status *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &status) || status.ExitCode() != deadlineExit {
		t.Errorf("err = %v, want exit code %d", err, deadlineExit)
	}
}

func TestTCPPorts(t *testing.T) {
	ports := func(declared ...string) []int {
		i := Image{config: imageConfig{ExposedPorts: map[string]struct{}{}}}
		for _, d := range declared {
			i.config.ExposedPorts[d] = struct{}{}
		}
		return i.TCPPorts()
	}
	if got := ports("8080/tcp", "53/udp", "3000", "0/tcp", "70000/tcp", "x/tcp", "3000/tcp"); !slices.Equal(got, []int{3000, 8080}) {
		t.Errorf("ports = %v", got)
	}
	if got := ports(); len(got) != 0 {
		t.Errorf("ports = %v, want none", got)
	}
}

// Scanning must never be able to run anything.
func TestScanDoesNotImportSandbox(t *testing.T) {
	const module = "github.com/Miguel7293/PiM/internal/"
	out, err := exec.Command("go", "list", "-deps", module+"scanrun/...", module+"api/...").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), module+"scanrun\n") || strings.Contains(string(out), module+"pom/sandbox\n") {
		t.Error("internal/scanrun or internal/api depends on internal/pom/sandbox")
	}
}
