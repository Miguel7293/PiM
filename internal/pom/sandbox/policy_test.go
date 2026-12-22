package sandbox

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	fixtureRun  = "01cb1d6f94d1765b44e39ac071950ca8"
	fixtureCopy = "8805defac04d255e74753e7eb1cd34efc95819f4c3944cab54388dc2c90f8891"
)

func fixture(t *testing.T, role string) (container, map[string]any) {
	t.Helper()
	image, err := fixtureImage(role)
	if err != nil {
		t.Fatal(err)
	}
	c := container{run: fixtureRun, role: role, image: image, network: "none"}
	memory := int64(copyMemory)
	if role == roleClient {
		memory = clientMemory
		c.network = "container:" + fixtureCopy
		c.entrypoint, c.args = clientProgram, []string{ClientCommand, "--limit=1m0s", "idle"}
	}
	if c.limits, err = (Limits{}).withDefaults(memory); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", role+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	return c, list[0]
}

func verifyMap(t *testing.T, c container, inspect map[string]any) error {
	t.Helper()
	raw, err := json.Marshal([]any{inspect})
	if err != nil {
		t.Fatal(err)
	}
	return c.verify(raw)
}

func TestCreateArgs(t *testing.T) {
	common := func(role, network, memory string) []string {
		return []string{
			"create", "--pull", "never", "--name", "pim-pom-" + fixtureRun + "-" + role,
			"--label", "pim.pom.run=" + fixtureRun, "--label", "pim.pom.role=" + role,
			"--network", network, "--user", "65532:65532",
			"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
			"--memory", memory, "--memory-swap", memory, "--cpus", "1.000", "--pids-limit", "128",
			"--ipc", "private", "--cgroupns", "private", "--restart", "no", "--log-driver", "none",
		}
	}
	for role, want := range map[string][]string{
		roleCopy: append(common(roleCopy, "none", "805306368"), copyImage),
		roleClient: append(common(roleClient, "container:"+fixtureCopy, "134217728"),
			"--entrypoint", "/pim", clientImage, "pom-client", "--limit=1m0s", "idle"),
	} {
		c, _ := fixture(t, role)
		if got := c.createArgs(); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", role, got, want)
		}
	}
}

func TestVerifyAcceptsRealContainers(t *testing.T) {
	for _, role := range []string{roleCopy, roleClient} {
		c, inspect := fixture(t, role)
		if err := verifyMap(t, c, inspect); err != nil {
			t.Error(err)
		}
	}
}

func TestVerifyRejectsEveryDifference(t *testing.T) {
	list := func(v ...any) []any { return v }
	for _, tc := range []struct {
		field string
		value any
	}{
		{"Image", clientImage[:70] + "0"},
		{"AppArmorProfile", "unconfined"},
		{"State.Status", "running"},
		{"Mounts", list(map[string]any{"Type": "bind", "Destination": "/data"})},
		{"HostConfig.NetworkMode", "bridge"},
		{"HostConfig.CapDrop", list()},
		{"HostConfig.CapAdd", list("CAP_NET_RAW")},
		{"HostConfig.SecurityOpt", list("no-new-privileges", "seccomp=unconfined")},
		{"HostConfig.SecurityOpt", nil},
		{"HostConfig.Memory", 0},
		{"HostConfig.MemorySwap", -1},
		{"HostConfig.NanoCpus", 0},
		{"HostConfig.PidsLimit", -1},
		{"HostConfig.PidsLimit", nil},
		{"HostConfig.IpcMode", "host"},
		{"HostConfig.CgroupnsMode", "host"},
		{"HostConfig.Runtime", "other"},
		{"HostConfig.ShmSize", 1 << 30},
		{"HostConfig.LogConfig", map[string]any{"Type": "json-file"}},
		{"HostConfig.RestartPolicy", map[string]any{"Name": "always"}},
		{"HostConfig.MaskedPaths", list()},
		{"HostConfig.MaskedPaths", list("/proc/kcore", "/proc/keys")},
		{"HostConfig.ReadonlyPaths", nil},
		{"HostConfig.Privileged", true},
		{"HostConfig.Privileged", nil},
		{"HostConfig.Binds", list("/:/host")},
		{"HostConfig.Mounts", list(map[string]any{"Type": "bind"})},
		{"HostConfig.Tmpfs", map[string]any{"/scratch": ""}},
		{"HostConfig.VolumesFrom", list("other")},
		{"HostConfig.Devices", list(map[string]any{"PathOnHost": "/dev/kmsg"})},
		{"HostConfig.DeviceRequests", list(map[string]any{"Driver": "nvidia"})},
		{"HostConfig.PortBindings", map[string]any{"80/tcp": list()}},
		{"HostConfig.PublishAllPorts", true},
		{"HostConfig.PidMode", "host"},
		{"HostConfig.UTSMode", "host"},
		{"HostConfig.UsernsMode", "host"},
		{"HostConfig.GroupAdd", list("0")},
		{"HostConfig.Sysctls", map[string]any{"net.ipv4.ip_forward": "1"}},
		{"HostConfig.OptionOfTheFuture", "on"},
		{"HostConfig.OptionOfTheFuture", map[string]any{"a": 1}},
		{"Config.User", "0"},
		{"Config.User", nil},
		{"Config.Env", list("PROBE_SECRET="+secret, "HTTP_PROXY=http://user:password@proxy")},
		{"Config.Env", list()},
		{"Config.Entrypoint", list("/bin/sh")},
		{"Config.Cmd", list("-c")},
		{"Config.WorkingDir", "/other"},
		{"Config.Volumes", map[string]any{"/data": map[string]any{}}},
		{"Config.Tty", true},
		{"Config.OpenStdin", true},
		{"Config.Labels", map[string]any{runLabel: "other"}},
	} {
		c, inspect := fixture(t, roleCopy)
		setField(inspect, tc.field, tc.value)
		err := verifyMap(t, c, inspect)
		if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s = %v: err = %v", tc.field, tc.value, err)
		} else if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "password") {
			t.Errorf("%s: the error contains a value: %v", tc.field, err)
		}
	}
	c, _ := fixture(t, roleCopy)
	for _, raw := range []string{"", "[]", "{}", "[{}]", "[{},{}]", `[{"Config":{"Env":7}}]`} {
		if err := c.verify([]byte(raw)); !errors.Is(err, ErrRejected) {
			t.Errorf("%q: err = %v", raw, err)
		}
	}
}

func TestVolumeExceptionIsOnlyForTheClient(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"Type": "volume", "Name": strings.Repeat("a", 64), "Destination": "/data", "Driver": "local"}
	}
	with := func(key, value string) map[string]any {
		m := good()
		m[key] = value
		return m
	}
	for name, tc := range map[string]struct {
		mounts []any
		ok     bool
	}{
		"anonymous":     {[]any{good()}, true},
		"none":          {[]any{}, false},
		"two":           {[]any{good(), good()}, false},
		"named volume":  {[]any{with("Name", "mine")}, false},
		"other path":    {[]any{with("Destination", "/etc")}, false},
		"bind":          {[]any{with("Type", "bind")}, false},
		"other storage": {[]any{with("Driver", "remote")}, false},
	} {
		c, inspect := fixture(t, roleClient)
		inspect["Mounts"] = tc.mounts
		if err := verifyMap(t, c, inspect); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	c, inspect := fixture(t, roleCopy)
	c.image.config.Volumes = map[string]struct{}{"/data": {}}
	inspect["Mounts"] = []any{good()}
	setField(inspect, "Config.Volumes", map[string]any{"/data": map[string]any{}})
	if c.checkVolumes() == nil || verifyMap(t, c, inspect) == nil {
		t.Error("the copy may have a volume")
	}
	c, _ = fixture(t, roleClient)
	c.image.config.Volumes["/other"] = struct{}{}
	if c.checkVolumes() == nil {
		t.Error("the client may have a volume in another path")
	}
}

func TestLimitsRange(t *testing.T) {
	for _, l := range []Limits{
		{MemoryBytes: 1}, {MemoryBytes: 9 << 30}, {MemoryBytes: -1}, {MilliCPUs: 1}, {MilliCPUs: 9000}, {Processes: -1}, {Processes: 5000},
	} {
		if _, err := l.withDefaults(clientMemory); err == nil {
			t.Errorf("%+v was accepted", l)
		}
	}
}
