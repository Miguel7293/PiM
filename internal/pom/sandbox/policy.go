package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	runLabel   = "pim.pom.run"
	roleLabel  = "pim.pom.role"
	roleCopy   = "copy"
	roleClient = "client"

	// clientVolume is declared by the official PiM image.
	clientVolume = "/data"
	shmSize      = 64 << 20
)

// ErrRejected means that a container did not have the required configuration. It
// was not started.
var ErrRejected = errors.New("the container does not have the required isolation")

var anonymousVolume = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Limits of one container. A zero field takes the default value.
type Limits struct {
	MemoryBytes int64
	MilliCPUs   int64
	Processes   int64
}

func (l Limits) withDefaults(memory int64) (Limits, error) {
	if l.MemoryBytes == 0 {
		l.MemoryBytes = memory
	}
	if l.MilliCPUs == 0 {
		l.MilliCPUs = 1000
	}
	if l.Processes == 0 {
		l.Processes = 128
	}
	if l.MemoryBytes < 16<<20 || l.MemoryBytes > 8<<30 ||
		l.MilliCPUs < 100 || l.MilliCPUs > 8000 || l.Processes < 1 || l.Processes > 1024 {
		return l, errors.New("the container limits are out of range")
	}
	return l, nil
}

// container is what PoM asks for, and what the engine must report back before
// the container may start.
type container struct {
	run, role, network string
	image              Image
	limits             Limits
	// The copy keeps the program of its image; the client replaces it.
	entrypoint string
	args       []string
}

// containerName is how PoM names what it creates. An image made from a copy keeps
// its labels, so they do not say by themselves who created a container.
func containerName(run, role string) string { return "pim-pom-" + run + "-" + role }

func (c container) createArgs() []string {
	memory := strconv.FormatInt(c.limits.MemoryBytes, 10)
	args := []string{
		"create", "--pull", "never", "--name", containerName(c.run, c.role),
		"--label", runLabel + "=" + c.run, "--label", roleLabel + "=" + c.role,
		"--network", c.network, "--user", c.image.config.User,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", memory, "--memory-swap", memory,
		"--cpus", fmt.Sprintf("%d.%03d", c.limits.MilliCPUs/1000, c.limits.MilliCPUs%1000),
		"--pids-limit", strconv.FormatInt(c.limits.Processes, 10),
		"--ipc", "private", "--cgroupns", "private", "--restart", "no", "--log-driver", "none",
	}
	if c.entrypoint != "" {
		args = append(args, "--entrypoint", c.entrypoint)
	}
	return append(append(args, c.image.id), c.args...)
}

// checkVolumes runs before creating anything, because creating a container also
// creates the volumes of its image.
func (c container) checkVolumes() error {
	for path := range c.image.config.Volumes {
		if c.role != roleClient || path != clientVolume {
			return fmt.Errorf("the image of the %s declares a volume", c.role)
		}
	}
	return nil
}

// verify compares the output of docker inspect with what was asked for. The
// error names the fields that differ and never their values, which can be
// secrets of the image.
//
// HostConfig is an allowlist: a field that is not mentioned here must be empty,
// so an option added by a future Docker version is rejected, not ignored.
func (c container) verify(raw []byte) error {
	var list []struct {
		Image           string
		AppArmorProfile string
		State           struct{ Status string }
		Mounts          []mount
		HostConfig      map[string]any
		Config          map[string]any
	}
	if json.Unmarshal(raw, &list) != nil || len(list) != 1 {
		return fmt.Errorf("%w: its description is not readable", ErrRejected)
	}
	got := list[0]
	var bad []string
	check := func(ok bool, field string) {
		if !ok {
			bad = append(bad, field)
		}
	}

	check(got.State.Status == "created", "State.Status")
	check(got.Image == c.image.id, "Image")
	check(got.AppArmorProfile != "unconfined", "AppArmorProfile")
	check(c.mountsAllowed(got.Mounts), "Mounts")

	memory := c.limits.MemoryBytes
	exact := map[string]any{
		"NetworkMode":   c.network,
		"CapDrop":       []string{"ALL"},
		"SecurityOpt":   []string{"no-new-privileges"},
		"Memory":        memory,
		"MemorySwap":    memory,
		"NanoCpus":      c.limits.MilliCPUs * 1e6,
		"PidsLimit":     c.limits.Processes,
		"IpcMode":       "private",
		"CgroupnsMode":  "private",
		"Runtime":       "runc",
		"ShmSize":       shmSize,
		"LogConfig":     map[string]any{"Type": "none", "Config": map[string]string{}},
		"RestartPolicy": map[string]any{"Name": "no", "MaximumRetryCount": 0},
	}
	// The full lists change between Docker versions; these entries do not.
	contains := map[string][]string{
		"MaskedPaths":   {"/proc/kcore", "/proc/keys", "/sys/firmware"},
		"ReadonlyPaths": {"/proc/sys", "/proc/sysrq-trigger"},
	}
	for field, want := range exact {
		check(sameJSON(got.HostConfig[field], want), "HostConfig."+field)
	}
	for field, want := range contains {
		have, _ := got.HostConfig[field].([]any)
		for _, path := range want {
			if !slices.Contains(have, any(path)) {
				check(false, "HostConfig."+field)
				break
			}
		}
	}
	// If one of these disappears, its meaning moved somewhere this code does
	// not look at.
	for _, field := range []string{"Privileged", "Binds", "PidMode", "UsernsMode", "UTSMode", "CapAdd", "Devices", "PortBindings"} {
		_, ok := got.HostConfig[field]
		check(ok, "HostConfig."+field+" (missing)")
	}
	for field, value := range got.HostConfig {
		_, isExact := exact[field]
		_, isList := contains[field]
		// ConsoleSize is the size of the operator's terminal.
		if !isExact && !isList && field != "ConsoleSize" {
			check(emptyJSON(value), "HostConfig."+field)
		}
	}

	// Env is compared as a whole, in case the CLI adds the operator's proxies.
	image := c.image.config
	entrypoint, cmd := image.Entrypoint, image.Cmd
	if c.entrypoint != "" {
		entrypoint, cmd = []string{c.entrypoint}, c.args
	}
	for field, want := range map[string]any{
		"User": image.User, "Env": image.Env, "Entrypoint": entrypoint, "Cmd": cmd,
		"WorkingDir": image.WorkingDir, "Volumes": image.Volumes, "Tty": false, "OpenStdin": false,
	} {
		value, ok := got.Config[field]
		check(ok || field == "Volumes", "Config."+field+" (missing)")
		check(sameJSON(value, want) || (emptyJSON(value) && emptyJSON(toJSON(want))), "Config."+field)
	}
	labels, _ := got.Config["Labels"].(map[string]any)
	check(labels[runLabel] == c.run && labels[roleLabel] == c.role, "Config.Labels")

	if len(bad) > 0 {
		slices.Sort(bad)
		return fmt.Errorf("%w: %s: %s", ErrRejected, c.role, strings.Join(slices.Compact(bad), ", "))
	}
	return nil
}

type mount struct{ Type, Name, Destination, Driver string }

func (m mount) anonymous() bool {
	return m.Type == "volume" && m.Driver == "local" && anonymousVolume.MatchString(m.Name)
}

// mountsAllowed accepts nothing but the anonymous volume that Docker creates for
// the client, and only when its image declares it.
func (c container) mountsAllowed(mounts []mount) bool {
	if len(c.image.config.Volumes) == 0 {
		return len(mounts) == 0
	}
	return c.role == roleClient && len(mounts) == 1 && mounts[0].anonymous() && mounts[0].Destination == clientVolume
}

func toJSON(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	return out
}

func sameJSON(got, want any) bool { return reflect.DeepEqual(got, toJSON(want)) }

func emptyJSON(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case float64:
		return v == 0
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}
