package sandbox

import (
	"errors"
	"os"
	"path"
	"strings"
)

// localEndpoint accepts only a unix socket or a named pipe of this computer. tcp
// and ssh are refused even for loopback, because they are commonly tunnels. The
// endpoint is not part of the error: it can contain a user name.
func localEndpoint(endpoint string) error {
	if p, ok := strings.CutPrefix(endpoint, "unix://"); ok && len(p) > 1 && path.IsAbs(p) && path.Clean(p) == p {
		return nil
	}
	if p, ok := strings.CutPrefix(endpoint, "npipe://"); ok {
		p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
		if name, ok := strings.CutPrefix(p, "//./pipe/"); ok && name != "" && !strings.Contains(name, "/") {
			return nil
		}
	}
	return errors.New("the docker endpoint is not a local socket or pipe")
}

// insideContainer returns the signs that this process runs in a container.
func insideContainer(exists func(string) bool, getenv func(string) string, cgroup string) []string {
	var signs []string
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if exists(p) {
			signs = append(signs, p)
		}
	}
	for _, name := range []string{"KUBERNETES_SERVICE_HOST", "container"} {
		if getenv(name) != "" {
			signs = append(signs, "variable "+name)
		}
	}
	for _, word := range []string{"docker", "kubepods", "containerd", "libpod"} {
		if strings.Contains(cgroup, word) {
			signs = append(signs, "cgroup "+word)
		}
	}
	return signs
}

// InContainer reports whether this process runs in a container.
func InContainer() bool { return len(containerSigns()) > 0 }

func containerSigns() []string {
	cgroup, _ := os.ReadFile("/proc/1/cgroup")
	return insideContainer(func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}, os.Getenv, string(cgroup))
}
