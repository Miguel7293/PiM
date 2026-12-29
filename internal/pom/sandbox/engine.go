// Package sandbox runs a disposable copy of an application and the client that
// talks to it in two isolated containers. It knows nothing about
// vulnerabilities and decides no result.
//
// What it cannot guarantee:
//
//   - A container shares the kernel, so it is not a complete barrier against
//     code written to escape it.
//   - Docker has no lifetime option. If PiM is killed, the client exits by
//     itself, but the copy stays up, isolated and limited, until the next call
//     to CleanStale.
//   - A local socket can be a tunnel to another computer, and a container
//     without the usual signs is not recognized as one.
//   - The disk space a copy writes is not limited: most storage drivers do not
//     support it.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxOutput      = 4 << 20
	commandTimeout = 30 * time.Second
)

var errTooLarge = errors.New("the output is too large")

// Engine talks to one local Docker engine. The endpoint is fixed when it is
// opened, so a context switch cannot send later commands to another computer.
type Engine struct {
	bin, endpoint string
	config        string
	env           []string
	state         stateDir
}

// host is what Open reads from the computer. Tests replace it.
type host struct {
	lookPath func(string) (string, error)
	getenv   func(string) string
	environ  func() []string
	signs    func() []string
}

// Open checks that PoM can run on this computer. dir is a folder of PiM's own
// data directory; it keeps the locks that tell active runs from dead ones.
func Open(ctx context.Context, dir string) (*Engine, error) {
	return open(ctx, dir, host{exec.LookPath, os.Getenv, os.Environ, containerSigns})
}

func open(ctx context.Context, dir string, h host) (*Engine, error) {
	if signs := h.signs(); len(signs) > 0 {
		return nil, fmt.Errorf("PiM is running inside a container (%s)", strings.Join(signs, ", "))
	}
	bin, err := h.lookPath("docker")
	if err != nil {
		return nil, fmt.Errorf("docker is not available: %w", err)
	}
	e := &Engine{bin: bin}
	for _, v := range h.environ() {
		// DOCKER_DEFAULT_PLATFORM and others change what a command does.
		if !strings.HasPrefix(strings.ToUpper(v), "DOCKER_") {
			e.env = append(e.env, v)
		}
	}
	if e.endpoint = h.getenv("DOCKER_HOST"); e.endpoint == "" {
		// The only command that reads the operator's configuration.
		cmd := exec.CommandContext(ctx, bin, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
		out, err := capture(ctx, cmd, "context inspect", maxOutput)
		if err != nil {
			return nil, err
		}
		e.endpoint = strings.TrimSpace(string(out))
	}
	if err := localEndpoint(e.endpoint); err != nil {
		return nil, err
	}
	if e.state, err = openState(dir); err != nil {
		return nil, err
	}
	if e.config, err = emptyConfig(dir); err != nil {
		return nil, err
	}
	out, err := e.docker(ctx, "info", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	if err := checkInfo(out); err != nil {
		return nil, err
	}
	return e, nil
}

// emptyConfig returns a Docker configuration folder without settings. With the
// operator's own, the CLI would copy its proxies into every container, and they
// can carry credentials.
func emptyConfig(dir string) (string, error) {
	config, err := filepath.Abs(filepath.Join(dir, "docker-config"))
	if err != nil {
		return "", fmt.Errorf("resolve docker configuration: %w", err)
	}
	if err := os.MkdirAll(config, 0o700); err != nil {
		return "", fmt.Errorf("create docker configuration: %w", withoutPath(err))
	}
	entries, err := os.ReadDir(config)
	if err != nil {
		return "", fmt.Errorf("read docker configuration: %w", withoutPath(err))
	}
	if len(entries) != 0 {
		return "", errors.New("the folder pom/docker-config of PiM's data directory must be empty")
	}
	return config, nil
}

func (e *Engine) docker(ctx context.Context, args ...string) ([]byte, error) {
	return e.dockerMax(ctx, maxOutput, args...)
}

func (e *Engine) dockerMax(ctx context.Context, limit int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, commandTimeout, errors.New("docker took too long"))
	defer cancel()
	return e.attach(ctx, limit, args...)
}

// attach is docker without the time limit of a single command.
func (e *Engine) attach(ctx context.Context, limit int, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, e.bin, append([]string{"--config", e.config, "--host", e.endpoint}, args...)...)
	cmd.Env = e.env
	return capture(ctx, cmd, args[0], limit)
}

func capture(ctx context.Context, cmd *exec.Cmd, name string, limit int) ([]byte, error) {
	stdout := &capped{limit: limit, strict: true}
	stderr := &capped{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second
	detach(cmd)
	err := cmd.Run()
	switch {
	case stdout.over:
		return nil, &commandError{name, errTooLarge}
	case err == nil:
		return stdout.buf.Bytes(), nil
	case ctx.Err() != nil:
		return nil, &commandError{name, context.Cause(ctx)}
	}
	return nil, &commandError{name, cause(stderr.buf.String(), err)}
}

type commandError struct {
	command string
	err     error
}

func (e *commandError) Error() string { return "docker " + e.command + ": " + e.err.Error() }
func (e *commandError) Unwrap() error { return e.err }

// failure is a fixed explanation of an error of the Docker CLI. The original
// text is never shown: it can quote the image, and with it values of its
// variables.
type failure struct {
	text string
	exit error
}

func (f *failure) Error() string { return f.text }
func (f *failure) Unwrap() error { return f.exit }

func cause(stderr string, exit error) error {
	stderr = strings.ToLower(stderr)
	for _, known := range []struct{ sign, text string }{
		{"no such image", "the image is not on this computer"},
		{"no such container", "the container does not exist"},
		{"could not find the file", "the path does not exist in the image"},
		{"cannot connect to the docker daemon", "the engine does not answer"},
		{"failed to connect to the docker api", "the engine does not answer"},
		{"error during connect", "the engine does not answer"},
		{"permission denied while trying to connect", "this user has no access to the engine"},
		{"no space left on device", "the engine has no disk space left"},
		{"executable file not found", "the program of the image does not exist"},
		{"exec format error", "the image is for another architecture"},
	} {
		if strings.Contains(stderr, known.sign) {
			return &failure{known.text, exit}
		}
	}
	var status *exec.ExitError
	if errors.As(exit, &status) {
		return &failure{fmt.Sprintf("failed with exit code %d", status.ExitCode()), exit}
	}
	return withoutPath(exit)
}

// withoutPath drops the folders of this computer from an error of the system.
func withoutPath(err error) error {
	var file *fs.PathError
	if errors.As(err, &file) {
		return file.Err
	}
	return err
}

// capped keeps at most limit bytes. When strict, more output is an error, so a
// truncated answer is never taken for a complete one.
//
// The buffer is not embedded: io.Copy would use its ReadFrom and skip the limit.
type capped struct {
	buf    bytes.Buffer
	limit  int
	strict bool
	over   bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if len(p) <= room {
		return c.buf.Write(p)
	}
	c.over = true
	c.buf.Write(p[:room])
	if c.strict {
		return room, errTooLarge
	}
	return len(p), nil
}

func checkInfo(raw []byte) error {
	var info struct {
		OSType          string
		SecurityOptions []string
		CgroupDriver    string
		MemoryLimit     bool
		SwapLimit       bool
		PidsLimit       bool
		CPUCfsQuota     bool `json:"CpuCfsQuota"`
	}
	if json.Unmarshal(raw, &info) != nil {
		return errors.New("docker info is not readable")
	}
	if info.OSType != "linux" {
		return errors.New("the engine does not run Linux containers")
	}
	seccomp := false
	for _, o := range info.SecurityOptions {
		seccomp = seccomp || o == "name=seccomp,profile=builtin" || o == "name=seccomp,profile=default"
	}
	if !seccomp {
		return errors.New("the engine does not use the default seccomp profile")
	}
	if !info.MemoryLimit || !info.SwapLimit || !info.PidsLimit || !info.CPUCfsQuota || info.CgroupDriver == "none" {
		return errors.New("the engine cannot limit memory, CPU and processes")
	}
	return nil
}
