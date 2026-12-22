// Command stress stands in for a copy that asks for a little more than its
// limits allow. It refuses to start unless it is in a container with the
// isolation and the low limits that the tests ask for, and it gives up at a
// small fixed amount in case a limit does not work.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// The highest limits it accepts, and what it asks for at most.
	maxMemoryLimit  = 64 << 20
	maxProcessLimit = 16
	memoryBlocks    = 96 // of 1 MiB
	childProcesses  = 24

	lifetime = time.Minute
)

type processReport struct {
	Started int
	// Refused is true when the system denied a process for lack of room.
	Refused bool
	Error   string
	// Current and Denied are what the kernel counted at that moment.
	Current, Denied int
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if err := contained(); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	if len(args) != 1 {
		return errors.New("missing mode")
	}
	time.AfterFunc(lifetime, func() { os.Exit(1) })
	switch args[0] {
	case "serve":
		return serve()
	case "sleep":
		time.Sleep(lifetime)
		return nil
	}
	return errors.New("unknown mode")
}

// contained checks from the inside what the package verifies from the outside.
func contained() error {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		return errors.New("not in a container")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	got := map[string]string{}
	for line := range strings.Lines(string(status)) {
		key, value, _ := strings.Cut(line, ":")
		got[key] = strings.TrimSpace(value)
	}
	for key, want := range map[string]string{
		"CapEff": "0000000000000000", "CapBnd": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2",
	} {
		if got[key] != want {
			return fmt.Errorf("%s is %q", key, got[key])
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return errors.New("it has a network")
		}
	}
	for _, l := range []struct {
		name string
		max  int
	}{{"memory.max", maxMemoryLimit}, {"memory.swap.max", 0}, {"pids.max", maxProcessLimit}} {
		raw, err := os.ReadFile("/sys/fs/cgroup/" + l.name)
		if err != nil {
			return err
		}
		// "max", which means no limit, is not a number either.
		if n, err := strconv.Atoi(strings.TrimSpace(string(raw))); err != nil || n > l.max {
			return fmt.Errorf("%s is not low enough", l.name)
		}
	}
	return nil
}

func serve() error {
	warmThreads(4)
	http.HandleFunc("/memory", func(w http.ResponseWriter, _ *http.Request) {
		var held [][]byte
		for range memoryBlocks {
			block := make([]byte, 1<<20)
			// Memory counts once it is written.
			for i := range block {
				block[i] = 1
			}
			held = append(held, block)
		}
		fmt.Fprintf(w, "held %d MiB", len(held))
		runtime.KeepAlive(held)
	})
	http.HandleFunc("/processes", func(w http.ResponseWriter, _ *http.Request) {
		r, err := startProcesses()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(r)
	})
	return http.ListenAndServe("127.0.0.1:3000", nil)
}

// warmThreads makes the runtime create n threads now. It keeps them for later;
// if it needed a new one with the limit reached, the whole program would end.
func warmThreads(n int) {
	var ready, done sync.WaitGroup
	release := make(chan struct{})
	for range n {
		ready.Add(1)
		done.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			ready.Done()
			<-release
		})
	}
	ready.Wait()
	close(release)
	done.Wait()
}

func startProcesses() (processReport, error) {
	var r processReport
	var children []*exec.Cmd
	// A child that ends early still counts for the limit until Wait.
	defer func() {
		for _, child := range children {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	for range childProcesses {
		child := exec.Command("/pim", "sleep")
		if err := child.Start(); err != nil {
			r.Refused, r.Error = errors.Is(err, syscall.EAGAIN), err.Error()
			break
		}
		children = append(children, child)
	}
	r.Started = len(children)

	raw, err := os.ReadFile("/sys/fs/cgroup/pids.current")
	if err != nil {
		return r, err
	}
	if r.Current, err = strconv.Atoi(strings.TrimSpace(string(raw))); err != nil {
		return r, err
	}
	if raw, err = os.ReadFile("/sys/fs/cgroup/pids.events"); err != nil {
		return r, err
	}
	_, err = fmt.Sscanf(string(raw), "max %d", &r.Denied)
	return r, err
}
