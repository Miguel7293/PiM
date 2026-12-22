// Command probe stands in for the copy and the client in the tests with a real
// Docker engine. It only describes its own container and makes plain requests.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/Miguel7293/PiM/internal/pom/sandbox"
)

type report struct {
	Reached    map[string]string
	Interfaces []string
	Process    map[string]string
	Limits     map[string]string
	Env        []string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("missing mode")
	}
	switch args[0] {
	case "serve":
		return serve()
	case "sleep":
		time.Sleep(10 * time.Minute)
		return nil
	case "dial":
		// Without LimitClient: only for the control container.
		return printReport(args[1])
	case sandbox.ClientCommand:
		rest, err := sandbox.LimitClient(args[1:])
		if err != nil {
			return err
		}
		switch rest[0] {
		case "idle":
			time.Sleep(10 * time.Minute)
			return nil
		case "report":
			return printReport(rest[1])
		case "get":
			return get(rest[1])
		}
	}
	return errors.New("unknown mode")
}

func printReport(targets string) error {
	r, err := describe(targets)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

func serve() error {
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	http.HandleFunc("/report", func(w http.ResponseWriter, req *http.Request) {
		r, err := describe(req.URL.Query().Get("targets"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(r)
	})
	http.HandleFunc("/memory", func(http.ResponseWriter, *http.Request) {
		var held [][]byte
		for {
			block := make([]byte, 1<<20)
			for i := range block {
				block[i] = 1
			}
			held = append(held, block)
			_ = held
		}
	})
	http.HandleFunc("/processes", func(w http.ResponseWriter, _ *http.Request) {
		n := 0
		var children []*exec.Cmd
		for ; n < 300; n++ {
			child := exec.Command("/pim", "sleep")
			if child.Start() != nil {
				break
			}
			children = append(children, child)
		}
		for _, child := range children {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		fmt.Fprint(w, n)
	})
	return http.ListenAndServe(":3000", nil)
}

// get waits for the copy to answer and prints the body.
func get(url string) error {
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		resp, err := client.Get(url)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			_, err = io.Copy(os.Stdout, io.LimitReader(resp.Body, 64<<10))
			return err
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || time.Now().After(deadline) {
			return err
		}
	}
}

func describe(targets string) (report, error) {
	r := report{Reached: map[string]string{}, Process: map[string]string{}, Limits: map[string]string{}, Env: os.Environ()}
	var addrs map[string]string
	if err := json.Unmarshal([]byte(targets), &addrs); err != nil {
		return r, err
	}
	for name, addr := range addrs {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			conn.Close()
		}
		r.Reached[name] = classify(err)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return r, err
	}
	for _, i := range interfaces {
		// Some kernels add tunnel devices that are down to every namespace.
		if i.Flags&net.FlagUp != 0 {
			r.Interfaces = append(r.Interfaces, i.Name)
		}
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return r, err
	}
	for line := range strings.Lines(string(status)) {
		key, value, _ := strings.Cut(line, ":")
		switch key {
		case "Uid", "CapEff", "CapBnd", "NoNewPrivs", "Seccomp":
			r.Process[key] = strings.Join(strings.Fields(value), " ")
		}
	}
	for _, name := range []string{"memory.max", "memory.swap.max", "pids.max", "cpu.max"} {
		if raw, err := os.ReadFile("/sys/fs/cgroup/" + name); err == nil {
			r.Limits[name] = strings.TrimSpace(string(raw))
		}
	}
	return r, nil
}

// classify keeps a missing route apart from timeouts and refusals, which a
// reachable host can also cause.
func classify(err error) string {
	var dns *net.DNSError
	switch {
	case err == nil:
		return "connected"
	case errors.As(err, &dns):
		return "no-dns"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return "no-route"
	}
	return "other"
}
