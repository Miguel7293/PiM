package sandbox

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The program in testdata/stress accepts nothing higher than these limits.
var lowLimits = Limits{MemoryBytes: 64 << 20, Processes: 16}

func TestStressRefusesOutsideContainer(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "stress.exe")
	if out, err := exec.Command("go", "build", "-o", bin, "./testdata/stress").CombinedOutput(); err != nil {
		t.Fatalf("build stress: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "serve").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "refusing to start") {
		t.Errorf("err = %v, want it to refuse:\n%s", err, out)
	}
}

func TestDockerLimitsReached(t *testing.T) {
	d := openReal(t)
	stress := d.importImage(t, buildProgram(t, d, "./testdata/stress"), `USER 65532:65532`)

	t.Run("refuses an unverified container", func(t *testing.T) {
		for _, extra := range [][]string{
			nil,
			{"--network", "none", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "16"},
			{"--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"},
		} {
			args := slices.Concat([]string{"--config", d.config, "--host", d.endpoint,
				"run", "--rm", "--pull", "never", "--label", testLabel}, extra, []string{stress.id})
			cmd := exec.CommandContext(t.Context(), d.bin, args...)
			cmd.Env = d.env
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "refusing to start") {
				t.Errorf("%v: err = %v, want it to refuse:\n%s", extra, err, out)
			}
		}
	})

	t.Run("memory", func(t *testing.T) {
		other := d.startBystander(t)
		r := d.prepared(t, Spec{Copy: stress, CopyLimits: lowLimits, ClientArgs: []string{"get", "http://127.0.0.1:3000/memory"}})
		out, err := r.Execute()
		if err == nil {
			t.Errorf("the copy answered %q after using all its memory", out)
		}
		state := d.endedCopy(t, r)
		if state.Running || !state.OutOfMemory || state.ExitCode != 137 {
			t.Errorf("copy = %+v, want it killed for its memory", state)
		}
		d.stopAlone(t, r, other)
	})

	t.Run("processes", func(t *testing.T) {
		other := d.startBystander(t)
		r := d.prepared(t, Spec{Copy: stress, CopyLimits: lowLimits, ClientArgs: []string{"get", "http://127.0.0.1:3000/processes"}})
		out, err := r.Execute()
		if err != nil {
			state, stateErr := r.CopyState()
			t.Fatalf("%v; copy = %+v, %v", err, state, stateErr)
		}
		var got struct {
			Started, Current, Denied int
			Refused                  bool
			Error                    string
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		t.Logf("%+v", got)
		limit := int(lowLimits.Processes)
		if got.Started == 0 || got.Started >= limit || got.Current > limit || got.Denied == 0 || !got.Refused {
			t.Errorf("got %+v, want a process refused at the limit of %d", got, limit)
		}
		// The error stayed inside: the copy itself goes on.
		if state, err := r.CopyState(); err != nil || !state.Running || state.OutOfMemory {
			t.Errorf("copy = %+v, %v; want it still running", state, err)
		}
		d.stopAlone(t, r, other)
	})
}

// endedCopy waits for the copy to end: the client can notice it before the
// engine has recorded it.
func (d realDocker) endedCopy(t *testing.T, r *Run) CopyState {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		state, err := r.CopyState()
		if err != nil {
			t.Fatal(err)
		}
		if !state.Running || time.Now().After(deadline) {
			return state
		}
	}
}

type bystander struct {
	run     *Run
	started string
}

const startedFormat = "{{.State.Running}} {{.State.Pid}} {{.State.StartedAt}}"

// startBystander leaves the copy of another run working.
func (d realDocker) startBystander(t *testing.T) bystander {
	t.Helper()
	r := d.prepared(t, Spec{ClientArgs: []string{"get", "http://127.0.0.1:3000/"}})
	d.must(t, "start", r.copyID)
	return bystander{r, d.must(t, "inspect", "--type", "container", "--format", startedFormat, r.copyID)}
}

// stopAlone stops r, and checks that nothing of it is left and that the other
// run neither ended nor restarted, and still answers.
func (d realDocker) stopAlone(t *testing.T, r *Run, other bystander) {
	t.Helper()
	if err := r.Stop(); err != nil {
		t.Error(err)
	}
	if left, err := d.owned(t.Context(), r.id); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
	if files, err := d.state.list(); err != nil || !slices.Equal(files, []string{other.run.id}) {
		t.Errorf("run files = %v, %v; want only the other run", files, err)
	}
	now := d.must(t, "inspect", "--type", "container", "--format", startedFormat, other.run.copyID)
	if now != other.started || !strings.HasPrefix(now, "true ") {
		t.Errorf("the other copy is %q, was %q", now, other.started)
	}
	// Starting a copy that is already up changes nothing.
	if out, err := other.run.Execute(); err != nil || string(out) != "ok" {
		t.Errorf("the other copy answered %q, %v", out, err)
	}
	if err := other.run.Stop(); err != nil {
		t.Error(err)
	}
}
