package sandbox

import (
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// Which engine a run used is not known if its file cannot be read, as when
// another program has locked it. Then its record must stay.
func TestUnreadableRunFileIsLeftAlone(t *testing.T) {
	t.Parallel()
	f := newFake(t, script{})
	id := f.dead("unix:///other.sock")
	other, err := os.OpenFile(f.state.lockPath(id), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := windows.LockFileEx(windows.Handle(other.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &windows.Overlapped{}); err != nil {
		t.Fatal(err)
	}
	if result, err := f.CleanStale(t.Context()); err != nil || len(result.Warnings) != 1 {
		t.Errorf("result = %+v, %v", result, err)
	}
	if err := f.StopRun(t.Context(), id); err == nil {
		t.Error("the run was stopped in the wrong engine")
	}
	if ids, err := f.state.list(); err != nil || !slices.Contains(ids, id) {
		t.Errorf("run files = %v, %v", ids, err)
	}
}
