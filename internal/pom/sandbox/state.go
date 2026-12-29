package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var runID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// stateDir holds one locked file per run. The system releases the lock when the
// process ends in any way, so it tells a dead run from an active one without
// relying on the PID, which is reused.
//
//	guard      locked while a run file is created or examined
//	ID.lock    locked by the PiM that owns the run; contains the endpoint
//	ID.stop    asks the owner not to start anything else
type stateDir string

func openState(dir string) (stateDir, error) {
	runs, err := filepath.Abs(filepath.Join(dir, "runs"))
	if err != nil {
		return "", fmt.Errorf("resolve run folder: %w", err)
	}
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return "", fmt.Errorf("create run folder: %w", withoutPath(err))
	}
	return stateDir(runs), nil
}

func (s stateDir) lockPath(id string) string { return filepath.Join(string(s), id+".lock") }
func (s stateDir) stopPath(id string) string { return filepath.Join(string(s), id+".stop") }

// guarded runs f while no other PiM creates or examines run files. Without it, a
// file that exists but is not locked yet would look like a dead run.
func (s stateDir) guarded(f func() error) error {
	guard, err := os.OpenFile(filepath.Join(string(s), "guard"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open run folder lock: %w", withoutPath(err))
	}
	defer guard.Close()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		locked, err := tryLock(guard)
		if err != nil {
			return fmt.Errorf("lock run folder: %w", err)
		}
		if locked {
			return f()
		}
		if time.Now().After(deadline) {
			return errors.New("the run folder is locked by another PiM")
		}
	}
}

// create registers a new run. The lock lasts until the file is closed.
func (s stateDir) create(endpoint string) (id string, lock *os.File, err error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", nil, fmt.Errorf("create run identifier: %w", err)
	}
	id = hex.EncodeToString(random)
	err = s.guarded(func() error {
		f, err := os.OpenFile(s.lockPath(id), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return fmt.Errorf("create run file: %w", withoutPath(err))
		}
		locked, err := tryLock(f)
		if err == nil && !locked {
			err = errors.New("it is already locked")
		}
		if err == nil {
			// Written before any container exists: an empty file has none.
			_, err = f.WriteString(endpoint)
		}
		if err != nil {
			f.Close()
			return errors.Join(fmt.Errorf("lock run file: %w", withoutPath(err)), s.remove(id))
		}
		lock = f
		return nil
	})
	return id, lock, err
}

// examine opens the file of a run. lock is nil when its owner is still active;
// otherwise the caller holds the lock and must close it.
func (s stateDir) examine(id, endpoint string) (lock *os.File, err error) {
	err = s.guarded(func() error {
		f, err := os.OpenFile(s.lockPath(id), os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("open run file: %w", withoutPath(err))
		}
		content := make([]byte, 4096)
		n, err := f.Read(content)
		if err != nil && !errors.Is(err, io.EOF) {
			f.Close()
			return fmt.Errorf("read run file: %w", withoutPath(err))
		}
		if n > 0 && string(content[:n]) != endpoint {
			f.Close()
			return errOtherEngine
		}
		locked, err := tryLock(f)
		if err != nil || !locked {
			f.Close()
			return err
		}
		lock = f
		return nil
	})
	return lock, err
}

var errOtherEngine = errors.New("the run used another Docker engine")

// release closes the lock of a finished run and deletes its files in one step, so
// nobody takes the free lock in between.
func (s stateDir) release(id string, lock *os.File) error {
	return s.guarded(func() error {
		lock.Close()
		return s.remove(id)
	})
}

func (s stateDir) remove(id string) error {
	var errs []error
	for _, p := range []string{s.stopPath(id), s.lockPath(id)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("delete run file: %w", withoutPath(err)))
		}
	}
	return errors.Join(errs...)
}

func (s stateDir) stopRequested(id string) bool {
	_, err := os.Stat(s.stopPath(id))
	// Any other error is a doubt, and in doubt nothing starts.
	return !errors.Is(err, os.ErrNotExist)
}

func (s stateDir) list() ([]string, error) {
	entries, err := os.ReadDir(string(s))
	if err != nil {
		return nil, fmt.Errorf("read run folder: %w", withoutPath(err))
	}
	var ids []string
	for _, entry := range entries {
		if id, ok := strings.CutSuffix(entry.Name(), ".lock"); ok && runID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// Leftovers is the result of CleanStale.
type Leftovers struct {
	// Removed are the runs whose remains were destroyed.
	Removed []string
	// Warnings explain what was left alone because its owner is not known.
	Warnings []string
}

// CleanStale destroys the containers of runs whose PiM no longer exists. It must
// be called when PiM starts. Runs of another active PiM are not touched, and in
// doubt nothing is deleted.
func (e *Engine) CleanStale(ctx context.Context) (Leftovers, error) {
	var result Leftovers
	warn := func(format string, args ...any) {
		result.Warnings = append(result.Warnings, fmt.Sprintf(format, args...))
	}
	// Containers first: a run that starts later is in neither list, or only in
	// the second one, and there its lock protects it.
	owners, err := e.labelled(ctx)
	if err != nil {
		return result, err
	}
	ids, err := e.state.list()
	if err != nil {
		return result, err
	}
	known := map[string]bool{}
	for _, id := range ids {
		known[id] = true
		lock, err := e.state.examine(id, e.endpoint)
		if errors.Is(err, os.ErrNotExist) {
			continue // Its owner finished in the meantime.
		}
		if err != nil {
			warn("run %s was left alone: %v", id, err)
			continue
		}
		if lock == nil {
			continue
		}
		n, err := e.destroy(ctx, id)
		if err != nil {
			lock.Close()
		} else {
			err = e.state.release(id, lock)
		}
		if err != nil {
			return result, fmt.Errorf("clean run %s: %w", id, err)
		}
		if n > 0 {
			result.Removed = append(result.Removed, id)
		}
	}
	var present map[string]string
	for container, id := range owners {
		if known[id] {
			continue
		}
		// Its run may have finished between both lists.
		if present == nil {
			if present, err = e.labelled(ctx); err != nil {
				return result, err
			}
		}
		if _, ok := present[container]; !ok {
			continue
		}
		warn("container %.12s has a PoM label but no known run; it was left alone", container)
	}
	slices.Sort(result.Warnings)
	return result, nil
}

// Runs lists the registered runs: the active ones and those whose PiM ended
// without cleaning up.
func (e *Engine) Runs() ([]string, error) { return e.state.list() }

// StopRun destroys the containers of one run, which can belong to another PiM. Its
// owner starts nothing else afterwards.
func (e *Engine) StopRun(ctx context.Context, id string) error {
	if !runID.MatchString(id) {
		return errors.New("the run identifier is not valid")
	}
	lock, err := e.state.examine(id, e.endpoint)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("run %s does not exist or has finished", id)
	}
	if err != nil {
		return fmt.Errorf("stop run %s: %w", id, err)
	}
	if lock == nil {
		// The owner looks for this file after creating a container and before
		// starting it, so either it sees the file or destroy sees the container.
		if err := os.WriteFile(e.state.stopPath(id), nil, 0o600); err != nil {
			return fmt.Errorf("request stop: %w", withoutPath(err))
		}
		_, err := e.destroy(ctx, id)
		if _, statErr := os.Stat(e.state.lockPath(id)); errors.Is(statErr, os.ErrNotExist) {
			_ = os.Remove(e.state.stopPath(id)) // The owner finished first.
		}
		return err
	}
	_, err = e.destroy(ctx, id)
	if err != nil {
		lock.Close()
		return err
	}
	return e.state.release(id, lock)
}
