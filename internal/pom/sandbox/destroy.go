package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	cleanupTimeout = 60 * time.Second
	// settleTime is how long removed containers may still be listed.
	settleTime = 5 * time.Second
)

// labelled maps every container with a PoM label to the run it names.
func (e *Engine) labelled(ctx context.Context) (map[string]string, error) {
	out, err := e.docker(ctx, "ps", "--all", "--no-trunc", "--filter", "label="+runLabel,
		"--format", `{"ID":{{json .ID}},"Run":{{json (.Label "`+runLabel+`")}}}`)
	if err != nil {
		return nil, err
	}
	owners := map[string]string{}
	for line := range strings.Lines(string(out)) {
		var c struct{ ID, Run string }
		if json.Unmarshal([]byte(line), &c) != nil || c.ID == "" {
			return nil, errors.New("the container list is not readable")
		}
		owners[c.ID] = c.Run
	}
	return owners, nil
}

// owned lists the containers that PoM created for one run.
func (e *Engine) owned(ctx context.Context, run string) ([]string, error) {
	out, err := e.docker(ctx, "ps", "--all", "--no-trunc", "--filter", "label="+runLabel+"="+run,
		"--format", `{"ID":{{json .ID}},"Name":{{json .Names}}}`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for line := range strings.Lines(string(out)) {
		var c struct{ ID, Name string }
		if json.Unmarshal([]byte(line), &c) != nil || c.ID == "" {
			return nil, errors.New("the container list is not readable")
		}
		// One that is going away can be listed without its name.
		if c.Name == "" || c.Name == containerName(run, roleCopy) || c.Name == containerName(run, roleClient) {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

// destroy removes the containers of one run with their anonymous volumes, and
// confirms that nothing is left. It ignores the cancellation of ctx: cleaning up
// is most needed after one.
func (e *Engine) destroy(ctx context.Context, run string) (int, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	removed := map[string]bool{}
	volumes := map[string]bool{}
	var rmErr error
	for deadline := time.Now().Add(settleTime); ; time.Sleep(200 * time.Millisecond) {
		ids, err := e.owned(ctx, run)
		if err != nil {
			return len(removed), fmt.Errorf("confirm the cleanup: %w", err)
		}
		if len(ids) == 0 {
			break
		}
		if len(removed) > 0 && time.Now().After(deadline) {
			return len(removed), errors.Join(fmt.Errorf("%d containers are still present", len(ids)), rmErr)
		}
		for _, id := range ids {
			// A container that is already going away fails here, and the next
			// list decides.
			if raw, err := e.docker(ctx, "inspect", "--type", "container", "--format", "{{json .Mounts}}", id); err == nil {
				var mounts []mount
				_ = json.Unmarshal(raw, &mounts)
				for _, m := range mounts {
					if m.anonymous() {
						volumes[m.Name] = true
					}
				}
			}
			removed[id] = true
			_, rmErr = e.docker(ctx, "rm", "--force", "--volumes", id)
		}
	}
	for name := range volumes {
		if err := e.confirmVolume(ctx, name); err != nil {
			return len(removed), err
		}
	}
	return len(removed), nil
}

// confirmVolume checks that an anonymous volume went away with its container.
func (e *Engine) confirmVolume(ctx context.Context, name string) error {
	present := func() (bool, error) {
		out, err := e.docker(ctx, "volume", "ls", "--quiet", "--filter", "name="+name)
		if err != nil {
			return false, fmt.Errorf("confirm the cleanup: %w", err)
		}
		return strings.TrimSpace(string(out)) != "", nil
	}
	left, err := present()
	if err != nil || !left {
		return err
	}
	_, rmErr := e.docker(ctx, "volume", "rm", name)
	if left, err = present(); err != nil || !left {
		return err
	}
	return errors.Join(errors.New("an anonymous volume is still present"), rmErr)
}
