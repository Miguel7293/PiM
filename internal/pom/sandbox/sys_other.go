//go:build !linux && !darwin && !windows

package sandbox

import (
	"errors"
	"os"
	"os/exec"
)

func tryLock(*os.File) (bool, error) {
	return false, errors.New("file locks are not supported on this system")
}

func detach(*exec.Cmd) {}
