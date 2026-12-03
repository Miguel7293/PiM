// Package datadir resolves PiM's per-user data directory.
package datadir

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Resolve returns and creates the configured data directory.
func Resolve() (string, error) {
	dir, err := resolve(runtime.GOOS, os.Getenv, os.UserHomeDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create data directory: %w", err)
	}
	return dir, nil
}

func resolve(goos string, getenv func(string) string, homeDir func() (string, error)) (string, error) {
	if dir := getenv("PIM_DATA_DIR"); dir != "" {
		return filepath.Abs(dir)
	}
	if goos == "windows" {
		if dir := getenv("LOCALAPPDATA"); dir != "" {
			return filepath.Join(dir, "PiM"), nil
		}
		return "", fmt.Errorf("resolve data directory: LOCALAPPDATA is not set")
	}
	if goos != "darwin" {
		if dir := getenv("XDG_DATA_HOME"); filepath.IsAbs(dir) {
			return filepath.Join(dir, "pim"), nil
		}
	}
	home, err := homeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if home == "" {
		return "", fmt.Errorf("resolve data directory: home directory is empty")
	}
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "PiM"), nil
	}
	return filepath.Join(home, ".local", "share", "pim"), nil
}
