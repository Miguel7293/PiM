//go:build unix

// Package safeopen opens files of an untrusted folder without hanging.
package safeopen

import (
	"os"
	"syscall"
)

// Open opens name for reading. It does not block if name is a FIFO without a
// writer or a device: callers must still check that the file is regular.
func Open(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
