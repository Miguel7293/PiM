//go:build !unix

// Package safeopen opens files of an untrusted folder without hanging.
package safeopen

import "os"

// Open opens name for reading. Callers must check that the file is regular.
func Open(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
