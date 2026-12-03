//go:build !unix && !windows

package recon

import "os"

func openRootFile(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
