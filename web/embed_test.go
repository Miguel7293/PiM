package web

import (
	"io/fs"
	"testing"
)

func TestDistIsRootedAtDist(t *testing.T) {
	files, err := Dist()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(files, ".keep"); err != nil {
		t.Fatalf("dist/.keep not embedded at the root: %v", err)
	}
}
