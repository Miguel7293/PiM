// Package web embeds the compiled web UI (web/dist) into the PiM binary.
//
// dist/ holds only .keep in git, so the module builds before `npm run build`
// has run; the server then shows a page explaining how to build the UI.
package web

import (
	"embed"
	"fmt"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the compiled UI with dist/ as its root.
func Dist() (fs.FS, error) {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil, fmt.Errorf("open embedded web UI: %w", err)
	}
	return sub, nil
}
