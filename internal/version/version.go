// Package version exposes the build metadata of PiM.
package version

// Version, Commit and Date can be set at build time with -ldflags.
var (
	Version = "0.0.1-dev"
	Commit  = "unknown"
	Date    = "unknown"
)
