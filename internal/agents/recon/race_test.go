//go:build race

package recon

// raceEnabled reports whether the race detector, which slows code several
// times over, is on; timing tests then skip their absolute limits.
const raceEnabled = true
