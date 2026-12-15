package store

// crates.io versions and OSV crates.io ranges are SemVer 2.0.0.
func init() {
	registerScheme("crates.io", semverScheme{})
}
