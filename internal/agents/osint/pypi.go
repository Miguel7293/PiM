package osint

import "github.com/Miguel7293/PiM/internal/store"

func init() {
	// recon leaves PyPI specifiers (">=1.0", "1.0.*") as the version of a
	// requirement it cannot pin; only a PEP 440 version is exact.
	registerExactVersion("PyPI", store.IsPEP440Version)
}
