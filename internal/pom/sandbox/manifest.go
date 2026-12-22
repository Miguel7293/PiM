package sandbox

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode"
)

const maxManifest = 1 << 20

var versionText = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,127}$`)

// CheckManifestPath rejects what InstalledVersion would not accept as a path.
func CheckManifestPath(p string) error { return checkManifestPath(p) }

func checkManifestPath(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p || path.Base(p) != "package.json" ||
		strings.Contains(p, `\`) || strings.ContainsFunc(p, unicode.IsControl) {
		return errors.New("the path must be the absolute path of a package.json")
	}
	return nil
}

// readManifest takes the version of a package from a tar stream with a single
// package.json. The image is hostile input, so no error quotes it.
func readManifest(archive []byte, name string) (string, error) {
	tr := tar.NewReader(bytes.NewReader(archive))
	h, err := tr.Next()
	if err != nil {
		return "", errors.New("the package.json of the image is not readable")
	}
	if h.Typeflag != tar.TypeReg {
		return "", errors.New("the package.json of the image is not a regular file")
	}
	if h.Size > maxManifest {
		return "", errors.New("the package.json of the image is too large")
	}
	raw, err := io.ReadAll(io.LimitReader(tr, maxManifest))
	if err != nil {
		return "", errors.New("the package.json of the image is not readable")
	}
	// A struct would also accept "VERSION", which Node ignores.
	var fields map[string]json.RawMessage
	var gotName, version string
	if json.Unmarshal(raw, &fields) != nil ||
		json.Unmarshal(fields["name"], &gotName) != nil || json.Unmarshal(fields["version"], &version) != nil {
		return "", errors.New("the package.json of the image is not valid")
	}
	if gotName != name {
		return "", errors.New("the package.json of the image belongs to another package")
	}
	if !versionText.MatchString(version) {
		return "", errors.New("the package.json of the image has no valid version")
	}
	return version, nil
}
