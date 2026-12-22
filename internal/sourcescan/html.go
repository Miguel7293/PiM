package sourcescan

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

// These accept only what is certain. A <script> that they do not match, for
// whatever reason, is taken for code. (?i) would also match "<\u017fcript", with a
// long s, which is not a script.
var (
	emptyScript = regexp.MustCompile(`<[sS][cC][rR][iI][pP][tT]((?:\s+[a-zA-Z-]+(?:=(?:"[^"<>]*"|'[^'<>]*'|[^\s"'<>=` + "`" + `]+))?)+)\s*>\s*</[sS][cC][rR][iI][pP][tT]\s*>`)
	attribute   = regexp.MustCompile(`([a-zA-Z-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\s"']+)))?`)
	localSource = regexp.MustCompile(`^(?:[A-Za-z0-9_.@-]+/|/)?[A-Za-z0-9_.@/-]+$`)
)

// onlyLoadsCode tells whether every <script> of an HTML file is empty and loads a
// file that the scan reads on its own.
func (a *analyzer) onlyLoadsCode(f file, src []byte) bool {
	lower := bytes.ToLower(src)
	total := bytes.Count(lower, []byte("<script"))
	// <base> changes what the paths are relative to.
	if total == 0 || notASCIIBased(src) || bytes.Contains(lower, []byte("<base")) {
		return false
	}
	tags := emptyScript.FindAllSubmatch(src, -1)
	if len(tags) != total {
		return false
	}
	for _, tag := range tags {
		if !a.loadsCode(f, tag[1]) {
			return false
		}
	}
	return true
}

func (a *analyzer) loadsCode(f file, attributes []byte) bool {
	source := ""
	for _, m := range attribute.FindAllSubmatch(attributes, -1) {
		value := string(m[2]) + string(m[3]) + string(m[4])
		switch strings.ToLower(string(m[1])) {
		case "src":
			if source != "" {
				return false
			}
			source = value
		case "type":
			switch strings.ToLower(value) {
			case "", "module", "text/javascript", "application/javascript":
			default:
				return false
			}
		case "defer", "async", "nomodule", "crossorigin", "integrity", "charset", "id":
		default:
			return false
		}
	}
	if !localSource.MatchString(source) || strings.HasPrefix(source, "//") {
		return false
	}
	if !strings.HasPrefix(source, "/") {
		return a.code[path.Join(path.Dir(f.File), source)]
	}
	// The root of the site is the folder of the page, the one of the package or,
	// in many tools, its "public" folder. If two of them have the file, both are
	// read.
	for _, dir := range []string{path.Dir(f.File), f.PackageDir, path.Join(f.PackageDir, "public")} {
		if a.code[path.Join(dir, source)] {
			return true
		}
	}
	return false
}
