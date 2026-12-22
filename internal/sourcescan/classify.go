package sourcescan

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ignoredDirs hold dependencies or repository data, never project code.
var ignoredDirs = map[string]bool{"node_modules": true, ".git": true, "bower_components": true}

// outputDirs are where build tools write. Projects also use some of these names
// for sources, so skipping one is always recorded.
var outputDirs = map[string]bool{
	"dist": true, "build": true, "out": true, "coverage": true,
	".next": true, ".nuxt": true, ".output": true, ".svelte-kit": true,
	".vercel": true, ".netlify": true, ".cache": true, ".parcel-cache": true,
	".turbo": true, ".angular": true, "storybook-static": true,
}

type fileKind int

const (
	otherFile       fileKind = iota
	codeFile                 // analysed
	declarationFile          // only types
	htmlFile                 // read to look for scripts
	templateFile             // like htmlFile, for templates that cannot run code
	unsupportedFile          // has code that is not analysed
	noExtension              // may be a script: its first line tells
	configFile               // only searched for names
)

// Templates count as code if they can run JavaScript: EJS, Pug and Marko embed it
// anywhere, and Pug writes scripts without a "<script". Handlebars only calls
// helpers defined elsewhere, so it matters only if it has a <script>.
func kindOf(name string) fileKind {
	name = strings.ToLower(name)
	if !strings.Contains(strings.TrimPrefix(name, "."), ".") {
		return noExtension
	}
	switch path.Ext(name) {
	case ".ts", ".mts", ".cts":
		if path.Ext(strings.TrimSuffix(name, path.Ext(name))) == ".d" {
			return declarationFile
		}
		return codeFile
	case ".js", ".mjs", ".cjs", ".jsx", ".tsx":
		return codeFile
	case ".html", ".htm", ".xhtml":
		return htmlFile
	case ".hbs", ".handlebars":
		return templateFile
	case ".vue", ".svelte", ".astro", ".mdx", ".ejs", ".pug", ".marko",
		".es6", ".es", ".jsm", ".coffee", ".litcoffee", ".iced", ".ls":
		return unsupportedFile
	}
	return otherFile
}

// isConfigFile tells whether a file next to a package.json may name the packages
// that a tool loads: the presets of Babel, the plugins of ESLint, node -r in a
// Makefile. Lockfiles name every package without loading any.
func isConfigFile(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml":
		return false
	case "makefile", "procfile", "dockerfile":
		return true
	}
	switch path.Ext(name) {
	case ".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".sh", ".dockerfile":
		return true
	}
	return strings.HasPrefix(name, ".") && strings.HasSuffix(name, "rc") || strings.HasPrefix(name, "dockerfile.")
}

// A file is a test if its name is *.test.<ext> or *.spec.<ext>, or if it is
// inside a __tests__ folder or a test, tests, e2e or cypress folder that is
// directly in the root or next to a package.json. Elsewhere those last names are
// often part of the product, such as src/routes/test, and taking product code
// for a test could hide a real use. For the same reason "api.spec.gen.ts" is not
// a test, and names must match in lower case.
func isTestFile(name string) bool {
	switch path.Ext(strings.TrimSuffix(name, path.Ext(name))) {
	case ".test", ".spec":
		return true
	}
	return false
}

func isTestDir(name string, inProjectDir bool) bool {
	switch name {
	case "__tests__":
		return true
	case "test", "tests", "e2e", "cypress":
		return inProjectDir
	}
	return false
}

// reportable tells whether findings.UsageLocation accepts the path dir/name,
// given that it accepts dir, and whether it survives being written as JSON.
func reportable(dir, name string) bool {
	if !utf8.ValidString(name) || strings.ContainsAny(name, `\/`) || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	// "c:x" at the start of a path reads as a Windows drive.
	return dir != "." || len(name) < 2 || name[1] != ':'
}
