package sourcescan

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// maxShebang is how much of a file is read to find its first line. Systems use
// 512 bytes of it at most.
const maxShebang = 4096

// runtimes are the programs that run JavaScript, with the extension that selects
// the language of the scripts they are given.
var runtimes = map[string]string{
	"node": ".js", "nodejs": ".js", "bun": ".js", "bunx": ".js",
	"tsx": ".ts", "ts-node": ".ts", "ts-node-esm": ".ts", "ts-node-script": ".ts",
	"ts-node-transpile-only": ".ts", "deno": ".ts",
}

// otherScript is the language of a script that JavaScript does not run.
const otherScript = "#!"

// scriptLanguage reads the first line of a file without extension. It returns
// ".js" or ".ts" if the file is a script of theirs, otherScript if it is another
// one, "" if it is none, or the reason why it cannot tell.
func scriptLanguage(root *os.Root, name string, info fs.FileInfo) (lang, reason string) {
	if info.Size() < int64(len("#!bun")) {
		return "", ""
	}
	f, reason := open(root, name, info)
	if reason != "" {
		return "", reason
	}
	defer f.Close()
	head := make([]byte, maxShebang)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", Unreadable
	}
	first, _, complete := bytes.Cut(head[:n], []byte("\n"))
	command, ok := bytes.CutPrefix(bytes.TrimPrefix(first, []byte("\ufeff")), []byte("#!"))
	if !ok {
		return "", ""
	}
	lang = shebangLanguage(string(command))
	if lang == "" && !complete && n == maxShebang {
		return "", UnsupportedFile
	}
	if lang == "" {
		lang = otherScript
	}
	return lang, ""
}

// shebangLanguage looks for a runtime in any word of the command, because it may
// come after env, its options, variables or npx. A word that only looks like a
// runtime costs a syntax error, which is reported. TypeScript wins, as in "node
// --import tsx".
func shebangLanguage(command string) string {
	lang := ""
	for _, word := range strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\r=\"'", r) }) {
		word = strings.TrimPrefix(word, "-S") // env -Snode
		word = strings.ReplaceAll(word, `\`, "/")
		pkg, _, _ := strings.Cut(word, "/") // ts-node/register
		for _, name := range []string{pkg, path.Base(word)} {
			name, _, _ = strings.Cut(name, "@") // npx tsx@4
			name = strings.TrimSuffix(strings.ToLower(name), ".exe")
			name = strings.TrimRight(name, "0123456789.-") // node22
			if found := runtimes[name]; found > lang {
				lang = found
			}
		}
	}
	return lang
}
