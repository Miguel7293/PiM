// Some npm packages ship .go files. A go.mod inside node_modules makes it a
// separate module, so `go build ./...` from the repository root skips it.
import { existsSync, writeFileSync } from 'node:fs';

if (existsSync('node_modules')) {
  writeFileSync('node_modules/go.mod', 'module ignored/node_modules\n');
}
