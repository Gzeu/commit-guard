# Commit Guard

[![CI](https://github.com/gzeu/commit-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/gzeu/commit-guard/actions/workflows/ci.yml)
[![Node.js 20+](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> Catch leaked secrets, unsafe files, debug prints and hygiene regressions in diffs and source trees before they reach main.

![Workbench](assets/screenshot-desktop.png)

_Interactive workbench — open `index.html` or enable GitHub Pages._

## Features


- **19 secret detectors** for GitHub PATs, AWS keys, OpenAI/Anthropic keys, JWTs, Bearer tokens and PEM private keys.
- **Hygiene rules** for `.env`, `id_rsa`, `*.pem`, debug prints, Windows absolute paths and overlong lines.
- **Diff-aware**: added lines (`+`) and new file headers (`+++ b/...`) get focused checks.
- **Three output modes**: plain text, JSON report (`--json`) and strict CI gate (`--strict`).
- **Offline workbench**: paste a diff or load a file, inspect findings, copy or download the report.

## Quick start

```bash
git clone https://github.com/gzeu/commit-guard.git
cd commit-guard
npm test
node cli.js --help
```

## Usage

Scan a file, directory or stdin (a unified diff or raw text):

```bash
node cli.js src/ --strict
node cli.js - --json < changes.diff
```

Exit code is `1` in `--strict` mode when a `high` severity finding is present, otherwise `0`.

### CLI

```bash
node cli.js <path|-> [--json] [--strict] [--max-lines N]
```

### Library API

```js
import { scanText, formatText, formatJson } from "./src/core.js";

const report = scanText("+ token = github_pat_…");
console.log(formatText(report));
console.log(formatJson(report));
```

## Browser workbench

Open `index.html` locally (or enable GitHub Pages) for the interactive, offline workbench. No data leaves your browser.

## Development

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).

---

## Related local-first tools

- [redact-logs](https://github.com/Gzeu/redact-logs)
- [diff-pulse](https://github.com/Gzeu/diff-pulse)
- [sql-guard](https://github.com/Gzeu/sql-guard)

Built as part of the local-first, zero-dependency toolkit family: deterministic CLI + browser workbench, no accounts or API keys.
