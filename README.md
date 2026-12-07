# open-run-scan

Find the VS Code auto-run tasks, npm install hooks, and fake font files that can run code the moment you open or install a repository.

[![Checks](https://github.com/bde-labs/open-run-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/open-run-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/open-run-scan open-run-scan DIR

# Or install the command
pipx install git+https://github.com/bde-labs/open-run-scan

# Or run from a clone
git clone https://github.com/bde-labs/open-run-scan.git && cd open-run-scan
python3 -B -m open_run_scan samples/clean-repo
bash check    # unit tests plus the sample runs
```

A clean sample (exit 0):

```console
$ python3 -B -m open_run_scan samples/clean-repo
no open-run signals
```

A sample with findings (exit 1):

```console
$ python3 -B -m open_run_scan samples/bad-repo
.vscode/settings.json: autorun-enabled: task.allowAutomaticTasks lets tasks run when the folder opens
.vscode/tasks.json: autorun-task: task "sample-font-setup" runs when the folder opens: node public/fonts/fa-brand-400.orc
...
package.json: install-hook: script "postinstall" runs on install
postcss.config.mjs:2: padded-code: run of 220 spaces or tabs starts at column 13
public/fonts/fake.woff2: fake-font: first bytes are not a font header
summary: 10 findings in 7 files
```

## Details

An offline, rule-based pre-open check and decision support for a repository folder. The samples are synthetic only. Some real projects intentionally use `folderOpen` tasks or a `prepare` hook. VS Code's Restricted Mode is the first line of defence: see [Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) and [Tasks](https://code.visualstudio.com/docs/debugtest/tasks).

From this folder, run `python3 -B -m open_run_scan DIR`. The scanner checks VS Code workspace files as well as folder tasks and settings. It reads files without running, installing or decoding their contents. Symlinks are not followed; `.git` and `node_modules` are skipped. The font check verifies bounded headers and some directory fields. It does not validate WOFF2 directories or table contents. A clean result does not prove that a font or repository is safe. No false-positive rate was measured. Whether VS Code accepts `true` as well as `"on"` for `task.allowAutomaticTasks` was not checked; this tool flags both.

Exit code 0 means no signals, 1 means findings, and 2 means an error.

Backslashes in commands can be Windows path separators or shell escapes. The scanner reports Windows-dependent path matches as possible signals for review.
Unknown Node options can take values. Later fonts paths are reported as possible signals because their role may be unclear.
Commands over 65,536 characters are reported as unparsed rather than fully scanned.

## Contributing

Bug reports and false-positive or false-negative cases are welcome. Open an issue at https://github.com/bde-labs/open-run-scan/issues. For questions and ideas, use https://github.com/bde-labs/open-run-scan/discussions. Please use synthetic samples only.
