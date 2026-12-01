# open-run-scan

An offline, rule-based pre-open check and decision support for a repository folder. The samples are synthetic only. Some real projects intentionally use `folderOpen` tasks or a `prepare` hook. VS Code's Restricted Mode is the first line of defence: see [Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) and [Tasks](https://code.visualstudio.com/docs/debugtest/tasks).

From this folder, run `python3 -B -m open_run_scan DIR`. The scanner checks VS Code workspace files as well as folder tasks and settings. It reads files without running, installing or decoding their contents. Symlinks are not followed; `.git` and `node_modules` are skipped. The font check verifies bounded headers and some directory fields. It does not validate WOFF2 directories or table contents. A clean result does not prove that a font or repository is safe. No false-positive rate was measured. Whether VS Code accepts `true` as well as `"on"` for `task.allowAutomaticTasks` was not checked; this tool flags both.

Exit code 0 means no signals, 1 means findings, and 2 means an error.

Backslashes in commands can be Windows path separators or shell escapes. The scanner reports Windows-dependent path matches as possible signals for review.
Unknown Node options can take values. Later fonts paths are reported as possible signals because their role may be unclear.
Commands over 65,536 characters are reported as unparsed rather than fully scanned.
