import json
import re
from typing import List, NamedTuple
from .jsonc import parse_jsonc
from .source import Source

LIMIT = 8388608
KINDS = ['autorun-task', 'autorun-enabled', 'padded-code', 'fake-font', 'script-prefix', 'install-hook', 'unparsed']


class Finding(NamedTuple):
    path: str
    kind: str
    line: int
    detail: str


def esc(text: str, length: int) -> str:
    return text[:length].encode('unicode_escape').decode('ascii') + ('...' if len(text) > length else '')


def fonts_run(text: str) -> List[str]:
    words = [word.strip("\"'") for word in text.split()]
    hits = []  # type: List[str]
    candidate = None
    for word in reversed(words):
        if word == 'node' and candidate is not None:
            if 'fonts' in candidate.split('/')[:-1]:
                hits.append(candidate)
        if not word.startswith('-'):
            candidate = word
    hits.reverse()
    return hits


def scan_files(source: Source, files: List[str]) -> List[Finding]:
    findings = []  # type: List[Finding]
    for path in files:
        parts = path.split('/')
        name = parts[-1].lower()
        is_task = name == 'tasks.json' and len(parts) > 1 and parts[-2] == '.vscode'
        is_settings = name == 'settings.json' and len(parts) > 1 and parts[-2] == '.vscode'
        is_package = name == 'package.json'
        if is_task or is_settings or is_package:
            try:
                data = source.read(path, LIMIT + 1)
                if len(data) > LIMIT:
                    findings.append(Finding(path, 'unparsed', 0, 'file is larger than 8388608 bytes; not scanned'))
                else:
                    try:
                        text = data.decode('utf-8-sig')
                    except UnicodeDecodeError:
                        findings.append(Finding(path, 'unparsed', 0, 'file is not valid UTF-8'))
                    else:
                        try:
                            obj = json.loads(text) if is_package else parse_jsonc(text)
                        except RecursionError:
                            findings.append(Finding(path, 'unparsed', 0, 'JSON nesting is too deep; not scanned'))
                        except ValueError:
                            findings.append(Finding(path, 'unparsed', 0, 'file is not valid JSON'))
                        else:
                            if isinstance(obj, dict):
                                if is_task and isinstance(obj.get('tasks'), list):
                                    for task in obj['tasks']:
                                        if not isinstance(task, dict) or not isinstance(task.get('runOptions'), dict) or task['runOptions'].get('runOn') != 'folderOpen':
                                            continue
                                        label = esc(task['label'], 40) if isinstance(task.get('label'), str) else '(no label)'
                                        command = task.get('command') if isinstance(task.get('command'), str) else ''
                                        args = task.get('args')
                                        if isinstance(args, list):
                                            command = ' '.join([command] + [arg for arg in args if isinstance(arg, str)])
                                        command = command.strip()
                                        findings.append(Finding(path, 'autorun-task', 0, 'task "{}" runs when the folder opens: {}'.format(label, esc(command, 80))))
                                        for script in fonts_run(command):
                                            findings.append(Finding(path, 'fake-font', 0, 'runs a file from a fonts folder with node: ' + esc(script, 80)))
                                if is_settings and (obj.get('task.allowAutomaticTasks') == 'on' or obj.get('task.allowAutomaticTasks') is True):
                                    findings.append(Finding(path, 'autorun-enabled', 0, 'task.allowAutomaticTasks lets tasks run when the folder opens'))
                                if is_package and isinstance(obj.get('scripts'), dict):
                                    for key, cmd in obj['scripts'].items():
                                        if not isinstance(cmd, str):
                                            continue
                                        n = esc(key, 40)
                                        if key in ('preinstall', 'install', 'postinstall', 'prepare'):
                                            findings.append(Finding(path, 'install-hook', 0, 'script "{}" runs on install'.format(n)))
                                        if re.match(r'\Anode[ \t]+([^ \t&|;<>"\x27-][^ \t&|;<>"\x27]*)[ \t]*&&', cmd.strip()):
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" starts with a local node file and &&'.format(n)))
                                        if any(re.match(r'\A\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)\Z', word.split('/')[-1]) for word in re.split(r'[\s"\x27,;&|()]+', cmd) if word):
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" runs a dot-named local file'.format(n)))
                                        for script in fonts_run(cmd):
                                            findings.append(Finding(path, 'fake-font', 0, 'script "{}" runs a file from a fonts folder with node: {}'.format(n, esc(script, 80))))
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
        if name.endswith(('.woff2', '.woff', '.ttf', '.otf')):
            try:
                if source.read(path, 4) not in (b'wOF2', b'wOFF', b'\x00\x01\x00\x00', b'OTTO', b'true'):
                    findings.append(Finding(path, 'fake-font', 0, 'first bytes are not a font header'))
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
        if name.endswith(('.js', '.mjs', '.cjs', '.ts')) or (len(parts) == 1 and '.' not in name):
            try:
                data = source.read(path, LIMIT + 1)
                if len(data) > LIMIT:
                    findings.append(Finding(path, 'unparsed', 0, 'file is larger than 8388608 bytes; not scanned'))
                else:
                    for number, line in enumerate(data.decode('utf-8', errors='replace').split('\n'), 1):
                        for match in re.finditer(r'[ \t]+', line):
                            if match.end() - match.start() >= 200 and match.end() < len(line) and line[match.end()] not in '\r\x0b\x0c':
                                findings.append(Finding(path, 'padded-code', number, 'run of {} spaces or tabs starts at column {}'.format(match.end() - match.start(), match.start() + 1)))
                                break
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
    return sorted(findings, key=lambda item: (item.path, KINDS.index(item.kind), item.line, item.detail))


def scan(source: Source) -> List[Finding]:
    return scan_files(source, source.list_files())
