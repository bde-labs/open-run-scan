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
            if 'fonts' in candidate.replace('\\', '/').lower().split('/')[:-1]:
                hits.append(candidate)
        if not word.startswith('-'):
            candidate = word
    hits.reverse()
    return hits


def plausible_sfnt(data: bytes, file_size: int) -> bool:
    """Check a bounded sfnt offset table and its full directory, not the font."""
    if len(data) < 12:
        return False
    count = int.from_bytes(data[4:6], 'big')
    if not 1 <= count <= 4095 or len(data) < 12 + 16 * count:
        return False
    power = 1 << (count.bit_length() - 1)
    if not (int.from_bytes(data[6:8], 'big') == power * 16 and
            int.from_bytes(data[8:10], 'big') == power.bit_length() - 1 and
            int.from_bytes(data[10:12], 'big') == count * 16 - power * 16):
        return False
    end = 12 + 16 * count
    for pos in range(12, end, 16):
        tag = data[pos:pos + 4]
        offset = int.from_bytes(data[pos + 8:pos + 12], 'big')
        length = int.from_bytes(data[pos + 12:pos + 16], 'big')
        if not all(32 <= ch <= 126 for ch in tag) or offset > file_size or (length and (offset < end or offset + length > file_size)):
            return False
    return True


def plausible_woff(data: bytes, file_size: int) -> bool:
    """Check fixed WOFF headers and bounded directory prefixes only."""
    size = 48 if data[:4] == b'wOF2' else 44
    if len(data) < size:
        return False
    declared = int.from_bytes(data[8:12], 'big')
    count = int.from_bytes(data[12:14], 'big')
    if not 1 <= count <= 4095:
        return False
    minimum = size + count * (2 if size == 48 else 20)
    if declared < minimum:
        return False
    if declared != file_size or len(data) < minimum:
        return False
    if size == 44:
        for pos in range(size, minimum, 20):
            tag = data[pos:pos + 4]
            offset = int.from_bytes(data[pos + 4:pos + 8], 'big')
            compressed = int.from_bytes(data[pos + 8:pos + 12], 'big')
            original = int.from_bytes(data[pos + 12:pos + 16], 'big')
            if (not all(32 <= ch <= 126 for ch in tag) or offset % 4 or
                    offset < minimum or compressed > original or offset + compressed > file_size):
                return False
    return True


def scan_files(source: Source, files: List[str]) -> List[Finding]:
    findings = []  # type: List[Finding]
    for path in files:
        parts = path.split('/')
        name = parts[-1].lower()
        is_task = name == 'tasks.json' and len(parts) > 1 and parts[-2].lower() == '.vscode'
        is_settings = name == 'settings.json' and len(parts) > 1 and parts[-2].lower() == '.vscode'
        is_package = name == 'package.json'
        is_workspace = name.endswith('.code-workspace')
        if is_task or is_settings or is_package or is_workspace:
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
                                task_config = obj.get('tasks') if is_workspace else obj
                                settings = obj.get('settings') if is_workspace else obj
                                if (is_task or is_workspace) and isinstance(task_config, dict) and isinstance(task_config.get('tasks'), list):
                                    for task in task_config['tasks']:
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
                                            detail = ('mentions node and a possible fonts path (backslashes may be Windows separators): ' if '\\' in script else 'mentions node and a fonts path: ')
                                            findings.append(Finding(path, 'fake-font', 0, detail + esc(script, 80)))
                                if (is_settings or is_workspace) and isinstance(settings, dict) and (settings.get('task.allowAutomaticTasks') == 'on' or settings.get('task.allowAutomaticTasks') is True):
                                    findings.append(Finding(path, 'autorun-enabled', 0, 'task.allowAutomaticTasks lets tasks run when the folder opens'))
                                if is_package and isinstance(obj.get('scripts'), dict):
                                    for key, cmd in obj['scripts'].items():
                                        if not isinstance(cmd, str):
                                            continue
                                        n = esc(key, 40)
                                        if key in ('preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare'):
                                            findings.append(Finding(path, 'install-hook', 0, 'script "{}" runs on install'.format(n)))
                                        if key == 'dependencies':
                                            findings.append(Finding(path, 'install-hook', 0, 'script "{}" can run when npm changes node_modules'.format(n)))
                                        if re.match(r'\Anode[ \t]+([^ \t&|;<>"\x27-][^ \t&|;<>"\x27]*)[ \t]*&&', cmd.strip()):
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" starts with a local node file and &&'.format(n)))
                                        dot_paths = [word for word in re.split(r'[\s"\x27,;&|()]+', cmd) if word and re.match(r'\A\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)\Z', word.replace('\\', '/').split('/')[-1])]
                                        if dot_paths:
                                            detail = 'mentions a dot-named path' if any('\\' not in word for word in dot_paths) else 'mentions a possible dot-named path (backslashes may be Windows separators)'
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" {}'.format(n, detail)))
                                        for script in fonts_run(cmd):
                                            detail = 'mentions node and a possible fonts path (backslashes may be Windows separators)' if '\\' in script else 'mentions node and a fonts path'
                                            findings.append(Finding(path, 'fake-font', 0, 'script "{}" {}: {}'.format(n, detail, esc(script, 80))))
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
        if name.endswith(('.woff2', '.woff', '.ttf', '.otf')):
            try:
                data, file_size = source.read_with_size(path, 81944)
                if data[:4] not in (b'wOF2', b'wOFF', b'\x00\x01\x00\x00', b'OTTO', b'true', b'typ1'):
                    findings.append(Finding(path, 'fake-font', 0, 'first bytes are not a font header'))
                elif data[:4] in (b'\x00\x01\x00\x00', b'OTTO', b'true', b'typ1') and not plausible_sfnt(data, file_size):
                    findings.append(Finding(path, 'fake-font', 0, 'sfnt header or table directory is incomplete or invalid'))
                elif data[:4] in (b'wOF2', b'wOFF') and not plausible_woff(data, file_size):
                    findings.append(Finding(path, 'fake-font', 0, 'WOFF header or table directory is incomplete or invalid'))
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
        if name.endswith(('.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx')) or (len(parts) == 1 and '.' not in name):
            try:
                data = source.read(path, LIMIT + 1)
                if len(data) > LIMIT:
                    findings.append(Finding(path, 'unparsed', 0, 'file is larger than 8388608 bytes; not scanned'))
                else:
                    for number, line in enumerate(re.split(r'\r\n|[\n\r\u2028\u2029]', data.decode('utf-8', errors='replace')), 1):
                        for match in re.finditer(r'[ \t]+', line):
                            if match.end() - match.start() >= 200:
                                after = match.end()
                                while after < len(line) and line[after] in ' \t\x0b\x0c':
                                    after += 1
                                if after < len(line) and line[after] not in '\r\u2028\u2029':
                                    findings.append(Finding(path, 'padded-code', number, 'run of {} spaces or tabs starts at column {}'.format(match.end() - match.start(), match.start() + 1)))
                                break
            except OSError:
                findings.append(Finding(path, 'unparsed', 0, 'file could not be read'))
    return sorted(findings, key=lambda item: (item.path, KINDS.index(item.kind), item.line, item.detail))


def scan(source: Source) -> List[Finding]:
    return scan_files(source, source.list_files())
