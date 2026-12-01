import json
import re
import shlex
from bisect import bisect_right
from collections import Counter
from itertools import islice
from typing import Iterator, List, NamedTuple, Optional, Tuple
from .jsonc import parse_jsonc
from .source import Source

LIMIT = 8388608
COMMAND_LIMIT = 65536
NODE_VALUE_OPTIONS = ('-r', '--require', '--conditions', '--loader', '--experimental-loader', '--import', '--env-file', '--env-file-if-exists', '--inspect-port', '--title', '--input-type', '--icu-data-dir', '--diagnostic-dir', '--trace-event-categories', '--dns-result-order', '-e', '--eval', '-p', '--print')
KINDS = ['autorun-task', 'autorun-enabled', 'padded-code', 'fake-font', 'script-prefix', 'install-hook', 'unparsed']


class Finding(NamedTuple):
    path: str
    kind: str
    line: int
    detail: str


def esc(text: str, length: int) -> str:
    return text[:length].encode('unicode_escape').decode('ascii') + ('...' if len(text) > length else '')


def command_tokens(text: str) -> Iterator[Tuple[str, bool, str]]:
    """Split command words and unquoted separators in one pass."""
    if len(text) > COMMAND_LIMIT:
        raise ValueError('command exceeds scan limit')
    chars = []  # type: List[str]
    interpreted_chars = []  # type: List[str]
    active = False
    quote = ''
    index = 0
    while index < len(text):
        char = text[index]
        if char == '\\' and quote != "'" and index + 1 < len(text) and text[index + 1] in '\n\r':
            index += 2
            if text[index - 1] == '\r' and index < len(text) and text[index] == '\n':
                index += 1
            continue
        if char == '\\' and quote != "'" and index + 1 < len(text):
            chars.extend((char, text[index + 1]))
            if not quote or text[index + 1] in '$`"\\':
                interpreted_chars.append(text[index + 1])
            else:
                interpreted_chars.extend((char, text[index + 1]))
            active = True
            index += 2
            continue
        if char in "\"'" and (not quote or quote == char):
            quote = '' if quote else char
            active = True
        elif not quote and char == '#' and not active:
            while index < len(text) and text[index] not in '\n\r':
                index += 1
            continue
        elif not quote and (char.isspace() or char in ';&|()'):
            if active:
                yield ''.join(chars), False, ''.join(interpreted_chars)
                chars = []
                interpreted_chars = []
                active = False
            if char in ';&|()\n\r':
                yield char, True, char
        else:
            chars.append(char)
            interpreted_chars.append(char)
            active = True
        index += 1
    if active:
        yield ''.join(chars), False, ''.join(interpreted_chars)


def fonts_run(text: str, process_args: Optional[List[str]] = None) -> List[str]:
    def is_fonts_path(raw: str, interpreted: str) -> bool:
        return any('fonts' in path.replace('\\', '/').lower().split('/')[:-1] for path in (raw, interpreted))

    quoted = []  # type: List[Tuple[int, int]]
    quote, start, index = '', 0, 0
    while index < len(text):
        char = text[index]
        if char == '\\' and quote != "'" and index + 1 < len(text):
            index += 2
            continue
        if char in "\"'" and (not quote or quote == char):
            if quote:
                if any(ch.isspace() for ch in text[start:index]):
                    quoted.append((start, index + 1))
                quote = ''
            else:
                quote, start = char, index
        index += 1
    quote_starts = [start for start, _ in quoted]
    words = list(re.finditer(r'\S+', text))
    hits = []  # type: List[str]
    candidate = None
    for match in reversed(words if process_args is None else []):
        word = match.group().strip("\"'")
        if word == 'node' and candidate is not None:
            candidate_word, candidate_position, candidate_end, candidate_raw = candidate
            quote_index = bisect_right(quote_starts, candidate_end - 1) - 1
            fragment = quote_index >= 0 and candidate_position < quoted[quote_index][1]
            slashes = len(candidate_raw) - len(candidate_raw.rstrip('\\'))
            fragment = fragment or (slashes % 2 == 1 and candidate_end < len(text) and text[candidate_end] in ' \t')
            if not fragment and 'fonts' in candidate_word.replace('\\', '/').lower().split('/')[:-1]:
                hits.append(candidate_word)
        if not word.startswith('-'):
            candidate = (word, match.start(), match.end(), match.group())
    hits.reverse()
    normalized = {}  # type: dict
    for index, hit in enumerate(hits):
        if hit not in normalized:
            normalized[hit] = next(command_tokens(hit), (hit, False, hit))[0]
        hits[index] = normalized[hit]
    attached = []  # type: List[str]
    at_start, options, takes_value, script_next = True, False, '', False
    evaluated = False
    uncertain_option = False
    tokens = command_tokens(text) if process_args is None else ((word, False, word) for word in [text] + process_args)
    for word, separator, interpreted in tokens:
        if separator:
            at_start, options, takes_value, script_next = True, False, '', False
            evaluated = False
            uncertain_option = False
        elif at_start:
            if interpreted == 'env' or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', interpreted):
                continue
            executables = (word.replace('\\', '/').rsplit('/', 1)[-1].lower(), interpreted.replace('\\', '/').rsplit('/', 1)[-1].lower())
            options, at_start = any(name in ('node', 'node.exe') for name in executables), False
        elif not options:
            continue
        elif script_next:
            if not evaluated and is_fonts_path(word, interpreted):
                attached.append(word)
            options = script_next = False
        elif takes_value:
            if takes_value in ('-r', '--require', '--import', '--loader', '--experimental-loader') and is_fonts_path(word, interpreted):
                attached.append(word)
            if takes_value in ('-e', '--eval', '-p', '--print'):
                evaluated = True
            takes_value = ''
        elif interpreted == '--':
            script_next = True
        elif interpreted in ('--version', '-v', '--help', '-h'):
            options = False
        elif interpreted in NODE_VALUE_OPTIONS:
            takes_value = interpreted
        elif interpreted.startswith(('--eval=', '--print=')):
            evaluated = True
        elif interpreted.startswith(('--require=', '--import=', '--loader=', '--experimental-loader=')):
            preload = word.split('=', 1)[1]
            variants = (preload, interpreted.split('=', 1)[1])
            if preload and any('fonts' in candidate_path.replace('\\', '/').lower().split('/')[:-1] for candidate_path in variants):
                attached.append(preload)
        elif '=' in interpreted and interpreted.split('=', 1)[0] in NODE_VALUE_OPTIONS:
            pass
        elif interpreted.startswith('-') and '=' in interpreted:
            pass
        elif not interpreted.startswith('-'):
            if not evaluated and is_fonts_path(word, interpreted):
                attached.append(word)
            if not uncertain_option:
                options = False
        elif interpreted in ('--trace-warnings', '--no-warnings', '--trace-deprecation', '--no-deprecation', '--expose-gc'):
            pass
        else:
            # Unknown options may take a value; later paths remain possible operands.
            uncertain_option = True
    existing = Counter(hits)
    for hit in attached:
        if existing[hit]:
            existing[hit] -= 1
        else:
            hits.append(hit)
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
                                        process_command = command
                                        process_args = [arg for arg in args if isinstance(arg, str)] if task.get('type') == 'process' and isinstance(args, list) else None
                                        shell_command = command
                                        if isinstance(args, list):
                                            string_args = [arg for arg in args if isinstance(arg, str)]
                                            command = ' '.join([command] + [arg if arg else '""' for arg in string_args])
                                            # VS Code quotes shell arguments with whitespace, but passes
                                            # whitespace-free shell operators through to the shell.
                                            shell_command = ' '.join([shell_command] + [shlex.quote(arg) if not arg or any(c.isspace() for c in arg) else arg for arg in string_args])
                                        command = command.strip()
                                        findings.append(Finding(path, 'autorun-task', 0, 'task "{}" runs when the folder opens: {}'.format(label, esc(command, 80))))
                                        if len(command) > COMMAND_LIMIT:
                                            findings.append(Finding(path, 'unparsed', 0, 'task command exceeds 65536 characters; not scanned'))
                                            continue
                                        if process_args is not None:
                                            scripts = fonts_run(process_command, process_args)
                                            # Resolve common wrappers before identifying the executable.
                                            words = [process_command] + process_args
                                            names = ('sh', 'bash', 'dash', 'zsh', 'ksh', 'ash')
                                            def executable_name(word: str) -> str:
                                                return re.sub(r'\.exe$', '', word.replace('\\', '/').rsplit('/', 1)[-1].lower())
                                            index = 0
                                            split_count = 0
                                            while index < len(words) and executable_name(words[index]) in ('env', 'sudo', 'busybox', 'command'):
                                                wrapper = executable_name(words[index])
                                                index += 1
                                                while index < len(words):
                                                    option = words[index]
                                                    short_split = re.fullmatch(r'-[i0v]*S(.*)', option) if wrapper == 'env' else None
                                                    if wrapper == 'env' and (short_split is not None or option == '--split-string' or option.startswith('--split-string=')):
                                                        split_count += 1
                                                        separate = option == '--split-string' or (short_split is not None and not short_split.group(1))
                                                        split_text = words[index + 1] if separate and index + 1 < len(words) else short_split.group(1) if short_split is not None else option.partition('=')[2]
                                                        if split_count > 16 or (separate and index + 1 == len(words)) or any(c in split_text for c in '\\$#'):
                                                            findings.append(Finding(path, 'unparsed', 0, 'env split string requires manual review'))
                                                            index = len(words)
                                                            break
                                                        try:
                                                            parts = shlex.split(split_text)
                                                        except ValueError:
                                                            findings.append(Finding(path, 'unparsed', 0, 'env split string requires manual review'))
                                                            index = len(words)
                                                            break
                                                        words[index:index + (2 if separate else 1)] = parts
                                                        continue
                                                    if option == '--':
                                                        index += 1
                                                        break
                                                    if wrapper == 'env' and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', option):
                                                        index += 1
                                                        continue
                                                    if not option.startswith('-'):
                                                        break
                                                    index += 1
                                                    if option in ('-u', '--unset', '--user', '-C', '--chdir', '-g', '--group', '-h', '--host', '-p', '--prompt', '-r', '--role', '-t', '--type'):
                                                        index += 1
                                            if split_count and index < len(words):
                                                scripts.extend(fonts_run(words[index], words[index + 1:]))
                                            if index < len(words) and executable_name(words[index]) in names:
                                                index += 1
                                                while index < len(words):
                                                    option = words[index]
                                                    if option == '--' or not option.startswith(('-', '+')):
                                                        break
                                                    if re.fullmatch(r'-[a-zA-Z]*c[a-zA-Z]*', option):
                                                        if index + 1 < len(words):
                                                            scripts.extend(fonts_run(words[index + 1]))
                                                        break
                                                    index += 1
                                                    if option in ('-o', '+o', '-O', '+O', '--rcfile', '--init-file'):
                                                        index += 1
                                        else:
                                            # Preserve the old conservative scan for embedded shell scripts.
                                            scripts = fonts_run(command)
                                            if len(shell_command) > COMMAND_LIMIT:
                                                findings.append(Finding(path, 'unparsed', 0, 'quoted task command exceeds 65536 characters; argument boundaries not scanned'))
                                            else:
                                                counts = Counter(scripts)
                                                for script in fonts_run(shell_command):
                                                    if counts[script]:
                                                        counts[script] -= 1
                                                    else:
                                                        scripts.append(script)
                                        for script in scripts:
                                            detail = ('mentions node and a possible fonts path (backslashes may be Windows separators): ' if '\\' in script else 'mentions node and a possible fonts path: ')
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
                                        if len(cmd) > COMMAND_LIMIT:
                                            findings.append(Finding(path, 'unparsed', 0, 'script "{}" exceeds 65536 characters; not scanned'.format(n)))
                                            continue
                                        prefix = [(interpreted, separator) for _, separator, interpreted in islice(command_tokens(cmd.strip()), 4)]
                                        if (len(prefix) == 4 and prefix[0] == ('node', False)
                                                and not prefix[1][1] and prefix[1][0] and not prefix[1][0].startswith('-')
                                                and prefix[2:] == [('&', True), ('&', True)]):
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" starts with node and a possible local path before &&'.format(n)))
                                        dot_paths = [word for word in re.split(r'[\s"\x27,;&|()]+', cmd) if word and re.match(r'\A\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)\Z', word.replace('\\', '/').split('/')[-1])]
                                        if dot_paths:
                                            detail = 'mentions a dot-named path' if any('\\' not in word for word in dot_paths) else 'mentions a possible dot-named path (backslashes may be Windows separators)'
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" {}'.format(n, detail)))
                                        for script in fonts_run(cmd):
                                            detail = 'mentions node and a possible fonts path (backslashes may be Windows separators)' if '\\' in script else 'mentions node and a possible fonts path'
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
        if name.endswith(('.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts')) or (len(parts) == 1 and '.' not in name):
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
