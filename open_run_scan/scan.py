import json
import re
import shlex
from collections import Counter, deque
from itertools import islice
from typing import Iterator, List, NamedTuple, Optional, Tuple
from .jsonc import parse_jsonc
from .source import Source

LIMIT = 8388608
COMMAND_LIMIT = 65536
NODE_VALUE_OPTIONS = ('-r', '--require', '--conditions', '--loader', '--experimental-loader', '--import', '--env-file', '--env-file-if-exists', '--inspect-port', '--title', '--input-type', '--icu-data-dir', '--diagnostic-dir', '--trace-event-categories', '--dns-result-order', '-e', '--eval', '-p', '--print')
UNPARSED_SHELL = '(shell command requires manual review)'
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
        elif char == '&' and not quote and chars and chars[-1] in '<>' and index + 1 < len(text) and (text[index + 1].isdigit() or text[index + 1] == '-'):
            chars.extend((char, text[index + 1]))
            interpreted_chars.extend((char, text[index + 1]))
            active = True
            index += 2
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


def shell_has_substitution(text: str) -> bool:
    quote = ''
    active = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == '\\' and quote != "'" and index + 1 < len(text):
            active = True
            index += 2
            continue
        if not quote and char == '#' and not active:
            while index < len(text) and text[index] not in '\n\r':
                index += 1
            continue
        if char in "\"'" and (not quote or quote == char):
            quote = '' if quote else char
            active = True
        elif quote != "'" and (char == '`' or text.startswith('$(', index)):
            return True
        elif not quote and (char.isspace() or char in ';&|()'):
            active = False
        else:
            active = True
        index += 1
    return False


def node_early_exit(tokens: deque) -> bool:
    """Prove Node exits before loading preloads using known command options."""
    takes_value = False
    for _, separator, interpreted in tokens:
        if separator:
            break
        if takes_value:
            takes_value = False
            continue
        if interpreted in ('--version', '-v'):
            return True
        if interpreted in NODE_VALUE_OPTIONS:
            takes_value = True
        elif interpreted == '--' or not interpreted.startswith('-'):
            break
        elif '=' in interpreted and interpreted.split('=', 1)[0] in NODE_VALUE_OPTIONS:
            continue
        elif interpreted not in ('--trace-warnings', '--no-warnings', '--trace-deprecation', '--no-deprecation', '--expose-gc'):
            break
    return False


def is_node_executable(raw: str, interpreted: str) -> bool:
    return any(
        candidate.replace('\\', '/').rsplit('/', 1)[-1].lower() in ('node', 'node.exe')
        for candidate in (raw, interpreted)
    )


def fonts_run(text: str, process_args: Optional[List[str]] = None, _depth: int = 0, _automatic_export: bool = False) -> List[str]:
    def is_fonts_path(raw: str, interpreted: str) -> bool:
        return any('fonts' in path.replace('\\', '/').lower().split('/')[:-1] for path in (raw, interpreted))

    # Shell substitutions can execute a nested command anywhere in a word.
    # Keep them for manual review unless a separate parser proves their scope.
    attached = []  # type: List[str]
    if process_args is None and shell_has_substitution(text):
        attached.append(UNPARSED_SHELL)
    at_start, options, takes_value, script_next = True, False, '', False
    wrapper, wrapper_value, wrapper_split = '', False, False
    wrapper_unset = False
    node_options_value = None  # type: Optional[str]
    node_options_variant = False
    automatic_export = _automatic_export
    redirect_value = False
    if _depth > 16:
        return [UNPARSED_SHELL]
    shell_mode, shell_script, shell_value = False, False, ''
    shell_auto_export = False
    evaluated = False
    uncertain_option = False
    tokens = deque(command_tokens(text) if process_args is None else ((word, False, word) for word in [text] + process_args))
    split_count = 0
    while tokens:
        word, separator, interpreted = tokens.popleft()
        if separator:
            if at_start and node_options_value is not None:
                # A shell variable may already have the exported attribute.
                attached.append(UNPARSED_SHELL)
            at_start, options, takes_value, script_next = True, False, '', False
            evaluated = False
            uncertain_option = False
            wrapper, wrapper_value, wrapper_split = '', False, False
            wrapper_unset = False
            node_options_value = None
            node_options_variant = False
            redirect_value = False
            shell_mode, shell_script, shell_value = False, False, ''
            shell_auto_export = False
        elif process_args is None and not shell_script and redirect_value:
            redirect_value = False
            continue
        elif process_args is None and not shell_script and re.fullmatch(r'[0-9]*[<>]+', interpreted):
            redirect_value = True
            continue
        elif process_args is None and not shell_script and re.match(r'^[0-9]*[<>]+.', interpreted):
            continue
        elif at_start:
            if wrapper_split:
                wrapper_split = False
                split_count += 1
                if split_count > 16 or any(char in interpreted for char in '\\$#'):
                    attached.append(UNPARSED_SHELL)
                    at_start = False
                    continue
                try:
                    split_words = shlex.split(interpreted)
                except ValueError:
                    attached.append(UNPARSED_SHELL)
                    at_start = False
                    continue
                tokens.extendleft(reversed([(item, False, item) for item in split_words]))
                continue
            if wrapper_value:
                if wrapper_unset and interpreted == 'NODE_OPTIONS':
                    node_options_value = None
                wrapper_value = False
                wrapper_unset = False
                continue
            executable = interpreted.replace('\\', '/').rsplit('/', 1)[-1].lower()
            if interpreted in ('if', 'then', 'elif', 'else', 'while', 'until', 'do', '!', '{', '}'):
                continue
            wrapper_name = executable[:-4] if executable.endswith('.exe') else executable
            if wrapper_name in ('env', 'sudo', 'command', 'exec', 'time', 'busybox', 'nohup', 'nice', 'setsid', 'stdbuf'):
                wrapper = wrapper_name
                continue
            if wrapper and interpreted.startswith('-'):
                if wrapper == 'env' and (interpreted in ('-', '--ignore-environment') or re.match(r'^-[i0v]*i[i0v]*(?:S|$)', interpreted) or interpreted in ('--unset=NODE_OPTIONS', '-uNODE_OPTIONS')):
                    node_options_value = None
                wrapper_unset = wrapper == 'env' and interpreted in ('-u', '--unset')
                short_split = re.fullmatch(r'-[i0v]*S(.*)', interpreted) if wrapper == 'env' else None
                if wrapper == 'env' and (short_split is not None or interpreted == '--split-string' or interpreted.startswith('--split-string=')):
                    if process_args is not None:
                        at_start = False
                        continue
                    wrapper_split = True
                    value = short_split.group(1) if short_split is not None else interpreted.partition('=')[2]
                    if value:
                        tokens.appendleft((value, False, value))
                    continue
                wrapper_value = ((wrapper == 'env' and interpreted in ('-u', '--unset', '-C', '--chdir')) or (wrapper == 'sudo' and interpreted in ('-u', '--user', '-g', '--group', '-C', '-D', '--chdir', '-h', '--host', '-p', '--prompt', '-r', '--role', '-t', '--type')) or (wrapper == 'nice' and interpreted in ('-n', '--adjustment')) or (wrapper == 'stdbuf' and interpreted in ('-o', '--output', '-e', '--error', '-i', '--input')))
                continue
            if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', interpreted):
                option_name, _, option_value = interpreted.partition('=')
                if option_name.upper() == 'NODE_OPTIONS':
                    next_variant = option_name != 'NODE_OPTIONS'
                    if node_options_value is not None and node_options_variant != next_variant:
                        attached.append(UNPARSED_SHELL)
                    node_options_value = option_value
                    node_options_variant = next_variant
                    if automatic_export:
                        attached.append(UNPARSED_SHELL)
                continue
            executables = (word.replace('\\', '/').rsplit('/', 1)[-1].lower(), interpreted.replace('\\', '/').rsplit('/', 1)[-1].lower())
            options, at_start = is_node_executable(word, interpreted), False
            shell_mode = process_args is None and any(name in ('sh', 'bash', 'dash', 'zsh', 'ksh', 'ash') for name in executables)
            if process_args is None and executable in ('export', 'declare', 'typeset', 'readonly', 'set'):
                command_args = []
                for item in islice(tokens, 257):
                    if item[1]:
                        break
                    command_args.append(item[2])
                if executable in ('export', 'declare', 'typeset', 'readonly') and (len(command_args) > 256 or any(arg == 'NODE_OPTIONS' or arg.startswith('NODE_OPTIONS=') for arg in command_args)):
                    attached.append(UNPARSED_SHELL)
                if executable == 'set' and any(arg.split('=', 1)[0].upper() == 'NODE_OPTIONS' for arg in command_args):
                    attached.append(UNPARSED_SHELL)
                if executable == 'set' and any(re.fullmatch(r'-[A-Za-z]*a[A-Za-z]*', arg) for arg in command_args):
                    automatic_export = True
                if executable == 'set' and any(command_args[index:index + 2] == ['-o', 'allexport'] for index in range(len(command_args))):
                    automatic_export = True
            if node_options_value and options and not node_early_exit(tokens):
                if node_options_variant:
                    attached.append(UNPARSED_SHELL)
                elif _depth >= 16 or any(c in node_options_value for c in '\\$`'):
                    attached.append(UNPARSED_SHELL)
                else:
                    try:
                        node_options = shlex.split(node_options_value)
                    except ValueError:
                        attached.append(UNPARSED_SHELL)
                    else:
                        attached.extend(fonts_run('node', node_options, _depth + 1))
            elif node_options_value and not options and executable not in ('echo', 'printf'):
                # The executable may launch Node and inherit its environment.
                attached.append(UNPARSED_SHELL)
            if process_args is None and not options and not shell_mode and executable not in ('echo', 'printf'):
                # An unrecognized executable can itself launch Node. Keep the
                # result uncertain when Node appears later in the command.
                lookahead = []
                for item in islice(tokens, 257):
                    if item[1]:
                        break
                    lookahead.append(item)
                if executable == 'eval' or len(lookahead) > 256 or any(re.search(r'(?:^|[/\\\s])node(?:\.exe)?(?:$|\s)', item[2], re.I) for item in lookahead if not item[1]):
                    attached.append(UNPARSED_SHELL)
        elif shell_mode:
            if shell_script:
                if _depth >= 16:
                    attached.append(UNPARSED_SHELL)
                else:
                    attached.extend(fonts_run(interpreted, _depth=_depth + 1, _automatic_export=shell_auto_export))
                shell_mode = False
            elif shell_value:
                if shell_value == '-o' and interpreted == 'allexport':
                    shell_auto_export = True
                shell_value = ''
            elif re.fullmatch(r'-[A-Za-z]*c[A-Za-z]*', interpreted):
                shell_auto_export = shell_auto_export or 'a' in interpreted[1:]
                shell_script = True
            elif interpreted in ('-o', '+o', '-O', '+O', '--rcfile', '--init-file'):
                shell_value = interpreted
            elif re.fullmatch(r'-[A-Za-z]*a[A-Za-z]*', interpreted):
                shell_auto_export = True
            elif not interpreted.startswith(('-', '+')) or interpreted == '--':
                shell_mode = False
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
    return attached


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


def task_variants(config):
    """Inspect base and OS-specific tasks without assuming the host OS."""
    fields = ('runOptions', 'command', 'args', 'type', 'label')
    def overlay(base, layer, allowed=fields):
        result = dict(base)
        for key in allowed:
            if key in layer:
                if key == 'runOptions' and isinstance(result.get(key), dict) and isinstance(layer[key], dict):
                    result[key] = {**result[key], **layer[key]}
                else:
                    result[key] = layer[key]
        return result

    platforms = ('windows', 'linux', 'osx')
    replacement_names = {}
    if config.get('version') == '2.0.0':
        for name in platforms:
            platform = config.get(name)
            tasks = platform.get('tasks') if isinstance(platform, dict) else None
            if not isinstance(tasks, list):
                continue
            replacement_names[name] = {
                item['label'] for item in tasks
                if isinstance(item, dict) and set(item) <= {'label', 'type', 'command'}
                and isinstance(item.get('label'), str) and item['label']
                and item.get('type') in ('shell', 'process')
                and isinstance(item.get('command'), str) and item['command']
            }
    scopes = [(None, config)] + [(name, config[name]) for name in platforms
                                if isinstance(config.get(name), dict)]
    for only_platform, scope in scopes:
        tasks = scope.get('tasks')
        if not isinstance(tasks, list):
            continue
        for task in tasks:
            if not isinstance(task, dict):
                continue
            variants = []
            for name in ([only_platform] if only_platform else platforms):
                merged = overlay({}, config)
                platform = config.get(name) if name else None
                # VS Code merges platform task arrays by task name. Only skip
                # a base task when a simple, valid replacement is proven.
                if only_platform is None and isinstance(task.get('label'), str):
                    if task['label'] in replacement_names.get(name, set()):
                        continue
                if isinstance(platform, dict):
                    merged = overlay(merged, platform, ('command', 'args', 'runOptions'))
                global_command = merged.get('command')
                global_args = merged.get('args')
                merged = overlay(merged, task)
                override = task.get(name) if name else None
                if isinstance(override, dict):
                    merged = overlay(merged, override, ('command', 'args', 'runOptions'))
                if (isinstance(global_command, (str, dict)) and 'command' not in task
                        and not (isinstance(override, dict) and 'command' in override)
                        and isinstance(global_args, list) and isinstance(merged.get('args'), list)
                        and ('args' in task or (isinstance(override, dict) and 'args' in override))):
                    merged['args'] = global_args + merged['args']
                base_options = task.get('runOptions')
                options = [merged.get('runOptions')]
                if isinstance(base_options, dict) and base_options not in options:
                    options.append(base_options)
                types = [merged.get('type')]
                for layer in (config, platform, task, override):
                    if isinstance(layer, dict) and isinstance(layer.get('type'), str) and layer['type'] not in types:
                        types.append(layer['type'])
                    if isinstance(layer, dict) and 'isShellCommand' in layer:
                        if 'shell' not in types:
                            types.append('shell')
                # Preserve both interpretations where platform runtime and
                # runOptions precedence may depend on VS Code task resolution.
                for run_options in options:
                    for task_type in types:
                        possible = {**merged, 'runOptions': run_options, 'type': task_type}
                        if possible not in variants:
                            variants.append(possible)
                            yield id(task), possible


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
                                if (is_task or is_workspace) and isinstance(task_config, dict):
                                    task_id = None
                                    maximum_counts = {}
                                    for current_id, task in task_variants(task_config):
                                        if current_id != task_id:
                                            task_id = current_id
                                            maximum_counts = {}
                                        variant_counts = {}
                                        def task_finding(finding):
                                            count = variant_counts.get(finding, 0) + 1
                                            variant_counts[finding] = count
                                            if count > maximum_counts.get(finding, 0):
                                                maximum_counts[finding] = count
                                                findings.append(finding)
                                        if not isinstance(task, dict) or not isinstance(task.get('runOptions'), dict) or task['runOptions'].get('runOn') != 'folderOpen':
                                            continue
                                        label = esc(task['label'], 40) if isinstance(task.get('label'), str) else '(no label)'
                                        raw_command = task.get('command')
                                        command = raw_command if isinstance(raw_command, str) else raw_command.get('value', '') if isinstance(raw_command, dict) and isinstance(raw_command.get('value'), str) else ''
                                        args = task.get('args')
                                        if isinstance(raw_command, dict) or (isinstance(args, list) and any(isinstance(arg, dict) for arg in args)):
                                            task_finding(Finding(path, 'unparsed', 0, 'quoted task strings require manual review'))
                                        string_args = [arg if isinstance(arg, str) else arg.get('value')
                                                       for arg in args if isinstance(arg, str) or (isinstance(arg, dict) and isinstance(arg.get('value'), str))] if isinstance(args, list) else []
                                        process_command = command
                                        process_args = string_args if task.get('type') == 'process' and isinstance(args, list) else None
                                        shell_command = command
                                        if isinstance(args, list):
                                            command = ' '.join([command] + [arg if arg else '""' for arg in string_args])
                                            # VS Code quotes shell arguments with whitespace, but passes
                                            # whitespace-free shell operators through to the shell.
                                            shell_command = ' '.join([shell_command] + [shlex.quote(arg) if not arg or any(c.isspace() for c in arg) else arg for arg in string_args])
                                        command = command.strip()
                                        task_finding(Finding(path, 'autorun-task', 0, 'task "{}" runs when the folder opens: {}'.format(label, esc(command, 80))))
                                        if len(command) > COMMAND_LIMIT:
                                            task_finding(Finding(path, 'unparsed', 0, 'task command exceeds 65536 characters; not scanned'))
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
                                                            task_finding(Finding(path, 'unparsed', 0, 'env split string requires manual review'))
                                                            index = len(words)
                                                            break
                                                        try:
                                                            parts = shlex.split(split_text)
                                                        except ValueError:
                                                            task_finding(Finding(path, 'unparsed', 0, 'env split string requires manual review'))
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
                                                scripts.extend(fonts_run(words[0], words[1:]))
                                            if index < len(words) and executable_name(words[index]) in names:
                                                index += 1
                                                shell_auto_export = False
                                                while index < len(words):
                                                    option = words[index]
                                                    if option == '--' or not option.startswith(('-', '+')):
                                                        break
                                                    if re.fullmatch(r'-[a-zA-Z]*a[a-zA-Z]*', option):
                                                        shell_auto_export = True
                                                    if re.fullmatch(r'-[a-zA-Z]*c[a-zA-Z]*', option):
                                                        if index + 1 < len(words):
                                                            scripts.extend(fonts_run(words[index + 1], _automatic_export=shell_auto_export))
                                                        break
                                                    index += 1
                                                    if option in ('-o', '+o', '-O', '+O', '--rcfile', '--init-file'):
                                                        if option == '-o' and index < len(words) and words[index] == 'allexport':
                                                            shell_auto_export = True
                                                        index += 1
                                        else:
                                            # Preserve the old conservative scan for embedded shell scripts.
                                            scripts = fonts_run(command)
                                            if len(shell_command) > COMMAND_LIMIT:
                                                task_finding(Finding(path, 'unparsed', 0, 'quoted task command exceeds 65536 characters; argument boundaries not scanned'))
                                            else:
                                                counts = Counter(scripts)
                                                for script in fonts_run(shell_command):
                                                    if counts[script]:
                                                        counts[script] -= 1
                                                    else:
                                                        scripts.append(script)
                                        for script in scripts:
                                            if script == UNPARSED_SHELL:
                                                task_finding(Finding(path, 'unparsed', 0, 'shell command requires manual review'))
                                                continue
                                            detail = ('mentions node and a possible fonts path (backslashes may be Windows separators): ' if '\\' in script else 'mentions node and a possible fonts path: ')
                                            task_finding(Finding(path, 'fake-font', 0, detail + esc(script, 80)))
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
                                        prefix = list(islice(command_tokens(cmd.strip()), 4))
                                        if (len(prefix) == 4 and not prefix[0][1] and is_node_executable(prefix[0][0], prefix[0][2])
                                                and not prefix[1][1] and prefix[1][2] and not prefix[1][2].startswith('-')
                                                and [(interpreted, separator) for _, separator, interpreted in prefix[2:]] == [('&', True), ('&', True)]):
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" starts with node and a possible local path before &&'.format(n)))
                                        dot_paths = [word for word in re.split(r'[\s"\x27,;&|()]+', cmd) if word and re.match(r'\A\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)\Z', word.replace('\\', '/').split('/')[-1])]
                                        if dot_paths:
                                            detail = 'mentions a dot-named path' if any('\\' not in word for word in dot_paths) else 'mentions a possible dot-named path (backslashes may be Windows separators)'
                                            findings.append(Finding(path, 'script-prefix', 0, 'script "{}" {}'.format(n, detail)))
                                        for script in fonts_run(cmd):
                                            if script == UNPARSED_SHELL:
                                                findings.append(Finding(path, 'unparsed', 0, 'script requires manual review'))
                                                continue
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
