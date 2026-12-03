import io
import json
import unittest
from unittest.mock import patch
from typing import Dict, List, Tuple
from open_run_scan.cli import main
from open_run_scan.jsonc import parse_jsonc
from open_run_scan.report import render
from open_run_scan.scan import Finding, fonts_run, scan
from open_run_scan.source import DiskSource, MemSource, ScanError


def plausible_sfnt_sample(magic: bytes) -> bytes:
    # One-entry header and directory; this checks structure, not font rendering.
    return magic + b'\x00\x01\x00\x10\x00\x00\x00\x00' + b'head' + b'\x00' * 12


def plausible_woff_sample(magic: bytes) -> bytes:
    header_size = 48 if magic == b'wOF2' else 44
    size = header_size + (2 if magic == b'wOF2' else 20)
    header = magic + b'\x00\x01\x00\x00' + size.to_bytes(4, 'big') + b'\x00\x01\x00\x00' + b'\x00' * (header_size - 16)
    if magic == b'wOF2':
        return header + b'\x00\x00'
    return header + b'head' + size.to_bytes(4, 'big') + b'\x00' * 12


class JsoncTests(unittest.TestCase):
    def test_jsonc_plain_json(self) -> None: self.assertEqual(parse_jsonc('{"a":1}'), {'a': 1})
    def test_jsonc_line_comment(self) -> None: self.assertEqual(parse_jsonc('{// hi\n"a":1}'), {'a': 1})
    def test_jsonc_block_comment(self) -> None: self.assertEqual(parse_jsonc('{/* hi */"a":1}'), {'a': 1})
    def test_jsonc_comment_markers_inside_string_kept(self) -> None: self.assertEqual(parse_jsonc('{"a":"// /* */"}'), {'a': '// /* */'})
    def test_jsonc_escaped_quote_in_string(self) -> None: self.assertEqual(parse_jsonc('{"a":"x\\\"//"}'), {'a': 'x"//'})
    def test_jsonc_trailing_comma_object(self) -> None: self.assertEqual(parse_jsonc('{"a":1,}'), {'a': 1})
    def test_jsonc_trailing_comma_array(self) -> None: self.assertEqual(parse_jsonc('[1,]'), [1])
    def test_jsonc_comma_inside_string_kept(self) -> None: self.assertEqual(parse_jsonc('[",}"]'), [',}'])
    def test_jsonc_unterminated_block_comment_raises(self) -> None:
        with self.assertRaises(ValueError): parse_jsonc('/*')
    def test_jsonc_bad_json_raises(self) -> None:
        with self.assertRaises(ValueError): parse_jsonc('{')


class SourceTests(unittest.TestCase):
    def test_mem_source_sorted_and_filtered(self) -> None: self.assertEqual(MemSource({'z': b'', '.git/x': b'', 'a/node_modules/x': b'', 'a': b''}).list_files(), ['a', 'z'])
    def test_mem_source_read_limit(self) -> None: self.assertEqual(MemSource({'a': b'abc'}).read('a', 2), b'ab')
    def test_disk_source_lists_sample_repo(self) -> None: self.assertEqual(DiskSource('samples/clean-repo').list_files(), ['.vscode/settings.json', '.vscode/tasks.json', 'package.json', 'src/index.js', 'vite.config.mjs'])
    def test_disk_source_skips_git_and_node_modules(self) -> None:
        dirs = ['node_modules', '.git', 'src']
        with patch('open_run_scan.source.os.walk', return_value=[('root', dirs, ['.git', 'node_modules'])]), patch('open_run_scan.source.os.path.isfile', return_value=True):
            self.assertEqual(DiskSource('root').list_files(), [])
        self.assertEqual(dirs, ['src'])
    def test_disk_source_skips_symlinks(self) -> None:
        dirs = ['link']
        with patch('open_run_scan.source.os.walk', return_value=[('root', dirs, ['link'])]), patch('open_run_scan.source.os.path.islink', return_value=True):
            self.assertEqual(DiskSource('root').list_files(), [])
        self.assertEqual(dirs, [])
    def test_disk_source_too_many_files(self) -> None:
        with patch('open_run_scan.source.os.walk', return_value=[('root', [], [str(i) for i in range(50001)])]), patch('open_run_scan.source.os.path.islink', return_value=False), patch('open_run_scan.source.os.path.isfile', return_value=True):
            with self.assertRaisesRegex(ScanError, 'too many files'): DiskSource('root').list_files()
    def test_disk_source_walk_error(self) -> None:
        def walk_error(root: str, followlinks: bool, onerror: object) -> object:
            raise OSError('failure')
        with patch('open_run_scan.source.os.walk', side_effect=walk_error):
            with self.assertRaisesRegex(ScanError, 'cannot read directory'): DiskSource('root').list_files()


class ScanTests(unittest.TestCase):
    def test_mixed_case_vscode_directory(self) -> None:
        task = b'{"tasks":[{"runOptions":{"runOn":"folderOpen"},"command":"node task.js"}]}'
        settings = b'{"task.allowAutomaticTasks":"on"}'
        for directory in ('.VSCODE', '.VsCode', 'nested/.VsCode'):
            with self.subTest(directory=directory):
                task_path = directory + '/TASKS.JSON'
                settings_path = directory + '/Settings.json'
                findings = scan(MemSource({task_path: task, settings_path: settings}))
                self.assertEqual({(f.path, f.kind) for f in findings}, {(task_path, 'autorun-task'), (settings_path, 'autorun-enabled')})
                self.assertEqual(scan(MemSource({task_path: b'{'}))[0].kind, 'unparsed')
    def test_deep_json_does_not_hide_other_findings(self) -> None:
        for path, parser in (('package.json', 'json.loads'),
                             ('.vscode/tasks.json', 'parse_jsonc'),
                             ('.vscode/settings.json', 'parse_jsonc')):
            with self.subTest(path=path), patch('open_run_scan.scan.' + parser, side_effect=RecursionError):
                findings = scan(MemSource({path: b'[]', 'x.woff': b'evil'}))
                self.assertTrue(any(f.path == path and f.kind == 'unparsed' and 'nesting' in f.detail for f in findings))
                self.assertTrue(any(f.path == 'x.woff' and f.kind == 'fake-font' for f in findings))

    def test_deep_json_preserves_other_findings(self) -> None:
        nested = b'[' * 2000 + b']' * 2000
        for path in ('package.json', '.vscode/tasks.json', '.vscode/settings.json'):
            with self.subTest(path=path):
                findings = scan(MemSource({path: nested, 'x.woff': b'evil'}))
                self.assertTrue(any(f.path == 'x.woff' and f.kind == 'fake-font' for f in findings))
                self.assertTrue(all(f.path != path or f.kind == 'unparsed' for f in findings))

    def test_fonts_run_many_nodes_and_options(self) -> None:
        with self.assertRaisesRegex(ValueError, 'command exceeds scan limit'):
            fonts_run('node ' * 40000)
        self.assertEqual(fonts_run('node --a --b assets/fonts/a.js node -x public/fonts/b.js'),
                         ['assets/fonts/a.js', 'public/fonts/b.js'])
        self.assertEqual(fonts_run('node node -x assets/fonts/a.js'), [])

    def file(self, path: str, content: bytes) -> List[Finding]: return scan(MemSource({path: content}))
    def task(self, task: Dict[str, object], path: str = '.vscode/tasks.json') -> List[Finding]: return self.file(path, json.dumps({'tasks': [task]}).encode())

    def test_platform_task_scopes_are_scanned(self) -> None:
        for platform in ('windows', 'linux', 'osx'):
            for workspace in (False, True):
                with self.subTest(platform=platform, workspace=workspace):
                    task = {'command': 'node public/fonts/payload.js', 'runOptions': {'runOn': 'folderOpen'}}
                    config = {platform: {'tasks': [task]}}
                    obj = {'tasks': config} if workspace else config
                    path = 'repo.code-workspace' if workspace else '.vscode/tasks.json'
                    self.assertEqual(self.kinds(self.file(path, json.dumps(obj).encode())), ['autorun-task', 'fake-font'])

    def test_platform_overrides_change_task_execution(self) -> None:
        task = {'command': 'echo safe', 'runOptions': {'runOn': 'default'},
                'linux': {'command': 'node public/fonts/payload.js', 'runOptions': {'runOn': 'folderOpen'}}}
        self.assertEqual(self.kinds(self.task(task)), ['autorun-task', 'fake-font'])
        inherited = {'command': 'echo safe', 'runOptions': {'runOn': 'folderOpen'},
                     'windows': {'command': 'node public/fonts/payload.js'}}
        kinds = self.kinds(self.task(inherited))
        self.assertIn('autorun-task', kinds)
        self.assertIn('fake-font', kinds)

    def test_platform_type_override_does_not_hide_shell_command(self) -> None:
        task = {'type': 'shell', 'command': 'echo ok && node public/fonts/payload.js',
                'args': [], 'runOptions': {'runOn': 'folderOpen'}}
        for platform in ('windows', 'linux', 'osx'):
            task[platform] = {'type': 'process'}
        self.assertIn('fake-font', self.kinds(self.task(task)))
        task['type'] = 'process'
        for platform in ('windows', 'linux', 'osx'):
            task[platform] = {'type': 'shell'}
        self.assertIn('fake-font', self.kinds(self.task(task)))
        for platform in ('windows', 'linux', 'osx'):
            task[platform] = {'isShellCommand': True}
        self.assertIn('fake-font', self.kinds(self.task(task)))
        for value in (False, {'executable': 'bash'}, 'true', 1):
            for platform in ('windows', 'linux', 'osx'):
                task[platform] = {'isShellCommand': value}
            self.assertIn('fake-font', self.kinds(self.task(task)))

    def test_runtime_variants_do_not_duplicate_task_findings(self) -> None:
        task = {'type': 'process', 'command': 'node', 'args': ['public/fonts/payload.js'],
                'runOptions': {'runOn': 'folderOpen'}, 'linux': {'type': 'shell'}}
        self.assertEqual(self.kinds(self.task(task)), ['autorun-task', 'fake-font'])
        data = json.dumps({'tasks': [task, task]}).encode()
        self.assertEqual(self.kinds(self.file('.vscode/tasks.json', data)).count('autorun-task'), 2)

    def test_fully_overridden_base_task_is_not_executed(self) -> None:
        task = {'command': 'node public/fonts/payload.js', 'runOptions': {'runOn': 'folderOpen'}}
        for platform in ('windows', 'linux', 'osx'):
            task[platform] = {'command': 'echo safe', 'runOptions': {'runOn': 'default'}}
        self.assertEqual(self.kinds(self.task(task)), ['autorun-task'])
        del task['linux']
        self.assertIn('fake-font', self.kinds(self.task(task)))
        task['linux'] = {'runOptions': {'runOn': 'default'}}
        for platform in ('windows', 'osx'):
            task[platform] = {'runOptions': {'runOn': 'default'}}
        self.assertIn('fake-font', self.kinds(self.task(task)))

    def test_platform_task_replaces_only_same_named_base_task(self) -> None:
        base = {'type': 'shell', 'label': 'attack', 'command': 'node public/fonts/payload.js',
                'runOptions': {'runOn': 'folderOpen'}}
        safe = {'type': 'shell', 'label': 'attack', 'command': 'echo safe'}
        config = {'version': '2.0.0', 'tasks': [base]}
        for platform in ('windows', 'linux', 'osx'):
            config[platform] = {'tasks': [dict(safe)]}
        self.assertEqual(self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())), [])
        config['linux']['tasks'][0]['label'] = 'other'
        self.assertIn('fake-font', self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())))
        config['linux']['tasks'][0]['label'] = 'attack'
        del config['linux']['tasks'][0]['command']
        self.assertIn('fake-font', self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())))
        config['linux']['tasks'][0]['command'] = 'echo safe'
        config['linux']['tasks'][0]['type'] = 'extension-defined'
        self.assertIn('fake-font', self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())))

    def test_global_command_inherited_by_automatic_task(self) -> None:
        task = {'type': 'shell', 'label': 'x', 'runOptions': {'runOn': 'folderOpen'}}
        for defaults in ({'command': 'node public/fonts/payload.js'},
                         {'windows': {'command': 'node public/fonts/payload.js'}}):
            with self.subTest(defaults=defaults):
                config = {**defaults, 'tasks': [task]}
                self.assertIn('fake-font', self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())))

    def test_global_arguments_precede_task_arguments_when_command_is_inherited(self) -> None:
        task = {'type': 'shell', 'label': 'x', 'args': ['--help'], 'runOptions': {'runOn': 'folderOpen'}}
        for defaults in ({'command': 'node', 'args': ['public/fonts/payload.js']},
                         {'windows': {'command': 'node', 'args': ['public/fonts/payload.js']}}):
            with self.subTest(defaults=defaults):
                config = {**defaults, 'tasks': [task]}
                self.assertIn('fake-font', self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode())))

    def test_quoted_string_objects_require_review(self) -> None:
        task = {'type': 'shell', 'runOptions': {'runOn': 'folderOpen'}}
        for config in ({'command': 'node', 'args': [{'value': 'public/fonts/payload.js', 'quoting': 'strong'}], 'tasks': [task]},
                       {'command': {'value': 'node', 'quoting': 'strong'}, 'args': ['public/fonts/payload.js'], 'tasks': [task]}):
            with self.subTest(config=config):
                kinds = self.kinds(self.file('.vscode/tasks.json', json.dumps(config).encode()))
                self.assertIn('unparsed', kinds)
                self.assertIn('fake-font', kinds)
    def settings(self, value: object) -> List[Finding]: return self.file('.vscode/settings.json', json.dumps(value).encode())
    def scripts(self, value: Dict[str, object]) -> List[Finding]: return self.file('package.json', json.dumps({'scripts': value}).encode())
    def kinds(self, findings: List[Finding]) -> List[str]: return [f.kind for f in findings]
    def padded(self, content: bytes, path: str = 'x.js') -> List[Finding]: return self.file(path, content)
    def test_task_folder_open_reported(self) -> None: self.assertEqual(self.kinds(self.task({'runOptions': {'runOn': 'folderOpen'}})), ['autorun-task'])
    def test_task_label_and_command_in_detail(self) -> None: self.assertEqual(self.task({'label': 'x', 'command': 'hi', 'runOptions': {'runOn': 'folderOpen'}})[0].detail, 'task "x" runs when the folder opens: hi')
    def test_task_args_joined(self) -> None: self.assertTrue(self.task({'command': 'node', 'args': ['one', 1, 'two'], 'runOptions': {'runOn': 'folderOpen'}})[0].detail.endswith('node one two'))
    def test_task_without_label(self) -> None: self.assertIn('(no label)', self.task({'runOptions': {'runOn': 'folderOpen'}})[0].detail)
    def test_task_default_run_on_not_reported(self) -> None: self.assertEqual(self.task({}), [])
    def test_task_reevaluate_only_not_reported(self) -> None: self.assertEqual(self.task({'runOptions': {'reevaluateOnRerun': True}}), [])
    def test_task_run_on_other_case_not_reported(self) -> None: self.assertEqual(self.task({'runOptions': {'runOn': 'folderopen'}}), [])
    def test_task_tasks_not_a_list_ok(self) -> None: self.assertEqual(self.file('.vscode/tasks.json', b'{"tasks":{}}'), [])
    def test_task_comments_and_trailing_comma_ok(self) -> None: self.assertEqual(self.kinds(self.file('.vscode/tasks.json', b'{//x\n"tasks":[{"runOptions":{"runOn":"folderOpen"},},],}')), ['autorun-task'])
    def test_task_in_nested_vscode_folder(self) -> None: self.assertEqual(self.kinds(self.task({'runOptions': {'runOn': 'folderOpen'}}, 'x/.vscode/tasks.json')), ['autorun-task'])
    def test_task_command_cut_to_80(self) -> None: self.assertTrue(self.task({'command': 'x' * 81, 'runOptions': {'runOn': 'folderOpen'}})[0].detail.endswith('x' * 80 + '...'))
    def test_settings_on_reported(self) -> None: self.assertEqual(self.kinds(self.settings({'task.allowAutomaticTasks': 'on'})), ['autorun-enabled'])
    def test_settings_true_reported(self) -> None: self.assertEqual(self.kinds(self.settings({'task.allowAutomaticTasks': True})), ['autorun-enabled'])
    def test_settings_off_not_reported(self) -> None: self.assertEqual(self.settings({'task.allowAutomaticTasks': 'off'}), [])
    def test_settings_string_true_not_reported(self) -> None: self.assertEqual(self.settings({'task.allowAutomaticTasks': 'true'}), [])
    def test_settings_other_key_not_reported(self) -> None: self.assertEqual(self.settings({'other': 'on'}), [])
    def test_unparsed_invalid_json(self) -> None: self.assertEqual(self.file('package.json', b'{')[0].detail, 'file is not valid JSON')
    def test_unparsed_not_utf8(self) -> None: self.assertEqual(self.file('package.json', b'\xff')[0].detail, 'file is not valid UTF-8')
    def test_unparsed_bom_ok(self) -> None: self.assertEqual(self.file('package.json', b'\xef\xbb\xbf{}'), [])
    def test_unparsed_too_large(self) -> None: self.assertEqual(self.file('package.json', b' ' * 8388609)[0].detail, 'file is larger than 8388608 bytes; not scanned')
    def test_unparsed_read_error(self) -> None:
        source = MemSource({'package.json': b''})
        with patch.object(source, 'read', side_effect=OSError()): self.assertEqual(scan(source)[0].detail, 'file could not be read')
    def test_package_json_with_comment_is_unparsed(self) -> None: self.assertEqual(self.kinds(self.file('package.json', b'{//x\n}')), ['unparsed'])
    def test_padded_200_spaces_reported(self) -> None: self.assertEqual(self.kinds(self.padded(b'a' + b' ' * 200 + b'x')), ['padded-code'])
    def test_padded_199_spaces_not_reported(self) -> None: self.assertEqual(self.padded(b'a' + b' ' * 199 + b'x'), [])
    def test_padded_tabs_reported(self) -> None: self.assertEqual(len(self.padded(b'\t' * 200 + b'x')), 1)
    def test_padded_mixed_blanks_reported(self) -> None: self.assertEqual(len(self.padded(b' \t' * 100 + b'x')), 1)
    def test_padded_trailing_blanks_not_reported(self) -> None: self.assertEqual(self.padded(b'a' + b' ' * 200 + b'\r\n'), [])
    def test_padded_long_line_without_run_not_reported(self) -> None: self.assertEqual(self.padded(b'x' * 1000), [])
    def test_padded_reports_line_and_column(self) -> None: self.assertEqual(self.padded(b'a\nabc' + b' ' * 200 + b'x')[0], Finding('x.js', 'padded-code', 2, 'run of 200 spaces or tabs starts at column 4'))
    def test_padded_ts_file(self) -> None: self.assertEqual(len(self.padded(b' ' * 200 + b'x', 'a.ts')), 1)
    def test_padded_typescript_modules(self) -> None:
        for name in ('a.mts', 'a.cts', 'a.MTS', 'a.CTS'):
            with self.subTest(name=name):
                self.assertEqual(self.kinds(self.padded(b' ' * 200 + b'x', name)), ['padded-code'])
    def test_padded_react_sources(self) -> None:
        for name in ('a.jsx', 'a.tsx', 'a.JSX', 'a.TSX'):
            with self.subTest(name=name):
                self.assertEqual(self.kinds(self.padded(b' ' * 200 + b'x', name)), ['padded-code'])
    def test_padded_vertical_whitespace_before_code(self) -> None:
        for whitespace in (b'\x0b', b'\x0c', b'\x0b\t\x0c'):
            with self.subTest(whitespace=whitespace):
                self.assertEqual(self.kinds(self.padded(b' ' * 200 + whitespace + b'x')), ['padded-code'])
                self.assertEqual(self.padded(b' ' * 200 + whitespace + b'\r\n'), [])
                self.assertEqual(self.padded(b' ' * 200 + whitespace), [])
    def test_padded_after_javascript_line_boundaries(self) -> None:
        for boundary in ('\n', '\r', '\r\n', '\u2028', '\u2029'):
            with self.subTest(boundary=boundary):
                content = (' ' * 200 + boundary + ' ' * 200 + 'x').encode('utf-8')
                findings = self.padded(content, 'a.tsx')
                self.assertEqual([(f.kind, f.line) for f in findings], [('padded-code', 2)])
    def test_padded_root_extensionless_file(self) -> None: self.assertEqual(len(self.padded(b' ' * 200 + b'x', 'a')), 1)
    def test_padded_extensionless_in_subfolder_not_scanned(self) -> None: self.assertEqual(self.padded(b' ' * 200 + b'x', 'dir/a'), [])
    def test_padded_uppercase_extension(self) -> None: self.assertEqual(len(self.padded(b' ' * 200 + b'x', 'a.JS')), 1)
    def test_padded_one_finding_per_line(self) -> None: self.assertEqual(len(self.padded((b' ' * 200 + b'x') * 2)), 1)
    def test_padded_huge_blank_run_is_fast(self) -> None: self.assertEqual(len(self.padded(b' ' * 2000000 + b'x')), 1)
    def test_font_valid_woff2_header_ok(self) -> None: self.assertEqual(self.file('a.woff2', plausible_woff_sample(b'wOF2')), [])
    def test_font_valid_woff_ok(self) -> None: self.assertEqual(self.file('a.woff', plausible_woff_sample(b'wOFF')), [])
    def test_font_ttf_header_ok(self) -> None: self.assertEqual(self.file('a.ttf', plausible_sfnt_sample(b'\x00\x01\x00\x00')), [])
    def test_font_otto_ok(self) -> None: self.assertEqual(self.file('a.otf', plausible_sfnt_sample(b'OTTO')), [])
    def test_font_true_ok(self) -> None: self.assertEqual(self.file('a.ttf', plausible_sfnt_sample(b'true')), [])
    def test_font_typ1_header_and_directory(self) -> None:
        self.assertEqual(self.file('a.otf', plausible_sfnt_sample(b'typ1')), [])
        invalid_tag = bytearray(plausible_sfnt_sample(b'typ1'))
        invalid_tag[12] = 0
        out_of_bounds = bytearray(plausible_sfnt_sample(b'typ1'))
        out_of_bounds[20:24] = (28).to_bytes(4, 'big')
        out_of_bounds[24:28] = (1).to_bytes(4, 'big')
        empty_out_of_bounds = bytearray(plausible_sfnt_sample(b'typ1'))
        empty_out_of_bounds[20:24] = (2**32 - 1).to_bytes(4, 'big')
        for content in (b'typ1', b'typ1; require("payload")', plausible_sfnt_sample(b'typ1')[:12], bytes(invalid_tag), bytes(out_of_bounds), bytes(empty_out_of_bounds)):
            with self.subTest(content=content):
                self.assertEqual(self.kinds(self.file('a.otf', content)), ['fake-font'])
    def test_sfnt_header_requires_table_directory(self) -> None:
        for content in (b"true; require('./payload')", b'true',
                        b'true' + b'\x00\x01\x00\x10\x00\x00\x00\x00',
                        b'true' + b'\x00\x01\x00\x00\x00\x00\x00\x00' + b'head' + b'\x00' * 12):
            with self.subTest(content=content):
                self.assertEqual(self.kinds(self.file('a.ttf', content)), ['fake-font'])

    def test_woff_header_requires_structure(self) -> None:
        for content in (b'wOF2', b'wOFF', b'wOFF=1; require("./payload")', b'wOF2=1; require("./payload")'):
            with self.subTest(content=content):
                self.assertEqual(self.kinds(self.file('a.woff', content)), ['fake-font'])

    def test_woff_rejects_invalid_directory_and_wrong_large_size(self) -> None:
        good = plausible_woff_sample(b'wOFF')
        self.assertEqual(self.kinds(self.file('a.woff', good[:44] + b'\x00' * 20)), ['fake-font'])
        large = bytearray(good + b'x' * 82000)
        large[8:12] = (len(large) + 1).to_bytes(4, 'big')
        self.assertEqual(self.kinds(self.file('a.woff', bytes(large))), ['fake-font'])

    def test_font_script_content_reported(self) -> None: self.assertEqual(self.kinds(self.file('a.woff2', b'console.log("sample");')), ['fake-font'])
    def test_font_short_file_reported(self) -> None: self.assertEqual(self.kinds(self.file('a.woff2', b'wOF')), ['fake-font'])
    def test_font_uppercase_extension_reported(self) -> None: self.assertEqual(self.kinds(self.file('a.WOFF2', b'bad')), ['fake-font'])
    def test_workspace_tasks_and_settings_detected(self) -> None:
        workspace = b'{ // comment\n "tasks": {"tasks": [{"label":"open", "command":"node public/fonts/x", "runOptions":{"runOn":"folderOpen"}}],}, "settings":{"task.allowAutomaticTasks":"on"},}'
        self.assertEqual(self.kinds(self.file('nested/test.code-workspace', workspace)), ['autorun-task', 'autorun-enabled', 'fake-font'])

    def test_workspace_bad_json_is_unparsed(self) -> None:
        self.assertEqual(self.kinds(self.file('test.code-workspace', b'{broken')), ['unparsed'])

    def test_workspace_non_task_fields_do_not_trigger(self) -> None:
        workspace = b'{"tasks":{"tasks":[{"runOptions":{"runOn":"default"}}]},"settings":{"task.allowAutomaticTasks":"off"}}'
        self.assertEqual(self.file('test.code-workspace', workspace), [])

    def test_windows_font_paths_in_tasks_and_scripts(self) -> None:
        for command in (r'node public\fonts\payload.js', r'node public/fonts\payload.js'):
            with self.subTest(command=command):
                self.assertEqual(self.kinds(self.scripts({'prebuild': command})), ['fake-font'])
                self.assertEqual(self.kinds(self.task({'command': command, 'runOptions': {'runOn': 'folderOpen'}})), ['autorun-task', 'fake-font'])

    def test_shell_task_arguments_keep_boundaries(self) -> None:
        for task_type in ('shell', None):
            for args in (['public dir/fonts/payload.js'], ['--require', 'public dir/fonts/payload.js'], ['--require=public dir/fonts/payload.js']):
                task = {'command': 'node', 'args': args, 'runOptions': {'runOn': 'folderOpen'}}
                if task_type:
                    task['type'] = task_type
                with self.subTest(task_type=task_type, args=args):
                    self.assertIn('fake-font', self.kinds(self.task(task)))
        task = {'type': 'shell', 'command': 'sh', 'args': ['-c', 'node fonts/payload.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(task)))
        task['args'] = ['-c', '>out node public/fonts/payload.js']
        self.assertIn('fake-font', self.kinds(self.task(task)))
        process = {'type': 'process', 'command': 'env', 'args': ['-S', 'node public/fonts/payload.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertEqual(self.kinds(self.task(process)).count('fake-font'), 1)
        task['type'] = 'shell'
        task['command'] = 'node'
        task['args'] = ['app.js', ';', 'node', 'fonts/payload.js']
        self.assertIn('fake-font', self.kinds(self.task(task)))
        task['args'] = ['fonts/payload.js', "dir " + "'" * 17000]
        self.assertIn('fake-font', self.kinds(self.task(task)))
        self.assertIn('unparsed', self.kinds(self.task(task)))
        task['type'] = 'process'
        task['args'] = ["dir " + "'" * 17000 + '/fonts/payload.js']
        self.assertIn('fake-font', self.kinds(self.task(task)))

    def test_process_shell_scripts_are_scanned(self) -> None:
        examples = (('sh', ['-c', 'node fonts/a.js']),
                    ('/usr/bin/bash', ['-o', 'pipefail', '-lc', 'node fonts/a.js']),
                    ('env', ['-u', 'FOO', 'sh', '-c', 'node fonts/a.js']),
                    ('sudo', ['-n', 'bash', '-c', 'node fonts/a.js']),
                    ('sudo', ['--user', 'root', 'bash', '-c', 'node fonts/a.js']),
                    ('bash', ['-O', 'extglob', '-c', 'node fonts/a.js']),
                    ('bash', ['+o', 'noglob', '-c', 'node fonts/a.js']))
        for command, args in examples:
            with self.subTest(command=command, args=args):
                task = {'type': 'process', 'command': command, 'args': args, 'runOptions': {'runOn': 'folderOpen'}}
                self.assertIn('fake-font', self.kinds(self.task(task)))
        task = {'type': 'process', 'command': 'sh', 'args': ['-c', 'echo ok', 'x', '-c', 'node fonts/a.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertNotIn('fake-font', self.kinds(self.task(task)))
        for command, args in (('bash', ['script.sh', '-c', 'node fonts/a.js']), ('env', ['node', 'app.js', 'sh', '-c', 'node fonts/a.js'])):
            task = {'type': 'process', 'command': command, 'args': args, 'runOptions': {'runOn': 'folderOpen'}}
            self.assertNotIn('fake-font', self.kinds(self.task(task)))
        task = {'type': 'process', 'command': 'node', 'args': ['app.js', 'sh', '-c', 'node fonts/a.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertNotIn('fake-font', self.kinds(self.task(task)))

    def test_process_env_split_strings_are_inspected_or_reported(self) -> None:
        for args in (['-S', 'bash -c "node fonts/a.js"'],
                     ['--split-string=bash -c "node fonts/a.js"'],
                     ['-Snode fonts/a.js'], ['-S', 'node fonts/a.js'],
                     ['-iSnode fonts/a.js'], ['-viS', 'bash -c "node fonts/a.js"']):
            with self.subTest(args=args):
                task = {'type': 'process', 'command': 'env', 'args': args, 'runOptions': {'runOn': 'folderOpen'}}
                self.assertIn('fake-font', self.kinds(self.task(task)))
        for arg in ('bash -c "node $SCRIPT"', r'bash -c "node fonts\a.js"', '"unterminated'):
            with self.subTest(arg=arg):
                task = {'type': 'process', 'command': 'env', 'args': ['-S', arg], 'runOptions': {'runOn': 'folderOpen'}}
                self.assertIn('unparsed', self.kinds(self.task(task)))

    def test_node_must_be_in_executable_position(self) -> None:
        for command in ('echo node public/fonts/payload.js', 'echo command /usr/bin/node public/fonts/payload.js', 'printf node public/fonts/payload.js'):
            with self.subTest(command=command):
                self.assertNotIn('fake-font', self.kinds(self.scripts({'x': command})))
        for command in ('npx node public/fonts/payload.js', 'npm exec -- node public/fonts/payload.js', 'eval node public/fonts/payload.js'):
            with self.subTest(command=command):
                self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        self.assertEqual(self.scripts({'x': 'cd web && node app.js'}), [])
        self.assertEqual(self.scripts({'x': "node -e 'console.log(`hello`)'"}), [])
        self.assertEqual(self.scripts({'x': 'echo ok # $(date)'}), [])
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'echo x#$(date)'})))
        for command in ('echo ` node public/fonts/payload.js `', 'echo $(node public/fonts/payload.js)'):
            self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        kinds = self.kinds(self.scripts({'x': 'node public/fonts/payload.js && echo $(date)'}))
        self.assertIn('fake-font', kinds)
        self.assertIn('unparsed', kinds)
        self.assertNotIn('fake-font', self.kinds(self.scripts({'x': 'env -S "echo hello"'})))
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'env -S "node $SCRIPT"'})))
        for command in ('command /usr/bin/node public/fonts/payload.js', 'sudo -u nobody /usr/bin/node public/fonts/payload.js', 'env -u X /usr/bin/node public/fonts/payload.js', 'sh -c "node public/fonts/payload.js"', 'if true; then node public/fonts/payload.js; fi', 'sudo -r sysadm_r node public/fonts/payload.js', 'env -S node public/fonts/payload.js', 'env -S "node public/fonts/payload.js"', 'time node public/fonts/payload.js', 'nohup node public/fonts/payload.js', 'nice node public/fonts/payload.js', '> out node public/fonts/payload.js', '>out node public/fonts/payload.js', '2>&1 node public/fonts/payload.js', 'node 2>&- public/fonts/payload.js', 'time -p node public/fonts/payload.js', 'command -p node public/fonts/payload.js', 'sudo -D /tmp node public/fonts/payload.js', 'sudo --chdir /tmp node public/fonts/payload.js', 'nice -n 10 node public/fonts/payload.js', 'env -i node public/fonts/payload.js', 'sudo -n node public/fonts/payload.js', 'stdbuf -o L node public/fonts/payload.js', 'env -S "node --no-warnings" public/fonts/payload.js', 'env -Snode public/fonts/payload.js', 'node 2>/dev/null public/fonts/payload.js', '{ node public/fonts/payload.js; }'):
            with self.subTest(command=command):
                self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))

    def test_font_task_runs_file_from_fonts(self) -> None: self.assertEqual(self.kinds(self.task({'command': 'node x/fonts/a', 'runOptions': {'runOn': 'folderOpen'}})), ['autorun-task', 'fake-font'])
    def test_font_script_runs_file_from_fonts(self) -> None: self.assertEqual(self.kinds(self.scripts({'x': 'node x/fonts/a'})), ['fake-font'])
    def test_font_node_with_flag_before_file(self) -> None: self.assertEqual(self.kinds(self.scripts({'x': 'node --flag x/fonts/a'})), ['fake-font'])
    def test_node_executable_and_option_value_preserve_script_operand(self) -> None:
        for command in ('node --title demo public/fonts/payload.js', '/usr/bin/node public/fonts/payload.js', r'C:\node.exe public\fonts\payload.js', 'NODE.EXE public/fonts/payload.js', '/usr/bin/node --experimental-loader ./loader.mjs public/fonts/payload.js', 'node --unknown-option value public/fonts/payload.js'):
            with self.subTest(command=command):
                self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))
                self.assertIn('fake-font', self.kinds(self.task({'command': command, 'runOptions': {'runOn': 'folderOpen'}})))
        process_task = {'type': 'process', 'command': '/usr/bin/node', 'args': ['--experimental-loader', './loader.mjs', 'public/fonts/payload.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(process_task)))
        self.assertEqual(len(fonts_run('node public/fonts/a.js && node public/fonts/a.js')), 2)
        self.assertIn(r'public/fo\nts/x.js', fonts_run(r'/usr/bin/node public/fo\nts/x.js'))
        self.assertEqual(fonts_run('node "public/fonts/my file.js"'), ['public/fonts/my file.js'])
        self.assertEqual(fonts_run('node --require "public/fonts/my file.js"'), ['public/fonts/my file.js'])
        self.assertEqual(fonts_run('node "public/fonts/my file.js" && node fonts/a.js'), ['public/fonts/my file.js', 'fonts/a.js'])
        self.assertEqual(fonts_run(r'node public/fonts/my\ file.js'), [r'public/fonts/my\ file.js'])
        self.assertEqual(fonts_run('node public/fonts/"my file.js"'), ['public/fonts/my file.js'])
        self.assertEqual(fonts_run('node public/fonts/"payload".js'), ['public/fonts/payload.js'])
        self.assertEqual(fonts_run('env node "fonts/my file.js"'), ['fonts/my file.js'])
        self.assertEqual(fonts_run(r'env node fonts/my\ file.js'), [r'fonts/my\ file.js'])
        self.assertIn('./fonts/hook.mjs', fonts_run('node --experimental-loader=./fonts/hook.mjs app.js'))
        self.assertEqual(fonts_run('node', ['--trace-warnings', 'app.js', 'fonts/data.json']), [])
        for option in ('--title=demo', '--conditions=production'):
            with self.subTest(option=option):
                self.assertEqual(fonts_run('node ' + option + ' app.js fonts/data.json'), [])
                self.assertEqual(fonts_run('node', [option, 'app.js', 'fonts/data.json']), [])
        for option in ('--max-old-space-size=1024', '--expose-gc'):
            with self.subTest(option=option):
                self.assertEqual(fonts_run('node ' + option + ' app.js fonts/data.json'), [])
                self.assertEqual(fonts_run('node', [option, 'app.js', 'fonts/data.json']), [])
    def test_font_fonts_as_file_name_not_a_folder(self) -> None: self.assertEqual(self.scripts({'x': 'node x/fonts'}), [])
    def test_font_other_folder_not_reported(self) -> None: self.assertEqual(self.scripts({'x': 'node x/font/a'}), [])
    def test_script_node_file_and_and(self) -> None: self.assertEqual(self.kinds(self.scripts({'x': 'node init && tsc'})), ['script-prefix'])
    def test_script_normalized_node_executable_and_and(self) -> None:
        for command in (
            '/usr/bin/node init.js && tsc',
            'node.exe init.js && tsc',
            'NODE.EXE init.js && tsc',
            'Node init.js && tsc',
            r'C:\nodejs\node.exe init.js && tsc',
            r'"C:\Program Files\nodejs\node.exe" init.js && tsc',
            r'n\ode init.js && tsc',
            '"/usr/local/bin/node" init.js && tsc',
            "'/usr/local/bin/node' init.js && tsc",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.kinds(self.scripts({'x': command})), ['script-prefix'])
        for command in (
            '/usr/bin/nodemon init.js && tsc',
            '/usr/bin/node/ init.js && tsc',
            'node.exe --test && tsc',
            '/usr/bin/node --test && tsc',
            'node-gyp init.js && tsc',
            '"" init.js && tsc',
        ):
            with self.subTest(command=command):
                self.assertEqual(self.scripts({'x': command}), [])
    def test_quoted_node_path_and_and(self) -> None:
        for command in ('node "./init.js" && tsc', "node './init.js' && tsc", 'node "./my init.js" && tsc', r'node "./a\"b.js" && tsc', 'node "./init".js && tsc'):
            with self.subTest(command=command):
                self.assertEqual(self.kinds(self.scripts({'x': command})), ['script-prefix'])
        for command in ('node "--test" && tsc', "node '--test' && tsc", 'node "./init.js && tsc', r'node \--test && echo ok'):
            with self.subTest(command=command):
                self.assertEqual(self.scripts({'x': command}), [])
    def test_node_options_preload_is_scanned(self) -> None:
        for command in ('NODE_OPTIONS=--require=./public/fonts/payload.js node app.js',
                        'env NODE_OPTIONS=--import=./public/fonts/payload.js node app.js',
                        "NODE_OPTIONS='--require ./public/fonts/payload.js' node app.js"):
            with self.subTest(command=command):
                self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))
                self.assertIn('fake-font', self.kinds(self.task({'command': command, 'runOptions': {'runOn': 'folderOpen'}})))
        process = {'type': 'process', 'command': 'env', 'args': ['NODE_OPTIONS=--require=./public/fonts/payload.js', 'node', 'app.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(process)))
        process['args'] = ['node_options=--require=./public/fonts/payload.js', 'node.exe', 'app.js']
        self.assertIn('unparsed', self.kinds(self.task(process)))
        windows_process = {'type': 'process', 'command': 'env.exe', 'args': ['-S', 'node public/fonts/payload.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(windows_process)))
        process['args'] = ['-S', 'NODE_OPTIONS=--require=./public/fonts/payload.js node app.js']
        self.assertIn('fake-font', self.kinds(self.task(process)))
        self.assertNotIn('fake-font', self.kinds(self.scripts({'x': 'NODE_OPTIONS=--no-warnings node app.js'})))
        for command in ('NODE_OPTIONS=--require=./public/fonts/payload.js echo hello',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js NODE_OPTIONS=--no-warnings node app.js',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js env -i node app.js',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js env - node app.js',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js node --version',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js env -iS "node app.js"',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js env -u NODE_OPTIONS node app.js',
                        'NODE_OPTIONS=--require=./public/fonts/payload.js env --unset=NODE_OPTIONS node app.js'):
            with self.subTest(command=command):
                self.assertNotIn('fake-font', self.kinds(self.scripts({'x': command})))
        for flag in ('--help', '-h'):
            self.assertIn('fake-font', self.kinds(self.scripts({'x': 'NODE_OPTIONS=--require=./public/fonts/payload.js node ' + flag})))
        for flags in ('-a -c', '-o allexport -c', '-ac'):
            command = "sh " + flags + " 'NODE_OPTIONS=--require=./public/fonts/payload.js; node app.js'"
            self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        command = r'set "NODE_OPTIONS=--require=.\public\fonts\payload.js"&& node app.js'
        self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        command = r'set "node_options=--require=.\public\fonts\payload.js"&& node app.js'
        self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        process = {'type': 'process', 'command': 'sh', 'args': ['-a', '-c', 'NODE_OPTIONS=--require=./public/fonts/payload.js; node app.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('unparsed', self.kinds(self.task(process)))
        for declaration in ('export', 'declare -x', 'typeset -x'):
            command = declaration + ' NODE_OPTIONS=--require=./public/fonts/payload.js; node app.js'
            self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'set -a; NODE_OPTIONS=--require=./public/fonts/payload.js; node app.js'})))
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'NODE_OPTIONS=--require=./public/fonts/payload.js; node app.js'})))
        self.assertEqual(self.scripts({'x': 'export FOO=bar; NODE_OPTIONS=--no-warnings node app.js'}), [])
        command = 'NODE_OPTIONS=--require=./public/fonts/payload.js node_options= node app.js'
        self.assertIn('unparsed', self.kinds(self.scripts({'x': command})))
        command = 'NODE_OPTIONS=--no-warnings NODE_OPTIONS=--require=./public/fonts/payload.js node app.js'
        self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))
        command = 'NODE_OPTIONS=--no-warnings env -i NODE_OPTIONS=--require=./public/fonts/payload.js node app.js'
        self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'NODE_OPTIONS=--require=./public/fonts/payload.js sh -c "node app.js"'})))

    def test_attached_node_preload_fonts_path(self) -> None:
        for command in ('node --require=public/fonts/payload.js app.js', 'node --require=public/Fonts/payload.js app.js', 'node --require="public/fonts/payload.js" app.js', 'node --conditions development --require=public/fonts/payload.js app.js', 'node "--require=public/fonts/payload.js" app.js', 'node --require="./public/fonts dir/fonts/payload.js" app.js', 'node --inspect-port 9229 --require=public/fonts/payload.js app.js'):
            with self.subTest(command=command):
                self.assertIn('fake-font', self.kinds(self.scripts({'x': command})))
                self.assertIn('fake-font', self.kinds(self.task({'command': command, 'runOptions': {'runOn': 'folderOpen'}})))
        self.assertEqual(self.scripts({'x': 'node --require=public/font/payload.js app.js'}), [])
        self.assertEqual(self.scripts({'x': 'node -rpublic/fonts/payload.js app.js'}), [])
        for command in ('node app.js --require=public/fonts/payload.js', 'node app.js && echo --require=public/fonts/payload.js', 'echo node --require=public/fonts/payload.js', 'echo ";" node --require=public/fonts/payload.js', 'echo "&&" node --require=public/fonts/payload.js'):
            with self.subTest(command=command):
                self.assertNotIn('fake-font', self.kinds(self.scripts({'x': command})))
        self.assertIn('fake-font', self.kinds(self.scripts({'x': 'node -- --require=public/fonts/payload.js'})))
        self.assertEqual(len(fonts_run('node --require=public/fonts/first.js\nnode --require=other/fonts/second.js')), 2)
        self.assertIn('public/fonts/payload.js', fonts_run('node -e "0" --require=public/fonts/payload.js'))
        self.assertIn(r'public/fo\nts/payload.js', fonts_run(r'node --require=public/fo\nts/payload.js app.js'))
        self.assertIn('fonts/a.js', fonts_run('node --require=public/fonts/a.js app.js && node fonts/a.js'))
        self.assertEqual(fonts_run('echo # ; node --require=public/fonts/a.js'), [])
        for command in ('node --title demo --require=./fonts/x.js -e 0', 'true && (node --require=./fonts/x.js app.js)', 'node \\\n--require=./fonts/x.js app.js'):
            with self.subTest(command=command):
                self.assertIn('./fonts/x.js', fonts_run(command))
        self.assertEqual(fonts_run('node --require=./fonts/x.js && node --require=./fonts/x.js').count('./fonts/x.js'), 2)
        for command in ('node --input-type module --require=./fonts/x.js -e 0', 'node --title "" --require=./fonts/x.js -e 0', r'n\ode --requ\ire=./fonts/x.js -e 0'):
            with self.subTest(command=command):
                self.assertIn('./fonts/x.js', fonts_run(command))
        self.assertIn('./fonts/x.js', fonts_run('node --trace-event-categories node --require=./fonts/x.js -e 0'))
        self.assertNotIn('./fonts/x.js', fonts_run('node --version --require=./fonts/x.js'))
        self.assertIn('unparsed', self.kinds(self.scripts({'x': 'x' * 65537})))
        self.assertIn('unparsed', self.kinds(self.task({'command': 'x' * 65537, 'runOptions': {'runOn': 'folderOpen'}})))
        self.assertIn('./fonts/x.js', fonts_run('node --icu-data-dir . --require=./fonts/x.js -e 0'))
        task = {'command': 'node', 'args': ['--title', '', '--require=./fonts/x.js', '-e', '0'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(task)))
        self.assertIn('./fonts/x.js', fonts_run('node --diagnostic-dir /tmp --require=./fonts/x.js app.js'))
        process_task = {'type': 'process', 'command': 'node', 'args': ['--require=./dir with space/fonts/x.js', 'app.js'], 'runOptions': {'runOn': 'folderOpen'}}
        self.assertIn('fake-font', self.kinds(self.task(process_task)))
        process_task['args'] = ['--title', 'safe; node --require=./fonts/x.js', 'app.js']
        self.assertNotIn('fake-font', self.kinds(self.task(process_task)))
        process_task['args'] = ['--', 'fonts/a.js']
        self.assertIn('fake-font', self.kinds(self.task(process_task)))
        for option in ('--import', '--loader'):
            process_task['args'] = [option, './fonts/x.js', '-e', '0']
            self.assertIn('fake-font', self.kinds(self.task(process_task)))
            process_task['args'] = [option + '=./fonts/x.js', '-e', '0']
            self.assertIn('fake-font', self.kinds(self.task(process_task)))
        process_task['args'] = ['-e', '0', './fonts/x.js']
        self.assertNotIn('fake-font', self.kinds(self.task(process_task)))
        process_task['args'] = ['--eval=0', './fonts/x.js']
        self.assertNotIn('fake-font', self.kinds(self.task(process_task)))
        self.assertIn('./fonts/x.js', fonts_run('node --dns-result-order ipv4first --require=./fonts/x.js -e 0'))
        self.assertIn('./fonts/x.js', fonts_run('node --env-file-if-exists ./not-present --require=./fonts/x.js -e 0'))
        self.assertEqual(fonts_run(r"node --require='./fo\nts/x.js' app.js"), [])
        self.assertEqual(fonts_run(r'node --require="./fo\nts/x.js" app.js'), [])
        self.assertIn(r'./fo\nts/x.js', fonts_run(r"node --require=./fo\nt's'/x.js app.js"))
    def test_script_node_flag_and_and_not_reported(self) -> None: self.assertEqual(self.scripts({'x': 'node --test && tsc'}), [])
    def test_script_dot_script_reported(self) -> None: self.assertEqual(self.kinds(self.scripts({'x': 'sh ./.setup.sh'})), ['script-prefix'])
    def test_windows_dot_script_reported(self) -> None:
        for command in (r'node .\.setup.js', r'node dir\.setup.cjs', r'node "dir\.setup.mjs"'):
            with self.subTest(command=command):
                result = self.scripts({'x': command})
                self.assertEqual(self.kinds(result), ['script-prefix'])
                self.assertIn('mentions a possible dot-named path', result[0].detail)
    def test_mixed_case_fonts_directory_reported(self) -> None:
        for command in ('node public/Fonts/payload.js', r'node public\FONTS\payload.js'):
            with self.subTest(command=command):
                self.assertEqual(self.kinds(self.scripts({'x': command})), ['fake-font'])
                self.assertEqual(self.kinds(self.task({'command': command, 'runOptions': {'runOn': 'folderOpen'}})), ['autorun-task', 'fake-font'])
                if '\\' in command:
                    self.assertIn('mentions node and a possible fonts path', self.scripts({'x': command})[0].detail)
        self.assertEqual(self.scripts({'x': 'node public/FontsExtra/payload.js'}), [])
    def test_ambiguous_command_signals_do_not_claim_execution(self) -> None:
        for command in (r'node dir\x/.setup.js', r'echo dir\.setup.js', r'node dir\x/fonts/payload.js'):
            with self.subTest(command=command):
                result = self.scripts({'x': command})
                self.assertTrue(result)
                self.assertTrue(all('mentions' in finding.detail and ' runs ' not in finding.detail for finding in result))
    def test_script_dot_bin_folder_not_reported(self) -> None: self.assertEqual(self.scripts({'x': 'node .bin/tool'}), [])
    def test_script_ordinary_not_reported(self) -> None: self.assertEqual(self.scripts({'x': 'tsc'}), [])
    def test_hook_each_install_script(self) -> None: self.assertEqual(len(self.scripts({x: 'x' for x in ('preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare')})), 7)
    def test_dependencies_hook_reported(self) -> None:
        findings = self.scripts({'dependencies': 'node x.js'})
        self.assertEqual(self.kinds(findings), ['install-hook'])
        self.assertIn('can run when npm changes node_modules', findings[0].detail)

    def test_dependency_metadata_is_not_a_hook(self) -> None:
        self.assertEqual(self.file('package.json', b'{"dependencies":{"example":"1.0.0"}}'), [])

    def test_hook_test_and_lint_not_reported(self) -> None: self.assertEqual(self.scripts({'test': 'x', 'lint': 'x'}), [])
    def test_script_non_string_ignored(self) -> None: self.assertEqual(self.scripts({'install': 1}), [])
    def test_script_two_reasons_two_findings(self) -> None: self.assertEqual(self.kinds(self.scripts({'install': 'node init && tsc'})), ['script-prefix', 'install-hook'])
    def test_package_json_in_node_modules_not_scanned(self) -> None: self.assertEqual(self.file('node_modules/package.json', b'{'), [])


class ReportTests(unittest.TestCase):
    def test_render_clean_one_line(self) -> None: self.assertEqual(render([], 5), ('no open-run signals\n', 0))
    def test_render_findings_and_summary(self) -> None: self.assertEqual(render([Finding('x', 'unparsed', 0, 'bad')], 2), ('x: unparsed: bad\nsummary: 1 findings in 2 files\n', 1))
    def test_sort_path_kind_line(self) -> None:
        source = MemSource({'z.js': b' ' * 200 + b'x\n' + b' ' * 200 + b'x', '.vscode/tasks.json': b'{"tasks":[{"command":"node fonts/x","runOptions":{"runOn":"folderOpen"}}]}'})
        self.assertEqual([(f.path, f.kind, f.line) for f in scan(source)], [('.vscode/tasks.json', 'autorun-task', 0), ('.vscode/tasks.json', 'fake-font', 0), ('z.js', 'padded-code', 1), ('z.js', 'padded-code', 2)])
    def test_render_line_number_only_for_padded(self) -> None: self.assertEqual(render([Finding('a', 'padded-code', 2, 'x'), Finding('b', 'unparsed', 0, 'y')], 2)[0], 'a:2: padded-code: x\nb: unparsed: y\nsummary: 2 findings in 2 files\n')
    def test_path_with_control_char_escaped(self) -> None: self.assertIn('a\\n: unparsed', render([Finding('a\n', 'unparsed', 0, 'x')], 1)[0])
    def test_path_cut_to_100(self) -> None: self.assertTrue(render([Finding('x' * 101, 'unparsed', 0, 'x')], 1)[0].startswith('x' * 100 + '...:'))


class CliTests(unittest.TestCase):
    def run_cli(self, args: List[str]) -> Tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        code = main(args, stdout, stderr)
        return code, stdout.getvalue(), stderr.getvalue()
    def test_cli_clean_repo_exit_0(self) -> None: self.assertEqual(self.run_cli(['samples/clean-repo']), (0, 'no open-run signals\n', ''))
    def test_cli_bad_repo_exit_1(self) -> None:
        expected = '''.vscode/settings.json: autorun-enabled: task.allowAutomaticTasks lets tasks run when the folder opens
.vscode/tasks.json: autorun-task: task "sample-font-setup" runs when the folder opens: node public/fonts/fa-brand-400.orc
.vscode/tasks.json: fake-font: mentions node and a possible fonts path: public/fonts/fa-brand-400.orc
nested/.vscode/tasks.json: unparsed: file is not valid JSON
package.json: fake-font: script "prebuild" mentions node and a possible fonts path: public/fonts/fa-brand-400.orc
package.json: script-prefix: script "build" starts with node and a possible local path before &&
package.json: script-prefix: script "postinstall" mentions a dot-named path
package.json: install-hook: script "postinstall" runs on install
postcss.config.mjs:2: padded-code: run of 220 spaces or tabs starts at column 13
public/fonts/fake.woff2: fake-font: first bytes are not a font header
summary: 10 findings in 7 files
'''
        self.assertEqual(self.run_cli(['samples/bad-repo']), (1, expected, ''))
    def test_cli_no_args(self) -> None: self.assertEqual(self.run_cli([]), (2, '', 'error: expected one DIR path\n'))
    def test_cli_two_args(self) -> None: self.assertEqual(self.run_cli(['a', 'b']), (2, '', 'error: expected one DIR path\n'))
    def test_cli_unknown_option(self) -> None: self.assertEqual(self.run_cli(['--bad']), (2, '', 'error: unknown option\n'))
    def test_cli_not_a_directory(self) -> None: self.assertEqual(self.run_cli(['samples/missing']), (2, '', 'error: not a directory\n'))
    def test_cli_too_many_files_exit_2(self) -> None:
        with patch('open_run_scan.cli.DiskSource') as source:
            source.return_value.list_files.side_effect = ScanError('too many files')
            self.assertEqual(self.run_cli(['samples/clean-repo']), (2, '', 'error: too many files\n'))
    def test_cli_empty_stdout_on_error(self) -> None: self.assertEqual(self.run_cli([])[1], '')
