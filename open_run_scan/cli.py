import sys
import os
from typing import List, TextIO
from .source import DiskSource, ScanError
from .scan import scan_files
from .report import render


def main(argv: List[str], stdout: TextIO, stderr: TextIO) -> int:
    error = ''
    if len(argv) != 1:
        error = 'expected one DIR path'
    elif argv[0].startswith('-'):
        error = 'unknown option'
    elif not os.path.isdir(argv[0]):
        error = 'not a directory'
    else:
        try:
            source = DiskSource(argv[0])
            files = source.list_files()
            output, code = render(scan_files(source, files), len(files))
            stdout.write(output)
            return code
        except ScanError as exc:
            error = str(exc)
    stderr.write('error: {}\n'.format(error))
    return 2


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)
