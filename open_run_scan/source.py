import os
from typing import Dict, List, Tuple


class ScanError(Exception):
    pass


class Source:
    def list_files(self) -> List[str]:
        raise NotImplementedError

    def read(self, path: str, limit: int) -> bytes:
        raise NotImplementedError


    def read_with_size(self, path: str, limit: int) -> Tuple[bytes, int]:
        raise NotImplementedError


class DiskSource(Source):
    def __init__(self, root: str) -> None:
        self.root = root

    def list_files(self) -> List[str]:
        files = []  # type: List[str]

        def onerror(error: OSError) -> None:
            raise error

        try:
            for directory, dirs, names in os.walk(self.root, followlinks=False, onerror=onerror):
                dirs[:] = sorted(d for d in dirs if d not in ('.git', 'node_modules') and not os.path.islink(os.path.join(directory, d)))
                for name in sorted(names):
                    if name in ('.git', 'node_modules'):
                        continue
                    full = os.path.join(directory, name)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue
                    files.append(os.path.relpath(full, self.root).replace(os.sep, '/'))
                    if len(files) > 50000:
                        raise ScanError('too many files')
        except OSError:
            raise ScanError('cannot read directory')
        return sorted(files)

    def read(self, path: str, limit: int) -> bytes:
        with open(os.path.join(self.root, *path.split('/')), 'rb') as handle:
            return handle.read(limit)

    def read_with_size(self, path: str, limit: int) -> Tuple[bytes, int]:
        with open(os.path.join(self.root, *path.split('/')), 'rb') as handle:
            before = os.fstat(handle.fileno())
            data = handle.read(limit)
            after = os.fstat(handle.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != min(limit, after.st_size):
                raise OSError('file changed during read')
            return data, after.st_size


class MemSource(Source):
    def __init__(self, files: Dict[str, bytes]) -> None:
        self.files = files

    def list_files(self) -> List[str]:
        files = sorted(path for path in self.files if not set(path.split('/')) & {'.git', 'node_modules'})
        if len(files) > 50000:
            raise ScanError('too many files')
        return files

    def read(self, path: str, limit: int) -> bytes:
        return self.files[path][:limit]

    def read_with_size(self, path: str, limit: int) -> Tuple[bytes, int]:
        data = self.files[path]
        return data[:limit], len(data)
