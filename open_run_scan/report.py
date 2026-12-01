from typing import List, Tuple
from .scan import Finding, esc


def render(findings: List[Finding], file_count: int) -> Tuple[str, int]:
    if not findings:
        return 'no open-run signals\n', 0
    lines = []  # type: List[str]
    for finding in findings:
        path = esc(finding.path, 100)
        if finding.line > 0:
            path += ':{}'.format(finding.line)
        lines.append('{}: {}: {}\n'.format(path, finding.kind, finding.detail))
    lines.append('summary: {} findings in {} files\n'.format(len(findings), file_count))
    return ''.join(lines), 1
