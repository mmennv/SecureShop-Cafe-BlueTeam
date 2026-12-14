"""Record test outcomes without publishing the HTTP server or mail outbox logs."""
from pathlib import Path
import platform
import re
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
TEST_HEADER = re.compile(r'^(test_\w+) \((test_[\w.]+)\)(?: \.\.\. (.*))?$')
OUTCOME = re.compile(r'(?:^|\.\.\. )(ok|FAIL|ERROR|skipped .+)$')


def case_results(output):
    case = None
    for line in output.splitlines():
        header = TEST_HEADER.match(line)
        if header:
            case = header[2]
            status = OUTCOME.match(header[3] or '')
        else:
            status = OUTCOME.search(line)
        if case and status:
            yield f'{case} ... {status[1]}'
            case = None
        elif line.startswith(('ERROR: setUpClass', 'ERROR: tearDownClass')):
            yield line


def main():
    arguments = ['-m', 'unittest', 'discover', '-s', 'tests', '-v']
    result = subprocess.run([sys.executable, *arguments], cwd=ROOT, capture_output=True,
                            text=True, encoding='utf-8', errors='replace', timeout=180, check=False)
    print('Command: python ' + ' '.join(arguments))
    print(f'Python {platform.python_version()}, SQLite {sqlite3.sqlite_version}')
    print('Scope: disposable SQLite fixtures and loopback HTTP.')
    print()
    for case in case_results(result.stderr):
        print(case)
    totals = re.findall(r'(?m)^(?:Ran .+|OK(?: \(skipped=\d+\))?|FAILED \([^\n]+\))$', result.stderr)
    for line in totals:
        print(line)
    print(f'Process exit: {result.returncode}')
    print()
    for line in result.stdout.splitlines():
        if line.startswith('SECURE_EVIDENCE '):
            print(line.removeprefix('SECURE_EVIDENCE '))
    if not totals:
        print('The test process ended without a unittest summary.', file=sys.stderr)
        return result.returncode or 1
    return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
