"""Read-only check for local Umber Finch indicators. Python 3.8+, offline."""

import argparse
import gzip
import os
from pathlib import Path
import re
import stat
import sys
import zlib


MARKERS = {
    'umber-finch.bin': 'Module file (presence alone does not show execution)',
    'umber-finch.json': 'Possible initialisation marker',
    'umber-finch-2.json': 'Possible attestation marker',
    'umber-finch-3.json': 'Possible report acceptance marker',
}
LOG = re.compile(r'\.log(?:[.-][\d_-]+)?(?:\.gz)?$')
WORKER = re.compile(rb'\[umber-finch\]\s+worker\s+forked\b', re.I)


def default_roots():
    home = Path.home()
    if sys.platform == 'darwin':
        return [
            home / 'Library/Application Support/Claude',
            home / 'Library/Logs/Claude',
            Path('/Applications/Claude.app/Contents/Resources'),
            home / 'Applications/Claude.app/Contents/Resources',
        ]
    if sys.platform == 'win32':
        local = Path(os.environ.get('LOCALAPPDATA', home / 'AppData/Local'))
        roaming = Path(os.environ.get('APPDATA', home / 'AppData/Roaming'))
        return [local / 'Claude-Data', roaming / 'Claude', local / 'AnthropicClaude']
    config = Path(os.environ.get('XDG_CONFIG_HOME') or home / '.config')
    return [config / 'Claude', Path('/opt/Claude/resources')]


def check_log(path):
    opener = gzip.open if path.suffix.lower() == '.gz' else open
    with opener(path, 'rb') as stream:
        for number, line in enumerate(stream, 1):
            if b'umber-finch' in line.lower():
                label = 'Worker startup text' if WORKER.search(line) else 'Log mention'
                yield f'{label}: {path}:{number}'


def scan(roots, explicit=False):
    findings = []
    errors = []
    checked = logs = 0
    history = False
    for root in roots:
        try:
            mode = root.lstat().st_mode
        except FileNotFoundError:
            print(f'Absent: {root}')
            if explicit:
                errors.append(f'Missing requested directory: {root}')
            continue
        except OSError as exc:
            errors.append(str(exc))
            continue
        if not stat.S_ISDIR(mode):
            errors.append(f'Expected a directory, skipping: {root}')
            continue
        print(f'Checking: {root}')
        checked += 1
        history |= root.name.lower() in ('claude', 'claude-data')
        for directory, _, files in os.walk(root, onerror=lambda e: errors.append(str(e))):
            for filename in files:
                name = filename.lower()
                marker = 'umber-finch' in name
                # Numeric .log files are commonly LevelDB data, not app logs.
                if not marker and (not LOG.search(name) or name.split('.')[0].isdigit()):
                    continue
                path = Path(directory) / filename
                try:
                    if not stat.S_ISREG(path.lstat().st_mode):
                        continue
                    if marker:
                        label = MARKERS.get(name, 'Other matching filename')
                        findings.append(f'{label}: {path}')
                    if LOG.search(name):
                        findings.extend(check_log(path))
                        logs += 1
                except (OSError, EOFError, zlib.error) as exc:
                    errors.append(f'{path}: {exc}')
    print(f'{checked}/{len(roots)} directories present; {logs} logs read.')
    if not explicit and not history:
        errors.append('No Claude data or log directory found for this user.')
    elif not logs:
        print('No readable application logs found; filename evidence only.')
    for finding in sorted(findings):
        print(finding)
    for error in errors:
        print(f'Warning: {error}', file=sys.stderr)
    if errors or not checked:
        print('Incomplete scan. Review the paths and warnings above.')
        return 2
    if findings:
        print('Local matches found. These cannot independently confirm a transfer.')
        return 1
    print('No matches in the files checked. Older evidence may have been removed.')
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directories', nargs='*', type=Path,
                        help='Scan these directories instead of the default Claude paths')
    args = parser.parse_args()
    sys.exit(scan(args.directories or default_roots(), bool(args.directories)))
