#!/usr/bin/env python3
"""Build windows/windows_files.csv (used by the authors; not needed for evaluation)."""
import sys
sys.dont_write_bytecode = True
import argparse
import collections
import csv
import hashlib
import os
from pathlib import Path
import stat
import struct

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Scripts/Script'))
import round_runner as runner


def classify(path):
    """Recognize a PE signature without assuming a valid header offset."""
    with path.open('rb') as handle:
        head = handle.read(64)
        if len(head) == 64 and head[:2] == b'MZ':
            offset = struct.unpack_from('<I', head, 60)[0]
            if offset <= path.stat().st_size - 4:
                handle.seek(offset)
                if handle.read(4) == b'PE\0\0':
                    return 'pe'
    return 'nls' if path.name.lower().endswith('.nls') else 'other'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('windows', type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    roots = ('System32',) + runner.SYSTEM_ROOT_SUBDIRECTORY_NAMES + runner.SYSTEM_ROOT_SUBTREE_NAMES + (runner.WOW64_SYSTEM_DIRECTORY_NAME,)
    try:
        if not stat.S_ISDIR(args.windows.lstat().st_mode):
            raise ValueError('input must be a real directory')
        files = []
        def walk_error(error):
            raise error
        for parent, dirs, names in os.walk(args.windows, onerror=walk_error):
            for name in dirs + names:
                path = Path(parent) / name
                mode = path.lstat().st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    raise ValueError(f'unsupported file type: {path}')
                if stat.S_ISREG(mode):
                    relative = path.relative_to(args.windows).as_posix()
                    if not relative.isascii() or any(c in relative for c in ',"\r\n'):
                        raise ValueError(f'unsupported CSV path: {relative!r}')
                    files.append(relative)
        counts = collections.Counter()
        used_count = 0
        with args.out.open('w', encoding='utf-8', newline='') as out:
            writer = csv.writer(out, lineterminator='\n')
            writer.writerow(('path', 'size', 'sha256', 'class', 'used'))
            for name in sorted(files):
                path = args.windows / name
                digest = hashlib.sha256()
                with path.open('rb') as handle:
                    for block in iter(lambda: handle.read(1024 * 1024), b''):
                        digest.update(block)
                kind = classify(path)
                used = int(any(name.startswith(root + '/') for root in roots))
                writer.writerow((name, path.stat().st_size, digest.hexdigest(), kind, used))
                counts[kind] += 1
                used_count += used
        print(f'rows={len(files)} used={used_count} ' + ' '.join(f'{k}={counts[k]}' for k in ('pe', 'nls', 'other')))
        return 0
    except (OSError, ValueError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
