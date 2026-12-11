#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
PY=${PYTHON:-"$ROOT/.venv/bin/python"}
if [[ -z ${PYTHON:-} && ! -x "$PY" ]]; then PY=python3; fi
"$PY" -B -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 2)' || { echo 'FAIL: Python >= 3.10 required' >&2; exit 2; }
exec "$PY" -B - "$ROOT" "$@" <<'PYCODE'
import argparse
import collections
import csv
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile

ROOT = Path(sys.argv.pop(1))
sys.path.insert(0, str(ROOT / 'Scripts/Script'))
from round_runner import ALL_SETS, samples_dir


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def digest(path):
    with path.open('rb') as handle:
        return hash_stream(handle)


def hash_stream(handle):
    value = hashlib.sha256()
    for block in iter(lambda: handle.read(1024 * 1024), b''):
        value.update(block)
    return value.hexdigest()


def read_lists(paths):
    lists, seen = [], {}
    for path in paths:
        with path.open(encoding='utf-8', newline='') as handle:
            reader = csv.DictReader(handle)
            if not {'set', 'sha256', 'category'} <= set(reader.fieldnames or ()):
                raise ValueError(f'invalid list columns: {path}')
            rows = list(reader)
        for row in rows:
            sha = row['sha256'] or ''
            if row['set'] not in ALL_SETS or not re.fullmatch('[0-9a-f]{64}', sha):
                raise ValueError(f'invalid list row: {path}')
            if sha in seen:
                raise ValueError(f'duplicate sha256: {sha}')
            seen[sha] = row['set']
        lists.append((path, rows))
    return lists, seen


def extract(archive, root, selected, problems):
    counts = collections.Counter()
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            counts['members'] += 1
            name = member.filename.replace('\\', '/').rsplit('/', 1)[-1]
            if not re.fullmatch(r'[0-9a-fA-F]{64}\.exe', name) or name[:-4].lower() not in selected:
                counts['rejected'] += 1
                continue
            sha = name[:-4].lower()
            folder = Path(samples_dir(root, selected[sha]))
            target = folder / (sha + '.exe')
            if target.is_file() and digest(target) == sha:
                counts['kept'] += 1
                continue
            folder.mkdir(parents=True, exist_ok=True)
            temporary = None
            try:
                with bundle.open(member, pwd=b'infected') as source:
                    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as output:
                        temporary = Path(output.name)
                        value = hashlib.sha256()
                        for block in iter(lambda: source.read(1024 * 1024), b''):
                            value.update(block)
                            output.write(block)
                if value.hexdigest() != sha:
                    counts['bad'] += 1
                    problems.append(f'zip hash mismatch: {sha}')
                else:
                    temporary.chmod(0o644)
                    os.replace(temporary, target)
                    counts['extracted'] += 1
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
    print('zip: ' + ' '.join(f'{k}={counts[k]}' for k in ('members', 'extracted', 'kept', 'rejected', 'bad')))
    return counts['bad']


def main():
    parser = Parser(prog='samples/check_samples.sh', description='Verify listed samples; optionally import a ZIP archive with traditional PKWARE encryption (ZipCrypto).')
    parser.add_argument('--zip', type=Path, metavar='FILE', help='import an archive (password: infected), then verify')
    parser.add_argument('--samples', type=Path, default=ROOT / 'incoming/samples', metavar='DIR', help='sample root (default: incoming/samples)')
    parser.add_argument('--list', type=Path, action='append', metavar='CSV', help='list to check; repeat for multiple lists (default: pfuzzer587.csv and recent500.csv)')
    args = parser.parse_args()
    paths = args.list or [ROOT / 'samples/pfuzzer587.csv', ROOT / 'samples/recent500.csv']
    lists, selected = read_lists(paths)
    problems, issues = [], 0
    if args.zip:
        try:
            issues += extract(args.zip, args.samples, selected, problems)
        except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as error:
            raise ValueError(f'{error}; extract with 7-Zip (7z), then rerun without --zip') from error
    for path, rows in lists:
        counts = collections.Counter()
        for row in rows:
            target = Path(samples_dir(args.samples, row['set'])) / (row['sha256'] + '.exe')
            status = 'missing' if not target.is_file() else 'present' if digest(target) == row['sha256'] else 'bad'
            counts[status] += 1
            if status != 'present':
                problems.append(f"{status}: {row['set']} {row['sha256']}")
        print(f'{path}: listed={len(rows)} present={counts["present"]} missing={counts["missing"]} bad={counts["bad"]}')
        issues += counts['missing'] + counts['bad']
    for problem in problems[:10]:
        print(problem)
    print('WARN: missing or bad samples' if issues else 'OK')
    return 1 if issues else 0


try:
    sys.exit(main())
except (OSError, ValueError, zipfile.LargeZipFile) as error:
    print(f'FAIL: {error}', file=sys.stderr)
    sys.exit(2)
PYCODE
