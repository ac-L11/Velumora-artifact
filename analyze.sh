#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
PY=${PYTHON:-"$ROOT/.venv/bin/python"}
if [[ -z ${PYTHON:-} && ! -x "$PY" ]]; then PY=python3; fi
"$PY" -B -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 2)' || { echo 'FAIL: Python >= 3.10 required' >&2; exit 2; }
export PYTHONDONTWRITEBYTECODE=1
exec "$PY" -B - "$ROOT" "$@" <<'PYCODE'
import argparse
import collections
import csv
import datetime
import json
import math
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile

ROOT = Path(sys.argv.pop(1))
sys.path.insert(0, str(ROOT / 'Scripts/Script'))
from explore_async import physical_cores

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def atomic_json(path, data):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, encoding='ascii') as handle:
        json.dump(data, handle, indent=2)
        handle.write('\n')
    os.replace(handle.name, path)

def arguments():
    parser = Parser(prog='./analyze.sh', description='Compare an `explore pfuzzer` results folder with the published PFUZZER results.',
                    epilog='If run.sh rewrites SUMMARY.md, rerun ./analyze.sh to restore the section (reuses compare/).')
    parser.add_argument('results_dir', type=Path, help='completed explore pfuzzer results folder')
    parser.add_argument('--jobs', type=int, default=max(1, math.floor(physical_cores() * 0.8)), metavar='N', help='parallel jobs (N >= 1; default: max(1, floor(physical cores x 0.8)))')
    args = parser.parse_args()
    if args.jobs < 1:
        raise ValueError('--jobs must be at least 1')
    return args

def pfuzzer_revision():
    if not (ROOT / 'PINNED.txt').is_file():
        raise ValueError('PFUZZER entry missing in PINNED.txt; restore it with git checkout -- PINNED.txt')
    lines = (ROOT / 'PINNED.txt').read_text().splitlines()
    prefix = 'PFUZZER dataset and results: '
    for index, line in enumerate(lines[:-1]):
        if line.startswith(prefix):
            match = re.fullmatch(r'Commit: ([0-9a-fA-F]{40})', lines[index + 1])
            if line[len(prefix):] and match:
                return match[1].lower()
            break
    raise ValueError('PFUZZER entry missing in PINNED.txt; restore it with git checkout -- PINNED.txt')

def check_pfuzzer():
    revision = pfuzzer_revision()
    folder = ROOT / 'third_party/pfuzzer'
    if not (folder / '.git').exists() or not (folder / 'samples').is_dir():
        raise ValueError('PFUZZER data missing; run ./setup.sh first')
    head = subprocess.run(['git', '-C', str(folder), 'rev-parse', 'HEAD'], capture_output=True, text=True)
    if head.returncode or head.stdout.strip() != revision:
        raise ValueError('PFUZZER commit mismatched; run ./setup.sh first')
    return revision

def check_results(out, data):
    exits = {step['name']: step.get('exit') for session in data.get('sessions', [])
             for step in session.get('steps', [])}
    if any(exits.get(name) != 0 for name in ('round01', 'round03')) or not all(
            (out / path).is_dir() for path in ('runs/round01/pfuzzer', 'runs/round03')):
        raise ValueError('run ./run.sh explore pfuzzer to completion first')


def execute(out, argv, jobs, revision):
    logs = out / 'logs'
    logs.mkdir(exist_ok=True)
    start = utc()
    with (logs / 'run.log').open('a') as log:
        log.write(f'{start} start compare: {shlex.join(argv)}\n')
    with (logs / 'compare.out').open('w') as stdout, (logs / 'compare.err').open('w') as stderr:
        child = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = child.wait()
        except KeyboardInterrupt:
            previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                child.wait()
            finally:
                signal.signal(signal.SIGINT, previous)
            code = 130
    end = utc()
    with (logs / 'run.log').open('a') as log:
        log.write(f'{end} end compare: exit={code}\n')
    if code:
        print(f'FAIL: compare exit {code}; see {out}/logs', file=sys.stderr)
        return 130 if code in (130, -signal.SIGINT) else 1
    atomic_json(logs / 'compare.json', dict(argv=argv, jobs=jobs, pfuzzer_commit=revision, start=start, end=end, exit=code))
    return 0


def summary(out, revision, targets):
    with (out / 'compare/standing.csv').open(newline='') as handle:
        rows = list(csv.DictReader(handle))
    compared = str(len(rows)) if targets is None else f'{len(rows)} of {targets} targets'
    short = targets is not None and len(rows) < targets
    lines = ['## PFUZZER comparison', '', f'PFUZZER commit: {revision[:12]}',
             'Baseline: `runs/round01`; exploration: `runs/round03`.',
             f'Compared samples: {compared}. Tool output: `compare/`.', '',
             '| Counting rule | Win | Tie | Both zero | Loss | Our items | Their items |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for rule, ours, theirs in (('standing', 'ours_total', 'theirs_total'),
                               ('standing_copy', 'ours_total_copy', 'theirs_total'),
                               ('standing_fold', 'ours_total_fold', 'theirs_total_fold')):
        counts = collections.Counter(row[rule] for row in rows)
        if counts.keys() - {'win', 'tie', 'both0', 'lose'}:
            raise ValueError(f'invalid {rule} result in compare/standing.csv')
        values = [counts[key] for key in ('win', 'tie', 'both0', 'lose')]
        values += [sum(int(row[key]) for row in rows) for key in (ours, theirs)]
        lines.append('| ' + {'standing': 'Baseline and exploration', 'standing_copy': 'Plus self-copy child processes', 'standing_fold': 'Plus folded address variants'}[rule] + ' | ' + ' | '.join(map(str, values)) + ' |')
    lines += ['', 'Item: an API call that PFUZZER tracks (API name and the low 16 bits of its call address) or a persistence registry key, as in PFUZZER findings.',
              'Win/Tie/Loss: per-sample item counts from our baseline and exploration versus PFUZZER baseline and fuzzing findings; Both zero: both counts are zero.',
              'Self-copy: also counts calls from child processes running a copy of the sample.',
              'Folded: combines items differing only in call address on both sides; the third row includes the second.',
              'Per-sample results: compare/standing.csv (standing, standing_copy, standing_fold).', '']
    if short:
        lines += [f'Warning: {len(rows)} of {targets} targets compared; see compare/summary.md (missing or unreadable logs).', '']
    path = out / 'SUMMARY.md'
    original = path.read_text() if path.exists() else ''
    original = re.split(r'^## PFUZZER comparison\s*$', original, maxsplit=1, flags=re.M)[0]
    path.write_text(original.rstrip() + '\n\n' + '\n'.join(lines), encoding='ascii', errors='backslashreplace')
    return len(rows) if short else None

def main():
    args = arguments()
    out = args.results_dir.resolve()
    if not (out / 'run.json').is_file():
        raise ValueError('not a run.sh results folder')
    data = json.loads((out / 'run.json').read_text())
    configuration = data['configuration']
    if configuration != 'pfuzzer':
        print(f"NOTE: no PFUZZER records for configuration '{configuration}'; nothing to compare.")
        return 0
    check_results(out, data)
    revision = check_pfuzzer()
    if (out / 'compare').exists():
        if not (out / 'logs/compare.json').is_file():
            raise ValueError('incomplete compare/ from an earlier attempt; move it aside and rerun')
        print('compare/ exists; reusing')
    else:
        argv = [sys.executable, '-B', str(ROOT / 'Scripts/Script/pfuzzer_compare.py'),
                '--base', str(out / 'runs/round01'), '--explore', str(out / 'runs/round03'),
                '--jobs', str(args.jobs), '--notes', str(ROOT / 'third_party/pfuzzer/samples'),
                '--vocab', str(ROOT / 'Scripts/event_schema/behavior_vocab.tsv'), '--out', str(out / 'compare')]
        code = execute(out, argv, args.jobs, revision)
        if code:
            return code
    short = summary(out, revision, data.get('target_count'))
    if short is not None:
        print(f"WARN: compared {short} of {data['target_count']} targets; see {out}/compare/summary.md")
        return 1
    print(f'OK: comparison in {out}/compare')
    return 0


try:
    sys.exit(main())
except (OSError, ValueError, KeyError, TypeError) as error:
    print(f'FAIL: {error}', file=sys.stderr)
    sys.exit(2)
except KeyboardInterrupt:
    sys.exit(130)
PYCODE
