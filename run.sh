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
import fcntl
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(sys.argv.pop(1))
sys.path.insert(0, str(ROOT / 'Scripts/Script'))
import explore_async
import explore_drive
from round_runner import samples_dir, UNCATEGORIZED

# API calls to record as <caller>_<callee> module kinds (pe_emulator --api).
API = 'exe_dll,exe_sys,dll_exe,dll_dll,dll_sys,sys_exe,sys_dll,anon_exe,anon_dll,anon_sys'
# Values: execution time limit s, exploration window per sample s, minimum free disk GB.
SETTINGS = {'pfuzzer': (180, 300, 50), 'recent': (300, 300, 50), 'smoke': (60, 60, 5)}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def atomic_json(path, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, encoding='ascii') as handle:
            temporary = Path(handle.name)
            json.dump(data, handle, indent=2)
            handle.write('\n')
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def arguments():
    parser = Parser(prog='./run.sh', description='Run baseline runs, or baseline runs plus exploration, on a sample set.')
    parser.add_argument('mode', choices=('base', 'explore'), help='base: baseline runs only; explore: baseline runs plus exploration')
    parser.add_argument('configuration', choices=tuple(SETTINGS), help='pfuzzer: 587 samples; recent: 500 samples; smoke: two benign Windows programs')
    parser.add_argument('--limit', type=int, metavar='N', help='select the first N targets (N >= 1)')
    parser.add_argument('--sha', action='append', default=[], metavar='PREFIX', help='select by SHA-256 prefix; repeat to select more than one')
    parser.add_argument('--samples', type=Path, metavar='DIR', help='sample root (default: incoming/samples); ignored for smoke')
    parser.add_argument('--out', type=Path, metavar='DIR', help='output folder; use an existing folder to resume')
    parser.add_argument('--workers', type=int, metavar='N', help='worker count (N >= 1; default: max(1, floor(physical cores x share)))')
    parser.add_argument('--share', type=float, default=0.8, metavar='F', help='fraction of CPU cores and memory the run may use (0 < F <= 1; default: 0.8)')
    parser.add_argument('--dry-run', action='store_true', help='print the plan without executing it')
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1 or args.workers is not None and args.workers < 1:
        raise ValueError('--limit and --workers must be at least 1')
    if not 0 < args.share <= 1:
        raise ValueError('--share must be greater than 0 and at most 1')
    return args


def targets(args):
    sources = {}
    if args.configuration == 'smoke':
        windows = ROOT / 'ms/bin/win11-24H2-26100.9457-full/WINDOWS'
        rows = []
        for relative in ('System32/find.exe', 'SysWOW64/cmd.exe'):
            path = windows / relative
            if not path.is_file():
                raise ValueError(f'smoke test program missing: {path}; run ./prepare_windows.sh first')
            sha = digest(path)
            rows.append(dict(set='pfuzzer', sha256=sha, category=UNCATEGORIZED))
            sources[sha] = path
        if args.samples is not None:
            print('WARN: --samples is ignored for smoke')
    else:
        name = 'pfuzzer587.csv' if args.configuration == 'pfuzzer' else 'recent500.csv'
        rows = explore_drive.select_rows(ROOT / 'samples' / name, [])
    return explore_drive.pick_prefixes(rows, args.sha)[:args.limit], sources


def csv_text(rows):
    handle = io.StringIO(newline='')
    writer = csv.DictWriter(handle, fieldnames=('set', 'sha256', 'category'), lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return handle.getvalue()


def steps(args, out, sample_root, paths, jobs, memory):
    timeout, wall, free = SETTINGS[args.configuration]
    common = ['--emulator', str(ROOT / 'bin/pe_emulator'), '--timeout', str(timeout), '--mem', '4G',
              '--mem-total', str(memory), '--log-max', '2G', '--min-free-gb', str(free), '--api', API]
    prefix = [sys.executable, '-B']
    runner = prefix + [str(ROOT / 'Scripts/Script/round_runner.py'), 'run', '--round', '01'] + common
    runner += ['--targets', str(out / 'logs/round01_targets.txt'), '--jobs', str(jobs), '--out-root', str(out / 'runs')]
    explore = prefix + [str(ROOT / 'Scripts/Script/explore_async.py')] + common
    # Tool options below use the paper's settings.
    explore += ['--pilot', str(out / 'targets.csv'), '--samples-root', str(sample_root), '--pick', 'paper',
                '--workers', str(jobs), '--share', str(args.share), '--runs-root', str(out / 'runs'),
                '--out-root', str(out / 'explore')]
    result = [] if args.configuration == 'recent' else [('round01', runner)]
    if args.configuration == 'recent' or args.mode == 'explore':
        result.append(('round02', explore + ['--round', '02', '--budget-s', str(timeout), '--min-run', str(timeout + 1)]))
    if args.mode == 'explore':
        result.append(('round03', explore + ['--round', '03', '--budget-s', '0', '--wall-s', str(wall), '--base-round', '02']))
    return result


def resume(out, configuration, text):
    if (out / 'run.json').is_file():
        data = json.loads((out / 'run.json').read_text())
        if data['configuration'] != configuration or (out / 'targets.csv').read_bytes() != text.encode('ascii'):
            raise ValueError('existing output configuration or targets differ')
        return data
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ValueError('output is not empty and has no run.json')
    return None


def summary(out, data):
    lines = ['# Run summary', '', f"Configuration: {data['configuration']}; mode: {data['mode']}",
             f"Binary SHA-256: {data['binary_sha256'][:12]}", '', '| Step | Exit | Seconds | Tool `done:` line |',
             '| --- | --- | --- | --- |']
    for session in data['sessions']:
        for step in session['steps']:
            done = step.get('done', '')
            path = out / 'logs' / (step['name'] + '.out')
            if 'done' not in step and path.is_file():
                with path.open(errors='replace') as handle:
                    for line in handle:
                        if line.startswith('done:'):
                            done = line.strip().replace('|', '\\|')
            step['done'] = done
            lines.append(f"| {step['name']} | {step.get('exit', '')} | {step.get('seconds', '')} | {done} |")
    runner = out / 'runs/round01/runner.json'
    if runner.is_file():
        lines += ['', 'round01 counts: ' + json.dumps(json.loads(runner.read_text()).get('counts', {}), sort_keys=True)]
    for name in ('round02', 'round03'):
        folder = out / 'explore' / name
        path = folder / 'async-p-samples.csv'
        if not path.is_file():
            continue
        with path.open(newline='') as handle:
            rows = list(csv.DictReader(handle))
        lines += ['', name + ' samples by end reason: ' + json.dumps(dict(collections.Counter(r['end'] for r in rows)), sort_keys=True)]
        records = folder / 'async-p.csv'
        with records.open(newline='') if records.is_file() else io.StringIO() as handle:
            count = sum(1 for _ in csv.DictReader(handle))
        lines.append(f'{name} executions: {count}')
        if name == 'round03':
            lines.append('round03 baseline source (base_from): ' + json.dumps(dict(collections.Counter(r.get('base_from', '') for r in rows)), sort_keys=True))
    (out / 'SUMMARY.md').write_text('\n'.join(lines) + '\n', encoding='ascii', errors='backslashreplace')


def execute(out, name, argv):
    start, interrupted = time.monotonic(), False
    with (out / 'logs' / (name + '.out')).open('w') as stdout, (out / 'logs' / (name + '.err')).open('w') as stderr:
        try:
            child = subprocess.Popen(argv, stdout=stdout, stderr=stderr, start_new_session=True, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
        except OSError as error:
            print(str(error), file=stderr)
            return 127, time.monotonic() - start
        try:
            code = child.wait()
        except KeyboardInterrupt:
            interrupted = True
            previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                code = child.wait()
            finally:
                signal.signal(signal.SIGINT, previous)
    return 130 if interrupted else code, round(time.monotonic() - start, 3)


def run(args, out, rows, sources, sample_root, paths, plan, binary, cores, total, jobs, memory, text):
    (ROOT / 'results').mkdir(exist_ok=True)
    with (ROOT / 'results/.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('another run.sh is already running in this artifact folder') from None
        data = resume(out, args.configuration, text)
        out.mkdir(parents=True, exist_ok=True)
        (out / 'logs').mkdir(exist_ok=True)
        if data is None:
            try:
                rev = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True)
                revision = rev.stdout.strip() if rev.returncode == 0 else None
            except OSError:
                revision = None
            timeout, wall, free = SETTINGS[args.configuration]
            data = dict(configuration=args.configuration, settings=dict(timeout=timeout, wall=wall, min_free_gb=free),
                        target_count=len(rows), targets_sha256=hashlib.sha256(text.encode('ascii')).hexdigest(),
                        binary_sha256=binary, artifact_rev=revision,
                        host=dict(os=platform.freedesktop_os_release().get('PRETTY_NAME'), kernel=platform.release(),
                                  physical_cores=cores, MemTotal=total), sessions=[])
            (out / 'targets.csv').write_text(text, encoding='ascii')
        if sources:
            for row, path in zip(rows, paths):
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(sources[row['sha256']], path)
        (out / 'logs/round01_targets.txt').write_text(''.join(f"{r['set']},{p}\n" for r, p in zip(rows, paths)), encoding='utf-8')
        data['mode'] = args.mode
        options = {key: str(value) if isinstance(value, Path) else value for key, value in vars(args).items()}
        session = dict(mode=args.mode, options=options, jobs=jobs, mem_total=memory, start=utc(), steps=[])
        data['sessions'].append(session)
        atomic_json(out / 'run.json', data)
        code = 0
        for name, argv in plan:
            step = dict(name=name, argv=argv, start=utc())
            session['steps'].append(step)
            atomic_json(out / 'run.json', data)
            with (out / 'logs/run.log').open('a') as log:
                log.write(f'{utc()} start {name}: {shlex.join(argv)}\n')
            code, seconds = execute(out, name, argv)
            step.update(exit=code, seconds=seconds, end=utc())
            with (out / 'logs/run.log').open('a') as log:
                log.write(f'{utc()} end {name}: exit={code}\n')
            atomic_json(out / 'run.json', data)
            summary(out, data)
            if code:
                break
        session.update(exit=code, end=utc())
        atomic_json(out / 'run.json', data)
        summary(out, data)
        print(f'FAIL: step {name} exit {code}; see {out}/logs' if code else f'OK: results in {out}')
        return 130 if code in (130, -signal.SIGINT) else 1 if code else 0


def main():
    args = arguments()
    emulator = ROOT / 'bin/pe_emulator'
    if not emulator.is_file() or not os.access(emulator, os.X_OK):
        raise ValueError('bin/pe_emulator must be executable')
    binary = digest(emulator)
    pinned = re.search(r'^SHA-256:\s*([0-9a-f]{64})\s*$', (ROOT / 'PINNED.txt').read_text(), re.M)
    if pinned is None or binary != pinned.group(1):
        raise ValueError('bin/pe_emulator SHA-256 does not match PINNED.txt')
    if not (ROOT / 'bin/CMakeCache.txt').is_file():
        raise ValueError('run ./prepare_windows.sh first')
    rows, sources = targets(args)
    out = (args.out or ROOT / 'results' / (args.configuration + '-' + args.mode + '-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))).resolve()
    sample_root = out / 'smoke_samples' if sources else (args.samples or ROOT / 'incoming/samples').resolve()
    paths = [Path(samples_dir(sample_root, r['set'])) / (r['sha256'] + '.exe') for r in rows]
    missing = [r['sha256'] for r, p in zip(rows, paths) if not sources and not p.is_file()]
    if missing:
        message = f'{len(missing)} samples missing; use samples/check_samples.sh; first 5: ' + ', '.join(map(str, missing[:5]))
        if not args.dry_run:
            raise ValueError(message)
        print('WARN: ' + message)
    cores, (total, _) = explore_async.physical_cores(), explore_async.read_meminfo()
    jobs, memory = args.workers or max(1, math.floor(cores * args.share)), int(args.share * total)
    plan = steps(args, out, sample_root, paths, jobs, memory)
    text = csv_text(rows)
    resume(out, args.configuration, text)
    if args.dry_run:
        print(f'configuration={args.configuration} mode={args.mode} targets={len(rows)} jobs={jobs} mem_total={memory}')
        for row in rows:
            print(f"target: {row['set']},{row['sha256']},{row['category']}")
        for name, argv in plan:
            print(name + ': ' + shlex.join(argv))
        return 0
    return run(args, out, rows, sources, sample_root, paths, plan, binary, cores, total, jobs, memory, text)


try:
    sys.exit(main())
except (OSError, ValueError, KeyError, TypeError) as error:
    print(f'FAIL: {error}', file=sys.stderr)
    sys.exit(2)
PYCODE
