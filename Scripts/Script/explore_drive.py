#!/usr/bin/env python3
"""Build single-rule exploration policies from baseline logs, then run and evaluate them."""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import concurrent.futures
import csv
import itertools
import json
import os
import re

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import explore_eval
import round_classify as rc
import round_runner

SYSCALLS = ("NtOpenKey", "NtOpenKeyEx", "NtQueryAttributesFile", "NtOpenFile")
RETIRE_FN = "LdrpInitializeProcess"
BASE_ID = "empty"
CONTROL_ID = "empty2"
DRIVE_COLUMNS = ("set", "sha256", "category", "base", "candidates", "skipped", "policies")
POLICY_COLUMNS = ("set", "sha256", "policy", "syscall", "target", "nth", "seq", "pid")
LIMITS = (("--jobs", "jobs"), ("--timeout", "timeout"), ("--mem", "mem"), ("--mem-total", "mem_total"),
          ("--log-max", "log_max"), ("--min-free-gb", "min_free_gb"), ("--api", "api"))
LINE_FILTER = re.compile(rb"NtOpenKey|NtOpenFile|NtQueryAttributesFile|LdrpInitializeProcess")


def select_rows(pilot_path, prefixes):
    with open(pilot_path, encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        if not {"set", "sha256", "category"} <= set(reader.fieldnames or ()):
            raise ValueError("pilot columns missing")
        rows = [{key: row.get(key) for key in ("set", "sha256", "category")} for row in reader]
    for row in rows:
        if (row["set"] not in round_runner.ALL_SETS or row["category"] is None
                or re.fullmatch(r"[0-9a-f]{64}", row["sha256"] or "") is None):
            raise ValueError("invalid pilot row")
    return pick_prefixes(rows, prefixes)


def pick_prefixes(rows, prefixes):
    if not prefixes:
        return rows
    selected = set()
    for prefix in prefixes:
        if re.fullmatch(r"[0-9a-f]{12,64}", prefix) is None:
            raise ValueError(f"invalid sha prefix: {prefix}")
        matches = [i for i, row in enumerate(rows) if row["sha256"].startswith(prefix)]
        if len(matches) != 1:
            raise ValueError(f"sha prefix must match one row: {prefix}")
        selected.add(matches[0])
    return [row for i, row in enumerate(rows) if i in selected]


def folder_rows(samples_root, set_name, prefixes):
    rows = [dict(set=set_name, sha256=os.path.basename(path)[:-4],
                 category=round_runner.UNCATEGORIZED)
            for _, path in round_runner.folder_targets(samples_root, set_name)]
    return pick_prefixes(rows, prefixes)


def drive_rows(args):
    if args.set:
        return folder_rows(args.samples_root, args.set, args.sha)
    return select_rows(args.pilot, args.sha)


def usable_target(text):
    if not isinstance(text, str) or not text or any(ord(char) < 32 for char in text):
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def scan_candidates(lines):
    counts, done, retired = collections.Counter(), set(), set()
    candidates, skipped = [], 0
    for line in lines:
        if not LINE_FILTER.search(line):
            continue
        event = explore_eval.parse_event(line)
        if event is None:
            continue
        pid, kind, name = event.get("pid"), event.get("ev"), event.get("name")
        if kind == "phase" and event.get("fn") == RETIRE_FN and pid is not None:
            retired.add(pid)
        target = event.get("obj_name")
        if kind != "syscall" or name not in SYSCALLS or not isinstance(target, str):
            continue
        key = (name, target)
        counts[key] += 1
        if pid not in retired or key in done:
            continue
        done.add(key)
        if usable_target(target):
            candidates.append((name, target, counts[key], event.get("seq"), pid))
        else:
            skipped += 1
    return candidates, skipped


def read_base(sample_dir, set_name, sha):
    meta, error = rc.load_meta(sample_dir, sha, set_name)
    if error is not None:
        return "meta", [], None
    if not isinstance(meta.get("policy"), dict) or meta["policy"].get("id") != BASE_ID:
        return "policy", [], None
    try:
        file = round_runner.open_box_log(os.path.join(sample_dir, "events.jsonl"))
        if file is None:
            return "events", [], None
        with file:
            lines = iter(file)
            first = next(lines, None)
            if first is None:
                return "events", [], None
            candidates, skipped = scan_candidates(itertools.chain((first,), lines))
    except (ValueError, OSError, round_runner.LogUnpackError):
        return "events", [], None
    return "ok", candidates, skipped


def scan_sample(task):
    set_name, sha, sample_dir, cap = task
    base, candidates, skipped = read_base(sample_dir, set_name, sha)
    return (base, len(candidates), skipped, candidates[:cap]) if base == "ok" else (base, None, None, [])


def policy_name(index, cap):
    return f"f{index:0{len(str(cap))}d}"


def policy_text(policy_id, rules):
    return json.dumps({"id": policy_id, "rules": rules}, ensure_ascii=False, separators=(",", ":")) + "\n"


def exe_path(samples_root, set_name, sha):
    return os.path.join(round_runner.samples_dir(os.path.abspath(samples_root), set_name), sha + ".exe")


def policy_path(round_dir, sha, policy_id):
    folder = os.path.join(round_dir, "policies")
    if policy_id not in (BASE_ID, CONTROL_ID):
        folder = os.path.join(folder, sha)
    return os.path.join(folder, policy_id + ".json")


def job_line(row, round_dir, samples_root, policy_id):
    return (f"{row['set']},{exe_path(samples_root, row['set'], row['sha256'])},"
            f"{policy_path(round_dir, row['sha256'], policy_id)}\n")


def base_jobs(rows, round_dir, samples_root):
    return "".join(job_line(row, round_dir, samples_root, policy) for row in rows
                   for policy in (BASE_ID, CONTROL_ID))


def rule_jobs(rows, ids, round_dir, samples_root):
    return "".join(job_line(row, round_dir, samples_root, ids[row["sha256"]][wave])
                   for wave in range(max((len(value) for value in ids.values()), default=0))
                   for row in rows if wave < len(ids[row["sha256"]]))


def runner_argv(args, jobs_path):
    argv = ["explore", "--round", args.round, "--emulator", args.emulator, "--targets", jobs_path,
            "--out-root", args.runs_root, "--per-sample", str(args.per_sample)]
    for option, key in LIMITS:
        value = getattr(args, key)
        if value is not None:
            argv.extend((option, str(value)))
    return argv


def settings(args):
    return dict(emulator_sha256=round_runner.file_sha256(args.emulator), cap=args.cap, api=args.api,
                timeout=args.timeout, mem=args.mem, log_max=args.log_max)


def guard_settings(path, expected):
    if not os.path.lexists(path):
        return False
    try:
        with open(path, encoding="utf-8") as file:
            actual = json.load(file)
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read drive settings: {path}") from error
    if not isinstance(actual, dict) or actual != expected:
        raise ValueError(f"drive settings mismatch: {path}")
    return True


def write_base(rows, args, round_dir):
    os.makedirs(os.path.join(round_dir, "policies"), exist_ok=True)
    for policy in (BASE_ID, CONTROL_ID):
        rc.write_text_atomic(policy_path(round_dir, "", policy), policy_text(policy, []))
    jobs_path = os.path.join(round_dir, "jobs-base.txt")
    rc.write_text_atomic(jobs_path, base_jobs(rows, round_dir, args.samples_root))
    return jobs_path


def scan_rows(rows, args, round_dir):
    tasks = [(row["set"], row["sha256"], os.path.join(round_dir, row["set"], row["sha256"], BASE_ID), args.cap)
             for row in rows]
    if args.scan_jobs == 1:
        return list(map(scan_sample, tasks))
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.scan_jobs) as pool:
        return list(pool.map(scan_sample, tasks))


def write_policies(row, picked, cap, round_dir):
    output = []
    for index, (syscall, target, nth, seq, pid) in enumerate(picked, 1):
        policy = policy_name(index, cap)
        path = policy_path(round_dir, row["sha256"], policy)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        rule = dict(syscall=syscall, target=target, nth=nth, op="fail")
        rc.write_text_atomic(path, policy_text(policy, [rule]))
        output.append(dict(set=row["set"], sha256=row["sha256"], policy=policy,
                           syscall=syscall, target=target, nth=nth, seq=seq, pid=pid))
    return output


def write_outputs(rows, results, args, round_dir):
    drive, policies, ids = [], [], {}
    for row, (base, total, skipped, picked) in zip(rows, results):
        added = write_policies(row, picked, args.cap, round_dir)
        policies.extend(added)
        ids[row["sha256"]] = [item["policy"] for item in added]
        drive.append(dict(row, base=base, candidates=total if base == "ok" else "",
                          skipped=skipped if base == "ok" else "", policies=len(picked)))
    out = os.path.join(args.out_root, "round" + args.round)
    os.makedirs(out, exist_ok=True)
    for name, columns, data in (("drive", DRIVE_COLUMNS, drive), ("policies", POLICY_COLUMNS, policies)):
        rc.write_text_atomic(os.path.join(out, name + ".csv"), explore_eval.csv_text(columns, data))
    jobs_path = os.path.join(round_dir, "jobs-rules.txt")
    rc.write_text_atomic(jobs_path, rule_jobs(rows, ids, round_dir, args.samples_root))
    return jobs_path, sum(row["base"] == "ok" for row in drive), len(policies), out


def run(args):
    rows = drive_rows(args)
    round_dir = os.path.join(os.path.abspath(args.runs_root), "round" + args.round)
    round_runner.check_round_mode(round_dir, round_runner.MODE_EXPLORE)
    expected = settings(args)
    drive_path = os.path.join(round_dir, "drive.json")
    existed = guard_settings(drive_path, expected)
    jobs_path = write_base(rows, args, round_dir)
    code = round_runner.main(runner_argv(args, jobs_path))
    if not existed and code != round_runner.EXIT_START:
        round_runner.write_json_atomic(drive_path, expected)
    if code != 0:
        return code
    results = scan_rows(rows, args, round_dir)
    jobs_path, base_ok, policies, out = write_outputs(rows, results, args, round_dir)
    if policies:
        code = round_runner.main(runner_argv(args, jobs_path))
        if code != 0:
            return code
    code = explore_eval.main(["--round", args.round, "--runs-root", args.runs_root,
                              "--out-root", args.out_root, "--base", BASE_ID, "--jobs", str(args.scan_jobs)])
    if code != 0:
        return code
    print(f"explore_drive r{args.round}: samples {len(rows)} base_ok {base_ok} policies {policies} → {out}")
    return 0


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=round_runner.round_arg, required=True)
    parser.add_argument("--emulator", required=True)
    parser.add_argument("--set", choices=sorted(round_runner.FOLDER_SETS), default=None)
    parser.add_argument("--pilot", default="lab/explore/pilot.csv")
    parser.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    parser.add_argument("--sha", action="append")
    parser.add_argument("--cap", type=positive_int, default=64)
    parser.add_argument("--scan-jobs", type=positive_int, default=4)
    parser.add_argument("--per-sample", type=round_runner.per_sample_arg, default=1)
    parser.add_argument("--runs-root", default="lab/runs/explore")
    parser.add_argument("--out-root", default="lab/explore")
    for option, key in LIMITS:
        value_type = int if key == "jobs" else float if key in ("timeout", "min_free_gb") else str
        parser.add_argument(option, type=value_type, default=None)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        return run(args)
    except (ValueError, OSError) as error:
        print(f"explore_drive: {error}", file=sys.stderr)
        return round_runner.EXIT_START


if __name__ == "__main__":
    sys.exit(main())
