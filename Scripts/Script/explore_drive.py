#!/usr/bin/env python3
"""기준 로그에서 규칙 하나짜리 탐색 정책을 만들고 실행·평가한다.

python3 -B Script/explore_drive.py --round 90 --emulator E
계획 = _workspace/00_planner/BM07_explore-drive.md · 설계 explore20.md X5.
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
"""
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

# [추측] 도구 규칙 — D199 (BM07): X2 표 그대로 (Src/nt/ExplorePolicy.cpp:18 ~ :21).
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
    """pilot 전체를 검사한 뒤 앞부분에 맞는 행을 원래 차례로 낸다."""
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
    """앞부분을 검사하고 원래 차례로 선택한 줄을 낸다."""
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
    """폴더 묶음의 샘플 줄을 이름 차례로 고른다."""
    rows = [dict(set=set_name, sha256=os.path.basename(path)[:-4],
                 category=round_runner.UNCATEGORIZED)
            for _, path in round_runner.folder_targets(samples_root, set_name)]
    return pick_prefixes(rows, prefixes)


def drive_rows(args):
    """폴더 묶음 지정이 있으면 pilot 대신 원본 폴더를 읽는다."""
    if args.set:
        return folder_rows(args.samples_root, args.set, args.sha)
    return select_rows(args.pilot, args.sha)


def usable_target(text):
    """빈 대상·제어 글자·UTF-8로 못 쓰는 대상을 거른다."""
    if not isinstance(text, str) or not text or any(ord(char) < 32 for char in text):
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def scan_candidates(lines):
    """모든 호출의 본 수를 세고 첫 적격 자리만 고른다."""
    counts, done, retired = collections.Counter(), set(), set()
    candidates, skipped = [], 0
    # [추측] 도구 규칙 — D199 (BM07): B 첫 은퇴 뒤 자리, F 은퇴 로그 판정 (32 비트 pid 포함 — BX04Wa), G 대상 거르기.
    # Src/nt/ExplorePolicy.cpp:524 ~ :545 본 수·글 비교, Src/nt/Syscall.cpp:1198 ~ :1202 적격.
    # Src/ntdll/LdrInit.cpp:7515 ~ :7516 은퇴, ext/cppcore/Src/300_Formatter/JSONFunctions.cpp:28 ~ :29.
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
    """기준 meta와 로그를 검사하고 후보 또는 실패 칸을 낸다."""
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
    """샘플 하나의 전체 후보 수와 상한 안 후보를 낸다."""
    set_name, sha, sample_dir, cap = task
    base, candidates, skipped = read_base(sample_dir, set_name, sha)
    return (base, len(candidates), skipped, candidates[:cap]) if base == "ok" else (base, None, None, [])


def policy_name(index, cap):
    """상한 자릿수에 맞춘 정책 이름을 낸다."""
    return f"f{index:0{len(str(cap))}d}"


def policy_text(policy_id, rules):
    """대상 글을 날 UTF-8로 보존하는 정책 JSON을 낸다."""
    return json.dumps({"id": policy_id, "rules": rules}, ensure_ascii=False, separators=(",", ":")) + "\n"


def exe_path(samples_root, set_name, sha):
    """원본 샘플의 절대 경로를 낸다."""
    return os.path.join(round_runner.samples_dir(os.path.abspath(samples_root), set_name), sha + ".exe")


def policy_path(round_dir, sha, policy_id):
    """공용 빈 정책과 샘플별 규칙 정책 경로를 낸다."""
    folder = os.path.join(round_dir, "policies")
    if policy_id not in (BASE_ID, CONTROL_ID):
        folder = os.path.join(folder, sha)
    return os.path.join(folder, policy_id + ".json")


def job_line(row, round_dir, samples_root, policy_id):
    """실행기가 읽는 작업 한 줄을 낸다."""
    return (f"{row['set']},{exe_path(samples_root, row['set'], row['sha256'])},"
            f"{policy_path(round_dir, row['sha256'], policy_id)}\n")


def base_jobs(rows, round_dir, samples_root):
    """샘플마다 기준 다음 대조 작업을 놓는다."""
    return "".join(job_line(row, round_dir, samples_root, policy) for row in rows
                   for policy in (BASE_ID, CONTROL_ID))


def rule_jobs(rows, ids, round_dir, samples_root):
    """샘플마다 같은 번째 정책을 돌아가며 놓는다."""
    # [추측] 도구 규칙 — D199 (BM07): A 물결 경계 없이 실행기 K, 작업만 돌아가며 놓는다.
    return "".join(job_line(row, round_dir, samples_root, ids[row["sha256"]][wave])
                   for wave in range(max((len(value) for value in ids.values()), default=0))
                   for row in rows if wave < len(ids[row["sha256"]]))


def runner_argv(args, jobs_path):
    """준 한도만 공용 실행기 인자에 덧붙인다."""
    argv = ["explore", "--round", args.round, "--emulator", args.emulator, "--targets", jobs_path,
            "--out-root", args.runs_root, "--per-sample", str(args.per_sample)]
    for option, key in LIMITS:
        value = getattr(args, key)
        if value is not None:
            argv.extend((option, str(value)))
    return argv


def settings(args):
    """실험 결과를 바꾸는 여섯 설정을 낸다."""
    return dict(emulator_sha256=round_runner.file_sha256(args.emulator), cap=args.cap, api=args.api,
                timeout=args.timeout, mem=args.mem, log_max=args.log_max)


def guard_settings(path, expected):
    """기존 설정을 못 읽거나 값이 다르면 쓰기 전에 거부한다."""
    # [추측] 도구 규칙 — D199 (BM07): J drive.json으로 판·상한이 섞이는 것을 막는다.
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
    """빈 정책 둘과 기준 작업 목록을 쓴다."""
    os.makedirs(os.path.join(round_dir, "policies"), exist_ok=True)
    for policy in (BASE_ID, CONTROL_ID):
        rc.write_text_atomic(policy_path(round_dir, "", policy), policy_text(policy, []))
    jobs_path = os.path.join(round_dir, "jobs-base.txt")
    rc.write_text_atomic(jobs_path, base_jobs(rows, round_dir, args.samples_root))
    return jobs_path


def scan_rows(rows, args, round_dir):
    """pilot 차례를 보존해 기준 로그들을 읽는다."""
    tasks = [(row["set"], row["sha256"], os.path.join(round_dir, row["set"], row["sha256"], BASE_ID), args.cap)
             for row in rows]
    if args.scan_jobs == 1:
        return list(map(scan_sample, tasks))
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.scan_jobs) as pool:
        return list(pool.map(scan_sample, tasks))


def write_policies(row, picked, cap, round_dir):
    """한 샘플의 정책을 쓰고 CSV 행들을 낸다."""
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
    """정책 파일 뒤에 요약 둘과 규칙 작업 목록을 쓴다."""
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
    """설정 검사부터 기준·규칙 실행과 평가까지 순서대로 잇는다."""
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
    """1 이상 정수만 인자로 받는다."""
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def parse_args(argv):
    """드라이버 옵션과 실행기에 넘길 한도를 읽는다."""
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
    """입력·파일 오류는 종료 2로 알린다."""
    args = parse_args(argv)
    try:
        return run(args)
    except (ValueError, OSError) as error:
        print(f"explore_drive: {error}", file=sys.stderr)
        return round_runner.EXIT_START


if __name__ == "__main__":
    sys.exit(main())
