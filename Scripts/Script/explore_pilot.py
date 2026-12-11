#!/usr/bin/env python3
"""r20 결과에서 탐색 시범 묶음을 고른다.

python3 -B Script/explore_pilot.py --round 20 --out lab/explore/pilot.csv
계획 = _workspace/00_planner/BM01_pilot.md · 설계 explore20.md X0.
"""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import concurrent.futures
import csv
import io
import json
import os
import struct

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import round_classify as rc
import round_pick as rp
import round_runner

# [추측] 도구 규칙 — D142 r · p 의 Win32 부름 (MS Learn 이름) · BM01
PILOT_EXTRA_CALLS = frozenset((
    "CreateProcessA", "CreateProcessW", "CreateProcessAsUserA", "CreateProcessAsUserW", "WinExec",
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "RegSetValueExA", "RegSetValueExW",
    "RegSetValueA", "RegSetValueW", "RegCreateKeyExA", "RegCreateKeyExW"))
# [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
BEHAVIOR_CALLS = (rc.BEH_HTTP_CALLS | rc.BEH_DNS_CALLS | rc.BEH_SOCKET_CALLS | rc.BEH_INJECT_CALLS
                  | rc.BEH_COPY_CALLS | rc.BEH_SCM_CALLS | PILOT_EXTRA_CALLS)
QUESTION_PREFIXES = ("NtQuery", "NtOpen", "NtEnumerate")
KINDS = "EHUdf"
EXCLUSIONS = ("send", "nsi", "c2", "fault_done")


def thunk_names(fd, rva, sections):
    """이름 표를 상한까지 읽어 이름으로 가져온 API를 돌려준다."""
    # MS Learn PE Format 참고 — docs/pe-format.md:50 ~ :54
    names = set()
    for index in range(4096):
        value = struct.unpack("<Q", os.pread(fd, 8, rp.rva_offset(rva + index * 8, sections)))[0]
        if not value:
            break
        if value & (1 << 63):
            continue
        data = os.pread(fd, 256, rp.rva_offset((value & 0x7fffffff) + 2, sections))
        if len(data) != 256 and b"\0" not in data:
            raise struct.error("short import name")
        names.add(data.split(b"\0", 1)[0].decode("latin-1"))
    return names


def descriptor_names(fd, rva, sections):
    """서술자마다 이름 표를 읽고 API 이름을 합친다."""
    # MS Learn PE Format 참고 — docs/pe-format.md:50 ~ :54
    names = set()
    for index in range(1024):
        data = os.pread(fd, 20, rp.rva_offset(rva + index * 20, sections))
        original, _, _, name, first = struct.unpack("<IIIII", data)
        if not name:
            break
        names.update(thunk_names(fd, original or first, sections))
    return names


def pe_imports(fd):
    """PE32+ 머리와 구역 표를 검사하고 import 이름을 읽는다."""
    # MS Learn PE Format 참고 — docs/pe-format.md:50 ~ :54
    header = rp.pe_header(fd)
    if header is None:
        raise ValueError("unreadable PE header")
    _, _, _, _, offset, nsec, optsz, pe, directory, nrva = header
    if struct.unpack_from("<H", pe, 24)[0] != 0x20b:
        raise ValueError("not PE32+")
    data = os.pread(fd, nsec * 40, offset + 24 + optsz)
    if len(data) != nsec * 40:
        raise struct.error("short section table")
    sections = [struct.unpack_from("<IIII", data, index * 40 + 8) for index in range(nsec)]
    if nrva <= 1:
        return set()
    rva = struct.unpack_from("<I", pe, directory + 8)[0]
    return descriptor_names(fd, rva, sections) if rva else set()


def read_imports(path):
    """읽기 전용 fd를 꼭 닫고 실패를 별도로 돌려준다."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            return pe_imports(fd), False
        finally:
            os.close(fd)
    except (OSError, ValueError, struct.error):
        return set(), True


def log_events(file):
    """깨진 JSON 줄과 사전이 아닌 줄을 건너뛴다."""
    for line in file:
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(event, dict):
            yield event


def scan_events(file):
    """루트 진입 창의 질문과 전체 프로세스의 API를 센다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    root, entered, ended = None, False, False
    calls, questions, points, called = 0, 0, set(), set()
    for event in log_events(file):
        pid, ev = rc.text_field(event, "pid"), event.get("ev")
        if root is None and pid:
            root = pid
        if ev == "api_call":
            called.add(rc.api_name(rc.text_field(event, "fn") or ""))
        if root is None or pid != root or ended:
            continue
        if ev == "process_exit":
            ended = True
        elif ev == "entry":
            entered = True
        elif entered and ev == "syscall":
            calls += 1
            name = rc.text_field(event, "name") or ""
            if name.startswith(QUESTION_PREFIXES):
                questions += 1
                points.add((name, rc.text_field(event, "obj_name") or ""))
    return calls, questions, len(points), called


def scan_done(task):
    """done 하나의 로그와 import를 읽어 E·U 표를 채운다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    row, round_dir, samples_root = task
    row = dict(row, env_end=0, entry_syscalls=0, question_points=0, uncalled_beh="",
               log_missing=0, imports_unreadable=0)
    file = round_runner.open_box_log(os.path.join(round_dir, "malware", row["sha256"], "events.jsonl"))
    if file is None:
        row["log_missing"] = 1
        return row
    with file:
        calls, questions, points, called = scan_events(file)
    row.update(env_end=int(calls <= rc.DONE_BUSY_SYSCALLS and questions > 0),
               entry_syscalls=calls, question_points=points)
    path = os.path.join(samples_root, round_runner.SET_DIRS["malware"], "samples", row["sha256"] + ".exe")
    imports, failed = read_imports(path)
    row.update(uncalled_beh=";".join(sorted((imports & BEHAVIOR_CALLS) - called)), imports_unreadable=int(failed))
    return row


def load_inputs(args):
    """쓰기 전에 결과·분류·채점의 연결과 필수 값을 검사한다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    column = f"r{args.round}_bottleneck"
    result = rc.load_result(args.csv, ("sha256", "set", column))
    problems = []
    classified = rc.load_classify(args.classify, problems)
    if classified is None or problems:
        raise rc.ApplyInputError("; ".join(problems))
    classify = {(row["sha256"], row["set"]): row for row in classified}
    grade = {(row["sha256"], row["set"]): row for row in rc.load_grade(os.path.join(args.round_dir, "grade.csv"))}
    categories = round_runner.sample_categories(args.samples_root, "malware")
    rows = []
    for fields in result["rows"][1:]:
        row = {key: fields[index] for key, index in result["col"].items()}
        if row["set"] != "malware":
            continue
        key = row["sha256"], row["set"]
        if key not in classify or key not in grade:
            raise rc.ApplyInputError(f"missing classify or grade row: {key}")
        row.update(beh_try=classify[key]["beh_try"], send=int(classify[key]["winhttp_send_false"]),
                   grade=grade[key]["grade"], category=categories.get(key[0], "UNCATEGORIZED"))
        rows.append(row)
    return rows


def assign_pools(rows, column):
    """제외 조건은 겹쳐 세고 나머지를 done·fill로 나눈다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    counts, done, fill = collections.Counter(), [], []
    for row in rows:
        b = row[column]
        flags = (row["send"] > 0, "nsi_notify_rpc" in b,
                 b.startswith(rc.ARROW.join(("entry", "time_limit", "NtReadFile"))),
                 b == "done" and row["grade"] == "fault")
        counts.update(name for name, flag in zip(EXCLUSIONS, flags) if flag)
        counts["excluded"] += any(flags)
        if any(flags) or row["grade"] != "faithful":
            continue
        if b == "done":
            done.append(row)
        elif b.split(rc.ARROW)[:2] in [["entry", cause] for cause in ("time_limit", "log_limit", "deadlock")]:
            fill.append(row)
    return counts, done, fill


def row_marks(row):
    """done 줄이 가진 표를 E·H·U 차례로 돌려준다."""
    return "".join(kind for kind, flag in zip("EHU", (row["env_end"], row["beh_try"], row["uncalled_beh"])) if flag)


def pick_category(done, fill, limit):
    """E→H→U를 순환한 뒤 표 없는 done과 fill로 채운다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    queues = {kind: collections.deque(row for row in sorted(done, key=lambda row: row["sha256"])
                                    if kind in row_marks(row)) for kind in "EHU"}
    picked, seen = [], set()
    while len(picked) < limit and any(queues.values()):
        for kind, queue in queues.items():
            while queue and queue[0]["sha256"] in seen:
                queue.popleft()
            if queue and len(picked) < limit:
                row = queue.popleft()
                picked.append(dict(row, kind=kind))
                seen.add(row["sha256"])
    rest = [("d", row) for row in sorted(done, key=lambda row: row["sha256"]) if not row_marks(row)]
    rest += [("f", row) for row in sorted(fill, key=lambda row: (-len(row["beh_try"]), row["sha256"]))]
    for kind, row in rest:
        if len(picked) < limit and row["sha256"] not in seen:
            picked.append(dict(row, kind=kind))
            seen.add(row["sha256"])
    return picked


def pick_all(rows, done, fill, limit):
    """입력의 모든 유형을 이름순으로 보여 주고 고른 줄을 합친다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    picked = []
    for category in sorted({row["category"] for row in rows}):
        all_rows, done_rows, fill_rows = ([row for row in pool if row["category"] == category]
                                         for pool in (rows, done, fill))
        chosen = pick_category(done_rows, fill_rows, limit)
        picked.extend(dict(row, rank=rank) for rank, row in enumerate(chosen, 1))
        print(f"{category}: all {len(all_rows)} · done {len(done_rows)} · fill {len(fill_rows)}"
              f"{rc.ARROW}{''.join(row['kind'] for row in chosen)}")
    return picked


def csv_text(picked, column):
    """계획의 열 차례로 UTF-8용 LF CSV 글을 만든다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    columns = ("category", "rank", "kind", "sha256", "set", "env_end", "beh_try", "uncalled_beh",
               "entry_syscalls", "question_points", column)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows([row.get(key, "") for key in columns] for row in picked)
    return out.getvalue()


def print_summary(args, rows, counts, done, fill, picked):
    """전체 셈과 고른 kind 셈을 계획의 끝 줄로 쓴다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    excluded = " · ".join(f"{name} {counts[name]}" for name in EXCLUSIONS)
    marks = collections.Counter(kind for row in done for kind in row_marks(row))
    flags = " · ".join(f"{kind} {marks[kind]}" for kind in "EHU")
    missing = sum(row["log_missing"] for row in done)
    unreadable = sum(row["imports_unreadable"] for row in done)
    kinds = collections.Counter(row["kind"] for row in picked)
    chosen = " · ".join(f"{kind} {kinds[kind]}" for kind in KINDS)
    print(f"pilot r{args.round}: malware {len(rows)} · excluded {counts['excluded']} ({excluded})"
          f" · done {len(done)} ({flags} · log_missing {missing} · imports_unreadable {unreadable})"
          f" · fill {len(fill)}{rc.ARROW}picked {len(picked)} ({chosen}){rc.ARROW}{args.out}")


def run(args):
    """모든 셈이 끝난 뒤에만 출력 폴더와 CSV를 만든다."""
    # [추측] 도구 규칙 — D199 · D201 · 385 X0 (BM01)
    if os.path.lexists(args.out):
        raise rc.ApplyInputError(f"output already exists: {args.out}")
    if args.per_category < 1 or args.jobs < 1:
        raise rc.ApplyInputError("per-category and jobs must be positive")
    args.round_dir = os.path.join(args.runs_root, f"round{args.round}")
    args.classify = args.classify or f"lab/export/round{args.round}/classify.csv"
    column = f"r{args.round}_bottleneck"
    rows = load_inputs(args)
    counts, done, fill = assign_pools(rows, column)
    tasks = [(row, args.round_dir, args.samples_root) for row in done]
    if args.jobs == 1:
        done = list(map(scan_done, tasks))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as pool:
            done = list(pool.map(scan_done, tasks))
    picked = pick_all(rows, done, fill, args.per_category)
    if not picked:
        print("explore_pilot: no rows picked, nothing written", file=sys.stderr)
        return 1
    text = csv_text(picked, column)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    rc.write_text_atomic(args.out, text)
    print_summary(args, rows, counts, done, fill, picked)
    return 0


def main(argv=None):
    """명령 인자를 읽고 입력 오류는 종료 2로 알린다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=round_runner.round_arg, required=True)
    parser.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    parser.add_argument("--classify")
    parser.add_argument("--runs-root", default="lab/runs")
    parser.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    parser.add_argument("--per-category", type=int, default=10)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (ValueError, rc.ApplyInputError, OSError, round_runner.LogUnpackError) as error:
        print(f"explore_pilot: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
