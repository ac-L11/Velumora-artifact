#!/usr/bin/env python3
"""빈칸 도구 — event_export.py round 출력 DIR 을 읽기만 해서 이벤트 줄 수·못 채운 칸 표 DIR/gaps.csv 를 쓴다.

쓰는 법:
  python3 Script/export_gaps.py DIR [--jobs 8] [--args-table TSV]
  DIR = round 의 --out-dir. --args-table 은 round 에 준 표와 같은 것을 준다 (G12·G15 ~ G17·G22·G23 이 이름·type 을 봄)
결과: DIR/gaps.csv (L 이벤트 줄 수 · G 못 채운 칸) · 표준 출력 한 줄 (samples · not_ok · error · lines · bad → 경로).
G07·G20 은 근사 — G07 은 v1 줄이 하나라도 있는 스레드만 보이고, G20 은 module.unload 가 생기면 짝을 다시 본다.
계획 = _workspace/00_planner/E08_export-gaps.md · E13_export-handover.md
설계 = _workspace/00_planner/event-export.md "빈칸 도구"·"빈칸 목록"
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
"""

import sys

sys.dont_write_bytecode = True  # 시험·QA 가 돌려도 Script/__pycache__ 안 생김 (event_export.py:18 과 같음)

import os  # noqa: E402

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse  # noqa: E402
import collections  # noqa: E402
import concurrent.futures  # noqa: E402
import csv  # noqa: E402
import functools  # noqa: E402
import io  # noqa: E402

import event_export  # noqa: E402
import round_classify  # noqa: E402
import round_runner  # noqa: E402
import syscall_args_table  # noqa: E402

# L 줄 차례 (고정 21 — 계획 :67 · 앞 여섯 = 변환기가 내는 것, 그 뒤 = 설계 이벤트 대응표 차례)
EVENTS = ("run.start", "run.end", "module.load", "thread.execute", "api.call", "syscall.call",
          "module.unload", "run.unsupported", "api.resolve", "process.start", "thread.create",
          "guest.exception", "module.tls_callback", "memory.read", "memory.write",
          "memory.written_code_execute", "thread.exit", "cpu.special_instruction",
          "env.peb_access", "env.teb_access", "env.kuser_shared_read")
# G 줄 (고정 23 — 계획 G 표 :75-95 글자 그대로 · G17 글·G22·G23 은 E13 계획 DO ~ DQ · ED43)
GAPS = (
    ("G01", "run.start", "payload.root_process", "line"),
    ("G02", "run.start", "payload.root_process.image_path", "line"),
    ("G03", "run.start", "payload.root_process.command_line", "line"),
    ("G04", "run.end", "(raw run_end)", "line"),
    ("G05", "run.end", "payload.exit_code", "line"),
    ("G06", "module.load", "payload.path", "line"),
    ("G07", "thread.execute", "(extra thread)", "thread"),
    ("G08", "api.call", "payload.arguments", "line"),
    ("G09", "api.call", "payload.return", "line"),
    ("G10", "syscall.call", "context.code_location.va", "line"),
    ("G11", "syscall.call", "payload.direct", "line"),
    ("G12", "syscall.call", "payload.arguments", "line"),
    ("G13", "syscall.call", "payload.return", "line"),
    ("G14", "syscall.call", "arguments[out].post_call", "arg"),
    ("G15", "syscall.call", "arguments[HANDLE].decoded", "arg"),
    ("G16", "syscall.call", "arguments[PHANDLE].post_call.decoded", "arg"),
    ("G17", "syscall.call", "arguments[text nonnull].decoded", "arg"),
    ("G18", "syscall.call", "NtUnmapViewOfSection*.BaseAddress.decoded.region", "line"),
    ("G19", "syscall.call", "NtCreateUserProcess.ProcessHandle.post_call.decoded.object", "line"),
    ("G20", "module.unload", "(self unmap of module base)", "line"),
    ("G21", "api.resolve", "(GetProcAddress* api.call arguments)", "line"),
    ("G22", "syscall.call", "arguments[HANDLE real].decoded.object", "arg"),
    ("G23", "syscall.call", "arguments[PHANDLE].post_call.decoded.object", "arg"),
)
# 글자 자료형 — 지금 인자표 (event_schema/syscall_args.tsv type 칸) 에 있는 셋 (계획 :71)
TEXT_TYPES = ("PCOBJECT_ATTRIBUTES", "POBJECT_ATTRIBUTES", "PCUNICODE_STRING")
# GetProcAddress* 넷 (계획 G21 · 팀원 답 B2 emu_schema_v1_answers.md:119)
RESOLVERS = ("GetProcAddress", "LdrGetProcedureAddress", "LdrGetProcedureAddressEx",
             "LdrGetProcedureAddressForCaller")
UNMAPS = ("NtUnmapViewOfSection", "NtUnmapViewOfSectionEx")  # 뷰 떼기 둘 (계획 G18 · 팀원 답 A4 :64-67)
SELF_PROCESS = 0xffffffffffffffff  # 자기 프로세스 핸들 (계획 G20)
# 의사 핸들 두 범위 — Petri 6e3e08f engine/handles.py:9-12 _PSEUDO_HANDLES 와 같음 (E13 계획 DO · ED43)
PSEUDO_HANDLES = frozenset(range(0xfffffffffffffffa, 1 << 64)) | frozenset(range(0xfffffffa, 1 << 32))
NT_ERROR_BIT = 0x80000000  # 성공 줄 = 이 비트가 0 (계획 CE)
GAPS_HEAD = ("id", "event", "field", "unit", "total", "empty", "samples")  # 계획 CB
NUMBERS = ("read", "wrote") + event_export.COUNT_NAMES  # 정수 글이어야 할 export.csv 칸 (계획 BZ)
# 이벤트 → Tally 메서드 이름 (그 밖 이벤트는 줄 수만)
HANDLERS = {"run.start": "run_start", "run.end": "run_end", "module.load": "module_load",
            "thread.execute": "thread_execute", "api.call": "api_call", "syscall.call": "syscall_call"}

ExportError = event_export.ExportError  # 종료 2 까닭 — 새 예외 클래스 안 만듦


# ---------------------------------------------------------------- 작은 도우미 (칸 꼴 — 계획 CA)

def field(value, key, kind):
    """value 가 사전이고 value[key] 가 kind 꼴이면 그 값, 아니면 None (꼴 틀린 칸 = 없음, 계획 CA)."""
    if not isinstance(value, dict):
        return None
    item = value.get(key)
    return item if isinstance(item, kind) else None


def hex_value(value):
    """16 진 글 (event_export.is_hex) 이면 정수, 아니면 None."""
    return int(value, 16) if event_export.is_hex(value) else None


def is_real_handle(raw):
    """진짜 핸들 글인가 — 16 진 글이고 0·의사 핸들이 아님 (Petri 6e3e08f handles.py:15-20 real_handle_id)."""
    value = hex_value(raw)
    return value is not None and value != 0 and value not in PSEUDO_HANDLES


def is_digits(value):
    """정수 글인가 — ASCII 숫자만 (빈 글·None 은 아님)."""
    return isinstance(value, str) and value.isascii() and value.isdigit()


# ---------------------------------------------------------------- 읽기 (계획 CF·CH)

def load_types(path):
    """인자표 TSV → {syscall: {name: type}}. 못 읽거나 머리·칸 수가 틀리면 ExportError (계획 CF)."""
    try:
        with open(path, encoding="utf-8", newline="") as file:
            lines = file.read().splitlines()  # event_export.load_args_table (:381-399) 와 같은 꼴
    except OSError as error:
        raise ExportError(f"cannot read args table: {path} ({error.strerror})") from None
    except UnicodeDecodeError:
        raise ExportError(f"cannot read args table: {path} (not UTF-8)") from None
    head = syscall_args_table.OUT_HEAD  # Script/syscall_args_table.py:29
    if not lines or tuple(lines[0].split("\t")) != head:
        raise ExportError(f"args table header is not {' '.join(head)}: {path}")
    types = {}
    for number, line in enumerate(lines[1:], 2):  # 파일 줄 번호 — 머리 = 1
        cells = line.split("\t")
        if len(cells) != len(head):
            raise ExportError(f"args table line {number}: not {len(head)} cells")
        types.setdefault(cells[0], {})[cells[2]] = cells[3]  # no·direction·bits 는 안 봄 · 겹치면 뒤의 것
    return types


def read_export_rows(out_dir):
    """DIR 검사 + DIR/export.csv → 행 사전 목록. 폴더 아님·못 읽음·머리 틀림이면 ExportError (계획 BZ·CH)."""
    if not os.path.isdir(out_dir):
        raise ExportError(f"not a folder: {out_dir}")
    path = os.path.join(out_dir, "export.csv")
    try:
        with open(path, encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)  # 빈 줄은 건너뜀 · 모자란 칸은 None
            head = tuple(reader.fieldnames or ())  # 빈 파일이면 None → 머리 틀림
            rows = list(reader)
    except OSError as error:
        raise ExportError(f"cannot read export.csv: {path} ({error.strerror})") from None
    except (UnicodeDecodeError, csv.Error):
        raise ExportError(f"cannot read export.csv: {path} (not UTF-8 CSV)") from None
    columns = event_export.ROUND_COLUMNS  # 앞 12 칸으로 시작하면 됨 — 뒤 칸이 늘어도 됨 (계획 BZ)
    if head[:len(columns)] != columns:
        raise ExportError(f"export.csv header does not start with {','.join(columns)}: {path}")
    return rows


def row_ok(row):
    """ok 행의 set·sha256·숫자 칸이 맞는 꼴인가 — 경로를 CSV 글로 만들기 전에 거름 (계획 BZ)."""
    sha = row.get("sha256")
    if row.get("set") not in round_runner.ALL_SETS or not isinstance(sha, str):
        return False
    if round_classify.SHA_RE.fullmatch(sha) is None:  # str 일 때만 부름 (None 이면 TypeError)
        return False
    return all(is_digits(row.get(name)) for name in NUMBERS)


# ---------------------------------------------------------------- 샘플 하나의 셈 (계획 CA · G 표)

class Tally:
    """샘플 하나의 이벤트 줄 수·자리·빈 자리 셈."""

    def __init__(self, types):
        self.types = types
        self.lines = collections.Counter()
        self.total = collections.Counter()
        self.empty = collections.Counter()
        self.bad = 0
        self.threads = set()    # 모든 줄의 (process_id, thread_id) — G07
        self.mains = set()      # run.start root_process 의 주 스레드 쌍 (01 이 정한 곳 5)
        self.executed = set()   # thread.execute 쌍
        self.bases = set()      # module.load (process_id, base) — 읽은 차례대로 참 (G20)
        self.self_unmaps = 0    # G20 자리 수

    def gap(self, gap_id, is_empty):
        """자리 하나 — total 을 늘리고 빈 자리면 empty 도."""
        self.total[gap_id] += 1
        if is_empty:
            self.empty[gap_id] += 1

    def feed(self, raw):
        """바이트 줄 하나 — 빈 줄은 안 셈, 꼴 틀린 줄은 bad (계획 CA · 01 이 정한 곳 8·9)."""
        if not raw.strip():
            return
        line = event_export.parse_line(raw)
        if line is None or not event_export.is_text(line.get("event")) or \
                not (line.get("context") is None or isinstance(line.get("context"), dict)) or \
                not isinstance(line.get("payload"), dict):
            self.bad += 1
            return
        name, context, payload = line["event"], line.get("context"), line["payload"]
        self.lines[name] += 1
        pair = (field(context, "process_id", str), field(context, "thread_id", str))
        if None not in pair:
            self.threads.add(pair)
        method = HANDLERS.get(name)
        if method is not None:
            getattr(self, method)(context, payload, pair)

    def run_start(self, context, payload, pair):
        """G01 ~ G03 + 주 스레드 쌍."""
        root = field(payload, "root_process", dict)
        self.gap("G01", root is None)
        if root is None:
            return
        self.gap("G02", field(root, "image_path", str) is None)
        self.gap("G03", field(root, "command_line", str) is None)
        main = (field(root, "process_id", str), field(root, "main_thread_id", str))
        if None not in main:
            self.mains.add(main)

    def run_end(self, context, payload, pair):
        """G05 (G04 는 finish 에서)."""
        self.gap("G05", field(payload, "exit_code", str) is None)

    def module_load(self, context, payload, pair):
        """G06 + G20 짝이 될 base."""
        self.gap("G06", field(payload, "path", str) is None)
        pid, base = field(context, "process_id", str), hex_value(payload.get("base"))
        if pid is not None and base is not None:
            self.bases.add((pid, base))

    def thread_execute(self, context, payload, pair):
        """G07 — 실행된 스레드 쌍."""
        if None not in pair:
            self.executed.add(pair)

    def api_call(self, context, payload, pair):
        """api.call 줄 — G08·G09·G21 셈."""
        no_arguments = field(payload, "arguments", list) is None
        self.gap("G08", no_arguments)
        self.gap("G09", field(payload, "return", dict) is None)
        if field(field(payload, "callee", dict), "symbol", str) in RESOLVERS:
            self.gap("G21", no_arguments)

    def syscall_call(self, context, payload, pair):
        """G10 ~ G13 + 인자 칸 셈 (G14 ~ G17) + 이름 찾기 셈 (G18 ~ G20)."""
        symbol = field(payload, "symbol", str)
        arguments = field(payload, "arguments", list)
        result = field(payload, "return", dict)
        status = hex_value(field(result, "raw", str))
        succeeded = status is not None and status & NT_ERROR_BIT == 0  # 성공 줄 (계획 CE)
        self.gap("G10", field(field(context, "code_location", dict), "va", str) is None)
        self.gap("G11", field(payload, "direct", bool) is None)
        spec = self.types.get(symbol) if symbol is not None else None
        if spec is not None:
            self.gap("G12", arguments is None)
        self.gap("G13", result is None)
        named = self.argument_gaps(arguments or (), spec, succeeded)
        self.name_gaps(symbol, named, succeeded, pair[0])

    def argument_gaps(self, arguments, spec, succeeded):
        """인자 칸마다 G14 ~ G17·G22·G23 → {이름: 처음 인자 칸} (01 이 정한 곳 6)."""
        named = {}
        for argument in arguments:
            if not isinstance(argument, dict):
                continue  # 사전이 아닌 것은 자리 아님
            name = field(argument, "name", str)
            if name is not None and name not in named:
                named[name] = argument
            kind = spec.get(name) if spec is not None and name is not None else None
            if succeeded and argument.get("direction") == "out":
                self.gap("G14", field(argument, "post_call", dict) is None)
            self.handle_gaps(argument, kind, succeeded)
            if kind in TEXT_TYPES and hex_value(field(argument, "raw", str)) != 0:  # 널 포인터 뺌 (E13 계획 DQ)
                self.gap("G17", field(argument, "decoded", dict) is None)
        return named

    def handle_gaps(self, argument, kind, succeeded):
        """핸들 칸 — in G15·G22 (진짜 핸들만) · 성공 줄 out G16·G23 (E13 계획 DO·DP)."""
        decoded = field(argument, "decoded", dict)
        if kind == "HANDLE":
            self.gap("G15", decoded is None)  # 의사·0 포함 (ED38)
            if argument.get("direction") == "in" and is_real_handle(field(argument, "raw", str)):
                self.gap("G22", field(decoded, "object", dict) is None)
        if kind == "PHANDLE" and succeeded:
            post_decoded = field(field(argument, "post_call", dict), "decoded", dict)
            self.gap("G16", post_decoded is None)
            self.gap("G23", field(post_decoded, "object", dict) is None)  # G16 과 같은 자리

    def name_gaps(self, symbol, named, succeeded, pid):
        """뷰 떼기 G18·G20 자리 · NtCreateUserProcess G19."""
        if symbol in UNMAPS and "BaseAddress" in named:
            base = named["BaseAddress"]
            self.gap("G18", field(field(base, "decoded", dict), "region", dict) is None)
            handle = named.get("ProcessHandle")
            if succeeded and handle is not None and hex_value(handle.get("raw")) == SELF_PROCESS and \
                    (pid, hex_value(base.get("raw"))) in self.bases:  # 지금까지 나온 module.load 만
                self.self_unmaps += 1
        if symbol == "NtCreateUserProcess" and succeeded and "ProcessHandle" in named:
            post_call = field(named["ProcessHandle"], "post_call", dict)
            self.gap("G19", field(field(post_call, "decoded", dict), "object", dict) is None)

    def finish(self, row):
        """샘플 끝 — G07·G20·G04 → (lines, total, empty, bad)."""
        extra = self.threads - self.mains
        self.total["G07"] += len(extra)
        self.empty["G07"] += len(extra - self.executed)
        self.total["G20"] += self.self_unmaps
        self.empty["G20"] += max(0, self.self_unmaps - self.lines["module.unload"])
        converted = int(row["read"]) - sum(int(row[name]) for name in event_export.COUNT_NAMES)
        self.total["G04"] += self.lines["run.end"]
        self.empty["G04"] += max(0, int(row["wrote"]) - converted)  # 변환기가 만든 run.end (설계 "셈 식")
        return self.lines, self.total, self.empty, self.bad


def count_sample(row, out_dir, types):
    """ok 행 하나 → None (= error) 또는 Tally.finish 결과. 풀 자식에서 돎 — 받은 types 만 씀 (계획 BZ·CA)."""
    if not row_ok(row):
        return None
    fd = round_runner.open_box_file(os.path.join(out_dir, row["set"], row["sha256"] + ".jsonl"))
    if fd is None:  # 없음·링크·FIFO·폴더
        return None
    tally = Tally(types)
    try:
        with os.fdopen(fd, "rb") as file:
            for raw in file:
                tally.feed(raw)
    except OSError:  # 읽다가 못 읽음도 그 샘플 error (01 이 정한 곳 7)
        return None
    return tally.finish(row)


def count_rows(rows, out_dir, types, jobs):
    """ok 행마다 count_sample — jobs 1 이면 차례로, 2 이상이면 프로세스 풀 (차례 보존, event_export.py:660-666 꼴)."""
    work = functools.partial(count_sample, out_dir=out_dir, types=types)
    if jobs <= 1 or len(rows) <= 1:
        return [work(row) for row in rows]
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(work, rows, chunksize=8))


# ---------------------------------------------------------------- 합치기 · 쓰기 (계획 CB ~ CD · CI)

def merge(results):
    """샘플 결과 목록 → 합 사전 (None = error 하나 · 합치기는 덧셈뿐이라 jobs 와 무관)."""
    sums = {name: collections.Counter() for name in ("lines", "line_samples", "total", "empty", "empty_samples")}
    sums["bad"] = sums["error"] = 0
    for result in results:
        if result is None:
            sums["error"] += 1
            continue
        lines, total, empty, bad = result
        sums["lines"].update(lines)
        sums["total"].update(total)
        sums["empty"].update(empty)
        sums["line_samples"].update(name for name, count in lines.items() if count)
        sums["empty_samples"].update(gap_id for gap_id, count in empty.items() if count)
        sums["bad"] += bad
    return sums


def gaps_text(sums):
    """gaps.csv 글 — 머리 → L 줄 (고정 21 뒤 그 밖 이름 차례로) → G 줄 23 (계획 CB·CC·CD)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(GAPS_HEAD)
    names = list(EVENTS) + sorted(name for name in sums["lines"] if name not in EVENTS)
    for number, name in enumerate(names, 1):
        writer.writerow([f"L{number:02d}", name, "", "line", sums["lines"][name], "", sums["line_samples"][name]])
    for gap_id, event, gap_field, unit in GAPS:
        writer.writerow([gap_id, event, gap_field, unit, sums["total"][gap_id], sums["empty"][gap_id],
                         sums["empty_samples"][gap_id]])
    return buffer.getvalue()


def write_gaps(out_dir, text):
    """모든 샘플이 끝난 뒤 DIR/gaps.csv 를 한 번 쓴다. 못 쓰면 ExportError (계획 CB·CJ)."""
    path = os.path.join(out_dir, "gaps.csv")
    try:
        round_classify.write_text_atomic(path, text)  # 같은 폴더 .gaps.csv.tmp → 바꿔 놓기 (round_classify.py:1223)
    except OSError as error:
        raise ExportError(f"cannot write gaps.csv: {path} ({error.strerror})") from None
    return path


def summary_line(rows, ok_rows, sums, path):
    """표준 출력 한 줄 — 셈과 경로만 (계획 CI)."""
    return (f"samples {len(ok_rows)} · not_ok {len(rows) - len(ok_rows)} · error {sums['error']} · "
            f"lines {sum(sums['lines'].values())} · bad {sums['bad']} → {path}")


# ---------------------------------------------------------------- 명령줄 (계획 BY·CH)

def main(argv=None):
    """명령줄 입구 — 종료 0 끝 (샘플 문제 포함) · 2 인자표·DIR·export.csv·gaps.csv 문제."""
    parser = argparse.ArgumentParser(prog="export_gaps", description="round 출력 DIR → DIR/gaps.csv")
    parser.add_argument("dir", metavar="DIR")
    parser.add_argument("--jobs", type=round_classify.positive_int, default=8)  # Script/round_classify.py:1616
    parser.add_argument("--args-table", metavar="TSV", default=syscall_args_table.DEFAULT_OUT)
    args = parser.parse_args(argv)
    try:
        types = load_types(args.args_table)  # 명령 시작 때 한 번 (계획 CF)
        rows = read_export_rows(args.dir)  # DIR · export.csv (계획 CH)
        os.nice(10)  # 공용 서버 배려 — 풀 자식이 물려받음 (계획 CG · event_export.py:758)
        ok_rows = [row for row in rows if row.get("result") == "ok"]
        sums = merge(count_rows(ok_rows, args.dir, types, args.jobs))
        path = write_gaps(args.dir, gaps_text(sums))  # 모든 샘플이 끝난 뒤 한 번 (계획 CB)
    except ExportError as error:
        print(f"export_gaps: {error}", file=sys.stderr)
        return 2
    print(summary_line(rows, ok_rows, sums, path), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
