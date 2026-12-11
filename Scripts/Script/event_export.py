#!/usr/bin/env python3
"""원본 이벤트 로그 변환 도구 — 끝난 실행의 events.jsonl (또는 events.jsonl.zst) 한 개를 v1 모양 JSONL 한 개로 바꾼다.

쓰는 법:
  python3 Script/event_export.py convert IN OUT [--run-id ID] [--args-table TSV] [--api-args-table TSV]
  python3 Script/event_export.py round --round RR [--runs-root lab/runs] --out-dir DIR [--jobs 8] [--args-table TSV]
      [--api-args-table TSV]
  --args-table 기본 = event_schema/syscall_args.tsv (이 스크립트 폴더 기준 · Script/syscall_args_table.py 가 뽑음)
  --api-args-table 기본 = event_schema/api_args.tsv (손으로 쓴 표 · MS Learn 원형 — docs/ms-api-arguments.md
      · no 0 줄 = 반환값이 핸들인 API · MD3)
결과: OUT (v1 JSONL) · 표준 출력 한 줄 셈
      (read · wrote · bad · cut · missing · unknown · after_end · unconverted → OUT).
결과 (round): DIR/<set>/<sha256>.jsonl (끝난 샘플마다 하나 · run_id = 샘플 폴더 이름) · DIR/export.csv (샘플마다 한 줄)
      · 표준 출력 한 줄 (samples · ok · error · skipped · wrote → DIR). DIR 은 빈 폴더나 같은 회차의 지난 DIR.
계획 = _workspace/00_planner/E01_export-skeleton.md · E02_api-call.md · E03_syscall-call.md
     · E04_default-up.md · E06_syscall-args.md · E07_export-round.md · E09_syscall-handles.md
     · E10_syscall-names.md · E11_unmap-region.md · E12_syscall-rip.md · 설계 = _workspace/00_planner/event-export.md
     · H01_handle-object.md · H02_child-process.md · H05_target-id.md · H06_out-values.md (갈래 H 설계 = _workspace/00_planner/export.md)
     · M01_api-arg-table.md · M02_api-text-args.md (갈래 M 설계 = _workspace/00_planner/api-args.md)
     · W01_export-child-target.md (갈래 W 설계 = _workspace/00_planner/qa-tools.md)
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
"""

import sys

sys.dont_write_bytecode = True  # 시험·QA 가 돌려도 Script/__pycache__ 안 생김 (계획 B)

import os  # noqa: E402

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse  # noqa: E402
import concurrent.futures  # noqa: E402
import csv  # noqa: E402
import functools  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

import round_classify  # noqa: E402
import round_runner  # noqa: E402
import syscall_args_table  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_RUN_ID = "r1"
# 원본 ev 11 종 — Src/EventLog.cpp :231·:266·:310·:399·:416·:428·:465·:489·:505·:525·:703 (exception)
RAW_EVENTS = ("run_start", "phase", "image_map", "syscall", "api_call", "api_ret", "entry", "stop",
              "process_exit", "run_end", "exception")
HEX_RE = re.compile(r"0x[0-9a-fA-F]+")  # 늘 fullmatch — `$` 는 끝 `\n` 앞에서도 맞음 (계획 J)
COUNT_NAMES = ("bad", "cut", "missing", "unknown", "after_end", "unconverted")
# export.csv 머리 — E08 은 칸을 뒤에 더한다 (계획 BR)
ROUND_COLUMNS = ("sha256", "set", "result", "read", "wrote") + COUNT_NAMES + ("note",)
TEMP_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
SAMPLE_CALLERS = ("exe", "dll", "anon")  # 머리에서 샘플 코드가 call 함 (계획 P · Src/nt/ApiTrace.cpp:586)
SAMPLE_CALLEES = ("exe", "dll")          # 앞 줄이 샘플 함수 → 꼬리 부름 (계획 P) · 샘플 코드가 돎 (계획 Z)
ON_SAMPLE = object()  # syscall 부모 표 값 — 샘플 코드 위 (부모 없음 · sample). 표에 없음 = system (계획 Z·AA · E12 DK 는 direct 도)
# 인자표 방향 → 출력 방향. 출력은 in·out 둘 (이벤트 로그 형태 구체화.md:280), in-out 칸은 "꼭 post_call 에
# 풀어 줄 out 인자" (event_schema_v1.xlsx.txt:453-477) → out (계획 BC · ED22)
ARG_DIRECTIONS = {"in": "in", "out": "out", "inout": "out"}
ARG_BITS = ("8", "32", "64")  # 인자표 bits 칸에 올 수 있는 글 (계획 BI · Script/syscall_args_table.py:41-51)
UNMAP_NAMES = ("NtUnmapViewOfSection", "NtUnmapViewOfSectionEx")  # 원본 region 을 옮길 두 이름 (A4 · 계획 DB · main 9a53885)
STUB_MODULES = ("ntdll.dll", "win32u.dll")  # SYSCALL 스텁이 있는 두 이미지 — 밖의 rip 은 direct (B4 · 계획 DJ · ED42)
# 열기 syscall → 핸들 object.type — Petri 6e3e08f _object_path 가 읽는 낱말 둘 (엑셀 :447 · H01 계획 표 1)
OBJECT_TYPES = {"NtCreateKey": "key", "NtOpenKey": "key", "NtOpenKeyEx": "key",
                "NtCreateFile": "file", "NtOpenFile": "file", "NtCreateNamedPipeFile": "file"}
# 원본 target = 팀원 성공 스레드·프로세스 만들기·열기 줄 끝 {"pid"(,"tid")} "0x%llx" → 그 out 핸들 이름 (인자표 그대로 · H05 계획)
TARGET_HANDLES = {"NtCreateThreadEx": "ThreadHandle", "NtOpenThread": "ThreadHandle", "NtOpenProcess": "ProcessHandle"}
# MS Learn 원형 (docs/ms-api-arguments.md M01 · MD1)
API_ARGS_HEAD = ("api", "no", "name", "type", "direction", "bits")
API_ARG_BITS = ("8", "16", "32", "64")
API_HANDLE_TYPES = ("HANDLE", "HKEY", "SOCKET", "SC_HANDLE", "HINTERNET", "EVT_HANDLE")  # 계획 M01 규칙 4 · PR31-HL
API_ARG_CELLS = 8  # Src/nt/ApiTrace.cpp:555-566 — 8 칸
# 구조체 칸 글 — 함수 → 구조체 포인터 인자 이름. texts 키 = 칸 이름 (Src/nt/ApiTrace.cpp API_TEXT_FIELDS · NM2)
# → 그 인자 뒤에 "<인자>.<칸>" 글 칸을 더함. raw 없음 — 원본에 칸 값이 없음 (PR31-RA · MD4)
API_TEXT_FIELD_OWNERS = {"ShellExecuteEx": "pExecInfo", "ShellExecuteExA": "pExecInfo", "ShellExecuteExW": "pExecInfo"}
DEFAULT_API_ARGS = os.path.join(os.path.dirname(_SCRIPT_DIR), "event_schema", "api_args.tsv")


class ExportError(Exception):
    """종료 2 로 끝낼 까닭 — 표준 오류 한 줄 (계획 M)."""


# ---------------------------------------------------------------- 작은 도우미

def plain_int(value):
    """bool 이 아닌 정수만 (아니면 None)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def is_hex(value):
    """원본 16 진 글인가 — `0x` + 16 진 숫자만 (음수·빈 글·숫자 타입은 아님, 계획 J)."""
    return isinstance(value, str) and HEX_RE.fullmatch(value) is not None


def norm_hex(value):
    """16 진 맞춤 — `0x` + 소문자, 앞 0 없음 (`0x00000002` → `0x2`, 계획 J)."""
    return hex(int(value, 16))


def is_text(value):
    """빈 글 아닌 str 인가."""
    return isinstance(value, str) and value != ""


def export_name(fn):
    """`모듈!이름` 의 첫 `!` 뒤 (없으면 빈 글) — Src/nt/ApiTrace.cpp:217."""
    _, bang, name = fn.partition("!")
    return name if bang else ""


# ---------------------------------------------------------------- 읽기 read_events (계획 D)

def parse_line(raw):
    """바이트 줄 → 사전. JSON 이 아니거나 최상위가 사전이 아니면 None (규칙 1·2)."""
    try:
        event = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):  # 너무 깊은 중첩 포함
        return None
    return event if isinstance(event, dict) else None


def ids_ok(event):
    """pid·tid 칸 — 있으면 16 진 글, 둘은 늘 같이 (규칙 5 · Src/EventLog.h:134-137)."""
    has_pid, has_tid = "pid" in event, "tid" in event
    if has_pid != has_tid:
        return False
    return not has_pid or (is_hex(event["pid"]) and is_hex(event["tid"]))


class Reader:
    """읽기 규칙 1 ~ 7 — 남은 줄만 넘기고 read·bad·cut·after_end 를 센다 (1 차·2 차 같음)."""

    def __init__(self):
        self.counts = dict.fromkeys(("read", "bad", "cut", "after_end"), 0)
        self.pending = False   # 보류한 깨진 줄 (round_classify.py:269-281 꼴)
        self.last_seq = None   # 마지막 남은 줄 seq (규칙 3)
        self.started = False   # run_start 를 남겼나 (규칙 7)
        self.ended = False     # 첫 run_end 를 남겼나 (규칙 6)

    def feed(self, raw):
        """바이트 줄 하나 → 남은 줄이면 사전, 아니면 None."""
        if not raw.strip():
            return None
        self.counts["read"] += 1
        if self.pending:  # 다음 비지 않은 줄이 왔으니 가운데 깨진 줄 (규칙 2)
            self.counts["bad"] += 1
            self.pending = False
        if self.ended:
            self.counts["after_end"] += 1
            return None
        event = parse_line(raw)
        if event is None:
            self.pending = True
            return None
        if not self.keep(event):
            self.counts["bad"] += 1
            return None
        self.last_seq = event["seq"]
        self.started = self.started or event["ev"] == "run_start"
        self.ended = event["ev"] == "run_end"
        return event

    def keep(self, event):
        """규칙 3·4·5·7 을 지나나."""
        seq = plain_int(event.get("seq"))
        if seq is None or (self.last_seq is not None and seq <= self.last_seq):
            return False
        if not isinstance(event.get("ev"), str) or not ids_ok(event):
            return False
        return not (self.started and event["ev"] == "run_start")

    def finish(self):
        """파일 끝 — 보류한 줄은 잘린 끝 줄 (규칙 2, 로그 한도로 반쪽)."""
        if self.pending:
            self.counts["cut"] += 1
            self.pending = False


def read_events(file, reader):
    """같은 파일을 처음부터 흘려 읽어 남은 줄만 내놓는다 (계획 C·D)."""
    file.seek(0)  # 1 차·2 차가 같은 fd 를 씀 — 두 번 열면 그 사이 파일이 바뀔 수 있음
    for raw in file:
        event = reader.feed(raw)
        if event is not None:
            yield event
    reader.finish()


def fields_ok(event):
    """바꾸는 줄·process_exit 의 필요한 칸 (계획 :88-92 · 규칙 9). 모르는 칸은 무시 (규칙 10)."""
    kind = event["ev"]
    if kind == "image_map":  # name 은 빈 글일 수 있음 — Src/EventLog.cpp:506
        name = event.get("name")
        return isinstance(name, str) and name != "" and is_hex(event.get("base")) and is_hex(event.get("size"))
    if kind == "entry":
        return is_hex(event.get("addr")) and "pid" in event and "tid" in event
    if kind == "process_exit":  # status 는 "0x%08x" — Src/EventLog.cpp:491
        return is_hex(event.get("status"))
    if kind == "api_call":
        return api_call_ok(event)
    if kind == "api_ret":  # call = 바깥 줄 seq (JSON 숫자) — Src/EventLog.h:123
        return plain_int(event.get("call")) is not None and is_hex(event.get("rax"))
    if kind == "syscall":  # Src/EventLog.cpp:228-258 · :551-554 — 번호·인자·팀 까닭 칸은 안 봄 (계획 :148-154)
        return (is_text(event.get("name")) and is_hex(event.get("status")) and is_text(event.get("by"))
                and "pid" in event and "tid" in event)
    return True


def api_call_ok(event):
    """api_call 의 필요한 칸 (계획 :126 · Src/EventLog.h:42-54). to·args·import·from_mod 는 안 봄."""
    if not all(is_text(event.get(key)) for key in ("fn", "caller", "callee")):
        return False
    if not is_hex(event.get("from")) or "pid" not in event or "tid" not in event:
        return False
    if "chain" in event and plain_int(event["chain"]) is None:  # chain 은 JSON 숫자 — Src/EventLog.cpp:263-301
        return False
    return event["callee"] != "sys" or export_name(event["fn"]) != ""


def classify(event, scan):
    """남은 줄 하나의 셈 이름 — unknown · missing · converted · unconverted (규칙 8·9 · 계획 O·X)."""
    kind = event["ev"]
    if kind not in RAW_EVENTS:
        return "unknown"
    if not fields_ok(event):
        return "missing"
    if kind == "image_map" and not scan.has_process:  # ED2 — 프로세스 못 만든 실행 (계획 O)
        return "unconverted"
    if kind == "api_call":  # API 줄만 바꿈 (계획 R)
        return "converted" if event["seq"] in scan.api_lines else "unconverted"
    return "converted" if kind in CONVERT else "unconverted"


# ---------------------------------------------------------------- 훑기 Scan (1 차, 계획 C)

def thread_key(event):
    """스레드 열쇠 — (pid, tid) 를 16 진으로 푼 정수 쌍 (Ids.label 과 같은 풀기, 계획 Y)."""
    return int(event["pid"], 16), int(event["tid"], 16)


class Group:
    """부름 묶음 하나 — 머리 + 그 머리를 chain 으로 가리키는 이어짐 (계획 P·Y)."""

    __slots__ = ("callee", "api", "symbol", "thread", "head")

    def __init__(self, callee, api, symbol, thread, head):
        self.callee = callee    # 지금 함수 편 = 마지막 줄 callee
        self.api = api          # API 줄 seq 또는 None
        self.symbol = symbol    # API 줄 api_symbol — 부모의 parent_api 로 씀
        self.thread = thread    # 스레드 열쇠 (머리 줄 pid·tid)
        self.head = head        # 머리 seq = 열린 묶음 표 열쇠


class Scan:
    """앞을 봐야 아는 것 — 루트 프로세스·루트 process_exit·run_end·seq·API 줄 표·syscall 부모 표·default 표시·풀기 표."""

    def __init__(self):
        self.first_ev = None       # 처음 남은 줄 ev (계획 M — run_start 가 아니면 종료 2)
        self.has_process = False   # pid·tid 칸 있는 남은 줄이 있나 (계획 G)
        self.exit_status = None    # 루트 (첫 pid) 의 칸 바른 process_exit.status (계획 I · Src/nt/Process.cpp:2181)
        self.root_pid = None       # 첫 pid 칸 있는 남은 줄의 pid (정수) — Ids 의 p1 과 같은 줄 (W01 · Src/nt/Process.cpp:1624)
        self.has_end = False       # 원본 run_end 가 있나 (Src/main.cpp:295)
        self.stop = None           # 마지막 reason 글 있는 원본 stop 줄 → run.end stopped_* (Src/EventLog.cpp WriteStop · ED45)
        self.last_seq = None
        self.open_calls = {}       # 열린 묶음: 머리 seq → Group (계획 P)
        self.api_lines = {}        # API 줄 seq → 짝 rax 글 또는 None (계획 Q·R)
        self.stacks = {}           # 스레드 열쇠 → 안 돌아온 묶음 목록, 맨 위 = 끝 (Src/nt/Process.h:205-206 · 계획 Y)
        self.parents = {}          # syscall seq → (API 줄 seq, symbol) 또는 ON_SAMPLE. 없으면 system (계획 Z·AA)
        self.no_return = set()     # 돌아오지 않은 syscall seq (계획 AD)
        self.defaulted = set()     # 속 syscall 이 기본 대답 (by default) 인 API 줄 seq (계획 AJ · B1)
        self.before = None         # 바로 앞 남은 줄이 칸 바른 syscall 이면 그 seq (계획 AD)
        self.resumes = {}          # (pid, tid, 부모 API seq 또는 None, 핸들 정수) → 마지막 NtResumeThread seq (H02 계획 B)

    def feed(self, event):
        """남은 줄 하나."""
        kind = event["ev"]
        if self.first_ev is None:
            self.first_ev = kind
        self.has_process = self.has_process or "pid" in event
        if self.root_pid is None and "pid" in event:  # 남은 줄 pid 는 늘 16 진 (ids_ok)
            self.root_pid = int(event["pid"], 16)
        self.has_end = self.has_end or kind == "run_end"
        self.last_seq = event["seq"]
        good = fields_ok(event)  # 칸 모자란 줄은 묶음·더미·부모·AD 어디에도 안 보임 (계획 :127 · AE)
        if kind == "process_exit" and good:
            self.feed_exit()
            if "pid" not in event or int(event["pid"], 16) == self.root_pid:  # 루트만 (W01 · D121 Q3) · pid 없음 = 옛 꼴
                self.exit_status = event["status"]
        elif kind == "api_call" and good:
            self.feed_call(event)
        elif kind == "api_ret" and good:
            self.feed_ret(event)
        elif kind == "syscall" and good:
            self.feed_syscall(event)
            self.feed_resume(event)
        elif kind == "stop" and is_text(event.get("reason")):
            self.stop = event
        self.before = event["seq"] if kind == "syscall" and good else None

    def feed_exit(self):
        """process_exit — 바로 앞 남은 줄이 칸 바른 syscall 이면 그 syscall 은 돌아오지 않음 (계획 AD · E2)."""
        # Src/nt/Syscall.cpp:531·:534 → Src/nt/Process.cpp:2181 (대답 뒤 syscall 줄, 곧바로 process_exit 줄)
        # [정적] semantics NtTerminateProcess — 현재 프로세스를 핸들로 지정하면 호출은 돌아오지 않는다
        if self.before is not None:
            self.no_return.add(self.before)

    def feed_call(self, event):
        """api_call — 머리는 새 묶음 (더미 맨 위에), 이어짐은 그 묶음에 (Src/nt/ApiTrace.cpp:621-653 · 계획 P·Y)."""
        seq, callee = event["seq"], event["callee"]
        if "chain" not in event:  # API 줄이든 아니든 더미에 — Src/nt/ApiTrace.cpp:640·:651
            api = seq if callee == "sys" and event["caller"] in SAMPLE_CALLERS else None
            group = Group(callee, api, None if api is None else api_symbol(event["fn"]), thread_key(event), seq)
            self.open_calls[seq] = group
            self.stacks.setdefault(group.thread, []).append(group)
            if api is not None:
                self.api_lines[seq] = None
            return
        group = self.open_calls.get(event["chain"])
        if group is None:  # 머리가 칸 모자람·없음·닫힘·버림·이어짐 줄 seq
            return
        if callee == "sys" and group.callee in SAMPLE_CALLEES and group.api is None:  # 꼬리 부름
            group.api, group.symbol = seq, api_symbol(event["fn"])
            self.api_lines[seq] = None
        group.callee = callee

    def feed_ret(self, event):
        """api_ret — 묶음과 그 위 묶음을 꺼내고 API 줄에 rax 를 붙임 (Src/nt/ApiTrace.cpp:466-480 · 계획 Q·Y)."""
        group = self.open_calls.pop(event["call"], None)  # 두 번째 나옴·모르는 seq·버린 묶음은 None
        if group is None:
            return
        self.pop_through(group)
        if group.api is not None:
            self.api_lines[group.api] = event["rax"]

    def pop_through(self, group):
        """그 묶음의 스레드 더미에서 맨 위부터 그 묶음까지 꺼냄. 위 것은 버려진 부름 → 열린 표에서도 지움."""
        # 예외 풀기·longjmp 로 버려진 부름은 나옴 줄이 오지 않는다 — Src/nt/ApiTrace.cpp:606-613·:468 (계획 Y)
        stack = self.stacks[group.thread]
        while True:
            top = stack.pop()
            if top is group:
                return
            del self.open_calls[top.head]

    def feed_syscall(self, event):
        """syscall — 더미 맨 위부터 처음 맞는 묶음으로 부모를 정함 (못 찾으면 system), by 가 default 면 그 API 줄에 표시 (계획 Z·AH)."""
        # 한계: 이미지 없는 메모리 안 함수는 더미에 없다 — Src/nt/ApiTrace.cpp:738-757·:763-791
        for group in reversed(self.stacks.get(thread_key(event), ())):
            if group.callee in SAMPLE_CALLEES:  # 샘플 코드가 돎 (콜백 안 포함, 갈림길 1 · B4)
                self.parents[event["seq"]] = ON_SAMPLE
                return
            if group.api is not None:  # 샘플이 부른 API 안 (A2)
                self.parents[event["seq"]] = (group.api, group.symbol)
                if event["by"] == "default":  # B1 — 바로 위 부모 하나만 (계획 AG·AH · ED13 · Src/EventLog.cpp:551-554)
                    self.defaulted.add(group.api)
                return

    def feed_resume(self, event):
        """NtResumeThread — 샘플 위가 아닌 풀기의 (스레드, 부모 API, 핸들) → seq (H02 계획 B · run14 +0x5bd3)."""
        if event["name"] != "NtResumeThread":
            return
        parent = self.parents.get(event["seq"])
        args = event.get("args")
        if parent is ON_SAMPLE or not isinstance(args, list) or not args or not is_hex(args[0]):
            return
        pid, tid = thread_key(event)
        self.resumes[(pid, tid, None if parent is None else parent[0], int(args[0], 16))] = event["seq"]  # 마지막 풀기


# ---------------------------------------------------------------- 번호표 Ids (계획 F · event-export.md:128-133)

class Ids:
    """원본 pid·tid → p1·t1… (처음 나온 차례), 모듈 → m1… (module.load 쓴 차례)."""

    def __init__(self):
        self.processes = {}
        self.threads = {}
        self.modules = 0

    def see(self, event):
        """남은 줄마다 바꾸기 전에 pid·tid 를 번호표에 올림 (바꾸지 않는 줄도)."""
        if "pid" in event:  # pid·tid 는 늘 같이 (ids_ok)
            self.process(event["pid"])
            self.thread(event["tid"])

    def process(self, value):
        """pid 글 → `pN`."""
        return label(self.processes, "p", value)

    def thread(self, value):
        """tid 글 → `tN`."""
        return label(self.threads, "t", value)

    def module(self):
        """다음 `mN`."""
        self.modules += 1
        return f"m{self.modules}"


def label(table, prefix, value):
    """열쇠 = 16 진을 푼 정수. 처음 보면 다음 번호를 붙인다."""
    key = int(value, 16)
    if key not in table:
        table[key] = f"{prefix}{len(table) + 1}"
    return table[key]


# ---------------------------------------------------------------- 인자표 (계획 BG·BI · event-export.md:196-197)

def table_row(cells, table, number, bits_ok, label, first):
    """인자표 줄 하나 (칸 목록 · 표 · 줄 번호) → (syscall, (name, direction, mask, kind)). 틀리면 ExportError.

    표마다 허용 폭과 오류 이름을 받음 (M01 · MD1).
    """
    if len(cells) != len(syscall_args_table.OUT_HEAD):
        raise ExportError(f"{label} line {number}: {len(cells)} cells")
    syscall, no, name, kind, direction, bits = cells  # type 칸 = kind — 글 검사 없음, HANDLE in 인자를 가름 (계획 CK·CL)
    # no 는 그 syscall 의 1, 2, 3 … (Script/syscall_args_table.py:128) — 한 줄 밀리면 이름이 틀린 인자가 나옴
    if not syscall or not name or no != str(len(table.get(syscall, ())) + 1):
        raise ExportError(f"{label} line {number}: bad {first}, no or name")
    if direction not in ARG_DIRECTIONS or bits not in bits_ok:
        raise ExportError(f"{label} line {number}: bad direction or bits")
    return syscall, (name, ARG_DIRECTIONS[direction], (1 << int(bits)) - 1, kind)


def load_args_table(path):
    """인자표 TSV → {syscall: [(name, direction, mask, kind), …]}.
    못 읽거나 꼴이 틀리면 ExportError (계획 BG·BI · ED21).

    syscall 표의 기존 머리·허용 폭·오류 유지 (M01 · MD1).
    """
    # 머리 정의는 한 곳 (계획 BH · Script/syscall_args_table.py:29)
    return read_table(path, syscall_args_table.OUT_HEAD, ARG_BITS, "args table")


def load_api_args_table(path):
    """API 인자표를 한 번 읽음 → (인자표, {반환값이 핸들인 함수: 자료형}) — MS Learn 원형
    (docs/ms-api-arguments.md M01 · PR31-HL · MD1). no 0 줄 = 반환값, 그 함수의 첫 줄 (MD3)."""
    label = "api args table"
    table, returns = {}, {}
    for number, line in enumerate(read_lines(path, API_ARGS_HEAD, label), 2):  # 파일 줄 번호 — 머리 = 1
        cells = line.split("\t")
        if len(cells) == len(API_ARGS_HEAD) and cells[1] == "0":
            returns[cells[0]] = return_row(cells, table, returns, number, label)
            continue
        api, spec = table_row(cells, table, number, API_ARG_BITS, label, "api")
        table.setdefault(api, []).append(spec)
    if not table:
        raise ExportError(f"{label} has no rows: {path}")
    return table, returns


def return_row(cells, table, returns, number, label):
    """반환 줄 (no 0) → 자료형. name `return` · out · 64 · 핸들 형만, 함수마다 한 번 · 인자 줄보다 앞 (PR31-HL · MD3)."""
    api, _, name, kind, direction, bits = cells
    if (not api or api in table or api in returns or name != "return" or direction != "out" or bits != "64"
            or kind not in API_HANDLE_TYPES):
        raise ExportError(f"{label} line {number}: bad return row")
    return kind


def read_lines(path, head, label):
    """표 TSV → 머리 뒤 줄 목록. 못 읽거나 머리가 틀리면 ExportError (M01 · MD1)."""
    try:
        with open(path, encoding="utf-8", newline="") as file:
            lines = file.read().splitlines()  # CRLF 표도 읽음. BOM·빈 줄은 머리·칸 수에서 걸림 (계획 :66)
    except OSError as error:
        raise ExportError(f"cannot read {label}: {path} ({error.strerror})") from None
    except UnicodeDecodeError:
        raise ExportError(f"cannot read {label}: {path} (not UTF-8)") from None
    if not lines or tuple(lines[0].split("\t")) != head:
        raise ExportError(f"{label} header is not {' '.join(head)}: {path}")
    return lines[1:]


def read_table(path, head, bits_ok, label):
    """인자표 TSV → {함수: [(name, direction, mask, kind), …]} (M01 · MD1)."""
    table = {}
    for number, line in enumerate(read_lines(path, head, label), 2):  # 파일 줄 번호 — 머리 = 1
        syscall, spec = table_row(line.split("\t"), table, number, bits_ok, label, head[0])
        table.setdefault(syscall, []).append(spec)
    if not table:
        raise ExportError(f"{label} has no rows: {path}")
    return table


# ---------------------------------------------------------------- 바꾸기 CONVERT 표 (계획 E·G·H·I·J)

class Job:
    """2 차 바꾸기가 같이 쓰는 것 — 훑기 결과 · 번호표 · --run-id · 인자표 · phase 경계 · 이름 장부 · 스텁 영역."""

    def __init__(self, scan, run_id, table, api_table, api_returns=None):
        """훑기 결과와 인자표·반환 핸들 표를 보관하고 장부를 비움 (M01 규칙 4·7 · MD1 · PR31-HL)."""
        self.scan = scan
        self.table = table    # 인자표 — load_args_table 결과 (계획 BG)
        self.api_table = api_table
        self.api_returns = api_returns or {}  # 반환값이 핸들인 API — load_api_args_table 의 no 0 줄 (PR31-HL · MD3)
        self.ids = Ids()
        self.run_id = run_id
        self.runtime = False  # 칸 바른 entry 를 지났나 (계획 T)
        self.names = {}       # (원본 pid, 핸들 값) → (전체 이름 또는 None, object 또는 None) (계획 CV · ED40 · H01·H02 E)
        self.stubs = {}       # v1 process_id → [(base, end), …] ntdll·win32u 영역 — 2 차가 seq 차례로 듦 (계획 DJ)


def record(seq, name, context, payload):
    """run.start 밖 v1 줄 — 칸 차례 seq, event, context, payload (계획 K)."""
    return {"seq": seq, "event": name, "context": context, "payload": payload}


def pick_run_id(option, event):
    """--run-id, 없으면 exe 파일 이름에서 마지막 확장자를 뺀 것, 그것도 없으면 r1 (계획 E)."""
    if option is not None:
        return option
    exe = event.get("exe")
    name = os.path.splitext(os.path.basename(exe))[0] if isinstance(exe, str) else ""
    return name or DEFAULT_RUN_ID


def convert_run_start(event, job):
    """run_start → run.start. 겉 틀 schema_version·run_id 는 이 줄에만 (계획 G)."""
    payload = {}
    if job.scan.has_process:  # 첫 pid = 루트, 첫 tid = 주 스레드 — Src/nt/Process.cpp:1624
        payload["root_process"] = {"process_id": "p1", "main_thread_id": "t1"}
    return [{"schema_version": SCHEMA_VERSION, "run_id": pick_run_id(job.run_id, event), "seq": event["seq"],
             "event": "run.start", "context": None, "payload": payload}]


def convert_image_map(event, job):
    """image_map → module.load. pid 없는 줄 = 루트의 exe·ntdll (계획 H · Src/nt/AddressSpace.cpp:334).

    프로세스 못 만든 실행에선 안 불림 — classify 가 unconverted 로 셈 (ED2 · 계획 O).
    ntdll·win32u 는 job.stubs 에도 적음 — syscall.call direct 용 (E12 계획 DJ).
    path 는 원본의 비어 있지 않은 문자열만 옮기며, 없으면 칸을 생략한다 (H03 · K8).
    바른 target {"pid"} 가 있으면 그 프로세스 — 스텁 자리도 그쪽 (W01 · qa-tools.md "내보내기 프로세스 정하기").
    """
    target = event.get("target")  # 자식 exe·ntdll — 부모 스레드가 씀 (W01 · N08b e51ca99 Src/EventLog.cpp:634·:653-655)
    if isinstance(target, dict) and is_hex(target.get("pid")):
        process = job.ids.process(target["pid"])
    else:  # target 없음·틀림 → 줄 pid (W01 S2 — target_objects 꼴, 셈 0)
        process = job.ids.process(event["pid"]) if "pid" in event else "p1"
    if event["name"].lower() in STUB_MODULES:  # 지우지 않음 — module.unload 없음 (계획 DJ · ED12)
        base = int(event["base"], 16)
        job.stubs.setdefault(process, []).append((base, base + int(event["size"], 16)))
    payload = {"module_id": job.ids.module()}
    path = event.get("path")
    if isinstance(path, str) and path != "":  # 원본 path — Src/EventLog.cpp WriteImageMap (H03 · K8). 옛 로그엔 없음
        payload["path"] = path
    payload.update(base=norm_hex(event["base"]), module_name=event["name"],
                   image_size_bytes=int(event["size"], 16))
    return [record(event["seq"], "module.load", {"process_id": process}, payload)]


def convert_entry(event, job):
    """entry → thread.execute (스레드가 시작 주소 Win32StartAddress 에 처음 닿음 — 주 스레드 Src/nt/UserRun.cpp · 추가 스레드 Src/nt/Scheduler.cpp 셈 블록 훅, H04)."""
    context = {"process_id": job.ids.process(event["pid"]), "thread_id": job.ids.thread(event["tid"])}
    job.runtime = True  # 여기부터 phase runtime (계획 T)
    return [record(event["seq"], "thread.execute", context, {"execution_address": norm_hex(event["addr"])})]


def api_symbol(fn):
    """callee.symbol — 이름, 서수만이면 fn 통째 (`wusys.dll!#42021`, ED7 · Src/nt/ApiTrace.cpp:171·:217)."""
    name = export_name(fn)
    return fn if name.startswith("#") else name


def convert_api_call(event, job):
    """api_call (API 줄) → api.call. va = 돌아갈 주소 (A6), 짝 없으면 return 칸 없음,
    속 default 면 outcome (E2·B1 · 계획 S·AI).

    표가 있는 줄에 arguments (계획 M01 규칙 1·6 · MD1).
    """
    context = {"process_id": job.ids.process(event["pid"]), "thread_id": job.ids.thread(event["tid"]),
               "code_location": {"va": norm_hex(event["from"])},
               "phase": "runtime" if job.runtime else "init",
               "entered_from": {"kind": "sample"}}  # B4 — kind 만
    symbol = api_symbol(event["fn"])
    payload = {"callee": {"symbol": symbol}}
    arguments = api_arguments(event, job.api_table.get(symbol), job, API_TEXT_FIELD_OWNERS.get(symbol))
    if arguments is not None:
        payload["arguments"] = arguments
    rax = job.scan.api_lines[event["seq"]]
    if rax is not None:
        payload["return"] = {"raw": norm_hex(rax)}
        if symbol in job.api_returns:  # 반환 핸들 — 값 안 가림, 실패 값 (0·-1) 은 Petri 성공 판정표가 거름 (PR31-HL)
            payload["return"]["decoded"] = {"type": "handle"}
        if event["seq"] in job.scan.defaulted:  # return 있을 때만 (E2 · 계획 AI·AK · ED14) · B1
            payload["return"]["outcome"] = "default"
    return [record(event["seq"], "api.call", context, payload)]


def api_arguments(event, spec, job, owner=None):
    """원본 args 앞칸 → API 인자. 장부는 읽기만 함 (계획 M01 규칙 2 ~ 7 · MD1). (계획 M02 번역기 규칙 1 ~ 5)
    owner = 구조체 포인터 인자 이름 — 그 뒤에 구조체 칸 글을 더함 (PR31-RA · MD4)."""
    args = event.get("args")
    if spec is None or not isinstance(args, list) or not args:
        return None
    used = args[:min(len(spec), API_ARG_CELLS)]
    if not all(is_hex(value) for value in used):
        return None
    pid = int(event["pid"], 16)
    cells = []
    texts = event.get("texts")
    for (name, direction, mask, kind), value in zip(spec, used):
        cell = {"name": name, "raw": hex(int(value, 16) & mask)}
        if kind in API_HANDLE_TYPES and direction == "in":  # 계획 M01 규칙 4
            cell["decoded"] = handle_decoded(job.names.get((pid, int(value, 16)), (None, None))[1])
        elif isinstance(texts, dict) and isinstance(texts.get(name), str):
            cell["decoded"] = {"type": "string", "value": texts[name]}
        cell["direction"] = direction
        cells.append(cell)
        if name == owner and isinstance(texts, dict):
            names = {row[0] for row in spec}
            cells.extend({"name": f"{owner}.{field}", "decoded": {"type": "string", "value": value}, "direction": "in"}
                         for field, value in texts.items() if field not in names and isinstance(value, str))
    return cells


def syscall_return(event):
    """syscall.call.return — raw = status, by 가 default 일 때만 outcome (A11 · 덤 · Src/EventLog.cpp:551-554)."""
    result = {"raw": norm_hex(event["status"])}
    if event["by"] == "default":
        result["outcome"] = "default"
    return result


def join_name(base, relative):
    """바탕 이름 + 상대 이름 — 빈 상대는 바탕 그대로, 바탕이 \\ 로 끝나면 구분자 안 더함 (계획 CV)."""
    if relative == "":
        return base
    return base + relative if base.endswith("\\") else base + "\\" + relative


def full_object_name(event, names):
    """줄의 전체 객체 이름 — 루트 0 은 obj_name 그대로, 아니면 장부의 바탕에 이음. 모르면 None (계획 CV)."""
    # 원본 obj_root "0x%llx" — main 9c52d8f Src/EventLog.cpp:644
    # obj_name 은 이름 포인터가 0 아니고 읽혔을 때만 — main 9c52d8f Src/nt/Syscall.cpp:574
    root, name = event.get("obj_root"), event.get("obj_name")
    if not is_hex(root) or not isinstance(name, str):
        return None
    if int(root, 16) == 0:
        return name
    entry = names.get((int(event["pid"], 16), int(root, 16)))  # (이름, object) — 잇기는 이름만 (H01 표 2 · H02 E)
    return None if entry is None or entry[0] is None else join_name(entry[0], name)


def text_decoded(event, full):
    """글자 인자 decoded — {인자 이름: decoded}. OA 는 엑셀 행 3, ValueName·FileName 은 행 2 (계획 CT·CU·CW · C6)."""
    texts = {}
    if is_hex(event.get("obj_root")) and is_hex(event.get("obj_attr")):  # 둘은 늘 같이 씀 (main 9c52d8f)
        oa = {"type": "object_attributes"}  # 키 차례 type, (object_name), attributes (계획 CU)
        if full is not None:
            oa["object_name"] = full
        oa["attributes"] = norm_hex(event["obj_attr"])
        texts["ObjectAttributes"] = oa
    # 원본 칸 → 진짜 인자 이름 (main 9c52d8f Src/EventLog.cpp:656) · port_name·param_strs 는 안 봄 (계획 CT)
    for key, arg in (("value_name", "ValueName"), ("file_name", "FileName")):
        if isinstance(event.get(key), str):  # 빈 글도 그대로, 글 아니면 무시 (계획 CW)
            texts[arg] = {"type": "string", "value": event[key]}
    return texts


def region_decoded(event):
    """뷰 떼기 BaseAddress decoded {"type":"pointer","region":{base, size}} — 못 풀면 None (A4 · 계획 DB·DC·DE)."""
    # 원본 region = 성공한 뷰 떼기 줄 끝 {"base","size"(,"pid")} "0x%llx" — main 9a53885 Src/EventLog.cpp:738-760
    region = event.get("region")
    if event["name"] not in UNMAP_NAMES or not isinstance(region, dict):
        return None
    base, size = region.get("base"), region.get("size")  # pid 는 버림 (계획 DE · ED41)
    if not is_hex(base) or not is_hex(size):  # 정수·글 아닌 값도 안 붙임 (계획 DC)
        return None
    # base 16 진 맞춤 · size 정수 = A4 예 · ED41. 품나·status·size 0 은 안 봄 (계획 DD — Petri 6e3e08f _memory_unmap 이 봄)
    return {"type": "pointer", "region": {"base": norm_hex(base), "size": int(size, 16)}}


def line_objects(event, full, returned, job):
    """돌아온 줄의 out 이름 → object 를 만듦 (H01 계획 A·F · H02 계획 F · H05 · H06)."""
    if not returned:  # 돌아오지 않은 줄은 자식 번호표도 안 건드림 (H02 계획 F)
        return {}
    kind = OBJECT_TYPES.get(event["name"])
    if kind is not None and full is not None:
        out = handle_out(event, job.table)
        return {key: {"type": kind, "name": full} for key in out} if isinstance(out, dict) else {}
    if event["name"] == "NtCreateUserProcess":
        return child_objects(event, job)
    if event["name"] in TARGET_HANDLES:
        return target_objects(event, job)
    return {}


def child_objects(event, job):
    """바른 자식 pid·tid 를 번호표와 out object 로 옮김 (H02 계획 A·D·F)."""
    child = event.get("child")
    if not isinstance(child, dict) or not is_hex(child.get("pid")) or not is_hex(child.get("tid")):
        return {}
    process = job.ids.process(child["pid"])  # pid 먼저 (H02 계획 A · export_handover :292 K4)
    thread = job.ids.thread(child["tid"])  # tid 다음 (H02 계획 A)
    # 키 차례 type, id, 글, 상태 (answers :243 · H02 계획 D)
    # creation_flags 는 syscall 층에 없음 (Petri 6e3e08f :389-390 · H02 계획 C)
    made = {"type": "process", "id": process}
    for key in ("image_path", "command_line"):
        if isinstance(child.get(key), str):
            made[key] = child[key]
    state = start_state(event, job)
    if state is not None:
        made["initial_thread_state"] = state
    # 스레드 키 차례 (Petri 6e3e08f :862-864 · :508-520)
    return {"ProcessHandle": made, "ThreadHandle": {"type": "thread", "id": thread, "process_id": process}}


def target_objects(event, job):
    """바른 target pid(·tid) 를 번호표와 out object 로 옮김 (H05 계획 번역기)."""
    target = event.get("target")
    handle = TARGET_HANDLES[event["name"]]
    if not isinstance(target, dict) or not is_hex(target.get("pid")):
        return {}
    if handle == "ThreadHandle" and not is_hex(target.get("tid")):
        return {}
    process = job.ids.process(target["pid"])
    if handle == "ThreadHandle":
        thread = job.ids.thread(target["tid"])
        return {handle: {"type": "thread", "id": thread, "process_id": process}}
    return {handle: {"type": "process", "id": process}}


def start_state(event, job):
    """같은 부름 뒤 풀기, 없으면 ThreadFlags bit0 으로 초기 상태를 정함 (H02 계획 B · 표 3)."""
    # run14 CreateProcessInternalW +0x30af 는 ThreadFlags = 1 을 조건 없이 넘김
    # +0x5bb2 ~ +0x5bc0 은 CREATE_SUSPENDED (4) 없을 때만 +0x5bd3 NtResumeThread 를 부름
    # 한계: 시스템 부모는 같은 스레드가 같은 핸들 값을 뒤에 다시 풀어도 맞다고 봄 (H02 계획 B)
    parent = job.scan.parents.get(event["seq"])
    out = event.get("out")
    handle = out.get("ThreadHandle") if isinstance(out, dict) else None
    if parent is not ON_SAMPLE and is_hex(handle):
        pid, tid = thread_key(event)
        key = (pid, tid, None if parent is None else parent[0], int(handle, 16))
        if job.scan.resumes.get(key, -1) > event["seq"]:
            return "runnable"
    args = event.get("args")
    # 인자표 8째 ThreadFlags bit0 → KeSuspendThread (run9 PspInsertThread +0x2db · +0x2e0)
    if isinstance(args, list) and len(args) >= 8 and is_hex(args[7]):
        return "suspended" if int(args[7], 16) & 1 else "runnable"
    return None


def ledger_object(made):
    """프로세스는 장부·in 칸용 짧은 꼴로 둠 (H02 계획 D · 엑셀 :446·:452)."""
    if made is not None and made["type"] == "process":
        return {"type": "process", "id": made["id"]}
    return made


def handle_out(event, table):
    """원본 out 에서 인자표가 핸들 아닌 자료형으로 아는 키를 뺀 사전 — 장부·object 는 핸들만 (H06 계획 번역기)."""
    out = event.get("out")
    if not isinstance(out, dict):
        return out
    kinds = {row[0]: row[3] for row in table.get(event["name"], ())}
    # Disposition 1·2 가 장부 핸들로 들어가거나 RegionSize 0x1000 이 같은 값 핸들을 지우는 것을 막음 (H06 계획 번역기)
    return {key: value for key, value in out.items() if kinds.get(key, "PHANDLE") == "PHANDLE"}


def remember_names(event, names, full, returned, made, table):
    """이름 장부 넣기·빼기 — 돌아온 out 핸들의 이름·object, 성공 NtClose 는 지움 (계획 CV · H01·H02 · H06 핸들만)."""
    # 한계: out 이 있는 핸들만 앎 · 게스트가 넘긴 글을 이은 이름 (커널이 정리한 이름 아님)
    pid = int(event["pid"], 16)
    out = handle_out(event, table)
    if returned and isinstance(out, dict):  # 키 이름·status·by 는 안 봄 (out 은 성공 줄에만 — E09 CM)
        for key, value in out.items():
            if not is_hex(value):
                continue
            entry = (full, ledger_object(made.get(key)))  # 키·파일 = (이름, {type, name}) · 자식 = (None, object) (H02 계획 E)
            if entry != (None, None):
                names[(pid, int(value, 16))] = entry
            else:  # 이름·object 없는 객체가 같은 값을 다시 받음
                names.pop((pid, int(value, 16)), None)
    forget_closed(event, names, pid)


def forget_closed(event, names, pid):
    """NtClose 가 NT_SUCCESS 이고 args[0] 이 16 진 글이면 그 핸들을 장부에서 지움 (계획 CV 빼기)."""
    args = event.get("args")
    if event["name"] != "NtClose" or int(event["status"], 16) >= 0x80000000:
        return
    if isinstance(args, list) and args and is_hex(args[0]):
        names.pop((pid, int(args[0], 16)), None)


def handle_decoded(obj):
    """핸들 decoded {"type":"handle"} — object 가 있으면 새 사전으로 붙임 (H01 계획 E · H02 계획 D · 엑셀 :447)."""
    decoded = {"type": "handle"}
    if obj is not None:
        decoded["object"] = dict(obj)  # 칸마다 새 사전 — 키 차례 그대로
    return decoded


def argument_cell(row, value, out, decodeds, handles):
    """인자 칸 — name, raw, (decoded), direction, (post_call) 차례. 핸들·글자·뷰 영역을 풂 (계획 CN·CL·CT·DB · H01·H02)."""
    name, direction, mask, kind = row
    names, pid, made = handles  # 장부 · 원본 pid · 이 줄 {out 이름: object} (H01·H02)
    cell = {"name": name, "raw": hex(int(value, 16) & mask)}  # 표 폭으로 자름 (계획 BD · ED19)
    if kind == "HANDLE" and direction == "in":  # 값 안 가림 — -1·-2·0 도 (계획 CL · 엑셀 행 6 · ED38)
        cell["decoded"] = handle_decoded(names.get((pid, int(value, 16)), (None, None))[1])  # 넣기 전 (H01 B·C·F)
    elif direction == "in" and name in decodeds:  # 이름 같은 in 칸에만 — 핸들 칸과 안 겹침 (계획 CT·CX·DB · 엑셀 행 2·3 · A4)
        cell["decoded"] = decodeds[name]
    cell["direction"] = direction
    got = out.get(name)  # 원본 out = {진짜 out 인자 이름: "0x…"} (main 1acefad Src/EventLog.h:75-86)
    if direction == "out" and is_hex(got):  # 꼴 틀린 값·in 인자 이름은 무시 (계획 CP)
        # 폭으로 안 자름 — 핸들 8 B 날값. handle_id 는 안 넣음 (계획 CM · A4·A5 · 엑셀 행 5)
        # object 는 표 열기 줄 이름 있을 때 (H01 A) · 자식 만들기 (H02)
        if kind == "PHANDLE":
            cell["post_call"] = {"raw": norm_hex(got), "decoded": handle_decoded(made.get(name))}
        else:  # 핸들 밖 out 값 — raw 만, decoded 없음 (H06 · 팀원 답 A4 · Petri _post_value 가 raw 로 물러남)
            cell["post_call"] = {"raw": norm_hex(got)}
    return cell


def syscall_arguments(event, table, returned, decodeds, handles):
    """syscall.call.arguments — 인자표에 있는 이름만, 앞에서 min(표, args) 칸. 못 내면 None (계획 AZ·BA·BE · C6)."""
    # C6 (emu_schema_v1_answers.md:220-221) 이름·방향은 D3 파생만 · A3·A4 (:61-66·:72) index 빼고 direction 남김
    # · 핸들 decoded·post_call 은 A5 · 계획 CL·CM 으로 붙임 (argument_cell)
    # · 글자 decoded 는 C6 · 엑셀 행 2·3 · 계획 CT ~ CW 로 붙임 (text_decoded → argument_cell)
    # · 뷰 떼기 BaseAddress region 은 A4 예외 · 계획 DB ~ DF 로 붙임 (region_decoded → convert_syscall → argument_cell)
    # · 핸들 object 는 H01 계획 표 3·4 — 장부 handles 로 (argument_cell)
    spec = table.get(event["name"])
    args = event.get("args")  # 레지스터 넷 + 스택 인자, 칸마다 "0x%llx" — Src/nt/Syscall.cpp:513-514 · Src/EventLog.cpp:546-550
    if spec is None or not isinstance(args, list) or not args:
        return None
    used = args[:len(spec)]  # 뒤 칸 (N ≤ 4 의 레지스터 찌꺼기) 은 안 봄. 모자라면 있는 것만 (계획 BA)
    if not all(is_hex(value) for value in used):
        return None
    out = event.get("out") if returned else None  # 돌아오지 않은 줄은 post_call 없음 (계획 CO · E2)
    out = out if isinstance(out, dict) else {}  # 사전 아니면 무시 (계획 CP)
    return [argument_cell(row, value, out, decodeds, handles) for row, value in zip(spec, used)]


def syscall_context(event, job, parent):
    """syscall.call context 와 direct — rip 이 16 진 글일 때만 code_location·direct (A6 · B4 · 계획 DI ~ DM)."""
    process = job.ids.process(event["pid"])
    context = {"process_id": process, "thread_id": job.ids.thread(event["tid"])}
    rip = event.get("rip")
    direct = None
    if is_hex(rip):  # 없음·글 아님·정수 → 두 칸 다 없음, missing 0 (계획 DI)
        context["code_location"] = {"va": norm_hex(rip)}  # SYSCALL 명령 자리 그대로, +2 안 함 (main 8ba563a · ED42)
        at = int(rip, 16)
        # 같은 프로세스의 앞선 영역만 (계획 DJ)
        direct = not any(base <= at < end for base, end in job.stubs.get(process, ()))
    context["phase"] = "runtime" if job.runtime else "init"  # 계획 AC (B3)
    sample = parent is not None or direct is True  # 부모 · ED10 · direct 중 하나 (B4 :143 · 계획 DK)
    context["entered_from"] = {"kind": "sample" if sample else "system"}
    return context, direct


def convert_syscall(event, job):
    """syscall → syscall.call. 부모·돌아오지 않음은 1 차 표 (계획 AA·AB · A2·E2), 자리·direct 는 syscall_context, 인자는 인자표 (계획 BF)."""
    seq = event["seq"]
    parent = job.scan.parents.get(seq)
    context, direct = syscall_context(event, job, parent)
    payload = {"symbol": event["name"]}  # 번호 칸 안 냄 (덤)
    if direct is not None:  # symbol 뒤 arguments 앞 (계획 DM · 엑셀 :43)
        payload["direct"] = direct
    returned = seq not in job.scan.no_return
    full = full_object_name(event, job.names)  # 이 줄 out 을 넣기 전 장부로 (계획 CV)
    made = line_objects(event, full, returned, job)  # 이 줄 out 칸 → object · 자식 번호표는 여기서 (H02 계획 A·F)
    handles = (job.names, int(event["pid"], 16), made)  # 넣기 전 장부 (H01 계획 C)
    decodeds = text_decoded(event, full)
    region = region_decoded(event) if returned else None  # 돌아오지 않은 줄엔 안 붙임 — post_call 과 같음 (계획 DF · E2)
    if region is not None:
        decodeds["BaseAddress"] = region
    arguments = syscall_arguments(event, job.table, returned, decodeds, handles)
    remember_names(event, job.names, full, returned, made, job.table)  # 표 밖·arguments 못 낸 줄도 (계획 CV)
    if arguments is not None:  # symbol, (arguments), (return) 차례 — 돌아오지 않은 줄에도 붙음 (계획 AZ·BF · E2)
        payload["arguments"] = arguments
    if returned:  # 돌아오지 않음 → return 칸 통째 없음 (계획 AD · E2)
        payload["return"] = syscall_return(event)
    line = {"seq": seq}
    if parent is not None and parent is not ON_SAMPLE:  # 부모 둘은 늘 같이, seq 바로 뒤 (A2 · 갈림길 3)
        line["parent_seq"], line["parent_api"] = parent
    line.update(event="syscall.call", context=context, payload=payload)
    return [line]


def end_record(seq, scan):
    """run.end — 칸 바른 루트 process_exit 가 있으면 guest_exit + 루트 (첫 pid) 의 status, 아니면 execution_error (계획 I).

    원본 stop 이 있으면 stopped_reason (= stop.reason 그대로) · waiters 가 있으면 stopped_waiters (기다린 syscall 이름)
    — Petri result.rs 가 run.end 의 stopped_reason 을 결과 end 로 옮김 (ED45)."""
    if scan.exit_status is None:
        payload = {"reason": "execution_error", "exit_code": None}
    else:
        payload = {"reason": "guest_exit", "exit_code": norm_hex(scan.exit_status)}
    if scan.stop is not None:
        payload["stopped_reason"] = scan.stop["reason"]
        waiters = scan.stop.get("waiters")  # NO_READY_THREAD 때만 — Src/EventLog.h WriteStop 주석 (D65)
        if isinstance(waiters, list):
            payload["stopped_waiters"] = [w["name"] for w in waiters if isinstance(w, dict) and is_text(w.get("name"))]
    return record(seq, "run.end", None, payload)


def convert_run_end(event, job):
    """run_end → run.end (자리 = 원본 run_end seq, Src/main.cpp:295). exit 는 안 옮김, stop 은 end_record (ED45)."""
    return [end_record(event["seq"], job.scan)]


CONVERT = {
    "run_start": convert_run_start,
    "image_map": convert_image_map,
    "syscall": convert_syscall,
    "api_call": convert_api_call,
    "entry": convert_entry,
    "run_end": convert_run_end,
}


def convert_records(file, job, reader, counts):
    """2 차 훑기 — 남은 줄마다 번호표를 본 뒤 바꾼다. 원본 run_end 가 없으면 맨 끝에 run.end (계획 F·I)."""
    for event in read_events(file, reader):
        job.ids.see(event)
        name = classify(event, job.scan)
        counts[name] += 1
        if name == "converted":
            yield from CONVERT[event["ev"]](event, job)
    if not job.scan.has_end:
        yield end_record(job.scan.last_seq + 1, job.scan)


# ---------------------------------------------------------------- 쓰기 (계획 K)

def encode(entry):
    """한 줄 JSON (ASCII 만, 줄 끝 `\\n`) — 같은 입력이면 같은 바이트."""
    return (json.dumps(entry, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def temp_path(out):
    """OUT 과 같은 폴더의 `.<OUT 이름>.tmp` (round_classify.py:1228-1240 꼴)."""
    return os.path.join(os.path.dirname(out) or ".", f".{os.path.basename(out)}.tmp")


def remove_quietly(path):
    """있으면 지운다. 못 지워도 넘김."""
    try:
        os.unlink(path)
    except OSError:
        pass


def write_atomic(out, entries):
    """entries 를 임시 파일에 흘려 쓰고 os.replace 로 놓는다 → 쓴 줄 수. 실패하면 임시 파일을 지운다."""
    temp = temp_path(out)
    written = 0
    try:
        try:
            os.unlink(temp)  # 옛 임시
        except FileNotFoundError:
            pass
        with os.fdopen(os.open(temp, TEMP_FLAGS, 0o644), "wb") as file:
            for entry in entries:
                file.write(encode(entry))
                written += 1
        os.replace(temp, out)
    except BaseException:
        remove_quietly(temp)
        raise
    return written


# ---------------------------------------------------------------- 회차 round (계획 BK ~ BX · event-export.md:200-209)

def out_dir_ok(out_dir, round_dir):
    """DIR 이 회차 폴더 자체도, set 폴더 자체·안도 아닌가 (realpath 비교 — DIR 이 아직 없어도, 계획 BV)."""
    real_out = os.path.realpath(out_dir)
    if real_out == os.path.realpath(round_dir):
        return False
    for set_name in round_runner.ALL_SETS:  # Script/round_runner.py:60
        real_set = os.path.realpath(os.path.join(round_dir, set_name))
        if os.path.commonpath([real_out, real_set]) == real_set:
            return False
    return True


def check_round(args):
    """회차 폴더 길 → 없거나 DIR 자리가 틀리면 ExportError. DIR 은 만들지 않음 (계획 BV)."""
    round_dir = os.path.join(args.runs_root, f"round{args.round}")  # Script/round_classify.py:1626 꼴
    if not os.path.isdir(round_dir):
        raise ExportError(f"no round folder: {round_dir}")
    if not out_dir_ok(args.out_dir, round_dir):
        raise ExportError(f"out-dir is the round folder or inside a set folder: {args.out_dir}")
    return round_dir


def make_folder(path):
    """폴더를 만든다 (있으면 넘김). 못 만들면 ExportError (계획 BV)."""
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as error:
        raise ExportError(f"cannot make output folder: {path} ({error.strerror})") from None


def make_out_dirs(out_dir, samples):
    """DIR 과, 샘플이 하나라도 있는 set 의 DIR/<set> 만 만든다 — 풀 전에 (계획 BW)."""
    make_folder(out_dir)
    sets = {os.path.basename(os.path.dirname(path)) for path in samples}
    for set_name in round_runner.ALL_SETS:
        if set_name in sets:
            make_folder(os.path.join(out_dir, set_name))


def export_sample(sample_dir, out_dir, table, api_table, api_returns=None):
    """샘플 폴더 하나 → export.csv 행 사전. 회차 폴더엔 아무것도 안 씀 (계획 BM ~ BQ · BX).

    받은 두 표로 변환 (M01 · MD1).
    """
    set_name, sha = os.path.basename(os.path.dirname(sample_dir)), os.path.basename(sample_dir)
    row = dict.fromkeys(ROUND_COLUMNS, "")
    row.update(sha256=sha, set=set_name)
    if round_classify.SHA_RE.fullmatch(sha) is None:  # Script/round_classify.py:144 — 출력 길도 안 만듦 (계획 BM)
        row.update(result="skipped", note="bad folder name")
        return row
    out = os.path.join(out_dir, set_name, f"{sha}.jsonl")
    if not round_runner.meta_done(sample_dir):  # 실행기가 맨 나중에 놓음 (round_runner.py:282 · :420-442, 계획 BN)
        remove_quietly(out)  # 낡은 출력 (계획 BQ)
        row.update(result="skipped", note="no meta.json")
        return row
    try:
        # run_id = 폴더 (BO)
        counts, written = convert_file(os.path.join(sample_dir, "events.jsonl"), out, sha, table, api_table,
                                       api_returns)
    except ExportError as error:  # 그 샘플만 error — 다음 샘플로 (계획 BP·BQ)
        remove_quietly(out)
        row.update(result="error", note=str(error))
        return row
    row.update({name: counts[name] for name in ("read",) + COUNT_NAMES}, result="ok", wrote=written)
    return row


def export_rows(samples, out_dir, table, api_table, jobs, api_returns=None):
    """샘플마다 export_sample — jobs 1 이면 차례로, 2 이상이면 프로세스 풀 (차례 보존 · round_classify.py:1243 꼴).

    풀 자식도 받은 두 표만 씀 (M01 · MD1).
    """
    # 자식은 받은 표만 씀 (계획 BT)
    work = functools.partial(export_sample, out_dir=out_dir, table=table, api_table=api_table,
                             api_returns=api_returns)
    if jobs <= 1 or len(samples) <= 1:
        return [work(path) for path in samples]
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(work, samples, chunksize=4))


def round_csv_text(rows):
    """export.csv 글 (round_classify.py:1213-1220 꼴, 계획 BR)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(ROUND_COLUMNS)
    for row in rows:
        writer.writerow([row[column] for column in ROUND_COLUMNS])
    return buffer.getvalue()


def write_export_csv(out_dir, rows):
    """모든 샘플이 끝난 뒤 DIR/export.csv 를 한 번 쓴다. 못 쓰면 ExportError (계획 BR·BV)."""
    path = os.path.join(out_dir, "export.csv")
    try:
        round_classify.write_text_atomic(path, round_csv_text(rows))  # Script/round_classify.py:1223
    except OSError as error:
        raise ExportError(f"cannot write export.csv: {path} ({error.strerror})") from None


def round_line(rows, out_dir):
    """`round` 표준 출력 한 줄 — 셈과 경로만 (계획 BS)."""
    results = [row["result"] for row in rows]
    wrote = sum(row["wrote"] for row in rows if row["result"] == "ok")
    return (f"samples {len(rows)} · ok {results.count('ok')} · error {results.count('error')} · "
            f"skipped {results.count('skipped')} · wrote {wrote} → {out_dir}")


# ---------------------------------------------------------------- 명령줄 (계획 A·L·M)

def same_file(file, out):
    """OUT 이 IN 과 같은 파일인가 (OUT 이 IN 을 가리키는 링크 포함). OUT 을 못 보면 아님."""
    try:
        return os.path.samestat(os.fstat(file.fileno()), os.stat(out))
    except OSError:
        return False


def scan_file(file):
    """1 차 훑기."""
    scan = Scan()
    for event in read_events(file, Reader()):
        scan.feed(event)
    return scan


def convert_file(path, out, run_id, table, api_table, api_returns=None):
    """IN → OUT (table·api_table = 두 인자표, api_returns = 반환 핸들 표). → (셈, 쓴 줄 수).

    종료 2 까닭이면 ExportError (계획 M 차례 · PR31-HL).

    두 표를 Job에 전달 (M01 · MD1).
    """
    file = round_runner.open_box_log(path)
    if file is None:
        raise ExportError(f"cannot open input (missing, link, FIFO or folder): {path}")
    try:
        with file:
            if same_file(file, out):
                raise ExportError(f"output is the input file: {out}")
            scan = scan_file(file)
            if scan.first_ev != "run_start":
                raise ExportError(f"first kept event is not run_start: {path}")
            reader = Reader()
            counts = dict.fromkeys(("converted", "missing", "unknown", "unconverted"), 0)
            try:
                job = Job(scan, run_id, table, api_table, api_returns)
                written = write_atomic(out, convert_records(file, job, reader, counts))
            except OSError as error:
                raise ExportError(f"cannot write output: {out} ({error.strerror})") from None
    except round_runner.LogUnpackError as error:
        raise ExportError(f"cannot unpack input: {error.args[0]} ({error.args[1]})") from None
    counts.update(reader.counts)
    return counts, written


def summary_line(counts, written, out):
    """표준 출력 한 줄 — 셈과 경로만 (샘플에서 온 글은 안 냄, 계획 L)."""
    parts = [f"read {counts['read']}", f"wrote {written}"] + [f"{name} {counts[name]}" for name in COUNT_NAMES]
    return " · ".join(parts) + f" → {out}"


def cmd_convert(args):
    """`convert` 하위 명령 — 종료 0 끝 · 2 입력·출력·인자표 문제.

    두 표를 입력보다 먼저 읽음 (계획 M01 · MD1).
    """
    try:
        table = load_args_table(args.args_table)  # 입력을 열기 전 — 표가 틀리면 OUT 을 안 건드림 (계획 BG·BI)
        api_table, api_returns = load_api_args_table(args.api_args_table)  # 반환 핸들 = no 0 줄 (MD3)
        counts, written = convert_file(args.input, args.output, args.run_id, table, api_table, api_returns)
    except ExportError as error:
        print(f"event_export: {error}", file=sys.stderr)
        return 2
    print(summary_line(counts, written, args.output), flush=True)
    return 0


def cmd_round(args):
    """`round` 하위 명령 — 종료 0 끝 (샘플 실패 포함) · 2 인자표·회차 폴더·DIR·export.csv 문제 (계획 BV).

    두 표를 회차 폴더보다 먼저 한 번씩 읽음 (계획 BT · M01 MD1).
    """
    try:
        table = load_args_table(args.args_table)  # 회차 폴더·DIR 을 보기 전 한 번 (계획 BT)
        api_table, api_returns = load_api_args_table(args.api_args_table)  # 반환 핸들 = no 0 줄 (MD3)
        round_dir = check_round(args)  # 회차 폴더 없음 · DIR 자리 — DIR 을 만들지 않음 (계획 BV)
        os.nice(10)  # 공용 서버 배려 — 풀 자식이 물려받음 (round_classify.py:1630)
        samples = round_classify.list_samples(round_dir)  # Script/round_classify.py:1188 (계획 BL)
        make_out_dirs(args.out_dir, samples)
        rows = export_rows(samples, args.out_dir, table, api_table, args.jobs, api_returns)
        write_export_csv(args.out_dir, rows)  # 모든 샘플이 끝난 뒤 한 번 (계획 BR)
    except ExportError as error:
        print(f"event_export: {error}", file=sys.stderr)
        return 2
    print(round_line(rows, args.out_dir), flush=True)
    return 0


def main(argv=None):
    """명령줄 입구 — convert·round 에 두 인자표 옵션 (계획 M01 · MD1)."""
    parser = argparse.ArgumentParser(prog="event_export", description="PE_emulator 원본 이벤트 로그 → v1 JSONL")
    subparsers = parser.add_subparsers(dest="command", required=True)
    convert = subparsers.add_parser("convert", help="events.jsonl(.zst) 한 개 → v1 JSONL 한 개")
    convert.add_argument("input", metavar="IN")
    convert.add_argument("output", metavar="OUT")
    convert.add_argument("--run-id", default=None)
    convert.add_argument("--args-table", metavar="TSV", default=syscall_args_table.DEFAULT_OUT)  # 계획 BH
    convert.add_argument("--api-args-table", metavar="TSV", default=DEFAULT_API_ARGS)
    convert.set_defaults(func=cmd_convert)
    rounds = subparsers.add_parser("round", help="회차 폴더 → 샘플마다 v1 JSONL · export.csv")  # 계획 BK
    rounds.add_argument("--round", type=round_runner.round_arg, required=True)  # Script/round_runner.py:639
    rounds.add_argument("--runs-root", default="lab/runs")
    rounds.add_argument("--out-dir", required=True)  # 기본값 없음 (계획 BK · 갈림길 1)
    rounds.add_argument("--jobs", type=round_classify.positive_int, default=8)  # Script/round_classify.py:1616
    rounds.add_argument("--args-table", metavar="TSV", default=syscall_args_table.DEFAULT_OUT)
    rounds.add_argument("--api-args-table", metavar="TSV", default=DEFAULT_API_ARGS)
    rounds.set_defaults(func=cmd_round)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
