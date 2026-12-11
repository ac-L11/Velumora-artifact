#!/usr/bin/env python3
"""syscall 인자표 뽑기 — D3 "syscall (파생)" 이름마다 카드 "## 인자" 표를 읽어 TSV 한 개로 쓴다.

쓰는 법:
  python3 Script/syscall_args_table.py CARDS [OUT] [--d3 CSV]
  CARDS = ../windows-syscall-semantics/syscalls · OUT 기본 event_schema/syscall_args.tsv
  · --d3 기본 event_schema/emu_d3_names.csv (둘 다 이 스크립트 폴더 기준)
결과: OUT (TSV) · 표준 출력 한 줄 (syscalls … · args … · renamed … → OUT). 종료 0 / 2 (멈춤 — OUT 안 씀).
재료 = windows-syscall-semantics 카드 (5d397a7) · D3 = PEtri f367ea1 (emu_schema_v1_answers.md:3)
계획 = _workspace/00_planner/E05_syscall-args-table.md · 설계 = _workspace/00_planner/event-export.md
"""

import sys

sys.dont_write_bytecode = True  # 시험이 불러도 Script/__pycache__ 안 생김

import argparse  # noqa: E402
import csv  # noqa: E402
import glob  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

_SCHEMA_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "event_schema"))
DEFAULT_OUT = os.path.join(_SCHEMA_DIR, "syscall_args.tsv")
DEFAULT_D3 = os.path.join(_SCHEMA_DIR, "emu_d3_names.csv")

# ---------------------------------------------------------------- 표 규칙 (계획 AQ·AR·AS·AU)

OUT_HEAD = ("syscall", "no", "name", "type", "direction", "bits")  # TSV 머리 (계획 AQ)

# 카드 방향 글 → 표 방향 (계획 AR · ED17). "선택" 은 v1 에 칸이 없어 버림.
# direction 은 남김 — in 핸들 가르기 (emu_schema_v1_answers.md:72 A4). 출력은 in·out 둘
# (이벤트 로그 형태 구체화.md:280) 이지만 표는 카드 사실 inout 그대로 — out 으로 바꾸는 건 E06.
# in-out 칸 = "꼭 post_call 에 풀어 줄 out 인자" (event_schema_v1.xlsx.txt:456-477 "인자 풀기" 행 8 ~ 12).
DIRECTIONS = {"in": "in", "in, 선택": "in", "out": "out", "out, 선택": "out", "in-out": "inout"}

# 자료형 → 폭 비트 (계획 AU · ED19). 38 종. 표에 없는 자료형은 멈춤.
# MS "Windows Data Types": BOOLEAN = BYTE · ULONG·LONG 32 · ACCESS_MASK = DWORD · NTSTATUS = LONG.
# 열거형 (…_TYPE·…_CLASS·SECTION_INHERIT·SHUTDOWN_ACTION) 은 MSVC 기본 바탕 int (32).
# x64 포인터·SIZE_T·ULONG_PTR·HANDLE 64. P 로 시작한다고 포인터로 보지 않는다 (PROCESSINFOCLASS 는 열거형).
_BITS_8 = ("BOOLEAN",)
_BITS_32 = ("ULONG", "LONG", "ACCESS_MASK", "NTSTATUS",
            "EVENT_TYPE", "TIMER_TYPE", "TOKEN_TYPE", "SECTION_INHERIT", "SHUTDOWN_ACTION",
            "FILE_INFORMATION_CLASS", "KEY_INFORMATION_CLASS", "KEY_VALUE_INFORMATION_CLASS",
            "PROCESSINFOCLASS", "SYSTEM_INFORMATION_CLASS", "THREADINFOCLASS")
_BITS_64 = ("HANDLE", "ULONG_PTR", "SIZE_T",
            "PVOID", "PVOID*", "PHANDLE", "PSIZE_T", "PULONG", "PLARGE_INTEGER", "PIO_STATUS_BLOCK",
            "POBJECT_ATTRIBUTES", "PCOBJECT_ATTRIBUTES", "PCUNICODE_STRING", "PCLIENT_ID", "PCONTEXT",
            "PINITIAL_TEB", "PIO_APC_ROUTINE", "PPS_APC_ROUTINE", "PUSER_THREAD_START_ROUTINE",
            "PPS_ATTRIBUTE_LIST", "PPS_CREATE_INFO", "PRTL_USER_PROCESS_PARAMETERS")
BITS = {**dict.fromkeys(_BITS_8, 8), **dict.fromkeys(_BITS_32, 32), **dict.fromkeys(_BITS_64, 64)}

# 이름 바꾸기 (계획 AS · ED18): (syscall, #) 자리 → (옛 이름, 새 이름). 이 두 자리만 MS 문서 이름으로.
# PEtri 는 인자를 이름으로 찾는다 (emu_schema_v1_answers.md:61-62 A3) · D3 "읽는 인자" 가 이 이름
# (emu_d3_names.csv:57·:59) · syscall 인자 이름은 WDK 문서 이름 먼저 (event_schema_v1.xlsx.txt:617).
# 카드 자리: NtAllocateVirtualMemory.md:43 · NtMapViewOfSection.md:50 (둘 다 phnt 이름 PageProtection).
RENAMES = {
    ("NtAllocateVirtualMemory", 6): ("PageProtection", "Protect"),
    ("NtMapViewOfSection", 10): ("PageProtection", "Win32Protect"),
}


class TableError(Exception):
    """종료 2 로 끝낼 까닭 — 표준 오류 한 줄 (계획 AV)."""


# ---------------------------------------------------------------- D3 (계획 AO)

# 범위 = D3 "syscall (파생)" 줄만 — emu_schema_v1_answers.md:220-221 (C6) · :233-234 (D3) · emu_d3_names.csv:57-105
D3_KIND = "syscall (파생)"
D3_HEAD = ("구분", "이름")


def d3_syscalls(path):
    """D3 CSV → "syscall (파생)" 이름 목록 (CSV 차례, 한 줄 안에서는 적힌 차례)."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as file:
            rows = list(csv.reader(file))
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise TableError(f"cannot read d3: {error}") from None
    if not rows or tuple(rows[0][:2]) != D3_HEAD:
        raise TableError(f"d3 header does not start with {','.join(D3_HEAD)}: {path}")
    names = []
    for row in rows[1:]:
        if row and row[0] == D3_KIND:
            if len(row) < 2:
                raise TableError(f"d3 row without name: {row[0]}")
            names += [name.strip() for name in row[1].split("/")]
    twice = [name for index, name in enumerate(names) if name in names[:index]]
    if twice:
        raise TableError(f"d3 name listed twice: {twice[0]}")  # 표 열쇠가 겹치면 E06 이 못 찾음
    return names


# ---------------------------------------------------------------- 카드 (계획 AP·AT·AV)

# 절 머리는 줄 전체가 "## 인자" 인 것만 — "## 인자에 따라 달라지는 동작" 과 안 섞임 (NtClose.md:81)
SECTION_RE = re.compile(r"^## 인자\n(.*?)(?=^## |\Z)", re.S | re.M)
CARD_HEAD = ["#", "위치", "이름", "자료형", "방향", "의미·제약"]
REGISTERS = ("r10", "rdx", "r8", "r9")


def position(no):
    """인자 # (1 부터) → 카드 위치 글. 5 부터 [rsp+0x28] 에 8 씩 (NtCreateFile.md:25)."""
    return REGISTERS[no - 1] if no <= len(REGISTERS) else f"[rsp+0x{0x28 + 8 * (no - 5):x}]"


def cells_of(line):
    """표 줄 → 칸 글 목록 (앞뒤 빈칸 뺌)."""
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def arg_row(name, no, cells):
    """인자 줄 칸 → TSV 여섯 칸 튜플. 검사 차례 = 칸 수 · 미확인 · # · 위치 · 자료형 · 방향."""
    if len(cells) < len(CARD_HEAD):
        raise TableError(f"{name}: arg {no} has {len(cells)} cells")
    if any("미확인" in cell for cell in cells[:5]):  # 의미·제약 칸은 안 봄 (계획 AT)
        raise TableError(f"{name}: arg {no} unconfirmed (미확인)")
    if cells[0] != str(no):
        raise TableError(f"{name}: arg {no} numbered {cells[0]}")
    if cells[1] != position(no):
        raise TableError(f"{name}: arg {no} at {cells[1]}, expected {position(no)}")
    arg_type = cells[3].strip("`")
    if arg_type not in BITS:
        raise TableError(f"{name}: arg {no} unknown type {arg_type}")
    if cells[4] not in DIRECTIONS:
        raise TableError(f"{name}: arg {no} unknown direction {cells[4]}")
    return (name, str(no), cells[2], arg_type, DIRECTIONS[cells[4]], str(BITS[arg_type]))


def card_rows(text, name):
    """카드 글 → 인자 줄 목록 (`#` 차례). 첫 표 줄 = 머리, 둘째 = 구분 줄, 셋째부터 인자."""
    match = SECTION_RE.search(text)
    if match is None:
        raise TableError(f"{name}: no '## 인자' section")
    lines = [line for line in match.group(1).splitlines() if line.startswith("|")]
    if not lines:
        raise TableError(f"{name}: no table in '## 인자'")
    if cells_of(lines[0]) != CARD_HEAD:
        raise TableError(f"{name}: table header is not {' | '.join(CARD_HEAD)}")
    return [arg_row(name, no, cells_of(line)) for no, line in enumerate(lines[2:], 1)]


def rename(name, rows):
    """RENAMES 자리의 옛 이름 → 새 이름. (줄 목록, 바꾼 수). 자리에 옛 이름이 없으면 멈춤 (카드가 바뀜)."""
    rows = list(rows)
    renamed = 0
    for (syscall, no), (old, new) in RENAMES.items():
        if syscall != name:
            continue
        if no > len(rows) or rows[no - 1][2] != old:
            raise TableError(f"{name}: arg {no} is not {old} (card changed)")
        rows[no - 1] = rows[no - 1][:2] + (new,) + rows[no - 1][3:]
        renamed += 1
    return rows, renamed


def card_path(cards, name):
    """카드 폴더 · 이름 → `<분류>/<이름>.md` 경로. 꼭 한 장이어야 함."""
    found = glob.glob(os.path.join(glob.escape(cards), "*", glob.escape(name) + ".md"))
    if len(found) != 1:
        raise TableError(f"{name}: {len(found)} cards found (expected 1)")
    return found[0]


def build(cards, names):
    """카드 폴더 · 이름 목록 → (이름 차례로 이은 줄 목록, 바꾼 수)."""
    rows, renamed = [], 0
    for name in names:
        path = card_path(cards, name)
        try:
            with open(path, encoding="utf-8") as file:
                text = file.read()
        except (OSError, UnicodeDecodeError) as error:
            raise TableError(f"{name}: cannot read card: {error}") from None
        card, count = rename(name, card_rows(text, name))
        rows += card
        renamed += count
    return rows, renamed


# ---------------------------------------------------------------- 명령줄 (계획 AW·AY)

def table_text(rows):
    """줄 목록 → TSV 글 하나 (머리 + 줄마다 탭 · `\\n`)."""
    return "".join("\t".join(row) + "\n" for row in [OUT_HEAD] + list(rows))


def write_table(out, text):
    """다 뽑은 글을 한 번에 씀 (UTF-8 · `\\n`)."""
    try:
        with open(out, "w", encoding="utf-8", newline="") as file:
            file.write(text)
    except OSError as error:
        raise TableError(f"cannot write output: {error}") from None


def main(argv=None):
    """명령줄 입구 — 종료 0 끝 · 2 멈춤 (OUT 안 씀)."""
    parser = argparse.ArgumentParser(prog="syscall_args_table", description="D3 파생 syscall 인자표 → TSV")
    parser.add_argument("cards", metavar="CARDS", help="windows-syscall-semantics/syscalls 폴더")
    parser.add_argument("out", metavar="OUT", nargs="?", default=DEFAULT_OUT)
    parser.add_argument("--d3", metavar="CSV", default=DEFAULT_D3)
    args = parser.parse_args(argv)
    try:
        names = d3_syscalls(args.d3)
        rows, renamed = build(args.cards, names)
        write_table(args.out, table_text(rows))
    except TableError as error:
        print(f"syscall_args_table: {error}", file=sys.stderr)
        return 2
    print(f"syscalls {len(names)} · args {len(rows)} · renamed {renamed} → {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
