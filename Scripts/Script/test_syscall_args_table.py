#!/usr/bin/env python3
"""syscall_args_table 시험 — 가짜 카드를 임시 폴더에 만들어 뽑기 규칙·멈춤·명령줄을 보고, 커밋한 표를 D3 와 맞춘다.

python3 -B -m unittest discover -s Script -p 'test_syscall_args_table.py' -v
바깥 레포를 읽지 않는다 (가짜 카드를 임시 폴더에). 진짜 카드와의 대조는 02 손 시험 (계획 :116).
"""

import contextlib
import csv
import io
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import syscall_args_table  # noqa: E402

SCHEMA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "event_schema")
TABLE = os.path.join(SCHEMA_DIR, "syscall_args.tsv")
D3 = os.path.join(SCHEMA_DIR, "emu_d3_names.csv")
TableError = syscall_args_table.TableError

# 위치 글 — 도구의 위치 함수로 만들지 않는다 (같은 함수로 맞추면 시험이 안 됨)
POSITIONS = ("r10", "rdx", "r8", "r9", "[rsp+0x28]", "[rsp+0x30]", "[rsp+0x38]", "[rsp+0x40]",
             "[rsp+0x48]", "[rsp+0x50]")
TABLE_HEAD = "| # | 위치 | 이름 | 자료형 | 방향 | 의미·제약 |\n|---|---|---|---|---|---|\n"
# 진짜 카드처럼 뒤에 "## 인자에 따라 달라지는 동작" 절 + 표 (NtClose.md:81-84) — 섞이지 않아야 함
CARD_TAIL = ("\n## 동작 (의사코드)\n\n본문\n\n## 인자에 따라 달라지는 동작\n\n"
             "| 조건 | 동작 |\n|---|---|\n| 1 | 2 |\n")
# D3 에서 읽는 인자 이름이 표에 없는 둘 — D3 가 두 syscall 을 한 파생 (registry.enumerate) 으로 섞음
# (event_schema_v1.xlsx.txt:498-507 "인자 풀기" 행 17·18 은 따로 적음, 계획 :91)
D3_EXCEPTIONS = {("NtEnumerateKey", "KeyValueInformation"), ("NtEnumerateValueKey", "KeyInformation")}


def arg_line(no, name, arg_type, direction, meaning="뜻", position=None):
    """가짜 카드 인자 줄 하나 (`arg_type` 은 백틱까지 그대로)."""
    where = POSITIONS[no - 1] if position is None else position
    return f"| {no} | {where} | {name} | {arg_type} | {direction} | {meaning} |"


def card_text(name, lines, head=TABLE_HEAD):
    """가짜 카드 글 — `# 이름` · `## 인자` · 표 머리 · 인자 줄 · 다음 절들."""
    return f"# {name}\n\n## 인자\n{head}" + "".join(line + "\n" for line in lines) + CARD_TAIL


FAKE_LINES = [
    arg_line(1, "Handle", "`HANDLE`", "in"),
    arg_line(2, "Base", "`PVOID*`", "in-out"),
    arg_line(3, "Size", "`ULONG`", "in, 선택"),
    arg_line(4, "Flag", "`BOOLEAN`", "out, 선택"),
    arg_line(5, "Class", "`PROCESSINFOCLASS`", "out", "값 범위 [미확인]"),
]


def fake_with(index, line):
    """FAKE_LINES 에서 한 줄만 바꾼 NtFake 카드 글."""
    lines = list(FAKE_LINES)
    lines[index] = line
    return card_text("NtFake", lines)


# 이름 바꾸기 시험용 (이름, 자료형, 폭) — 방향은 모두 in
ALLOC = (("ProcessHandle", "HANDLE", 64), ("BaseAddress", "PVOID*", 64), ("ZeroBits", "ULONG_PTR", 64),
         ("RegionSize", "PSIZE_T", 64), ("AllocationType", "ULONG", 32), ("PageProtection", "ULONG", 32))
MAP = (("SectionHandle", "HANDLE", 64), ("ProcessHandle", "HANDLE", 64), ("BaseAddress", "PVOID*", 64),
       ("ZeroBits", "ULONG_PTR", 64), ("CommitSize", "SIZE_T", 64), ("SectionOffset", "PLARGE_INTEGER", 64),
       ("ViewSize", "PSIZE_T", 64), ("InheritDisposition", "SECTION_INHERIT", 32),
       ("AllocationType", "ULONG", 32), ("PageProtection", "ULONG", 32))


def spec_card(name, spec):
    """(이름, 자료형, 폭) 목록 → 가짜 카드 글."""
    return card_text(name, [arg_line(no, arg, f"`{typ}`", "in") for no, (arg, typ, _) in enumerate(spec, 1)])


def spec_rows(name, spec):
    """(이름, 자료형, 폭) 목록 → 기대 줄 목록."""
    return [(name, str(no), arg, typ, "in", str(bits)) for no, (arg, typ, bits) in enumerate(spec, 1)]


def write_card(cards, kind, name, text):
    """가짜 카드를 `<cards>/<분류>/<이름>.md` 로 씀."""
    os.makedirs(os.path.join(cards, kind), exist_ok=True)
    with open(os.path.join(cards, kind, name + ".md"), "w", encoding="utf-8", newline="") as file:
        file.write(text)


def run(*argv):
    """syscall_args_table.main → (종료 코드, 표준 출력, 표준 오류)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = syscall_args_table.main(list(argv))
    return code, out.getvalue(), err.getvalue()


D3_TEXT = ("﻿구분,이름,구현 DLL,필요한 것,읽는 인자 / 메모\n"
           "syscall (파생),NtA / NtB,ntdll.dll,풀기,Handle Base\n"
           "api (파생),VirtualAlloc,kernel32.dll,풀기,\n")
NTA = card_text("NtA", [arg_line(1, "Handle", "`HANDLE`", "in"), arg_line(2, "Length", "`ULONG`", "in")])
NTB = card_text("NtB", [arg_line(1, "Base", "`PVOID`", "out")])
CLI_CARDS = (("file", "NtA", NTA), ("memory", "NtB", NTB))


def committed_rows():
    """레포의 표 글 → (글, 칸 목록 줄들)."""
    with open(TABLE, encoding="utf-8", newline="") as file:
        text = file.read()
    return text, [line.split("\t") for line in text.splitlines()]


def d3_missing(names_by_syscall):
    """D3 "syscall (파생)" 줄마다 읽는 인자 (`—` 앞) 중 그 줄 syscall 들의 표 이름에 없는 것 → {(이름 칸, 인자)}."""
    with open(D3, encoding="utf-8-sig", newline="") as file:
        rows = [row for row in csv.reader(file) if row and row[0] == syscall_args_table.D3_KIND]
    missing = set()
    for row in rows:
        known = set()
        for name in row[1].split("/"):
            known.update(names_by_syscall[name.strip()])
        missing.update((row[1], arg) for arg in row[4].split("—")[0].split() if arg not in known)
    return missing


class TableTest(unittest.TestCase):
    """1 ~ 6 — 카드 줄 · 미확인 · 나쁜 카드 · 이름 바꾸기 · 명령줄 · 커밋한 표."""

    def temp(self):
        """시험마다 새 임시 폴더 → 경로."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return temp.name

    def cli_case(self, d3=D3_TEXT, cards=CLI_CARDS):
        """임시 폴더에 D3 · 카드를 씀 → (카드 폴더, OUT, D3)."""
        root = self.temp()
        for kind, name, text in cards:
            write_card(os.path.join(root, "cards"), kind, name, text)
        d3_path = os.path.join(root, "d3.csv")
        with open(d3_path, "w", encoding="utf-8", newline="") as file:
            file.write(d3)
        return os.path.join(root, "cards"), os.path.join(root, "out.tsv"), d3_path

    def test_01_card_rows(self):
        rows = syscall_args_table.card_rows(card_text("NtFake", FAKE_LINES), "NtFake")
        self.assertEqual(rows, [
            ("NtFake", "1", "Handle", "HANDLE", "in", "64"),
            ("NtFake", "2", "Base", "PVOID*", "inout", "64"),
            ("NtFake", "3", "Size", "ULONG", "in", "32"),
            ("NtFake", "4", "Flag", "BOOLEAN", "out", "8"),
            ("NtFake", "5", "Class", "PROCESSINFOCLASS", "out", "32"),
        ])

    def test_02_unconfirmed(self):
        cases = {
            "name": fake_with(0, arg_line(1, "Handle [미확인]", "`HANDLE`", "in")),
            "type": fake_with(2, arg_line(3, "Size", "`ULONG` [미확인]", "in, 선택")),
            "direction": fake_with(0, arg_line(1, "Handle", "`HANDLE`", "in [미확인]")),
        }
        for label, text in cases.items():
            with self.subTest(label):
                with self.assertRaises(TableError) as caught:
                    syscall_args_table.card_rows(text, "NtFake")
                self.assertIn("NtFake", str(caught.exception))
                self.assertIn("미확인", str(caught.exception))

    def test_03_bad_card(self):
        good = card_text("NtFake", FAKE_LINES)
        cases = {
            "no section": good.replace("## 인자\n", "", 1),
            "header": good.replace("| 의미·제약 |", "| 의미 |", 1),
            "number 1, 3": fake_with(1, arg_line(3, "Base", "`PVOID*`", "in-out", position="rdx")),
            "arg 2 at r8": fake_with(1, arg_line(2, "Base", "`PVOID*`", "in-out", position="r8")),
            "arg 5 at rsp+0x30": fake_with(4, arg_line(5, "Class", "`PROCESSINFOCLASS`", "out",
                                                       position="[rsp+0x30]")),
            "type FOO": fake_with(2, arg_line(3, "Size", "`FOO`", "in")),
            "direction both": fake_with(2, arg_line(3, "Size", "`ULONG`", "both")),
            "no table rows": card_text("NtFake", [], head=""),
            "five cells": fake_with(0, "| 1 | r10 | Handle | `HANDLE` | in |"),
        }
        for label, text in cases.items():
            with self.subTest(label):
                with self.assertRaises(TableError):
                    syscall_args_table.card_rows(text, "NtFake")

    def test_04_renames(self):
        cards = self.temp()
        write_card(cards, "memory", "NtAllocateVirtualMemory", spec_card("NtAllocateVirtualMemory", ALLOC))
        write_card(cards, "memory", "NtMapViewOfSection", spec_card("NtMapViewOfSection", MAP))
        rows, renamed = syscall_args_table.build(cards, ["NtAllocateVirtualMemory", "NtMapViewOfSection"])
        alloc = spec_rows("NtAllocateVirtualMemory", ALLOC)
        view = spec_rows("NtMapViewOfSection", MAP)
        alloc[5] = ("NtAllocateVirtualMemory", "6", "Protect", "ULONG", "in", "32")
        view[9] = ("NtMapViewOfSection", "10", "Win32Protect", "ULONG", "in", "32")
        self.assertEqual((rows, renamed), (alloc + view, 2))
        changed = self.temp()
        protect = ALLOC[:5] + (("Protect", "ULONG", 32),)
        write_card(changed, "memory", "NtAllocateVirtualMemory", spec_card("NtAllocateVirtualMemory", protect))
        with self.assertRaises(TableError) as caught:
            syscall_args_table.build(changed, ["NtAllocateVirtualMemory"])
        self.assertIn("NtAllocateVirtualMemory", str(caught.exception))

    def test_05_cli(self):
        cards, out, d3 = self.cli_case()
        self.assertEqual(run(cards, out, "--d3", d3), (0, f"syscalls 2 · args 3 · renamed 0 → {out}\n", ""))
        with open(out, "rb") as file:
            self.assertEqual(file.read(), b"syscall\tno\tname\ttype\tdirection\tbits\n"
                                          b"NtA\t1\tHandle\tHANDLE\tin\t64\nNtA\t2\tLength\tULONG\tin\t32\n"
                                          b"NtB\t1\tBase\tPVOID\tout\t64\n")
        stops = {
            "card missing": {"cards": CLI_CARDS[:1]},
            "card twice": {"cards": CLI_CARDS + (("file", "NtB", NTB),)},
            "d3 header": {"d3": D3_TEXT.replace("구분", "종류", 1)},
            "d3 name twice": {"d3": D3_TEXT.replace("NtA / NtB", "NtA / NtA", 1)},
        }
        for label, case in stops.items():
            with self.subTest(label):
                cards, out, d3 = self.cli_case(**case)
                code, stdout, err = run(cards, out, "--d3", d3)
                self.assertEqual((code, stdout), (2, ""))
                self.assertEqual(len(err.splitlines()), 1)
                self.assertTrue(err.startswith("syscall_args_table: "))
                self.assertNotIn("Traceback", err)
                self.assertFalse(os.path.exists(out))

    def test_06_committed_table(self):
        text, lines = committed_rows()
        self.assertNotIn("\r", text)
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(tuple(lines[0]), syscall_args_table.OUT_HEAD)
        rows = lines[1:]
        self.assertEqual(len(rows), 334)  # +NtDeviceIoControlFile 10 (ED46)
        names = syscall_args_table.d3_syscalls(D3)
        self.assertEqual(len(names), 64)
        by_syscall = {}
        for row in rows:
            self.assertEqual(len(row), 6, row)
            args = by_syscall.setdefault(row[0], [])
            self.assertEqual(row[1], str(len(args) + 1), row)
            self.assertNotIn(row[2], args, row)
            self.assertIn(row[4], ("in", "out", "inout"), row)
            self.assertEqual(row[5], str(syscall_args_table.BITS[row[3]]), row)
            args.append(row[2])
        blocks = [row[0] for index, row in enumerate(rows) if index == 0 or rows[index - 1][0] != row[0]]
        self.assertEqual(blocks, names)  # 같은 이름 덩이가 이어져 있고, 덩이 차례 = D3 차례
        self.assertNotIn("PageProtection", [row[2] for row in rows])
        self.assertIn(["NtAllocateVirtualMemory", "6", "Protect", "ULONG", "in", "32"], rows)
        self.assertIn(["NtMapViewOfSection", "10", "Win32Protect", "ULONG", "in", "32"], rows)
        self.assertEqual(d3_missing(by_syscall), D3_EXCEPTIONS)


if __name__ == "__main__":
    unittest.main()
