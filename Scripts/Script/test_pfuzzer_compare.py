#!/usr/bin/env python3
"""PFUZZER 비교 도구의 notes·legend·로그와 출력 계약을 확인한다 (422)."""

import contextlib
import csv
import io
import json
import os
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

import pfuzzer_compare as compare

A, B, C = "a" * 64, "b" * 64, "c" * 64
KEY = "software\\microsoft\\windows\\currentversion\\run"


def write_text(path, text):
    """부모 폴더를 만들고 UTF-8 꾸밈 글을 쓴다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def api(name, address, **fields):
    """진짜 로그와 같은 API 사건을 만든다."""
    event = dict(ev="api_call", fn="kernel32.dll!" + name, **{"from": address},
                 from_mod=A + ".exe", caller="exe", callee="sys", pid="0x1004", tid="0x100c")
    return dict(event, **fields)


def start(sha):
    """exe 시작과 이미지 바탕 사건을 만든다."""
    return [dict(ev="run_start", exe=f"/sample/{sha}.exe"),
            dict(ev="image_map", name=sha + ".exe", base="0x400000")]


def registry(name, root, path, access, handle):
    """핸들 이어짐을 시험할 성공 레지스트리 사건을 만든다."""
    return dict(ev="syscall", name=name, pid="0x1004", status="0x00000000", obj_root=root,
                obj_name=path, args=["0x7f00", access, "0x7f10"], out=dict(KeyHandle=handle))


def base_events():
    """직접·chain·다른 모듈 API와 레지스트리 쓰기·읽기를 섞는다."""
    events = start(A) + [api("CreateFileA", "0x412319"), api("CreateFileA", "0x412319", chain=3),
                         api("CreateProcessA", "0x40152f"), api("GetProcAddress", "0x401000")]
    events[3]["fn"] = "kernelbase.dll!CreateFileA"
    events += [dict(api("CreateFileA", "0x10001234"), from_mod="x.dll"),
               dict(api("CreateFileA", "0x404444"), from_mod=A + ".EXE")]
    events += [registry("NtOpenKey", "0x0", "\\Registry\\User\\S-1-5-21-1", "0x20019", "0x20"),
               registry("NtCreateKey", "0x20", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "0xf003f", "0x24"),
               registry("NtOpenKeyEx", "0x20", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                        "0x20019", "0x28")]
    return events


def log_bytes(events, broken=False):
    """빈칸 없는 JSON 바이트 줄과 선택적인 잘린 끝 줄을 만든다."""
    data = "".join(json.dumps(event, separators=(",", ":")) + "\n" for event in events).encode()
    return data + (b'{"seq":12,"ev":"api_call","pid":"0x10' if broken else b"")


def plant_notes(root):
    """중복 해·findings 밖 API가 있는 notes와 legend를 만든다."""
    text = ("Family name: fam1\nBaseline Findings\n-----\n* [API ] CreateFileA @ 2319\n"
            "* [API ] RegCreateKeyExA @ 296D\n* [PERS] Software\\Microsoft\\Windows\\CurrentVersion\\Run\\\n"
            "Fuzzing Findings\n-----\n* [API ] WriteFile @ 10DF\n* [API ] CreateProcessA @ 152F\n"
            "[Mutations applied in the best run (2)]\n* [API ] GetModuleFileNameA @ 12FB    Nothing\n")
    write_text(root / "2018" / A / "notes.txt", text)
    write_text(root / "2019_05_11" / A / "notes.txt",
               "Family name: ignored\nBaseline Findings\n-----\n* [API ] DeleteFileA @ 1111\n")
    write_text(root / "2019_05_11" / B / "notes.txt",
               "Family name: fam2\nBaseline Findings\n-----\n* [PERS] " + KEY.upper() + "ONCE\n")
    head = ('<table><thead><tr><th></th><th colspan="3">Additional behaviors</th></tr></thead><tbody>'
            '<tr><td>1</td><td>0</td><td>1</td><td>0</td></tr><tr><td>No extra activity</td>'
            '<td>Mild additions</td><td>Strong additions</td><td>Fully evasive</td></tr>')
    write_text(root / "legend" / "2018.md",
               head + f"<tr><td></td><td></td><td>{A}</td><td></td></tr></tbody></table>")
    write_text(root / "legend" / "2019_05_11.md",
               head + f"<tr><td>Trojan.X-{B}</td><td></td><td></td><td></td></tr></tbody></table>")
    write_text(root / "legend" / "InTraceLabels.md", "# Structure\n")


class CompareTest(unittest.TestCase):
    """임시 입력만으로 읽기 함수와 CLI 결과를 확인한다."""

    def setUp(self):
        """TMPDIR 아래 notes·기준·탐색 꾸밈을 준비한다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.notes, self.base, self.explore = [self.root / name for name in ("notes", "base", "explore")]
        plant_notes(self.notes)
        self.vocab = self.root / "vocab.tsv"
        write_text(self.vocab, "name\tlayer\tsources\trefs\tmbc\tattack\n")
        for sha, events in ((A, base_events()), (B, start(B)), (C, start(C)[:1])):
            self.write_log(self.base / "pfuzzer" / sha, events, sha == A)
        self.write_log(self.explore / "pfuzzer" / A / "empty", base_events()[:3])
        self.write_log(self.explore / "pfuzzer" / A / "d001", start(A) + [api("WriteFile", "0x4010df"),
                       dict(api("RegCreateKeyExA", "0x40296d"), fn="advapi32.dll!RegCreateKeyExA"),
                       api("CreateFileA", "0x412319")])

    def write_log(self, root, events, broken=False):
        """원문 events.jsonl을 쓴다."""
        root.mkdir(parents=True, exist_ok=True)
        (root / "events.jsonl").write_bytes(log_bytes(events, broken))

    def run_compare(self, explored=True):
        """새 출력 폴더로 CLI를 불러 CSV 둘과 요약을 읽는다."""
        out = self.root / "new" / "out"
        args = ["--base", str(self.base), "--notes", str(self.notes), "--out", str(out),
                "--vocab", str(self.vocab)]
        if explored:
            args += ["--explore", str(self.explore)]
        self.assertEqual(compare.main(args), 0)
        with (out / "compare.csv").open(encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        with (out / "items.csv").open(encoding="utf-8", newline="") as file:
            items = list(csv.reader(file))[1:]
        return rows, items, (out / "summary.md").read_text(encoding="utf-8")

    def test_notes(self):
        """첫 해 notes만 읽고 중복 해 이름과 두 낱말표를 모은다."""
        notes, names, keys = compare.read_notes(self.notes)
        self.assertEqual(len(notes), 2)
        self.assertEqual((notes[A]["year"], notes[A]["family"]), ("2018;2019_05_11", "fam1"))
        self.assertEqual((len(notes[A]["base"]), len(notes[A]["fuzz"])), (3, 2))
        self.assertEqual(names, {"CreateFileA", "RegCreateKeyExA", "WriteFile", "CreateProcessA"})
        self.assertEqual(keys, {KEY, KEY + "once"})

    def test_legend(self):
        """colspan 무리와 가족 접두사가 있는 sha를 읽는다."""
        columns, categories = compare.read_legend(self.notes)
        self.assertEqual(len(columns), 4)
        self.assertEqual(categories, {A: "Strong additions", B: "No extra activity"})
        self.assertEqual(dict(columns)["Strong additions"], "Additional behaviors")
        self.assertEqual(dict(columns)["No extra activity"], "No extra activity")

    def test_scan(self):
        """직접 API·쓰기 키만 세고 API 줄과 잘린 줄을 따로 센다."""
        _, names, keys = compare.read_notes(self.notes)
        result = compare.scan_log(log_bytes(base_events(), True).splitlines(True), compare.vocabulary(names, keys))
        items, lines, broken = result["items"], result["api_lines"], result["broken"]
        self.assertEqual(items, {("API", "CreateFileA", 0x2319), ("API", "CreateFileA", 0x4444),
                                 ("API", "CreateProcessA", 0x152F), ("PERS", KEY)})
        self.assertEqual((lines, broken), (6, 1))

    def test_full(self):
        """손으로 센 비교 수와 항목 일곱 줄·요약을 확인한다."""
        rows, items, summary = self.run_compare()
        expected = [[A, "2018;2019_05_11", "fam1", "Strong additions", "Additional behaviors",
                     "3", "2", "6", "4", "2", "1", "2", "1", "2", "2", "1", "1", "1", "0", "4", "2", "0", "0", "0", "0", "0", "0", "0", "0", "0"],
                    [B, "2019_05_11", "fam2", "No extra activity", "No extra activity",
                     "1", "0", "0", "0", "0", "1", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"]]
        self.assertEqual([list(row.values()) for row in rows], expected)
        self.assertEqual(items, [[A, "API", "CreateFileA", "2319", "base", "base", "가", ""],
                                [A, "API", "CreateFileA", "4444", "", "base", "가", ""],
                                [A, "API", "CreateProcessA", "152F", "fuzz", "base", "가", ""],
                                [A, "API", "RegCreateKeyExA", "296D", "base", "explore", "가", ""],
                                [A, "API", "WriteFile", "10DF", "fuzz", "explore", "가", ""],
                                [A, "PERS", KEY, "", "base", "base", "가", ""],
                                [B, "PERS", KEY + "once", "", "base", "", "가", ""]])
        self.assertIn("- notes 없음: 1\n", summary)
        self.assertIn("- 깨진 줄: 1\n", summary)
        self.assertIn("| Mild additions | Additional behaviors | 0 |", summary)
        self.assertIn("| 합계 |", summary)
        for name in ("compare.csv", "items.csv", "summary.md"):
            self.assertNotIn(b"\r", (self.root / "new" / "out" / name).read_bytes())

    def test_no_explore(self):
        """탐색을 안 주면 탐색 다섯 칸과 퍼징 API 출처는 빈칸이다."""
        rows, items, summary = self.run_compare(False)
        self.assertEqual([rows[0][field] for field in compare.FIELDS[13:]], [""] * 5)
        for item in items:
            if item[2] in ("RegCreateKeyExA", "WriteFile"):
                self.assertEqual(item[-1], "")
        self.assertIn("- explore: 없음\n", summary)

    def test_reject(self):
        """기존 출력과 없는 입력은 쓰지 않고 2로 거절한다."""
        out = self.root / "out"
        args = ["--base", str(self.base), "--notes", str(self.notes), "--out", str(out)]
        bad_inputs = [("--base", self.root / "missing"), ("--notes", self.root / "missing"),
                      ("--explore", self.root / "missing")]
        for flag, value in bad_inputs:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(compare.main(args + [flag, str(value)]), 2)
            self.assertFalse(out.exists())
        out.mkdir()
        marker = out / "keep"
        marker.write_bytes(b"unchanged")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(compare.main(args), 2)
        self.assertEqual(list(out.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"unchanged")


def syscall(name="NtCreateFile", rip="0x7ffafb7c1862", **fields):
    """같은 샘플 스레드의 syscall 사건을 만든다."""
    return dict(dict(ev="syscall", name=name, rip=rip, pid="0x1004", tid="0x100c"), **fields)


class VocabTest(unittest.TestCase):
    """가짜 사건으로 세 칸의 경계와 더미 수명을 확인한다."""

    def test_wer_lines_skipped(self):
        """485b — WER 줄은 pid 등록·PERS·API·주인 모름 집계에 들어가지 않는다."""
        # 만든 이벤트 — 대표 없음: r485_rv1 92c2785dee34 seq 1088 → 1108 → 1114의 최소 꼴.
        launch = dict(ev="syscall", name="NtCreateUserProcess", pid="0x1004", tid="0x1008",
                      args=["0x0"] * 6 + ["0x604"], status="0xc0000061", by="team")
        mapped = dict(ev="image_map", pid="0x1004", tid="0x1008", name="WerFault.exe",
                      target=dict(pid="0x100c"), base="0x400000", size="0x89000")
        retry = dict(launch, args=["0x0"] * 6 + ["0x205"], status="0x00000000",
                     child=dict(pid="0x100c", image_path=r"C:\WINDOWS\SysWOW64\WerFault.exe"))
        events = [launch, mapped, retry, self.image(),
                  api("Other", "0x401000", pid="0x100c", callee="exe"),
                  dict(registry("NtCreateKey", "0x0", "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "0xf003f", "0x24"), pid="0x100c"),
                  dict(syscall(), pid="0x100c", tid="0x1010")]
        vocab = compare.vocabulary(set(), {KEY}, sys_names={"NtCreateFile"})
        filtered = compare.scan_log(log_bytes(start(A) + events).splitlines(True), vocab)
        control = compare.scan_log(log_bytes(start(A) + events[1:]).splitlines(True), vocab)
        self.assertNotIn("0x100c", filtered["pids"])
        self.assertEqual((filtered["unknown"], len(filtered["items"]), filtered["api_lines"]), (0, 0, 0))
        self.assertIn("0x100c", control["pids"])
        self.assertEqual((control["unknown"], len(control["items"]), control["api_lines"]), (1, 1, 1))
        self.assertTrue(compare.LINE_FILTER.search(b'"name":"NtCreateUserProcess"'))

    def scan(self, events, names=(), apis=(), syscalls=("NtCreateFile",)):
        """각 호출마다 새 상태로 한 번만 읽는다."""
        vocab = compare.vocabulary(set(names), set(), apis, syscalls)
        return compare.scan_log(log_bytes(start(A) + events).splitlines(True), vocab)

    def image(self):
        """r01 1d9af0b1efd5의 pid 없는 ntdll 매핑을 만든다."""
        return dict(ev="image_map", name="ntdll.dll", base="0x7ffafb660000", size="0x267000")

    def test_anon(self):
        """손셈: 프로세스를 알게 된 뒤의 anon 고유 항목만 하나다."""
        # r01 140f170d8b83 seq 456225
        anon = api("CreateProcessW", "0x7fb88b7b", seq=456225, caller="anon", from_mod="")
        result = self.scan([anon, api("Other", "0x401000"), anon,
                            dict(anon, pid="0x2000")], names={"CreateProcessW"})
        self.assertEqual(result["items"], {("API", "CreateProcessW", 0x8B7B)})
        self.assertEqual(result["base_anon"], 1)
        result = self.scan([api("CreateProcessW", "0x408b7b"), anon], names={"CreateProcessW"})
        self.assertEqual(result["base_anon"], 0)
        self.assertFalse(self.scan([anon], names={"CreateProcessW"})["items"])

    def test_api_via_return(self):
        """손셈: fopen 아래 하나, 반환 뒤 ntdll 안 주인 모름 하나다."""
        # r01 1d9af0b1efd5 seq 2841 · 2842 · 2843
        call = api("fopen", "0x40fc27", seq=2841, fn="MSVCRT.dll!fopen")
        events = [self.image(), call, dict(syscall(), seq=2842),
                  dict(ev="api_ret", pid="0x1004", tid="0x100c", seq=2843, call=2841), syscall()]
        result = self.scan(events)
        self.assertEqual(result["sys"], {("SYS", "NtCreateFile", 0xFC27): "api:fopen"})
        self.assertEqual(result["unknown"], 1)

    def test_extended_api(self):
        """손셈: 확장 API 하나가 그 아래 syscall을 대신한다."""
        result = self.scan([api("EndUpdateResourceA", "0x401234", seq=1), syscall("NtWriteFile")],
                           apis={"EndUpdateResource"}, syscalls={"NtWriteFile"})
        self.assertEqual(result["ext"], {("API", "EndUpdateResourceA", 0x1234)})
        self.assertFalse(result["items"])
        self.assertFalse(result["sys"])

    def test_aw_match(self):
        """손셈: A/W 한 번 제거와 대소문자만 허용한다."""
        vocab = compare.vocabulary(set(), set(), {"CreateProcess"})
        for name, expected in [("CreateProcessA", True), ("createprocessw", True),
                               ("CreateProcessInternalW", False), ("CreateProcessAW", False)]:
            self.assertEqual(compare.ext_match(name, vocab), expected)

    def test_handles(self):
        """손셈: 자기 값 다섯 개는 빠지고 외부·미상·표 밖은 남는다."""
        for name, index in compare.HANDLE_INDEX.items():
            for value in ["0xFFFFFFFFFFFFFFFF", "0xFFFFFFFFFFFFFFFE", "0xFFFFFFFF", "0xFFFFFFFE", "0"]:
                args = ["0x1a4"] * 4
                args[index] = value
                self.assertFalse(compare.foreign_handle(syscall(name, args=args)))
            self.assertTrue(compare.foreign_handle(syscall(name, args=["0x1a4"] * 4)))
            self.assertTrue(compare.foreign_handle(syscall(name, args=[])))
            self.assertTrue(compare.foreign_handle(syscall(name, args=["bad-value"] * 4)))
        self.assertTrue(compare.foreign_handle(syscall("NtQueryInformationProcess", args=["0xffffffffffffffff"])))
        events = [api("Other", "0x401000", seq=1), dict(ev="api_ret", call=1),
                  syscall("NtWriteVirtualMemory", "0x402000", args=["0x1a4"])]
        self.assertEqual(len(self.scan(events, syscalls={"NtWriteVirtualMemory"})["sys"]), 1)

    def test_direct_and_unknown(self):
        """손셈: exe·이미지 밖 두 개, ntdll 안 주인 모름 하나다."""
        events = [self.image(), api("Other", "0x401000", seq=1), dict(ev="api_ret", call=1),
                  syscall(rip="0x401234"), syscall(rip="0x7fb88b7b"), syscall()]
        result = self.scan(events)
        self.assertEqual(result["sys"], {("SYS", "NtCreateFile", 0x1234): "direct",
                                         ("SYS", "NtCreateFile", 0x8B7B): "direct"})
        self.assertEqual(result["unknown"], 1)

    def test_nested_return(self):
        """손셈: 바깥 반환은 두 호출을 닫고 chain은 더미에 안 든다."""
        events = [api("Outer", "0x401000", seq=10), api("Inner", "0x402000", seq=11),
                  dict(ev="api_ret", call=999), syscall(), dict(ev="api_ret", call=10),
                  api("Chain", "0x403000", seq=12, chain=10), syscall(rip="0x404000")]
        result = self.scan(events)
        self.assertEqual(result["sys"], {("SYS", "NtCreateFile", 0x2000): "api:Inner",
                                         ("SYS", "NtCreateFile", 0x4000): "direct"})
        self.assertFalse(result["open"])
        lines = log_bytes(start(A)).splitlines(True) + [b'{"ev":"api_ret","call":999,broken']
        self.assertEqual(compare.scan_log(lines, compare.vocabulary(set(), set()))["broken"], 0)

    def test_syscall_names(self):
        """손셈: Zw 정규화와 notes Nt 이름 둘만 S에 들어간다."""
        events = [api("Other", "0x401234"), syscall("NtFoo"), syscall("NtCreateFile"),
                  syscall("ZwFoo"), syscall("NtOutside")]
        result = self.scan(events, names={"NtCreateFile"}, apis={"ZwFoo"}, syscalls=())
        self.assertEqual(set(result["sys"]) | set(result["sys_os"]), {("SYS", "NtFoo", 0x1234), ("SYS", "NtCreateFile", 0x1234)})
        self.assertFalse(self.scan([syscall()])["sys"])

    def test_process_and_thread_boundaries(self):
        """손셈: chain의 exe 진입으로 등록하되 다른 스레드는 직접 부름이다."""
        entered = api("Entry", "0x700000", seq=1, chain=0, callee="exe", from_mod="ntdll.dll")
        anon = api("Other", "0x7fb88b7b", seq=2, caller="anon", from_mod="")
        events = [entered, anon, syscall(rip="0x402000", tid="0x2000"),
                  dict(ev="api_ret", call=2, tid="0x2000"), syscall(rip="0x403000")]
        result = self.scan(events)
        self.assertEqual(result["sys"], {("SYS", "NtCreateFile", 0x2000): "direct",
                                         ("SYS", "NtCreateFile", 0x3000): "direct"})
        self.assertFalse(self.scan([syscall(rip="0x403000")])["sys"])

    def test_handle_filter_in_scan(self):
        """손셈: 외부 손잡이와 표 밖 Query만 남아 두 항목이다."""
        events = [api("Other", "0x401000", seq=1), dict(ev="api_ret", call=1)]
        events += [syscall("NtWriteVirtualMemory", "0x402000", args=[value]) for value in
                   ["0xFFFFFFFFFFFFFFFF", "0xFFFFFFFFFFFFFFFE", "0xFFFFFFFF", "0xFFFFFFFE", "0"]]
        events += [syscall("NtMapViewOfSection", args=["0x1a4", "0xffffffffffffffff"]),
                   syscall("NtCreateThreadEx", args=["0x1a4"] * 3 + ["0xfffffffe"]),
                   syscall("NtWriteVirtualMemory", "0x402000", args=["0x1a4"]),
                   syscall("NtQueryInformationProcess", "0x403000", args=["0xffffffffffffffff"])]
        result = self.scan(events, syscalls={"NtWriteVirtualMemory", "NtMapViewOfSection",
                                           "NtCreateThreadEx", "NtQueryInformationProcess"})
        self.assertEqual(result["sys"], {("SYS", "NtWriteVirtualMemory", 0x2000): "direct",
                                         ("SYS", "NtQueryInformationProcess", 0x3000): "direct"})


class OsRuleTest(unittest.TestCase):
    """지시서의 r01 값과 손 사례로 OS 거름 경계를 확인한다."""

    scan = VocabTest.scan

    def pair(self, fn, address, seq, call_seq, name, **fields):
        """지정된 API와 같은 스레드의 syscall 한 쌍을 만든다."""
        return [api(fn.partition("!")[2], address, seq=seq, fn=fn, tid="0x1008"),
                syscall(name, seq=call_seq, tid="0x1008", **fields)]

    def check_pair(self, events, label=None, apis=(), syscalls=None):
        """손셈: 한 쌍은 남김 또는 거름 중 한 항목만 만든다."""
        call, event = events
        name, api_name = event["name"], call["fn"].partition("!")[2]
        result = self.scan(events, apis=apis, syscalls={name} if syscalls is None else syscalls)
        item = ("SYS", name, int(call["from"], 16) & 0xFFFF)
        via = "api:" + api_name
        self.assertEqual(result["sys"], {} if label else {item: via})
        self.assertEqual(result["sys_os"], {item: label + "|" + via} if label else {})
        return result

    def test_os_name(self):
        """손셈: API 낱말의 NtOpenSection 하나는 층 밖 이름이다."""
        # r01 00e739eaebc6 seq 1814 · 1817
        events = self.pair("KERNEL32.DLL!GetProcAddress", "0x40ba89", 1814, 1817, "NtOpenSection",
                           rip="0x7ffafb7c14a2", args=["0x7fbfe5c8", "0xd", "0x7fbfee30", "0x3f"],
                           obj_root="0x8c", obj_name="SRVCLI.DLL")
        self.check_pair(events, "name", apis={"NtOpenSection"}, syscalls={"NtCreateFile"})

    def test_os_files(self):
        """손셈: DLL·NLS·Manifest 세 쌍은 각각 파일 거름 하나다."""
        # r01 00e739eaebc6 seq 1814 · 1820
        events = self.pair("KERNEL32.DLL!GetProcAddress", "0x40ba89", 1814, 1820, "NtOpenFile",
                           rip="0x7ffafb7c1422", obj_name=r"\??\C:\WINDOWS\SysWOW64\SRVCLI.DLL",
                           args=["0x7fbfe5d0", "0x100021", "0x7fbfee30", "0x7fbfe568", "0x5",
                                 "0x1dc7ab100000060"])
        self.check_pair(events, "file")
        # r01 01fe83ce636c seq 2214 · 2265
        self.check_pair(self.pair("KERNEL32.DLL!CompareStringW", "0x423775", 2214, 2265,
                                 "NtCreateFile", rip="0x7ffafb7c1862",
                                 obj_name=r"\??\C:\WINDOWS\Globalization\Sorting\sortdefault.nls"), "file")
        # r01 1962e1ad21af seq 3937 · 3945
        path = ("\\??\\C:\\Users\\acl11\\Desktop\\"
                "1962e1ad21afde8f394e37cfc6d5982f170392c59a532da734f5d6a5ea927d86.exe.2.Manifest")
        self.check_pair(self.pair("KERNEL32.DLL!CreateActCtxW", "0x4dced5", 3937, 3945,
                                 "NtOpenFile", rip="0x7ffafb7c1422", obj_name=path), "file")

    def test_os_file_outside(self):
        """손셈: 실행 파일은 한 항목 그대로 남는다."""
        # r01 1d9af0b1efd5 seq 2841 · 2842
        self.check_pair(self.pair("MSVCRT.dll!fopen", "0x40fc27", 2841, 2842, "NtCreateFile",
                                 rip="0x7ffafb7c1862",
                                 obj_name=r"\??\C:\Windows\SysWOW64\drivers\spools.exe"))

    def test_os_class_filtered(self):
        """손셈: 자기 스레드 class 29와 파일 class 14는 각각 하나 거른다."""
        # r01 03ef9b1df282 seq 2161 · 2163
        self.check_pair(self.pair("KERNEL32.DLL!RaiseException", "0x40eb01", 2161, 2163,
                                 "NtSetInformationThread",
                                 args=["0xfffffffffffffffe", "0x1d", "0x7fbbfb7c", "0x2cc"]), "class")
        # r01 01fe83ce636c seq 3144 · 3147
        self.check_pair(self.pair("KERNEL32.DLL!SetFilePointer", "0x421a7e", 3144, 3147,
                                 "NtSetInformationFile",
                                 args=["0x1cc", "0x7fbfe568", "0x7fbfe580", "0x8", "0xe"]), "class")

    def test_os_class_kept(self):
        """손셈: 안티분석 두 개·남 손잡이 하나·파일 class 4 하나를 남긴다."""
        # r01 027bf17a7ad0 seq 53225 · 53248 · 53249
        events = self.pair("MSVCRT.dll!_initterm", "0x7857b0", 53225, 53248, "NtSetInformationThread",
                           args=["0xfffffffffffffffe", "0x11", "0x0", "0x0"])
        events.append(syscall("NtQueryInformationProcess", seq=53249, tid="0x1008",
                              args=["0xffffffffffffffff", "0x7", "0x7fbfee50", "0x8", "0x7fbfe4f0"]))
        result = self.scan(events, syscalls={"NtSetInformationThread", "NtQueryInformationProcess"})
        self.assertEqual(result["sys"], {("SYS", name, 0x57B0): "api:_initterm" for name in
                                         ("NtSetInformationThread", "NtQueryInformationProcess")})
        self.assertFalse(result["sys_os"])
        # r01 0f01e1755973 seq 2320 · 2323
        self.check_pair(self.pair("KERNEL32.DLL!TerminateProcess", "0x405018", 2320, 2323,
                                 "NtQueryInformationProcess",
                                 args=["0x1b8", "0x0", "0x7fbfe3d8", "0x30", "0x0"]))
        # r01 00e739eaebc6 seq 2213 · 2216
        self.check_pair(self.pair("KERNEL32.DLL!SetFileAttributesA", "0x413f88", 2213, 2216,
                                 "NtSetInformationFile",
                                 args=["0x19c", "0x7fbfe568", "0x7fbfe4d0", "0x28", "0x4"]))

    def test_os_mixed(self):
        """손셈: 같은 항목의 DLL과 Device 순서에 상관없이 하나를 남긴다."""
        # r01 00a7393b8916 seq 2108 · 2134 · 2178
        events = self.pair("ole32.dll!CoInitialize", "0x40d10f", 2108, 2134, "NtOpenFile",
                           obj_name=r"\??\C:\WINDOWS\SysWOW64\kernel.appcore.dll")
        device = syscall("NtOpenFile", seq=2178, tid="0x1008", obj_name=r"\Device\CNG")
        for calls in ([events[1], device], [device, events[1]]):
            result = self.scan([events[0]] + calls, syscalls={"NtOpenFile"})
            self.assertEqual(result["sys"], {("SYS", "NtOpenFile", 0xD10F): "api:CoInitialize"})
            self.assertFalse(result["sys_os"])

    def test_os_self_name(self):
        """손셈: 자기 Nt/Zw 이름은 파일·이름 거름보다 먼저 남긴다."""
        for name, address in (("NtOpenFile", "0x401100"), ("ZwOpenFile", "0x401200")):
            self.check_pair(self.pair("ntdll.dll!" + name, address, 1, 2, "NtOpenFile",
                                     obj_name=r"\??\C:\Windows\System32\ntdll.dll"))
        self.check_pair(self.pair("ntdll.dll!ZwOpenSection", "0x401300", 1, 2, "NtOpenSection"),
                        apis={"NtOpenSection"}, syscalls={"NtCreateFile"})

    def test_os_direct(self):
        """손셈: API 반환 뒤 이미지 밖 syscall은 층 밖이어도 하나 남긴다."""
        events = [api("Other", "0x401000", seq=1), dict(ev="api_ret", call=1),
                  syscall("NtOpenSection", rip="0x7fb88b7b")]
        result = self.scan(events, apis={"NtOpenSection"}, syscalls={"NtCreateFile"})
        self.assertEqual(result["sys"], {("SYS", "NtOpenSection", 0x8B7B): "direct"})
        self.assertFalse(result["sys_os"])

    def test_os_unreadable(self):
        """손셈: class·손잡이·파일을 못 읽으면 각 쌍을 남긴다."""
        for args in (["0xfffffffffffffffe"], ["0xfffffffffffffffe", "bad-value"],
                     ["bad-value", "0x1d"], None, "not-list"):
            self.check_pair(self.pair("kernel32.dll!Other", "0x401100", 1, 2,
                                     "NtSetInformationThread", args=args))
        for path in (None, 123):
            self.check_pair(self.pair("kernel32.dll!Other", "0x401100", 1, 2,
                                     "NtOpenFile", obj_name=path))


class VocabOutputTest(unittest.TestCase):
    """기존 꾸밈에 확장 API와 syscall을 더해 출력 연결을 확인한다."""

    setUp = CompareTest.setUp
    write_log = CompareTest.write_log
    run_compare = CompareTest.run_compare

    pair = OsRuleTest.pair

    def os_output_events(self):
        """출력 시험에 쓸 이름·파일 거름과 실행 파일 남김을 만든다."""
        # r01 00e739eaebc6 seq 1814 · 1817 · 1820
        events = self.pair("KERNEL32.DLL!GetProcAddress", "0x40ba89", 1814, 1817, "NtOpenSection",
                           rip="0x7ffafb7c14a2", args=["0x7fbfe5c8", "0xd", "0x7fbfee30", "0x3f"],
                           obj_root="0x8c", obj_name="SRVCLI.DLL")
        events.append(syscall("NtOpenFile", seq=1820, tid="0x1008", rip="0x7ffafb7c1422",
                              obj_name=r"\??\C:\WINDOWS\SysWOW64\SRVCLI.DLL",
                              args=["0x7fbfe5d0", "0x100021", "0x7fbfee30", "0x7fbfe568", "0x5",
                                    "0x1dc7ab100000060"]))
        # r01 1d9af0b1efd5 seq 2841 · 2842
        events += self.pair("MSVCRT.dll!fopen", "0x40fc27", 2841, 2842, "NtCreateFile",
                            rip="0x7ffafb7c1862", obj_name=r"\??\C:\Windows\SysWOW64\drivers\spools.exe")
        events[-2]["tid"] = events[-1]["tid"] = "0x100c"
        return events

    def test_os_outputs(self):
        """손셈: 기준은 남김 1·이름 1·파일 1, 탐색은 파일 항목 1을 살린다."""
        write_text(self.vocab, "name\tlayer\nNtOpenFile\tsyscall\nNtCreateFile\tsyscall\nNtOpenSection\tapi\n")
        events = self.os_output_events()
        self.write_log(self.base / "pfuzzer" / A, start(A) + events)
        self.write_log(self.explore / "pfuzzer" / A / "empty", start(A))
        self.write_log(self.explore / "pfuzzer" / A / "d001", start(A) +
                       [events[0], dict(events[2], obj_name=r"\??\C:\x.txt")])
        rows, items, summary = self.run_compare()
        self.assertEqual(list(rows[0])[-7:], ["sys_os", *compare.ENV_FIELDS, *compare.PERS_FIELDS])
        self.assertEqual([rows[0][f] for f in ("sys_base", "sys_explore_new", "sys_os")], ["1", "1", "2"])
        own = [r for r in items if r[0] == A and r[6] in ("다", "다os")]
        self.assertEqual(own, [
            [A, "SYS", "NtCreateFile", "FC27", "", "base", "다", "api:fopen"],
            [A, "SYS", "NtOpenFile", "BA89", "", "explore", "다", "api:GetProcAddress"],
            [A, "SYS", "NtOpenSection", "BA89", "", "base", "다os", "name|api:GetProcAddress"]])
        self.assertIn("- (다) 거름 (sys_os): 이름 1 · 파일 1 · class 0", summary)
        self.assertIn("· API 아래는 syscall 층 2", summary)
        self.assertNotIn("묶음 이름", summary)

    def test_extended_outputs(self):
        """손셈: 확장 기준 하나·탐색 하나, syscall 기준 하나·탐색 하나다."""
        write_text(self.vocab, "name\tlayer\nEndUpdateResource\tapi\nNtCreateFile\tsyscall\n")
        self.write_log(self.base / "pfuzzer" / A, start(A) + [
            api("EndUpdateResourceA", "0x401234", seq=1), dict(ev="api_ret", call=1),
            syscall(rip="0x402000")])
        self.write_log(self.explore / "pfuzzer" / A / "empty", start(A))
        self.write_log(self.explore / "pfuzzer" / A / "d001", start(A) + [
            api("EndUpdateResourceW", "0x403000", seq=2), dict(ev="api_ret", call=2),
            syscall(rip="0x404000")])
        rows, items, summary = self.run_compare()
        self.assertEqual([rows[0][f] for f in compare.NEW_FIELDS], ["0", "1", "1", "1", "1", "0"])
        own = [r for r in items if r[0] == A and r[6] != "가"]
        self.assertEqual([r[6] for r in own], ["나", "나", "다", "다"])
        self.assertEqual([r[5] for r in own], ["base", "explore", "base", "explore"])
        self.assertEqual([r[7] for r in own], ["", "", "direct", "direct"])
        self.assertIn("- (나) · (다) 는 우리만 셈", summary)
        self.assertIn("- 주인 모름 syscall 줄: 기준 0 · 탐색 0", summary)

    def test_new_fields_without_explore(self):
        """탐색 없으면 새 탐색 두 칸도 빈칸이다."""
        rows, _, _ = self.run_compare(False)
        self.assertEqual([rows[0][f] for f in ("ext_explore_new", "sys_explore_new")], ["", ""])

    def test_bad_vocab(self):
        """없는 낱말표와 잘못된 머리는 출력 전에 한 줄 경고로 거절한다."""
        for content in (None, "wrong\theader\n"):
            if content is not None:
                write_text(self.vocab, content)
            path = self.root / "missing" if content is None else self.vocab
            out, stderr = self.root / "out", io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = compare.main(["--base", str(self.base), "--notes", str(self.notes),
                                     "--out", str(out), "--vocab", str(path)])
            self.assertEqual(code, 2)
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertFalse(out.exists())


RUN = ("[*] P1-iteration: 1 - Start-KUserTickCount: 100\r\n"
       "[*] To fuzz: GetModuleFileNameA 11 402D5B RegOpenKeyExA 12 403A66 GetUserNameA 13 403ADF TimeQueryAPIs 14 4045E2 CPUID 15 401111 \r\n"
       "\tIoC APIs: RegOpenKeyA @ 403A70\r\n"
       "[*] Run terminated at KUserTickCount: 200\r\n"
       "[*] P2-iteration: 2 - Start-KUserTickCount: 200\r\n"
       "[*] To fuzz: GetComputerNameA 21 402533 TimeDelayAPIs 22 404484\r\n"
       "\tIoC APIs: LoadLibraryA @ 402D47\r\n"
       "[*] Run terminated at KUserTickCount: 300\r\n").encode()


class RecordTest(unittest.TestCase):
    """임시 압축 기록으로 첫 실행 경계와 덩이 이음을 확인한다."""

    setUp = CompareTest.setUp
    write_log = CompareTest.write_log

    def test_record_first_run(self):
        """손셈: 첫 실행 다섯 항목과 전체 이름 일곱·IoC 둘이다."""
        record = compare.read_record(io.BytesIO(RUN))
        self.assertEqual(record["status"], "ok")
        self.assertEqual(record["base"], {("GetModuleFileNameA", 0x2D5B), ("RegOpenKeyExA", 0x3A66),
                                         ("GetUserNameA", 0x3ADF), ("TimeQueryAPIs", 0x45E2), ("CPUID", 0x1111)})
        self.assertEqual(record["names"], {n for n, _ in record["base"]} |
                         {"GetComputerNameA", "TimeDelayAPIs"})
        self.assertEqual(record["ioc"], {"RegOpenKeyA", "LoadLibraryA"})

    def test_record_no_end(self):
        """손셈: 둘째 실행이 먼저 나오거나 끝 줄이 없으면 기준은 빈다."""
        missing = RUN.replace(b"[*] Run terminated at KUserTickCount: 200\r\n", b"")
        for data in (missing, RUN.split(b"[*] Run terminated")[0]):
            record = compare.read_record(io.BytesIO(data))
            self.assertEqual(record["status"], "noend")
            self.assertFalse(record["base"])
            self.assertIn("RegOpenKeyExA", record["names"])
        self.assertIn("GetComputerNameA", compare.read_record(io.BytesIO(missing))["names"])

    def test_record_chunks(self):
        """손셈: 한 바이트 덩이도 기본 덩이와 같은 집합을 만든다."""
        expected = compare.read_record(io.BytesIO(RUN))
        for size in (1, 5, 64):
            with mock.patch.object(compare, "ZIP_CHUNK", size):
                self.assertEqual(compare.read_record(io.BytesIO(RUN)), expected)

    def test_record_members(self):
        """손셈: 설정 멤버는 건너뛰고 대상 기록 하나만 읽는다."""
        path = self.root / "record.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("configs_1_" + A + ".txt", b"\n\tIoC APIs: Other @ 1\n")
            archive.writestr("mappings_1.txt", RUN)
            archive.writestr("fam1-" + A + ".txt", RUN)
        self.assertEqual(compare.read_record_zip(path, A), compare.read_record(io.BytesIO(RUN)))
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("configs_1_" + A + ".txt", RUN)
        self.assertEqual(compare.read_record_zip(path, A), compare.empty_record())
        self.assertEqual(compare.read_record_zip(self.root / "missing", A), compare.empty_record())


class EnvOutputTest(unittest.TestCase):
    """환경 항목과 IoC 낱말을 임시 CLI 출력으로 확인한다."""

    write_log = CompareTest.write_log
    run_compare = CompareTest.run_compare

    def setUp(self):
        """첫 해 기록과 무시할 다른 해 기록을 준비한다."""
        CompareTest.setUp(self)
        for year, data in (("2018", RUN), ("2019_05_11", b"\n[*] To fuzz: Other 1 401234\n\tIoC APIs: Other @ 1\n")):
            with zipfile.ZipFile(self.notes / year / A / "pfuzzer_output.zip", "w") as archive:
                archive.writestr("fam1-" + A + ".txt", data)
        write_text(self.vocab, "name\tlayer\nLoadLibraryA\tapi\nNtOpenKey\tsyscall\n")
        self.write_log(self.base / "pfuzzer" / A, start(A) + [
            api("GetModuleFileNameA", "0x402d5b"), api("RegOpenKeyExA", "0x409999"),
            api("GetComputerNameA", "0x403adf")])

    def output_csv(self, name):
        """출력 CSV의 머리 뒤 줄을 읽는다."""
        with (self.root / "new" / "out" / name).open(encoding="utf-8", newline="") as file:
            return list(csv.reader(file))[1:]

    def test_env_columns(self):
        """손셈: API 셋·묶음 둘 중 정확 하나와 이름만 하나가 닿는다."""
        rows, _, _ = self.run_compare()
        self.assertEqual([rows[0][f] for f in compare.ENV_FIELDS], ["3", "2", "1", "1"])
        self.assertEqual([rows[1][f] for f in compare.ENV_FIELDS], ["0"] * 4)
        self.assertEqual(self.output_csv("env_items.csv"), [
            [A, "GetModuleFileNameA", "2D5B", "base"], [A, "GetUserNameA", "3ADF", ""],
            [A, "RegOpenKeyExA", "3A66", "name"]])

    def test_env_summary(self):
        """손셈: 기록 없는 샘플 하나·전체 이름 일곱·새 IoC 하나다."""
        _, _, summary = self.run_compare()
        self.assertIn("- 실행 기록 (pfuzzer_output.zip): 견준 샘플 2 · 기록 없음 1 · 첫 실행 끝 없음 0 · To fuzz 빈 0 · IoC 이름 2 · To fuzz 이름 7", summary)
        self.assertIn("· IoC 2 (findings 밖 2 · 낱말에 새로 1)", summary)
        self.assertIn("더한 것 2", summary)
        self.assertIn("| " + " | ".join(compare.ENV_FIELDS) + " |", summary)
        for name in ("compare.csv", "items.csv", "env_items.csv", "env_map.csv", "summary.md"):
            self.assertNotIn(b"\r", (self.root / "new" / "out" / name).read_bytes())

    def test_ioc_vocab(self):
        """손셈: IoC API가 있으면 나로 세고 없으면 아래 syscall을 다로 센다."""
        self.write_log(self.base / "pfuzzer" / A, start(A) + [
            api("RegOpenKeyA", "0x403a70", seq=5),
            syscall("NtOpenKey", args=["0x7f00", "0x20019", "0x7f10"]), dict(ev="api_ret", call=5)])
        _, items, _ = self.run_compare()
        self.assertIn([A, "API", "RegOpenKeyA", "3A70", "", "base", "나", ""], items)
        self.assertFalse(any(r[2] == "NtOpenKey" and r[6] == "다" for r in items))
        (self.notes / "2018" / A / "pfuzzer_output.zip").unlink()
        out = self.root / "without_zip"
        self.assertEqual(compare.main(["--base", str(self.base), "--notes", str(self.notes),
                                      "--out", str(out), "--vocab", str(self.vocab)]), 0)
        with (out / "items.csv").open(encoding="utf-8", newline="") as file:
            self.assertIn([A, "SYS", "NtOpenKey", "3A70", "", "base", "다", "api:RegOpenKeyA"],
                          list(csv.reader(file)))

    def test_env_map(self):
        """손셈: 열린 환경 호출 아래 syscall 셋만 세고 깨진 줄 하나만 푼다."""
        events = start(A) + [api("GetModuleFileNameA", "0x402d5b", seq=5),
                            syscall("NtQueryVirtualMemory"), syscall("NtQueryVirtualMemory"),
                            syscall("NtOpenKeyEx")]
        data = log_bytes(events) + b'{"ev":"syscall",broken\n'
        data += log_bytes([dict(ev="api_ret", call=5), api("RegOpenKeyExA", "0x409999", seq=6),
                           dict(ev="api_ret", call=6)]) + b'{"ev":"syscall",broken\n'
        data += log_bytes([api("GetComputerNameA", "0x403adf", seq=7, tid="0x2000"),
                           api("Other", "0x401000", seq=8), syscall("NtQueryVirtualMemory")])
        (self.base / "pfuzzer" / A / "events.jsonl").write_bytes(data)
        _, _, summary = self.run_compare()
        self.assertIn("- 깨진 줄: 1\n", summary)
        self.assertEqual(self.output_csv("env_map.csv"), [
            ["CPUID", "insn", "1", "1", "1", "", "", "", "", ""],
            ["GetModuleFileNameA", "api", "1", "1", "1", "1", "1", "1",
             "NtQueryVirtualMemory:2;NtOpenKeyEx:1", "NtOpenKeyEx"],
            ["GetUserNameA", "api", "1", "1", "1", "0", "0", "0", "", ""],
            ["RegOpenKeyExA", "api", "1", "1", "1", "0", "1", "1", "", ""],
            ["TimeQueryAPIs", "group", "1", "1", "1", "", "", "", "", ""],
            ["GetComputerNameA", "api", "0", "0", "1", "0", "1", "1", "", ""],
            ["TimeDelayAPIs", "group", "0", "0", "1", "", "", "", "", ""]])


PERS_PREFIX = r"software\microsoft\windows"
WINLOGON = r"software\microsoft\windows nt\currentversion\winlogon"
IFEO = r"software\microsoft\windows nt\currentversion\image file execution options\taskmgr.exe"
FONT = r"software\microsoft\windows nt\currentversion\fontsubstitutes"


def pers_record(keys):
    """일반 Windows 키 이름만 담은 두 실행 기록을 만든다."""
    lines = ["[*] P1-iteration: 1"]
    lines += [" ~>  Key Handle: 80000002 - Registry key name: " + key for key in keys[:1]]
    lines += ["[*] Run terminated", "[*] P2-iteration: 2"]
    lines += [" ~>  Key Handle: 80000002 - Registry key name: " + key for key in keys[1:]]
    return ("\r\n".join(lines + ["[*] Run terminated", ""])).encode()


class PersRestoreTest(unittest.TestCase):
    """잘린 PERS의 샘플별 되살림과 출력 계약을 확인한다."""

    write_log = CompareTest.write_log

    def setUp(self):
        """기존 임시 꾸밈에서 A의 findings와 로그만 바꾼다."""
        CompareTest.setUp(self)
        self.note_path = self.notes / "2018" / A / "notes.txt"
        self.zip_path = self.note_path.parent / "pfuzzer_output.zip"
        self.note_text = ("Family name: fam1\nBaseline Findings\n-----\n* [PERS] " +
                          PERS_PREFIX.upper() + "\n")
        write_text(self.note_path, self.note_text)
        self.write_log(self.base / "pfuzzer" / A, start(A))
        self.write_log(self.explore / "pfuzzer" / A / "empty", start(A))
        self.write_log(self.explore / "pfuzzer" / A / "d001", start(A))
        self.outputs = 0

    def record_zip(self, keys):
        """A의 실행 기록 멤버를 새로 쓴다."""
        with zipfile.ZipFile(self.zip_path, "w") as archive:
            archive.writestr("fam1-" + A + ".txt", pers_record(keys))

    def key_log(self, path, name="NtCreateKey", access="0xf003f", sha=A, explore=False):
        """기준 또는 탐색 로그에 레지스트리 사건 하나를 쓴다."""
        root = (self.explore / "pfuzzer" / sha / "d001" if explore else self.base / "pfuzzer" / sha)
        event = registry(name, "0x0", "\\REGISTRY\\MACHINE\\" + path, access, "0x24")
        self.write_log(root, start(sha) + [event])

    def output(self, explored=False):
        """매번 새 출력 폴더로 CLI를 돌려 A 줄과 항목·요약을 읽는다."""
        self.outputs += 1
        out = self.root / ("out" + str(self.outputs))
        args = ["--base", str(self.base), "--notes", str(self.notes), "--out", str(out),
                "--vocab", str(self.vocab)]
        if explored:
            args += ["--explore", str(self.explore)]
        self.assertEqual(compare.main(args), 0)
        with (out / "compare.csv").open(encoding="utf-8", newline="") as file:
            rows = {row["sha256"]: row for row in csv.DictReader(file)}
        with (out / "items.csv").open(encoding="utf-8", newline="") as file:
            items = list(csv.reader(file))[1:]
        return rows, items, (out / "summary.md").read_text(encoding="utf-8")

    def check_counts(self, row, **expected):
        """출력 수 칸을 손셈 기대와 비교한다."""
        self.assertEqual({k: row[k] for k in expected}, {k: str(v) for k, v in expected.items()})

    def test_record_keys(self):
        """손셈: 두 실행의 키 둘은 종료 줄과 덩이 크기에 무관하게 남는다."""
        keys = [WINLOGON.upper(), "Software\\Microsoft\\Windows\\CurrentVersion\\Run "]
        data = pers_record(keys)
        expected = compare.read_record(io.BytesIO(data))
        self.assertEqual(expected["keys"], {key.strip() for key in keys})
        for size in (1, 5, 64):
            with mock.patch.object(compare, "ZIP_CHUNK", size):
                self.assertEqual(compare.read_record(io.BytesIO(data)), expected)
        noend = compare.read_record(io.BytesIO(data.replace(b"[*] Run terminated\r\n", b"")))
        self.assertEqual(noend["status"], "noend")
        self.assertEqual(noend["keys"], expected["keys"])

    def test_restore_rule(self):
        """손셈: 잘린 키만 되살리고 여러 후보 중 IFEO·Winlogon 둘만 남긴다."""
        note = dict(base={("PERS", PERS_PREFIX)}, fuzz=set())
        record = dict(keys={WINLOGON.upper()})
        self.assertEqual(compare.pers_restore(note, record), {PERS_PREFIX: [WINLOGON]})
        for keys in ({WINLOGON, PERS_PREFIX.upper()}, {r"SOFTWARE\Classes\A B"}):
            self.assertEqual(compare.pers_restore(note, dict(keys=keys)), {})
        self.assertEqual(compare.pers_restore(note, compare.empty_record()), {})
        self.assertEqual(compare.pers_restore(note, dict(keys={WINLOGON, IFEO, FONT})),
                         {PERS_PREFIX: [IFEO, WINLOGON]})
        p2 = r"software\wow6432node\microsoft\windows"
        note["base"] = {("PERS", p2)}
        record["keys"] = {r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon"}
        self.assertEqual(compare.pers_restore(note, record), {p2: [WINLOGON]})

    def test_restore_hit(self):
        """손셈: 원래 키와 잘린 글 자체의 쓰기 모두 기존 PERS 하나로 닿는다."""
        self.record_zip([WINLOGON])
        self.key_log(r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon")
        rows, items, summary = self.output()
        self.check_counts(rows[A], their_base=1, our_base=1, base_both=1, base_theirs_only=0,
                          pers_restored=1, pers_restored_hit=1)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "base", "base", "가", WINLOGON], items)
        self.assertIn("· 되살린 그들 항목 1 (샘플 1 · 원래 키 둘 이상 0) · 우리 닿음 1", summary)
        self.key_log(PERS_PREFIX)
        rows, _, _ = self.output()
        self.check_counts(rows[A], base_both=1, pers_restored=1, pers_restored_hit=1)

    def test_restore_miss(self):
        """손셈: 읽기는 불일치, 안 잘린 후보나 기록 없음은 되살림 영이다."""
        self.record_zip([WINLOGON])
        self.key_log(WINLOGON, "NtOpenKey", "0x20019")
        rows, items, _ = self.output()
        self.check_counts(rows[A], base_both=0, pers_restored=1, pers_restored_hit=0)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "base", "", "가", WINLOGON], items)
        self.record_zip([WINLOGON, PERS_PREFIX.upper()])
        self.key_log(WINLOGON)
        rows, items, _ = self.output()
        self.check_counts(rows[A], our_base=0, pers_restored=0, pers_restored_hit=0)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "base", "", "가", ""], items)
        self.zip_path.unlink()
        rows, items, _ = self.output()
        self.check_counts(rows[A], our_base=0, pers_restored=0, pers_restored_hit=0)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "base", "", "가", ""], items)

    def test_restore_multi(self):
        """손셈: 후보 셋 중 두 키를 되살리고 IFEO만 닿으며 Font는 빠진다."""
        self.record_zip([WINLOGON, IFEO, FONT])
        self.key_log(IFEO)
        rows, items, summary = self.output()
        self.check_counts(rows[A], base_both=1, pers_restored=1, pers_restored_hit=1)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "base", "base", "가", IFEO + ";" + WINLOGON], items)
        self.assertIn("원래 키 둘 이상 1", summary)
        self.key_log(FONT)
        rows, _, _ = self.output()
        self.check_counts(rows[A], base_both=0, pers_restored_hit=0)

    def test_restore_other_sample(self):
        """손셈: A에만 있는 기록은 같은 pid인 B의 키를 맞추지 않는다."""
        self.record_zip([WINLOGON])
        self.key_log(WINLOGON, sha=B)
        rows, _, _ = self.output()
        self.check_counts(rows[B], our_base=0, base_ours_only=0, pers_restored=0, pers_restored_hit=0)

    def test_restore_explore(self):
        """손셈: 기준 영·탐색 하나로 fuzz PERS 하나와 되살림 하나가 닿는다."""
        write_text(self.note_path, self.note_text.replace("Baseline Findings", "Fuzzing Findings"))
        self.record_zip([WINLOGON])
        self.key_log(WINLOGON, explore=True)
        rows, items, _ = self.output(True)
        self.check_counts(rows[A], our_base=0, our_explore_new=1, fuzz_both=1,
                          pers_restored=1, pers_restored_hit=1)
        self.assertIn([A, "PERS", PERS_PREFIX, "", "fuzz", "explore", "가", WINLOGON], items)


class UnionCompareTest(unittest.TestCase):
    """여러 뿌리의 합·병렬 실행·승패 출력을 임시 꾸밈으로 확인한다."""

    write_log = CompareTest.write_log

    def setUp(self):
        """기존 꾸밈에 둘째 탐색 뿌리와 늘린 기준 칸을 더한다."""
        CompareTest.setUp(self)
        self.explore2, self.extra = self.root / "explore2", self.root / "ext"
        self.write_log(self.explore2 / "pfuzzer" / A / "e001", start(A) + [
            api("WriteFile", "0x4010df"), api("CreateFileA", "0x405555")])
        self.write_log(self.extra / "pfuzzer" / A, start(A) + [
            api("CreateProcessA", "0x40152f"), api("CreateFileA", "0x406666")])
        self.outputs = 0

    def output(self, *options):
        """매번 새 출력 칸에서 CLI를 돌린 뒤 경로를 돌려준다."""
        self.outputs += 1
        out = self.root / ("union" + str(self.outputs))
        args = ["--base", str(self.base), "--notes", str(self.notes), "--out", str(out),
                "--vocab", str(self.vocab)] + list(map(str, options))
        self.assertEqual(compare.main(args), 0)
        return out

    def csv_rows(self, out, name="compare.csv"):
        """출력 CSV를 머리와 함께 목록으로 읽는다."""
        with (out / name).open(encoding="utf-8", newline="") as file:
            return list(csv.reader(file))

    def check_explored(self, out, expected):
        """A·B의 탐색 다섯 칸을 손셈과 비교한다."""
        table = self.csv_rows(out)
        fields = ("explore_runs", "our_explore_new", "fuzz_both", "fuzz_theirs_only", "explore_ours_only")
        for row, values in zip(table[1:], (expected, [0] * 5)):
            self.assertEqual([row[table[0].index(f)] for f in fields], list(map(str, values)))

    def summary(self, out):
        """UTF-8 요약 글을 읽는다."""
        return (out / "summary.md").read_text(encoding="utf-8")

    def test_explore_union(self):
        """손셈: 겹친 WriteFile 하나를 빼면 두 뿌리의 새 항목은 셋이다."""
        out = self.output("--explore", self.explore, "--explore", self.explore2)
        self.check_explored(out, [3, 3, 1, 1, 2])
        self.assertIn([A, "API", "CreateFileA", "5555", "", "explore", "가", ""],
                      self.csv_rows(out, "items.csv"))
        self.assertIn(f"- explore: {self.explore};{self.explore2}\n", self.summary(out))
        for root, expected in ((self.explore, [2, 2, 1, 1, 1]), (self.explore2, [1, 2, 1, 1, 1])):
            self.check_explored(self.output("--explore", root), expected)

    def test_extra_base(self):
        """손셈: 늘린 칸의 새 항목은 하나이고 B의 빈 폴더만 누락 하나다."""
        empty = self.extra / "pfuzzer" / B
        empty.mkdir()
        out = self.output("--extra-base", self.extra)
        self.check_explored(out, [1, 1, 0, 2, 1])
        self.assertIn(f"- explore: base:{self.extra}\n", self.summary(out))
        self.assertIn("- 로그 없음: 기준 0 · 탐색 1\n", self.summary(out))
        self.check_explored(self.output("--explore", self.explore, "--extra-base", self.extra),
                            [3, 3, 1, 1, 2])
        empty.rmdir()
        out = self.output("--extra-base", self.extra)
        self.check_explored(out, [1, 1, 0, 2, 1])
        self.assertIn("- 로그 없음: 기준 0 · 탐색 0\n", self.summary(out))

    def test_jobs_same_bytes(self):
        """손셈: 샘플 차례를 지키면 일꾼 수와 무관하게 여덟 파일이 같다."""
        with zipfile.ZipFile(self.notes / "2018" / A / "pfuzzer_output.zip", "w") as archive:
            archive.writestr("fam1-" + A + ".txt", RUN)
        options = ("--explore", self.explore, "--explore", self.explore2, "--extra-base", self.extra)
        names = ("compare.csv", "items.csv", "env_items.csv", "env_map.csv", "summary.md", "standing.csv", "copy_items.csv", "fold_items.csv")
        for args, jobs in ((options, (1, 2, 3)), ((), (1, 2))):
            outputs = [self.output(*args, "--jobs", n) for n in jobs]
            for name in names:
                expected = (outputs[0] / name).read_bytes()
                for out in outputs[1:]:
                    self.assertEqual((out / name).read_bytes(), expected, name)

    def test_standing(self):
        """손셈: 기본은 4 대 5로 지고 탐색 둘을 더하면 6 대 5로 이긴다."""
        cases = ((2, 1, 1, 1), (2, "", 2, 0), (0, "", 0, 0), (1, 0, 1, 1))
        rows = [dict(zip(("our_base", "our_explore_new", "their_base", "their_fuzz"), values),
                     sha256=A) for values in cases]
        self.assertEqual(compare.standing_rows(rows, {}, {}), [
            [A, "win", 3, 2, "no", "win", 3, 0, "win", 3, 2], [A, "tie", 2, 2, "no", "tie", 2, 0, "tie", 2, 2],
            [A, "both0", 0, 0, "no", "both0", 0, 0, "both0", 0, 0], [A, "lose", 1, 2, "yes", "lose", 1, 0, "lose", 1, 2]])
        cases = (((), "lose", "4", "yes", "이김 0 · 비김 0 · 둘 다 0 0 · 짐 2 · (가) 우리 4 ↔ 그들 6"),
                 (("--explore", self.explore), "win", "6", "no",
                  "이김 1 · 비김 0 · 둘 다 0 0 · 짐 1 · (가) 우리 6 ↔ 그들 6"))
        for options, standing, ours, tune, summary in cases:
            out = self.output(*options)
            self.assertEqual(self.csv_rows(out, "standing.csv"), [list(compare.STANDING_FIELDS),
                             [A, standing, ours, "5", tune, standing, ours, "0", standing, ours, "5"],
                             [B, "lose", "0", "1", "yes", "lose", "0", "0", "lose", "0", "1"]])
            self.assertIn(summary, self.summary(out))
            self.assertNotIn(b"\r", (out / "standing.csv").read_bytes())

    def test_old_form(self):
        """손셈: 옛 두 부름에는 승패 세 줄과 파일 셋만 더 생긴다."""
        for options, explored in (((), "없음"), (("--explore", self.explore), str(self.explore))):
            out = self.output(*options)
            lines = self.summary(out).splitlines()
            index = next(i for i, line in enumerate(lines) if line.startswith("- PERS 되살림"))
            self.assertTrue(lines[index + 1].startswith("- D317 승패"))
            self.assertTrue(lines[index + 2].startswith("- D412 승패"))
            self.assertTrue(lines[index + 3].startswith("- D431 승패"))
            self.assertTrue(lines[index + 4].startswith("- 세 칸:"))
            self.assertEqual(sum(line.startswith("- D317 승패") for line in lines), 1)
            self.assertIn("- explore: " + explored, lines)
            self.assertEqual({p.name for p in out.iterdir()}, {"compare.csv", "items.csv", "env_items.csv",
                             "env_map.csv", "summary.md", "standing.csv", "copy_items.csv", "fold_items.csv"})

    def test_reject_union(self):
        """손셈: 없는 뿌리와 일꾼 영은 모두 출력 없이 종료 코드 2다."""
        missing = self.root / "missing"
        cases = (("--explore", self.explore, "--explore", missing),
                 ("--extra-base", missing), ("--jobs", 0))
        for index, options in enumerate(cases):
            out = self.root / ("reject" + str(index))
            args = ["--base", str(self.base), "--notes", str(self.notes), "--out", str(out),
                    "--vocab", str(self.vocab)] + list(map(str, options))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(compare.main(args), 2)
            self.assertFalse(out.exists())


class CopyChildTest(unittest.TestCase):
    """자기 복사 자식의 별도 집계와 기존 출력 보존을 확인한다."""

    write_log = CompareTest.write_log
    output = UnionCompareTest.output
    csv_rows = UnionCompareTest.csv_rows
    summary = UnionCompareTest.summary

    def setUp(self):
        """빈 낱말표와 A·B 기준 로그만 있는 임시 꾸밈을 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.notes, self.base, self.explore = [self.root / n for n in ("notes", "base", "explore")]
        plant_notes(self.notes)
        self.vocab = self.root / "vocab.tsv"
        write_text(self.vocab, "name\tlayer\tsources\trefs\tmbc\tattack\n")
        self.source = "C:\\Users\\acl11\\Desktop\\" + A + ".exe"
        self.target = r"C:\Users\acl11\AppData\Local\Temp\ygjrvfj.exe"
        self.outputs = 0
        self.write_log(self.base / "pfuzzer" / B, start(B))

    def events(self):
        """실제 복사·자식 생성·자식 API 줄을 줄여 만든다."""
        # r25 01af9f64f9db seq 0 · 6 · 3375 · 20882 · 64760.
        events = start(A)
        events[1].update(path=self.source, size="0x66000")
        events += [api("CopyFileA", "0x40cef0", seq=3375, tid="0x1008",
                       texts=dict(lpExistingFileName=self.source, lpNewFileName=self.target)),
                   dict(ev="syscall", name="NtCreateUserProcess", seq=20882, pid="0x1004",
                        status="0x00000000", child=dict(pid="0x101c", tid="0x1020", image_path=self.target)),
                   api("RegCreateKeyExA", "0x4063e1", seq=64760, pid="0x101c", tid="0x1034",
                       from_mod="ygjrvfj.exe", fn="ADVAPI32.dll!RegCreateKeyExA")]
        # 손 사례 — 옛 규칙 항목 하나도 함께 둔다.
        return events + [api("CreateFileA", "0x412319")]

    def collect(self, events, *options):
        """출력에서 모든 샘플의 단조성과 사본 집계 칸을 읽는다."""
        self.write_log(self.base / "pfuzzer" / A, events)
        out = self.output(*options)
        table = self.csv_rows(out, "standing.csv")
        rows = {r[0]: dict(zip(table[0], r)) for r in table[1:]}
        for row in rows.values():
            self.assertGreaterEqual(int(row["ours_total_copy"]), int(row["ours_total"]))
        return out, rows[A], self.csv_rows(out, "copy_items.csv")[1:]

    def check_total(self, row, added, runs):
        """옛 합계에 더한 수와 사본 로그 수를 출력 칸에서 비교한다."""
        self.assertEqual(int(row["ours_total_copy"]), int(row["ours_total"]) + added)
        self.assertEqual(int(row["copy_runs"]), runs)

    def test_copy_child(self):
        """실제 자기 사본 자식만 하나 더하고 옛 네 파일은 보존한다."""
        events = self.events()
        out, row, items = self.collect(events)
        self.check_total(row, 1, 1)
        self.assertEqual(items, [[A, "API", "RegCreateKeyExA", "63E1", "", "base", "ygjrvfj.exe"]])
        lines = self.summary(out).splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("- D317 승패"))
        self.assertTrue(lines[index + 1].startswith("- D412 승패"))
        # 손 사례 — 자식 경로만 복사 대상 밖으로 바꾼 대조.
        events[3]["child"]["image_path"] = self.target.replace("ygjrvfj", "other")
        control, other, items = self.collect(events)
        self.check_total(other, 0, 0)
        self.assertEqual(items, [])
        for name in ("compare.csv", "items.csv", "env_items.csv", "env_map.csv"):
            self.assertEqual((out / name).read_bytes(), (control / name).read_bytes(), name)
        self.assertEqual([r[:5] for r in self.csv_rows(out, "standing.csv")],
                         [r[:5] for r in self.csv_rows(control, "standing.csv")])

    def test_copy_backslash(self):
        """겹친 구분자와 대소문자·슬래시 차이는 같은 경로로 센다."""
        # r25 092826dd362d seq 3291 → 24513 (겹친 역슬래시).
        # 손 사례 — 대소문자 차이와 슬래시 경로.
        for mode in ("double", "case", "slash"):
            with self.subTest(mode=mode):
                events = self.events()
                if mode == "double":
                    events[2]["texts"]["lpNewFileName"] = self.target.replace("\\ygj", "\\\\ygj")
                elif mode == "case":
                    events[3]["child"]["image_path"] = self.target.upper()
                else:
                    events[2]["texts"]["lpNewFileName"] = self.target.replace("\\", "/")
                _, row, items = self.collect(events)
                self.check_total(row, 1, 1)
                self.assertEqual(len(items), 1)

    def test_copy_not_counted(self):
        """남의 파일·비복사·chain은 별도 항목을 늘리지 않는다."""
        for mode in ("foreign", "write", "move", "source_chain", "child_chain"):
            with self.subTest(mode=mode):
                events = self.events()
                if mode == "foreign":
                    # r25 0314030ae609 seq 17440 — 대상은 손 사례.
                    events[2]["texts"]["lpExistingFileName"] = self.source.rsplit("\\", 1)[0] + r"\lpk.dll"
                elif mode == "write":
                    # r25 00a7393b8916 seq 2594 — 복사 없이 만든 자식.
                    events[3]["child"]["image_path"] = self.target.replace("ygjrvfj.exe", "9680.tmp")
                    events[4]["from_mod"] = "9680.tmp"
                    events.pop(2)
                elif mode == "move":
                    # 손 사례 — 옮기기는 복사가 아니다.
                    events[2]["fn"] = "KERNEL32.DLL!MoveFileA"
                else:
                    # 손 사례 — 원본 또는 자식 부름에 chain을 붙인다.
                    events[2 if mode == "source_chain" else 4]["chain"] = 1
                _, row, items = self.collect(events)
                self.check_total(row, 0, int(mode == "child_chain"))
                self.assertEqual(items, [])

    def test_copy_same_name(self):
        """샘플과 이름이 같은 자식은 옛 규칙에서 한 번만 센다."""
        # 손 사례 — 경로만 다르고 이미지 이름은 같은 사본.
        events = self.events()
        target = self.target.rsplit("\\", 1)[0] + "\\" + A + ".exe"
        events[2]["texts"]["lpNewFileName"] = target
        events[3]["child"]["image_path"] = target
        events[4]["from_mod"] = A + ".exe"
        out, row, items = self.collect(events)
        self.check_total(row, 0, 0)
        self.assertEqual(items, [])
        self.assertIn([A, "API", "RegCreateKeyExA", "63E1", "", "base", "가", ""],
                      self.csv_rows(out, "items.csv"))

    def test_copy_jobs(self):
        """기준·탐색 사본 합계와 여덟 출력은 일꾼 수에 무관하다."""
        events = self.events()
        explored = self.events()
        # 손 사례 — 같은 사본 자식이 탐색에서는 다른 낱말을 부른다.
        explored[4]["fn"] = "KERNEL32.DLL!WriteFile"
        explored[4]["from"] = "0x4010df"
        self.write_log(self.explore / "pfuzzer" / A / "policy", explored)
        first, row, items = self.collect(events, "--explore", self.explore, "--jobs", 1)
        self.check_total(row, 2, 2)
        self.assertEqual(len(items), 2)
        self.assertEqual({r[5] for r in items}, {"base", "explore"})
        second, row, _ = self.collect(events, "--explore", self.explore, "--jobs", 3)
        self.check_total(row, 2, 2)
        for name in ("compare.csv", "items.csv", "env_items.csv", "env_map.csv", "summary.md",
                     "standing.csv", "copy_items.csv", "fold_items.csv"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)


def fold_record(runs):
    """실행별 기록 줄을 경계와 종료가 있는 바이트로 만든다."""
    lines = []
    for number, run in enumerate(runs, 1):
        phase = 1 if number == 1 else 2
        lines.append(f"[*] P{phase}-iteration: {number} - Start-KUserTickCount: 100")
        lines.extend(run)
        lines.append("[*] Run terminated at KUserTickCount: 200")
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def plant_fold_record(notes, body):
    """A의 첫 해 기록 zip에 꾸민 실행 바이트를 넣는다."""
    with zipfile.ZipFile(notes / "2018" / A / "pfuzzer_output.zip", "w") as archive:
        archive.writestr("fam1-" + A + ".txt", body)


class FoldAddrTest(unittest.TestCase):
    """기록의 주소 흔들림만 이름으로 접고 옛 출력을 지킨다."""

    setUp = CopyChildTest.setUp
    write_log = CompareTest.write_log
    csv_rows = UnionCompareTest.csv_rows
    summary = UnionCompareTest.summary

    def output(self, *options):
        """모든 CLI 출력에서 단조성과 기존 여덟 칸을 확인한다."""
        out = UnionCompareTest.output(self, *options)
        table = self.csv_rows(out, "standing.csv")
        for values in table[1:]:
            row = dict(zip(table[0], values))
            ours, theirs = int(row["ours_total"]), int(row["theirs_total"])
            copied = int(row["ours_total_copy"])
            self.assertLessEqual(int(row["ours_total_fold"]), copied)
            self.assertLessEqual(int(row["theirs_total_fold"]), theirs)
            self.assertEqual(values[:8], [row["sha256"], compare.standing_result(ours, theirs),
                             str(ours), str(theirs), "yes" if ours < theirs else "no",
                             compare.standing_result(copied, theirs), str(copied), "0"])
            self.assertEqual(copied, ours)
        return out

    def prepare(self, runs, base, fuzz=()):
        """기록과 A의 notes를 놓고 최소 기준 로그를 준비한다."""
        body = fold_record(runs)
        plant_fold_record(self.notes, body)
        lines = ["Family name: fam1", "Baseline Findings", "-----"]
        lines += [f"* [API ] {name} @ {off:04X}" for name, off in base]
        lines += ["Fuzzing Findings", "-----"]
        lines += [f"* [API ] {name} @ {off:04X}" for name, off in fuzz]
        write_text(self.notes / "2018" / A / "notes.txt", "\n".join(lines) + "\n")
        self.write_log(self.base / "pfuzzer" / A, start(A))
        return body

    def sample(self, out):
        """A의 승패 칸을 머리 이름으로 읽는다."""
        table = self.csv_rows(out, "standing.csv")
        return next(dict(zip(table[0], row)) for row in table[1:] if row[0] == A)

    def e_runs(self):
        """자원 사본의 두 실행 기록 줄을 준비한다."""
        # 기록 e4170178c833 it 1 · 8
        first = [("FindResourceExW", 0x32AD79C), ("LoadResource", 0x32AD7B6),
                 ("FindResourceExW", 0x32AD7F1), ("LoadResource", 0x32AD816)]
        second = [(name, address - 0x3E3D04) for name, address in first]
        runs = [["[*] New IoC Api: CreateFileW @ 70EEED",
                 "[*] Phase1 for Api: CreateFileW @ 70EEED => SUCCEED"],
                ["[*] New IoC Api: CreateFileW @ 70EEED",
                 "[*] Now Fuzzing Api: CreateFileW @ 70EEED => RETARGET"]]
        for run, spots in zip(runs, (first, second)):
            run.extend(f"[*] New IoC Api: {name} @ {address:X}" for name, address in spots)
        runs[0].append("\tIoC APIs: FindResourceExW @ 32AD79C")
        return runs, first, second

    def e_fixture(self, control=False, explored=False):
        """자원 사본 기록과 우리 익명 부름을 함께 놓는다."""
        runs, first, second = self.e_runs()
        if control:
            runs[1] = list(runs[0])
        base = [("CreateFileW", 0xEEED)] + [(n, a & 0xFFFF) for n, a in first]
        body = self.prepare(runs, base, [(n, a & 0xFFFF) for n, a in second])
        # 손 사례 — 우리 사본 자리 둘과 이름이 다른 익명 부름.
        events = start(A) + [api("CreateFileW", "0x40eeed")]
        events += [api("FindResourceExW", address, caller="anon", from_mod="")
                   for address in ("0x2f1e100", "0x2f1e155")]
        if explored:
            events += [api("CreateFileW", address, caller="anon", from_mod="")
                       for address in ("0x2f10a93", "0x2f10b00")]
            self.write_log(self.explore / "pfuzzer" / A / "policy",
                           start(A) + [api("FindResourceExW", "0x40e155")])
        self.write_log(self.base / "pfuzzer" / A, events)
        return body, set(first + second)

    def test_fold_copy(self):
        """자원 사본 여덟 항목과 우리 둘을 각각 이름으로 접는다."""
        body, moving = self.e_fixture()
        self.assertEqual(compare.read_record(io.BytesIO(body))["moving"], moving)
        out = self.output()
        row, items = self.sample(out), self.csv_rows(out, "fold_items.csv")[1:]
        self.assertEqual([row[k] for k in ("theirs_total", "theirs_total_fold",
                         "ours_total_copy", "ours_total_fold")], ["9", "3", "3", "2"])
        self.assertEqual(len(items), 10)
        self.assertIn([A, "API", "FindResourceExW", "D79C", "base", "", "0x32ad79c"], items)
        self.assertIn([A, "API", "FindResourceExW", "9A98", "fuzz", "", "0x2ec9a98"], items)
        for off in ("E100", "E155"):
            self.assertIn([A, "API", "FindResourceExW", off, "", "base", ""], items)
        self.assertFalse(any(item[2] == "CreateFileW" for item in items))
        lines = self.summary(out).splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("- D412 승패"))
        self.assertTrue(lines[index + 1].startswith("- D431 승패"))
        self.assertIn("접은 샘플 1 · 그들 항목 8 → 이름 2 · 우리 항목 2 → 이름 1", lines[index + 1])

    def test_fold_page(self):
        """64 KB 배수의 이미지 옮김은 접지 않는다."""
        # 기록 d12ffa8f2fd4 it 9 · 4
        runs = [[f"[*] New IoC Api: CreateThread @ {address}" for address in addresses]
                for addresses in (("110E624", "110E64B", "93E2AC"),
                                  ("114E624", "114E64B", "93E2AC"))]
        body = self.prepare(runs, [("CreateThread", 0xE624), ("CreateThread", 0xE64B)])
        self.assertFalse(compare.read_record(io.BytesIO(body))["moving"])
        out = self.output()
        row = self.sample(out)
        self.assertEqual(row["theirs_total_fold"], row["theirs_total"])
        self.assertEqual(len(self.csv_rows(out, "fold_items.csv")), 1)

    def test_fold_branch(self):
        """가까운 곁가지와 이미지 옮김이 사본으로 잡히지 않는다."""
        # 기록 03cb3d7b01f2 it 10 · 12
        left = [("socket", 0x44362C), ("connect", 0x44369C), ("CreateThread", 0x4420B6),
                ("RegCreateKeyA", 0x4424A5), ("RegSetValueExA", 0x4424C7)]
        right = [("socket", 0x513724), ("connect", 0x513794), ("CreateThread", 0x5120B6),
                 ("RegCreateKeyA", 0x5124A5), ("RegSetValueExA", 0x5124C7)]
        # 손 사례 — 가까운 두 쌍만 분리하거나 이미지 영역 셋을 뺀 대조.
        near = [(name, address + 0xF8) for name, address in left[:2]]
        for first, second, expected in ((left[:2], near, set()), (left, right, set()),
                                        (left[:2], right[:2], set(left[:2] + right[:2]))):
            with self.subTest(first=first, second=second):
                runs = [[f"[*] New IoC Api: {n} @ {a:X}" for n, a in spots]
                        for spots in (first, second)]
                record = compare.read_record(io.BytesIO(fold_record(runs)))
                self.assertEqual(record["moving"], expected)

    def n_runs(self):
        """지원하지 않는 NtClose가 짝이 되는 두 실행을 만든다."""
        # 기록 04ac3bd28388 it 1 · 2
        return [["[*] New IoC Api: NtCreateFile @ 3002041",
                 "[*] Phase1 for Api: NtCreateFile @ 3002041 => SUCCEED",
                 "[*] Logging Unsupported Api: NtClose @ 3002D27",
                 "[*] Logging Unsupported Api: NtClose @ 3002D27 => SUPPRESSED",
                 "\tIoC APIs: NtCreateFile @ 3002041", "[*] New IoC Api: CreateFileW @ 559E39"],
                ["[*] New Evasive API: NtCreateFile @ 2DC76BA => SUCCEED",
                 "[*] New IoC Api: NtCreateFile @ 2DC76BA",
                 "[*] Logging Unsupported Api: NtClose @ 2DC83A0",
                 "\tIoC APIs: NtCreateFile @ 2DC76BA", "[*] New IoC Api: CreateFileW @ 559E39"]]

    def test_fold_pair(self):
        """NtClose 짝이 있어야 NtCreateFile 흔들림을 인정한다."""
        for paired in (False, True):
            with self.subTest(paired=paired):
                runs = self.n_runs()
                if not paired:
                    runs = [[line for line in run if "NtClose" not in line] for run in runs]
                body = self.prepare(runs, [("NtCreateFile", 0x2041)], [("NtCreateFile", 0x76BA)])
                expected = {("NtCreateFile", 0x3002041), ("NtCreateFile", 0x2DC76BA),
                            ("NtClose", 0x3002D27), ("NtClose", 0x2DC83A0)} if paired else set()
                self.assertEqual(compare.read_record(io.BytesIO(body))["moving"], expected)
                out = self.output()
                row = self.sample(out)
                self.assertEqual(int(row["theirs_total_fold"]), int(row["theirs_total"]) - int(paired))
                items = self.csv_rows(out, "fold_items.csv")[1:]
                self.assertEqual(items, [[A, "API", "NtCreateFile", "2041", "base", "", "0x3002041"],
                                        [A, "API", "NtCreateFile", "76BA", "fuzz", "", "0x2dc76ba"]]
                                 if paired else [])

    def test_fold_ours(self):
        """다른 이름과 다른 로그에서 exe인 항목은 접지 않는다."""
        self.e_fixture(explored=True)
        out = self.output("--explore", self.explore)
        row, items = self.sample(out), self.csv_rows(out, "fold_items.csv")[1:]
        self.assertEqual(row["ours_total_fold"], row["ours_total_copy"])
        self.assertEqual([item for item in items if item[5]],
                         [[A, "API", "FindResourceExW", "E100", "", "base", ""]])
        self.assertFalse(any(item[2] == "CreateFileW" for item in items))

    def test_fold_control(self):
        """접힘 유무는 옛 다섯 파일과 승패 앞 여덟 칸을 바꾸지 않는다."""
        self.e_fixture()
        out = self.output()
        self.e_fixture(control=True)
        control = self.output()
        for name in ("compare.csv", "items.csv", "env_items.csv", "env_map.csv", "copy_items.csv"):
            self.assertEqual((out / name).read_bytes(), (control / name).read_bytes(), name)
        self.assertEqual([row[:8] for row in self.csv_rows(out, "standing.csv")],
                         [row[:8] for row in self.csv_rows(control, "standing.csv")])
        summaries = [self.summary(path).splitlines() for path in (out, control)]
        self.assertEqual(*[[line for line in lines if not line.startswith("- D431 승패")]
                           for lines in summaries])
        self.assertNotEqual(*[[line for line in lines if line.startswith("- D431 승패")]
                              for lines in summaries])
        self.assertEqual(len(self.csv_rows(control, "fold_items.csv")), 1)
        for values in self.csv_rows(control, "standing.csv")[1:]:
            self.assertEqual(values[8:], [values[5], values[6], values[3]])

    def test_fold_jobs(self):
        """일꾼 수와 기록 덩이 크기가 여덟 출력과 흔들림을 바꾸지 않는다."""
        body, moving = self.e_fixture(explored=True)
        first = self.output("--explore", self.explore, "--jobs", 1)
        second = self.output("--explore", self.explore, "--jobs", 3)
        for name in ("compare.csv", "items.csv", "env_items.csv", "env_map.csv", "summary.md",
                     "standing.csv", "copy_items.csv", "fold_items.csv"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)
        expected = compare.read_record(io.BytesIO(body))
        self.assertEqual(expected["moving"], moving)
        self.assertEqual(len(moving), 8)
        for size in (1, 5, 64):
            with mock.patch.object(compare, "ZIP_CHUNK", size):
                self.assertEqual(compare.read_record(io.BytesIO(body)), expected)


if __name__ == "__main__":
    unittest.main()
