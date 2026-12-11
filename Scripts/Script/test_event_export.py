#!/usr/bin/env python3
"""event_export 시험 — 임시 폴더에 원본 로그를 만들어 바꾸기·읽기 규칙·셈·종료 코드를 본다.

python3 -B -m unittest discover -s Script -p 'test_event_export.py' -v
"""

import contextlib
import csv
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import event_export  # noqa: E402
import syscall_args_table  # noqa: E402

RAW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "event_schema", "raw_examples")
SHA = "072410494ccf5227297dcc0cdbff5ce815709177d74e9b3681ea226c9d3d1cfc"
IDS = {"pid": "0x1004", "tid": "0x1008"}
START = {"ev": "run_start", "exe": "./ms/bin/bin64/test.exe"}
EXE_MAP = {"ev": "image_map", "fn": "MmMapViewOfSectionEx", "name": "test.exe",
           "base": "0x140000000", "size": "0x8c000"}
NTDLL_MAP = {"ev": "image_map", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll",
             "base": "0x180000000", "size": "0x267000"}
SUMMARY_RE = re.compile(r"read (\d+) · wrote (\d+) · bad (\d+) · cut (\d+) · missing (\d+) · unknown (\d+)"
                        r" · after_end (\d+) · unconverted (\d+) → (.*)")
SUMMARY_KEYS = ("read", "wrote", "bad", "cut", "missing", "unknown", "after_end", "unconverted")
T2 = {"pid": "0x1004", "tid": "0x100c"}

# r01 072410494ccf seq 0-7 (프로세스 못 만듦)
NO_PROCESS = rb"""{"seq":0,"ev":"run_start","exe":"\/sample\/072410494ccf5227297dcc0cdbff5ce815709177d74e9b3681ea226c9d3d1cfc.exe","api":["exe_exe","exe_dll","exe_sys","dll_exe","dll_dll","dll_sys","sys_exe","sys_dll","anon_exe","anon_dll","anon_sys"]}
{"seq":1,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"}
{"seq":2,"ev":"phase","fn":"PsLocateSystemDlls","status":"0x00000000"}
{"seq":3,"ev":"phase","fn":"PspInitializeSystemDlls","status":"0x00000000"}
{"seq":4,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"}
{"seq":5,"ev":"phase","fn":"PspAllocateProcess","status":"0xc000007b"}
{"seq":6,"ev":"phase","fn":"NtCreateUserProcess","status":"0xc000007b"}
{"seq":7,"ev":"run_end","exit":1}
"""

# r01 0903d52b0267 seq 0-8 (exe 를 올린 뒤 프로세스 못 만듦 — ED2)
NO_PROCESS_MAP = rb"""{"seq":0,"ev":"run_start","exe":"\/sample\/0903d52b02677c4cbc0ca85f240a601e7b0b037ca2edf21de8e96d8c65b807ee.exe","api":["exe_exe","exe_dll","exe_sys","dll_exe","dll_dll","dll_sys","sys_exe","sys_dll","anon_exe","anon_dll","anon_sys"]}
{"seq":1,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"}
{"seq":2,"ev":"phase","fn":"PsLocateSystemDlls","status":"0x00000000"}
{"seq":3,"ev":"phase","fn":"PspInitializeSystemDlls","status":"0x00000000"}
{"seq":4,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"}
{"seq":5,"ev":"image_map","fn":"MmMapViewOfSectionEx","name":"0903d52b02677c4cbc0ca85f240a601e7b0b037ca2edf21de8e96d8c65b807ee.exe","base":"0x180000000","size":"0x19e000"}
{"seq":6,"ev":"phase","fn":"PspAllocateProcess","status":"0xc000009a"}
{"seq":7,"ev":"phase","fn":"NtCreateUserProcess","status":"0xc000009a"}
{"seq":8,"ev":"run_end","exit":1}
"""

# 계획 E01_export-skeleton.md:108-114 · E06_syscall-args.md:180 (seq 12 · 핸들 decoded 는 E09) — example.json 기대 줄
EXAMPLE_LINES = {
    0: b'{"schema_version":1,"run_id":"test","seq":0,"event":"run.start","context":null,'
       b'"payload":{"root_process":{"process_id":"p1","main_thread_id":"t1"}}}\n',
    5: b'{"seq":5,"event":"module.load","context":{"process_id":"p1"},"payload":{"module_id":"m1",'
       b'"base":"0x140000000","module_name":"test.exe","image_size_bytes":573440}}\n',
    12: b'{"seq":12,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1","phase":"init",'
        b'"entered_from":{"kind":"system"}},"payload":{"symbol":"NtProtectVirtualMemory","arguments":['
        b'{"name":"ProcessHandle","raw":"0xffffffffffffffff","decoded":{"type":"handle"},"direction":"in"},'
        b'{"name":"BaseAddress","raw":"0x7fbff9e0","direction":"out"},'
        b'{"name":"RegionSize","raw":"0x7fbff9d8","direction":"out"},'
        b'{"name":"NewProtection","raw":"0x4","direction":"in"},'
        b'{"name":"OldProtection","raw":"0x7fbffa20","direction":"out"}],'
        b'"return":{"raw":"0x0"}}}\n',
    98: b'{"seq":98,"event":"module.load","context":{"process_id":"p1"},"payload":{"module_id":"m3",'
        b'"base":"0x7ffffff20000","module_name":"kernel32.dll","image_size_bytes":831488}}\n',
    285: b'{"seq":285,"event":"thread.execute","context":{"process_id":"p1","thread_id":"t1"},'
         b'"payload":{"execution_address":"0x140001d40"}}\n',
    393: b'{"seq":393,"event":"run.end","context":null,"payload":{"reason":"guest_exit","exit_code":"0x0"}}\n',
}

# 계획 E06_syscall-args.md:174 · E09_syscall-handles.md:195 — 시험 31 기대 줄 (r01 42c89fbff910 seq 227)
ALLOC_LINE = (b'{"seq":6,"parent_seq":5,"parent_api":"printf","event":"syscall.call",'
              b'"context":{"process_id":"p1","thread_id":"t1","phase":"runtime","entered_from":{"kind":"sample"}},'
              b'"payload":{"symbol":"NtAllocateVirtualMemory","arguments":['
              b'{"name":"ProcessHandle","raw":"0xffffffffffffffff","decoded":{"type":"handle"},"direction":"in"},'
              b'{"name":"BaseAddress","raw":"0x7fbff350","direction":"out"},'
              b'{"name":"ZeroBits","raw":"0x0","direction":"in"},'
              b'{"name":"RegionSize","raw":"0x7fbff390","direction":"out"},'
              b'{"name":"AllocationType","raw":"0x1000","direction":"in"},'
              b'{"name":"Protect","raw":"0x4","direction":"in"}],'
              b'"return":{"raw":"0x0"}}}\n')

# 계획 E06_syscall-args.md:168 — 시험 51 기대 줄 (r01 62a9c0ca7493 seq 348)
CREATE_FILE_LINE = (b'{"seq":7,"parent_seq":5,"parent_api":"CreateFileW","event":"syscall.call",'
                    b'"context":{"process_id":"p1","thread_id":"t1","phase":"runtime",'
                    b'"entered_from":{"kind":"sample"}},'
                    b'"payload":{"symbol":"NtCreateFile","arguments":['
                    b'{"name":"FileHandle","raw":"0x7fbff630","direction":"out"},'
                    b'{"name":"DesiredAccess","raw":"0x80100080","direction":"in"},'
                    b'{"name":"ObjectAttributes","raw":"0x7fbff6b8","direction":"in"},'
                    b'{"name":"IoStatusBlock","raw":"0x7fbff660","direction":"out"},'
                    b'{"name":"AllocationSize","raw":"0x0","direction":"in"},'
                    b'{"name":"FileAttributes","raw":"0x80","direction":"in"},'
                    b'{"name":"ShareAccess","raw":"0x1","direction":"in"},'
                    b'{"name":"CreateDisposition","raw":"0x1","direction":"in"},'
                    b'{"name":"CreateOptions","raw":"0x20060","direction":"in"},'
                    b'{"name":"EaBuffer","raw":"0x0","direction":"in"},'
                    b'{"name":"EaLength","raw":"0x0","direction":"in"}],'
                    b'"return":{"raw":"0x0","outcome":"default"}}}\n')

TABLE_HEAD = "\t".join(syscall_args_table.OUT_HEAD)  # 인자표 머리 줄 (Script/syscall_args_table.py:29)
NEW_RAW_FIELDS = ("rip", "obj_name", "obj_attr", "out", "region", "child")  # main 9a53885 가 더한 원본 칸 (시험 58)
OA_ARGS = ["0x7fbff438", "0x9", "0x7fbff3f0", "0x88", "0x3", "0x21"]  # NtOpenKey 3 칸 · NtOpenFile 6 칸 (OA = 셋째)
UNMAP_ARGS = ["0xffffffffffffffff", "0x7fffff1c0000", "0x7fbfe378", "0x0"]  # r02 000fd8f61677 seq 425 꼴
VIEW = {"base": "0x7fffff1c0000", "size": "0xac000"}  # 원본 region (main 9a53885)
P2 = {"pid": "0x2000", "tid": "0x2004"}  # 둘째 프로세스 (시험 74)
T2 = {"pid": "0x1004", "tid": "0x100c"}  # 같은 프로세스 둘째 스레드 (H02 계획 A)
CHILD_UP = ["0x7fbfd338", "0x7fbfd3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x7fff00000204", "0x1",
            "0x25996d89010", "0x7fbfd770", "0x7fbfe1c0"]
CHILD_CMD = {"pid": "0x3004", "tid": "0x3008", "image_path": "C:\\Windows\\system32\\cmd.exe",
             "command_line": "C:\\Windows\\system32\\cmd.exe /c pause"}
CHILD_WRITE = ["0x230", "0x400000000", "0x25996d896e0", "0x11c0", "0x0"]
CHILD_UP1 = ["0x7fbfd1c8", "0x7fbfd268", "0x2000000", "0x2000000", "0x0", "0x0", "0x0", "0x1",
             "0x25996d686d0", "0x7fbfd600", "0x7fbfe050"]  # r06 8ad7f56f8701 seq 227
CHILD_B = {"pid": "0x3004", "tid": "0x3008", "image_path": "C:\\Users\\a\\Desktop\\b.exe", "command_line": "b.exe"}


def ev(kind, ids=None, **fields):
    """원본 줄 하나 (seq 는 numbered 가 붙임). ids 가 있으면 pid·tid 칸."""
    event = {"ev": kind}
    event.update(ids or {})
    event.update(fields)
    return event


def call(fn, caller, callee, frm, chain=None, ids=IDS):
    """원본 api_call 줄 (to·args 는 원본 꼴로만 — 변환기는 안 봄)."""
    fields = {"fn": fn, "to": "0x7ffff0001000", "caller": caller, "callee": callee, "from": frm,
              "args": ["0x0"] * 8}
    if chain is not None:
        fields["chain"] = chain
    return ev("api_call", ids, **fields)


def acall(fn, frm, args, chain=None):
    """API 인자표 시험용 원본 줄 — args 만 교체 (M01 · MD1)."""
    event = call(fn, "exe", "sys", frm, chain=chain)
    event["args"] = args
    return event


def ret(call_seq, rax, ids=IDS):
    """원본 api_ret 줄."""
    return ev("api_ret", ids, call=call_seq, rax=rax)


def syscall_ev(name, status="0x00000000", by="team", args=None, ids=IDS, **extra):
    """원본 syscall 줄 (num·name·args·status·by 뒤 extra — out = 원본 끝 칸, main 1acefad. num 은 안 봄)."""
    return ev("syscall", ids, num="0x0", name=name, args=args or ["0x0"] * 4, status=status, by=by, **extra)


def oa_ev(name, root, obj_name, attr="0x240", **extra):
    """원본 syscall 줄 + 이름 칸 obj_root·obj_name·obj_attr (main 9c52d8f) — args = OA_ARGS."""
    return syscall_ev(name, args=OA_ARGS, obj_root=root, obj_name=obj_name, obj_attr=attr, **extra)


def arg(name, raw, direction):
    """기대 arguments 한 칸 (칸 차례 name, raw, direction)."""
    return {"name": name, "raw": raw, "direction": direction}


SLEEP_ARGS = [arg("dwMilliseconds", "0x0", "in")]  # call() 의 Sleep — args 0x0 × 8, 표에 Sleep 이 있음 (MD6)


def handle_arg(name, raw):
    """기대 in 핸들 칸 (칸 차례 name, raw, decoded, direction — 계획 E09 CL·CN)."""
    return {"name": name, "raw": raw, "decoded": {"type": "handle"}, "direction": "in"}


def text_arg(name, raw, value, direction="in"):
    """기대 글 칸 (M02 번역기 규칙 1 ~ 5)."""
    return {"name": name, "raw": raw, "decoded": {"type": "string", "value": value}, "direction": direction}


def object_arg(name, raw, kind, object_name):
    """기대 in 핸들 칸 + object (칸 차례 name, raw, decoded, direction — H01 계획 E)."""
    decoded = {"type": "handle", "object": {"type": kind, "name": object_name}}
    return {"name": name, "raw": raw, "decoded": decoded, "direction": "in"}


def oa_arg(raw, object_name=None, attributes="0x240"):
    """기대 ObjectAttributes 칸 — decoded 키 차례 type, (object_name), attributes (계획 E10 CU)."""
    decoded = {"type": "object_attributes"}
    if object_name is not None:
        decoded["object_name"] = object_name
    decoded["attributes"] = attributes
    return {"name": "ObjectAttributes", "raw": raw, "decoded": decoded, "direction": "in"}


def region_arg(raw, base, size):
    """기대 뷰 떼기 BaseAddress 칸 — decoded 키 차례 type, region {base, size} (계획 E11 DC)."""
    decoded = {"type": "pointer", "region": {"base": base, "size": size}}
    return {"name": "BaseAddress", "raw": raw, "decoded": decoded, "direction": "in"}


def cells(line):
    """syscall.call 줄 → [(name, raw, direction), …]. arguments 키가 없으면 None."""
    arguments = line["payload"].get("arguments")
    if arguments is None:
        return None
    return [(cell["name"], cell["raw"], cell["direction"]) for cell in arguments]


def oa_names(calls):
    """seq → ObjectAttributes 칸 decoded 의 object_name (키 없으면 None) — decoded 있는 그 칸이 있는 줄만."""
    found = {}
    for seq, line in calls.items():
        for cell in line["payload"].get("arguments", ()):
            if cell["name"] == "ObjectAttributes" and "decoded" in cell:
                found[seq] = cell["decoded"].get("object_name")
    return found


def handle_objects(line):
    """줄의 in 핸들·post_call 칸 → {칸 이름: object 또는 None} (H01 계획 표 3·4)."""
    found = {}
    for cell in line["payload"].get("arguments", ()):
        if cell.get("decoded", {}).get("type") == "handle" and cell["direction"] == "in":
            found[cell["name"]] = cell["decoded"].get("object")
        if "decoded" in cell.get("post_call", {}):
            found[cell["name"]] = cell["post_call"]["decoded"].get("object")
    return found


def string_values(line):
    """줄의 arguments 중 decoded.type 이 string 인 칸 → {이름: value}."""
    return {cell["name"]: cell["decoded"]["value"] for cell in line["payload"].get("arguments", ())
            if cell.get("decoded", {}).get("type") == "string"}


def origin(line):
    """syscall.call 줄 → (parent_seq, parent_api, entered_from.kind). 부모 키 없으면 None."""
    return line.get("parent_seq"), line.get("parent_api"), line["context"]["entered_from"]["kind"]


def rip_cells(line):
    """syscall.call 줄 → (code_location.va, payload.direct, entered_from.kind). 키 없으면 None (계획 E12 DI)."""
    location = line["context"].get("code_location")
    va = None if location is None else location["va"]
    return va, line["payload"].get("direct"), line["context"]["entered_from"]["kind"]


def numbered(events):
    """seq 를 0 부터 붙인 JSON 줄 (bytes)."""
    lines = [json.dumps(dict({"seq": seq}, **event), ensure_ascii=False) for seq, event in enumerate(events)]
    return ("\n".join(lines) + "\n").encode("utf-8") if lines else b""


def joined(*lines):
    """바이트 줄 / 사전 (seq 그대로) 을 `\\n` 로 이어 붙임 — 깨진 줄·반쪽 끝 줄용."""
    parts = [line if isinstance(line, bytes) else json.dumps(line).encode("ascii") for line in lines]
    return b"\n".join(parts)


def guest_run(*middle, status="0x00000000"):
    """run_start · exe·ntdll image_map · 첫 syscall · 더한 것 · process_exit · run_end."""
    head = [START, EXE_MAP, NTDLL_MAP, syscall_ev("NtClose")]
    tail = [ev("process_exit", IDS, status=status), ev("run_end", IDS, exit=0)]
    return numbered(head + list(middle) + tail)


def run(*argv):
    """event_export.main → (종료 코드, 표준 출력, 표준 오류)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = event_export.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def summary(text):
    """표준 출력 한 줄 → 셈 사전 (+ "out")."""
    match = SUMMARY_RE.fullmatch(text.rstrip("\n"))
    if match is None:
        raise AssertionError(f"summary line: {text!r}")
    counts = dict(zip(SUMMARY_KEYS, (int(value) for value in match.groups()[:-1])))
    counts["out"] = match.group(9)
    return counts


class ExportCase(unittest.TestCase):
    """임시 폴더 하나를 쓰는 시험 바탕."""

    def setUp(self):
        """시험마다 새 임시 폴더."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name

    def path(self, name):
        """임시 폴더 안 경로."""
        return os.path.join(self.root, name)

    def write_in(self, data, name="events.jsonl"):
        """입력 파일을 임시 폴더에 씀 → 경로."""
        path = self.path(name)
        with open(path, "wb") as file:
            file.write(data)
        return path

    def convert(self, data, *extra):
        """data 를 바꿈 → (셈, 출력 줄 사전 목록). 종료 0·표준 오류 빈 것도 봄."""
        source, target = self.write_in(data), self.path("out.jsonl")
        code, out, err = run("convert", source, target, *extra)
        self.assertEqual((code, err), (0, ""))
        with open(target, "rb") as file:
            lines = [json.loads(line) for line in file.read().splitlines()]
        return summary(out), lines

    def events_of(self, lines, name):
        """출력 줄 중 그 event 만."""
        return [line for line in lines if line["event"] == name]


class FrameTest(ExportCase):
    """1 · 2 · 3 · 4 — 겉 틀 · 같은 바이트 · run_id · root_process."""

    def test_01_frame(self):
        _, lines = self.convert(guest_run())
        self.assertEqual([line["event"] for line in lines],
                         ["run.start", "module.load", "module.load", "syscall.call", "run.end"])
        self.assertEqual(list(lines[0]), ["schema_version", "run_id", "seq", "event", "context", "payload"])
        self.assertEqual(lines[0]["schema_version"], 1)
        for line in lines[1:]:
            self.assertEqual(list(line), ["seq", "event", "context", "payload"])
        self.assertEqual([line["seq"] for line in lines], [0, 1, 2, 3, 5])

    def test_02_same_bytes(self):
        source = self.write_in(guest_run(ev("entry", IDS, addr="0x140001000"),
                                         call("kernel32.dll!WriteFile", "exe", "sys", "0x140001234"),
                                         syscall_ev("NtWriteFile"),  # 부모 있음 (5)
                                         ret(5, "0x1"),
                                         syscall_ev("NtClose")))     # 부모 없음
        outputs = []
        for name in ("a.jsonl", "b.jsonl"):
            self.assertEqual(run("convert", source, self.path(name))[0], 0)
            with open(self.path(name), "rb") as file:
                outputs.append(file.read())
        self.assertEqual(outputs[0], outputs[1])

    def test_03_run_id(self):
        cases = [({"ev": "run_start", "exe": f"/sample/{'a' * 64}.exe"}, (), "a" * 64),
                 (START, (), "test"),
                 ({"ev": "run_start"}, (), "r1"),
                 ({"ev": "run_start", "exe": 5}, (), "r1"),
                 (START, ("--run-id", "X"), "X")]
        for start, extra, expected in cases:
            with self.subTest(expected=expected, start=start):
                _, lines = self.convert(numbered([start, ev("run_end")]), *extra)
                self.assertEqual(lines[0]["run_id"], expected)

    def test_04_root_process(self):
        _, lines = self.convert(guest_run())
        self.assertEqual(lines[0]["payload"], {"root_process": {"process_id": "p1", "main_thread_id": "t1"}})
        self.assertIsNone(lines[0]["context"])

    def test_05_no_process(self):
        counts, lines = self.convert(NO_PROCESS)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["run_id"], SHA)
        self.assertEqual(lines[0]["payload"], {})
        self.assertEqual(lines[1], {"seq": 7, "event": "run.end", "context": None,
                                    "payload": {"reason": "execution_error", "exit_code": None}})
        self.assertEqual((counts["read"], counts["wrote"], counts["unconverted"]), (8, 2, 6))


class ConvertTest(ExportCase):
    """6 · 7 · 8 · 9 — module.load · thread.execute · 둘째 스레드 · run.end."""

    def test_06_module_load(self):
        kernel32 = ev("image_map", IDS, fn="NtMapViewOfSection", name="kernel32.dll",
                      base="0x00007FFFFFF20000", size="0xee000")
        _, lines = self.convert(guest_run(kernel32))
        loads = self.events_of(lines, "module.load")
        self.assertEqual([load["payload"]["module_id"] for load in loads], ["m1", "m2", "m3"])
        self.assertEqual([load["context"] for load in loads], [{"process_id": "p1"}] * 3)
        self.assertEqual(loads[0]["payload"], {"module_id": "m1", "base": "0x140000000",
                                               "module_name": "test.exe", "image_size_bytes": 573440})
        self.assertEqual(loads[2]["payload"], {"module_id": "m3", "base": "0x7ffffff20000",
                                               "module_name": "kernel32.dll", "image_size_bytes": 974848})
        self.assertEqual(list(loads[2]["payload"]), ["module_id", "base", "module_name", "image_size_bytes"])

    def test_06b_module_path(self):
        """원본 경로는 비어 있지 않은 문자열만 정해진 키 차례로 옮긴다."""
        counts, lines = self.convert(guest_run(
            ev("image_map", IDS, name="dll1.dll", path="C:\\x\\dll1.dll", base="0x7fff0000", size="0x1000"),
            ev("image_map", IDS, name="dll2.dll", path="", base="0x7ffe0000", size="0x1000"),
            ev("image_map", IDS, name="dll3.dll", path=5, base="0x7ffd0000", size="0x1000")))
        loads = self.events_of(lines, "module.load")[-3:]
        self.assertEqual(loads[0]["payload"], {"module_id": "m3", "path": "C:\\x\\dll1.dll",
                                               "base": "0x7fff0000", "module_name": "dll1.dll",
                                               "image_size_bytes": 4096})
        self.assertEqual(list(loads[0]["payload"]),
                         ["module_id", "path", "base", "module_name", "image_size_bytes"])
        self.assertEqual([load["payload"]["module_id"] for load in loads], ["m3", "m4", "m5"])
        for load in loads[1:]:
            self.assertNotIn("path", load["payload"])
        self.assertEqual(counts["unknown"], 0)
        self.assertEqual((counts["wrote"], counts["unconverted"]), (8, 1))  # process_exit 만 unconverted

    def test_07_thread_execute(self):
        _, lines = self.convert(guest_run(ev("entry", IDS, addr="0x00401a30")))
        [execute] = self.events_of(lines, "thread.execute")
        self.assertEqual(execute["context"], {"process_id": "p1", "thread_id": "t1"})
        self.assertEqual(execute["payload"], {"execution_address": "0x401a30"})

    def test_08_second_thread(self):
        other = {"pid": "0x1004", "tid": "0x100c"}
        data = guest_run(syscall_ev("NtYieldExecution", ids=other),
                         ev("entry", other, addr="0x140001000"))
        _, lines = self.convert(data)
        [execute] = self.events_of(lines, "thread.execute")
        self.assertEqual(execute["context"], {"process_id": "p1", "thread_id": "t2"})

    def test_09_run_end(self):
        stopped = {"stopped_reason": "CALL_PROMISE"}  # ED45
        cases = [(guest_run(ev("process_exit", IDS, status="0x00000001"), status="0x00000002"),
                  "guest_exit", "0x2", {}),
                 (numbered([START, ev("stop", IDS, reason="CALL_PROMISE"), ev("run_end", IDS, exit=1)]),
                  "execution_error", None, stopped),
                 (numbered([START, syscall_ev("NtRaiseHardError"),
                            ev("run_end", IDS, exit=1)]), "execution_error", None, {})]
        for data, reason, code, extra in cases:
            with self.subTest(reason=reason, code=code):
                _, lines = self.convert(data)
                self.assertEqual(lines[-1]["event"], "run.end")
                self.assertEqual(lines[-1]["payload"], {"reason": reason, "exit_code": code, **extra})
                self.assertIsNone(lines[-1]["context"])

    def test_09_no_run_end(self):
        data = numbered([START, EXE_MAP, syscall_ev("NtDelayExecution")])
        counts, lines = self.convert(data)
        self.assertEqual(lines[-1], {"seq": 3, "event": "run.end", "context": None,
                                     "payload": {"reason": "execution_error", "exit_code": None}})
        self.assertEqual(counts["wrote"], 4)


class SkipTest(ExportCase):
    """10 · 11 · 12 · 13 · 14 — 모르는 줄·칸 · 칸 모자람 · 깨진 줄 · 이상한 바이트 · 끝 뒤 줄."""

    def test_e1_exception_unconverted(self):
        """원본 exception 은 모르는 줄 대신 미변환 줄로 센다."""
        # rX03_rv1 0769bc260670 seq 1553 — 내보내기 A10 · B5 원본 유지
        exception = ev("exception", IDS, reason="UC_ERR_WRITE_UNMAPPED", rip="0xa44d1c", rsp="0x7fbffe98",
                       code="0xc0000005", info=["0x1", "0x9ee89490080f1"], first_chance=True)
        data = guest_run(exception)
        without = b"\n".join(line for line in data.splitlines() if b'"ev": "exception"' not in line) + b"\n"
        before, _ = self.convert(without)
        after, converted = self.convert(data)
        self.assertEqual(after["unknown"], 0)
        self.assertEqual(after["unconverted"], before["unconverted"] + 1)
        self.assertNotIn("guest.exception", [line["event"] for line in converted])

    def test_10_unknown(self):
        extra_field = ev("image_map", IDS, name="dll1.dll", base="0x7fff0000", size="0x1000", extra="x")
        counts, lines = self.convert(guest_run(ev("thread_exit", IDS, code="0x0"), extra_field))
        self.assertEqual(counts["unknown"], 1)
        self.assertNotIn("thread.exit", [line["event"] for line in lines])
        load = self.events_of(lines, "module.load")[-1]
        self.assertEqual(load["payload"], {"module_id": "m3", "base": "0x7fff0000",
                                           "module_name": "dll1.dll", "image_size_bytes": 4096})

    def test_11_missing(self):
        data = numbered([START, EXE_MAP, NTDLL_MAP, syscall_ev("NtClose"),
                         ev("image_map", IDS, name="dll1.dll", size="0x1000"),
                         ev("entry", IDS, addr=0x401000),
                         ev("process_exit", IDS, status="-0x1"),
                         ev("run_end", IDS, exit=0)])
        counts, lines = self.convert(data)
        self.assertEqual(counts["missing"], 3)
        self.assertEqual([line["event"] for line in lines],
                         ["run.start", "module.load", "module.load", "syscall.call", "run.end"])
        self.assertEqual(lines[-1]["payload"], {"reason": "execution_error", "exit_code": None})

    def test_12_broken_lines(self):
        data = joined({"seq": 0, "ev": "run_start"}, b"not json", b"[1,2]",
                      {"seq": 1, "ev": "syscall", **IDS}, {"seq": 1, "ev": "syscall", **IDS},
                      {"seq": 0, "ev": "syscall"}, {"seq": "5", "ev": "syscall"}, {"seq": True, "ev": "syscall"},
                      {"seq": 2, "ev": "syscall", "pid": "zz", "tid": "0x1008"},
                      {"seq": 3, "ev": "syscall", "pid": "0x1004"}, {"seq": 4, "ev": 5},
                      {"seq": 5, "ev": "run_start"}, {"seq": 6, "ev": "syscall", **IDS}, b'{"seq":7,"ev":"sys')
        counts, lines = self.convert(data)
        self.assertEqual((counts["bad"], counts["cut"]), (10, 1))
        self.assertEqual([line["event"] for line in lines], ["run.start", "run.end"])
        self.assertEqual(lines[-1]["seq"], 7)

    def test_12_cut_only(self):
        data = numbered([START, syscall_ev("NtClose")]) + b'{"seq":2,"ev":"sy'
        counts, lines = self.convert(data)
        self.assertEqual((counts["bad"], counts["cut"]), (0, 1))
        self.assertEqual(lines[-1]["seq"], 2)

    def test_13_strange_bytes(self):
        data = guest_run(ev("image_map", IDS, name="kQQx.dll", base="0x7fff0000", size="0x1000"))
        source, target = self.write_in(data.replace(b"QQ", b"\xff\xfe")), self.path("out.jsonl")
        code, _, _ = run("convert", source, target)
        self.assertEqual(code, 0)
        with open(target, "rb") as file:
            raw = file.read()
        raw.decode("ascii")
        loads = [json.loads(line) for line in raw.splitlines() if b"module.load" in line]
        self.assertEqual(loads[-1]["payload"]["module_name"], "k\ufffd\ufffdx.dll")

    def test_14_after_end(self):
        data = guest_run() + b'{"seq":9,"ev":"syscall"}\nbroken\n'
        counts, lines = self.convert(data)
        self.assertEqual(counts["after_end"], 2)
        self.assertEqual(counts["bad"], 0)
        self.assertEqual(lines[-1]["event"], "run.end")
        self.assertEqual(lines[-1]["seq"], 5)


class ExitTest(ExportCase):
    """15 · 16 · 17 — 종료 2 · 임시 파일 · 표준 출력."""

    def assert_exit2(self, source, target):
        """종료 2 · 표준 출력 빈 것 · 표준 오류 `event_export: ` 한 줄."""
        code, out, err = run("convert", source, target)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.splitlines()), 1)
        self.assertTrue(err.startswith("event_export: "))
        self.assertNotIn("Traceback", err)

    def test_15_exit2(self):
        link = self.path("link.jsonl")
        os.symlink(self.write_in(guest_run(), "real.jsonl"), link)
        cases = {"empty": self.write_in(b"", "empty.jsonl"),
                 "phase": self.write_in(numbered([ev("phase", fn="X", status="0x0"), START]), "phase.jsonl"),
                 "link": link,
                 "missing": self.path("none.jsonl")}
        for name, source in cases.items():
            with self.subTest(name=name):
                target = self.path(f"out_{name}.jsonl")
                self.assert_exit2(source, target)
                self.assertFalse(os.path.lexists(target))

    def test_15_out_is_in(self):
        source = self.write_in(guest_run())
        before = os.stat(source)
        link = self.path("to_in.jsonl")
        os.symlink(source, link)
        for target in (source, link):
            with self.subTest(target=target):
                self.assert_exit2(source, target)
                after = os.stat(source)
                self.assertEqual((after.st_size, after.st_mtime_ns), (before.st_size, before.st_mtime_ns))
        with open(source, "rb") as file:
            self.assertEqual(file.read(), guest_run())
        self.assertTrue(os.path.islink(link))

    def test_16_no_temp_left(self):
        folder = self.path("outdir")
        os.mkdir(folder)
        with open(os.path.join(folder, ".out.jsonl.tmp"), "wb") as file:
            file.write(b"stale")
        code, _, _ = run("convert", self.write_in(guest_run()), os.path.join(folder, "out.jsonl"))
        self.assertEqual(code, 0)
        self.assertEqual(os.listdir(folder), ["out.jsonl"])

    def test_17_summary(self):
        bad_syscall = syscall_ev("NtClose")
        del bad_syscall["by"]
        data = guest_run(ev("thread_exit", IDS), ev("entry", IDS, addr=5),
                         call("kernel32.dll!Sleep", "exe", "sys", "0x140001010"), syscall_ev("NtDelayExecution"),
                         ret(6, "0x0"), call("x.exe+0x10", "exe", "exe", "0x140001020"), ret(9, "0x0"),
                         bad_syscall)
        data += b"broken\n{\"seq\":99,\"ev\":\"x\"}\n{"
        source, target = self.write_in(data), self.path("out.jsonl")
        code, out, _ = run("convert", source, target)
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 1)
        counts = summary(out)
        self.assertEqual(counts["out"], target)
        with open(target, "rb") as file:
            written = len(file.read().splitlines())
        converted = 7  # run_start · image_map 둘 · syscall 3 · API 줄 6 · syscall 7 · run_end
        self.assertEqual(counts["wrote"], written)
        self.assertEqual(counts["wrote"], converted)  # 원본 run_end 있음 → +0
        self.assertEqual(counts["read"], sum(counts[name] for name in
                                             ("bad", "cut", "after_end", "unknown", "missing", "unconverted"))
                         + converted)
        self.assertEqual(counts["read"], 17)
        self.assertEqual((counts["unknown"], counts["missing"], counts["after_end"], counts["unconverted"]),
                         (1, 2, 3, 4))


class ApiCallTest(ExportCase):
    """19 ~ 29 — api.call · ED2."""

    def api_calls(self, data):
        """data 를 바꿈 → (셈, api.call 줄 목록)."""
        counts, lines = self.convert(data)
        return counts, self.events_of(lines, "api.call")

    def test_19_one_line_bytes(self):
        data = guest_run(ev("entry", IDS, addr="0x140001000"),
                         call("kernel32.dll!WriteFile", "exe", "sys", "0x0000000140001234"),
                         ret(5, "0x0000000000000001"))
        self.convert(data)
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines(keepends=True) if b'"api.call"' in line]
        self.assertEqual(raw, [b'{"seq":5,"event":"api.call","context":{"process_id":"p1","thread_id":"t1",'
                               b'"code_location":{"va":"0x140001234"},"phase":"runtime",'
                               b'"entered_from":{"kind":"sample"}},'
                               b'"payload":{"callee":{"symbol":"WriteFile"},"arguments":['
                               b'{"name":"hFile","raw":"0x0","decoded":{"type":"handle"},"direction":"in"},'
                               b'{"name":"lpBuffer","raw":"0x0","direction":"in"},'
                               b'{"name":"nNumberOfBytesToWrite","raw":"0x0","direction":"in"},'
                               b'{"name":"lpNumberOfBytesWritten","raw":"0x0","direction":"out"},'
                               b'{"name":"lpOverlapped","raw":"0x0","direction":"out"}],'
                               b'"return":{"raw":"0x1"}}}\n'])
        for word in (b"call_id", b"module"):
            self.assertNotIn(word, raw[0])

    def test_20_system_chain(self):
        counts, calls = self.api_calls(guest_run(call("kernel32.dll!LocalAlloc", "exe", "sys", "0x140001000"),
                                                 call("kernelbase.dll!LocalAlloc", "exe", "sys", "0x140001000",
                                                      chain=4),
                                                 ret(4, "0x5")))
        self.assertEqual([(c["seq"], c["payload"]) for c in calls],
                         [(4, {"callee": {"symbol": "LocalAlloc"}, "return": {"raw": "0x5"}})])
        self.assertEqual(counts["unconverted"], 3)  # 이어짐 · 나옴 · process_exit

    def test_21_tail_call(self):
        # r01 005f162fecef seq 319-325
        _, calls = self.api_calls(guest_run(
            call("x.exe+0x2c2ac", "exe", "exe", "0x14002b75d"),
            call("kernel32.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=4),
            call("kernelbase.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=4),
            ret(4, "0x0")))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["seq"], 5)
        self.assertEqual(calls[0]["context"]["code_location"], {"va": "0x14002b75d"})
        self.assertEqual(calls[0]["payload"], {"callee": {"symbol": "SetUnhandledExceptionFilter"},
                                               "return": {"raw": "0x0"}})

    def test_22_callback(self):
        # r01 005f162fecef seq 317-329 꼴 (C 는 콜백 안 부름으로 더한 것)
        _, calls = self.api_calls(guest_run(
            call("ucrtbase.dll!_initterm", "exe", "sys", "0x14002b7f1"),                  # 4 A
            call("x.exe+0x2b754", "sys", "exe", "0x7fffffa307d6"),                         # 5 B 콜백 머리
            call("kernel32.dll!Sleep", "exe", "sys", "0x14002b760"),                       # 6 C
            ret(6, "0x0"),
            call("ucrtbase.dll!_set_new_mode", "sys", "sys", "0x7fffffa307d6", chain=5),   # 8 D
            ret(5, "0x7"),
            ret(4, "0x1")))
        self.assertEqual([c["seq"] for c in calls], [4, 6, 8])
        self.assertEqual(calls[2]["context"]["code_location"], {"va": "0x7fffffa307d6"})
        self.assertEqual(calls[2]["payload"], {"callee": {"symbol": "_set_new_mode"}, "return": {"raw": "0x7"}})

    def test_23_no_return(self):
        _, calls = self.api_calls(guest_run(call("kernel32.dll!ExitProcess", "exe", "sys", "0x140001000"),
                                            syscall_ev("NtTerminateProcess")))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["payload"], {"callee": {"symbol": "ExitProcess"}})

    def test_24_not_sample(self):
        heads = [("x.exe+0x10", "exe", "exe"), ("x.exe+0x20", "sys", "exe"), ("kernel32.dll!A", "sys", "sys"),
                 ("y.dll+0x30", "exe", "dll"), ("kernel32.dll!GetTickCount", "dll", "sys"),
                 ("kernel32.dll!CreateFileW", "anon", "sys")]
        middle = []
        for index, (fn, caller, callee) in enumerate(heads):
            middle += [call(fn, caller, callee, f"0x25996fcfa{index}0"), ret(4 + 2 * index, "0x0")]
        _, calls = self.api_calls(guest_run(*middle))
        self.assertEqual([(c["seq"], c["payload"]["callee"]["symbol"]) for c in calls],
                         [(12, "GetTickCount"), (14, "CreateFileW")])
        self.assertEqual(calls[1]["context"]["code_location"], {"va": "0x25996fcfa50"})

    def tls_run(self, entry):
        """r01 04e18608d35b seq 202-216 꼴 — TLS 콜백 안 API 줄 (seq 6) · entry · 뒤 API 줄 (마지막)."""
        middle = [call("x.exe+0x5a50", "sys", "exe", "0x1800e83fb"),
                  call("x.exe+0x64f0", "exe", "exe", "0x140005ac5"),
                  call("ntdll.dll!RtlInitializeCriticalSection", "exe", "sys", "0x1400065ed"),
                  ret(6, "0x0"), ret(5, "0x0"), ret(4, "0x0")]
        middle += [entry] if entry is not None else []
        middle.append(call("MSVCRT.dll!_initterm", "exe", "sys", "0x1400013c9"))
        return guest_run(*middle)

    def test_25_phase(self):
        cases = [("entry", ev("entry", IDS, addr="0x140001400"), ["init", "runtime"]),
                 ("missing entry", ev("entry", IDS, addr=0x140001400), ["init", "init"]),
                 ("no entry", None, ["init", "init"])]
        for name, entry, phases in cases:
            with self.subTest(name=name):
                _, calls = self.api_calls(self.tls_run(entry))
                self.assertEqual([c["context"]["phase"] for c in calls], phases)
                self.assertEqual(calls[0]["seq"], 6)
                self.assertEqual(calls[0]["context"]["code_location"], {"va": "0x1400065ed"})
                self.assertEqual(calls[0]["payload"]["return"], {"raw": "0x0"})

    def test_26_symbol(self):
        # r01 0861ca92e1f7 seq 754 (서수만 있는 export)
        _, calls = self.api_calls(guest_run(call("ws2_32.dll!connect", "exe", "sys", "0x140001000"),
                                            call("wusys.dll!#42021", "exe", "sys", "0x14001383e"),
                                            ret(5, "0x0")))
        self.assertEqual([c["payload"]["callee"]["symbol"] for c in calls], ["connect", "wusys.dll!#42021"])
        self.assertEqual(calls[1]["payload"]["return"], {"raw": "0x0"})

    def test_27_pairing(self):
        counts, calls = self.api_calls(guest_run(
            call("kernel32.dll!ReadFile", "exe", "sys", "0x140001000"),                  # 4 A t1
            call("kernel32.dll!WriteFile", "exe", "sys", "0x140002000", ids=T2),         # 5 B t2
            ret(5, "0x2", ids=T2), ret(4, "0x1"), ret(4, "0x9"), ret(999, "0x3"),
            call("kernel32.dll!LocalAlloc", "exe", "sys", "0x140003000"),                # 10 C
            call("kernelbase.dll!LocalAlloc", "exe", "sys", "0x140003000", chain=10),    # 11 이어짐
            ret(11, "0x4"), ret(10, "0x5")))
        self.assertEqual([(c["seq"], c["context"]["thread_id"], c["payload"]["return"]["raw"]) for c in calls],
                         [(4, "t1", "0x1"), (5, "t2", "0x2"), (10, "t1", "0x5")])
        self.assertEqual(counts["unconverted"], 8)  # 11 · 나옴 여섯 · process_exit

    def missing_calls(self):
        """칸 모자란 api_call 줄들 — 이름 → 줄."""
        good = call("kernel32.dll!Sleep", "exe", "sys", "0x140001000")
        no_from, no_caller = dict(good), dict(good)
        del no_from["from"], no_caller["caller"]
        no_ids = {key: value for key, value in good.items() if key not in IDS}
        return {"no from": no_from, "from number": dict(good, **{"from": 0x140001000}),
                "no caller": no_caller, "chain text": dict(good, chain="5"),
                "no bang": dict(good, fn="kernel32.dll"), "empty name": dict(good, fn="kernel32.dll!"),
                "no pid": no_ids}

    def test_28_missing(self):
        for name, bad in self.missing_calls().items():
            with self.subTest(name=name):
                counts, calls = self.api_calls(guest_run(bad))
                self.assertEqual((counts["missing"], calls), (1, []))
        bad_head = self.missing_calls()["no from"]
        counts, calls = self.api_calls(guest_run(bad_head, call("kernel32.dll!Sleep", "exe", "sys", "0x1", chain=4)))
        self.assertEqual((counts["missing"], counts["unconverted"], calls), (1, 2, []))
        counts, calls = self.api_calls(guest_run(call("kernel32.dll!Sleep", "exe", "sys", "0x140001000"),
                                                 ev("api_ret", IDS, call=4, rax="zz"),
                                                 ev("api_ret", IDS, call=True, rax="0x0")))
        self.assertEqual(counts["missing"], 2)
        self.assertEqual(calls[0]["payload"], {"callee": {"symbol": "Sleep"}, "arguments": SLEEP_ARGS})

    def test_29_no_process_image_map(self):
        # r01 0903d52b0267 seq 0-8 (ED2)
        counts, lines = self.convert(NO_PROCESS_MAP)
        self.assertEqual([line["event"] for line in lines], ["run.start", "run.end"])
        self.assertEqual(lines[0]["run_id"], "0903d52b02677c4cbc0ca85f240a601e7b0b037ca2edf21de8e96d8c65b807ee")
        self.assertEqual(lines[0]["payload"], {})
        self.assertEqual(lines[1], {"seq": 8, "event": "run.end", "context": None,
                                    "payload": {"reason": "execution_error", "exit_code": None}})
        self.assertEqual((counts["read"], counts["wrote"], counts["unconverted"]), (9, 2, 7))


class SyscallCallTest(ExportCase):
    """31 ~ 43 · 73 ~ 74 — syscall.call · 부름 더미 · rip → va·direct (E12)."""

    def syscall_calls(self, data):
        """data 를 바꿈 → (셈, seq → syscall.call 줄)."""
        counts, lines = self.convert(data)
        return counts, {line["seq"]: line for line in self.events_of(lines, "syscall.call")}

    def test_31_one_line_bytes(self):
        # r01 42c89fbff910 seq 226-228
        self.convert(guest_run(ev("entry", IDS, addr="0x401a30"),
                               call("MSVCRT.dll!printf", "exe", "sys", "0x4018e6"),
                               syscall_ev("NtAllocateVirtualMemory", by="service",
                                          args=["0xffffffffffffffff", "0x7fbff350", "0x0", "0x7fbff390",
                                                "0x1000", "0x4"]),
                               ret(5, "0x184")))
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines(keepends=True) if b'"syscall.call"' in line]
        self.assertEqual(raw[1], ALLOC_LINE)
        for word in (b'"number"', b'"code_location"', b'"direct"'):  # 키 꼴로 봄 — "direction" 은 있음
            self.assertNotIn(word, raw[1])

    def test_32_system(self):
        _, calls = self.syscall_calls(guest_run(syscall_ev("NtQueryInformationProcess"),
                                                ev("entry", IDS, addr="0x140001000"),
                                                syscall_ev("NtSetEvent"),
                                                ev("phase", IDS, fn="X", status="0x0")))
        for seq, phase in ((4, "init"), (6, "runtime")):
            self.assertNotIn("parent_seq", calls[seq])
            self.assertNotIn("parent_api", calls[seq])
            self.assertEqual(calls[seq]["context"]["entered_from"], {"kind": "system"})
            self.assertEqual(calls[seq]["context"]["phase"], phase)
            self.assertEqual(calls[seq]["payload"]["return"], {"raw": "0x0"})

    def test_33_outcome(self):
        _, calls = self.syscall_calls(guest_run(*(syscall_ev("NtClose", by=by)
                                                  for by in ("default", "service", "team", "other")),
                                                ev("phase", IDS, fn="X", status="0x0")))
        returns = [calls[seq]["payload"]["return"] for seq in (4, 5, 6, 7)]
        self.assertEqual(returns, [{"raw": "0x0", "outcome": "default"}] + [{"raw": "0x0"}] * 3)
        self.assertEqual(list(returns[0]), ["raw", "outcome"])

    def test_34_no_return(self):
        # r01 42c89fbff910 seq 233-237
        head = [call("kernel32.dll!ExitProcess", "exe", "sys", "0x401a6b"),
                syscall_ev("NtTerminateProcess", args=["0x0", "0x0", "0x0", "0x7fc01000"])]
        last = syscall_ev("NtTerminateProcess", args=["0xffffffffffffffff", "0x0", "0x7fbffe00", "0x7fbff918"])
        _, calls = self.syscall_calls(guest_run(*head, last))
        status = arg("ExitStatus", "0x0", "in")
        self.assertEqual(calls[5]["payload"], {"symbol": "NtTerminateProcess", "return": {"raw": "0x0"},
                                               "arguments": [handle_arg("ProcessHandle", "0x0"), status]})
        self.assertEqual(calls[6]["payload"], {"symbol": "NtTerminateProcess", "arguments": [
            handle_arg("ProcessHandle", "0xffffffffffffffff"), status]})  # return 없어도 인자는 그대로 (E2 · CO)
        self.assertEqual(list(calls[6]["payload"]), ["symbol", "arguments"])
        self.assertEqual([origin(calls[seq]) for seq in (5, 6)], [(4, "ExitProcess", "sample")] * 2)
        with self.subTest(name="unknown line between"):
            _, calls = self.syscall_calls(guest_run(*head, last, ev("thread_exit", IDS)))
            self.assertEqual(calls[6]["payload"]["return"], {"raw": "0x0"})
        with self.subTest(name="missing syscall between"):
            bad = dict(last)
            del bad["by"]
            _, calls = self.syscall_calls(guest_run(*head, bad))
            self.assertEqual(calls[5]["payload"]["return"], {"raw": "0x0"})
            self.assertNotIn(6, calls)

    def test_35_tail_call_parent(self):
        # r01 005f162fecef seq 317-325
        _, calls = self.syscall_calls(guest_run(
            call("ucrtbase.dll!_initterm", "exe", "sys", "0x14002b7f1"),                               # 4
            call("x.exe+0x2b754", "sys", "exe", "0x7fffffa307d6"),                                      # 5
            call("x.exe+0x2c2ac", "exe", "exe", "0x14002b75d"),                                         # 6
            call("kernel32.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=6),     # 7
            call("kernelbase.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=6),   # 8
            syscall_ev("NtQueryVirtualMemory"), syscall_ev("NtQueryVirtualMemory", by="default"),
            syscall_ev("NtQueryVirtualMemory", by="default"),
            ret(6, "0x0")))
        self.assertEqual([origin(calls[seq]) for seq in (9, 10, 11)],
                         [(7, "SetUnhandledExceptionFilter", "sample")] * 3)
        self.assertEqual(calls[11]["payload"]["return"], {"raw": "0x0", "outcome": "default"})

    def test_36_callback(self):
        # r01 472e465c5dea seq 230-236 (C 나옴 뒤·B 나옴 뒤 syscall 은 더한 것)
        _, calls = self.syscall_calls(guest_run(
            call("MSVCRT.dll!_initterm", "exe", "sys", "0x140001225"),         # 4 A
            call("x.exe+0x10f0", "sys", "exe", "0x7fffffa9e6b2"),              # 5 B 콜백 머리
            call("MSVCRT.dll!__wgetmainargs", "exe", "sys", "0x14000112e"),    # 6 C
            syscall_ev("NtAllocateVirtualMemory", by="service"),               # 7
            ret(6, "0x0"),
            syscall_ev("NtClose"),                                              # 9
            ret(5, "0x0"),
            syscall_ev("NtClose"),                                              # 11
            ret(4, "0x0")))
        self.assertEqual(origin(calls[7]), (6, "__wgetmainargs", "sample"))
        self.assertEqual(origin(calls[9]), (None, None, "sample"))
        self.assertEqual(origin(calls[11]), (4, "_initterm", "sample"))

    def test_37_on_sample_code(self):
        # r01 8ad7f56f8701 seq 223-226
        _, calls = self.syscall_calls(guest_run(ev("entry", IDS, addr="0x140001000"),
                                                call("x.exe+0x25f0", "exe", "exe", "0x14000324f"),
                                                call("x.exe+0x2aa0", "exe", "exe", "0x140002637"),
                                                syscall_ev("NtAllocateVirtualMemory", by="service",
                                                           args=["0xffffffffffffffff", "0x7fbffe60", "0x0",
                                                                 "0x7fbffe68", "0x3000", "0x4"]),
                                                ret(6, "0x0"), ret(5, "0x0")))
        arguments = [handle_arg("ProcessHandle", "0xffffffffffffffff"), arg("BaseAddress", "0x7fbffe60", "out"),
                     arg("ZeroBits", "0x0", "in"), arg("RegionSize", "0x7fbffe68", "out"),
                     arg("AllocationType", "0x3000", "in"), arg("Protect", "0x4", "in")]
        expected = {"seq": 7, "event": "syscall.call",
                    "context": {"process_id": "p1", "thread_id": "t1", "phase": "runtime",
                                "entered_from": {"kind": "sample"}},
                    "payload": {"symbol": "NtAllocateVirtualMemory", "arguments": arguments,
                                "return": {"raw": "0x0"}}}
        self.assertEqual(calls[7], expected)
        self.assertEqual(list(calls[7]), ["seq", "event", "context", "payload"])

    def test_38_threads(self):
        # r01 676ec23b1b5d seq 313-327 (t1 = IDS, t2 = T2)
        _, calls = self.syscall_calls(guest_run(
            call("kernel32.dll!WaitForSingleObject", "exe", "sys", "0x140002f3a"),                    # 4 t1
            call("kernelbase.dll!WaitForSingleObject", "exe", "sys", "0x140002f3a", chain=4),
            call("kernelbase.dll!WaitForSingleObjectEx", "exe", "sys", "0x140002f3a", chain=4),
            ev("phase", T2, fn="PspInitializeThunkContext", status="0x00000000"),
            syscall_ev("NtSetInformationThread", by="default", ids=T2),                               # 8
            call("x.exe+0x1730", "sys", "exe", "0x1800e83fb", ids=T2), ret(9, "0x1", ids=T2),
            syscall_ev("NtSetEvent", ids=T2),                                                          # 11
            call("kernel32.dll!LoadLibraryA", "anon", "sys", "0x25996f5010a", ids=T2),                 # 12
            call("kernelbase.dll!LoadLibraryA", "anon", "sys", "0x25996f5010a", chain=12, ids=T2),
            syscall_ev("NtOpenThreadToken", status="0xc000007c", ids=T2),                              # 14
            syscall_ev("NtClose"),                                                                     # 15 t1
            ev("phase", IDS, fn="X", status="0x0")))
        self.assertEqual((origin(calls[8]), calls[8]["context"]["thread_id"]), ((None, None, "system"), "t2"))
        self.assertEqual(calls[8]["payload"]["return"], {"raw": "0x0", "outcome": "default"})
        self.assertEqual(origin(calls[11]), (None, None, "system"))
        self.assertEqual((origin(calls[14]), calls[14]["context"]["thread_id"]), ((12, "LoadLibraryA", "sample"), "t2"))
        self.assertEqual(calls[14]["payload"]["return"], {"raw": "0xc000007c"})
        self.assertEqual((origin(calls[15]), calls[15]["context"]["thread_id"]),
                         ((4, "WaitForSingleObject", "sample"), "t1"))

    def test_39_dropped_calls(self):
        counts, lines = self.convert(guest_run(
            call("x.exe+0x100", "sys", "exe", "0x1800e83fb"),         # 4 M
            call("x.exe+0x200", "exe", "exe", "0x140000110"),         # 5 F
            call("kernel32.dll!Sleep", "exe", "sys", "0x140000210"),  # 6 A
            syscall_ev("NtDelayExecution"),                            # 7
            ret(5, "0x0"),                                             # F 나옴 → A 버려짐
            syscall_ev("NtClose"),                                     # 9
            ret(6, "0x0"),                                             # 무시
            ret(4, "0x0")))
        calls = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}
        self.assertEqual(origin(calls[7]), (6, "Sleep", "sample"))
        self.assertEqual(origin(calls[9]), (None, None, "sample"))
        [sleep] = self.events_of(lines, "api.call")
        self.assertEqual(sleep["payload"], {"callee": {"symbol": "Sleep"}, "arguments": SLEEP_ARGS})
        self.assertEqual(counts["unconverted"], 6)  # 4 · 5 · 나옴 셋 · process_exit

    def test_40_system_inner_head(self):
        _, calls = self.syscall_calls(guest_run(
            call("kernel32.dll!CreateFileW", "exe", "sys", "0x140001000"),         # 4 A
            call("kernelbase.dll!CreateFileW", "sys", "sys", "0x7ffff0001000"),    # 5 S
            syscall_ev("NtCreateFile"),                                             # 6
            ret(5, "0x0"), ret(4, "0x0"),
            call("x.exe+0x10", "sys", "exe", "0x1800e83fb"),                       # 9 B
            call("ntdll.dll!RtlAllocateHeap", "sys", "sys", "0x7ffff0002000"),     # 10 S2
            syscall_ev("NtAllocateVirtualMemory"),                                  # 11
            ret(10, "0x0"), ret(9, "0x0")))
        self.assertEqual(origin(calls[6]), (4, "CreateFileW", "sample"))
        self.assertEqual(origin(calls[11]), (None, None, "sample"))

    def test_41_tls(self):
        # r01 fb8da39bfc12 seq 210-215
        _, calls = self.syscall_calls(guest_run(
            call("x.exe+0x10f5f0", "sys", "exe", "0x1800e83fb"),
            call("ntdll.dll!RtlAddVectoredExceptionHandler", "exe", "sys", "0x14010f732"),
            syscall_ev("NtProtectVirtualMemory", by="service"), syscall_ev("NtProtectVirtualMemory", by="service"),
            ret(5, "0x25996d682d0"), ret(4, "0x1")))
        for seq in (6, 7):
            self.assertEqual(origin(calls[seq]), (5, "RtlAddVectoredExceptionHandler", "sample"))
            self.assertEqual(calls[seq]["context"]["phase"], "init")

    def test_42_ordinal_parent(self):
        # r01 0861ca92e1f7 seq 754-759
        _, calls = self.syscall_calls(guest_run(
            call("wusys.dll!#42021", "exe", "sys", "0x14001383e"),
            syscall_ev("NtCreateMutant", by="default"), syscall_ev("NtCreateMutant", by="default"),
            syscall_ev("NtTraceControl"), syscall_ev("NtTraceControl"),
            ret(4, "0x0")))
        self.assertEqual(origin(calls[5]), (4, "wusys.dll!#42021", "sample"))
        self.assertEqual(calls[5]["payload"]["return"], {"raw": "0x0", "outcome": "default"})

    def missing_syscalls(self):
        """칸 모자란 syscall 줄들 — 이름 → 줄."""
        good = syscall_ev("NtClose")
        no_name, no_status, no_by = dict(good), dict(good), dict(good)
        del no_name["name"], no_status["status"], no_by["by"]
        no_ids = {key: value for key, value in good.items() if key not in IDS}
        return {"no name": no_name, "empty name": dict(good, name=""), "no status": no_status,
                "status 0x": dict(good, status="0x"), "status number": dict(good, status=0),
                "no by": no_by, "by number": dict(good, by=5), "no pid tid": no_ids}

    def test_43_missing(self):
        for name, bad in self.missing_syscalls().items():
            with self.subTest(name=name):
                counts, calls = self.syscall_calls(guest_run(bad))
                self.assertEqual((counts["missing"], list(calls)), (1, [3]))
                self.assertEqual(calls[3]["payload"]["return"], {"raw": "0x0"})

    def test_73_syscall_rip(self):
        # r02 000fd8f61677 seq 425 · 8ad7f56f8701 seq 225 · 8ac5a2344e0d seq 735 의 rip
        win32u = ev("image_map", IDS, fn="MmMapViewOfSectionEx", name="WIN32U.dll",
                    base="0x7ffff0000000", size="0x1000")                                              # 8
        done = ev("phase", IDS, fn="X", status="0x0")  # 마지막 syscall 에도 return
        _, calls = self.syscall_calls(guest_run(
            *(syscall_ev("NtClose", rip=rip) for rip in ("0x180161302", "0x140002ae1", "0x25996f59b64",
                                                         "0x00000001801613E2")),                       # 4 ~ 7
            win32u,
            *(syscall_ev("NtClose", rip=rip) for rip in ("0x7ffff0000a14", "0x180266fff", "0x180267000")),  # 9 ~ 11
            done))
        expected = {4: ("0x180161302", False, "system"), 5: ("0x140002ae1", True, "sample"),
                    6: ("0x25996f59b64", True, "sample"), 7: ("0x1801613e2", False, "system"),
                    9: ("0x7ffff0000a14", False, "system"), 10: ("0x180266fff", False, "system"),
                    11: ("0x180267000", True, "sample")}
        self.assertEqual({seq: rip_cells(calls[seq]) for seq in expected}, expected)
        self.assertEqual([calls[seq].get("parent_seq") for seq in expected], [None] * 7)
        self.assert_rip_bytes()

    def assert_rip_bytes(self):
        """시험 73 의 바이트 한 줄 — code_location 은 thread_id 뒤, direct 는 symbol 뒤 (계획 DM)."""
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines(keepends=True) if b'"syscall.call"' in line]
        self.assertEqual(raw[1],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"code_location":{"va":"0x180161302"},"phase":"init","entered_from":{"kind":"system"}},'
                         b'"payload":{"symbol":"NtClose","direct":false,"arguments":[{"name":"Handle","raw":"0x0",'
                         b'"decoded":{"type":"handle"},"direction":"in"}],"return":{"raw":"0x0"}}}\n')

    def test_74_syscall_rip_skipped(self):
        p2_ntdll = ev("image_map", P2, fn="MmMapViewOfSectionEx", name="ntdll.dll",
                      base="0x7ff000000000", size="0x267000")                                          # 7
        done = ev("phase", IDS, fn="X", status="0x0")
        counts, calls = self.syscall_calls(guest_run(
            syscall_ev("NtClose"), syscall_ev("NtClose", rip="zz"), syscall_ev("NtClose", rip=4096),  # 4 ~ 6
            p2_ntdll, syscall_ev("NtClose", rip="0x7ff000000100"), done))                          # 7 · 8 (p1)
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines() if b'"syscall.call"' in line]
        self.assertEqual({line.split(b",", 1)[1] for line in raw[1:4]}, {raw[1].split(b",", 1)[1]})  # seq 만 다름
        self.assertEqual([rip_cells(calls[seq]) for seq in (4, 5, 6)], [(None, None, "system")] * 3)
        self.assertNotIn(b'"code_location"', b"".join(raw[1:4]))
        self.assertEqual(counts["missing"], 0)
        self.assertEqual(rip_cells(calls[8]), ("0x7ff000000100", True, "sample"))  # 같은 프로세스만 (계획 DJ)
        self.rip_order_cases()

    def rip_order_cases(self):
        """시험 74 의 앞선 영역만 · 돌아오지 않음 subTest (계획 DJ·DL)."""
        inside = syscall_ev("NtClose", rip="0x180161302")  # ntdll 안 자리
        with self.subTest(name="before ntdll map"):
            done = ev("phase", IDS, fn="X", status="0x0")
            _, lines = self.convert(numbered([START, EXE_MAP, inside, NTDLL_MAP, inside, done]))  # 2 · 4
            calls = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}
            self.assertEqual([rip_cells(calls[seq])[1] for seq in (2, 4)], [True, False])
        with self.subTest(name="no return"):
            _, calls = self.syscall_calls(guest_run(inside))
            self.assertEqual(rip_cells(calls[4]), ("0x180161302", False, "system"))
            self.assertEqual(list(calls[4]["payload"]), ["symbol", "direct", "arguments"])


class DefaultUpTest(ExportCase):
    """44 ~ 50 — api.call return.outcome default (B1)."""

    def api_by_seq(self, data):
        """data 를 바꿈 → (셈, seq → api.call 줄)."""
        counts, lines = self.convert(data)
        return counts, {line["seq"]: line for line in self.events_of(lines, "api.call")}

    def test_44_one_line_bytes(self):
        # r01 f5c7faca5b55 seq 327-333
        _, lines = self.convert(guest_run(
            ev("entry", IDS, addr="0x401000"),                                      # 4
            call("kernel32.dll!CreateFileA", "exe", "sys", "0x401753"),             # 5
            call("kernelbase.dll!CreateFileA", "exe", "sys", "0x401753", chain=5),  # 6
            syscall_ev("NtCreateFile", by="default"),                               # 7
            ret(5, "0xffffffffffffffff")))                                          # 8
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines(keepends=True) if b'"api.call"' in line]
        self.assertEqual(raw, [b'{"seq":5,"event":"api.call","context":{"process_id":"p1","thread_id":"t1",'
                               b'"code_location":{"va":"0x401753"},"phase":"runtime",'
                               b'"entered_from":{"kind":"sample"}},'
                               b'"payload":{"callee":{"symbol":"CreateFileA"},'
                               b'"arguments":[{"name":"lpFileName","raw":"0x0","direction":"in"},'
                               b'{"name":"dwDesiredAccess","raw":"0x0","direction":"in"},'
                               b'{"name":"dwShareMode","raw":"0x0","direction":"in"},'
                               b'{"name":"lpSecurityAttributes","raw":"0x0","direction":"in"},'
                               b'{"name":"dwCreationDisposition","raw":"0x0","direction":"in"},'
                               b'{"name":"dwFlagsAndAttributes","raw":"0x0","direction":"in"},'
                               b'{"name":"hTemplateFile","raw":"0x0","decoded":{"type":"handle"},"direction":"in"}],'
                               b'"return":{"raw":"0xffffffffffffffff","outcome":"default"}}}\n'])
        [syscall] = [line for line in self.events_of(lines, "syscall.call") if line["seq"] == 7]
        self.assertEqual(origin(syscall), (5, "CreateFileA", "sample"))
        self.assertEqual(syscall["payload"]["return"], {"raw": "0x0", "outcome": "default"})

    def test_45_mixed(self):
        # r01 64db468d9c3d seq 377-382
        names = ("NtQuerySystemInformation", "NtQuerySystemInformation", "NtQueryInformationProcess")
        for order in (("service", "team", "default"), ("default", "service", "team")):
            with self.subTest(order=order):
                _, calls = self.api_by_seq(guest_run(
                    call("kernel32.dll!GetSystemInfo", "exe", "sys", "0x140001210"),             # 4
                    call("kernelbase.dll!GetSystemInfo", "exe", "sys", "0x140001210", chain=4),  # 5
                    *(syscall_ev(name, by=by) for name, by in zip(names, order)),                # 6 · 7 · 8
                    ret(4, "0x0")))                                                              # 9
                self.assertEqual(calls[4]["payload"], {"callee": {"symbol": "GetSystemInfo"},
                                                       "return": {"raw": "0x0", "outcome": "default"}})
                self.assertEqual(list(calls[4]["payload"]["return"]), ["raw", "outcome"])

    def test_46_no_mark(self):
        _, calls = self.api_by_seq(guest_run(
            syscall_ev("NtQueryInformationProcess", by="default"),          # 4 부모 없음 (system)
            call("kernel32.dll!Sleep", "exe", "sys", "0x140001000"),        # 5
            syscall_ev("NtDelayExecution", by="service"),                   # 6
            syscall_ev("NtDelayExecution", by="team"),                      # 7
            syscall_ev("NtDelayExecution", by="other"),                     # 8
            ret(5, "0x0"),                                                  # 9
            call("kernel32.dll!GetTickCount", "exe", "sys", "0x140001100"),  # 10 속 syscall 없음
            ret(10, "0x5"),                                                 # 11
            syscall_ev("NtClose", by="default")))                           # 12 부모 없음 (system)
        self.assertEqual({seq: line["payload"] for seq, line in calls.items()},
                         {5: {"callee": {"symbol": "Sleep"}, "arguments": SLEEP_ARGS, "return": {"raw": "0x0"}},
                          10: {"callee": {"symbol": "GetTickCount"}, "return": {"raw": "0x5"}}})

    def test_47_direct_parent(self):
        # r01 005f162fecef seq 317-329 (시험 35 + 뒤)
        _, lines = self.convert(guest_run(
            call("ucrtbase.dll!_initterm", "exe", "sys", "0x14002b7f1"),                              # 4 A
            call("x.exe+0x2b754", "sys", "exe", "0x7fffffa307d6"),                                     # 5 B 콜백 머리
            call("x.exe+0x2c2ac", "exe", "exe", "0x14002b75d"),                                        # 6 F
            call("kernel32.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=6),    # 7
            call("kernelbase.dll!SetUnhandledExceptionFilter", "exe", "sys", "0x14002b75d", chain=6),  # 8
            syscall_ev("NtQueryVirtualMemory"),                                                         # 9
            syscall_ev("NtQueryVirtualMemory", by="default"),                                           # 10
            syscall_ev("NtQueryVirtualMemory", by="default"),                                           # 11
            ret(6, "0x0"),                                                                              # 12 F 나옴
            syscall_ev("NtClose", by="default"),                                                        # 13 샘플 코드 위
            ret(5, "0x0"),                                                                              # 14 B 나옴
            ret(4, "0x0")))                                                                             # 15 A 나옴
        calls = {line["seq"]: line["payload"] for line in self.events_of(lines, "api.call")}
        self.assertEqual(calls, {4: {"callee": {"symbol": "_initterm"}, "return": {"raw": "0x0"}},
                                 7: {"callee": {"symbol": "SetUnhandledExceptionFilter"},
                                     "return": {"raw": "0x0", "outcome": "default"}}})
        [inner] = [line for line in self.events_of(lines, "syscall.call") if line["seq"] == 13]
        self.assertEqual(origin(inner), (None, None, "sample"))
        self.assertEqual(inner["payload"]["return"], {"raw": "0x0", "outcome": "default"})

    def test_48_threads(self):
        # r01 676ec23b1b5d seq 313-327 (t1 = IDS, t2 = T2)
        _, calls = self.api_by_seq(guest_run(
            call("kernel32.dll!WaitForSingleObject", "exe", "sys", "0x140002f3a"),     # 4 t1 A
            call("kernel32.dll!LoadLibraryA", "anon", "sys", "0x25996f5010a", ids=T2),  # 5 t2 B
            syscall_ev("NtOpenFile", by="default", ids=T2),                              # 6 t2 → 부모 B
            ret(5, "0x7ffff0000000", ids=T2),                                            # 7 B 나옴
            ret(4, "0x0")))                                                              # 8 A 나옴
        self.assertEqual((calls[5]["context"]["thread_id"], calls[5]["payload"]["return"]),
                         ("t2", {"raw": "0x7ffff0000000", "outcome": "default"}))
        self.assertEqual((calls[4]["context"]["thread_id"], calls[4]["payload"]["return"]),
                         ("t1", {"raw": "0x0"}))

    def test_49_no_return(self):
        with self.subTest(name="stop"):  # r01 2a74a5be5cc7 seq 369-385
            _, calls = self.api_by_seq(numbered([
                START, EXE_MAP, NTDLL_MAP,                                                       # 0 · 1 · 2
                call("combase.dll!CoInitializeEx", "exe", "sys", "0x140002d55"),                 # 3
                syscall_ev("NtQueryAttributesFile"),                                             # 4
                syscall_ev("NtCreateSection", by="default"),                                     # 5 → 표시 {3}
                ev("stop", IDS, reason="UC_ERR_READ_UNMAPPED", rip="0x18000fa7d", rsp="0x7fbfc310"),  # 6
                ev("run_end", IDS, exit=0)]))                                                    # 7
            self.assertEqual(calls[3]["payload"], {"callee": {"symbol": "CoInitializeEx"}})
        with self.subTest(name="dropped"):  # 시험 39 꼴 + 맨 아래 바깥 API O
            _, calls = self.api_by_seq(guest_run(
                call("ucrtbase.dll!_initterm", "exe", "sys", "0x140001225"),  # 4 O
                call("x.exe+0x100", "sys", "exe", "0x7fffffa9e6b2"),           # 5 M 콜백 머리
                call("x.exe+0x200", "exe", "exe", "0x140000110"),              # 6 F
                call("kernel32.dll!Sleep", "exe", "sys", "0x140000210"),       # 7 A
                syscall_ev("NtDelayExecution", by="default"),                  # 8 부모 A → 표시 {7}
                ret(6, "0x0"),                                                 # 9 F 나옴 → A 버려짐
                ret(5, "0x0"),                                                 # 10 M 나옴
                ret(4, "0x0")))                                                # 11 O 나옴
            self.assertEqual(calls[7]["payload"], {"callee": {"symbol": "Sleep"}, "arguments": SLEEP_ARGS})
            self.assertEqual(calls[4]["payload"], {"callee": {"symbol": "_initterm"}, "return": {"raw": "0x0"}})

    def test_50_missing(self):
        good = syscall_ev("NtClose", by="default")
        no_status = dict(good)
        del no_status["status"]
        no_ids = {key: value for key, value in good.items() if key not in IDS}
        for name, bad in {"no status": no_status, "status 0x": dict(good, status="0x"),
                          "no pid tid": no_ids}.items():
            with self.subTest(name=name):
                counts, calls = self.api_by_seq(guest_run(
                    call("kernel32.dll!Sleep", "exe", "sys", "0x140001000"),  # 4
                    bad,                                                       # 5
                    ret(4, "0x0")))                                            # 6
                self.assertEqual(counts["missing"], 1)
                self.assertEqual(calls[4]["payload"], {"callee": {"symbol": "Sleep"}, "arguments": SLEEP_ARGS,
                                                       "return": {"raw": "0x0"}})


class ApiArgsTest(ExportCase):
    """88 ~ 92 — api.call arguments (M01 · API 인자표)."""

    def api_calls(self, *events, extra=()):
        """원본 사건 → 셈·API seq 사전 (M01 규칙 1)."""
        counts, lines = self.convert(guest_run(*events), *extra)
        return counts, {line["seq"]: line for line in self.events_of(lines, "api.call")}

    def d3_rows(self):
        """D3 CSV 의 API 행을 파일 차례로 읽음 (M01 시험 88)."""
        path = os.path.join(os.path.dirname(event_export.DEFAULT_API_ARGS), "emu_d3_names.csv")
        with open(path, encoding="utf-8-sig", newline="") as file:
            return [row for row in csv.reader(file) if row and row[0] == "api (파생)"]

    def d3_names(self, rows):
        """D3 API 이름 차례 + GetProcAddress — 표 앞 111 함수 (M01 시험 88 · MD3)."""
        return [name.strip() for row in rows for name in row[1].split("/")] + ["GetProcAddress"]

    def test_88_api_table_file(self):
        """커밋한 표 앞 111 함수 = D3 차례, 폭·D3·근거 문서를 대조 (M01 시험 88 · 표 하나 = MD3)."""
        table, _ = event_export.load_api_args_table(event_export.DEFAULT_API_ARGS)
        rows = self.d3_rows()
        names = self.d3_names(rows)
        self.assertEqual(len(names), 111)
        self.assertEqual(list(table)[:len(names)], names)  # D3 밖 함수 (PR31-HL …) 는 그 뒤
        self.assert_api_masks({name: table[name] for name in names})
        self.assert_d3_arguments(rows, table)
        path = os.path.join(os.path.dirname(event_export.DEFAULT_API_ARGS), "..", "docs", "ms-api-arguments.md")
        with open(path, encoding="utf-8") as file:
            section = file.read().split("## M01 — 파생 API 원형", 1)[1].split("\n## ", 1)[0]
        for name in names:
            self.assertIn(f"`{name}`", section)

    def assert_api_masks(self, table):
        """동일 형은 동일 mask, Windows x64 폭과 일치 (M01 표 bits 규칙)."""
        widths = {32: "DWORD BOOL UINT int LONG ULONG REGSAM ALG_ID GROUP".split(),
                  16: ["WORD", "INTERNET_PORT"], 8: ["BYTE", "BOOLEAN"]}
        masks = {}
        for spec in table.values():
            for _, _, mask, kind in spec:
                bits = next((bits for bits, kinds in widths.items() if kind in kinds), 64)
                self.assertEqual(mask, (1 << bits) - 1)
                self.assertEqual(masks.setdefault(kind, mask), mask)

    def assert_d3_arguments(self, rows, table):
        """D3 메모와 공개 원형의 알려진 이름 차이만 허용 (M01 시험 88)."""
        expected = {"socket / WSASocketA / WSASocketW": {"name"}, "connect / WSAConnect": {"protocol", "type"},
                    "listen": {"name", "protocol"}, "send / sendto": {"name", "type"},
                    "WSARecv / WSARecvFrom": {"lpTo"}, "getaddrinfo / GetAddrInfoW": {"wType"},
                    "GetAddrInfoExA / GetAddrInfoExW": {"wType"}, "gethostbyname": {"wType"}}
        remaining = {}
        for row in rows:
            if row[1] == "bind":
                continue
            names = {cell[0] for fn in row[1].split("/") for cell in table[fn.strip()]}
            words = set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", row[4]))
            if words - names:
                remaining[row[1]] = words - names
        self.assertEqual(remaining, expected)

    def protect_events(self):
        """r07 2547138e7138 seq 312-315 를 seq 4-8 로 줄임 (M01 시험 89)."""
        args = ["0x25997f91000", "0x18930", "0x40", "0x7fbffbf8", "0x0", "0x25900000000", "0x0", "0x1"]
        return [ev("entry", IDS, addr="0x140001000"),
                acall("kernel32.dll!VirtualProtect", "0x140001ac8", args),
                acall("kernelbase.dll!VirtualProtect", "0x140001ac8", args, chain=5),
                syscall_ev("NtProtectVirtualMemory", by="service",
                           args=["0xffffffffffffffff", "0x7fbffb68", "0x7fbffb60", "0x40", "0x7fbffbf8"],
                           out={"BaseAddress": "0x25997f91000", "RegionSize": "0x19000", "OldProtection": "0x4"}),
                ret(5, "0x1")]

    def test_89_api_one_line_bytes(self):
        """대표 API 바이트·전달 줄 제외·폭 자르기 (M01 규칙 1 ~ 6)."""
        # r07 2547138e7138 seq 312-315
        _, calls = self.api_calls(*self.protect_events())
        self.assertEqual(list(calls), [5])
        self.assertEqual(list(calls[5]["payload"]), ["callee", "arguments", "return"])
        with open(self.path("out.jsonl"), "rb") as file:
            raw = [line for line in file.read().splitlines(keepends=True) if b'"api.call"' in line]
        self.assertEqual(raw, [
            b'{"seq":5,"event":"api.call","context":{"process_id":"p1","thread_id":"t1",'
            b'"code_location":{"va":"0x140001ac8"},"phase":"runtime","entered_from":{"kind":"sample"}},'
            b'"payload":{"callee":{"symbol":"VirtualProtect"},"arguments":['
            b'{"name":"lpAddress","raw":"0x25997f91000","direction":"in"},'
            b'{"name":"dwSize","raw":"0x18930","direction":"in"},'
            b'{"name":"flNewProtect","raw":"0x40","direction":"in"},'
            b'{"name":"lpflOldProtect","raw":"0x7fbffbf8","direction":"out"}],"return":{"raw":"0x1"}}}\n'])
        self.assert_api_widths()

    def assert_api_widths(self):
        """DWORD 32 · INTERNET_PORT 16 비트 자르기 (M01 규칙 3)."""
        wide = ["0x25997f91000", "0x18930", "0x7fff00000040", "0x7fbffbf8"] + ["0x0"] * 4
        internet = ["0xcc000004", "0x7fbff000", "0x7fff00000050", "0x0", "0x0", "0x7fff00000003", "0x0", "0x0"]
        _, calls = self.api_calls(acall("kernel32.dll!VirtualProtect", "0x140001ac8", wide), ret(4, "0x1"),
                                  acall("wininet.dll!InternetConnectA", "0x140001b00", internet), ret(6, "0xcc000008"))
        self.assertEqual(calls[4]["payload"]["arguments"], [
            arg("lpAddress", "0x25997f91000", "in"), arg("dwSize", "0x18930", "in"),
            arg("flNewProtect", "0x40", "in"), arg("lpflOldProtect", "0x7fbffbf8", "out")])
        self.assertEqual(calls[6]["payload"]["arguments"], [
            handle_arg("hInternet", "0xcc000004"), arg("lpszServerName", "0x7fbff000", "in"),
            arg("nServerPort", "0x50", "in"), arg("lpszUserName", "0x0", "in"), arg("lpszPassword", "0x0", "in"),
            arg("dwService", "0x3", "in"), arg("dwFlags", "0x0", "in"), arg("dwContext", "0x0", "in")])

    def handle_events(self):
        """CreateFileW 입구 → NtCreateFile 장부 → WriteFile → NtClose (M01 시험 90)."""
        create = ["0x7fbff6b8", "0x80100080", "0x7fbff6c0", "0x7fbff660", "0x0", "0x80", "0x1", "0x2",
                  "0x20060", "0x0", "0x0"]
        tail = ["0x140006000", "0x10", "0x7fbff700", "0x0", "0x0", "0x0", "0x0"]
        return [ev("entry", IDS, addr="0x140001000"),
                acall("kernel32.dll!CreateFileW", "0x140002147",
                      ["0x140005000", "0x40000000", "0x1", "0x0", "0x2", "0x80", "0x1c8", "0x0"]),
                syscall_ev("NtCreateFile", args=create, obj_root="0x0", obj_name="\\??\\C:\\a.txt", obj_attr="0x40",
                           out={"FileHandle": "0x1c8"}), ret(5, "0x1c8"),
                acall("kernel32.dll!WriteFile", "0x140002200", ["0x1c8"] + tail), ret(8, "0x1"),
                acall("kernel32.dll!WriteFile", "0x140002210", ["0x2a0"] + tail), ret(10, "0x0"),
                acall("kernel32.dll!GetProcAddress", "0x140002220", ["0x7ffffff20000", "0x140007000"] + ["0x0"] * 6),
                ret(12, "0x7ffffff31000"),
                acall("advapi32.dll!RegOpenKeyExW", "0x140002230",
                      ["0x80000002", "0x140008000", "0x0", "0x20019", "0x7fbff720", "0x0", "0x0", "0x0"]),
                ret(14, "0x0"), syscall_ev("NtClose", args=["0x1c8", "0x0", "0x0", "0x0"]),
                acall("kernel32.dll!WriteFile", "0x140002240", ["0x1c8"] + tail), ret(17, "0x0")]

    def test_90_api_in_handles(self):
        """API 입구 시점의 장부·핸들 형만 decoded (M01 규칙 4·5·7)."""
        counts, calls = self.api_calls(*self.handle_events())
        self.assertEqual((counts["read"], counts["wrote"], counts["unconverted"]), (21, 14, 7))
        create = [arg("lpFileName", "0x140005000", "in"), arg("dwDesiredAccess", "0x40000000", "in"),
                  arg("dwShareMode", "0x1", "in"), arg("lpSecurityAttributes", "0x0", "in"),
                  arg("dwCreationDisposition", "0x2", "in"), arg("dwFlagsAndAttributes", "0x80", "in"),
                  handle_arg("hTemplateFile", "0x1c8")]
        tail = [arg("lpBuffer", "0x140006000", "in"), arg("nNumberOfBytesToWrite", "0x10", "in"),
                arg("lpNumberOfBytesWritten", "0x7fbff700", "out"), arg("lpOverlapped", "0x0", "out")]
        expected = {5: create, 8: [object_arg("hFile", "0x1c8", "file", "\\??\\C:\\a.txt")] + tail,
                    10: [handle_arg("hFile", "0x2a0")] + tail,
                    12: [arg("hModule", "0x7ffffff20000", "in"), arg("lpProcName", "0x140007000", "in")],
                    14: [handle_arg("hKey", "0x80000002"), arg("lpSubKey", "0x140008000", "in"),
                         arg("ulOptions", "0x0", "in"), arg("samDesired", "0x20019", "in"),
                         arg("phkResult", "0x7fbff720", "out")], 17: [handle_arg("hFile", "0x1c8")] + tail}
        self.assertEqual({seq: line["payload"]["arguments"] for seq, line in calls.items()}, expected)

    def skip_events(self):
        """앞 8 칸·모자람·쓰는 칸 검사·안 돌아옴 입력 (M01 시험 91)."""
        return [ev("entry", IDS, addr="0x140001000"),
                acall("kernel32.dll!CreateProcessA", "0x140002300",
                      ["0x0", "0x140005000", "0x0", "0x0", "0x0", "0x7fff08000000", "0x0", "0x0"]), ret(5, "0x1"),
                acall("kernel32.dll!GetTickCount", "0x140002310", ["0x3e8"] + ["0x0"] * 7), ret(7, "0x0"),  # 표 밖
                acall("wusys.dll!#42021", "0x140002320", ["0x0"] * 8), ret(9, "0x0"),
                acall("kernel32.dll!VirtualFree", "0x140002330", ["0x25997f90000", "0x0"]), ret(11, "0x1"),
                acall("kernel32.dll!VirtualFree", "0x140002340", ["0x25997f90000", "0x0", "zz"] + ["0x0"] * 5),
                ret(13, "0x1"),
                acall("kernel32.dll!VirtualFree", "0x140002350",
                      ["0x25997f90000", "0x0", "0x8000", "zz", "0x0", "0x0", "0x0", "0x0"]), ret(15, "0x1"),
                acall("kernel32.dll!VirtualFree", "0x140002360", "0x0"), ret(17, "0x1"),
                acall("kernel32.dll!VirtualFree", "0x140002370", []), ret(19, "0x1"),
                acall("kernel32.dll!DeleteFileW", "0x140002380", ["0x140009000"] + ["0x0"] * 7)]

    def test_91_api_many_args_and_skips(self):
        """8 칸 제한·불량 칸·표 밖·서수·미복귀 처리 (M01 규칙 1 ~ 3·6)."""
        _, calls = self.api_calls(*self.skip_events())
        self.assertEqual(calls[5]["payload"]["arguments"], [
            arg("lpApplicationName", "0x0", "in"), arg("lpCommandLine", "0x140005000", "out"),
            arg("lpProcessAttributes", "0x0", "in"), arg("lpThreadAttributes", "0x0", "in"),
            arg("bInheritHandles", "0x0", "in"), arg("dwCreationFlags", "0x8000000", "in"),
            arg("lpEnvironment", "0x0", "in"), arg("lpCurrentDirectory", "0x0", "in")])
        self.assertEqual(calls[7]["payload"], {"callee": {"symbol": "GetTickCount"}, "return": {"raw": "0x0"}})
        for seq in (9, 13, 17, 19):
            self.assertNotIn("arguments", calls[seq]["payload"])
        short = [arg("lpAddress", "0x25997f90000", "in"), arg("dwSize", "0x0", "in")]
        self.assertEqual(calls[11]["payload"]["arguments"], short)
        self.assertEqual(calls[15]["payload"]["arguments"], short + [arg("dwFreeType", "0x8000", "in")])
        self.assertEqual(calls[21]["payload"]["arguments"], [arg("lpFileName", "0x140009000", "in")])
        self.assertEqual(list(calls[21]["payload"]), ["callee", "arguments"])

    def test_92_api_table_errors(self):
        """잘못된 표는 출력 전 종료, API 표의 16 비트는 허용 (M01 · MD1)."""
        head = "\t".join(event_export.API_ARGS_HEAD)
        bad = [TABLE_HEAD + "\nFoo\t1\tA\tDWORD\tin\t32\n", head + "\nFoo\t2\tA\tDWORD\tin\t32\n",
               head + "\nFoo\t1\tA\tDWORD\tin\t24\n", head + "\nFoo\t1\tA\tDWORD\tboth\t32\n", head + "\n"]
        source = self.write_in(guest_run())
        paths = [self.write_in(text.encode("ascii"), f"bad{i}.tsv") for i, text in enumerate(bad)]
        for path in paths + [self.path("missing.tsv")]:
            self.assert_bad_api_table(source, path)
        small = self.write_in((head + "\nSleep\t1\tdwMilliseconds\tDWORD\tin\t32\n"
                               "Sleep\t2\tP\tINTERNET_PORT\tin\t16\n").encode("ascii"), "small.tsv")
        _, calls = self.api_calls(
            acall("kernel32.dll!Sleep", "0x140001000", ["0x7fff000003e8", "0x7fff00010050"] + ["0x0"] * 6),
            ret(4, "0x0"), extra=("--api-args-table", small))
        self.assertEqual(calls[4]["payload"]["arguments"],
                         [arg("dwMilliseconds", "0x3e8", "in"), arg("P", "0x50", "in")])

    def test_94_api_text_decoded(self):
        """좁은 글·넓은 글·빈 글과 출력 바이트 (M02 번역기 규칙 1·2)."""
        # test.exe --api=all seq 11809
        proc = acall("kernel32.dll!GetProcAddress", "0x140001000",
                     ["0x7fffffb10000", "0x140073090"] + ["0x0"] * 6)
        proc["texts"] = {"lpProcName": "FlsGetValue2"}
        file = acall("kernel32.dll!CreateFileW", "0x140001020",
                     ["0x140005000", "0x80000000", "0x1", "0x0", "0x3", "0x80", "0x0", "0x0"])
        file["texts"] = {"lpFileName": "C:\\a\ufffd.txt"}
        delete = acall("kernel32.dll!DeleteFileW", "0x140001040", ["0x140009000"] + ["0x0"] * 7)
        delete["texts"] = {"lpFileName": ""}
        _, calls = self.api_calls(proc, ret(4, "0x0"), file, ret(6, "0x0"), delete, ret(8, "0x0"))
        self.assertEqual(calls[4]["payload"]["arguments"], [
            arg("hModule", "0x7fffffb10000", "in"), text_arg("lpProcName", "0x140073090", "FlsGetValue2")])
        self.assertEqual(calls[6]["payload"]["arguments"], [
            text_arg("lpFileName", "0x140005000", "C:\\a\ufffd.txt"),
            arg("dwDesiredAccess", "0x80000000", "in"), arg("dwShareMode", "0x1", "in"),
            arg("lpSecurityAttributes", "0x0", "in"), arg("dwCreationDisposition", "0x3", "in"),
            arg("dwFlagsAndAttributes", "0x80", "in"), handle_arg("hTemplateFile", "0x0")])
        self.assertEqual(calls[8]["payload"]["arguments"], [text_arg("lpFileName", "0x140009000", "")])
        with open(self.path("out.jsonl"), "rb") as output:
            data = output.read()
        self.assertIn(b'{"name":"lpProcName","raw":"0x140073090","decoded":{"type":"string","value":"FlsGetValue2"},"direction":"in"}', data)
        self.assertIn(b'"value":"C:\\\\a\\ufffd.txt"', data)

    def test_95_api_text_inout_and_handles(self):
        """inout 글도 풀고 in 핸들 decoded를 보존 (M02 번역기 규칙 1·3)."""
        process = acall("kernel32.dll!CreateProcessW", "0x140001000",
                        ["0x0", "0x140005000", "0x0", "0x0", "0x0", "0x8000000", "0x0", "0x140006000"])
        process["texts"] = {"lpCommandLine": "cmd.exe /c x", "lpCurrentDirectory": "C:\\w"}
        key = acall("advapi32.dll!RegOpenKeyExW", "0x140001020",
                    ["0x80000002", "0x140008000", "0x0", "0x20019", "0x7fbff720", "0x0", "0x0", "0x0"])
        key["texts"] = {"hKey": "HKLM", "lpSubKey": "Software\\X"}
        _, calls = self.api_calls(process, ret(4, "0x1"), key, ret(6, "0x0"))
        self.assertEqual(calls[4]["payload"]["arguments"], [
            arg("lpApplicationName", "0x0", "in"), text_arg("lpCommandLine", "0x140005000", "cmd.exe /c x", "out"),
            arg("lpProcessAttributes", "0x0", "in"), arg("lpThreadAttributes", "0x0", "in"),
            arg("bInheritHandles", "0x0", "in"), arg("dwCreationFlags", "0x8000000", "in"),
            arg("lpEnvironment", "0x0", "in"), text_arg("lpCurrentDirectory", "0x140006000", "C:\\w")])
        self.assertEqual(calls[6]["payload"]["arguments"], [
            handle_arg("hKey", "0x80000002"), text_arg("lpSubKey", "0x140008000", "Software\\X"),
            arg("ulOptions", "0x0", "in"), arg("samDesired", "0x20019", "in"), arg("phkResult", "0x7fbff720", "out")])

    def test_96_api_text_bad_shapes(self):
        """잘못된 texts와 표 밖 이름은 무시하고 셈 유지 (M02 번역기 규칙 4·5)."""
        events = []
        for texts in (["FlsGetValue2"], "FlsGetValue2", {"lpProcName": 5}, {"lpprocname": "x", "bogus": "y"}):
            event = acall("kernel32.dll!GetProcAddress", "0x140001000",
                          ["0x7fffffb10000", "0x140073090"] + ["0x0"] * 6)
            event["texts"] = texts
            events.extend((event, ret(4 + len(events), "0x0")))
        tick = acall("kernel32.dll!GetTickCount", "0x140001020", ["0x3e8"] + ["0x0"] * 7)  # 표 밖 (MD6)
        tick["texts"] = {"dwMilliseconds": "x"}
        events.extend((tick, ret(12, "0x0")))
        counts, calls = self.api_calls(*events)
        for seq in (4, 6, 8, 10):
            self.assertEqual(calls[seq]["payload"]["arguments"], [
                arg("hModule", "0x7fffffb10000", "in"), arg("lpProcName", "0x140073090", "in")])
        self.assertEqual(calls[12]["payload"], {"callee": {"symbol": "GetTickCount"}, "return": {"raw": "0x0"}})
        for event in events:
            event.pop("texts", None)
        plain_counts, _ = self.api_calls(*events)
        self.assertEqual(counts, plain_counts)

    def doc_section(self, title):
        """docs/ms-api-arguments.md 의 한 절 → (본문, MS Learn 링크를 단 함수 차례) (PR31-HL · PR31-RA)."""
        path = os.path.join(os.path.dirname(event_export.DEFAULT_API_ARGS), "..", "docs", "ms-api-arguments.md")
        with open(path, encoding="utf-8") as file:
            section = file.read().split(f"## {title}", 1)[1].split("\n## ", 1)[0]
        return section, re.findall(r"`([A-Za-z0-9_]+)` — \[MS Learn\]", section)

    def test_100_handle_tables_files(self):
        """D3 뒤 = PR31-HL · PR31-RA 차례, 폭, 반환 줄 함수는 인자표 안 (PR31-HL · MD3 · PR31-RA · MD4)."""
        table, returns = event_export.load_api_args_table(event_export.DEFAULT_API_ARGS)
        names = set(self.d3_names(self.d3_rows()))
        extra = {name: spec for name, spec in table.items() if name not in names}
        narrow = {"DWORD", "BOOL", "FINDEX_INFO_LEVELS", "FINDEX_SEARCH_OPS", "EVT_LOGIN_CLASS",  # x64 32 비트
                  "int", "INT", "ALG_ID", "TOKEN_INFORMATION_CLASS", "JOBOBJECTINFOCLASS",
                  "FILE_INFO_BY_HANDLE_CLASS", "PROCESS_MITIGATION_POLICY", "WTS_INFO_CLASS", "unsigned long"}
        for spec in extra.values():
            for _, _, mask, kind in spec:
                self.assertEqual(mask, (1 << (32 if kind in narrow else 64)) - 1)
        section, listed = self.doc_section("PR31-HL — 핸들 잇기 API")
        _, rule_listed = self.doc_section("PR31-RA — 룰 인자 API")
        self.assertEqual(listed + rule_listed, list(extra))
        self.assertLessEqual(set(returns), set(table))
        for name in returns:
            self.assertIn(f"`{name}`", section)
        self.assertEqual(set(returns.values()), {"HANDLE", "EVT_HANDLE"})

    def test_101_handle_link_bytes(self):
        """반환 핸들·in 핸들이 같은 값으로 이어짐, 실패 값도 표시, 기본 대답 차례 (PR31-HL)."""
        first = acall("kernel32.dll!FindFirstFileA", "0x140001000", ["0x140005000", "0x7fbff000"] + ["0x0"] * 6)
        failed = acall("kernel32.dll!FindFirstFileA", "0x140001010", ["0x140005000", "0x7fbff000"] + ["0x0"] * 6)
        nxt = acall("kernel32.dll!FindNextFileA", "0x140001020", ["0x25996e60e60", "0x7fbff000"] + ["0x0"] * 6)
        close = acall("kernel32.dll!FindClose", "0x140001030", ["0x25996e60e60"] + ["0x0"] * 7)
        session = acall("wevtapi.dll!EvtOpenSession", "0x140001040", ["0x1", "0x7fbff100", "0x0", "0x0"] + ["0x0"] * 4)
        clear = acall("wevtapi.dll!EvtClearLog", "0x140001050",
                      ["0x25996e70000", "0x140006000", "0x0", "0x0"] + ["0x0"] * 4)
        _, calls = self.api_calls(first, ret(4, "0x25996e60e60"), failed, ret(6, "0xffffffffffffffff"),
                                  nxt, ret(8, "0x1"), close, ret(10, "0x1"),
                                  session, ret(12, "0x25996e70000"), clear, ret(14, "0x1"))
        handle = {"type": "handle"}
        self.assertEqual(calls[4]["payload"]["return"], {"raw": "0x25996e60e60", "decoded": handle})
        self.assertEqual(calls[4]["payload"]["arguments"],
                         [arg("lpFileName", "0x140005000", "in"), arg("lpFindFileData", "0x7fbff000", "out")])
        self.assertEqual(calls[6]["payload"]["return"], {"raw": "0xffffffffffffffff", "decoded": handle})
        self.assertEqual(calls[8]["payload"]["arguments"][0], handle_arg("hFindFile", "0x25996e60e60"))
        self.assertEqual(calls[8]["payload"]["return"], {"raw": "0x1"})  # 핸들 아닌 반환은 그대로
        self.assertEqual(calls[10]["payload"]["arguments"], [handle_arg("hFindFile", "0x25996e60e60")])
        self.assertEqual(calls[12]["payload"]["return"], {"raw": "0x25996e70000", "decoded": handle})
        self.assertEqual(calls[14]["payload"]["arguments"][0], handle_arg("Session", "0x25996e70000"))
        with open(self.path("out.jsonl"), "rb") as file:
            self.assertIn(b'"return":{"raw":"0x25996e60e60","decoded":{"type":"handle"}}}}\n', file.read())
        _, calls = self.api_calls(
            call("kernel32.dll!CreateMutexW", "exe", "sys", "0x140001000"),  # 4
            syscall_ev("NtCreateMutant", by="default"),                        # 5 부모 4 → 기본 대답
            ret(4, "0x0"))                                                     # 6
        self.assertEqual(list(calls[4]["payload"]["return"]), ["raw", "decoded", "outcome"])

    def test_102_handle_tables_errors(self):
        """틀린 반환 줄 (no 0) 은 출력 전 종료 2 (PR31-HL · MD3)."""
        head = "\t".join(event_export.API_ARGS_HEAD) + "\n"
        arg = "Foo\t1\tA\tDWORD\tin\t32\n"
        good = "Foo\t0\treturn\tHANDLE\tout\t64\n"
        source = self.write_in(guest_run())
        cases = [(head + arg + good, "bad return row"),                                  # 인자 줄 뒤
                 (head + good + good + arg, "bad return row"),                           # 두 번
                 (head + "Foo\t0\treturn\tDWORD\tout\t64\n" + arg, "bad return row"),  # 핸들 형 아님
                 (head + "Foo\t0\tret\tHANDLE\tout\t64\n" + arg, "bad return row"),    # 이름
                 (head + "Foo\t0\treturn\tHANDLE\tin\t64\n" + arg, "bad return row"),  # 방향
                 (head + "Foo\t0\treturn\tHANDLE\tout\t32\n" + arg, "bad return row"), # 폭
                 (head + "Foo\t0\treturn\tHANDLE\tout\n" + arg, "api args table line 2"),  # 칸 수
                 (head + good, "has no rows")]                                           # 인자 줄 없음
        for number, (text, words) in enumerate(cases):
            with self.subTest(text=text):
                table = self.write_in(text.encode("ascii"), f"bad{number}.tsv")
                target = self.path(f"never{number}.jsonl")
                code, out, err = run("convert", source, target, "--api-args-table", table)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(words, err)
                self.assertNotIn("Traceback", err)
                self.assertFalse(os.path.lexists(target))

    def test_103_rule_api_arguments(self):
        """PR31-RA — 숫자 인자 · 글 인자 · ShellExecuteEx 구조체 칸 글 (pExecInfo.<칸>, raw 없음) (MD4)."""
        folder = acall("shell32.dll!SHGetFolderPathW", "0x140001000",
                       ["0x0", "0x7", "0x0", "0x0", "0x7fbff000"] + ["0x0"] * 3)
        shell = acall("shell32.dll!ShellExecuteW", "0x140001010",
                      ["0x0", "0x140005000", "0x140005100", "0x0", "0x0", "0x1"] + ["0x0"] * 2)
        shell["texts"] = {"lpOperation": "open", "lpFile": "C:\\Temp\\a.exe"}
        ex = acall("shell32.dll!ShellExecuteExW", "0x140001020", ["0x7fbff100"] + ["0x0"] * 7)
        ex["texts"] = {"lpVerb": "runas", "lpFile": "C:\\Temp\\b.exe", "lpParameters": "/s", "pExecInfo": "x"}
        bare = acall("shell32.dll!ShellExecuteEx", "0x140001030", ["0x7fbff200"] + ["0x0"] * 7)
        _, calls = self.api_calls(folder, ret(4, "0x0"), shell, ret(6, "0x2a"), ex, ret(8, "0x1"), bare, ret(10, "0x1"))
        self.assertEqual(calls[4]["payload"]["arguments"],
                         [arg("hwnd", "0x0", "in"), arg("csidl", "0x7", "in"), handle_arg("hToken", "0x0"),
                          arg("dwFlags", "0x0", "in"), arg("pszPath", "0x7fbff000", "out")])
        self.assertEqual(calls[6]["payload"]["arguments"][1:3],
                         [text_arg("lpOperation", "0x140005000", "open"),
                          text_arg("lpFile", "0x140005100", "C:\\Temp\\a.exe")])
        field = lambda name, value: {"name": f"pExecInfo.{name}", "decoded": {"type": "string", "value": value},
                                     "direction": "in"}
        self.assertEqual(calls[8]["payload"]["arguments"],
                         [{"name": "pExecInfo", "raw": "0x7fbff100", "decoded": {"type": "string", "value": "x"},
                           "direction": "out"},
                          field("lpVerb", "runas"), field("lpFile", "C:\\Temp\\b.exe"), field("lpParameters", "/s")])
        self.assertEqual(calls[10]["payload"]["arguments"], [arg("pExecInfo", "0x7fbff200", "out")])

    def test_104_run_end_stop(self):
        """원본 stop → run.end stopped_reason · stopped_waiters, 마지막 stop · 이상한 꼴은 건너뜀 (ED45)."""
        waiter = {"tid": "0x1008", "rip": "0x7ffafade1402", "num": "0x100a", "name": "NtUserWaitMessage",
                  "args": ["0x0"] * 4, "deadline": False}
        no_ready = ev("stop", IDS, reason="NO_READY_THREAD", rip="0x7ffafb7c1824", rsp="0x7f9ffbb8",
                      waiters=[waiter, {"tid": "0x100c"}, "x"])  # r21 banker 034ecd36a228 seq 1795 꼴 + 이상한 칸
        cases = [([no_ready, ev("run_end", IDS, exit=0)],
                  {"stopped_reason": "NO_READY_THREAD", "stopped_waiters": ["NtUserWaitMessage"]}),
                 ([ev("stop", IDS, reason="NO_READY_THREAD", waiters=[])], {"stopped_reason": "NO_READY_THREAD",
                                                                            "stopped_waiters": []}),
                 ([ev("stop", IDS, reason="UC_ERR_READ_UNMAPPED"), ev("stop", IDS, reason="INSTRUCTION_LIMIT"),
                   ev("run_end", IDS, exit=0)], {"stopped_reason": "INSTRUCTION_LIMIT"}),     # 마지막 stop
                 ([ev("stop", IDS, reason=""), ev("stop", IDS), ev("run_end", IDS, exit=0)], {})]  # reason 없음
        for middle, extra in cases:
            with self.subTest(extra=extra):
                _, lines = self.convert(numbered([START] + middle))
                self.assertEqual(lines[-1]["event"], "run.end")
                self.assertEqual(lines[-1]["payload"], {"reason": "execution_error", "exit_code": None, **extra})

    def assert_bad_api_table(self, source, table):
        """틀린 표는 OUT 생성 전 종료 2, 기존 OUT 도 보존 (M01 표 읽기)."""
        for exists in (False, True):
            target = self.path("existing.jsonl" if exists else "never.jsonl")
            if exists:
                self.write_in(b"keep\n", "existing.jsonl")
            code, out, err = run("convert", source, target, "--api-args-table", table)
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(len(err.splitlines()), 1)
            self.assertTrue(err.startswith("event_export: "))
            self.assertIn("api args table", err)
            self.assertNotIn("Traceback", err)
            if exists:
                with open(target, "rb") as file:
                    self.assertEqual(file.read(), b"keep\n")
            else:
                self.assertFalse(os.path.lexists(target))


class SyscallArgsTest(ExportCase):
    """51 ~ 60 · 66 ~ 72 · 75 ~ 78 — syscall 인자·decoded·post_call (C6) · 핸들 E09 · 글자 E10 · region E11 · H01·H02."""

    def calls(self, *middle, extra=()):
        """가운데 줄 + phase 줄 (마지막 syscall 에도 return 이 남게) 을 바꿈 → (셈, seq → syscall.call 줄)."""
        counts, lines = self.convert(guest_run(*middle, ev("phase", IDS, fn="X", status="0x0")), *extra)
        return counts, {line["seq"]: line for line in self.events_of(lines, "syscall.call")}

    def raw_lines(self, word):
        """out.jsonl 의 바이트 줄 중 word 가 든 것."""
        with open(self.path("out.jsonl"), "rb") as file:
            return [line for line in file.read().splitlines(keepends=True) if word in line]

    def table(self, *rows, head=TABLE_HEAD, name="args.tsv"):
        """작은 인자표를 임시 폴더에 씀 → 경로."""
        path = self.path(name)
        with open(path, "w", encoding="utf-8", newline="") as file:
            file.write("\n".join((head,) + rows) + "\n")
        return path

    def test_51_one_line_bytes(self):
        # r01 62a9c0ca7493 seq 346-349
        self.convert(guest_run(
            ev("entry", IDS, addr="0x140001000"),                                      # 4
            call("kernel32.dll!CreateFileW", "exe", "sys", "0x140002147"),             # 5
            call("kernelbase.dll!CreateFileW", "exe", "sys", "0x140002147", chain=5),  # 6
            syscall_ev("NtCreateFile", by="default",
                       args=["0x7fbff630", "0x80100080", "0x7fbff6b8", "0x7fbff660", "0x0", "0x80", "0x1",
                             "0x7fff00000001", "0x25900020060", "0x0", "0x0"]),        # 7
            ret(5, "0xffffffffffffffff")))                                             # 8
        raw = self.raw_lines(b'"syscall.call"')
        self.assertEqual(len(raw), 2)  # seq 3 머리 · seq 7
        self.assertEqual(raw[1], CREATE_FILE_LINE)
        for word in (b'"index"', b'"decoded"', b'"post_call"', b'"inout"', b"0x7fff00000001", b"0x25900020060"):
            self.assertNotIn(word, raw[1])  # 뒤 둘 = 폭으로 잘림 (ED19)

    def test_52_width(self):
        # r01 5ec43874e316 seq 55·68 꼴 + 대문자·앞 0·부호
        _, calls = self.calls(
            syscall_ev("NtCreateEvent", args=["0x7fbff358", "0x1f0003", "0x0", "0x1", "0x180173d00"]),       # 4
            syscall_ev("NtAllocateVirtualMemory", by="service",
                       args=["0xffffffffffffffff", "0x7fbfeae0", "0x0", "0x7fbfeb20", "0x100001000",
                             "0x25900000004"]),                                                               # 5
            syscall_ev("NtQueryInformationProcess",
                       args=["0xFFFFFFFFFFFFFFFF", "0x00000024", "0x7fbff578", "0x4", "0x0"]),                # 6
            syscall_ev("NtTerminateThread", args=["0xfffffffffffffffe", "0xffffffffc0000005", "0x0", "0x0"]))  # 7
        self.assertEqual(cells(calls[4])[4], ("InitialState", "0x0", "in"))  # BOOLEAN 8 비트
        self.assertEqual(cells(calls[5])[0], ("ProcessHandle", "0xffffffffffffffff", "in"))  # 64 는 그대로
        self.assertEqual(cells(calls[5])[4:], [("AllocationType", "0x1000", "in"), ("Protect", "0x4", "in")])
        self.assertEqual(cells(calls[6])[:2], [("ProcessHandle", "0xffffffffffffffff", "in"),  # 소문자로
                                               ("ProcessInformationClass", "0x24", "in")])       # 앞 0 없음
        self.assertEqual(cells(calls[7]), [("ThreadHandle", "0xfffffffffffffffe", "in"),
                                           ("ExitStatus", "0xc0000005", "in")])  # NTSTATUS 는 부호 없는 16 진

    def test_53_direction(self):
        _, calls = self.calls(syscall_ev("NtAllocateVirtualMemory", args=["0x1"] * 6),  # 4
                              syscall_ev("NtMapViewOfSection", args=["0x1"] * 10),      # 5
                              syscall_ev("NtCreateFile", args=["0x1"] * 11))            # 6
        directions = {seq: [cell[2] for cell in cells(calls[seq])] for seq in (4, 5, 6)}
        self.assertEqual(directions[4], ["in", "out", "in", "out", "in", "in"])
        self.assertEqual(directions[5], ["in", "in", "out", "in", "in", "out", "out", "in", "in", "in"])
        self.assertEqual(len(directions[6]), 11)
        self.assertEqual([cell[0] for cell in cells(calls[6]) if cell[2] == "out"], ["FileHandle", "IoStatusBlock"])
        self.assertEqual(set(directions[4] + directions[5] + directions[6]), {"in", "out"})  # inout 없음 (ED22)

    def test_54_count(self):
        _, calls = self.calls(
            syscall_ev("NtClose", args=["0x1c8", "0x7fbff000", "0x1", "0x2"]),                          # 4
            syscall_ev("NtCreateFile", args=["0x7fbff630", "0x80100080", "0x7fbff6b8", "0x7fbff660"]),  # 5 스택 못 읽음
            syscall_ev("NtFreeVirtualMemory",
                       args=["0xffffffffffffffff", "0x7fbfeae0", "0x7fbfeb20", "0x8000", "0x1", "0x2"]),  # 6 넘침
            syscall_ev("NtClose", args=["0x1c8"]))                                                      # 7
        self.assertEqual(cells(calls[4]), [("Handle", "0x1c8", "in")])  # 찌꺼기 셋 버림
        self.assertEqual([cell[0] for cell in cells(calls[5])],
                         ["FileHandle", "DesiredAccess", "ObjectAttributes", "IoStatusBlock"])  # 있는 것만
        self.assertEqual([cell[0] for cell in cells(calls[6])],
                         ["ProcessHandle", "BaseAddress", "RegionSize", "FreeType"])
        self.assertEqual(cells(calls[6])[3], ("FreeType", "0x8000", "in"))
        self.assertEqual(cells(calls[7]), [("Handle", "0x1c8", "in")])

    def test_55_not_in_table(self):
        _, calls = self.calls(syscall_ev("NtDelayExecution", args=["0x0", "0x7fbff000", "0x0", "0x0"]),  # 4
                              syscall_ev("NtQueryVirtualMemory", args=["0x1"] * 6))                      # 5
        for seq, name in ((4, "NtDelayExecution"), (5, "NtQueryVirtualMemory")):
            self.assertEqual(list(calls[seq]["payload"]), ["symbol", "return"])
            self.assertEqual(calls[seq]["payload"], {"symbol": name, "return": {"raw": "0x0"}})

    def bad_args(self):
        """args 칸이 나쁜 NtClose 줄들 — 이름 → 줄 (계획 BE)."""
        good = syscall_ev("NtClose", args=["0x1c8", "0x0", "0x0", "0x0"])
        no_args = dict(good)
        del no_args["args"]
        values = {"text": "0x1c8", "dict": {"0": "0x1c8"}, "null": None, "empty": [],
                  "number cell": [456, "0x0", "0x0", "0x0"], "not hex": ["zz"], "negative": ["-0x1"],
                  "null cell": [None], "list cell": [["0x1c8"]]}
        bad = {name: dict(good, args=value) for name, value in values.items()}
        bad["no args"] = no_args
        return bad

    def test_56_bad_args(self):
        for name, bad in self.bad_args().items():
            with self.subTest(name=name):
                counts, calls = self.calls(bad)  # 4
                self.assertEqual(counts["missing"], 0)  # 줄은 그대로 나옴
                self.assertEqual(calls[4]["payload"], {"symbol": "NtClose", "return": {"raw": "0x0"}})
        _, calls = self.calls(syscall_ev("NtClose", args=["0x1c8", 5, None, "zz"]))  # 쓸 칸 뒤는 안 봄
        self.assertEqual(cells(calls[4]), [("Handle", "0x1c8", "in")])

    def test_57_every_origin(self):
        # r01 472e465c5dea seq 230-236 (시험 36 꼴) + 다른 스레드
        _, calls = self.calls(
            call("MSVCRT.dll!_initterm", "exe", "sys", "0x140001225"),                                 # 4 A
            call("x.exe+0x10f0", "sys", "exe", "0x7fffffa9e6b2"),                                      # 5 B 콜백 머리
            call("MSVCRT.dll!__wgetmainargs", "exe", "sys", "0x14000112e"),                            # 6 C
            syscall_ev("NtAllocateVirtualMemory", by="service",
                       args=["0xffffffffffffffff", "0x7fbff350", "0x0", "0x7fbff390", "0x1000", "0x4"]),  # 7
            ret(6, "0x0"),                                                                             # 8
            syscall_ev("NtClose", args=["0x1c8", "0x0", "0x0", "0x0"]),                                # 9 샘플 코드 위
            ret(5, "0x0"),                                                                             # 10
            ret(4, "0x0"),                                                                             # 11
            syscall_ev("NtClose", args=["0x1cc", "0x0", "0x0", "0x0"], ids=T2))                        # 12 다른 스레드
        self.assertEqual([origin(calls[seq]) for seq in (3, 7, 9, 12)],
                         [(None, None, "system"), (6, "__wgetmainargs", "sample"), (None, None, "sample"),
                          (None, None, "system")])
        self.assertEqual([len(cells(calls[seq])) for seq in (3, 7, 9, 12)], [1, 6, 1, 1])
        self.assertEqual([cells(calls[seq])[0][1] for seq in (3, 9, 12)], ["0x0", "0x1c8", "0x1cc"])
        self.assertEqual((calls[3]["context"]["phase"], calls[12]["context"]["thread_id"]), ("init", "t2"))

    def test_58_new_raw_fields(self):
        # main 9a53885 의 새 원본 칸 — out 은 E09 부터 옮김 (계획 CM), obj_* 는 E10 부터 옮기나 이 줄은 obj_root 가
        # 없어 무시 (계획 CU), region 은 E11 부터 옮기나 뷰 떼기 줄이 아니라 무시 (계획 DB),
        # rip 은 E12 부터 va·direct 로 옮김 (계획 DI), NtCreateUserProcess 밖 child 는 무시 (H02 계획 G)
        new = ev("syscall", IDS, rip="0x180161302", num="0x33", name="NtOpenFile",
                 args=["0x7fbff630", "0x100001", "0x7fbff6b8", "0x7fbff660", "0x7fff00000003", "0x25900000021"],
                 obj_name="\\??\\C:\\a.txt", obj_attr="0x40", status="0x00000000", by="team",
                 out={"FileHandle": "0x1c8"}, region={"base": "0x7ffff0000000", "size": "0x1000"},
                 child={"pid": "0x2000", "tid": "0x2004"})                                          # 4
        old = {key: value for key, value in new.items() if key not in NEW_RAW_FIELDS}               # 5
        _, calls = self.calls(new, old)
        first, second = self.raw_lines(b'"NtOpenFile"')
        post_call = b',"post_call":{"raw":"0x1c8","decoded":{"type":"handle"}}'
        rip = (b'"code_location":{"va":"0x180161302"},', b'"direct":false,')
        self.assertEqual((first.count(post_call), second.count(post_call)), (1, 0))
        self.assertEqual([(first.count(word), second.count(word)) for word in rip], [(1, 0)] * 2)
        first = first.replace(b'{"seq":4,', b'{"seq":5,').replace(post_call, b"")
        self.assertEqual(first.replace(rip[0], b"").replace(rip[1], b""), second)  # 다른 건 post_call·va·direct 뿐
        self.assertEqual(cells(calls[4])[4:], [("ShareAccess", "0x3", "in"), ("OpenOptions", "0x21", "in")])
        output = b"".join(self.raw_lines(b""))
        for word in (b'"rip"', b'"obj_name"', b'"obj_attr"', b'"out":', b'"region"', b'"child"',
                     b"a.txt", b"0x2000"):
            self.assertNotIn(word, output)

    def bad_tables(self):
        """틀린 인자표 열둘 — 이름 → 경로 (계획 BI)."""
        row = "NtFoo\t1\tA\tULONG\tin\t32"
        rows = {"head only": (), "row five cells": ("NtFoo\t1\tA\tULONG\tin",), "row seven cells": (row + "\tx",),
                "no from 2": ("NtFoo\t2\tA\tULONG\tin\t32",), "no 1 3": (row, "NtFoo\t3\tB\tULONG\tin\t32"),
                "direction both": ("NtFoo\t1\tA\tULONG\tboth\t32",), "bits 16": ("NtFoo\t1\tA\tULONG\tin\t16",),
                "empty name": ("NtFoo\t1\t\tULONG\tin\t32",), "empty syscall": ("\t1\tA\tULONG\tin\t32",)}
        tables = {name: self.table(*lines, name=f"bad{index}.tsv")
                  for index, (name, lines) in enumerate(rows.items())}
        tables["no file"] = self.path("none.tsv")
        tables["head five cells"] = self.table(row, head="syscall\tno\tname\ttype\tdirection", name="head.tsv")
        tables["not utf-8"] = self.write_in(TABLE_HEAD.encode("ascii") + b"\nNtFoo\t1\t\xff\xfe\tULONG\tin\t32\n",
                                            "bytes.tsv")
        return tables

    def assert_table_exit2(self, source, target, table):
        """종료 2 · 표준 출력 빈 것 · 표준 오류 `event_export: …args table…` 한 줄."""
        code, out, err = run("convert", source, target, "--args-table", table)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.splitlines()), 1)
        self.assertTrue(err.startswith("event_export: "))
        self.assertIn("args table", err)
        self.assertNotIn("Traceback", err)

    def test_59_args_table_option(self):
        table = self.table("NtFoo\t1\tFlag\tBOOLEAN\tin\t8", "NtFoo\t2\tCount\tULONG\tinout\t32",
                           "NtFoo\t3\tOut\tPVOID\tout\t64")
        _, calls = self.calls(syscall_ev("NtFoo", args=["0x1ff", "0x100000002", "0x3", "0x4"]),  # 4
                              syscall_ev("NtCreateFile", args=["0x1"] * 11),                     # 5
                              extra=("--args-table", table))
        self.assertEqual(cells(calls[4]), [("Flag", "0xff", "in"), ("Count", "0x2", "out"), ("Out", "0x3", "out")])
        self.assertEqual((cells(calls[3]), cells(calls[5])), (None, None))  # 그 표에 없음
        source = self.write_in(guest_run(), "stop.jsonl")
        for index, (name, bad) in enumerate(self.bad_tables().items()):
            with self.subTest(name=name):
                target = self.path(f"stop{index}.jsonl")
                self.assert_table_exit2(source, target, bad)
                self.assertFalse(os.path.lexists(target))
        target = self.write_in(b"old\n", "kept.jsonl")  # 미리 있던 OUT 은 그대로
        self.assert_table_exit2(source, target, self.path("none.tsv"))
        with open(target, "rb") as file:
            self.assertEqual(file.read(), b"old\n")

    def test_60_default_table(self):
        table = event_export.load_args_table(syscall_args_table.DEFAULT_OUT)
        specs = [spec for rows in table.values() for spec in rows]
        directions = [direction for _, direction, _, _ in specs]
        masks = [mask for _, _, mask, _ in specs]
        kinds = [kind for _, _, _, kind in specs]
        self.assertEqual((len(table), len(specs)), (64, 334))  # +NtDeviceIoControlFile (ED46)
        self.assertEqual((directions.count("in"), directions.count("out")), (258, 76))  # inout 11 → out
        self.assertEqual([masks.count(mask) for mask in (0xff, 0xffffffff, 0xffffffffffffffff)], [8, 109, 217])
        self.assertEqual((kinds.count("HANDLE"), kinds.count("PHANDLE")), (53, 30))  # type 칸 (계획 CK)
        wide = 0xffffffffffffffff
        self.assertEqual(table["NtAllocateVirtualMemory"],
                         [("ProcessHandle", "in", wide, "HANDLE"), ("BaseAddress", "out", wide, "PVOID*"),
                          ("ZeroBits", "in", wide, "ULONG_PTR"), ("RegionSize", "out", wide, "PSIZE_T"),
                          ("AllocationType", "in", 0xffffffff, "ULONG"), ("Protect", "in", 0xffffffff, "ULONG")])

    def assert_handle_cells(self, line, names):
        """줄의 arguments 중 decoded 있는 칸 이름 == names · 키 차례 · decoded 꼴 · post_call 없음 (계획 CL·CN)."""
        arguments = line["payload"]["arguments"]
        self.assertEqual([cell["name"] for cell in arguments if "decoded" in cell], names)
        for cell in arguments:
            keys = ["name", "raw", "decoded", "direction"] if "decoded" in cell else ["name", "raw", "direction"]
            self.assertEqual(list(cell), keys)
            if "decoded" in cell:
                self.assertEqual(cell["decoded"], {"type": "handle"})

    def test_66_in_handles(self):
        _, calls = self.calls(
            syscall_ev("NtClose", args=["0x1c8", "0x0", "0x0", "0x0"]),                                   # 4
            syscall_ev("NtClose", args=["0x0", "0x0", "0x0", "0x0"]),                                     # 5
            syscall_ev("NtAllocateVirtualMemory", by="service",
                       args=["0xffffffffffffffff", "0x7fbff350", "0x0", "0x7fbff390", "0x1000", "0x4"]),  # 6
            syscall_ev("NtTerminateThread", args=["0xfffffffffffffffe", "0x0", "0x0", "0x0"]),            # 7
            syscall_ev("NtMapViewOfSection", args=["0x1c4", "0xffffffffffffffff", "0x7fbff400", "0x0", "0x0",
                                                   "0x0", "0x7fbff408", "0x1", "0x0", "0x4"]),            # 8
            syscall_ev("NtMapViewOfSection", args=["0x1c4"]),                                             # 9
            syscall_ev("NtCreateFile", args=["0x1"] * 11),                                                # 10
            syscall_ev("NtDelayExecution", args=["0x0", "0x7fbff000", "0x0", "0x0"]))                     # 11
        expected = {3: ["Handle"], 4: ["Handle"], 5: ["Handle"], 6: ["ProcessHandle"], 7: ["ThreadHandle"],
                    8: ["SectionHandle", "ProcessHandle"], 9: ["SectionHandle"], 10: []}
        for seq, names in expected.items():
            self.assert_handle_cells(calls[seq], names)
        self.assertEqual(calls[3]["payload"]["arguments"][0]["raw"], "0x0")
        self.assertEqual(len(calls[8]["payload"]["arguments"]), 10)
        self.assertEqual(len(calls[10]["payload"]["arguments"]), 11)
        self.assertEqual(calls[11]["payload"], {"symbol": "NtDelayExecution", "return": {"raw": "0x0"}})
        self.assertEqual(self.raw_lines(b'"NtClose"')[1],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtClose",'
                         b'"arguments":[{"name":"Handle","raw":"0x1c8","decoded":{"type":"handle"},"direction":"in"}],'
                         b'"return":{"raw":"0x0"}}}\n')
        self.in_handle_cases()

    def in_handle_cases(self):
        """시험 66 의 subTest 둘 — 돌아오지 않음 · --args-table 작은 표 (계획 CL·CO)."""
        with self.subTest(name="no return"):
            _, lines = self.convert(guest_run(syscall_ev("NtTerminateProcess",
                                                         args=["0xffffffffffffffff", "0x0", "0x0", "0x0"])))
            payload = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}[4]["payload"]
            self.assertEqual(payload, {"symbol": "NtTerminateProcess", "arguments": [
                handle_arg("ProcessHandle", "0xffffffffffffffff"), arg("ExitStatus", "0x0", "in")]})
            self.assertEqual(list(payload), ["symbol", "arguments"])
        with self.subTest(name="args table option"):
            table = self.table("NtFoo\t1\tH\tHANDLE\tin\t64", "NtFoo\t2\tP\tPHANDLE\tout\t64",
                               "NtFoo\t3\tN\tULONG\tin\t32")
            _, calls = self.calls(syscall_ev("NtFoo", args=["0x10", "0x7fbff000", "0x5", "0x0"]),
                                  extra=("--args-table", table))
            self.assertEqual(calls[4]["payload"]["arguments"],
                             [handle_arg("H", "0x10"), arg("P", "0x7fbff000", "out"), arg("N", "0x5", "in")])
            self.assertNotIn("arguments", calls[3]["payload"])  # 그 표에 NtClose 없음

    def assert_post_calls(self, line, expected):
        """줄의 arguments 중 post_call 있는 칸 → {이름: post_call.raw} == expected · 키 차례 (계획 CM·CN)."""
        found = {}
        for cell in line["payload"]["arguments"]:
            if "post_call" in cell:
                self.assertEqual(list(cell), ["name", "raw", "direction", "post_call"])
                self.assertEqual(list(cell["post_call"]), ["raw", "decoded"])
                self.assertEqual(cell["post_call"]["decoded"], {"type": "handle"})
                found[cell["name"]] = cell["post_call"]["raw"]
        self.assertEqual(found, expected)

    def assert_open_key_bytes(self):
        """시험 67 seq 4 NtOpenKey 줄 바이트 — out 핸들 post_call 꼴 (계획 CM·CN)."""
        self.assertEqual(self.raw_lines(b'"NtOpenKey"')[0],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtOpenKey",'
                         b'"arguments":[{"name":"KeyHandle","raw":"0x7fbff438","direction":"out",'
                         b'"post_call":{"raw":"0x4","decoded":{"type":"handle"}}},'
                         b'{"name":"DesiredAccess","raw":"0x9","direction":"in"},'
                         b'{"name":"ObjectAttributes","raw":"0x7fbff3f0","direction":"in"}],'
                         b'"return":{"raw":"0x0"}}}\n')

    def test_67_out_handles(self):
        up = ["0x7fbff100", "0x7fbff108", "0x2000000", "0x2000000", "0x0", "0x0", "0x200", "0x1", "0x7fbff200",
              "0x7fbff300", "0x7fbff400"]
        key_args = ["0x7fbff438", "0x9", "0x7fbff3f0", "0x88"]
        counts, calls = self.calls(
            syscall_ev("NtOpenKey", args=key_args, out={"KeyHandle": "0x4"}),                                # 4
            syscall_ev("NtCreateUserProcess", args=up, out={"ProcessHandle": "0x1d0", "ThreadHandle": "0x1d4"}),  # 5
            syscall_ev("NtOpenFile", args=["0x7fbff630", "0x100001", "0x7fbff6b8", "0x7fbff660", "0x3", "0x21"],
                       out={"FileHandle": "0x00001C8"}),                                                    # 6
            syscall_ev("NtCreateEvent", args=["0x7fbff358", "0x1f0003", "0x0", "0x1", "0x0"],
                       out={"Foo": "0x10", "EventHandle": "0x14"}),                                         # 7
            syscall_ev("NtOpenEvent", args=["0x7fbff360", "0x1f0003", "0x7fbff3a0", "0x0"],
                       out={"DesiredAccess": "0x1f0003", "EventHandle": "0x18"}),                           # 8
            syscall_ev("NtDuplicateToken", args=["0x1cc", "0x8", "0x0", "0x0"], out={"NewTokenHandle": "0x10"}),  # 9
            syscall_ev("NtDelayExecution", args=["0x0", "0x7fbff000", "0x0", "0x0"], out={"Handle": "0x10"}))  # 10
        expected = {4: {"KeyHandle": "0x4"}, 5: {"ProcessHandle": "0x1d0", "ThreadHandle": "0x1d4"},
                    6: {"FileHandle": "0x1c8"}, 7: {"EventHandle": "0x14"}, 8: {"EventHandle": "0x18"}, 9: {}}
        for seq, post_calls in expected.items():
            self.assert_post_calls(calls[seq], post_calls)
        self.assertEqual(counts["missing"], 0)
        self.assertEqual(len(calls[5]["payload"]["arguments"]), 11)
        self.assertNotIn(b"Foo", b"".join(self.raw_lines(b"")))
        self.assertEqual(calls[8]["payload"]["arguments"][1], arg("DesiredAccess", "0x1f0003", "in"))
        self.assertEqual([cell["name"] for cell in calls[9]["payload"]["arguments"]],
                         ["ExistingTokenHandle", "DesiredAccess", "ObjectAttributes", "EffectiveOnly"])
        self.assertEqual(calls[9]["payload"]["arguments"][0], handle_arg("ExistingTokenHandle", "0x1cc"))
        self.assertEqual(calls[10]["payload"], {"symbol": "NtDelayExecution", "return": {"raw": "0x0"}})
        self.assert_open_key_bytes()
        self.out_handle_bad_cases(up, key_args)

    def out_handle_bad_cases(self, up, key_args):
        """시험 67 의 subTest 셋 — 나쁜 값 · 나쁜 out · 돌아오지 않음 (계획 CO·CP)."""
        plain = [arg("KeyHandle", "0x7fbff438", "out"), arg("DesiredAccess", "0x9", "in"),
                 arg("ObjectAttributes", "0x7fbff3f0", "in")]
        for bad in ("zz", 5, None, ["0x1d0"], "-0x1", ""):
            with self.subTest(name=f"bad value {bad!r}"):
                counts, calls = self.calls(syscall_ev("NtCreateUserProcess", args=up,
                                                      out={"ProcessHandle": bad, "ThreadHandle": "0x1d4"}))
                arguments = calls[4]["payload"]["arguments"]
                self.assertEqual(arguments[0], arg("ProcessHandle", "0x7fbff100", "out"))
                self.assertEqual(arguments[1]["post_call"], {"raw": "0x1d4", "decoded": {"type": "handle"}})
                self.assertEqual(counts["missing"], 0)
        for bad in (["0x4"], "0x4", None, 5):
            with self.subTest(name=f"bad out {bad!r}"):
                counts, calls = self.calls(syscall_ev("NtOpenKey", args=key_args, out=bad))
                self.assertEqual(calls[4]["payload"]["arguments"], plain)
                self.assertEqual(counts["missing"], 0)
        with self.subTest(name="no return"):
            _, lines = self.convert(guest_run(syscall_ev("NtOpenKey", args=key_args, out={"KeyHandle": "0x4"})))
            payload = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}[4]["payload"]
            self.assertEqual(list(payload), ["symbol", "arguments"])
            self.assertEqual(payload["arguments"], plain)

    def test_68_object_attributes(self):
        up = ["0x7fbff100", "0x7fbff108", "0x2000000", "0x2000000", "0x7fbff3f0", "0x7fbff3f0", "0x200", "0x1",
              "0x7fbff200", "0x7fbff300", "0x7fbff400"]
        counts, calls = self.calls(
            oa_ev("NtOpenKey", "0x0", "\\Registry\\A", attr="0x00000240"),                     # 4
            syscall_ev("NtOpenKey", args=OA_ARGS, obj_root="0x0", obj_attr="0x2"),              # 5 이름 없음
            syscall_ev("NtOpenKey", args=OA_ARGS, obj_name="\\a", obj_attr="0x40"),             # 6 obj_root 없음
            oa_ev("NtOpenKey", "0x0", "\\b", attr="zz"),                                        # 7
            oa_ev("NtOpenKey", "0x0", 5),                                                       # 8
            oa_ev("NtOpenKey", "0x0", ""),                                                      # 9
            oa_ev("NtQueryAttributesFile", "0x0", "\\??\\C:\\c"),                               # 10
            syscall_ev("NtCreateUserProcess", args=up, obj_root="0x0", obj_name="\\d", obj_attr="0x40"))  # 11
        plain = arg("ObjectAttributes", "0x7fbff3f0", "in")
        expected = {4: oa_arg("0x7fbff3f0", "\\Registry\\A"), 5: oa_arg("0x7fbff3f0", attributes="0x2"), 6: plain,
                    7: plain, 8: oa_arg("0x7fbff3f0"), 9: oa_arg("0x7fbff3f0", "")}
        self.assertEqual({seq: calls[seq]["payload"]["arguments"][2] for seq in expected}, expected)
        self.assertEqual(counts["missing"], 0)
        self.assertEqual(calls[10]["payload"], {"symbol": "NtQueryAttributesFile", "return": {"raw": "0x0"}})
        self.assertEqual([cell for cell in calls[11]["payload"]["arguments"] if "decoded" in cell], [])
        output = b"".join(self.raw_lines(b""))
        for word in (b'"obj_root"', b'"obj_name"', b'"obj_attr"', b"0x00000240", b'C:\\\\c', b'\\\\d"'):
            self.assertNotIn(word, output)
        self.oa_cases()

    def oa_cases(self):
        """시험 68 의 바이트 한 줄 · 돌아오지 않음 subTest (계획 CU·CY)."""
        self.assertEqual(self.raw_lines(b'"NtOpenKey"')[0],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtOpenKey",'
                         b'"arguments":[{"name":"KeyHandle","raw":"0x7fbff438","direction":"out"},'
                         b'{"name":"DesiredAccess","raw":"0x9","direction":"in"},{"name":"ObjectAttributes",'
                         rb'"raw":"0x7fbff3f0","decoded":{"type":"object_attributes","object_name":"\\Registry\\A",'
                         b'"attributes":"0x240"},"direction":"in"}],"return":{"raw":"0x0"}}}\n')
        with self.subTest(name="no return"):
            _, lines = self.convert(guest_run(oa_ev("NtOpenFile", "0x0", "\\??\\C:\\e")))
            payload = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}[4]["payload"]
            self.assertEqual(list(payload), ["symbol", "arguments"])
            self.assertEqual(payload["arguments"][2], oa_arg("0x7fbff3f0", "\\??\\C:\\e"))

    def test_69_relative_names(self):
        _, calls = self.calls(
            oa_ev("NtOpenKey", "0x0", "\\Registry\\A", out={"KeyHandle": "0x4"}),             # 4
            oa_ev("NtOpenKey", "0x4", "b", out={"KeyHandle": "0x8"}),                          # 5
            oa_ev("NtOpenKey", "0x8", "c"),                                                     # 6 사슬
            oa_ev("NtOpenKey", "0x4", ""),                                                      # 7 빈 상대
            oa_ev("NtOpenFile", "0x0", "\\??\\C:\\d\\", out={"FileHandle": "0xc"}),             # 8
            oa_ev("NtOpenFile", "0xc", "e.txt"),                                                # 9 바탕이 \ 로 끝남
            oa_ev("NtOpenSymbolicLinkObject", "0x0", "\\Link", out={"LinkHandle": "0x10"}),     # 10 표 밖
            oa_ev("NtOpenFile", "0x10", "f"),                                                   # 11
            oa_ev("NtOpenKey", "0x4", "g", ids={"pid": "0x2000", "tid": "0x2004"}),             # 12 다른 pid
            oa_ev("NtOpenKey", "0x99", "h"),                                                    # 13 장부에 없음
            syscall_ev("NtCreateEvent", args=["0x7fbff358", "0x1f0003", "0x0", "0x1", "0x0"],
                       out={"EventHandle": "0x8"}),                                             # 14 이름 없는 객체
            oa_ev("NtOpenKey", "0x8", "i"),                                                     # 15
            syscall_ev("NtClose", status="0xc0000008", args=["0x4", "0x0", "0x0", "0x0"]),      # 16 실패
            oa_ev("NtOpenKey", "0x4", "j"),                                                     # 17
            syscall_ev("NtClose", args=["0x4", "0x0", "0x0", "0x0"]),                           # 18 성공
            oa_ev("NtOpenKey", "0x4", "k"),                                                     # 19
            oa_ev("NtOpenKey", "0x0", "\\Registry\\Z", out={"KeyHandle": "0x20"}),              # 20 돌아오지 않음
            ev("process_exit", IDS, status="0x0"),                                              # 21
            oa_ev("NtOpenKey", "0x20", "z"))                                                    # 22
        self.assertEqual(oa_names(calls), {
            4: "\\Registry\\A", 5: "\\Registry\\A\\b", 6: "\\Registry\\A\\b\\c", 7: "\\Registry\\A",
            8: "\\??\\C:\\d\\", 9: "\\??\\C:\\d\\e.txt", 11: "\\Link\\f", 12: None, 13: None, 15: None,
            17: "\\Registry\\A\\j", 19: None, 20: "\\Registry\\Z", 22: None})
        self.assertNotIn("arguments", calls[10]["payload"])
        self.assertEqual(calls[13]["payload"]["arguments"][2], oa_arg("0x7fbff3f0"))
        self.assertNotIn("return", calls[20]["payload"])

    def test_70_text_names(self):
        dir_args = ["0x1c8", "0x0", "0x0", "0x0", "0x7fbff500", "0x7fbff600", "0x1000", "0x25", "0x0", "0x7fbff700"]
        _, calls = self.calls(
            syscall_ev("NtQueryValueKey", args=["0x0", "0x7fffffeb8ff0", "0x2", "0x7fbff000", "0x100", "0x7fbff100"],
                       value_name="HotPatchRestrictions"),                                      # 4
            syscall_ev("NtSetValueKey", args=["0x4", "0x7fbff200", "0x0", "0x1", "0x7fbff300", "0x10"],
                       value_name=""),                                                          # 5
            syscall_ev("NtDeleteValueKey", args=["0x4", "0x7fbff200", "0x0", "0x0"], value_name=5),  # 6
            syscall_ev("NtQueryDirectoryFileEx", args=dir_args, file_name="Users"),                 # 7
            syscall_ev("NtQueryDirectoryFileEx", args=dir_args[:9], file_name="Users"),             # 8
            syscall_ev("NtOpenKey", args=OA_ARGS, value_name="x"),                                  # 9
            syscall_ev("NtAlpcConnectPort", port_name="\\RPC Control\\lsasspirpc"),                 # 10
            syscall_ev("NtRaiseHardError", param_strs=["Hard error text"]))                         # 11
        self.assertEqual({seq: string_values(calls[seq]) for seq in range(4, 10)},
                         {4: {"ValueName": "HotPatchRestrictions"}, 5: {"ValueName": ""}, 6: {},
                          7: {"FileName": "Users"}, 8: {}, 9: {}})
        self.assertEqual([len(calls[seq]["payload"]["arguments"]) for seq in (7, 8)], [10, 9])
        self.assertEqual([list(calls[seq]["payload"]) for seq in (10, 11)], [["symbol", "return"]] * 2)
        self.assertIn(b'{"name":"ValueName","raw":"0x7fffffeb8ff0","decoded":{"type":"string",'
                      b'"value":"HotPatchRestrictions"},"direction":"in"}', self.raw_lines(b'"NtQueryValueKey"')[0])
        output = b"".join(self.raw_lines(b""))
        for word in (b'"value_name"', b'"file_name"', b'"port_name"', b'"param_strs"', b"lsasspirpc", b"Hard error"):
            self.assertNotIn(word, output)

    def test_71_unmap_region(self):
        counts, calls = self.calls(
            syscall_ev("NtUnmapViewOfSection", by="service", args=UNMAP_ARGS, region=VIEW),          # 4
            syscall_ev("NtUnmapViewOfSection", args=["0xffffffffffffffff", "0x7fffff1c0800"],
                       region={"base": "0x00007FFFFF1C0000", "size": "0x0000000000001000"}),        # 5 뷰 가운데
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region={"base": "0x500000", "size": "0x1000"}),  # 6
            syscall_ev("NtUnmapViewOfSection", status="0xc0000019", args=UNMAP_ARGS, region=VIEW),   # 7 실패 줄
            syscall_ev("NtUnmapViewOfSectionEx", args=["0xffffffffffffffff", "0x25996ff0000", "0x0", "0x0"],
                       region={"base": "0x25996ff0000", "size": "0x10000", "pid": "0x2000"}),       # 8 pid
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region={"base": "0x7fffff1c0000", "size": "0x0"}))  # 9
        expected = {4: region_arg("0x7fffff1c0000", "0x7fffff1c0000", 704512),
                    5: region_arg("0x7fffff1c0800", "0x7fffff1c0000", 4096),
                    6: region_arg("0x7fffff1c0000", "0x500000", 4096),
                    7: region_arg("0x7fffff1c0000", "0x7fffff1c0000", 704512),
                    8: region_arg("0x25996ff0000", "0x25996ff0000", 65536),
                    9: region_arg("0x7fffff1c0000", "0x7fffff1c0000", 0)}
        self.assertEqual({seq: calls[seq]["payload"]["arguments"][1] for seq in expected}, expected)
        self.assertEqual(counts["missing"], 0)
        self.assertEqual(calls[8]["payload"]["arguments"][2], arg("Flags", "0x0", "in"))
        self.assertNotIn(b'"pid"', b"".join(self.raw_lines(b"")))
        self.assertEqual(self.raw_lines(b'"NtUnmapViewOfSection"')[0],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtUnmapViewOfSection",'
                         b'"arguments":[{"name":"ProcessHandle","raw":"0xffffffffffffffff","decoded":{"type":"handle"},'
                         b'"direction":"in"},{"name":"BaseAddress","raw":"0x7fffff1c0000","decoded":{"type":"pointer",'
                         b'"region":{"base":"0x7fffff1c0000","size":704512}},"direction":"in"}],'
                         b'"return":{"raw":"0x0"}}}\n')

    def test_72_unmap_region_skipped(self):
        read_args = ["0xffffffffffffffff", "0x7fffff1c0000", "0x7fbff000", "0x10", "0x0"]
        counts, calls = self.calls(
            syscall_ev("NtUnmapViewOfSection", by="service", args=UNMAP_ARGS),                       # 4 region 없음
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region="x"),                         # 5
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region={"base": "zz", "size": "0xac000"}),  # 6
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region={"base": "0x7fffff1c0000"}),  # 7 size 없음
            syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS,
                       region={"base": "0x7fffff1c0000", "size": 4096}),                            # 8 정수
            syscall_ev("NtUnmapViewOfSection", args=["0xffffffffffffffff"], region=VIEW),            # 9 args 한 칸
            syscall_ev("NtReadVirtualMemory", args=read_args, region=VIEW))                          # 10 다른 이름
        plain = arg("BaseAddress", "0x7fffff1c0000", "in")
        self.assertEqual({seq: calls[seq]["payload"]["arguments"][1] for seq in (4, 5, 6, 7, 8, 10)},
                         dict.fromkeys((4, 5, 6, 7, 8, 10), plain))
        self.assertEqual(calls[9]["payload"]["arguments"], [handle_arg("ProcessHandle", "0xffffffffffffffff")])
        self.assertEqual(counts["missing"], 0)
        self.assertNotIn(b'"pointer"', b"".join(self.raw_lines(b"")))
        self.unmap_no_return(plain)

    def unmap_no_return(self, plain):
        """시험 72 의 돌아오지 않음 subTest — region 안 붙임, 핸들 decoded 는 붙음 (계획 DF)."""
        with self.subTest(name="no return"):
            _, lines = self.convert(guest_run(syscall_ev("NtUnmapViewOfSection", args=UNMAP_ARGS, region=VIEW)))
            payload = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}[4]["payload"]
            self.assertEqual(list(payload), ["symbol", "arguments"])
            self.assertEqual(payload["arguments"], [handle_arg("ProcessHandle", "0xffffffffffffffff"), plain])
            output = b"".join(self.raw_lines(b""))
            self.assertEqual((output.count(b'"region"'), output.count(b'"pointer"')), (0, 0))


    def test_75_handle_object_registry(self):
        """이름을 아는 키·파일의 재사용·닫기·다른 pid 사슬을 비교 (H01 계획 A ~ F)."""
        # r06 ac04d6f242b0 seq 1491 ~ 1579 를 줄인 사슬
        hkcu = "\\REGISTRY\\USER\\S-1-5-21-1004336348-1177238915-682003330-1001"
        run_name = hkcu + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        file_name = "\\??\\C:\\Users\\a\\AppData\\Local\\FleetAgent"
        counts, calls = self.calls(*self.handle_chain_events(hkcu, file_name))
        key, run_key = {"type": "key", "name": hkcu}, {"type": "key", "name": run_name}
        file = {"type": "file", "name": file_name}
        expected = {4: {"FileHandle": file}, 5: {"Handle": file},
                    6: {"ProcessHandle": None, "TokenHandle": None}, 7: {"KeyHandle": key},
                    8: {"KeyHandle": run_key}, 9: {"KeyHandle": run_key}, 10: {"KeyHandle": key},
                    11: {"KeyHandle": None}, 12: {"Handle": run_key}, 13: {"KeyHandle": None}}
        self.assertEqual({seq: handle_objects(calls[seq]) for seq in expected}, expected)
        self.assertEqual(calls[4]["payload"]["arguments"][0]["post_call"],
                         {"raw": "0x1b4", "decoded": {"type": "handle", "object": file}})
        self.assertEqual(calls[8]["payload"]["arguments"][0]["post_call"],
                         {"raw": "0x1bc", "decoded": {"type": "handle", "object": run_key}})
        self.assertNotIn("post_call", calls[8]["payload"]["arguments"][6])
        self.assertEqual(calls[6]["payload"]["arguments"][2]["post_call"]["decoded"], {"type": "handle"})
        for seq, cell in ((5, object_arg("Handle", "0x1b4", "file", file_name)),
                          (10, object_arg("KeyHandle", "0x1b4", "key", hkcu)),
                          (11, handle_arg("KeyHandle", "0x1bc")),
                          (12, object_arg("Handle", "0x1bc", "key", run_name)),
                          (13, handle_arg("KeyHandle", "0x1bc"))):
            self.assertEqual(calls[seq]["payload"]["arguments"][0], cell)
        self.assertEqual(calls[6]["payload"]["arguments"][0], handle_arg("ProcessHandle", "0xffffffffffffffff"))
        self.assertEqual(counts["missing"], 0)
        self.assert_set_value_bytes()

    def handle_chain_events(self, hkcu, file_name):
        """시험 75 의 파일→토큰→키 재사용·상대 이름 사슬 입력 (H01 계획 시험 75)."""
        value_args = ["0x1bc", "0x7fbffb90", "0x0", "0x1", "0x25996d7d590", "0x74"]
        return [
            syscall_ev("NtCreateFile", args=["0x7fbff100", "0x100080", "0x7fbff200", "0x7fbff300", "0x0",
                                            "0x80", "0x1", "0x1", "0x20060", "0x0", "0x0"],
                       obj_root="0x0", obj_name=file_name, obj_attr="0x240", out={"FileHandle": "0x1b4"}),
            syscall_ev("NtClose", args=["0x1b4", "0x0", "0x0", "0x0"]),
            syscall_ev("NtOpenProcessToken", args=["0xffffffffffffffff", "0x8", "0x7fbff000", "0x0"],
                       out={"TokenHandle": "0x1b4"}),
            syscall_ev("NtOpenKey", args=["0x7fbff438", "0x2000000", "0x7fbff3f0", "0x0"],
                       obj_root="0x0", obj_name=hkcu, obj_attr="0x240", out={"KeyHandle": "0x1b4"}),
            syscall_ev("NtCreateKey", args=["0x7fbff500", "0xf003f", "0x7fbff3f0", "0x0", "0x0", "0x0", "0x7fbff510"],
                       obj_root="0x1b4", obj_name="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       obj_attr="0x240", out={"KeyHandle": "0x1bc"}),
            syscall_ev("NtSetValueKey", args=value_args, value_name="NodeDaemon"),
            syscall_ev("NtQueryValueKey", args=["0x1b4", "0x7fbffb90", "0x2", "0x7fbff000", "0x100", "0x7fbff100"],
                       value_name="x"),
            syscall_ev("NtSetValueKey", ids=P2, args=value_args),
            syscall_ev("NtClose", args=["0x1bc", "0x0", "0x0", "0x0"]),
            syscall_ev("NtSetValueKey", args=value_args)]

    def assert_set_value_bytes(self):
        """시험 75 의 seq 9 전체 바이트·키 차례를 고정 기대값과 비교 (H01 계획 E)."""
        self.assertEqual(self.raw_lines(b'"NtSetValueKey"')[0],
                         b'{"seq":9,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtSetValueKey",'
                         b'"arguments":[{"name":"KeyHandle","raw":"0x1bc","decoded":{"type":"handle",'
                         rb'"object":{"type":"key","name":"\\REGISTRY\\USER\\S-1-5-21-1004336348-1177238915-'
                         rb'682003330-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}},"direction":"in"},'
                         b'{"name":"ValueName","raw":"0x7fbffb90","decoded":{"type":"string","value":"NodeDaemon"},'
                         b'"direction":"in"},{"name":"TitleIndex","raw":"0x0","direction":"in"},'
                         b'{"name":"Type","raw":"0x1","direction":"in"},'
                         b'{"name":"Data","raw":"0x25996d7d590","direction":"in"},'
                         b'{"name":"DataSize","raw":"0x74","direction":"in"}],"return":{"raw":"0x0"}}}\n')

    def test_76_handle_object_kinds(self):
        """종류·이름을 모르는 경우와 돌아오지 않은 핸들 줄을 비교 (H01 계획 A·B·E·F)."""
        counts, calls = self.calls(*self.handle_kind_events(), *self.handle_kind_tail())
        directory = {"type": "file", "name": "\\??\\C:\\d\\"}
        file = {"type": "file", "name": "\\??\\C:\\d\\e.txt"}
        pipe = {"type": "file", "name": "\\??\\pipe\\p"}
        expected = {4: {"FileHandle": directory}, 5: {"FileHandle": file},
                    6: {"FileHandle": file, "Event": None}, 7: {"SectionHandle": None, "FileHandle": file},
                    8: {"DirectoryHandle": None}, 9: {"SectionHandle": None}, 10: {"KeyHandle": None},
                    11: {"KeyHandle": None}, 12: {"EventHandle": None}, 13: {"FileHandle": None, "Event": None},
                    14: {}, 15: {"FileHandle": pipe}, 16: {"FileHandle": pipe, "Event": None},
                    17: {"Handle": None}, 18: {"Handle": None}, 19: {}, 21: {"KeyHandle": None}}
        self.assertEqual({seq: handle_objects(calls[seq]) for seq in expected}, expected)
        self.assertEqual(oa_names({9: calls[9]}), {9: "\\KnownDlls\\kernel32.dll"})
        self.assertEqual(list(calls[19]["payload"]), ["symbol", "arguments"])
        decoded = calls[4]["payload"]["arguments"][0]["post_call"]["decoded"]
        self.assertEqual(list(decoded), ["type", "object"])
        self.assertEqual(list(decoded["object"]), ["type", "name"])
        self.assertEqual(counts["missing"], 0)
        self.handle_no_return_in()

    def handle_kind_events(self):
        """시험 76 의 파일·종류 없는 바탕·이름 없는 재사용 입력 (H01 계획 A·B)."""
        io_args = ["0x10", "0x0", "0x0", "0x0", "0x7fbff600", "0x7fbff700", "0x20", "0x0", "0x0"]
        return [
            oa_ev("NtOpenFile", "0x0", "\\??\\C:\\d\\", out={"FileHandle": "0xc"}),
            oa_ev("NtOpenFile", "0xc", "e.txt", out={"FileHandle": "0x10"}),
            syscall_ev("NtWriteFile", args=io_args),
            syscall_ev("NtCreateSection", args=["0x7fbff100", "0xf001f", "0x0", "0x0", "0x2", "0x1000000", "0x10"],
                       out={"SectionHandle": "0x30"}),
            oa_ev("NtOpenDirectoryObject", "0x0", "\\KnownDlls", out={"DirectoryHandle": "0x14"}),
            oa_ev("NtOpenSection", "0x14", "kernel32.dll", out={"SectionHandle": "0x18"}),
            oa_ev("NtOpenKeyEx", "0x99", "x", out={"KeyHandle": "0x1c"}),
            syscall_ev("NtSetValueKey", args=["0x1c", "0x7fbffb90", "0x0", "0x1", "0x25996d7d590", "0x74"]),
            syscall_ev("NtCreateEvent", args=["0x7fbff358", "0x1f0003", "0x0", "0x1", "0x0"],
                       out={"EventHandle": "0x10"}),
            syscall_ev("NtReadFile", args=io_args)]

    def handle_kind_tail(self):
        """시험 76 의 실패·파이프·의사 핸들·돌아오지 않은 열기 입력 (H01 계획 A·F)."""
        return [
            oa_ev("NtOpenKey", "0x0", "\\Registry\\Q", status="0xc0000034"),
            syscall_ev("NtCreateNamedPipeFile", args=["0x7fbff100", "0xc0100000", "0x7fbff200", "0x7fbff300",
                                                     "0x3", "0x2", "0x0", "0x0", "0x0", "0x0", "0xff", "0x1000",
                                                     "0x1000", "0x7fbff400"],
                       obj_root="0x0", obj_name="\\??\\pipe\\p", obj_attr="0x40", out={"FileHandle": "0x20"}),
            syscall_ev("NtFsControlFile", args=["0x20", "0x0", "0x0", "0x0", "0x7fbff300", "0x110018",
                                               "0x0", "0x0", "0x0", "0x0"]),
            syscall_ev("NtClose", args=["0xffffffffffffffff", "0x0", "0x0", "0x0"]),
            syscall_ev("NtClose", args=["0x0", "0x0", "0x0", "0x0"]),
            oa_ev("NtOpenKey", "0x0", "\\Registry\\Z", out={"KeyHandle": "0x28"}),
            ev("process_exit", IDS, status="0x0"),
            syscall_ev("NtSetValueKey", args=["0x28", "0x7fbffb90", "0x0", "0x1", "0x25996d7d590", "0x74"])]

    def handle_no_return_in(self):
        """시험 76 의 돌아오지 않은 in 핸들도 앞선 장부 이름을 받는지 비교 (H01 계획 F)."""
        with self.subTest(name="no return in"):
            _, lines = self.convert(guest_run(
                oa_ev("NtOpenKey", "0x0", "\\Registry\\A", out={"KeyHandle": "0x4"}),
                syscall_ev("NtClose", args=["0x4", "0x0", "0x0", "0x0"])))
            calls = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}
            self.assertEqual(handle_objects(calls[4]), {"KeyHandle": {"type": "key", "name": "\\Registry\\A"}})
            payload = calls[5]["payload"]
            self.assertEqual(list(payload), ["symbol", "arguments"])
            self.assertEqual(payload["arguments"], [object_arg("Handle", "0x4", "key", "\\Registry\\A")])


    def test_77_child_process_objects(self):
        """자식 만들기→쓰기→풀기→닫기의 object·번호·바이트를 비교 (H02 계획 A ~ G)."""
        # r06 e84cab9550e0 seq 2714 ~ 2812 를 줄인 사슬
        counts, calls = self.calls(*self.child_chain_events())
        process = {"type": "process", "id": "p2", "image_path": CHILD_CMD["image_path"],
                   "command_line": CHILD_CMD["command_line"], "initial_thread_state": "runnable"}
        thread = {"type": "thread", "id": "t2", "process_id": "p2"}
        expected = {5: {"ProcessHandle": process, "ThreadHandle": thread},
                    6: {"ProcessHandle": {"type": "process", "id": "p2"}}, 7: {"ThreadHandle": thread},
                    9: {"Handle": None}, 10: {"ProcessHandle": None}, 11: {"Handle": thread},
                    12: {"ThreadHandle": None}}
        self.assertEqual({seq: handle_objects(calls[seq]) for seq in expected}, expected)
        self.assertEqual(list(handle_objects(calls[5])["ProcessHandle"]),
                         ["type", "id", "image_path", "command_line", "initial_thread_state"])
        self.assertEqual(list(handle_objects(calls[5])["ThreadHandle"]), ["type", "id", "process_id"])
        for seq in (5, 6, 7, 11, 12):
            self.assertEqual((calls[seq]["context"]["process_id"], calls[seq]["context"]["thread_id"]), ("p1", "t1"))
        for seq, context in ((9, ("p1", "t3")), (10, ("p3", "t4"))):
            self.assertEqual((calls[seq]["context"]["process_id"], calls[seq]["context"]["thread_id"]), context)
        self.assertEqual(calls[6]["payload"]["arguments"][0],
                         {"name": "ProcessHandle", "raw": "0x230", "decoded": {"type": "handle", "object":
                          {"type": "process", "id": "p2"}}, "direction": "in"})
        for word in (b'"child"', b"0x3004", b"0x3008"):
            self.assertNotIn(word, b"".join(self.raw_lines(b"")))
        self.assertEqual(counts["missing"], 0)
        self.assert_child_bytes()

    def child_chain_events(self):
        """시험 77 의 자식 핸들 사슬 입력 (H02 계획 시험 77)."""
        return [call("ucrtbase.dll!system", "exe", "sys", "0x1400050d2"),
                syscall_ev("NtCreateUserProcess", args=CHILD_UP, child=CHILD_CMD,
                           out={"ProcessHandle": "0x230", "ThreadHandle": "0x234"}),
                syscall_ev("NtWriteVirtualMemory", args=CHILD_WRITE),
                syscall_ev("NtResumeThread", args=["0x234", "0x0", "0x230", "0x0"]), ret(4, "0x0"),
                syscall_ev("NtClose", ids=T2, args=["0x0", "0x0", "0x0", "0x0"]),
                syscall_ev("NtWriteVirtualMemory", ids=P2, args=CHILD_WRITE),
                syscall_ev("NtClose", args=["0x234", "0x0", "0x0", "0x0"]),
                syscall_ev("NtResumeThread", args=["0x234", "0x0", "0x230", "0x0"])]

    def assert_child_bytes(self):
        """시험 77 의 만들기 줄 전체 바이트를 고정 기대값과 비교 (H02 계획 D·G)."""
        self.assertEqual(self.raw_lines(b'"NtCreateUserProcess"')[0],
                         b'{"seq":5,"parent_seq":4,"parent_api":"system","event":"syscall.call",'
                         b'"context":{"process_id":"p1","thread_id":"t1","phase":"init",'
                         b'"entered_from":{"kind":"sample"}},"payload":{"symbol":"NtCreateUserProcess",'
                         b'"arguments":[{"name":"ProcessHandle","raw":"0x7fbfd338","direction":"out",'
                         b'"post_call":{"raw":"0x230","decoded":{"type":"handle","object":{"type":"process",'
                         rb'"id":"p2","image_path":"C:\\Windows\\system32\\cmd.exe",'
                         rb'"command_line":"C:\\Windows\\system32\\cmd.exe /c pause",'
                         b'"initial_thread_state":"runnable"}}}},{"name":"ThreadHandle","raw":"0x7fbfd3d8",'
                         b'"direction":"out","post_call":{"raw":"0x234","decoded":{"type":"handle",'
                         b'"object":{"type":"thread","id":"t2","process_id":"p2"}}}},'
                         b'{"name":"ProcessDesiredAccess","raw":"0x2000000","direction":"in"},'
                         b'{"name":"ThreadDesiredAccess","raw":"0x2000000","direction":"in"},'
                         b'{"name":"ProcessObjectAttributes","raw":"0x0","direction":"in"},'
                         b'{"name":"ThreadObjectAttributes","raw":"0x0","direction":"in"},'
                         b'{"name":"ProcessFlags","raw":"0x204","direction":"in"},'
                         b'{"name":"ThreadFlags","raw":"0x1","direction":"in"},'
                         b'{"name":"ProcessParameters","raw":"0x25996d89010","direction":"in"},'
                         b'{"name":"CreateInfo","raw":"0x7fbfd770","direction":"out"},'
                         b'{"name":"AttributeList","raw":"0x7fbfe1c0","direction":"in"}],'
                         b'"return":{"raw":"0x0"}}}\n')

    def test_78_child_start_state(self):
        """초기 상태의 부모·순서·글 칸·돌아옴·장부 갈래를 비교 (H02 계획 B·D ~ G)."""
        for name, events, seq, state, child, thread_id, checks in self.child_state_cases():
            with self.subTest(name=name):
                counts, calls = self.calls(*events)
                process = {"type": "process", "id": "p2"}
                for key in ("image_path", "command_line"):
                    if isinstance(child.get(key), str):
                        process[key] = child[key]
                if state is not None:
                    process["initial_thread_state"] = state
                thread = {"type": "thread", "id": thread_id, "process_id": "p2"}
                self.assertEqual(handle_objects(calls[seq]), {"ProcessHandle": process, "ThreadHandle": thread})
                for resume_seq in checks:
                    self.assertEqual(handle_objects(calls[resume_seq]), {"ThreadHandle": thread})
                self.assertEqual(counts["missing"], 0)
                if name == "resume before":
                    self.assertEqual(handle_objects(calls[5]), {"ThreadHandle": None})
                if name == "seven args":
                    self.assertEqual(list(handle_objects(calls[seq])["ProcessHandle"]),
                                     ["type", "id", "image_path", "command_line"])
                if name == "key ledger":
                    self.assert_child_key_ledger(calls)
        self.child_bad_cases()
        self.child_no_return()

    def child_up(self, args=None, ids=IDS, child=None, out=None):
        """시험 78 의 자식 만들기 입력 (H02 계획 시험 78)."""
        return syscall_ev("NtCreateUserProcess", args=CHILD_UP1 if args is None else args, ids=ids,
                          child=CHILD_B if child is None else child,
                          out={"ProcessHandle": "0x84", "ThreadHandle": "0x88"} if out is None else out)

    def child_resume(self, handle="0x88", ids=IDS):
        """시험 78 의 스레드 풀기 입력 (H02 계획 B)."""
        return syscall_ev("NtResumeThread", args=[handle, "0x0", "0x0", "0x0"], ids=ids)

    def child_state_cases(self):
        """시험 78 의 부모·풀기 순서 갈래 입력과 기대 (H02 계획 B)."""
        cpa = call("kernel32.dll!CreateProcessA", "exe", "sys", "0x140002cff")
        sample = call("x.exe+0x10", "exe", "exe", "0x140001020")
        up0 = CHILD_UP1[:7] + ["0x0"] + CHILD_UP1[8:]
        # r06 8ad7f56f8701 seq 195 → 227 → 317 → 360 · 9bf329ab9bea seq 1703 → 1793
        cases = [
            ("suspended api", [cpa, self.child_up(), ret(4, "0x1"), self.child_resume()],
             5, "suspended", CHILD_B, "t2", (7,)),
            ("runnable system", [self.child_up(ids=T2, out={"ProcessHandle": "0x26c", "ThreadHandle": "0x270"}),
                                 syscall_ev("NtResumeThread", ids=T2, args=["0x270", "0x0", "0x26c", "0x0"])],
             4, "runnable", CHILD_B, "t3", (5,)),
            ("system other thread", [self.child_up(ids=T2), self.child_resume(ids=IDS)],
             4, "suspended", CHILD_B, "t3", (5,)),
            ("api other call", [cpa, self.child_up(), ret(4, "0x1"),
                                call("kernel32.dll!ResumeThread", "exe", "sys", "0x140002d00"),
                                self.child_resume(), ret(7, "0x1")], 5, "suspended", CHILD_B, "t2", (8,)),
            ("resume before", [cpa, self.child_resume(), self.child_up(), ret(4, "0x1")],
             6, "suspended", CHILD_B, "t2", ()),
            ("sample flags 0", [sample, self.child_up(args=up0), ret(4, "0x0")],
             5, "runnable", CHILD_B, "t2", ()),
            ("sample flags 1", [sample, self.child_up(), self.child_resume(), ret(4, "0x0")],
             5, "suspended", CHILD_B, "t2", (6,))]
        return cases + self.child_text_cases()

    def child_text_cases(self):
        """시험 78 의 글 칸·짧은 인자·키 장부 입력과 기대 (H02 계획 D·E·F)."""
        bare = {"pid": "0x3004", "tid": "0x3008"}
        empty = dict(bare, image_path="", command_line="")
        nontext = dict(bare, image_path=5, command_line=None)
        return [
            ("seven args", [self.child_up(args=CHILD_UP1[:7])], 4, None, CHILD_B, "t2", ()),
            ("no texts", [self.child_up(child=bare)], 4, "suspended", bare, "t2", ()),
            ("empty texts", [self.child_up(child=empty)], 4, "suspended", empty, "t2", ()),
            ("texts not str", [self.child_up(child=nontext)], 4, "suspended", nontext, "t2", ()),
            ("key ledger", [oa_ev("NtOpenKey", "0x0", "\\Registry\\A", out={"KeyHandle": "0x4"}),
                            self.child_up(), syscall_ev("NtClose", args=["0x4", "0x0", "0x0", "0x0"]),
                            syscall_ev("NtClose", args=["0x84", "0x0", "0x0", "0x0"])],
             5, "suspended", CHILD_B, "t2", ())]

    def assert_child_key_ledger(self, calls):
        """시험 78 에서 키·프로세스 장부가 함께 유지되는지 비교 (H02 계획 E)."""
        self.assertEqual(handle_objects(calls[4]), {"KeyHandle": {"type": "key", "name": "\\Registry\\A"}})
        self.assertEqual(calls[6]["payload"]["arguments"][0], object_arg("Handle", "0x4", "key", "\\Registry\\A"))
        self.assertEqual(handle_objects(calls[7]), {"Handle": {"type": "process", "id": "p2"}})

    def child_bad_cases(self):
        """시험 78 의 나쁜 자식은 object·번호표를 만들지 않는지 비교 (H02 계획 F)."""
        for child in ({"pid": "3004", "tid": "0x3008"}, {"pid": "0x3004"}, ["0x3004"]):
            with self.subTest(name="bad child", child=child):
                counts, calls = self.calls(self.child_up(child=child), syscall_ev("NtClose", ids=T2))
                self.assertEqual(handle_objects(calls[4]), {"ProcessHandle": None, "ThreadHandle": None})
                for cell in calls[4]["payload"]["arguments"][:2]:
                    self.assertEqual(cell["post_call"]["decoded"], {"type": "handle"})
                self.assertEqual(calls[5]["context"]["thread_id"], "t2")
                self.assertEqual(counts["missing"], 0)

    def child_no_return(self):
        """시험 78 의 돌아오지 않은 만들기는 번호표도 안 건드리는지 비교 (H02 계획 F)."""
        with self.subTest(name="no return"):
            counts, calls = self.calls(self.child_up(), ev("process_exit", IDS, status="0x0"),
                                      syscall_ev("NtClose", ids=T2))
            self.assertEqual(list(calls[4]["payload"]), ["symbol", "arguments"])
            self.assertEqual(handle_objects(calls[4]), {})
            self.assertEqual(calls[6]["context"]["thread_id"], "t2")
            self.assertEqual(counts["missing"], 0)

    def test_83_thread_target_object(self):
        """스레드 만들기·열기 target → out·in 핸들 object·번호표 (H05 계획 시험 83)."""
        target = {"pid": "0x1004", "tid": "0x100c"}
        counts, calls = self.calls(
            syscall_ev("NtCreateThreadEx", args=["0x20080", "0x1fffff", "0x0", "0xffffffffffffffff",
                       "0x140001000", "0x0", "0x1", "0x0", "0x0", "0x0", "0x0"],
                       out={"ThreadHandle": "0x88"}, target=target),
            self.child_resume("0x88"), syscall_ev("NtClose", args=["0x88", "0x0", "0x0", "0x0"]),
            self.child_resume("0x88"),
            syscall_ev("NtOpenThread", args=["0x20088", "0x1fffff", "0x20d00", "0x20d40"],
                       out={"ThreadHandle": "0x8c"}, target=target),
            self.child_resume("0x8c"), syscall_ev("NtClose", ids=T2))
        thread = {"type": "thread", "id": "t2", "process_id": "p1"}
        self.assertEqual(handle_objects(calls[4]), {"ProcessHandle": None, "ThreadHandle": thread})
        for seq in (5, 8, 9):
            self.assertEqual(handle_objects(calls[seq]), {"ThreadHandle": thread})
        self.assertEqual(list(handle_objects(calls[4])["ThreadHandle"]), ["type", "id", "process_id"])
        self.assertEqual(handle_objects(calls[7]), {"ThreadHandle": None})
        self.assertEqual(calls[10]["context"]["thread_id"], "t2")
        self.assertEqual(counts["missing"], 0)

    def test_84_process_target_object(self):
        """프로세스 열기 target → out·in 핸들 object·번호표 (H05 계획 시험 84)."""
        counts, calls = self.calls(
            syscall_ev("NtOpenProcess", args=["0x20080", "0x1fffff", "0x20d00", "0x20d40"],
                       out={"ProcessHandle": "0x7c"}, target={"pid": "0x2000"}),
            syscall_ev("NtWriteVirtualMemory", args=["0x7c", "0x10000", "0x20000", "0x10", "0x0"]),
            syscall_ev("NtClose", ids=P2))
        process = {"type": "process", "id": "p2"}
        for seq in (4, 5):
            self.assertEqual(handle_objects(calls[seq]), {"ProcessHandle": process})
        self.assertEqual(calls[6]["context"]["process_id"], "p2")
        self.assertEqual(counts["missing"], 0)

    def test_85_bad_target(self):
        """나쁜 target 은 object·번호표를 만들지 않음 (H05 계획 시험 85)."""
        for name, extra in (("NtCreateThreadEx", {}),
                            ("NtCreateThreadEx", {"target": {"pid": "0x3000"}}),
                            ("NtCreateThreadEx", {"target": {"pid": "3000", "tid": "0x3004"}}),
                            ("NtCreateThreadEx", {"target": ["0x3000"]}),
                            ("NtOpenProcess", {"target": {"pid": 12288}})):
            with self.subTest(name=name, extra=extra):
                handle = "ProcessHandle" if name == "NtOpenProcess" else "ThreadHandle"
                args = ["0x20080", "0x1fffff", "0x0", "0xffffffffffffffff"]
                if name == "NtCreateThreadEx":
                    args += ["0x140001000", "0x0", "0x1", "0x0", "0x0", "0x0", "0x0"]
                counts, calls = self.calls(syscall_ev(name, args=args, out={handle: "0x88"}, **extra),
                                          syscall_ev("NtClose", ids=P2))
                expected = {"ProcessHandle": None, "ThreadHandle": None} if name == "NtCreateThreadEx" else {"ProcessHandle": None}
                self.assertEqual(handle_objects(calls[4]), expected)
                self.assertEqual(calls[4]["payload"]["arguments"][0]["post_call"]["decoded"], {"type": "handle"})
                self.assertEqual(calls[5]["context"]["process_id"], "p2")
                self.assertEqual(counts["missing"], 0)
        self.target_no_return()

    def target_no_return(self):
        """돌아오지 않은 만들기는 번호표도 안 건드림 (H05 계획 시험 85)."""
        with self.subTest(name="target no return"):
            counts, calls = self.calls(
                syscall_ev("NtCreateThreadEx", args=["0x20080", "0x1fffff", "0x0", "0xffffffffffffffff",
                           "0x140001000", "0x0", "0x1", "0x0", "0x0", "0x0", "0x0"],
                           out={"ThreadHandle": "0x88"}, target={"pid": "0x3000", "tid": "0x3004"}),
                ev("process_exit", IDS, status="0x0"), syscall_ev("NtClose", ids=T2))
            self.assertEqual(handle_objects(calls[4]), {"ProcessHandle": None})
            self.assertEqual(list(calls[4]["payload"]), ["symbol", "arguments"])
            self.assertEqual(calls[6]["context"]["thread_id"], "t2")
            self.assertEqual(counts["missing"], 0)

    def test_86_out_values_post_call(self):
        """핸들 밖 out 값 → post_call raw 만 · in 핸들 그대로 · 실패·돌아오지 않은 줄은 post_call 없음 (H06 계획 시험 86)."""
        alloc_args = ["0xffffffffffffffff", "0x7fbff1e0", "0x0", "0x7fbff1e8", "0x3000", "0x4"]
        counts, calls = self.calls(
            syscall_ev("NtAllocateVirtualMemory", by="service", args=alloc_args,
                       out={"BaseAddress": "0x25996cb0000", "RegionSize": "0x2000"}),                          # 4
            syscall_ev("NtProtectVirtualMemory", by="service",
                       args=["0xffffffffffffffff", "0x7fbff1e0", "0x7fbff1e8", "0x40", "0x7fbff1f0"],
                       out={"BaseAddress": "0x25996cb0000", "RegionSize": "0x1000", "OldProtection": "0x00000004"}),  # 5
            syscall_ev("NtResumeThread", args=["0x88", "0x7fbff200", "0x0", "0x0"],
                       out={"PreviousSuspendCount": "0x1"}),                                                     # 6
            syscall_ev("NtFreeVirtualMemory", status="0xc000009f", by="service",
                       args=["0xffffffffffffffff", "0x7fbff1e0", "0x7fbff1e8", "0x8000"]))                       # 7
        process = handle_arg("ProcessHandle", "0xffffffffffffffff")
        base = dict(arg("BaseAddress", "0x7fbff1e0", "out"), post_call={"raw": "0x25996cb0000"})
        self.assertEqual(calls[4]["payload"]["arguments"], [
            process, base, arg("ZeroBits", "0x0", "in"),
            dict(arg("RegionSize", "0x7fbff1e8", "out"), post_call={"raw": "0x2000"}),
            arg("AllocationType", "0x3000", "in"), arg("Protect", "0x4", "in")])
        self.assertEqual(calls[5]["payload"]["arguments"], [
            process, base, dict(arg("RegionSize", "0x7fbff1e8", "out"), post_call={"raw": "0x1000"}),
            arg("NewProtection", "0x40", "in"),
            dict(arg("OldProtection", "0x7fbff1f0", "out"), post_call={"raw": "0x4"})])
        self.assertEqual(calls[6]["payload"]["arguments"], [
            handle_arg("ThreadHandle", "0x88"),
            dict(arg("PreviousSuspendCount", "0x7fbff200", "out"), post_call={"raw": "0x1"})])
        self.assertEqual(calls[7]["payload"]["arguments"], [
            process, arg("BaseAddress", "0x7fbff1e0", "out"), arg("RegionSize", "0x7fbff1e8", "out"),
            arg("FreeType", "0x8000", "in")])
        self.assertEqual({seq: handle_objects(calls[seq]) for seq in (4, 5, 6, 7)},
                         {4: {"ProcessHandle": None}, 5: {"ProcessHandle": None}, 6: {"ThreadHandle": None},
                          7: {"ProcessHandle": None}})
        self.assertEqual(counts["missing"], 0)
        self.assertEqual(self.raw_lines(b'"NtAllocateVirtualMemory"')[0],
                         b'{"seq":4,"event":"syscall.call","context":{"process_id":"p1","thread_id":"t1",'
                         b'"phase":"init","entered_from":{"kind":"system"}},"payload":{"symbol":"NtAllocateVirtualMemory",'
                         b'"arguments":[{"name":"ProcessHandle","raw":"0xffffffffffffffff","decoded":{"type":"handle"},'
                         b'"direction":"in"},{"name":"BaseAddress","raw":"0x7fbff1e0","direction":"out",'
                         b'"post_call":{"raw":"0x25996cb0000"}},{"name":"ZeroBits","raw":"0x0","direction":"in"},'
                         b'{"name":"RegionSize","raw":"0x7fbff1e8","direction":"out","post_call":{"raw":"0x2000"}},'
                         b'{"name":"AllocationType","raw":"0x3000","direction":"in"},'
                         b'{"name":"Protect","raw":"0x4","direction":"in"}],"return":{"raw":"0x0"}}}\n')
        with self.subTest(name="out value no return"):
            _, lines = self.convert(guest_run(syscall_ev("NtAllocateVirtualMemory", by="service", args=alloc_args,
                                                         out={"BaseAddress": "0x25996cb0000", "RegionSize": "0x2000"})))
            payload = {line["seq"]: line for line in self.events_of(lines, "syscall.call")}[4]["payload"]
            self.assertEqual(list(payload), ["symbol", "arguments"])
            self.assertEqual(payload["arguments"][1], arg("BaseAddress", "0x7fbff1e0", "out"))
            self.assertEqual(payload["arguments"][3], arg("RegionSize", "0x7fbff1e8", "out"))

    def test_87_out_values_not_ledger(self):
        """핸들 밖 out 값은 이름 장부·object 에 안 들어가고 장부의 핸들도 안 지움 (H06 계획 시험 87)."""
        key_name = "\\REGISTRY\\MACHINE\\SOFTWARE\\H06"
        open_name = "\\REGISTRY\\MACHINE\\SOFTWARE\\Classes"
        value_args = ["0x1", "0x7fbffb90", "0x0", "0x1", "0x25996d7d590", "0x74"]
        counts, calls = self.calls(
            syscall_ev("NtCreateKey", args=["0x7fbff500", "0xf003f", "0x7fbff3f0", "0x0", "0x0", "0x1", "0x7fbff510"],
                       obj_root="0x0", obj_name=key_name, obj_attr="0x240",
                       out={"KeyHandle": "0x4", "Disposition": "0x1"}),                                       # 4
            syscall_ev("NtSetValueKey", args=value_args),                                                     # 5
            syscall_ev("NtSetValueKey", args=["0x4"] + value_args[1:]),                                       # 6
            syscall_ev("NtOpenKey", args=["0x7fbff438", "0x20019", "0x7fbff3f0", "0x0"],
                       obj_root="0x0", obj_name=open_name, obj_attr="0x240", out={"KeyHandle": "0x1000"}),   # 7
            syscall_ev("NtAllocateVirtualMemory", by="service",
                       args=["0xffffffffffffffff", "0x7fbff1e0", "0x0", "0x7fbff1e8", "0x3000", "0x4"],
                       out={"BaseAddress": "0x25996cb0000", "RegionSize": "0x1000"}),                       # 8
            syscall_ev("NtQueryValueKey", args=["0x1000", "0x7fbffb90", "0x2", "0x7fbff000", "0x100", "0x7fbff100"]))  # 9
        key, classes = {"type": "key", "name": key_name}, {"type": "key", "name": open_name}
        self.assertEqual({seq: handle_objects(calls[seq]) for seq in range(4, 10)},
                         {4: {"KeyHandle": key}, 5: {"KeyHandle": None}, 6: {"KeyHandle": key},
                          7: {"KeyHandle": classes}, 8: {"ProcessHandle": None}, 9: {"KeyHandle": classes}})
        self.assertEqual(calls[4]["payload"]["arguments"][0]["post_call"],
                         {"raw": "0x4", "decoded": {"type": "handle", "object": key}})
        self.assertEqual(calls[4]["payload"]["arguments"][6],
                         dict(arg("Disposition", "0x7fbff510", "out"), post_call={"raw": "0x1"}))
        self.assertEqual(calls[5]["payload"]["arguments"][0], handle_arg("KeyHandle", "0x1"))
        self.assertEqual(calls[9]["payload"]["arguments"][0], object_arg("KeyHandle", "0x1000", "key", open_name))
        self.assertEqual(counts["missing"], 0)


class ChildTargetTest(ExportCase):
    """97 · 98 · 99 — 자식 image_map target · run.end 루트 종료 코드 (W01)."""

    def test_97_child_image_map_target(self):
        # rN09b_rv1 4394ebfd9149 seq 9080 · 9081 · 12176 · 12177 을 줄인 사슬
        child_ids = {key: CHILD_CMD[key] for key in ("pid", "tid")}
        grandchild_pid = "0x4004"
        rip = "0x1801627d2"
        events = [START, EXE_MAP, NTDLL_MAP,
                  dict(EXE_MAP, **IDS, target={"pid": child_ids["pid"]}),
                  dict(NTDLL_MAP, **IDS, target={"pid": child_ids["pid"]}),
                  syscall_ev("NtCreateUserProcess", args=CHILD_UP, child=CHILD_CMD,
                             out={"ProcessHandle": "0x230", "ThreadHandle": "0x234"}),
                  syscall_ev("NtClose", ids=child_ids, rip=rip),
                  dict(EXE_MAP, **child_ids, target={"pid": grandchild_pid}),
                  dict(NTDLL_MAP, **child_ids, target={"pid": grandchild_pid}),
                  ev("process_exit", IDS, status="0x00000000"), ev("run_end", IDS, exit=0)]
        counts, lines = self.convert(numbered(events))
        modules = self.events_of(lines, "module.load")
        self.assertEqual([line["context"]["process_id"] for line in modules],
                         ["p1", "p1", "p2", "p2", "p3", "p3"])
        self.assertEqual(len(modules), sum(event["ev"] == "image_map" for event in events))
        create, child_call = self.events_of(lines, "syscall.call")
        self.assertEqual(rip_cells(child_call), (rip, False, "system"))
        self.assertEqual(child_call["context"]["process_id"], "p2")
        self.assertEqual(handle_objects(create)["ProcessHandle"]["id"], modules[2]["context"]["process_id"])
        self.assertEqual(counts["missing"], 0)

    def test_98_bad_image_map_target(self):
        for target in ("0x3004", {}, {"pid": 5}, {"pid": "zz"}):
            with self.subTest(target=target):
                events = [START, EXE_MAP, NTDLL_MAP, dict(NTDLL_MAP, **IDS, target=target),
                          syscall_ev("NtClose", rip="0x1801627d2"),
                          ev("process_exit", IDS, status="0x00000000"), ev("run_end", IDS, exit=0)]
                counts, lines = self.convert(numbered(events))
                self.assertEqual(self.events_of(lines, "module.load")[-1]["context"]["process_id"], "p1")
                self.assertEqual(rip_cells(self.events_of(lines, "syscall.call")[0]),
                                 ("0x1801627d2", False, "system"))
                self.assertEqual(counts["missing"], 0)

    def test_99_run_end_root_exit(self):
        root_exit = ev("process_exit", IDS, status="0x00000000")
        child_exit = ev("process_exit", P2, status="0x00000001")
        cases = (("root first", [root_exit, child_exit], "guest_exit", "0x0"),  # 고치기 전이면 0x1
                 ("child only", [child_exit], "execution_error", None),
                 ("legacy", [ev("process_exit", status="0x00000003")], "guest_exit", "0x3"),
                 ("child first", [child_exit, root_exit], "guest_exit", "0x0"))
        for name, exits, reason, code in cases:
            with self.subTest(name=name):
                events = [START, syscall_ev("NtClose"), *exits, ev("run_end", IDS, exit=0)]
                _, lines = self.convert(numbered(events))
                self.assertEqual(self.events_of(lines, "run.end")[0]["payload"],
                                 {"reason": reason, "exit_code": code})


class RoundTest(ExportCase):
    """61 ~ 65 · 93 — 회차 하위 명령 round (계획 BK ~ BX · M01)."""

    # @brief pfuzzer 출력 폴더를 만들고 원본 안 출력은 거부한다.
    # @note 우리 시험 (431): pfuzzer 출력 폴더를 만들고 원본 안 출력은 거부한다.
    def test_pfuzzer_output_boundaries(self):
        """pfuzzer 출력 폴더를 만들고 원본 안 출력은 거부한다."""

        with tempfile.TemporaryDirectory() as root:
            round_dir, out = os.path.join(root, "round"), os.path.join(root, "out")
            sample = os.path.join(round_dir, "pfuzzer", "a" * 64)
            event_export.make_out_dirs(out, [sample])
            self.assertEqual(os.listdir(out), ["pfuzzer"])
            self.assertFalse(event_export.out_dir_ok(os.path.join(sample, "export"), round_dir))
            self.assertFalse(event_export.out_dir_ok(os.path.join(round_dir, "pfuzzer"), round_dir))


    def test_93_round_api_table(self):
        """풀 자식에 API 표 전달·기본 표 한 번 읽기·표 오류 (M01 · MD1)."""
        data = guest_run(acall("kernel32.dll!Sleep", "0x140001000", ["0x3e8"] + ["0x0"] * 7), ret(4, "0x0"))
        for name in "abc":
            self.sample("normal", name * 64, data)
        small = self.write_in(("\t".join(event_export.API_ARGS_HEAD) +
                               "\nGetTickCount\t1\tX\tDWORD\tin\t32\n").encode("ascii"), "api.tsv")  # Sleep 없음
        target = self.path("o1")
        code, out, err = self.run_round(target, "--jobs", "2", "--api-args-table", small)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"samples 3 · ok 3 · error 0 · skipped 0 · wrote 18 → {target}\n")
        self.assert_round_api_arguments(target, False)
        with mock.patch.object(event_export, "load_api_args_table", wraps=event_export.load_api_args_table) as spy:
            code, _, err = self.run_round(self.path("o2"), "--jobs", "1")
        self.assertEqual((code, err, spy.call_count), (0, "", 1))
        self.assert_round_api_arguments(self.path("o2"), True)  # 기본 표에 Sleep (MD6)
        target = self.path("o3")
        result = self.run_round(target, "--api-args-table", self.path("none.tsv"))
        self.assert_round_exit2(result)
        self.assertIn("api args table", result[2])
        self.assertFalse(os.path.lexists(target))

    def assert_round_api_arguments(self, target, present):
        """NtClose 를 제외한 api.call 줄만 표 전달 확인 (M01 시험 93)."""
        for name in "abc":
            with open(os.path.join(target, "normal", f"{name * 64}.jsonl"), encoding="utf-8") as file:
                calls = [line for line in map(json.loads, file) if line["event"] == "api.call"]
            self.assertEqual(len(calls), 1)
            self.assertEqual("arguments" in calls[0]["payload"], present)
            if present:
                self.assertEqual(calls[0]["payload"]["arguments"], [arg("dwMilliseconds", "0x3e8", "in")])

    def sample(self, set_name, name, data, meta=True):
        """가짜 회차 runs/round01/<set>/<name>/ — data 가 있으면 events.jsonl · meta 면 meta.json → 폴더 경로."""
        folder = os.path.join("runs", "round01", set_name, name)
        os.makedirs(self.path(folder))
        if data is not None:
            self.write_in(data, os.path.join(folder, "events.jsonl"))
        if meta:
            self.write_in(b"{}", os.path.join(folder, "meta.json"))  # 있나만 봄
        return self.path(folder)

    def run_round(self, out_dir, *extra, round_no="01"):
        """임시 runs 의 회차 하나에 round 를 돌림 → (종료 코드, 표준 출력, 표준 오류)."""
        return run("round", "--round", round_no, "--runs-root", self.path("runs"), "--out-dir", out_dir, *extra)

    def tree(self, folder):
        """폴더 아래 모든 일반 파일 → {상대 경로: 바이트}."""
        files = {}
        for top, _, names in os.walk(folder):
            for name in names:
                with open(os.path.join(top, name), "rb") as file:
                    files[os.path.relpath(os.path.join(top, name), folder)] = file.read()
        return files

    def listing(self, folder):
        """폴더 아래 모든 폴더·파일 상대 경로 (차례대로)."""
        found = []
        for top, folders, names in os.walk(folder):
            found += [os.path.relpath(os.path.join(top, name), folder) for name in folders + names]
        return sorted(found)

    def example(self):
        """레포 보기 example.json 바이트 (run_start.exe 이름 test)."""
        with open(os.path.join(RAW_DIR, "example.json"), "rb") as file:
            return file.read()

    def assert_round_exit2(self, result):
        """종료 2 · 표준 출력 빈 것 · 표준 오류 `event_export: ` 한 줄 · Traceback 없음."""
        code, out, err = result
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.splitlines()), 1)
        self.assertTrue(err.startswith("event_export: "))
        self.assertNotIn("Traceback", err)

    def failing_round(self):
        """62 재료 — normal 에 건너뜀·실패 폴더 다섯 + 목록 밖 파일·링크, DIR 에 옛 출력 둘 → DIR."""
        good = guest_run()
        self.sample("normal", "1" * 64, good, meta=False)
        self.sample("normal", "2" * 64, None)
        linked = self.sample("normal", "3" * 64, None)
        os.symlink(self.write_in(good, "real.jsonl"), os.path.join(linked, "events.jsonl"))
        self.sample("normal", "4" * 64, numbered([ev("phase", fn="X", status="0x0"), START]))
        self.sample("normal", "not-a-sha", good)
        set_dir = os.path.dirname(linked)
        self.write_in(b"x", os.path.join(set_dir, "plain.txt"))
        os.symlink(os.path.join(set_dir, "1" * 64), os.path.join(set_dir, "5" * 64))
        os.makedirs(self.path(os.path.join("o", "normal")))
        for digit in "12":
            self.write_in(b"old\n", os.path.join("o", "normal", f"{digit * 64}.jsonl"))
        return self.path("o")

    def test_61_round_bytes(self):
        normal = self.sample("normal", "a" * 64, self.example())
        malware = self.sample("malware", SHA, NO_PROCESS)
        target = self.path("o")
        code, out, err = self.run_round(target, "--jobs", "1")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"samples 2 · ok 2 · error 0 · skipped 0 · wrote 386 → {target}\n")
        files = self.tree(target)
        alone = ((normal, os.path.join("normal", f"{'a' * 64}.jsonl"), ("--run-id", "a" * 64)),
                 (malware, os.path.join("malware", f"{SHA}.jsonl"), ()))
        for index, (source, name, extra) in enumerate(alone):
            single = self.path(f"alone{index}.jsonl")
            self.assertEqual(run("convert", os.path.join(source, "events.jsonl"), single, *extra)[0], 0)
            with open(single, "rb") as file:
                self.assertEqual(files[name], file.read())
        expected = ("sha256,set,result,read,wrote,bad,cut,missing,unknown,after_end,unconverted,note\n"
                    f"{'a' * 64},normal,ok,394,384,0,0,0,0,0,10,\n"
                    f"{SHA},malware,ok,8,2,0,0,0,0,0,6,\n")
        self.assertEqual(files["export.csv"], expected.encode("ascii"))
        self.assertEqual(sorted(os.listdir(target)), ["export.csv", "malware", "normal"])
        self.assertEqual([name for name in files if name.endswith(".tmp")], [])

    def test_62_skip_and_error(self):
        target = self.failing_round()
        code, out, err = self.run_round(target, "--jobs", "1")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"samples 5 · ok 0 · error 3 · skipped 2 · wrote 0 → {target}\n")
        with open(os.path.join(target, "export.csv"), newline="", encoding="utf-8") as file:
            rows = list(csv.reader(file))
        self.assertEqual(rows[0], "sha256,set,result,read,wrote,bad,cut,missing,unknown,after_end,unconverted,note"
                                  .split(","))
        expected = [("1" * 64, "skipped", "no meta.json"), ("2" * 64, "error", "cannot open input"),
                    ("3" * 64, "error", "cannot open input"), ("4" * 64, "error", "first kept event is not run_start"),
                    ("not-a-sha", "skipped", "bad folder name")]
        self.assertEqual(len(rows), 1 + len(expected))
        for row, (sha, result, note) in zip(rows[1:], expected):
            with self.subTest(sha=sha):
                self.assertEqual(row[:11], [sha, "normal", result] + [""] * 8)
                if result == "skipped":
                    self.assertEqual(row[11], note)
                else:
                    self.assertTrue(row[11].startswith(note), row[11])
        self.assertEqual(os.listdir(os.path.join(target, "normal")), [])  # 옛 출력 둘도 지워짐
        self.assertEqual(sorted(os.listdir(target)), ["export.csv", "normal"])  # malware 샘플 없음 → 폴더 없음

    def test_63_jobs_and_rerun(self):
        self.sample("normal", "a" * 64, self.example())
        self.sample("normal", "b" * 64, guest_run(ev("entry", IDS, addr="0x140001000")))
        self.sample("normal", "c" * 64, NO_PROCESS_MAP)
        self.sample("malware", SHA, NO_PROCESS)
        self.sample("malware", "d" * 64, guest_run())
        trees = []
        for name, jobs in (("o1", "1"), ("o3", "3"), ("o1", "1")):
            code, _, err = self.run_round(self.path(name), "--jobs", jobs)
            self.assertEqual((code, err), (0, ""))
            trees.append(self.tree(self.path(name)))
        self.assertEqual(len(trees[0]), 6)  # export.csv + normal 셋 + malware 둘
        self.assertEqual(trees[1], trees[0])
        self.assertEqual(trees[2], trees[0])

    def test_64_args_table(self):
        data = guest_run(syscall_ev("NtCreateFile", args=["0x1"] * 11), ev("phase", IDS, fn="X", status="0x0"))
        for name in "abc":
            self.sample("normal", name * 64, data)
        outputs = [os.path.join("normal", f"{name * 64}.jsonl") for name in "abc"]
        small = self.write_in(f"{TABLE_HEAD}\nNtFoo\t1\tFlag\tBOOLEAN\tin\t8\n".encode("ascii"), "small.tsv")
        target = self.path("o1")
        code, out, _ = self.run_round(target, "--jobs", "2", "--args-table", small)  # 풀 길 — 자식도 그 표
        self.assertEqual((code, out), (0, f"samples 3 · ok 3 · error 0 · skipped 0 · wrote 18 → {target}\n"))
        files = self.tree(target)
        self.assertEqual([b'"arguments"' in files[name] for name in outputs], [False] * 3)
        with mock.patch.object(event_export, "load_args_table", wraps=event_export.load_args_table) as spy:
            code, _, _ = self.run_round(self.path("o2"), "--jobs", "1")
        self.assertEqual((code, spy.call_count), (0, 1))
        files = self.tree(self.path("o2"))
        self.assertEqual([b'"arguments"' in files[name] for name in outputs], [True] * 3)
        target = self.path("o3")
        result = self.run_round(target, "--args-table", self.path("none.tsv"))
        self.assert_round_exit2(result)
        self.assertIn("args table", result[2])
        self.assertFalse(os.path.lexists(target))

    def test_65_bad_dirs(self):
        self.sample("normal", "a" * 64, guest_run())
        afile = self.write_in(b"x", "afile")
        round_dir = self.path(os.path.join("runs", "round01"))
        before = self.listing(round_dir)
        inside = "out-dir is the round folder or inside a set folder: "
        set_path = os.path.join(round_dir, "normal", "x")
        missing = os.path.join(self.path("runs"), "round02")
        cases = {"no round": ("02", self.path("o_none"), f"no round folder: {missing}"),
                 "round folder": ("01", round_dir, inside + round_dir),
                 "set path": ("01", set_path, inside + set_path),
                 "plain file": ("01", afile, f"cannot make output folder: {afile} (File exists)")}
        for name, (round_no, target, message) in cases.items():
            with self.subTest(name=name):
                result = self.run_round(target, "--jobs", "1", round_no=round_no)
                self.assert_round_exit2(result)
                self.assertEqual(result[2], f"event_export: {message}\n")
        self.assertFalse(os.path.lexists(self.path("o_none")))
        self.assertFalse(os.path.lexists(set_path))
        self.assertEqual(self.listing(round_dir), before)
        code, out, _ = self.run_round(os.path.join(round_dir, "export"))
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("samples 1 · ok 1 · error 0 · skipped 0 · wrote "), out)


class RawExampleTest(ExportCase):
    """18 — 레포 보기 둘 (event_schema/raw_examples)."""

    def convert_example(self, name):
        """레포 보기 하나를 바꿈 → (표준 출력, 출력 바이트 줄, 출력 사전 줄)."""
        target = self.path("out.jsonl")
        code, out, err = run("convert", os.path.join(RAW_DIR, name), target)
        self.assertEqual((code, err), (0, ""))
        with open(target, "rb") as file:
            raw_lines = file.read().splitlines(keepends=True)
        return out, raw_lines, [json.loads(line) for line in raw_lines]

    def test_18_example(self):
        out, raw_lines, lines = self.convert_example("example.json")
        self.assertEqual(len(lines), 384)
        by_seq = dict(zip((line["seq"] for line in lines), raw_lines))
        for seq, expected in EXAMPLE_LINES.items():
            self.assertEqual(by_seq[seq], expected)
        loads = self.events_of(lines, "module.load")
        self.assertEqual([load["payload"]["module_id"] for load in loads], [f"m{n}" for n in range(1, 9)])
        self.assertEqual([load["seq"] for load in loads[:2]], [5, 6])
        self.assertEqual(len(self.events_of(lines, "thread.execute")), 1)
        self.assertEqual(sum("arguments" in line["payload"] for line in lines), 215)  # 계획 E06 :152
        arguments = [cell for line in lines for cell in line["payload"].get("arguments", ())]
        self.assertEqual((sum("decoded" in cell for cell in arguments), sum("post_call" in cell for cell in arguments)),
                         (184, 0))  # 핸들 칸 (계획 E09 — example.json 엔 out 칸이 없음)
        target = self.path("out.jsonl")
        self.assertEqual(out, "read 394 · wrote 384 · bad 0 · cut 0 · missing 0 · unknown 0 · after_end 0"
                              f" · unconverted 10 → {target}\n")

    def test_18_notepad(self):
        _, _, lines = self.convert_example("event_notepad.json")
        self.assertEqual(len(lines), 164)
        self.assertEqual(lines[0]["run_id"], "Notepad")
        self.assertEqual(len(self.events_of(lines, "module.load")), 4)
        self.assertEqual(self.events_of(lines, "thread.execute"), [])
        self.assertEqual(lines[-1], {"seq": 172, "event": "run.end", "context": None,
                                     "payload": {"reason": "execution_error", "exit_code": None,
                                                 "stopped_reason": "CALL_PROMISE"}})  # 원본 stop (ED45)


class ZstExportTest(ExportCase):
    """압축 로그의 회차·단일 내보내기 (368b)."""

    sample = RoundTest.sample
    run_round = RoundTest.run_round
    tree = RoundTest.tree

    # @brief 진짜 압축 바이트를 만든다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑧·⑨ 재료.
    def packed(self, data):
        """zstd로 원문을 싼 바이트."""
        return subprocess.run(event_export.round_runner.PACK_CMD, input=data,
                              stdout=subprocess.PIPE, check=True).stdout

    # @brief 회차 내보내기의 파일과 표준 출력을 비교한다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑧.
    def test_round_zst_same_bytes(self):
        """원문 회차와 압축 회차의 JSONL·CSV가 같다."""
        for name, data in (("a" * 64, guest_run()), ("b" * 64, guest_run() + b'{"seq":99')):
            folder = self.sample("normal", name, data)
            target = folder.replace("round01", "round02")
            os.makedirs(target)
            self.write_in(self.packed(data), os.path.relpath(os.path.join(target, "events.jsonl.zst"), self.root))
            self.write_in(b"{}", os.path.relpath(os.path.join(target, "meta.json"), self.root))
        first, second = self.path("out1"), self.path("out2")
        code1, out1, err1 = self.run_round(first, "--jobs", "1")
        code2, out2, err2 = self.run_round(second, "--jobs", "1", round_no="02")
        self.assertEqual((code1, err1, code2, err2), (0, "", 0, ""))
        self.assertEqual(self.tree(first), self.tree(second))
        self.assertEqual(out1.split(" → ")[0], out2.split(" → ")[0])

    # @brief 단일 입력의 세 경로와 압축 실패를 확인한다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑨.
    def test_convert_zst(self):
        """직접 압축 이름·원문 이름의 대체 읽기와 실패 정리."""
        data = guest_run()
        raw = self.write_in(data, "raw.jsonl")
        packed = self.write_in(self.packed(data), "events.jsonl.zst")
        results = []
        for index, source in enumerate((raw, packed, packed[:-4])):
            target = self.path(f"out{index}.jsonl")
            code, out, err = run("convert", source, target)
            self.assertEqual((code, err), (0, ""))
            with open(target, "rb") as file:
                results.append((file.read(), out.split(" → ")[0]))
        self.assertEqual(results, [results[0]] * len(results))
        broken = self.write_in(self.packed(data)[:-3], "broken.zst")
        target = self.path("broken.jsonl")
        code, _, err = run("convert", broken, target)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("event_export: cannot unpack input: "))
        self.assertFalse(os.path.lexists(target))
        self.assertFalse(any(".tmp" in name for name in os.listdir(self.root)))


if __name__ == "__main__":
    unittest.main()
