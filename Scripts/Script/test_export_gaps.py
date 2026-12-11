#!/usr/bin/env python3
"""export_gaps 시험 — 임시 DIR 에 export.csv 와 v1 파일을 만들어 줄 수·빈칸 셈·종료 코드를 본다.

python3 -B -m unittest discover -s Script -p 'test_export_gaps.py' -v
"""

import contextlib
import copy
import csv
import io
import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import event_export  # noqa: E402
import export_gaps  # noqa: E402
import syscall_args_table  # noqa: E402

RAW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "event_schema", "raw_examples")
A = "a" * 64
SHA = "072410494ccf5227297dcc0cdbff5ce815709177d74e9b3681ea226c9d3d1cfc"
SELF = "0xffffffffffffffff"
FAIL = "0xc0000034"
# 작은 인자표 (지시서 — event_export.load_args_table 검사도 통과하는 꼴)
TABLE_ROWS = (("NtOpenKey", "1", "KeyHandle", "PHANDLE", "out", "64"),
              ("NtOpenKey", "2", "ObjectAttributes", "POBJECT_ATTRIBUTES", "in", "64"),
              ("NtClose", "1", "Handle", "HANDLE", "in", "64"),
              ("NtUnmapViewOfSection", "1", "ProcessHandle", "HANDLE", "in", "64"),
              ("NtUnmapViewOfSection", "2", "BaseAddress", "PVOID", "in", "64"),
              ("NtCreateUserProcess", "1", "ProcessHandle", "PHANDLE", "out", "64"),
              ("NtDelayExecution", "1", "Alertable", "BOOLEAN", "in", "8"))
# 기대 글 — 도구 상수를 불러 쓰지 않고 계획 :67·:75-95 에서 옮겨 적음
L_NAMES = ("run.start", "run.end", "module.load", "thread.execute", "api.call", "syscall.call",
           "module.unload", "run.unsupported", "api.resolve", "process.start", "thread.create",
           "guest.exception", "module.tls_callback", "memory.read", "memory.write",
           "memory.written_code_execute", "thread.exit", "cpu.special_instruction",
           "env.peb_access", "env.teb_access", "env.kuser_shared_read")
G_ROWS = ("G01,run.start,payload.root_process,line",
          "G02,run.start,payload.root_process.image_path,line",
          "G03,run.start,payload.root_process.command_line,line",
          "G04,run.end,(raw run_end),line",
          "G05,run.end,payload.exit_code,line",
          "G06,module.load,payload.path,line",
          "G07,thread.execute,(extra thread),thread",
          "G08,api.call,payload.arguments,line",
          "G09,api.call,payload.return,line",
          "G10,syscall.call,context.code_location.va,line",
          "G11,syscall.call,payload.direct,line",
          "G12,syscall.call,payload.arguments,line",
          "G13,syscall.call,payload.return,line",
          "G14,syscall.call,arguments[out].post_call,arg",
          "G15,syscall.call,arguments[HANDLE].decoded,arg",
          "G16,syscall.call,arguments[PHANDLE].post_call.decoded,arg",
          "G17,syscall.call,arguments[text nonnull].decoded,arg",
          "G18,syscall.call,NtUnmapViewOfSection*.BaseAddress.decoded.region,line",
          "G19,syscall.call,NtCreateUserProcess.ProcessHandle.post_call.decoded.object,line",
          "G20,module.unload,(self unmap of module base),line",
          "G21,api.resolve,(GetProcAddress* api.call arguments),line",
          "G22,syscall.call,arguments[HANDLE real].decoded.object,arg",
          "G23,syscall.call,arguments[PHANDLE].post_call.decoded.object,arg")
# 시험 1 의 G 기대 (total, empty, samples) — 시험 2 는 total 이 같고 G09·G13 만 빈칸이 남음
EMPTY_GAPS = {"G01": (1, 0, 0), "G02": (1, 1, 1), "G03": (1, 1, 1), "G04": (1, 1, 1), "G05": (1, 1, 1),
              "G06": (1, 1, 1), "G07": (1, 1, 1), "G08": (2, 2, 1), "G09": (2, 1, 1), "G10": (7, 7, 1),
              "G11": (7, 7, 1), "G12": (5, 1, 1), "G13": (7, 1, 1), "G14": (2, 2, 1), "G15": (2, 2, 1),
              "G16": (2, 2, 1), "G17": (1, 1, 1), "G18": (1, 1, 1), "G19": (1, 1, 1), "G20": (1, 1, 1),
              "G21": (1, 1, 1), "G22": (1, 1, 1), "G23": (2, 2, 1)}
EMPTY_EVENTS = {"run.start": (1, 1), "run.end": (1, 1), "module.load": (1, 1), "thread.execute": (1, 1),
                "api.call": (2, 1), "syscall.call": (7, 1)}


# ---------------------------------------------------------------- 재료 줄

def ctx(thread):
    """C(t) — 프로세스 p1 의 스레드 하나."""
    return {"process_id": "p1", "thread_id": thread}


def line(event, context, payload):
    """v1 줄 사전 하나."""
    return {"event": event, "context": context, "payload": payload}


def arg(name, raw, direction="in"):
    """인자 칸 하나."""
    return {"name": name, "raw": raw, "direction": direction}


def syscall(symbol, arguments=None, status="0x0", thread="t1"):
    """syscall.call 줄 — arguments·status 가 None 이면 그 칸이 없음."""
    payload = {"symbol": symbol}
    if arguments is not None:
        payload["arguments"] = arguments
    if status is not None:
        payload["return"] = {"raw": status}
    return line("syscall.call", ctx(thread), payload)


def start():
    """run.start — 주 스레드 p1·t1 만 든 root_process."""
    return line("run.start", None, {"root_process": {"process_id": "p1", "main_thread_id": "t1"}})


def load(base):
    """module.load — path 없음."""
    payload = {"module_id": "m1", "base": base, "module_name": "a.dll", "image_size_bytes": 4096}
    return line("module.load", {"process_id": "p1"}, payload)


def unmap(base, status="0x0"):
    """자기 프로세스 NtUnmapViewOfSection 줄."""
    return syscall("NtUnmapViewOfSection", [arg("ProcessHandle", SELF), arg("BaseAddress", base)], status)


def handle(kind):
    """핸들 decoded 사전."""
    return {"type": "handle", "object": {"type": kind}}


def sample_e():
    """샘플 E (13 줄) — 칸이 빈 줄들."""
    return [start(), load("0x10000"),
            line("thread.execute", ctx("t1"), {"execution_address": "0x10100"}),
            line("api.call", ctx("t1"), {"callee": {"symbol": "GetProcAddress"}}),
            line("api.call", ctx("t1"), {"callee": {"symbol": "Sleep"}, "return": {"raw": "0x0"}}),
            syscall("NtOpenKey", [arg("KeyHandle", "0x7ff000", "out"), arg("ObjectAttributes", "0x7ff100")]),
            syscall("NtClose", [arg("Handle", "0x40")]),
            unmap("0x10000"),
            syscall("NtCreateUserProcess", [arg("ProcessHandle", "0x7ff200", "out")]),
            syscall("NtTerminateProcess", None, None),
            syscall("NtDelayExecution"),
            syscall("NtYieldExecution", thread="t2"),
            line("run.end", None, {"reason": "execution_error", "exit_code": None})]


def fill_syscalls(lines):
    """샘플 F 몫 — E 의 syscall 일곱 줄 (5 ~ 11) 에 칸을 채움."""
    for syscall_line in lines[5:12]:
        syscall_line["context"]["code_location"] = {"va": "0x10300"}
        syscall_line["payload"]["direct"] = False
    key_handle, attributes = lines[5]["payload"]["arguments"]
    key_handle["post_call"] = {"raw": "0x44", "decoded": handle("key")}
    attributes["decoded"] = {"type": "object_attributes", "object_name": "\\Registry\\Machine\\X"}
    lines[6]["payload"]["arguments"][0]["decoded"] = handle("key")
    process, base = lines[7]["payload"]["arguments"]
    process["decoded"] = handle("process")
    base["decoded"] = {"type": "pointer", "region": {"base": "0x10000", "size": 4096}}
    lines[8]["payload"]["arguments"][0]["post_call"] = {"raw": "0x48", "decoded": handle("process")}
    lines[10]["payload"]["arguments"] = [arg("Alertable", "0x0")]


def sample_f():
    """샘플 F (15 줄) — E 에 칸을 채우고 t2 thread.execute · module.unload 두 줄을 더함."""
    lines = copy.deepcopy(sample_e())
    lines[0]["payload"]["root_process"].update(image_path="C:\\a.exe", command_line="a.exe")
    lines[1]["payload"]["path"] = "C:\\a.dll"
    lines[3]["payload"]["arguments"] = [{"name": "hModule", "raw": "0x10000"},
                                        {"name": "lpProcName", "raw": "0x10200"}]
    lines[4]["payload"]["arguments"] = [{"name": "dwMilliseconds", "raw": "0x0"}]
    fill_syscalls(lines)
    lines[12]["payload"]["exit_code"] = "0x0"
    lines.insert(8, line("module.unload", ctx("t1"), {"module_id": "m1", "base": "0x10000"}))
    lines.insert(3, line("thread.execute", ctx("t2"), {"execution_address": "0x10400"}))
    return lines


def sample_g():
    """샘플 G (6 줄) — 실패 줄들."""
    return [start(), load("0x20000"),
            syscall("NtOpenKey", [arg("KeyHandle", "0x7ff000", "out"), arg("ObjectAttributes", "0x7ff100")], FAIL),
            syscall("NtCreateUserProcess", [arg("ProcessHandle", "0x7ff200", "out")], FAIL),
            unmap("0x20000", FAIL),
            line("run.end", None, {"reason": "execution_error", "exit_code": None})]


def sample_h():
    """샘플 H (4 줄) — module.load 보다 앞선 성공 뷰 떼기."""
    return [start(), unmap("0x30000"), load("0x30000"),
            line("run.end", None, {"reason": "guest_exit", "exit_code": "0x0"})]


def sample_k():
    """샘플 K (파일 줄 10) — 깨진 줄 넷 · 빈 줄 · 모르는 이벤트 · 꼴 틀린 칸 둘."""
    resolve = {"callee": {"symbol": "GetProcAddress"}, "arguments": {"a": 1}, "return": {"raw": "0x1"}}
    create = {"symbol": "NtCreateUserProcess", "arguments": [arg("ProcessHandle", "0x7ff200", "out")],
              "return": {"raw": 0}}
    return [start(), b"not json\n", b"[1, 2]\n", {"seq": 1, "context": None, "payload": {}},
            {"seq": 2, "event": "run.end", "context": None, "payload": []}, b"\n",
            line("foo.bar", None, {}), line("api.call", ctx("t1"), resolve),
            line("syscall.call", ctx("t1"), create),
            line("run.end", None, {"reason": "guest_exit", "exit_code": "0x0"})]


def close(raw, decoded):
    """NtClose 줄 — Handle 칸 하나에 decoded."""
    return syscall("NtClose", [dict(arg("Handle", raw), decoded=decoded)])


def open_key(status, post_call=None):
    """NtOpenKey 줄 — KeyHandle out 칸 하나 (post_call 이 None 이면 그 칸 없음)."""
    key_handle = arg("KeyHandle", "0x7ff000", "out")
    if post_call is not None:
        key_handle["post_call"] = post_call
    return syscall("NtOpenKey", [key_handle], status)


def sample_handles():
    """시험 8 재료 (13 줄) — NtClose in 핸들 일곱 (진짜 둘 · 0 · 의사 셋 · 16 진 아님) · NtOpenKey out 핸들 넷."""
    plain = {"type": "handle"}
    closes = [close("0x40", handle("key"))] + [close(raw, plain) for raw in
                                               ("0x44", "0x0", SELF, "0xfffffffffffffffa", "0xfffffffa", "zz")]
    opens = [open_key("0x0", {"raw": "0x48", "decoded": handle("key")}),
             open_key("0x0", {"raw": "0x4c", "decoded": plain}), open_key("0x0"), open_key(FAIL)]
    return [start()] + closes + opens + [line("run.end", None, {"reason": "guest_exit", "exit_code": "0x0"})]


def sample_text():
    """시험 9 재료 (5 줄) — NtOpenKey ObjectAttributes 셋 (널 포인터 · decoded 없음 · 있음)."""
    opens = [syscall("NtOpenKey", [arg("ObjectAttributes", raw)]) for raw in ("0x0", "0x7ff100", "0x7ff200")]
    opens[2]["payload"]["arguments"][0]["decoded"] = {"type": "object_attributes", "object_name": "\\Registry\\X"}
    return [start()] + opens + [line("run.end", None, {"reason": "guest_exit", "exit_code": "0x0"})]


def jsonl(lines):
    """줄 목록 → 파일 바이트 (사전은 한 줄 JSON, 바이트는 그대로)."""
    return b"".join(item if isinstance(item, bytes) else json.dumps(item).encode() + b"\n" for item in lines)


def ok_row(sha, set_name, read, wrote):
    """export.csv ok 행 — 셈 여섯은 0."""
    row = dict(sha256=sha, set=set_name, result="ok", read=read, wrote=wrote, note="")
    row.update({name: "0" for name in event_export.COUNT_NAMES})
    return row


def other_row(sha, result, note):
    """export.csv ok 아닌 행 — 숫자 칸 여덟은 빈 글."""
    row = dict.fromkeys(event_export.ROUND_COLUMNS, "")
    row.update(sha256=sha, set="normal", result=result, note=note)
    return row


def expected_gaps(events, gaps):
    """기대 gaps.csv 글 — events {이벤트: (줄, 샘플)} · gaps {id: (total, empty, samples)} · 없는 것은 0."""
    rows = ["id,event,field,unit,total,empty,samples"]
    names = list(L_NAMES) + sorted(name for name in events if name not in L_NAMES)
    for number, name in enumerate(names, 1):
        count, samples = events.get(name, (0, 0))
        rows.append(f"L{number:02d},{name},,line,{count},,{samples}")
    for row in G_ROWS:
        total, empty, samples = gaps.get(row[:3], (0, 0, 0))
        rows.append(f"{row},{total},{empty},{samples}")
    return "\n".join(rows) + "\n"


def call(main, argv):
    """main(argv) 를 표준 출력·오류를 잡아 부름 → (종료 코드, 표준 출력, 표준 오류)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def run(*argv):
    """export_gaps.main → (종료 코드, 표준 출력, 표준 오류)."""
    return call(export_gaps.main, argv)


# ---------------------------------------------------------------- 시험

class GapsCase(unittest.TestCase):
    """임시 폴더 하나를 쓰는 시험 바탕."""

    def setUp(self):
        """시험마다 새 임시 폴더 + 작은 인자표."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name
        rows = (syscall_args_table.OUT_HEAD,) + TABLE_ROWS
        self.table = self.write(b"".join("\t".join(row).encode() + b"\n" for row in rows), "args.tsv")

    def path(self, name):
        """임시 폴더 안 경로."""
        return os.path.join(self.root, name)

    def write(self, data, name):
        """임시 폴더 안에 바이트를 씀 (폴더도 만듦) → 경로."""
        path = self.path(name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(data)
        return path

    def make_dir(self, name, rows, files):
        """DIR = 임시 폴더/name — export.csv (rows) + files {상대 경로: 줄 목록} → DIR."""
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(event_export.ROUND_COLUMNS)
        for row in rows:
            writer.writerow([row[column] for column in event_export.ROUND_COLUMNS])
        self.write(buffer.getvalue().encode(), os.path.join(name, "export.csv"))
        for relative, lines in files.items():
            self.write(jsonl(lines), os.path.join(name, relative))
        return self.path(name)

    def gaps(self, out_dir, *extra):
        """작은 인자표·jobs 1 로 돌림 → (표준 출력, gaps.csv 글). 종료 0·표준 오류 빈 것도 봄."""
        code, out, err = run(out_dir, "--jobs", "1", "--args-table", self.table, *extra)
        self.assertEqual((code, err), (0, ""))
        with open(os.path.join(out_dir, "gaps.csv"), encoding="utf-8", newline="") as file:
            return out, file.read()

    def tree(self, folder):
        """폴더 아래 모든 일반 파일 → {상대 경로: 바이트}."""
        files = {}
        for top, _, names in os.walk(folder):
            for name in names:
                with open(os.path.join(top, name), "rb") as file:
                    files[os.path.relpath(os.path.join(top, name), folder)] = file.read()
        return files

    def summary(self, out_dir, samples, not_ok, error, lines, bad):
        """기대 표준 출력 한 줄."""
        path = os.path.join(out_dir, "gaps.csv")
        return f"samples {samples} · not_ok {not_ok} · error {error} · lines {lines} · bad {bad} → {path}\n"


class GapsTest(GapsCase):
    """1 ~ 9 — 빈칸 도구 export_gaps (계획 BY ~ CJ · E13 계획 DO ~ DR)."""

    # @brief pfuzzer의 올바른 내보내기 줄을 받는다.
    # @note 우리 시험 (431): pfuzzer의 올바른 내보내기 줄을 받는다.
    def test_pfuzzer_row(self):
        """pfuzzer의 올바른 내보내기 줄을 받는다."""

        row = dict.fromkeys(export_gaps.NUMBERS, "0")
        row.update(set="pfuzzer", sha256="a" * 64)
        self.assertTrue(export_gaps.row_ok(row))


    def test_01_empty_places(self):
        out_dir = self.make_dir("d", [ok_row(A, "normal", "12", "13")], {f"normal/{A}.jsonl": sample_e()})
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 1, 0, 0, 13, 0))
        self.assertEqual(text, expected_gaps(EMPTY_EVENTS, EMPTY_GAPS))
        self.assertEqual(len(text.splitlines()), 45)
        head = text.splitlines()
        self.assertEqual(head[:2], ["id,event,field,unit,total,empty,samples", "L01,run.start,,line,1,,1"])
        self.assertEqual(head[22], "G01,run.start,payload.root_process,line,1,0,0")

    def test_02_filled_places(self):
        out_dir = self.make_dir("d", [ok_row(A, "normal", "15", "15")], {f"normal/{A}.jsonl": sample_f()})
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 1, 0, 0, 15, 0))
        events = dict(EMPTY_EVENTS, **{"thread.execute": (2, 1), "module.unload": (1, 1)})
        gaps = {gap_id: (total, 0, 0) for gap_id, (total, _, _) in EMPTY_GAPS.items()}
        gaps.update(G09=(2, 1, 1), G13=(7, 1, 1))  # 사실 줄 — 넣은 대로
        self.assertEqual(text, expected_gaps(events, gaps))

    def test_03_two_samples(self):
        rows = [ok_row(A, "normal", "5", "6"), ok_row(SHA, "malware", "4", "4")]
        out_dir = self.make_dir("d", rows, {f"normal/{A}.jsonl": sample_g(), f"malware/{SHA}.jsonl": sample_h()})
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 2, 0, 0, 10, 0))
        events = {"run.start": (2, 2), "run.end": (2, 2), "module.load": (2, 2), "syscall.call": (4, 2)}
        gaps = {"G01": (2, 0, 0), "G02": (2, 2, 2), "G03": (2, 2, 2), "G04": (2, 1, 1), "G05": (2, 1, 1),
                "G06": (2, 2, 2), "G10": (4, 4, 2), "G11": (4, 4, 2), "G12": (4, 0, 0), "G13": (4, 0, 0),
                "G15": (2, 2, 2), "G17": (1, 1, 1), "G18": (2, 2, 2)}  # G14·G16·G19·G20 = 실패 줄·앞선 뷰 떼기
        self.assertEqual(text, expected_gaps(events, gaps))

    def bad_rows_dir(self):
        """시험 4 재료 — export.csv 일곱 행 (not_ok 둘 · error 넷 · 셈 하나) → DIR."""
        rows = [other_row("1" * 64, "error", "x"), other_row("2" * 64, "skipped", "no meta.json"),
                ok_row("3" * 64, "normal", "4", "4"), ok_row("4" * 64, "other", "4", "4"),
                ok_row("x", "normal", "4", "4"), ok_row("5" * 64, "normal", "abc", "4"),
                ok_row("6" * 64, "normal", "7", "7")]
        files = {f"other/{'4' * 64}.jsonl": sample_h(), "normal/x.jsonl": sample_h(),
                 f"normal/{'5' * 64}.jsonl": sample_h(), f"normal/{'6' * 64}.jsonl": sample_k()}
        return self.make_dir("d", rows, files)

    def test_04_bad_rows_and_lines(self):
        out_dir = self.bad_rows_dir()
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 5, 2, 4, 5, 4))
        self.assertNotIn("Traceback", out)
        events = {"run.start": (1, 1), "run.end": (1, 1), "api.call": (1, 1), "syscall.call": (1, 1),
                  "foo.bar": (1, 1)}
        gaps = {"G01": (1, 0, 0), "G02": (1, 1, 1), "G03": (1, 1, 1), "G04": (1, 0, 0), "G05": (1, 0, 0),
                "G08": (1, 1, 1), "G09": (1, 0, 0), "G10": (1, 1, 1), "G11": (1, 1, 1), "G12": (1, 0, 0),
                "G13": (1, 0, 0), "G21": (1, 1, 1)}
        self.assertEqual(text, expected_gaps(events, gaps))
        self.assertIn("\nL22,foo.bar,,line,1,,1\nG01,", text)

    def test_05_jobs_same_bytes(self):
        rows = [ok_row(A, "normal", "12", "13"), ok_row("b" * 64, "normal", "15", "15"),
                ok_row("c" * 64, "normal", "5", "6"), ok_row(SHA, "malware", "4", "4"),
                ok_row("d" * 64, "malware", "7", "7")]
        files = {f"normal/{A}.jsonl": sample_e(), f"normal/{'b' * 64}.jsonl": sample_f(),
                 f"normal/{'c' * 64}.jsonl": sample_g(), f"malware/{SHA}.jsonl": sample_h(),
                 f"malware/{'d' * 64}.jsonl": sample_k()}
        out_dir = self.make_dir("d", rows, files)
        before = self.tree(out_dir)
        first = self.gaps(out_dir)
        second = self.gaps(out_dir, "--jobs", "3")  # 뒤 --jobs 가 앞 1 을 덮음
        self.assertEqual(first, second)
        after = self.tree(out_dir)
        self.assertEqual(set(after), set(before) | {"gaps.csv"})
        self.assertEqual({name: data for name, data in after.items() if name != "gaps.csv"}, before)
        self.assertEqual([name for name in after if name.endswith(".tmp")], [])

    def exit2_cases(self):
        """시험 6 재료 — {이름: (DIR, 더 줄 인자, 표준 오류 글)} (서로 다른 DIR)."""
        good = {name: self.make_dir(name, [ok_row(A, "normal", "12", "13")], {f"normal/{A}.jsonl": sample_e()})
                for name in ("g1", "g2")}
        empty = self.path("empty")
        os.makedirs(empty)
        head = self.write(b"sha256,set\n", os.path.join("head", "export.csv"))
        no_table, bad_table = self.path("none.tsv"), self.write(b"syscall\tno\tname\n", "bad.tsv")
        columns = ",".join(event_export.ROUND_COLUMNS)
        return {"no dir": (self.path("none"), (), f"not a folder: {self.path('none')}"),
                "no export.csv": (empty, (), "cannot read export.csv: "
                                  f"{os.path.join(empty, 'export.csv')} (No such file or directory)"),
                "bad header": (self.path("head"), (), f"export.csv header does not start with {columns}: {head}"),
                "no table": (good["g1"], ("--args-table", no_table),
                             f"cannot read args table: {no_table} (No such file or directory)"),
                "bad table": (good["g2"], ("--args-table", bad_table),
                              f"args table header is not syscall no name type direction bits: {bad_table}")}

    def test_06_exit_2(self):
        for name, (out_dir, extra, message) in self.exit2_cases().items():
            with self.subTest(name=name):
                code, out, err = run(out_dir, "--jobs", "1", "--args-table", self.table, *extra)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(len(err.splitlines()), 1)
                self.assertTrue(err.startswith("export_gaps: "))
                self.assertNotIn("Traceback", err)
                self.assertEqual(err, f"export_gaps: {message}\n")
                self.assertFalse(os.path.lexists(os.path.join(out_dir, "gaps.csv")))

    def test_07_after_round(self):
        with open(os.path.join(RAW_DIR, "example.json"), "rb") as file:
            self.write(file.read(), os.path.join("runs", "round01", "normal", A, "events.jsonl"))
        self.write(b"{}", os.path.join("runs", "round01", "normal", A, "meta.json"))
        out_dir = self.path("out")
        argv = ["round", "--round", "01", "--runs-root", self.path("runs"), "--out-dir", out_dir, "--jobs", "1"]
        self.assertEqual(call(event_export.main, argv)[0], 0)
        code, out, err = run(out_dir, "--jobs", "1")  # 기본 인자표 — round 와 같은 표
        self.assertEqual((code, err), (0, ""))
        with open(os.path.join(out_dir, "normal", f"{A}.jsonl"), "rb") as file:
            names = [json.loads(raw)["event"] for raw in file.read().splitlines()]
        with open(os.path.join(out_dir, "gaps.csv"), encoding="utf-8", newline="") as file:
            gaps_rows = list(csv.reader(file))
        with open(os.path.join(out_dir, "export.csv"), encoding="utf-8", newline="") as file:
            wrote = next(csv.DictReader(file))["wrote"]
        self.assertEqual(gaps_rows[1][:5], ["L01", "run.start", "", "line", "1"])
        self.assertEqual({row[1]: int(row[4]) for row in gaps_rows[1:22]},
                         {name: names.count(name) for name in L_NAMES})
        self.assertIn(f" · lines {wrote} · ", out)
        self.assertEqual(len(names), int(wrote))

    def test_08_handle_objects(self):
        out_dir = self.make_dir("d", [ok_row(A, "normal", "13", "13")], {f"normal/{A}.jsonl": sample_handles()})
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 1, 0, 0, 13, 0))
        events = {"run.start": (1, 1), "run.end": (1, 1), "syscall.call": (11, 1)}
        gaps = {"G01": (1, 0, 0), "G02": (1, 1, 1), "G03": (1, 1, 1), "G04": (1, 0, 0), "G05": (1, 0, 0),
                "G10": (11, 11, 1), "G11": (11, 11, 1), "G12": (11, 0, 0), "G13": (11, 0, 0), "G14": (3, 1, 1),
                "G15": (7, 0, 0), "G16": (3, 1, 1),
                "G22": (2, 1, 1), "G23": (3, 2, 1)}  # G22 = 0x40·0x44 만 — 0·의사·16 진 아님은 뺌 (계획 DO)
        self.assertEqual(text, expected_gaps(events, gaps))

    def test_09_text_null(self):
        out_dir = self.make_dir("d", [ok_row(A, "normal", "5", "5")], {f"normal/{A}.jsonl": sample_text()})
        out, text = self.gaps(out_dir)
        self.assertEqual(out, self.summary(out_dir, 1, 0, 0, 5, 0))
        events = {"run.start": (1, 1), "run.end": (1, 1), "syscall.call": (3, 1)}
        gaps = {"G01": (1, 0, 0), "G02": (1, 1, 1), "G03": (1, 1, 1), "G04": (1, 0, 0), "G05": (1, 0, 0),
                "G10": (3, 3, 1), "G11": (3, 3, 1), "G12": (3, 0, 0), "G13": (3, 0, 0),
                "G17": (2, 1, 1)}  # 널 포인터 0x0 은 자리가 아님 (계획 DQ)
        self.assertEqual(text, expected_gaps(events, gaps))


if __name__ == "__main__":
    unittest.main()
