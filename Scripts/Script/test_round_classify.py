#!/usr/bin/env python3
"""round_classify 시험 — 임시 폴더에 가짜 회차를 만들어 규칙·셈·안전·겉모양을 본다.

python3 -B -m unittest discover -s Script -p 'test_round_classify.py' -v
"""

import contextlib
import csv
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import unicodedata
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_classify  # noqa: E402

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
NTDLL = {"ev": "image_map", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll",
         "base": "0x180000000", "size": "0x267000"}
DIAG_HEAD = "2026-11-13 01:13:56.156 [p0003|t0003|e2] "


def syscall(name, args=("0x0",), by="service", reason=None):
    """syscall 이벤트 하나."""
    event = {"ev": "syscall", "num": "0x1", "name": name, "args": list(args), "status": "0x00000000", "by": by}
    if reason is not None:
        event["team_reason"] = reason
    return event


def stop(reason, rip="0x18000fa7d", **extra):
    """stop 이벤트 하나."""
    event = {"ev": "stop", "reason": reason, "rip": rip, "rsp": "0x7fbffc00"}
    event.update(extra)
    return event


def numbered(events):
    """seq 를 0 부터 붙인 JSON 줄 (bytes)."""
    lines = []
    for seq, event in enumerate(events):
        lines.append(json.dumps(dict({"seq": seq}, **event), ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode("utf-8") if lines else b""


def base_events(*more):
    """run_start + ntdll image_map + 첫 syscall (init) + 더한 것."""
    return [{"ev": "run_start", "exe": "/sample/a.exe"}, dict(NTDLL), syscall("NtQueryPerformanceCounter")] + list(more)


class _Alarm(Exception):
    """시험 시간 상한에 걸림."""


class RoundCase(unittest.TestCase):
    """가짜 회차 폴더 도우미."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round_dir = os.path.join(self.root, "round01")
        os.makedirs(self.round_dir)
        self.dump_root = os.path.join(self.root, "dump")
        os.makedirs(self.dump_root)

    def sample(self, events=None, meta=None, diag="", stderr="", raw=b"", set_name="normal", sha=SHA_A):
        """샘플 폴더 하나를 만든다. meta=False 면 meta.json 없음."""
        path = os.path.join(self.round_dir, set_name, sha)
        os.makedirs(path)
        if meta is not False:
            data = {"sha256": sha, "set": set_name, "exit_code": 0, "signal": None, "timed_out": False,
                    "wall_s": 0.5, "max_rss_kb": 1000}
            data.update(meta or {})
            self.write(path, "meta.json", json.dumps(data).encode())
        if events is not None:
            self.write(path, "events.jsonl", numbered(events) + raw)
        self.write(path, "diag.log", diag.encode())
        self.write(path, "stderr.txt", stderr.encode())
        return path

    @staticmethod
    def write(folder, name, data):
        with open(os.path.join(folder, name), "wb") as file:
            file.write(data)

    def classify(self, *args, **kwargs):
        return round_classify.classify_sample(self.sample(*args, **kwargs))

    def deadline(self, seconds=5):
        """SIGALRM 시간 상한 — 넘으면 _Alarm (끝나면 alarm(0)·처리기 되돌림)."""
        def on_alarm(signum, frame):
            raise _Alarm()
        old = signal.signal(signal.SIGALRM, on_alarm)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        self.addCleanup(signal.alarm, 0)
        signal.alarm(seconds)

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = round_classify.main(["classify", "--round", "01", "--runs-root", self.root,
                                       "--dump-root", self.dump_root] + list(argv))
        return code, out.getvalue()


class DumpIndexTest(RoundCase):
    """318 — 덤프 인자 검사와 풀 자식 색인 전달."""

    def test_missing_dump_folder(self):
        self.sample(base_events())
        missing, out = os.path.join(self.root, "missing"), os.path.join(self.root, "out")
        for extra, prefix in (((), "no dump folder"), (("--round", "02"), "no round folder")):
            with self.subTest(extra=extra):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc, _ = self.run_main("--dump-root", missing, "--out-dir", out, *extra)
                self.assertEqual(rc, 2)
                self.assertTrue(err.getvalue().startswith(f"round_classify: {prefix}: "))
                self.assertFalse(os.path.exists(os.path.join(out, "classify.csv")))
                self.assertFalse(os.path.exists(os.path.join(self.round_dir, "classify.csv")))

    def test_pool_dump_index(self):
        # [추측] 도구 규칙 — r13 12ff78d8473f seq 944 의 경로와 실패값
        folder = os.path.join(self.dump_root, "Microsoft.NET", "Framework64", "v4.0.30319", "Config")
        os.makedirs(folder)
        self.write(folder, "machine.config", b"")
        query = syscall("NtCreateFile")
        query.update(status="0xc0000034", obj_name=r"\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\config\machine.config")
        for sha in (SHA_A, SHA_B):
            self.sample(base_events(query), sha=sha)
        for jobs in (2, 1):
            with self.subTest(jobs=jobs):
                self.assertEqual(self.run_main("--jobs", str(jobs))[0], 0)
                with open(os.path.join(self.round_dir, "classify.csv"), encoding="utf-8-sig", newline="") as file:
                    self.assertEqual([row["dump_missing"] for row in csv.DictReader(file)], ["1", "1"])
                self.assertEqual(round_classify.DUMP_INDEX, frozenset())


class RerunTest(RoundCase):
    """규칙 0a ~ 0d."""

    def test_0a_no_meta(self):
        row = self.classify(base_events(), meta=False)
        self.assertEqual(row["candidate"], "rerun")
        self.assertTrue(row["note"].startswith("meta 없음"))
        self.assertIsNone(row["stage"])
        self.assertIsNone(row["end_seq"])

    def test_0b_bad_meta(self):
        row = self.classify(base_events(), meta={"sha256": SHA_B})
        self.assertEqual((row["candidate"], row["note"][:7]), ("rerun", "meta 이상"))

    def test_0b_meta_link(self):
        victim = os.path.join(self.root, "victim.json")
        self.write(self.root, "victim.json", json.dumps({"sha256": SHA_A, "set": "normal"}).encode())
        path = self.sample(base_events(), meta=False)
        os.symlink(victim, os.path.join(path, "meta.json"))
        row = round_classify.classify_sample(path)
        self.assertEqual((row["candidate"], row["note"][:7]), ("rerun", "meta 이상"))

    def test_0c_boot_failure(self):
        row = self.classify(base_events(), meta={"exit_code": 1},
                            stderr="ntoskrnl file missing: /x/ntoskrnl.exe\nguide line\n")
        self.assertEqual(row["candidate"], "rerun")
        self.assertTrue(row["note"].startswith("에뮬레이터 부팅 실패 (샘플 무관): ntoskrnl file missing:"))

    def test_0c_boot_policy(self):
        """정책을 못 읽은 부팅 실패는 샘플 판정에서 뺀다."""
        # ../PE_emulator-BM/Src/main.cpp:412 · BM02 — 로그 열기 전 종료 1
        row = self.classify(None, meta={"exit_code": 1},
                            stderr="policy load failed: /policy/policy.json: json\n")
        self.assertEqual(row["candidate"], "rerun")
        self.assertTrue(row["note"].startswith("에뮬레이터 부팅 실패 (샘플 무관): policy load failed:"))

    def test_0d_no_events(self):
        row = self.classify(None, meta={"exit_code": 1}, stderr="bwrap: oops\n")
        self.assertEqual((row["candidate"], row["note"]), ("rerun", "상자·실행 실패: bwrap: oops"))

    def test_0d_no_run_start(self):
        row = self.classify([dict(NTDLL)], meta={"exit_code": 1})
        self.assertEqual(row["candidate"], "rerun")

    def test_0d_events_link(self):
        other = os.path.join(self.root, "other.jsonl")
        self.write(self.root, "other.jsonl", numbered(base_events()))
        path = self.sample(None)
        os.symlink(other, os.path.join(path, "events.jsonl"))
        self.assertEqual(round_classify.classify_sample(path)["candidate"], "rerun")


class LimitTest(RoundCase):
    """규칙 1 ~ 4."""

    def events(self):
        return base_events(syscall("NtProtectVirtualMemory"), syscall("NtProtectVirtualMemory"), syscall("NtClose"))

    def test_1_timed_out(self):
        # 216 한도 세부 ① — 마지막 seq 가 QUIET_EVENT_LINES 아래라 no_events (≥ 문턱 끝 줄 열쇠는 test_round_cases · 506)
        row = self.classify(self.events(), meta={"exit_code": None, "signal": 9, "timed_out": True})
        self.assertEqual(row["candidate"], "init → time_limit → no_events")
        self.assertIn("마지막 API -", row["note"])
        self.assertEqual(row["end_seq"], 5)

    def test_1_signal_24(self):
        row = self.classify(self.events(), meta={"exit_code": None, "signal": 24})
        self.assertEqual(row["cause"], "time_limit")

    def test_2_log_limit(self):
        row = self.classify(self.events(), meta={"exit_code": None, "signal": 25})
        self.assertEqual(row["candidate"], "init → log_limit → NtProtectVirtualMemory")

    def test_3_memory_limit(self):
        row = self.classify(self.events(), meta={"exit_code": None, "signal": 9})
        self.assertEqual(row["cause"], "memory_limit")
        self.assertIn("[추측]", row["note"])

    def test_4_crash(self):
        row = self.classify(self.events(), meta={"exit_code": None, "signal": 6}, stderr="terminate called\n")
        self.assertEqual(row["candidate"], "init → emulator_crash → SIGABRT")
        self.assertIn("terminate called", row["note"])


class StopTest(RoundCase):
    """규칙 5 — 여섯 갈래, rip → 모듈, 덫 줄."""

    def test_cpu(self):
        diag = (DIAG_HEAD + "INFO  pe_emulator - LdrpInitialize trap=InitSecurityCookie eax=0x1 calls=x\n"
                + DIAG_HEAD + "ERROR pe_emulator - LdrpInitializeProcess trap=LdrpInitializeGraphRecurse "
                "reason=UC_ERR_READ_UNMAPPED rip=0x18000fa7d\n")
        row = self.classify(base_events(stop("UC_ERR_READ_UNMAPPED")), diag=diag)
        # 216 넷째 조각 — rip 이 ntdll 안 (exe 이름 a.exe)
        self.assertEqual(row["candidate"], "init → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertEqual(row["detail"], "UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertIn("ntdll.dll+0xfa7d", row["note"])
        self.assertIn("덫 LdrpInitializeGraphRecurse", row["note"])
        self.assertNotIn("InitSecurityCookie", row["note"])
        self.assertEqual(row["end_seq"], 3)

    def test_success_trap_ignored(self):
        diag = DIAG_HEAD + "INFO  pe_emulator - LdrpInitialize trap=InitSecurityCookie eax=0x1 calls=x\n"
        row = self.classify(base_events(stop("UC_ERR_FETCH_PROT")), diag=diag)
        self.assertNotIn("덫", row["note"])

    def test_rip_module(self):
        late = {"ev": "image_map", "name": "late.dll", "base": "0x180010000", "size": "0x1000"}
        cases = (("0x180010010", "late.dll+0x10"), ("0x18000fa7d", "ntdll.dll+0xfa7d"), ("0x5000", "모듈 밖 0x5000"))
        for index, (rip, where) in enumerate(cases):
            with self.subTest(rip=rip):
                sha = str(index) * 64
                row = self.classify(base_events(late, stop("UC_ERR_FETCH_UNMAPPED", rip=rip)), sha=sha)
                self.assertIn(f"rip {where}", row["note"])

    def test_deadlock(self):
        waiter = {"tid": "0x1", "rip": "0x1", "num": "0x4", "name": "NtWaitForSingleObject",
                  "args": [], "deadline": False}
        row = self.classify(base_events(stop("NO_READY_THREAD", waiters=[waiter, waiter])))
        self.assertEqual(row["candidate"], "init → deadlock → NtWaitForSingleObject")
        self.assertIn("잠든 스레드 2", row["note"])

    def test_insn_limit(self):
        diag = (DIAG_HEAD + "ERROR pe_emulator - LdrpInitializeProcess trap=LdrpRunInitializeRoutines "
                "reason=INSTRUCTION_LIMIT rip=0x1\n")
        row = self.classify(base_events(stop("INSTRUCTION_LIMIT")), diag=diag)
        self.assertEqual(row["candidate"], "init → insn_limit → LdrpRunInitializeRoutines")

    def test_call_promise(self):
        diag = (DIAG_HEAD + "ERROR pe_emulator - KiSystemServiceStart call promise broken trap=T1 "
                "num=0x12 name=NtFoo calls=1 max=0\n")
        row = self.classify(base_events(stop("CALL_PROMISE")), diag=diag)
        self.assertEqual(row["candidate"], "init → call_promise → NtFoo")
        self.assertIn("덫 T1 에서 NtFoo", row["note"])

    def test_team_hook(self):
        diag = DIAG_HEAD + "ERROR pe_emulator - KiSystemServiceStart team hook failure num=0x1 name=NtBar reason=boom\n"
        row = self.classify(base_events(stop("TEAM_HOOK_FAILURE")), diag=diag)
        self.assertEqual(row["candidate"], "init → team_hook_failure → NtBar")
        self.assertIn("reason boom", row["note"])

    def test_other(self):
        row = self.classify(base_events(stop("UC_ERR_NOMEM")))
        self.assertEqual(row["candidate"], "init → unknown → UC_ERR_NOMEM")

    def test_stop_beats_exit_zero(self):
        events = base_events({"ev": "entry", "addr": "0x140001000"}, stop("UC_ERR_READ_UNMAPPED"),
                             {"ev": "run_end", "exit": 0})
        row = self.classify(events)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")


class EndTest(RoundCase):
    """규칙 6 ~ 9 · 단계."""

    def hard(self, status):
        events = base_events(syscall("NtRaiseHardError", (status, "0x3"), by="default",
                                     reason="hard_error_dialog_unsupported"), {"ev": "run_end", "exit": 1})
        return self.classify(events, meta={"exit_code": 1}, sha=(status[-3:] * 22)[:64])

    def test_6_done(self):
        events = base_events(syscall("NtTerminateProcess", ("0xffffffffffffffff", "0x0")),
                             {"ev": "process_exit", "status": "0x00000001"}, {"ev": "run_end", "exit": 0})
        row = self.classify(events)
        self.assertEqual((row["candidate"], row["stage"], row["cause"]), ("done", "exit", None))
        self.assertEqual(row["end_seq"], 4)
        self.assertIn("0x00000001", row["note"])
        self.assertIn("종료 코드 0 아님", row["note"])

    def test_7_hard_errors(self):
        expect = {"0xC0000135": "init → dll_not_found", "0xc0000138": "init → proc_not_found → ordinal",
                  "0xc0000139": "init → proc_not_found → name", "0xc0000142": "init → dll_init_failed",
                  "0xc0000005": "init → hard_error → 0xc0000005"}
        for status, candidate in expect.items():
            with self.subTest(status=status):
                row = self.hard(status)
                self.assertEqual(row["candidate"], candidate)
                self.assertEqual(row["end_seq"], 3)
                if status == "0xc0000138":
                    self.assertIn("NtRaiseHardError 0xc0000138 seq 3 — 마지막 image_map ntdll.dll [추측]", row["note"])

    def test_8_engine_failed(self):
        events = base_events({"ev": "phase", "fn": "LdrpInitializeProcess", "status": "0xc0000001"},
                             {"ev": "run_end", "exit": 1})
        row = self.classify(events, meta={"exit_code": 1}, stderr="ntdll init failed: /sample/a.exe status=0xc0000001\n")
        self.assertEqual(row["candidate"], "init → engine_failed → 0xc0000001")
        self.assertIn("ntdll init failed status=0xc0000001 — phase LdrpInitializeProcess 0xc0000001", row["note"])
        self.assertNotIn("/sample", row["note"])

    def test_9_unknown(self):
        row = self.classify(base_events({"ev": "run_end", "exit": 1}), meta={"exit_code": 1})
        self.assertEqual(row["candidate"], "init → unknown")
        self.assertIn("run_end exit 1", row["note"])

    def test_stage_load(self):
        row = self.classify([{"ev": "run_start"}, {"ev": "run_end", "exit": 1}], meta={"exit_code": 1})
        self.assertEqual(row["candidate"], "load → unknown")

    def test_stderr_stage_wins(self):
        row = self.classify([{"ev": "run_start"}, {"ev": "run_end", "exit": 1}], meta={"exit_code": 1},
                            stderr="user thread run failed: /sample/a.exe status=0xc0000005\n")
        self.assertEqual(row["candidate"], "entry → engine_failed → 0xc0000005")

    def test_retired_before_entry(self):
        events = base_events({"ev": "phase", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
                             stop("UC_ERR_FETCH_UNMAPPED"))
        row = self.classify(events)
        self.assertEqual(row["stage"], "init")
        self.assertTrue(row["note"].endswith("은퇴 뒤 진입점 전"))


class StreamTest(RoundCase):
    """깨진 줄 셈 · D67 · D68 Q11."""

    def test_truncated_last_line(self):
        row = self.classify(base_events(stop("UC_ERR_NOMEM")), raw=b'{"seq":9,"ev":"sysc')
        self.assertEqual(row["bad_lines"], 0)

    def test_broken_middle_line(self):
        path = self.sample(None)
        self.write(path, "events.jsonl", numbered(base_events()) + b"{bad\n\xff\xfe\n" + b'{"seq":9,"ev":"stop"}\n')
        self.assertEqual(round_classify.classify_sample(path)["bad_lines"], 2)

    def test_defaults(self):
        calls = [syscall("NtA", by="default", reason="r1"), syscall("NtA", by="default", reason="r1"),
                 syscall("NtA", by="default"), syscall("NtB", by="default"), syscall("NtB", by="default"),
                 syscall("NtC", by="default"), syscall("NtC", by="default"), syscall("NtD", by="default")]
        self.sample(base_events(*calls, stop("UC_ERR_NOMEM")))
        code, _ = self.run_main("--jobs", "1")
        self.assertEqual(code, 0)
        row = round_classify.classify_sample(os.path.join(self.round_dir, "normal", SHA_A))
        self.assertEqual((row["default_lines"], row["default_top"]), (8, "NtA×3;NtB×2;NtC×2"))
        summary = self.read_out("summary.md")
        self.assertIn("| NtA | r1 | 0 | 1 | 2 |", summary)
        self.assertIn("| NtA | - | 0 | 1 | 1 |", summary)

    def test_alert_columns(self):
        diag = (DIAG_HEAD + "INFO  pe_emulator - InsertApiTraceModule name=drop.dll party=dll base=0x1 size=0x1\n"
                + DIAG_HEAD + "INFO  pe_emulator - InsertApiTraceModule name=drop.dll party=dll base=0x1 size=0x1\n"
                + DIAG_HEAD + "INFO  pe_emulator - InsertApiTraceModule name=a.exe party=exe base=0x1 size=0x1\n"
                + DIAG_HEAD + "INFO  pe_emulator - ApiTraceSummary calls=1 dll_inner=5\n"
                + DIAG_HEAD + "INFO  pe_emulator - ApiTraceSummary calls=2 dll_inner=7\n")
        anon = {"ev": "api_call", "fn": "kernel32.dll!Sleep", "caller": "anon", "callee": "sys"}
        self.sample(base_events(anon, anon, stop("UC_ERR_NOMEM")), diag=diag)
        self.run_main("--jobs", "1")
        row = round_classify.classify_sample(os.path.join(self.round_dir, "normal", SHA_A))
        self.assertEqual((row["anon_calls"], row["dll_modules"], row["dll_inner"]), (2, "drop.dll", 7))
        self.assertIn("알림 샘플 1 (악성 0 / 정상 1)", self.read_out("summary.md"))

    def read_out(self, name):
        with open(os.path.join(self.round_dir, name), encoding="utf-8") as file:
            return file.read()


class SafetyTest(RoundCase):
    """상자 파일 안전 (계획 M) · 날 글자."""

    def test_stderr_fifo(self):
        path = self.sample(base_events(stop("UC_ERR_NOMEM")))
        os.unlink(os.path.join(path, "stderr.txt"))
        os.mkfifo(os.path.join(path, "stderr.txt"))

        def on_alarm(signum, frame):
            raise _Alarm()
        old = signal.signal(signal.SIGALRM, on_alarm)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        self.addCleanup(signal.alarm, 0)
        signal.alarm(5)
        self.assertEqual(round_classify.classify_sample(path)["cause"], "unknown")

    def test_dirty_text(self):
        dirty = "\x1b[31m|a→b,c d‮\x7f\x85" + "x" * 200
        api = {"ev": "api_call", "fn": dirty, "caller": "exe", "callee": "sys"}
        dmap = {"ev": "image_map", "name": dirty, "base": "0x10000", "size": "0x1000"}
        events = base_events(dmap, syscall(dirty, by="default", reason=dirty), api, api, api,
                             stop("UC_ERR_READ_UNMAPPED", rip="0x10010"))
        self.sample(events, meta={"exit_code": None, "signal": 25})
        self.sample(base_events(dmap, stop("UC_ERR_READ_UNMAPPED", rip="0x10010")), sha=SHA_B)
        self.assertEqual(self.run_main("--jobs", "1")[0], 0)
        for name in ("classify.csv", "summary.md"):
            with open(os.path.join(self.round_dir, name), encoding="utf-8") as file:
                text = file.read()
            for line in text.split("\n"):
                self.assertFalse([ch for ch in line if unicodedata.category(ch) in ("Cc", "Cf")], (name, line))
        row = round_classify.classify_sample(os.path.join(self.round_dir, "normal", SHA_A))
        self.assertLessEqual(len(row["detail"]), 80)
        self.assertNotRegex(row["detail"], r"[|,→ ]")
        self.check_tables(os.path.join(self.round_dir, "summary.md"))

    def test_long_diag_lines(self):
        diag = ""
        for unit in ("ERROR pe_emulator - " + "trap=", "InsertApiTraceModule name=", "ApiTraceSummary "):
            diag += DIAG_HEAD + unit * ((1 << 20) // len(unit) + 1) + "\n"
        diag += DIAG_HEAD + "INFO  pe_emulator - ApiTraceSummary calls=1 dll_inner=3\n"
        path = self.sample(base_events(stop("UC_ERR_NOMEM")), diag=diag)
        self.deadline(5)
        self.assertEqual(round_classify.classify_sample(path)["dll_inner"], 3)

    def test_parent_standard_text_cannot_spoof_diag(self):
        # 266a 글 꼴은 = 를 늘 \x3d 로 바꿈 — 정규식이 = 를 안 쓰게 바뀌면 이 시험이 먼저 깨짐.
        texts = (r"trap\x3dX reason\x3dY",
                 r"team hook failure num\x3d1 name\x3dNtX reason\x3dY",
                 r"InsertApiTraceModule name\x3dx party\x3ddll base\x3d",
                 r"ApiTraceSummary dll_inner\x3d9",
                 r"LdrInitializeThunk status\x3d0x1 rip\x3d0x1 rcx\x3d0x2",
                 r"RunUserThread progress tid\x3d0x1 rip\x3d0x1 rsp\x3d0x1 seq\x3d1 insn\x3d9",
                 r"LdrpInitializeProcess cor header\x3d0x1 ilonly\x3d1",
                 "ERROR pe_emulator - LdrpCorInitialize mscoree load pending",
                 r"MiParseImageSectionHeaders reason\x3d0x18 status\x3d0xc000007b")
        diag = "".join(DIAG_HEAD + "INFO  pe_emulator - ParentStandardText stream=output offset=0 size=128 text="
                       + text + "\n" for text in texts)
        path = self.sample(base_events(stop("UC_ERR_NOMEM")), diag=diag)
        found = round_classify.scan_diag(os.path.join(path, "diag.log"))
        self.assertEqual(found, {"trap": None, "insn_trap": None, "promise": None, "team": None,
                                 "dll_inner": None, "rcx": None, "dlls": [], "progress": None,
                                 "ilonly": False, "pending": None, "std_text": "".join(texts), "image_reject": None,
                                 "child_limit": 0})
        self.assertIsNone(round_classify.classify_sample(path)["dll_inner"])

    def test_dll_inner_digits(self):
        for sha, digits in ((SHA_A, 5000), (SHA_B, 25)):
            diag = DIAG_HEAD + "INFO  pe_emulator - ApiTraceSummary calls=1 dll_inner=" + "9" * digits + "\n"
            path = self.sample(base_events(stop("UC_ERR_NOMEM")), diag=diag, sha=sha)
            self.assertIsNone(round_classify.classify_sample(path)["dll_inner"], digits)
        self.assertEqual(self.run_main("--jobs", "1")[0], 0)
        self.assertEqual([row["dll_inner"] for row in self.read_csv()], ["", ""])

    def test_meta_out_of_range(self):
        path = self.sample(base_events(stop("UC_ERR_NOMEM")))
        self.write(path, "meta.json", b'{"sha256": "' + SHA_A.encode() + b'", "set": "normal", "exit_code": 0, '
                   b'"signal": null, "timed_out": false, "wall_s": 1e400, "max_rss_kb": 1' + b"0" * 400 + b"}")
        self.sample(base_events(stop("UC_ERR_NOMEM")), meta={"exit_code": -1, "signal": 2 ** 63}, sha=SHA_B)
        self.sample(base_events(stop("UC_ERR_NOMEM")), sha=SHA_C)
        self.assertEqual(self.run_main("--jobs", "1")[0], 0)
        rows = self.read_csv()
        self.assertEqual((rows[0]["max_rss_kb"], rows[0]["wall_s"]), ("", ""))
        self.assertEqual((rows[1]["exit_code"], rows[1]["signal"]), ("", ""))
        self.assertEqual((rows[2]["wall_s"], rows[2]["max_rss_kb"]), ("0.5", "1000"))
        with open(os.path.join(self.round_dir, "summary.md"), encoding="utf-8") as file:
            self.assertIn("0.50", file.read())

    def read_csv(self):
        """회차 폴더 classify.csv → 줄 사전 목록."""
        with open(os.path.join(self.round_dir, "classify.csv"), encoding="utf-8", newline="") as file:
            return list(csv.DictReader(file))

    def check_tables(self, path):
        """표마다 줄의 칸 수 (이스케이프 안 된 `|`) 가 같다."""
        with open(path, encoding="utf-8") as file:
            blocks = re.findall(r"(?:^\|.*\n)+", file.read(), re.M)
        for block in blocks:
            counts = {len(re.findall(r"(?<!\\)\|", line)) for line in block.splitlines()}
            self.assertEqual(len(counts), 1, block)


class RoundTest(RoundCase):
    """회차 — 바이트 같음 · jobs · 0 개 · 없음 · 표준 출력."""

    def fill(self):
        self.sample(base_events(stop("UC_ERR_NOMEM")))
        self.sample(base_events(syscall("NtClose", by="default")), meta={"exit_code": None, "signal": 25}, sha=SHA_B)
        self.sample(None, meta=False, sha=SHA_C)
        self.sample(base_events(stop("UC_ERR_READ_UNMAPPED")), set_name="malware", sha=SHA_C)

    def outputs(self, out_dir):
        result = []
        for name in ("classify.csv", "summary.md"):
            with open(os.path.join(out_dir, name), "rb") as file:
                result.append(file.read())
        return result

    def test_repeat_and_jobs(self):
        self.fill()
        one, four = os.path.join(self.root, "o1"), os.path.join(self.root, "o4")
        code, out = self.run_main("--jobs", "1", "--out-dir", one)
        self.assertEqual(code, 0)
        self.assertEqual(out, f"4 samples → {one}/classify.csv {one}/summary.md\n")
        first = self.outputs(one)
        self.run_main("--jobs", "1", "--out-dir", one)
        self.assertEqual(self.outputs(one), first)
        self.run_main("--jobs", "4", "--out-dir", four)
        self.assertEqual(self.outputs(four), first)
        lines = first[0].decode().splitlines()
        self.assertEqual(lines[0], ",".join(round_classify.CSV_COLUMNS))
        self.assertEqual([line.split(",")[1] for line in lines[1:]], ["normal", "normal", "normal", "malware"])
        self.assertFalse([n for n in os.listdir(one) if n.endswith(".tmp")])

    def test_zero_samples(self):
        code, out = self.run_main("--jobs", "1")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("0 samples → "))
        csv_text, md_text = self.outputs(self.round_dir)
        self.assertEqual(csv_text.decode(), ",".join(round_classify.CSV_COLUMNS) + "\n")
        self.assertIn(b"# round01 ", md_text)

    def test_missing_round(self):
        out_dir = os.path.join(self.root, "never")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = round_classify.main(["classify", "--round", "02", "--runs-root", self.root, "--out-dir", out_dir])
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(out_dir))
        self.assertTrue(err.getvalue().startswith("round_classify: "))


class HardTextTest(unittest.TestCase):
    """hard_text — 빈 글·공백만인 글은 없는 것 (계획 Q03 3 ③)."""

    def test_blank_strings(self):
        # 합성 — r01·r220 에 이 꼴 없음 (Q01 02 남길 것 3)
        self.assertIsNone(round_classify.hard_text({"param_strs": [""]}))
        self.assertIsNone(round_classify.hard_text({"param_strs": ["  "]}))
        self.assertEqual(round_classify.hard_text({"param_strs": ["", "x.dll"]}), ("x.dll", "x.dll"))

    def test_current_shapes(self):
        self.assertEqual(round_classify.hard_text({"param_strs": ["a.dll"]}), ("a.dll", "a.dll"))
        self.assertIsNone(round_classify.hard_text({"param_strs": ["a", 1]}))


class ZstLogTest(RoundCase):
    """원문과 압축 로그의 분류를 비교한다 (368b)."""

    # @brief 원문을 압축 로그로 바꾼다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑥·⑦ 재료.
    def pack(self, path, name, broken=False):
        """원문을 진짜 zstd로 싸고 지운다."""
        with open(os.path.join(path, name), "rb") as file:
            data = file.read()
        packed = subprocess.run(round_classify.round_runner.PACK_CMD, input=data,
                                stdout=subprocess.PIPE, check=True).stdout
        self.write(path, name + ".zst", packed[:-3] if broken else packed)
        os.unlink(os.path.join(path, name))

    # @brief 압축 여부에 따라 분류 행이 달라지지 않는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑥.
    def test_zst_same_row(self):
        """정상 끝과 신호 25의 잘린 마지막 줄을 비교한다."""
        for sha, signal_value, raw in ((SHA_A, None, b""), (SHA_B, 25, b'{"seq":99')):
            with self.subTest(sha=sha):
                events = base_events({"ev": "process_exit", "status": "0x00000000"},
                                     {"ev": "run_end", "exit": 0})
                if signal_value:
                    events = base_events(syscall("NtClose"))
                diag = "diagnostic\n"
                meta = {"signal": signal_value, "events_bytes": len(numbered(events) + raw),
                        "diag_bytes": len(diag.encode())}
                path = self.sample(events, meta=meta, diag=diag, raw=raw, sha=sha)
                before = round_classify.classify_sample(path)
                for name in ("events.jsonl", "diag.log"):
                    self.pack(path, name)
                self.assertEqual(round_classify.classify_sample(path), before)

    # @brief 깨진 압축은 풀 일꾼 밖으로 예외를 내보내지 않는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑦.
    def test_broken_zst_rerun(self):
        """events와 diag 실패를 rerun으로 바꾸고 병렬 명령도 끝낸다."""
        for sha, name in ((SHA_A, "events.jsonl"), (SHA_B, "diag.log")):
            path = self.sample(base_events(), diag="diagnostic\n", sha=sha)
            self.pack(path, name, broken=True)
            row = round_classify.classify_sample(path)
            self.assertEqual(row["candidate"], "rerun")
            self.assertTrue(row["note"].startswith(f"로그 풀기 실패 — {name}.zst ("))
        code, _ = self.run_main("--jobs", "2", "--out-dir", os.path.join(self.root, "out"))
        self.assertEqual(code, 0)


class SummarySetTest(RoundCase):
    """x86을 더해도 기존 요약 표는 그대로다."""

    # @brief 두 x86 묶음을 함께 분류하고 요약한다.
    # @note 우리 시험 (431): 두 x86 묶음을 함께 분류하고 요약한다.
    def test_pfuzzer_x86_summary(self):
        """두 x86 묶음을 함께 분류하고 요약한다."""

        names = ("malware_x86", "pfuzzer")
        for char, name in zip("de", names):
            self.sample(base_events(stop("UC_ERR_READ_UNMAPPED")), set_name=name, sha=char * 64)
        out = os.path.join(self.root, "pfuzzer-out")
        self.assertEqual(self.run_main("--jobs", "1", "--out-dir", out)[0], 0)
        text, rows = self.outputs(out)
        self.assertEqual([row["set"] for row in rows], list(names))
        self.assertIn("## x86 set (malware_x86 · pfuzzer — 악성 · 정상 표와 따로)\n샘플 2", text)


    # @brief 분류 출력 두 파일을 읽는다.
    # @note 우리 시험 (369c): 계획 시험 표 1행.
    def outputs(self, folder):
        """요약 글과 CSV 행을 반환한다."""
        with open(os.path.join(folder, "summary.md"), encoding="utf-8") as file:
            text = file.read()
        with open(os.path.join(folder, "classify.csv"), encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        return text, rows

    # @brief x86 병목과 기본 대답 셈을 재료와 비교한다.
    # @note 우리 시험 (369c): 계획 시험 표 1행.
    def check_section(self, section, rows):
        """독립 병목 표와 기본 대답 표의 모든 행을 확인한다."""
        rc = round_classify
        keys = {rc.bottleneck_key(row) for row in rows}
        self.assertEqual(len(keys), len(rows))
        candidates = [row["candidate"] for row in rows]
        self.assertTrue(section.startswith(
            f"\n## x86 set ({rc.X86_SET} — 악성 · 정상 표와 따로)\n샘플 {len(rows)} "
            f"· done {candidates.count('done')} · rerun {candidates.count('rerun')}\n"))
        tables = section.split("\n\n")
        self.assertEqual(len(tables[1].splitlines()) - 2, len(keys))
        for key in keys:
            group = [row for row in rows if rc.bottleneck_key(row) == key]
            self.assertIn(rc.table(("병목 (단계 → 원인)", "수", "대표"),
                                  [(key, len(group), rc.representatives(group))])[-1], tables[1])
        defaults = [(key, count) for row in rows for key, count in row["_defaults"].items()]
        self.assertTrue(defaults)
        for (name, reason), count in defaults:
            samples = sum((name, reason) in row["_defaults"] for row in rows)
            self.assertIn(rc.table(("syscall", "team_reason", "샘플", "줄"),
                                  [(name, reason, samples, count)])[-1], tables[2])

    # @brief x86 추가 전후의 기존 표와 별도 셈을 확인한다.
    # @note 우리 시험 (369c): 계획 시험 표 1행.
    def test_x86_section(self):
        """악성·정상 요약 뒤에 x86만 덧붙이고 CSV에도 남긴다."""
        for sha, name in ((SHA_A, "malware"), (SHA_B, "malware"), (SHA_C, "normal")):
            self.sample(base_events(stop("UC_ERR_NOMEM")), set_name=name, sha=sha)
        one, two = (os.path.join(self.root, name) for name in ("o1", "o2"))
        self.assertEqual(self.run_main("--jobs", "1", "--out-dir", one)[0], 0)
        before, _ = self.outputs(one)
        paths = [self.sample(base_events(stop("UC_ERR_READ_UNMAPPED")),
                             set_name="malware_x86", sha="d" * 64),
                 self.sample(base_events(syscall("NtClose", by="default", reason="not_impl")),
                             set_name="malware_x86", sha="e" * 64)]
        rows = [round_classify.classify_sample(path) for path in paths]
        self.assertEqual(self.run_main("--jobs", "1", "--out-dir", two)[0], 0)
        after, classified = self.outputs(two)
        self.assertTrue(after.startswith(before))
        self.check_section(after[len(before):], rows)
        self.assertEqual(sum(row["set"] == "malware_x86" for row in classified), len(paths))


if __name__ == "__main__":
    unittest.main()
