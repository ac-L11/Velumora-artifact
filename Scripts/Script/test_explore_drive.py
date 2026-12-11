#!/usr/bin/env python3
"""탐색 드라이버 시험 — 임시 파일과 목 실행기만 쓴다.

계획 = _workspace/00_planner/BM07_explore-drive.md.
"""
import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explore_drive as ed


class ExploreDriveTest(unittest.TestCase):
    """합성 자료로 후보·순서·설정 경계와 호출 흐름을 확인한다."""

    # @brief 폴더 샘플 선택과 pilot 분기를 확인한다.
    # @note 우리 시험 (431): 폴더 샘플 선택과 pilot 분기를 확인한다.
    def test_folder_rows_and_drive_rows(self):
        """폴더 샘플 선택과 pilot 분기를 확인한다."""

        for name in ("b" * 64 + ".exe", "a" * 64 + ".exe", "failed_hashes.txt"):
            self.write(os.path.join(self.root, "pfuzzer", name), "")
        rows = [dict(set="pfuzzer", sha256=c * 64, category="uncategorized") for c in "ab"]
        self.assertEqual(ed.folder_rows(self.root, "pfuzzer", None), rows)
        self.assertEqual(ed.folder_rows(self.root, "pfuzzer", ["b" * 12]), rows[1:])
        with self.assertRaises(ValueError):
            ed.folder_rows(self.root, "pfuzzer", ["c" * 12])
        args = ed.parse_args(["--round", "90", "--emulator", self.emulator,
                              "--set", "pfuzzer", "--samples-root", self.root,
                              "--pilot", os.path.join(self.root, "missing")])
        self.assertEqual(ed.drive_rows(args), rows)
        args.set, args.pilot = None, self.pilot
        self.assertEqual(ed.drive_rows(args), self.sample_rows)


    # @brief pilot의 pfuzzer와 목록 경로를 확인한다.
    # @note 우리 시험 (431): pilot의 pfuzzer와 목록 경로를 확인한다.
    def test_pfuzzer_pilot_paths(self):
        """pilot의 pfuzzer와 목록 경로를 확인한다."""

        row = dict(set="pfuzzer", sha256="a" * 64, category="uncategorized")
        self.pilot_rows([row])
        self.assertEqual(ed.select_rows(self.pilot, None), [row])
        for name, folder in (("pfuzzer", "pfuzzer"), ("malware_x86", "MalwareSamples2/samples")):
            self.assertEqual(ed.exe_path(self.root, name, row["sha256"]),
                             os.path.join(self.root, folder, row["sha256"] + ".exe"))


    # @brief 임시 입력을 준비한다.
    # @note 우리 시험 (BM07): 계획 시험 표 1 ~ 6행 공통
    def setUp(self):
        """pilot과 가짜 에뮬레이터를 임시 폴더에 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.runs = os.path.join(self.root, "runs")
        self.round = os.path.join(self.runs, "round90")
        self.out = os.path.join(self.root, "out")
        self.emulator = os.path.join(self.root, "emulator")
        self.write(self.emulator, "fake emulator")
        self.pilot = os.path.join(self.root, "pilot.csv")
        self.sample_rows = [dict(set="malware", sha256=char * 64, category=char) for char in "abc"]
        self.pilot_rows(self.sample_rows)

    # @brief 임시 글 파일을 쓴다.
    # @note 우리 시험 (BM07): 계획 시험 표 1 ~ 6행 공통
    def write(self, path, text):
        """부모 폴더를 만들고 UTF-8 파일을 쓴다."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as file:
            file.write(text)

    # @brief pilot을 쓴다.
    # @note 우리 시험 (BM07): 계획 시험 표 1 ~ 6행 공통
    def pilot_rows(self, rows):
        """최소 칸으로 pilot CSV를 만든다."""
        self.write(self.pilot, ed.explore_eval.csv_text(("set", "sha256", "category"), rows))

    # @brief 임시 파일을 읽는다.
    # @note 우리 시험 (BM07): 계획 시험 표 3 ~ 6행
    def read(self, path):
        """UTF-8 파일 글을 낸다."""
        with open(path, encoding="utf-8") as file:
            return file.read()

    # @brief 드라이버를 조용히 부른다.
    # @note 우리 시험 (BM07): 계획 시험 표 5 ~ 6행
    def call(self, *extra):
        """임시 경로와 scan-jobs 1을 고정한다."""
        argv = ["--round", "90", "--emulator", self.emulator, "--pilot", self.pilot,
                "--samples-root", self.root, "--runs-root", self.runs, "--out-root", self.out,
                "--scan-jobs", "1", *extra]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return ed.main(argv)

    # @brief 로그 사건을 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 2·6행
    def event(self, name, target=None, pid="0x1", **fields):
        """질문 사건에 선택 칸을 덧붙인다."""
        event = dict(ev="syscall", name=name, pid=pid, **fields)
        if target is not None:
            event["obj_name"] = target
        return event

    # @brief 은퇴 표지를 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 2·6행
    def phase(self, pid="0x1"):
        """주어진 pid의 은퇴 사건을 낸다."""
        return dict(ev="phase", fn=ed.RETIRE_FN, pid=pid)

    # @brief 사건을 bytes 줄로 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 2·6행
    def lines(self, events):
        """seq를 차례로 부여하고 깨진 줄은 그대로 둔다."""
        return [event if isinstance(event, bytes) else json.dumps(dict(event, seq=i)).encode() + b"\n"
                for i, event in enumerate(events, 1)]

    # @brief 기준 실행 자료를 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 2·6행
    def add_base(self, row, lines, policy="empty"):
        """meta와 bytes 사건 파일을 쓴다."""
        folder = os.path.join(self.round, row["set"], row["sha256"], "empty")
        self.write(os.path.join(folder, "meta.json"), json.dumps(dict(
            sha256=row["sha256"], set=row["set"], policy=dict(id=policy))))
        with open(os.path.join(folder, "events.jsonl"), "wb") as file:
            file.writelines(lines)
        return folder

    # @brief 회차 파일 상태를 읽는다.
    # @note 우리 시험 (BM07): 계획 시험 표 5행
    def snapshot(self):
        """파일 이름·바이트·수정 시각을 함께 보존한다."""
        result = {}
        for folder, _, names in os.walk(self.round):
            for name in names:
                path = os.path.join(folder, name)
                with open(path, "rb") as file:
                    result[os.path.relpath(path, self.round)] = (file.read(), os.stat(path).st_mtime_ns)
        return result

    # @brief pilot 선택 경계를 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 1행
    def test_select_rows(self):
        """앞부분 선택은 pilot 차례를 따르고 전체 입력을 검사한다."""
        self.assertEqual(ed.select_rows(self.pilot, None), self.sample_rows)
        self.assertEqual(ed.select_rows(self.pilot, []), self.sample_rows)
        self.assertEqual(ed.select_rows(self.pilot, ["c" * 12, "a" * 12, "a" * 13]),
                         [self.sample_rows[0], self.sample_rows[2]])
        for prefix in ("a" * 11, "d" * 12, "A" * 12):
            with self.assertRaises(ValueError):
                ed.select_rows(self.pilot, [prefix])
        duplicate = dict(self.sample_rows[0], sha256="a" * 12 + "d" * 52)
        self.pilot_rows(self.sample_rows + [duplicate])
        with self.assertRaises(ValueError):
            ed.select_rows(self.pilot, ["a" * 12])
        for changed in (dict(set="bad"), dict(sha256="short"), dict(category=None)):
            row = dict(self.sample_rows[2], **changed)
            self.pilot_rows([self.sample_rows[0], row])
            if "category" in changed:
                self.write(self.pilot, "set,sha256,category\nmalware," + "a" * 64 + "\n")
            with self.assertRaises(ValueError):
                ed.select_rows(self.pilot, ["a" * 12])
        self.write(self.pilot, "set,sha256\n")
        with self.assertRaises(ValueError):
            ed.select_rows(self.pilot, None)

    # @brief 계획 순서의 후보 로그를 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 2행
    def candidate_lines(self):
        """은퇴 전·WoW64 표지 (무시)·다른 pid·중복·나쁜 대상을 섞는다."""
        return self.lines([
            self.event("NtOpenKey", "A"), self.phase(), self.event("NtOpenKey", "A"),
            self.event("NtQueryValueKey", "ignored"), dict(ev="image_map", name="WOW64.dll", pid="0x2"),
            self.phase("0x2"), self.event("NtOpenFile", "F", "0x2"), self.event("NtOpenFile", "F"),
            self.event("NtOpenKeyEx", ""), self.event("NtQueryAttributesFile", "x\u0001y"), b"{bad\n",
            self.event("NtOpenKey", "A"), self.event("NtOpenKey"), self.event("NtOpenKeyEx", "K", "0x3"),
            self.event("NtQueryAttributesFile", "Q"), self.event("NtOpenKey", "a"), self.event("NtOpenKeyEx", "K")])

    # @brief 본 수와 후보 상한을 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 2행
    def test_candidates(self):
        """모든 pid 호출을 세고 첫 적격 자리 다섯만 낸다."""
        lines = self.candidate_lines()
        expected = [("NtOpenKey", "A", 2, 3, "0x1"), ("NtOpenFile", "F", 1, 7, "0x2"),
                    ("NtQueryAttributesFile", "Q", 1, 15, "0x1"), ("NtOpenKey", "a", 1, 16, "0x1"),
                    ("NtOpenKeyEx", "K", 2, 17, "0x1")]
        self.assertEqual(ed.scan_candidates(lines), (expected, 2))
        repeat = self.lines([self.event("NtOpenKeyEx", ""), self.event("NtQueryAttributesFile", "x\u0001y")])
        self.assertEqual(ed.scan_candidates(lines + repeat), (expected, 2))
        for target in (None, "", "x\x00", "\ud800"):
            self.assertFalse(ed.usable_target(target))
        folder = self.add_base(self.sample_rows[0], lines)
        task = ("malware", "a" * 64, folder, 3)
        self.assertEqual(ed.scan_sample(task), ("ok", 5, 2, expected[:3]))
        packed = subprocess.run(ed.round_runner.PACK_CMD, input=b"".join(lines),
                                stdout=subprocess.PIPE, check=True).stdout
        with open(os.path.join(folder, "events.jsonl.zst"), "wb") as file:
            file.write(packed)
        os.unlink(os.path.join(folder, "events.jsonl"))
        self.assertEqual(ed.scan_sample(task), ("ok", 5, 2, expected[:3]))
        self.add_base(self.sample_rows[0], lines, "other")
        self.assertEqual(ed.scan_sample(task), ("policy", None, None, []))
        os.unlink(os.path.join(folder, "meta.json"))
        self.assertEqual(ed.scan_sample(task), ("meta", None, None, []))
        for content in ([], [b"{bad\n"]):
            self.add_base(self.sample_rows[0], content)
            self.assertEqual(ed.scan_sample(task), ("events", None, None, []) if not content else ("ok", 0, 0, []))

    # @brief 정책 직렬화를 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 3행
    def test_policy_text(self):
        """한글과 이스케이프 및 키 차례를 보존한다."""
        for args, expected in (((1, 4), "f1"), ((64, 64), "f64"), ((1, 64), "f01"), ((7, 100), "f007")):
            self.assertEqual(ed.policy_name(*args), expected)
        rule = dict(syscall="NtOpenFile", target='C:\\한글\\x"y', nth=2, op="fail")
        text = ed.policy_text("f01", [rule])
        self.assertIn("한글", text)
        self.assertNotIn("\\u", text)
        self.assertIn("\\\\", text)
        self.assertIn('\\"', text)
        self.assertTrue(text.endswith("\n"))
        value = json.loads(text)
        self.assertEqual(value, dict(id="f01", rules=[rule]))
        self.assertEqual(list(value), ["id", "rules"])
        self.assertEqual(list(value["rules"][0]), ["syscall", "target", "nth", "op"])
        self.assertEqual(json.loads(ed.policy_text("empty", [])), dict(id="empty", rules=[]))

    # @brief 실행 작업 순서를 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 4행
    def test_jobs_order(self):
        """기준은 샘플별 쌍이고 규칙은 샘플을 돌아간다."""
        base = ed.base_jobs(self.sample_rows, self.round, self.root).splitlines()
        self.assertEqual(len(base), 6)
        expected = [(row, policy) for row in self.sample_rows for policy in ("empty", "empty2")]
        for line, (row, policy) in zip(base, expected):
            self.assertEqual(line, f"malware,{self.root}/MalwareSamples/samples/{row['sha256']}.exe,"
                             f"{self.round}/policies/{policy}.json")
        ids = {"a" * 64: ["f1", "f2", "f3"], "b" * 64: [], "c" * 64: ["f1", "f2"]}
        rules = ed.rule_jobs(self.sample_rows, ids, self.round, self.root).splitlines()
        self.assertEqual([line.rsplit("/", 2)[-2:] for line in rules],
                         [[sha * 64, policy + ".json"] for sha, policy in
                          (("a", "f1"), ("c", "f1"), ("a", "f2"), ("c", "f2"), ("a", "f3"))])
        self.assertEqual(ed.rule_jobs(self.sample_rows, dict.fromkeys(ids, []), self.round, self.root), "")

    # @brief 설정 거부가 회차를 보존하는지 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 5행
    def rejected_settings(self, runner):
        """상한·시간·바이너리가 달라지면 실행 전 거부한다."""
        for extra in (("--cap", "5"), ("--timeout", "61")):
            before, calls = self.snapshot(), runner.call_count
            self.assertEqual(self.call(*extra), 2)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(runner.call_count, calls)
        self.write(self.emulator, "different emulator")
        before, calls = self.snapshot(), runner.call_count
        self.assertEqual(self.call(), 2)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(runner.call_count, calls)

    # @brief 설정 경계를 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 5행
    def test_settings_guard(self):
        """같은 설정만 이어 가며 시작 실패는 설정을 남기지 않는다."""
        path = os.path.join(self.round, "drive.json")
        with mock.patch.object(ed.round_runner, "main", return_value=0) as runner:
            with mock.patch.object(ed.explore_eval, "main", return_value=0):
                self.assertEqual(self.call(), 0)
                value = json.loads(self.read(path))
                self.assertEqual(list(value), ["emulator_sha256", "cap", "api", "timeout", "mem", "log_max"])
                self.assertEqual(value, dict(emulator_sha256=ed.round_runner.file_sha256(self.emulator),
                                            cap=64, api=None, timeout=None, mem=None, log_max=None))
                self.assertEqual(self.call(), 0)
                self.rejected_settings(runner)
                for text in ("{bad", "[]"):
                    self.write(path, text)
                    before, calls = self.snapshot(), runner.call_count
                    self.assertEqual(self.call(), 2)
                    self.assertEqual(self.snapshot(), before)
                    self.assertEqual(runner.call_count, calls)
        os.unlink(path)
        with mock.patch.object(ed.round_runner, "main", return_value=2) as runner:
            self.assertEqual(self.call(), 2)
            self.assertFalse(os.path.lexists(path))
            runner.assert_called_once()
            self.write(os.path.join(self.round, "runner.json"), "{}")
            before = self.snapshot()
            self.assertEqual(self.call(), 2)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(os.path.lexists(path))
            self.assertEqual(runner.call_count, 1)

    # @brief 흐름 시험의 목 실행기를 만든다.
    # @note 우리 시험 (BM07): 계획 시험 표 6행
    def fake_runner(self, calls):
        """첫 호출에만 후보 둘을 가진 기준 자료를 쓴다."""
        def runner(argv):
            """인자와 작업 목록을 기록하고 가짜 기준을 준비한다."""
            calls.append((list(argv), self.read(argv[argv.index("--targets") + 1])))
            if len(calls) == 1:
                self.add_base(self.sample_rows[0], self.lines([
                    self.phase(), self.event("NtOpenKey", "A"), self.event("NtOpenFile", "F")]))
            return 0
        return runner

    # @brief 출력 CSV를 읽는다.
    # @note 우리 시험 (BM07): 계획 시험 표 6행
    def output_rows(self, name):
        """임시 요약 표를 사전 행들로 읽는다."""
        return list(csv.DictReader(io.StringIO(self.read(os.path.join(self.out, "round90", name + ".csv")))))

    # @brief 실패와 후보 없는 흐름을 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 6행
    def short_flows(self):
        """0 아닌 반환을 보존하고 후보 없으면 규칙 실행을 생략한다."""
        with mock.patch.object(ed.round_runner, "main", return_value=3) as runner:
            with mock.patch.object(ed.explore_eval, "main", return_value=0) as evaluate:
                self.assertEqual(self.call("--cap", "4", "--jobs", "2", "--timeout", "60"), 3)
                runner.assert_called_once()
                evaluate.assert_not_called()
        self.add_base(self.sample_rows[0], self.lines([self.phase()]))
        with mock.patch.object(ed.round_runner, "main", return_value=0) as runner:
            with mock.patch.object(ed.explore_eval, "main", return_value=7) as evaluate:
                self.assertEqual(self.call("--cap", "4", "--timeout", "60"), 7)
                runner.assert_called_once()
                evaluate.assert_called_once()
                self.assertEqual(self.read(os.path.join(self.round, "jobs-rules.txt")), "")

    # @brief 기준부터 평가까지 연결을 확인한다.
    # @note 우리 시험 (BM07): 계획 시험 표 6행
    def test_drive_flow(self):
        """기준·규칙·평가를 차례로 부르고 준 한도만 넘긴다."""
        self.pilot_rows(self.sample_rows[:2])
        calls = []
        with mock.patch.object(ed.round_runner, "main", side_effect=self.fake_runner(calls)):
            with mock.patch.object(ed.explore_eval, "main", return_value=0) as evaluate:
                self.assertEqual(self.call("--cap", "4", "--jobs", "2", "--timeout", "60"), 0)
                evaluate.assert_called_once_with(["--round", "90", "--runs-root", self.runs,
                                                  "--out-root", self.out, "--base", "empty", "--jobs", "1"])
        self.assertEqual([len(text.splitlines()) for _, text in calls], [4, 2])
        for argv, _ in calls:
            self.assertEqual(argv[:5], ["explore", "--round", "90", "--emulator", self.emulator])
            self.assertEqual(argv[-4:], ["--jobs", "2", "--timeout", "60.0"])
            self.assertEqual(argv[argv.index("--per-sample") + 1], "1")
            for option in ("--mem", "--mem-total", "--log-max", "--min-free-gb", "--api"):
                self.assertNotIn(option, argv)
        drive = self.output_rows("drive")
        self.assertEqual([tuple(row[key] for key in ("base", "candidates", "skipped", "policies")) for row in drive],
                         [("ok", "2", "0", "2"), ("meta", "", "", "0")])
        policies = self.output_rows("policies")
        self.assertEqual([(row["policy"], row["nth"], row["seq"], row["pid"]) for row in policies],
                         [("f1", "1", "2", "0x1"), ("f2", "1", "3", "0x1")])
        self.short_flows()


if __name__ == "__main__":
    unittest.main()
