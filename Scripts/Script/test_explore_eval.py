#!/usr/bin/env python3
"""탐색 평가 시험 — 임시 합성 로그만 쓴다.

python3 -B -m unittest discover -s Script -p 'test_explore_eval.py'
계획 = _workspace/00_planner/BM05_explore-eval.md · BM06_explore-split.md.
"""
import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explore_eval as ee


class ExploreEvalTest(unittest.TestCase):
    """입력 경계부터 출력 바이트까지 합성 자료로 확인한다."""

    def test_wer_lines_skipped(self):
        """485b — 실패 띄우기가 있을 때만 WER 자식의 행위를 거른다."""
        # 만든 이벤트 — 대표 없음: r485_rv1 92c2785dee34 seq 1088 → 1108 → 1114의 최소 꼴.
        launch = dict(self.syscall("NtCreateUserProcess", args=["0x0"] * 6 + ["0x604"]),
                      status="0xc0000061", tid="0x1008")
        mapped = dict(ev="image_map", pid="0x1", tid="0x1008", name="WerFault.exe",
                      target=dict(pid="0x100c"))
        retry = self.syscall("NtCreateUserProcess", tid="0x1008",
                             child=dict(pid="0x100c", image_path=r"C:\WINDOWS\SysWOW64\WerFault.exe"))
        children = [dict(self.syscall("NtSetValueKey"), pid="0x100c"),
                    dict(self.drop(), pid="0x100c"),
                    dict(self.syscall("NtCreateUserProcess", child=dict(pid="0x1018")), pid="0x100c")]
        events = [launch, mapped, retry] + children
        self.assertFalse(self.scan(events).items())
        self.assertTrue(any(item[0] == "p" for item in self.scan(events[1:]).items()))

    # @brief 세 묶음을 정해진 차례로 평가한다.
    # @note 우리 시험 (431): 세 묶음을 정해진 차례로 평가한다.
    def test_pfuzzer_evaluation_order(self):
        """세 묶음을 정해진 차례로 평가한다."""

        names = ("malware", "malware_x86", "pfuzzer")
        for name in reversed(names):
            self.add(set_name=name)
        self.assertEqual(self.call()[0], 0)
        self.assertEqual([row["set"] for row in self.rows()], list(names))


    # @brief 임시 회차를 준비한다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def setUp(self):
        """runner가 있는 빈 회차를 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round = os.path.join(self.root, "round90")
        self.out = os.path.join(self.root, "out")
        os.makedirs(self.round)
        self.write_json(os.path.join(self.round, "runner.json"),
                        dict(mode=ee.round_runner.MODE_EXPLORE, emulator_sha256="abc", api="all"))

    # @brief JSON 파일을 쓴다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def write_json(self, path, value):
        """시험 사전을 UTF-8 JSON으로 쓴다."""
        with open(path, "w", encoding="utf-8") as file:
            json.dump(value, file)

    # @brief syscall 사건을 만든다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def syscall(self, name, **fields):
        """기본 성공 상태와 pid를 붙인다."""
        return dict(ev="syscall", pid="0x1", name=name, status="0x0", by="team", **fields)

    # @brief 파일 행위 사건을 만든다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def drop(self, name="A", success=True):
        """기존 file_drop 조건을 만족하는 인자를 쓴다."""
        event = self.syscall("NtCreateFile", obj_name="\\??\\C:\\" + name,
                             args=["0x0", "0x40000000", "0x0", "0x0", "0x0", "0x0", "0x0", "0x2", "0x0"])
        event["status"] = "0x0" if success else "0xc0000001"
        return event

    # @brief API 사건을 만든다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def api(self, name, seq=1, **fields):
        """exe에서 직접 부른 API를 만든다."""
        return dict(ev="api_call", pid="0x1", fn="mod!" + name, caller="exe", seq=seq, **fields)

    # @brief 실행 폴더를 만든다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 12행 공통
    def add(self, policy_id="empty", events=(), number=1, set_name="malware", **meta):
        """표준 시작 줄 뒤에 합성 사건을 쓰고 실행 경로를 낸다."""
        sha = f"{number:064x}"
        path = os.path.join(self.round, set_name, sha, policy_id)
        os.makedirs(path, exist_ok=True)
        data = dict(sha256=sha, set=set_name, policy=dict(id=policy_id, sha256="hash-" + policy_id))
        data.update(meta)
        self.write_json(os.path.join(path, "meta.json"), data)
        with open(os.path.join(path, "events.jsonl"), "w", encoding="utf-8") as file:
            for event in [dict(ev="run_start"), *events]:
                file.write(json.dumps(event, separators=(",", ":")) + "\n")
        return path

    # @brief 스캐너에 사건을 먹인다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 3행
    def scan(self, events, cls=ee.ItemScan):
        """주어진 스캐너 하나에 사건들을 차례로 넣는다."""
        scan = cls()
        for event in events:
            scan.feed(event)
        return scan

    # @brief 명령의 양쪽 출력을 받는다.
    # @note 우리 시험 (BM05): 계획 시험 표 4 ~ 12행
    def call(self, *extra, out=None):
        """실제 main을 임시 입력으로 부른다."""
        stdout, stderr = io.StringIO(), io.StringIO()
        args = ["--round", "90", "--runs-root", self.root, "--out-root", out or self.out, "--jobs", "1", *extra]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = ee.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    # @brief 출력 표를 읽는다.
    # @note 우리 시험 (BM05): 계획 시험 표 4 ~ 12행
    def rows(self, name="samples", out=None):
        """CSV를 칸 이름으로 읽는다."""
        with open(os.path.join(out or self.out, "round90", name + ".csv"), newline="") as file:
            return list(csv.DictReader(file))

    # @brief 출력 파일 바이트를 읽는다.
    # @note 우리 시험 (BM05): 계획 시험 표 11 ~ 12행
    def output(self, name, out=None):
        """바이트 비교를 위해 파일을 그대로 읽는다."""
        with open(os.path.join(out or self.out, "round90", name), "rb") as file:
            return file.read()

    # @brief 대상 규칙에 필요한 사건 묶음을 만든다.
    # @note 우리 시험 (BM05): 계획 시험 표 1 ~ 2행
    def target_events(self):
        """키 root·자식·외부 pid·API 반환을 모두 포함한다."""
        return [self.syscall("NtOpenKey", obj_name="root", out={"KeyHandle": "0x10"}),
                self.syscall("NtOpenKeyEx", obj_root="0x10", obj_name="sub", out={"KeyHandle": "0x11"}),
                self.syscall("NtSetValueKey", args=["0x11"], value_name="value"),
                self.syscall("NtSetValueKey", args=["0xff"], value_name="unknown"), self.drop(),
                self.syscall("NtCreateUserProcess", child={"pid": "0x2", "image_path": "child.exe"},
                             out={"ProcessHandle": "0x20"}), self.syscall("NtCreateUserProcess"),
                self.syscall("NtOpenProcess", target={"pid": "0x2"}, out={"ProcessHandle": "0x21"}),
                self.syscall("NtOpenProcess", target={"pid": "0x99"}, out={"ProcessHandle": "0x22"}),
                self.syscall("NtProtectVirtualMemory", args=["0x21"]),
                self.syscall("NtProtectVirtualMemory", args=["0x22"]),
                self.syscall("NtDeviceIoControlFile", args=["0x0"] * 5 + ["0x12007"]),
                self.api("getaddrinfo", texts={"host": "example.test"}),
                self.api("OpenSCManagerW", seq=5, texts={"machine": "server"}),
                dict(ev="api_ret", call=5, rax="0x100")]

    # @brief 항목의 대상 이름을 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 1행
    def test_targets(self):
        """키 root 이음과 프로세스 이름 및 API 대상을 확인한다."""
        items = self.scan(self.target_events()).items()
        targets = {kind: {t for k, _, t in items if k == kind} for kind in ee.rc.BEH_LETTERS}
        self.assertEqual(targets["r"], {"root\\sub\\value", "?\\unknown"})
        self.assertEqual(targets["f"], {"\\??\\C:\\A"})
        self.assertEqual(targets["p"], {"child.exe", "?"})
        self.assertEqual(targets["i"], {"child.exe", "pid:0x99"})
        self.assertEqual(targets["n"], {"afd:0x12007", "getaddrinfo:example.test"})
        self.assertTrue({("s", l, "OpenSCManagerW:server") for l in ee.LEVELS} <= items)
        events = [self.api("CopyFileW", texts={"first": "", "second": "ignored"})]
        self.assertIn(("f", "try", "CopyFileW"), self.scan(events).items())
        events = [self.syscall("NtOpenKey", obj_name="other", out={"KeyHandle": "0x11"}),
                  self.syscall("NtSetValueKey", pid_other="unused", args=["0x11"], value_name="v")]
        events[-1]["pid"] = "0x9"
        self.assertIn(("r", "try", "?\\v"), self.scan(events).items())

    # @brief 기존 글자 셈과 단계별 항목을 견준다.
    # @note 우리 시험 (BM05): 계획 시험 표 2행
    def test_letters_same(self):
        """원격 쓰기 짝을 포함해 상속 전후의 글자가 같다."""
        events = self.target_events() + [self.api("WriteProcessMemory", args=["0x20"]),
                                        self.syscall("NtWriteVirtualMemory", args=["0x20"])]
        scan, old = self.scan(events), self.scan(events, ee.rc.BehaviorScan)
        for level in ee.LEVELS:
            letters = "".join(k for k in ee.rc.BEH_LETTERS if any(
                i[0] == k and i[1] == level for i in scan.items())) or None
            self.assertEqual(letters, old.letters(level == "try"))
        self.assertIn(("i", "reach", "child.exe"), scan.items())
        pair = self.scan([events[5], events[-1], events[-2]])
        self.assertIn(("i", "reach", "child.exe"), pair.items())

    # @brief 탐색이 만든 행위와 핸들을 제외한다.
    # @note 우리 시험 (BM05): 계획 시험 표 3행
    def test_explore_line_skipped(self):
        """같은 drop 줄도 by 값에 따라 셈에서 빠진다."""
        event = self.drop()
        event["by"] = "explore"
        self.assertFalse(self.scan([event]).items())
        event["by"] = "team"
        self.assertEqual({i[0] for i in self.scan([event]).items()}, {"f"})
        opened = self.syscall("NtOpenKey", obj_name="hidden", out={"KeyHandle": "0x10"})
        opened["by"] = "explore"
        scan = self.scan([opened, self.syscall("NtSetValueKey", args=["0x10"], value_name="v")])
        self.assertIn(("r", "try", "?\\v"), scan.items())

    # @brief 걸림 앞 원문과 줄 수를 견준다.
    # @note 우리 시험 (BM05): 계획 시험 표 4행
    def test_hit_and_shaky(self):
        """anchor seq가 아니라 원문 줄 위치가 비교 경계다."""
        base = self.add(events=[dict(ev="note", value=1), dict(ev="run_end")])
        hit = dict(ev="syscall", by="explore", seq=999, name="NtOpenKey", obj_name="key")
        cases = [([dict(ev="note", value=1), dict(ev="run_end")], 0, 0),
                 ([dict(ev="note", value=2), dict(ev="run_end")], 0, 1),
                 ([dict(ev="note", value=1), hit], 1, 0),
                 ([dict(ev="note", value=2), hit], 1, 1),
                 ([dict(ev="note", value=1)], 0, 1),
                 ([dict(ev="note", value=1), dict(ev="run_end"), dict(ev="note"), hit], 1, 1)]
        for index, (events, expected_hit, shaky) in enumerate(cases):
            policy = f"p{index}"
            path = self.add(policy, events)
            row = ee.read_run(path, "malware", f"{1:064x}", policy)
            self.assertEqual(row["hit"], expected_hit)
            self.assertEqual(ee.is_shaky(base, path, row["anchor_pos"]), bool(shaky))
        self.assertEqual(self.call()[0], 0)
        row = next(r for r in self.rows("runs") if r["policy"] == "p2")
        self.assertEqual((row["anchor_seq"], row["anchor"]), ("999", "NtOpenKey key"))

    # @brief 종료 우선순위와 깨진 줄 수를 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 5행
    def test_end_kinds(self):
        """stop이 run_end와 timeout보다 우선한다."""
        cases = [([dict(ev="stop", reason="ONE"), dict(ev="stop", reason="TWO"), dict(ev="run_end")],
                  True, "stop:ONE"), ([dict(ev="run_end")], True, "exit"),
                 ([], True, "timeout"), ([], False, "cut")]
        for index, (events, timeout, end) in enumerate(cases):
            path = self.add(f"p{index}", events, timed_out=timeout)
            with open(os.path.join(path, "events.jsonl"), "ab") as file:
                file.write(b"broken\n[]\n")
            row = ee.read_run(path, "malware", f"{1:064x}", f"p{index}")
            self.assertEqual((row["end"], row["events"]), (end, len(events) + 3))

    # @brief 새 항목 출처와 잃은 항목을 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 6행
    def test_new_items(self):
        """흔들린 정책은 새 항목 출처에 들어가지 않는다."""
        hit = dict(ev="note", by="explore", seq=1)
        self.add(events=[self.drop("A")])
        self.add("p1", [hit, self.drop("A"), self.drop("B")])
        self.add("p2", [hit, self.drop("B"), self.drop("C")])
        self.add("p0", [dict(ev="different"), self.drop("D")])
        self.assertEqual(self.call()[0], 0)
        items = self.rows("items")
        self.assertEqual({r["target"][-1] for r in items}, {"B", "C"})
        for row in items:
            self.assertEqual((row["first_policy"], row["policies"]),
                             ("p1", "2") if row["target"].endswith("B") else ("p2", "1"))
        runs = {r["policy"]: r for r in self.rows("runs")}
        self.assertEqual((runs["p1"]["new"], runs["p1"]["lost"]), ("2", "0"))
        self.assertEqual((runs["p2"]["new"], runs["p2"]["lost"]), ("4", "2"))
        self.assertEqual((runs["p0"]["new"], runs["p0"]["shaky"]), ("2", "1"))
        self.assertEqual((self.rows()[0]["usable"], self.rows()[0]["new_items"]), ("2", "4"))

    # @brief 일곱 판정과 단계 승격을 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 7행
    def test_verdicts(self):
        """새 단계와 새 대상은 서로 다른 판정을 낸다."""
        a, b = ("f", "try", "A"), ("f", "reach", "A")
        cases = [(None, 1, set(), "no_base"), ({a}, 0, set(), "no_runs"),
                 ({a}, 1, set(), "no_extra"), ({a}, 1, {b}, "strong"),
                 ({a}, 1, {("f", "try", "B")}, "mild"),
                 (set(), 1, {a}, "fully_evasive"), (set(), 1, set(), "inconclusive")]
        for base, usable, new, expected in cases:
            self.assertEqual(ee.verdict(base, usable, new), expected)
        self.add(events=[self.drop(success=False)])
        self.add("promote", [dict(ev="note", by="explore"), self.drop()])
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(self.rows()[0]["verdict"], "strong")

    # @brief 회피 경로의 세 조건을 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 8행
    def test_evasion(self):
        """걸림·잃음이 있고 새 항목이 없을 때만 회피 경로다."""
        hit = dict(ev="note", by="explore")
        self.add(events=[self.drop()])
        self.add("lost", [hit])
        self.add("new", [hit, self.drop("B")])
        self.add("same", [hit, self.drop()])
        self.add("shaky", [dict(ev="different"), hit])
        self.assertEqual(self.call()[0], 0)
        runs = {r["policy"]: r for r in self.rows("runs")}
        self.assertEqual({p for p, r in runs.items() if r["evasion"] == "1"}, {"lost"})
        self.assertEqual(self.rows()[0]["evasion_paths"], "1")

    # @brief 잘못된 실행의 빈칸과 분류를 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 9행
    def test_bad_runs(self):
        """bad 실행은 runs에만 세며 항목과 usable에서 빠진다."""
        self.add()
        self.add("meta", sha256="wrong")
        self.add("policy", policy=dict(id="wrong", sha256="known"))
        missing = self.add("missing")
        os.unlink(os.path.join(missing, "events.jsonl"))
        linked = self.add("linked")
        os.unlink(os.path.join(linked, "events.jsonl"))
        os.symlink(os.path.join(self.add("valid"), "events.jsonl"), os.path.join(linked, "events.jsonl"))
        first = self.add("first")
        self.write_json(os.path.join(first, "events.jsonl"), dict(ev="wrong"))
        self.add("orphan", number=2)
        self.assertEqual(self.call()[0], 0)
        rows = {r["policy"]: r for r in self.rows("runs") if r["sha256"] == f"{1:064x}"}
        for policy in ("meta", "policy", "missing", "linked", "first"):
            row = rows[policy]
            self.assertEqual((row["ok"], row["bad"]), ("0", policy if policy in ("meta", "policy") else "events"))
            self.assertTrue(all(row[k] == "" for k in ee.RUN_COLUMNS[6:]))
        self.assertEqual((self.rows()[0]["runs"], self.rows()[0]["usable"]), ("6", "1"))
        self.assertEqual(self.rows()[1]["verdict"], "no_base")
        self.assertTrue(all(self.rows()[1][k] == "" for k in ee.SAMPLE_COLUMNS[2:5] + ee.SAMPLE_COLUMNS[6:12]))

    # @brief 회차 입력을 쓰기 전에 막는다.
    # @note 우리 시험 (BM05): 계획 시험 표 10행
    def test_round_guard(self):
        """잘못된 runner와 옵션은 출력 폴더를 만들지 않는다."""
        path = os.path.join(self.round, "runner.json")
        os.unlink(path)
        self.assertEqual(self.call()[0], 2)
        for data in ({}, [], dict(mode="other")):
            self.write_json(path, data)
            code, _, err = self.call()
            self.assertEqual(code, 2)
            self.assertTrue(err.startswith("explore_eval: "))
            self.assertFalse(os.path.exists(self.out))
        self.write_json(path, dict(mode=ee.round_runner.MODE_EXPLORE))
        for extra in (("--jobs", "0"), ("--base", ".."), ("--base", "bad/id")):
            self.assertEqual(self.call(*extra)[0], 2)
        normal = os.path.join(self.round, "normal")
        self.add(number=99, set_name="normal")
        linked = os.path.join(self.round, "malware_x86")
        os.symlink(normal, linked)
        original = ee.os.scandir
        def guarded(path):
            """normal 폴더를 열면 시험을 실패시킨다."""
            self.assertNotEqual(path, normal)
            return original(path)
        with mock.patch.object(ee.os, "scandir", side_effect=guarded):
            self.assertEqual(self.call()[0], 0)
        self.assertNotIn(f"{99:064x}", {row["sha256"] for row in self.rows()})
        os.unlink(linked)
        self.write_json(linked, {})
        self.assertEqual(self.call()[0], 0)

    # @brief 일꾼 수와 반복 쓰기의 바이트를 견준다.
    # @note 우리 시험 (BM05): 계획 시험 표 11행
    def test_outputs_stable(self):
        """jobs 1·2와 덮어쓰기에서 네 파일이 같다."""
        hit = dict(ev="note", by="explore")
        for number, set_name in ((2, "malware_x86"), (2, "malware"), (1, "malware")):
            self.add(number=number, set_name=set_name)
            for policy in ("z", "a"):
                self.add(policy, [hit, self.drop("Z"), self.drop("A")], number, set_name)
        out2 = os.path.join(self.root, "other")
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(self.call("--jobs", "2", out=out2)[0], 0)
        names = ("samples.csv", "runs.csv", "items.csv", "summary.md")
        before = {n: self.output(n) for n in names}
        self.assertEqual(self.call()[0], 0)
        for name in names:
            self.assertEqual(before[name], self.output(name, out2))
            self.assertEqual(before[name], self.output(name))
            self.assertNotIn(b"\r", before[name])
        for name, columns in zip(names, (ee.SAMPLE_COLUMNS, ee.RUN_COLUMNS, ee.ITEM_COLUMNS)):
            self.assertEqual(before[name].splitlines()[0].decode(), ",".join(columns))
        rows = self.rows("runs")
        self.assertEqual([(r["set"], r["sha256"], r["policy"]) for r in rows], sorted(
            [(r["set"], r["sha256"], r["policy"]) for r in rows], key=lambda x: (ee.EVAL_SETS.index(x[0]), *x[1:])))

    # @brief 요약의 판정과 합계를 확인한다.
    # @note 우리 시험 (BM05): 계획 시험 표 12행
    def test_summary(self):
        """0인 판정·글자도 쓰고 경로는 쓰지 않는다."""
        self.add()
        self.add("p", [dict(ev="note", by="explore"), self.drop()])
        self.assertEqual(self.call()[0], 0)
        text = self.output("summary.md").decode()
        self.assertIn("| fully_evasive | 기준 행위 없음 · 새 항목 있음 | 1 |", text)
        self.assertIn("| 1 | 1 | 0 | 1 | 0 |", text)
        self.assertIn("| f | 1 | 1 |", text)
        for kind in ee.rc.BEH_LETTERS.replace("f", ""):
            self.assertIn(f"| {kind} | 0 | 0 |", text)
        for verdict in ee.VERDICTS:
            self.assertIn(f"| {verdict} |", text)
        self.assertIn("- 에뮬레이터 sha256: abc", text)
        self.assertNotIn(self.root, text)
        self.assertNotIn("per_sample", text)


    # @brief 투영에 넣는 칸과 빼는 칸을 확인한다.
    # @note 우리 시험 (BM06): 계획 시험 표 1행
    def test_projection_key(self):
        """세는 값은 무시하고 이름·글·결과의 변경은 구분한다."""
        event = dict(ev="syscall", name="NtOpenKey", obj_name="key", value_name="v", status="0x0",
                     texts={"text": "한글"}, child={"image_path": "child.exe"})
        key = ee.line_key(event)
        excluded = ("seq", "pid", "tid", "rip", "num", "args", "out", "obj_root", "obj_attr", "by",
                    "explore", "team_reason", "rax", "call", "from", "to")
        for field in excluded:
            with self.subTest(excluded=field):
                self.assertEqual(key, ee.line_key(dict(event, **{field: "changed"})))
        included = {"name": "other", "obj_name": "other", "value_name": "other", "status": "0xc0000001",
                    "texts": {"text": "other"}, "child": {"image_path": "other.exe"}}
        for field, value in included.items():
            with self.subTest(included=field):
                self.assertNotEqual(key, ee.line_key(dict(event, **{field: value})))
        self.assertEqual(ee.line_key(None), ee.line_key(None))
        self.assertNotEqual(ee.line_key(None), ee.line_key({}))

    # @brief 앞뒤 공통 구간과 가운데 개수 차이를 확인한다.
    # @note 우리 시험 (BM06): 계획 시험 표 2행
    def test_divergence(self):
        """삽입·삭제·교체·순서 바뀜과 빈 꼬리를 견준다."""
        cases = [("ab", "ab", (0, 0, 0, 0)), ("ab", "xab", (1, 2, 1, 0)),
                 ("xyab", "ab", (1, 1, 0, 2)), ("xyab", "zwab", (1, 3, 2, 2)),
                 ("abcdxy", "abcdzy", (5, 6, 1, 1)), ("abc", "bac", (1, 3, 0, 0)),
                 ("ab", "ac", (2, 0, 1, 1)), ("", "x", (1, 0, 1, 0))]
        for base, run, expected in cases:
            with self.subTest(base=base, run=run):
                self.assertEqual(ee.divergence(list(base), list(run)), expected)

    # @brief 갈림 CSV 칸과 요약 표를 확인한다.
    # @note 우리 시험 (BM06): 계획 시험 표 3행
    def test_split_columns(self):
        """걸린 usable만 세고 그 밖 실행의 네 칸은 비운다."""
        anchor = self.syscall("NtClose", seq=1)
        tail = [dict(ev="note", name="tail"), dict(ev="run_end")]
        hit = dict(anchor, by="explore")
        self.add(events=[anchor, *tail])
        self.add("extra", [hit, dict(ev="note", name="extra"), *tail])
        self.add("same", [hit, dict(tail[0], seq=99, args=["0xff"]), tail[1]])
        self.add("shaky", [dict(ev="note", name="before"), hit, *tail])
        self.add("nohit", [anchor, *tail])
        bad = self.add("bad", [hit, *tail])
        self.write_json(os.path.join(bad, "meta.json"), {})
        self.assertEqual(self.call()[0], 0)
        rows = {row["policy"]: row for row in self.rows("runs")}
        for policy, expected in (("extra", ("1", "2", "1", "0")), ("same", ("0", "0", "0", "0")),
                                 ("empty", ("",) * 4), ("shaky", ("",) * 4),
                                 ("nohit", ("",) * 4), ("bad", ("",) * 4)):
            self.assertEqual(tuple(rows[policy][f] for f in ee.SPLIT_COLUMNS), expected)
        self.assertEqual(self.rows()[0]["split"], "1")
        text = "## 갈림 (걸린 usable 실행)\n\n| 걸림 | 갈림 | 안 갈림 | 다시 만남 | 끝까지 다름 |\n"
        self.assertIn(text + "|---|---|---|---|---|\n| 2 | 1 | 1 | 1 | 0 |\n",
                      self.output("summary.md").decode("utf-8"))

    # @brief 줄 묶음을 zstd로 싼다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 블록 칸
    def pack(self, path, lines):
        """실행기와 같은 zstd 명령으로 블록 곁 파일을 싼다."""
        packed = ee.round_runner.subprocess.run(ee.round_runner.PACK_CMD, input=b"".join(lines),
                                                stdout=ee.round_runner.subprocess.PIPE, check=True).stdout
        with open(path, "wb") as file:
            file.write(packed)

    # @brief 끝 종료값과 예외 코드 칸을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ⑤ 두 칸
    def test_end_columns(self):
        """첫 pid 줄의 process_exit와 마지막 둘째 기회 예외만 남긴다."""
        events = [dict(self.syscall("NtClose"), pid="0x10"),
                  dict(ev="exception", pid="0x10", code="0xc0000005", first_chance=True),
                  dict(ev="exception", pid="0x20", code="0xc0000094", first_chance=False),
                  dict(ev="process_exit", pid="0x20", status="0x00000001"),
                  dict(ev="process_exit", pid="0x10", status="0xc0000409"),
                  dict(ev="exception", pid="0x10", code="0x80000003", first_chance=True), dict(ev="run_end")]
        self.add(events=events)
        self.add("p1", [dict(ev="note", by="explore"), dict(ev="run_end")])
        self.assertEqual(self.call()[0], 0)
        runs = {row["policy"]: row for row in self.rows("runs")}
        self.assertEqual((runs["empty"]["exit_status"], runs["empty"]["exc_code"]), ("0xc0000409", "0xc0000094"))
        self.assertEqual((runs["p1"]["exit_status"], runs["p1"]["exc_code"]), ("", ""))

    # @brief 시간 끝 기준과 같이 간 구간의 바이트·새 항목 창을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ④ 짧은 쪽 바이트 · 새 창
    def test_cmp_new_window(self):
        """기준이 끊기면 짧은 쪽까지만 견주고 기준 줄 수 앞에서 처음 나온 새 항목만 센다."""
        note1, note2, hit = dict(ev="note", value=1), dict(ev="note", value=2), dict(ev="note", by="explore")
        base = [note1, note2, self.drop("A")]
        self.add(events=base, timed_out=True)
        self.add("p1", [*base, self.drop("B"), dict(ev="run_end")])
        self.add("p2", [note1, hit, self.drop("B"), self.drop("A"), self.drop("C"), dict(ev="run_end")])
        self.add("p3", [note2, *base[1:], dict(ev="run_end")])
        self.assertEqual(self.call()[0], 0)
        runs = {row["policy"]: row for row in self.rows("runs")}
        cut = len(base) + 1
        self.assertEqual(runs["empty"]["events"], str(cut))
        expected = {"p1": ("1", "0", "2", "0"), "p2": ("0", "0", "4", "2"), "p3": ("1", "1", "0", "0")}
        for policy, values in expected.items():
            self.assertEqual(tuple(runs[policy][k] for k in ("shaky", "shaky_cmp", "new", "new_cmp")), values)
        self.assertEqual(runs["empty"]["shaky_cmp"], "")
        self.assertEqual(self.rows()[0]["usable_cmp"], "2")

    # @brief 시간 끝 실행의 잃음 창과 회피 cmp 셈을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ④ 잃음 창
    def test_cmp_lost_window(self):
        """실행이 끊기면 실행 줄 수 앞에서 처음 나온 기준 항목만 잃음으로 센다."""
        hit, note = dict(ev="note", by="explore"), dict(ev="note")
        self.add(events=[self.drop("A"), note, self.drop("B"), dict(ev="run_end")])
        self.add("p1", [self.drop("A"), note], timed_out=True)
        self.add("p2", [hit, note])
        self.assertEqual(self.call()[0], 0)
        runs = {row["policy"]: row for row in self.rows("runs")}
        self.assertEqual(tuple(runs["p1"][k] for k in ("shaky", "shaky_cmp", "lost", "lost_cmp")), ("1", "0", "2", "0"))
        self.assertEqual(tuple(runs["p2"][k] for k in ("shaky", "shaky_cmp", "lost", "lost_cmp")), ("0", "0", "4", "2"))
        self.assertEqual((runs["p2"]["new_cmp"], self.rows()[0]["evasion_cmp"]), ("0", "1"))

    # @brief 기준 stop 샘플의 판정 칸을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ⑥
    def test_base_stop(self):
        """기준 끝이 stop이면 옛 판정은 두고 verdict2만 base_stop이다."""
        self.add(events=[dict(ev="stop", reason="gui_idle")])
        self.add("p1", [dict(ev="note", by="explore"), self.drop("B")])
        self.add(number=2, events=[dict(ev="run_end")])
        self.add("p1", [dict(ev="note", by="explore"), self.drop("B")], number=2)
        self.assertEqual(self.call()[0], 0)
        rows = self.rows()
        self.assertEqual([(r["base_end"], r["verdict"], r["verdict2"]) for r in rows],
                         [("stop:gui_idle", "fully_evasive", "base_stop"), ("exit", "fully_evasive", "fully_evasive")])
        self.assertIn("| base_stop | 1 |", self.output("summary.md").decode())

    # @brief 여러 샘플의 같은 새 항목을 common으로 접는다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ② 4 샘플 common · 3 샘플 own · SID 접기 · Ryuk 꼴
    def test_common_own(self):
        """4 샘플이 겹친 열쇠는 common, 3 샘플이면 own이며 꼴은 마지막 조각으로 묶는다."""
        hit = dict(ev="note", by="explore")
        for number in range(1, 6):
            names = (["Catalog", f"Users\\S-1-5-21-{number}-{number + 7}\\x"] if number <= 4 else
                     ["PerfLogs\\RyukReadMe.html", "Users\\RyukReadMe.html"]) + (["Three"] if number <= 3 else [])
            self.add(number=number, events=[dict(ev="run_end")])
            self.add("f1", [hit, *(self.drop(name) for name in names), dict(ev="run_end")], number)
        self.add("f1", number=6, sha256="wrong")
        self.add("f2", [hit], number=6)
        self.add("f3", [hit, self.drop("Z")], number=6)
        self.add(number=6, events=[dict(ev="run_end")])
        self.assertEqual(self.call()[0], 0)
        cells = [(r["own_items"], r["common_items"], r["own_shapes"], r["first_own"]) for r in self.rows()]
        self.assertEqual(cells, [("2", "4", "2", "1")] * 3 + [("0", "4", "0", "")] + [("4", "0", "2", "1"),
                                                                                      ("2", "0", "2", "3")])
        runs = {(r["sha256"], r["policy"]): r["new_own"] for r in self.rows("runs")}
        self.assertEqual((runs[f"{1:064x}", "f1"], runs[f"{4:064x}", "f1"], runs[f"{6:064x}", "f1"]), ("2", "0", ""))
        items = {(r["sha256"][-1], r["target"].rsplit("\\", 1)[-1], r["level"]): r for r in self.rows("items")}
        self.assertEqual((items["1", "Catalog", "try"]["common"], items["1", "Three", "try"]["common"]), ("1", "0"))
        self.assertEqual((items["2", "x", "reach"]["common"], items["5", "RyukReadMe.html", "try"]["shape"]),
                         ("1", "ryukreadme.html"))
        self.assertEqual((ee.item_shape("\\x\\deadbeef12.log"), ee.item_shape("a/b:c12d")), ("#.log", "c#d"))
        self.assertEqual(ee.item_key(("f", "try", "\\REGISTRY\\USER\\S-1-5-21-9-8\\K")),
                         ("f", "try", "\\registry\\user\\s-1-5-21-*\\k"))

    # @brief cmp 새 항목만 있는 줄이 항목 차례에 끼는지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — ② items 줄
    def test_item_rows_union(self):
        """옛 출처 줄은 그대로 두고 cmp 줄은 항목 차례 자리에 끼운다."""
        sources = {("f", "try", "B"): ["p2"], ("r", "try", "A"): ["p1", "p3"]}
        cmp_sources = {("f", "try", "B"): ["p2"], ("f", "try", "Q"): ["p9"]}
        rows = ee.item_rows(dict(set="malware", sha256="s"), sources, cmp_sources, frozenset({("f", "try", "q")}))
        self.assertEqual([(r["target"], r["first_policy"], r["policies"], r["cmp_first"], r["cmp_policies"], r["common"])
                          for r in rows], [("A", "p1", 2, "", 0, 0), ("B", "p2", 1, "p2", 1, 0), ("Q", "", 0, "p9", 1, 1)])

    # @brief 블록 곁 파일 칸을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 블록 칸
    def test_block_columns(self):
        """서로 다른 줄 수와 기준에 없는 줄 수를 세고 파일이 없으면 빈 칸이다."""
        base = self.add(events=[dict(ev="note"), dict(ev="run_end")])
        with open(os.path.join(base, "blocks.txt"), "wb") as file:
            file.write(b"exe +0x1 a\nexe +0x2 a\nexe +0x1 a\n")
        hit = dict(ev="note", by="explore")
        self.pack(os.path.join(self.add("r1", [hit, dict(ev="run_end")]), "blocks.txt.zst"),
                  [b"exe +0x1 a\n", b"exe +0x3 a\n", b"exe +0x3 a\n"])
        self.add("r2", [hit, dict(ev="run_end")])
        self.assertEqual(self.call()[0], 0)
        runs = {row["policy"]: row for row in self.rows("runs")}
        self.assertEqual([(runs[p]["blocks"], runs[p]["blocks_new"]) for p in ("empty", "r1", "r2")],
                         [("2", ""), ("2", "1"), ("", "")])
        self.assertEqual(self.rows()[0]["block_runs"], "1")

    # @brief 팔마다 나눠 쓴 평가와 팔 표를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — --arms
    def test_arms(self):
        """팔 폴더 넷·arms.md를 쓰고 팔 f 옛 칸은 팔 없이 본 평가와 같다."""
        hit = dict(ev="note", by="explore")
        self.add(events=[dict(ev="run_end")])
        for policy, events in (("empty2", []), ("x1", []), ("f1", [hit, self.drop("A")]), ("c1", [hit, self.drop("B")]),
                               ("c2", [hit, self.drop("C")]), ("d1", [hit])):
            self.add(policy, [*events, dict(ev="run_end")])
        for bad in ("f,f", "F", "e", "ab", ""):
            self.assertEqual(self.call("--arms", bad)[0], 2)
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual(self.call("--arms", "f,c,d")[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.out, "round90", "samples.csv")))
        text = self.output("arms.md").decode()
        for line in ("| f | 1 | 1 | 1 | 2 | 2 | 0 | 0 | 0 | 1 | 0 | 1 | 0/1 |",
                     "| c | 2 | 2 | 2 | 4 | 4 | 0 | 0 | 0 | 1 | 0 | 1 | 0/2 |",
                     "| d | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - | 1/1 |"):
            self.assertIn(line, text)
        self.assertNotIn(self.root, text)
        self.assertEqual({r["policy"] for r in self.rows("arm-f/runs")}, {"empty", "empty2", "x1", "f1"})
        for policy in ("c1", "c2", "d1"):
            ee.round_runner.shutil.rmtree(os.path.join(self.round, "malware", f"{1:064x}", policy))
        other = os.path.join(self.root, "plain")
        self.assertEqual(self.call(out=other)[0], 0)
        for name, columns in (("samples", ee.SAMPLE_COLUMNS[:14]), ("runs", ee.RUN_COLUMNS[:23]),
                              ("items", ee.ITEM_COLUMNS[:7])):
            old = lambda rows: [[row[c] for c in columns] for row in rows]
            self.assertEqual(old(self.rows("arm-f/" + name)), old(self.rows(name, other)))

    # @brief cmp 만 새 줄이 옛 새 항목 표를 바꾸지 않는지 확인한다.
    # @note 우리 시험 (BR06): 02 시도 1 고칠 것 1 — 옛 칸 · 옛 값 그대로
    def test_summary_cmp_only(self):
        """policies 0인 cmp 만 줄이 있어도 '## 새 항목' 표는 옛 새 항목만 센다."""
        args = ee.argparse.Namespace(round="90", base="empty")
        text = lambda items: ee.summary_text(args, {}, [], [], items)
        old = [dict(kind="f", level=level, policies=1) for level in ("try", "reach")]
        cmp_only = [dict(kind="f", level="try", policies=0), dict(kind="r", level="reach", policies=0)]
        self.assertEqual(text(old + cmp_only), text(old))
        self.assertEqual(text(cmp_only), text([]))
        self.assertIn("| f | 1 | 1 |", text(old + cmp_only))
        self.assertIn("| r | 0 | 0 |", text(old + cmp_only))


if __name__ == "__main__":
    unittest.main()
