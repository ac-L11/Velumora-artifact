#!/usr/bin/env python3
"""대표 묶음 도구 시험 — 임시 CSV와 가짜 PE만 쓴다."""
import contextlib
import csv
import io
import os
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deep_runner
import explore_rep as er


class ExploreRepTest(unittest.TestCase):
    """명령 입구에서 선택 규칙과 점수·쓰기 경계를 검증한다."""

    # @brief 임시 입력을 준비한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def setUp(self):
        """회차와 샘플 목록 및 출력 경로를 준비한다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round = os.path.join(self.root, "round")
        self.explore = os.path.join(self.root, "explore")
        os.makedirs(self.round)
        os.makedirs(self.explore)
        self.pilot = os.path.join(self.root, "pilot.csv")
        self.rep = os.path.join(self.root, "rep.csv")
        self.out = os.path.join(self.root, "output", "result")
        self.grades, self.classified, self.pilots, self.reps = [], [], [], []
        self.categories = {name: [{"sha256": "f" * 64, "categories": "unused"}] for name in er.SETS}
        for name in er.SETS:
            os.makedirs(os.path.join(self.root, er.round_runner.SET_DIRS[name], "samples"))

    # @brief CSV를 쓴다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def write_csv(self, path, columns, rows, encoding="utf-8"):
        """필수 머리와 LF를 가진 CSV를 쓴다."""
        with open(path, "w", encoding=encoding, newline="") as file:
            writer = csv.DictWriter(file, fieldnames=columns, lineterminator="\n")
            writer.writeheader()
            writer.writerows({name: row.get(name, "") for name in columns} for row in rows)

    # @brief 연결된 표 한 줄을 만든다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def add(self, number, b="done", grade="faithful", beh="", category="alpha", set_name="malware", fail=""):
        """같은 열쇠를 가진 grade·classify·목록·rep 줄을 만든다."""
        sha = f"{number:064x}"
        row = dict(set=set_name, sha256=sha, category=category)
        self.grades.append(dict(row, bottleneck=b, grade=grade))
        self.classified.append(dict(row, candidate="done", beh_reach=beh, connect_fail=fail))
        if category:
            self.categories[set_name].append(dict(sha256=sha, categories=category + ";ignored"))
        self.reps.append(row)
        return sha

    # @brief 입력 표를 디스크에 쓴다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def inputs(self):
        """재사용 읽기 함수가 요구하는 머리로 표를 쓴다."""
        self.write_csv(os.path.join(self.round, "grade.csv"), er.rc.GRADE_COLUMNS, self.grades)
        self.write_csv(os.path.join(self.round, "classify.csv"), er.rc.CSV_COLUMNS, self.classified)
        for name in er.SETS:
            path = os.path.join(self.root, er.round_runner.SET_DIRS[name], er.round_runner.SET_LISTS[name])
            self.write_csv(path, ("sha256", "categories"), self.categories[name], encoding="utf-8-sig")
        self.write_csv(self.pilot, ("set", "sha256", "category"), self.pilots)
        self.write_csv(self.rep, ("set", "sha256", "category"), self.reps)

    # @brief main 출력을 모은다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def call(self, command="pick", extra=(), out=None):
        """하위 명령의 종료값과 표준 출력을 모은다."""
        stdout, stderr = io.StringIO(), io.StringIO()
        args = [command, "--round-dir", self.round, "--out", out or self.out]
        if command == "pick":
            args += ["--round", "22", "--samples-root", self.root, "--pilot", self.pilot]
        else:
            args += ["--rep", self.rep, "--explore-dir", self.explore, "--label", "r22"]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = er.main(args + list(extra))
        return code, stdout.getvalue(), stderr.getvalue()

    # @brief CSV 결과를 읽는다.
    # @note 우리 시험 (BX01): 계획 완료 기준 공통
    def rows(self, path=None):
        """출력 CSV를 사전 목록으로 읽는다."""
        with open(path or self.out, newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))

    # @brief 출력 바이트를 읽는다.
    # @note 우리 시험 (BX01): 계획 완료 기준 같은 입력 두 번
    def data(self, path):
        """파일 바이트를 그대로 읽는다."""
        with open(path, "rb") as file:
            return file.read()

    # @brief 가짜 PE를 만든다.
    # @note 우리 시험 (BX01): 계획 완료 기준 x86 net/rest
    def fake_pe(self, names=(), plus=False):
        """DLL 서술자와 구역 하나를 가진 PE32 또는 PE32+를 만든다."""
        data, pe = bytearray(4096), 0x80
        data[:2], data[pe:pe + 4] = b"MZ", b"PE\0\0"
        struct.pack_into("<I", data, 0x3c, pe)
        struct.pack_into("<HH", data, pe + 4, 0x14c, 1)
        opt, size = pe + 24, 240 if plus else 224
        struct.pack_into("<H", data, pe + 20, size)
        struct.pack_into("<H", data, opt, 0x20b if plus else 0x10b)
        directory = opt + (112 if plus else 96)
        struct.pack_into("<I", data, directory - 4, 16)
        struct.pack_into("<II", data, directory + 8, 0x1000 if names else 0, 40)
        struct.pack_into("<IIII", data, opt + size + 8, 0xe00, 0x1000, 0xe00, 0x200)
        for i, name in enumerate(names):
            raw = 0x800 + i * 256
            struct.pack_into("<I", data, 0x200 + i * 20 + 12, raw - 0x200 + 0x1000)
            data[raw:raw + len(name)] = name.encode("latin-1")
        return data

    # @brief PE를 해당 샘플 자리에 쓴다.
    # @note 우리 시험 (BX01): 계획 완료 기준 x86 net/rest
    def pe(self, number, names=(), plus=False, cut=None):
        """x86 표와 지정한 DLL 이름의 가짜 파일을 만든다."""
        sha = self.add(number, set_name="malware_x86")
        path = os.path.join(self.root, er.round_runner.SET_DIRS["malware_x86"], "samples", sha + ".exe")
        with open(path, "wb") as file:
            file.write(self.fake_pe(names, plus)[:cut])
        return sha

    # @brief 입력 오류의 쓰기 경계를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def assert_bad(self, command="pick", extra=()):
        """입력 오류는 종료 2이며 출력 부모도 만들지 않는다."""
        code, _, err = self.call(command, extra)
        self.assertEqual(code, 2, err)
        self.assertTrue(err.startswith("explore_rep: "))
        self.assertFalse(os.path.lexists(os.path.dirname(self.out)))

    # @brief 칸의 우선순위와 몫을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 칸 채우기
    def test_quotas(self):
        """겹치는 c2 조건을 먼저 적용하고 3·2·3·2를 고른다."""
        specs = [("entry → http_send_offline", "environment", ""), ("done", "faithful", "2"),
                 ("entry → winhttp_send_false", "fault", ""), ("entry → wait", "environment", ""),
                 ("entry → wait", "environment", ""), ("entry → a", "fault", ""),
                 ("entry → b", "fault", ""), ("entry → a", "fault", ""),
                 ("done", "faithful", ""), ("done", "faithful", ""), ("done", "undecided", "")]
        for i, (b, grade, fail) in enumerate(specs):
            self.add(i, b=b, grade=grade, fail=fail)
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        rows = self.rows()
        expected = [name for name, count in er.X64_QUOTA for _ in range(count)]
        self.assertEqual([row["bucket"] for row in rows], expected)
        self.assertEqual([row["rank"] for row in rows], [str(i) for i in range(1, len(expected) + 1)])

    # @brief 메움 순서를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 메우기 차례
    def test_fill_order(self):
        """env가 없으면 남은 c2 다음 full로 채운다."""
        for i in range(5):
            self.add(i, b="entry → connect_offline_retry")
        for i in range(5, 10):
            self.add(i, beh="p")
        for i in range(10, 13):
            self.add(i, b="entry → broken", grade="fault")
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        self.assertEqual([row["bucket"] for row in self.rows()], ["c2"] * 3 + ["fault"] * 3 + ["full"] * 2
                         + ["c2"] * 2)

    # @brief 큰 병목부터 번갈아 고르는지 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 서로 다른 병목 먼저
    def test_fault_round_robin(self):
        """pilot 우선은 병목 묶음 내부에만 적용한다."""
        for i, b in enumerate(("a", "a", "a", "b", "b", "c"), 1):
            self.add(i, b="entry → " + b, grade="fault")
        self.pilots = [self.reps[2], self.reps[-1]]
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        self.assertEqual([row["sha256"] for row in self.rows()],
                         [self.reps[i]["sha256"] for i in (2, 3, 5, 0, 4, 1)])

    # @brief full과 공통 pilot 순서를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 pilot 먼저
    def test_pilot_and_reach_priority(self):
        """full은 도달 표식 먼저이고 같은 표식 안에서 pilot 먼저다."""
        for i, beh in enumerate(("", "p", "rf", ""), 1):
            self.add(i, beh=beh)
        self.pilots = [self.reps[0], self.reps[2]]
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        self.assertEqual([row["sha256"] for row in self.rows()],
                         [self.reps[i]["sha256"] for i in (2, 1, 0, 3)])

    # @brief x86 몫과 import를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 x86 net/rest + 메움
    def test_x86_imports_and_fill(self):
        """PE32와 PE32+를 모두 읽고 net 부족분을 rest에서 채운다."""
        net = [self.pe(i, ("URLMON.DLL", "Ws2_32.DLL"), plus=(i == 2)) for i in (1, 2)]
        rest = [self.pe(i) for i in range(3, 13)]
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        rows = self.rows()
        self.assertEqual([row["sha256"] for row in rows], net + rest[:8])
        self.assertEqual([row["net_imports"] for row in rows[:2]], ["ws2_32.dll;urlmon.dll"] * len(net))
        self.assertEqual({row["imports_unreadable"] for row in rows}, {"0"})

    # @brief 반대 방향 메움도 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 x86 net/rest + 메움
    def test_x86_net_fill(self):
        """rest가 부족하면 남은 net을 뒤에 채운다."""
        shas = [self.pe(i, ("wininet.dll",)) for i in range(1, 12)]
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        self.assertEqual([row["sha256"] for row in self.rows()], shas[:er.PER_CATEGORY])

    # @brief 손상된 import를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 import 못 읽음
    def test_unreadable_imports(self):
        """잘린 import와 없는 파일은 rest이며 읽기 실패로 센다."""
        short = self.pe(1, ("wininet.dll",), cut=0x810)
        missing = self.add(2, set_name="malware_x86")
        self.inputs()
        code, text, err = self.call()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual({row["sha256"] for row in self.rows()}, {short, missing})
        self.assertTrue(all(row["bucket"] == "rest" and row["imports_unreadable"] == "1" for row in self.rows()))
        self.assertIn(f"imports_unreadable {len({short, missing})}", text)

    # @brief 유형 없는 줄과 제외 유형을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 --skip-category
    def test_skip_and_uncategorized(self):
        """제외 수는 후보 전체에서 세고 x64 import 칸은 비운다."""
        self.add(1, category="wiper")
        self.add(2, category="")
        chosen = self.add(3, category="beta")
        self.inputs()
        code, text, err = self.call(extra=("--skip-category", "wiper"))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("uncategorized 1 · skipped 1", text)
        self.assertEqual([row["sha256"] for row in self.rows()], [chosen])
        self.assertEqual([self.rows()[0][name] for name in ("net_imports", "imports_unreadable")], ["", ""])

    # @brief 빈 선택의 종료값을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def test_empty_pick(self):
        """고를 줄이 없으면 종료 1이며 부모도 만들지 않는다."""
        self.inputs()
        self.assertEqual(self.call(), (1, "", "explore_rep: no rows picked, nothing written\n"))
        self.assertFalse(os.path.exists(os.path.dirname(self.out)))

    # @brief 출력 덮어쓰기를 막는다.
    # @note 우리 시험 (BX01): 계획 완료 기준 있는 --out
    def test_existing_outputs(self):
        """입력이 없어도 기존 pick과 score 파일부터 보호한다."""
        for command, suffix in (("pick", ""), ("score", ".csv"), ("score", ".md")):
            path = os.path.join(self.root, "exists" + suffix)
            with open(path, "wb") as file:
                file.write(b"preserved")
            self.assertEqual(self.call(command, out=os.path.join(self.root, "exists"))[0], 2)
            self.assertEqual(self.data(path), b"preserved")
            os.unlink(path)

    # @brief 없는 입력을 거절한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def test_missing_inputs(self):
        """grade·classify 줄·목록 누락은 쓰기 전에 거절한다."""
        self.add(1)
        self.inputs()
        os.unlink(os.path.join(self.round, "grade.csv"))
        self.assert_bad()
        self.inputs()
        self.write_csv(os.path.join(self.round, "classify.csv"), er.rc.CSV_COLUMNS, [])
        self.assert_bad()
        self.inputs()
        path = os.path.join(self.root, er.round_runner.SET_DIRS[er.SETS[1]], er.round_runner.SET_LISTS[er.SETS[1]])
        os.unlink(path)
        self.assert_bad()

    # @brief 잘못된 입력 칸을 거절한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def test_invalid_classify_and_pilot(self):
        """정수 아닌 연결 실패와 틀린 classify·pilot을 거절한다."""
        self.add(1, fail="bad")
        self.inputs()
        self.assert_bad()
        self.classified[0]["connect_fail"] = ""
        self.classified[0]["candidate"] = "bad"
        self.inputs()
        self.assert_bad()
        self.classified[0]["candidate"] = "done"
        self.inputs()
        self.write_csv(self.pilot, ("set", "sha256", "category"), [dict(set="bad", sha256="bad")])
        self.assert_bad()

    # @brief 기본 점수의 손셈 입력을 만든다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ① ③
    def score_inputs(self):
        """두 x64와 두 x86의 분모와 표식을 준비한다."""
        self.add(1, beh="pf")
        self.add(2, b="entry → fault", grade="fault")
        self.add(3, b="init → failed", set_name="malware_x86")
        self.add(4, beh="n", set_name="malware_x86")
        self.inputs()

    # @brief 점수 표를 열쇠 사전으로 읽는다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ① ② ③
    def scores(self):
        """묶음·팔·잣대로 CSV 값을 찾게 한다."""
        return {(row["group"], row["arm"], row["metric"]): row["value"] for row in self.rows(self.out + ".csv")}

    # @brief 도달과 충실도 점수를 검증한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ① ③
    def test_base_score(self):
        """도달 평균은 표식이 있는 줄만 분모로 쓴다."""
        self.score_inputs()
        self.assertEqual(self.call("score")[0], 0)
        values = self.scores()
        # x64: reach=1/2, letters=2/1, fault=1/2, done=1/2; all letters=(2+1)/2.
        for metric, expected in (("rows", "2"), ("reach", "0.5000"), ("reach_letters", "2.0000"),
                                 ("fault", "0.5000"), ("done", "0.5000")):
            self.assertEqual(values["x64", "", metric], expected)
        self.assertEqual(values["all", "", "reach_letters"], "1.5000")
        self.assertEqual(values["x86", "", "x86_run"], "0.5000")
        self.assertNotIn(("all", "", "x86_run"), values)
        md = self.data(self.out + ".md").decode()
        self.assertIn("| reach_letters | 2.0000 | 1.0000 | 1.5000 |", md)

    # @brief 팔 실행 입력을 쓴다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ②
    def arm(self, name, specs, deep=False):
        """샘플 번호·정책·새 항목·order를 CSV로 만든다."""
        rows = [dict(set="malware", sha256=f"{number:064x}", policy=policy, new_items=new, order=order)
                for number, policy, new, order in specs]
        columns = deep_runner.DEEP_COLUMNS if deep else ("set", "sha256", "policy", "new_items")
        self.write_csv(os.path.join(self.explore, name), columns, rows)

    # @brief 팔 점수를 손셈과 견준다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ②
    def test_arm_score(self):
        """기준 줄과 rep 밖 줄을 빼고 deep order로 첫 발견을 센다."""
        self.score_inputs()
        # 앞 12자 충돌을 피하려고 deep 대상 sha의 접두사를 바꾼다.
        sha = "1" * 12 + self.reps[0]["sha256"][12:]
        for row in (self.reps[0], self.grades[0], self.classified[0]):
            row["sha256"] = sha
        self.inputs()
        n = int(sha, 16)
        self.arm("fuzz-c.csv", [(n, "empty", 90, 0), (n, "c1", "", 1), (2, "c1", 0, 1),
                                (n, "empty2", 90, 0), (n, "c2", 3, 2), (99, "c1", 70, 1)])
        self.arm("fuzz-d.csv", [(n, "d1", 2, 1), (2, "d1", 0, 1)])
        self.arm("deep-" + sha[:12] + ".csv", [(n, "q2", 4, 2), (n, "q1", 0, 1),
                                             (n, er.explore_drive.BASE_ID, 90, 0)], deep=True)
        self.assertEqual(self.call("score")[0], 0)
        values = self.scores()
        # c=[0,3],[0]: 합=3, cum2=3/2, 최초 발견=2, 미발견=1. d=[2],[0]: cum1=2/2.
        self.assertEqual(values["x64", "c", "targets"], "2")
        self.assertEqual(values["x64", "c", "first_new_none"], "1")
        self.assertEqual(values["x64", "c", "cum_2"], "1.5000")
        self.assertEqual(values["x64", "d", "cum_1"], "1.0000")
        # q=[0,4]: cum1=0, cum2=4, 첫 발견=2. x86 대상은 0이고 평균은 빈칸이다.
        for metric, expected in (("targets", "1"), ("new_items", "4"), ("cum_1", "0.0000"),
                                 ("cum_2", "4.0000"), ("first_new_median", "2.0000")):
            self.assertEqual(values["x64", "q", metric], expected)
        self.assertEqual(values["x86", "q", "targets"], "0")
        self.assertEqual(values["x86", "q", "cum_1"], "")

    # @brief fuzz 누적 평균과 최초 발견 중앙값을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ②
    def test_fuzz_averages(self):
        """파일 순서의 실행 수를 기준으로 모든 대상의 누적 평균을 센다."""
        self.score_inputs()
        self.arm("fuzz-c.csv", [(1, "empty", 99, 0), (1, "a", "", 1), (2, "a", 1, 1),
                                (1, "b", 3, 2), (99, "a", 99, 1), (1, "empty2", 99, 0)])
        self.assertEqual(self.call("score")[0], 0)
        values = self.scores()
        # [0,3]와 [1]: 합=4, cum1=(0+1)/2, cum2=(3+1)/2, median(2,1)=1.5.
        for metric, expected in (("targets", "2"), ("new_samples", "2"), ("new_items", "4"),
                                 ("cum_1", "0.5000"), ("cum_2", "2.0000"),
                                 ("cum_64", "2.0000"), ("first_new_median", "1.5000")):
            self.assertEqual(values["x64", "c", metric], expected)

    # @brief score 대표 표 오류를 거절한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def test_invalid_rep(self):
        """빈 표·중복·범위 밖 set·없는 회차 줄을 거절한다."""
        self.score_inputs()
        original = list(self.reps)
        for reps in ([], original + original[:1], [dict(original[0], set="normal")],
                     [dict(original[0], sha256="e" * 64)]):
            self.reps = reps
            self.inputs()
            self.assert_bad("score")

    # @brief 팔 입력 오류를 거절한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 입력 빠짐
    def test_invalid_arm(self):
        """팔 머리·새 항목 정수·깊이 접두사 충돌을 쓰기 전에 검사한다."""
        self.score_inputs()
        path = os.path.join(self.explore, "fuzz-c.csv")
        self.write_csv(path, ("sha256",), [])
        self.assert_bad("score")
        self.arm("fuzz-c.csv", [(1, "a", "bad", 1)])
        self.assert_bad("score")
        os.unlink(path)
        self.arm("deep-000000000000.csv", [], deep=True)
        self.assert_bad("score")

    # @brief 깊이 표의 정수 경계와 없는 대상을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ② 입력 검사
    def test_deep_order_and_unmatched(self):
        """맞는 대상의 order는 정수여야 하고 대상 없는 파일은 건너뛴다."""
        self.add(1)
        self.inputs()
        name = "deep-000000000000.csv"
        self.arm(name, [(1, "q1", 1, "bad")], deep=True)
        self.assert_bad("score")
        os.unlink(os.path.join(self.explore, name))
        self.write_csv(os.path.join(self.explore, "deep-ffffffffffff.csv"), ("bad",), [])
        self.assertEqual(self.call("score")[0], 0)
        self.assertTrue(all(not arm for _, arm, _ in self.scores()))

    # @brief 빈 묶음의 점수 꼴을 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 score ① ③
    def test_empty_group_and_missing_directory(self):
        """대상이 없는 묶음의 셈은 0이고 몫은 빈칸이다."""
        self.add(1)
        self.inputs()
        os.rmdir(self.explore)
        self.assert_bad("score")
        os.makedirs(self.explore)
        self.assertEqual(self.call("score")[0], 0)
        values = self.scores()
        self.assertEqual(values["x86", "", "rows"], "0")
        self.assertEqual(values["x86", "", "reach"], "")
        self.assertEqual(values["x86", "", "x86_run"], "")

    # @brief 결정적인 출력 바이트를 확인한다.
    # @note 우리 시험 (BX01): 계획 완료 기준 같은 입력 두 번
    def test_repeat_bytes(self):
        """출력 경로를 입력에 적는 score는 같은 경로로 다시 만들어 비교한다."""
        self.score_inputs()
        self.assertEqual(self.call()[0], 0)
        first = self.data(self.out)
        os.unlink(self.out)
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(self.data(self.out), first)
        os.unlink(self.out)
        self.assertEqual(self.call("score")[0], 0)
        paths = [self.out + suffix for suffix in (".csv", ".md")]
        before = [self.data(path) for path in paths]
        for path in paths:
            os.unlink(path)
        self.assertEqual(self.call("score")[0], 0)
        self.assertEqual([self.data(path) for path in paths], before)
        self.assertNotIn(b"\r", first)


if __name__ == "__main__":
    unittest.main()
