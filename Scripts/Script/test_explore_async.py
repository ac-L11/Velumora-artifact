#!/usr/bin/env python3
"""비동기 큐 시험 — 임시 폴더와 가짜 호스트·실행기만 쓴다."""

import concurrent.futures
import contextlib
import csv
import io
import json
import os
import random
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explore_async as ea
import pfuzzer_compare as pc


class AsyncTest(unittest.TestCase):
    """가짜 실행의 겹침·예산·고르개·저장 경계를 확인한다."""

    def setUp(self):
        """시험마다 독립된 실행·출력 폴더와 샘플 셋을 만든다."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = self.temp.name
        self.runs, self.out = os.path.join(self.root, "runs"), os.path.join(self.root, "out")
        self.emulator, self.pilot = os.path.join(self.root, "emulator"), os.path.join(self.root, "pilot.csv")
        self.rows = [dict(set="normal", sha256=str(index) * 64, category="fixture") for index in (1, 2, 3)]
        self.write(self.emulator, "fixture")
        self.write(self.pilot, ea.ec.csv_text(("set", "sha256", "category"), self.rows))
        for row in self.rows:
            self.write(ea.ed.exe_path(self.root, row["set"], row["sha256"]), "fixture")
        self.started, self.finished, self.live, self.delays = [], [], [], {}
        self.wall = None

    def write(self, path, text):
        """임시 폴더 안 파일 하나를 쓴다."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)

    def argv(self, *extra, runs=None, out=None):
        """호스트 경로가 없는 공통 시험 인자를 만든다."""
        return ["--round", "90", "--emulator", self.emulator, "--pilot", self.pilot,
                "--samples-root", self.root, "--runs-root", runs or self.runs, "--out-root", out or self.out,
                "--workers", "2", "--cap", "3", "--budget-s", "0", "--api", "all", *extra]

    def args(self, *extra):
        """공통 인자를 검증된 옵션 묶음으로 읽는다."""
        return ea.parse_args(self.argv(*extra))

    def event(self, name, target=None, status="0x00000000", **fields):
        """은퇴 뒤 실행될 syscall 사건을 만든다."""
        event = dict(ev="syscall", name=name, pid="0x1", status=status, by="team", **fields)
        if target is not None:
            event["obj_name"] = target
        return event

    def base_events(self):
        """호출자 연결이 있는 파일·레지스트리·로캘 질문 여섯을 만든다."""
        questions = [self.event("NtOpenKey", "\\Registry\\Machine\\Software\\Vendor", out={"KeyHandle": "0x10"}),
                     self.event("NtQueryValueKey", status="0xc0000034", args=["0x10"], value_name="Setting"),
                     self.event("NtOpenFile", "\\??\\C:\\Users\\me\\app.exe", args=["0x0"] * 6),
                     self.event("NtQueryAttributesFile", "\\??\\C:\\Windows\\System32\\x.dll"),
                     self.event("NtQueryDefaultLocale"),
                     self.event("NtQueryFullAttributesFile", "\\??\\C:\\cfg.ini", "0xc0000034")]
        events = [dict(ev="run_start"), dict(ev="phase", fn=ea.ed.RETIRE_FN, pid="0x1")]
        for seq, event in enumerate(questions, 1):
            events.extend([dict(ev="api_call", seq=seq, caller="exe", callee="sys", fn="Probe", pid="0x1", tid="0x1"),
                           dict(event, tid="0x1"), dict(ev="api_ret", call=seq, pid="0x1", tid="0x1")])
        return events

    def fake_run(self, folder, set_name, sha, policy, wall):
        """규칙마다 새 파일 항목과 블록을 가진 로그·meta를 만든다."""
        meta = dict(sha256=sha, set=set_name, policy=dict(id=policy["id"]), start_utc="2026-01-01T00:00:00Z",
                    wall_s=wall, timed_out=False, signal=None, exit_code=0)
        self.write(os.path.join(folder, "meta.json"), json.dumps(meta))
        drops = [self.event("NtCreateFile", "\\??\\C:\\out\\" + "-".join(str(v) for v in rule.values()),
                            args=["0x0", "0x40000000"] + ["0x0"] * 5 + ["0x2", "0x0"])
                 for rule in policy["rules"]]
        self.write(os.path.join(folder, "events.jsonl"), "".join(json.dumps(e) + "\n" for e in self.base_events() + drops))
        self.write(os.path.join(folder, "blocks.txt"), "".join(f"exe +0x{len(r['op'])} s\n" for r in policy["rules"]))

    def start(self, ctx, set_name, exe, sha, folder, policy):
        """겹쳐 도는 실행 목록과 시작 차례를 기록한다."""
        key = sha, policy["id"]
        self.started.append(dict(sha=sha, policy=policy["id"], live=list(self.live), limit=ctx["timeout"]))
        self.live.append(key)
        return SimpleNamespace(key=key, folder=folder, set_name=set_name, sha=sha, policy=ea.read_json(policy["path"]),
                               remaining=self.delays.get(key, 1), wall_s=self.wall or ctx["timeout"],
                               start_utc="2026-01-01T00:00:00Z")

    def reap(self, jobs, timeout, progress):
        """정한 수의 거둠 차례가 지나면 가짜 실행을 끝낸다."""
        still = []
        for job in jobs:
            job.remaining -= 1
            if job.remaining > 0:
                still.append(job)
                continue
            self.fake_run(job.folder, job.set_name, job.sha, job.policy, job.wall_s)
            self.live.remove(job.key)
            self.finished.append(job.key)
            progress.counts["ran"] += 1
        return still

    def submit(self, function, task):
        """즉시 읽되 예외도 실제 Future에 담는다."""
        future = concurrent.futures.Future()
        try:
            future.set_result(function(task))
        except Exception as error:
            future.set_exception(error)
        return future

    def pool(self, **kwargs):
        """실제 프로세스 없이 즉시 Future 풀을 만든다."""
        return SimpleNamespace(submit=self.submit, shutdown=mock.Mock())

    def patches(self):
        """호스트 검사·상자·자원 문을 가짜 환경으로 바꾼다."""
        stack = contextlib.ExitStack()
        for name, value in (("check_tools", None), ("check_emulator", (self.root, self.root)),
                            ("find_libs", []), ("set_round_slice", None), ("stop_round_slice", None),
                            ("disk_low", False), ("repo_state", (None, False))):
            stack.enter_context(mock.patch.object(ea.rr, name, return_value=value))
        for name, value in (("read_meminfo", (100 << 30, 100 << 30)), ("read_cpu_ticks", (100, 100)),
                            ("physical_cores", 16)):
            stack.enter_context(mock.patch.object(ea, name, return_value=value))
        stack.enter_context(mock.patch.object(ea.rr, "start_job", side_effect=self.start))
        stack.enter_context(mock.patch.object(ea.rr, "reap", side_effect=self.reap))
        stack.enter_context(mock.patch.object(ea.dr, "slice_cpu_stat", return_value=None))
        stack.enter_context(mock.patch.object(ea.os, "nice"))
        stack.enter_context(mock.patch.object(ea.time, "sleep"))
        stack.enter_context(mock.patch.object(ea.concurrent.futures, "ProcessPoolExecutor", self.pool))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        return stack

    def call(self, *extra, runs=None, out=None):
        """가짜 환경에서 새 드라이버를 부른다."""
        with self.patches():
            return ea.main(self.argv(*extra, runs=runs, out=out))

    def table(self, suffix="", out=None):
        """비동기 표를 문자열 행으로 읽는다."""
        return ea.read_csv(os.path.join(out or self.out, "round90", f"async-p{suffix}.csv"))

    def result(self, queries=(), items=(), blocks=(), accesses=None, **extra):
        """노드 시험용 새로움 결과를 만든다."""
        return dict(ea.empty_scan("ok"), queries=set(queries), items=set(items), blocks=set(blocks),
                    accesses=accesses if accesses is not None else [self.access()], **extra)

    def access(self, index=0):
        """값이 여러 개인 실패 연산자 접근 하나를 만든다."""
        return dict(syscall="NtOpenFile", target=f"C:\\file{index}", nth=1, weight=5, fan=1,
                    choices=[("fail", (), "status", tuple(f"0x{v:08x}" for v in ea.ef.FAIL_STATUSES["NtOpenFile"]))])

    def feed(self, state, run, result=None, wall=None):
        """파일 없는 상태 시험에서 meta 읽기를 대신하고 기록한다."""
        run.update(folder=self.root, job=SimpleNamespace(wall_s=run["limit_s"]))
        values = run["limit_s"] if wall is None else wall, "start", "exit=0", False
        with mock.patch.object(ea, "run_meta", return_value=values):
            return state.record(run, result if result is not None else self.result())

    def state(self, *extra, base=None):
        """기준 실행까지 기록한 상태를 만든다."""
        state = ea.AsyncSample(self.rows[0], self.args(*extra))
        self.feed(state, state.next_run(), base)
        return state

    # @brief 빈 칸을 다른 샘플로 바로 채운다.
    # @note 우리 시험 (501): 계획 완료 기준 ①
    def test_overlap_fills_other_sample(self):
        """첫 샘플 자식이 도는 동안 셋째 샘플 기준을 띄운다."""
        sha = self.rows[0]["sha256"]
        self.delays[(sha, "p001")] = 5
        self.assertEqual(self.call(), 0)
        third = next(row for row in self.started if row["sha"] == self.rows[2]["sha256"] and row["policy"] == "p001")
        self.assertIn((sha, "p001"), third["live"])
        self.assertLessEqual(max(len(row["live"]) + 1 for row in self.started), 2)

    # @brief 예약한 한도도 공평한 샘플 선택에 포함한다.
    # @note 우리 시험 (501): 계획 완료 기준 ②
    def test_fair_order_and_reservations(self):
        """값이 작은 샘플을 고르고 동점에서는 줄 차례를 지킨다."""
        states = [ea.AsyncSample(row, self.args()) for row in self.rows]
        ctx = dict(jobs=1, share=1, sizes=dict(mem=1), round_dir=self.root, min_free_gb=0)
        loop = ea.AsyncLoop(ctx, states, [], [], self.pool(), ea.rr.Progress(0))
        states[0].reserved, states[1].spent, states[2].spent = 100, 10, 10
        with mock.patch.object(loop.gate, "allows", side_effect=[True, False]), \
                mock.patch.object(ea.rr, "disk_low", return_value=False), \
                mock.patch.object(ea, "launch", side_effect=lambda ctx, state, run, progress: dict(state=state)):
            loop.launch_ready()
        self.assertIs(loop.running[0]["state"], states[1])
        self.assertEqual(states[1].reserved, states[1].args.timeout)

    def budget_sequence(self, minimum):
        """고유 자식을 계속 내며 실행 한도 전부를 과금한다."""
        state = self.state("--budget-s", "600", "--cap", "0", "--min-run", str(minimum))
        limits = [state.spent]
        with mock.patch.object(state.picker, "child", side_effect=lambda s, n: ([dict(op="sub", value=s.made)], [])):
            while (run := state.next_run()) is not None:
                limits.append(run["limit_s"])
                self.feed(state, run)
        return state, limits

    # @brief 마지막 실행은 남은 예산만큼만 띄운다.
    # @note 우리 시험 (501): 계획 완료 기준 ③
    def test_budget_and_minimum(self):
        """600 = 180 셋 + 60이며 최소 70이면 마지막 60은 안 쓴다."""
        state, limits = self.budget_sequence(10)
        self.assertEqual(limits, [180] * 3 + [600 - 180 * 3])
        self.assertEqual((state.end, state.spent, state.reserved), ("budget", 600, 0))
        state, limits = self.budget_sequence(70)
        self.assertEqual((limits, state.spent, state.end), ([180] * 3, 180 * 3, "budget"))

    # @brief 예산 뺄셈의 소수점 오차를 밀리초로 정리한다.
    # @note 우리 시험 (501): 계획 완료 기준 ③
    def test_limit_millisecond_precision(self):
        """예약과 누적 과금 뒤 남은 한도를 짧은 소수로 낸다."""
        state = ea.AsyncSample(self.rows[0], self.args("--budget-s", "600", "--timeout", "900"))
        for wall in (2.779, 4.507, 5.103, 2.78, 2.728, 2.774):
            state.spent += wall
        state.reserved = 360
        # 600 - (2.779 + 4.507 + 5.103 + 2.78 + 2.728 + 2.774) - 360 = 219.329.
        self.assertEqual(repr(state.limit()), repr(219.329))
        state.args.budget_s = 0
        self.assertEqual(state.limit(), state.args.timeout)

    # @brief 거둠 지연분은 예산을 넘기지 않는다.
    # @note 우리 시험 (501): 계획 완료 기준 ③
    def test_charge_is_clipped(self):
        """기준 실제 시간이 한도를 넘어도 예약한 한도까지만 과금한다."""
        state = ea.AsyncSample(self.rows[0], self.args("--budget-s", "100", "--cap", "0"))
        run = state.next_run()
        self.feed(state, run, wall=run["limit_s"] + ea.POLL_SECONDS)
        self.assertEqual(state.spent, run["limit_s"])
        self.assertEqual(state.next_run(), None)
        self.assertEqual(state.end, "budget")

    # @brief epoch는 마지막 읽기 뒤에만 닫힌다.
    # @note 우리 시험 (501): 계획 완료 기준 ④
    def test_epoch_scores_and_wait(self):
        """위 둘은 두 배·에너지 8, 셋째는 반·에너지 4를 받는다."""
        state = self.state("--cap", "20", "--energy", "3,8,4,4")
        with mock.patch.object(state.picker, "child", side_effect=lambda s, n: ([], [])):
            runs = [state.next_run() for _ in range(3)]
            self.assertIsNone(state.next_run())
        self.feed(state, runs[0], self.result(items={"a"}))
        self.feed(state, runs[1], self.result(items={"b", "c"}))
        self.assertEqual(len(state.queue), 1)
        self.feed(state, runs[2], self.result(items={"d", "e", "f"}))
        weight = state.args.weights[0]
        self.assertEqual([(n["score"], n["energy"]) for n in state.queue[1:]],
                         [(weight * ea.ef.REST_SCALE, 4), (2 * weight * ea.ef.TOP_SCALE, 8),
                          (3 * weight * ea.ef.TOP_SCALE, 8)])
        self.assertEqual(state.opened, [])

    # @brief 살아 있는 다른 부모는 앞 epoch보다 먼저 열 수 있다.
    # @note 우리 시험 (501): 계획 완료 기준 ④
    def test_epoch_overlap_refill_oldest(self):
        """열린 epoch가 있으면 재충전을 기다리고 다 닫히면 오래된 부모를 고른다."""
        state = self.state("--cap", "20", "--energy", "1,8,4,4")
        node = dict(state.queue[0], id="p900", energy=1, order=9)
        state.queue.append(node)
        with mock.patch.object(state.picker, "child", return_value=([], [])):
            first, second = state.next_run(), state.next_run()
            self.assertEqual((first["parent"], second["parent"]), ("empty", "p900"))
            self.assertIsNone(state.next_run())
            self.assertEqual(state.refills, 0)
            self.feed(state, first)
            self.feed(state, second)
            third = state.next_run()
        self.assertEqual((third["parent"], state.refills, state.backtrack), ("empty", 1, True))

    # @brief 같은 확률의 동전을 연산자 추첨 전에 모두 던진다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑤
    def test_paper_coins_and_uniform_operators(self):
        """N 넷·k 둘이면 문턱은 절반이고 연산자는 목록에서 고른다."""
        state = self.state(base=self.result(accesses=[self.access(i) for i in range(4)]))
        rng = mock.Mock()
        rng.random.side_effect = [0.49, 0.5, 0.1, 0.9]
        rng.choice.side_effect = lambda values: values[-1]
        state.picker.rng = rng
        rules, _ = state.picker.draw(state.queue[0])
        self.assertEqual([r["target"] for r in rules], [self.access(i)["target"] for i in (0, 2)])
        self.assertEqual([call[0] for call in rng.method_calls[:4]], ["random"] * 4)
        self.assertTrue(all(rule["nth"] == 0 for rule in rules))
        choices = [("fail", (), "status", ("0xc0000034",)), ("succeed", (), "world", ("file",))]
        access = dict(self.access(), choices=choices)
        ea.ef.rules_for_accesses(rng, [access], "p")
        self.assertIn(mock.call.choice(choices), rng.method_calls)

    # @brief 기존 규칙은 바꾸거나 지우며 모든 연산자로 중복을 센다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑤
    def test_paper_change_drop_and_duplicates(self):
        """실패 값 변경·삭제와 중복 재시도 한도를 확인한다."""
        state = self.state()
        rule = ea.ef.rules_for_accesses(random.Random(0), [self.access()], "p")[0]
        node = dict(state.queue[0], rules=[rule], accesses=[])
        state.picker.rng = mock.Mock()
        state.picker.rng.choice.side_effect = lambda values: "change" if "change" in values else values[0]
        changed, op = state.picker.mutate(rule, node)
        self.assertNotEqual(changed["status"], rule["status"])
        self.assertEqual(op, "fail~")
        state.picker.rng.choice.side_effect = lambda values: "drop"
        self.assertEqual(state.picker.mutate(rule, node), (None, "fail-"))
        with mock.patch.object(state.picker, "draw", return_value=([], [])) as draw:
            self.assertIsNone(state.picker.child(state, node))
        self.assertEqual(draw.call_count, ea.ef.PICK_RETRIES + 1)
        self.assertNotEqual(ea.policy_key([]), ea.policy_key([dict(op="clock", value=10)]))

    # @brief 로그의 시스템 파일과 반대 답을 후보에서 뺀다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑤
    def test_paper_scan_filters_and_conflicts(self):
        """동일 대상의 실패와 성공을 한 정책에 함께 넣지 않는다."""
        scan = ea.ef.FuzzScan([], "p", asked=True)
        for event in self.base_events():
            scan.feed(event)
        scan.finish()
        self.assertFalse(any(a["target"].lower().endswith(".dll") for a in scan.accesses))
        target = self.access()["target"]
        a = dict(self.access(), choices=[("fail", (), "status", ("0xc0000034",))])
        b = dict(a, syscall="NtCreateFile", choices=[("succeed", (), "world", ("file",))])
        rules = ea.ef.rules_for_accesses(random.Random(0), [a, b], "p")
        self.assertEqual([(r["op"], r["target"], r["nth"]) for r in rules], [("fail", target, 0)])

    # @brief exe 자리는 둘로 나누지 않고 CPU와 기존 규칙은 따로 센다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑤
    def test_paper_special_accesses_and_single_value_drop(self):
        """새 접근 하나·exe 자리 하나·CPU 하나·기존 규칙 하나가 네 자리다."""
        image = dict(syscall="", target="", nth=0, choices=[("image_dir", (), "world", ea.ef.IMAGE_DIRS)])
        state = self.state(base=self.result(accesses=[self.access(), image]))
        rule = dict(syscall="NtOpenKey", target="key", nth=0, op="succeed", world="key")
        node = dict(state.queue[0], rules=[rule], self_copy=["C:\\copy\\a.exe"], cpuid=1)
        accesses = state.picker.accesses(node)
        self.assertEqual(len(accesses), 1 + 1 + 1 + 1)
        self.assertEqual([c[0] for c in accesses[1]["choices"]], ["image_dir", "image_path"])
        self.assertEqual(accesses[-1], dict(rule_index=0))
        with mock.patch.object(state.picker.rng, "choice") as choose:
            self.assertEqual(state.picker.mutate(rule, node), (None, "succeed-"))
            choose.assert_not_called()
        state.queue[0]["rules"] = [dict(syscall="", target="", nth=0, op="image_dir", world=ea.ef.IMAGE_DIRS[0])]
        self.assertFalse(any(a.get("syscall") == "" for a in state.picker.accesses(state.queue[0])))

    # @brief 시간 난수열은 일반 규칙 추첨을 바꾸지 않는다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑥
    def test_clock_independence_and_inherited_edit(self):
        """시간 동전이 달라도 일반 규칙은 같고 물려받은 clock은 편집 후보다."""
        left, right = self.state(), self.state()
        for state, seed in ((left, 1), (right, 9)):
            state.queue[0]["time"] = 1
            state.picker.clock_rng = random.Random(seed)
        for _ in range(5):
            a, b = left.picker.draw(left.queue[0])[0], right.picker.draw(right.queue[0])[0]
            self.assertEqual([r for r in a if r["op"] != "clock"], [r for r in b if r["op"] != "clock"])
        clock = dict(syscall="", target="", nth=0, op="clock", value=ea.ef.CLOCK_RATES[0])
        node = dict(left.queue[0], rules=[clock], accesses=[])
        self.assertEqual(left.picker.accesses(node), [dict(rule_index=0)])
        self.assertEqual(left.picker.pick_clock(node), [])
        with mock.patch.object(left.picker.rng, "choice", side_effect=lambda values: values[0]):
            changed, op = left.picker.mutate(clock, node)
        self.assertEqual(op, "clock~")
        self.assertNotEqual(changed["value"], clock["value"])

    # @brief 질문만 새로워도 paper는 정책을 남긴다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑦
    def test_query_only_novelty(self):
        """같은 결과를 받아도 paper kept 하나·ours 영이다."""
        for pick, expected in (("paper", 1), ("ours", 0)):
            state = self.state("--pick", pick, "--cap", "1")
            with mock.patch.object(state.picker, "child", return_value=([], [])):
                run = state.next_run()
            row = self.feed(state, run, self.result(queries={"new"}))
            self.assertEqual((row["new_queries"], row["kept"], state.kept), (1, expected, expected))

    def legacy_runner(self, argv):
        """옛 드라이버의 작업 목록을 같은 가짜 로그로 돌린다."""
        path = argv[argv.index("--targets") + 1]
        folder = os.path.join(argv[argv.index("--out-root") + 1], "round90")
        with open(path, encoding="utf-8") as file:
            for line in file:
                set_name, exe, policy_path = line.strip().split(",")
                policy = ea.read_json(policy_path)
                sha = os.path.basename(exe)[:-4]
                dest = os.path.join(folder, set_name, sha, policy["id"])
                self.fake_run(dest, set_name, sha, policy, 1)
        return 0

    def legacy_call(self, runs, out):
        """옛 ours 팔을 한 칸·한 물결·자식 여섯으로 부른다."""
        argv = ["--arm", "ours", "--round", "90", "--emulator", self.emulator, "--pilot", self.pilot,
                "--samples-root", self.root, "--runs-root", runs, "--out-root", out, "--cap", "6",
                "--wave", "1", "--per-sample", "1", "--scan-jobs", "1", "--api", "all"]
        with self.patches(), mock.patch.object(ea.rr, "main", side_effect=self.legacy_runner):
            return ea.ef.main(argv)

    # @brief 직렬 ours는 옛 팔 d와 규칙과 부모가 같다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑧
    def test_ours_matches_legacy_two_samples(self):
        """샘플 둘에서 자식 여섯의 규칙과 부모 대응을 확인한다."""
        self.rows = self.rows[:2]
        self.write(self.pilot, ea.ec.csv_text(("set", "sha256", "category"), self.rows))
        old_runs, old_out = os.path.join(self.root, "old-runs"), os.path.join(self.root, "old-out")
        self.wall = 1
        self.assertEqual(self.call("--pick", "ours", "--workers", "1", "--cap", "6"), 0)
        self.assertEqual(self.legacy_call(old_runs, old_out), 0)
        new = ea.read_csv(os.path.join(self.out, "round90", "async-o.csv"))
        old = ea.read_csv(os.path.join(old_out, "round90", "fuzz-d.csv"))
        for row in self.rows:
            actual = [r for r in new if r["sha256"] == row["sha256"] and r["policy"] != "empty"]
            expected = [r for r in old if r["sha256"] == row["sha256"]]
            self.assertEqual(len(actual), 6)
            for a, b in zip(actual, expected):
                self.assertEqual(self.policy_rules(self.runs, row, a["policy"]), self.policy_rules(old_runs, row, b["policy"]))
                parent = "empty" if b["parent"] == "empty" else f"o{int(b['parent'][1:]):03d}"
                self.assertEqual(a["parent"], parent)

    def policy_rules(self, runs, row, ident):
        """지정한 정책 파일의 규칙만 읽는다."""
        return ea.read_json(ea.ed.policy_path(os.path.join(runs, "round90"), row["sha256"], ident))["rules"]

    # @brief CPU와 메모리 문을 따로 검증한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑨
    def test_resource_gate(self):
        """바쁜 CPU는 빈 칸 영 개에서만 예외이며 메모리 부족은 항상 막는다."""
        ctx = dict(jobs=2, share=0.8, sizes=dict(mem=4))
        gate = ea.ResourceGate(ctx)
        with mock.patch.object(gate, "cpu_busy", return_value=0.8), \
                mock.patch.object(ea, "read_meminfo", return_value=(100, 100)):
            self.assertFalse(gate.allows(1))
            self.assertTrue(gate.allows(0))
            self.assertFalse(gate.allows(2))
        with mock.patch.object(gate, "cpu_busy", return_value=0), \
                mock.patch.object(ea, "read_meminfo", return_value=(100, 4)):
            self.assertFalse(gate.allows(0))

    # @brief 형제 CPU 목록과 proc 파일을 읽는다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑨
    def test_physical_cores_and_cpu_window(self):
        """논리 32 = 형제 둘씩 물리 16이며 기본 칸은 내림한 12다."""
        for index in range(32):
            sibling = index % 16
            path = os.path.join(self.root, "sysfs", f"cpu{index}", "topology", "thread_siblings_list")
            self.write(path, f"{sibling},{sibling + 16}\n")
        cores = ea.physical_cores(os.path.join(self.root, "sysfs"))
        self.assertEqual((cores, int(cores * 0.8)), (16, 12))
        options = self.args()
        options.workers = None
        with self.patches():
            ctx = ea.preflight(options)
        self.assertEqual(ctx["jobs"], int(cores * options.share))
        self.assertFalse(os.path.exists(self.runs))
        cpu, mem = os.path.join(self.root, "stat"), os.path.join(self.root, "meminfo")
        self.write(cpu, "cpu 1 2 3 4 5 6 7 8 900\n")
        self.write(mem, "MemTotal: 100 kB\nMemAvailable: 80 kB\n")
        self.assertEqual(ea.read_cpu_ticks(cpu), (sum(range(1, 9)), 4 + 5))
        self.assertEqual(ea.read_meminfo(mem), (100 * 1024, 80 * 1024))
        gate = ea.ResourceGate({})
        with mock.patch.object(ea.time, "monotonic", side_effect=[0, 1, 2, 4]), \
                mock.patch.object(ea, "read_cpu_ticks", side_effect=[(100, 80), (200, 100), (200, 100)]) as read:
            self.assertEqual([gate.cpu_busy() for _ in range(4)], [0, 0, 0.8, 0])
            self.assertEqual(read.call_count, 3)

    def snapshot(self):
        """가짜 회차와 표의 모든 파일 바이트를 모은다."""
        result = {}
        for root in (self.runs, self.out):
            for folder, _, names in os.walk(root):
                for name in names:
                    path = os.path.join(folder, name)
                    with open(path, "rb") as file:
                        result[path] = file.read()
        return result

    # @brief 표·정책·장부의 호환 형식과 이어 돌리기를 확인한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑩
    def test_outputs_settings_and_complete_resume(self):
        """머리는 계약 차례이며 완료 샘플은 다시 띄우지 않는다."""
        self.assertEqual(self.call(), 0)
        self.assertEqual(tuple(self.table()[0]), ea.ASYNC_COLUMNS)
        self.assertEqual(tuple(self.table("-samples")[0]), ea.ASYNC_SAMPLE_COLUMNS)
        for row in self.table():
            path = ea.ed.policy_path(os.path.join(self.runs, "round90"), row["sha256"], row["policy"])
            self.assertTrue(os.path.isfile(path))
        for sample in self.rows:
            keys = [ea.policy_key(self.policy_rules(self.runs, sample, row["policy"]))
                    for row in self.table() if row["sha256"] == sample["sha256"]]
            self.assertEqual(len(keys), len(set(keys)))
        before = self.snapshot()
        for extra in (("--seed", "1"), ("--budget-s", "300")):
            self.assertEqual(self.call(*extra), 2)
            self.assertEqual(self.snapshot(), before)
        rows = self.table()
        self.started.clear()
        self.assertEqual(self.call(), 0)
        self.assertEqual((self.started, self.table()), ([], rows))
        book = ea.read_json(os.path.join(self.runs, "round90", "async-p.json"))
        self.assertEqual(len(book["sessions"]), 2)

    # @brief 시작 때 없는 상자 통계는 0부터 세고 끝 읽기 실패만 경고한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑩
    def test_session_cpu_without_initial_slice(self):
        """새 상자의 CPU 초를 장부에 쓰며 끝 통계가 없으면 빈 값으로 남긴다."""
        cpu = dict(usage_usec=5_000_000, user_usec=4_000_000, system_usec=1_000_000)
        for index, final in enumerate((cpu, None)):
            with self.subTest(final=final):
                runs, out = os.path.join(self.root, f"cpu-runs{index}"), os.path.join(self.root, f"cpu-out{index}")
                with self.patches(), mock.patch.object(ea.dr, "slice_cpu_stat", side_effect=[None, final]) as read, \
                        mock.patch.object(ea.rr, "warn") as warn:
                    self.assertEqual(ea.main(self.argv(runs=runs, out=out)), 0)
                self.assertEqual(read.call_count, 2)
                book = ea.read_json(os.path.join(runs, "round90", "async-p.json"))
                actual = tuple(book["sessions"][0][f"box_{name}_s"] for name in ("cpu", "user", "sys"))
                # CPU 통계의 마이크로초를 1e6으로 나누면 5초·4초·1초다.
                self.assertEqual(actual, (5.0, 4.0, 1.0) if final else (None, None, None))
                if final is None:
                    warn.assert_called_once_with(f"WARN: slice cpu.stat unreadable: {ea.rr.slice_name('90')}")
                else:
                    warn.assert_not_called()

    # @brief 다른 드라이버 장부는 쓰기 전에 거부한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑩
    def test_foreign_ledgers_no_writes(self):
        """drive·fuzz·deep·다른 pick 각각 파일 변경 없이 실패한다."""
        for name in ("drive.json", "fuzz-d.json", "deep-deadbeef.json", "async-o.json"):
            path = os.path.join(self.runs, "round90", name)
            self.write(path, "{}")
            before = self.snapshot()
            self.assertEqual(self.call(), 2)
            self.assertEqual(self.snapshot(), before)
            os.unlink(path)

    # @brief 덜 끝난 실행과 정책 폴더를 함께 보존한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑩
    def test_resume_cuts_both_trees(self):
        """미완료 샘플만 cut1로 옮기고 기준부터 다시 띄운다."""
        self.assertEqual(self.call(), 0)
        summaries = self.table("-samples")
        summaries[0]["end"] = "stop"
        path = os.path.join(self.out, "round90", "async-p-samples.csv")
        self.write(path, ea.ec.csv_text(ea.ASYNC_SAMPLE_COLUMNS, summaries))
        sha = summaries[0]["sha256"]
        self.started.clear()
        self.assertEqual(self.call(), 0)
        folder = os.path.join(self.runs, "round90")
        for parent in ("normal", "policies"):
            self.assertTrue(os.path.isdir(os.path.join(folder, parent, sha + ".cut1")))
        self.assertEqual({row["sha"] for row in self.started}, {sha})
        self.assertEqual(self.started[0]["policy"], "empty")

    # @brief 기존 비교 도구가 새 실행 나무를 그대로 읽는다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑪
    def test_compare_reads_execution_tree(self):
        """비교 도구 실행 수와 CSV 행 수와 폴더 수가 같다."""
        self.assertEqual(self.call(), 0)
        for sample in self.rows:
            folder = os.path.join(self.runs, "round90", sample["set"], sample["sha256"])
            _, runs = pc.explore_items(folder, pc.vocabulary(set(), set()), pc.empty_counts())
            rows = [row for row in self.table() if row["sha256"] == sample["sha256"]]
            self.assertEqual(runs, len(rows))
            self.assertEqual(runs, len(os.listdir(folder)))

    # @brief 잘못된 옵션은 시작 전에 종료 2로 거부한다.
    # @note 우리 시험 (501): 계획 완료 기준 ⑩
    def test_invalid_options(self):
        """예산·자원·목록 길이·API 경계를 검사한다."""
        cases = [("--cap", "0"), ("--share", "0"), ("--share", "1.1"), ("--workers", "0"),
                 ("--timeout", "0"), ("--min-run", "0"), ("--weights", "1,2"),
                 ("--energy", "1,2,3"), ("--api", "exe_sys")]
        with contextlib.redirect_stderr(io.StringIO()):
            for extra in cases:
                with self.assertRaises(SystemExit) as caught:
                    self.args(*extra)
                self.assertEqual(caught.exception.code, 2)

    # @brief 읽기 실패도 기록하고 예약은 돌려준다.
    # @note 우리 시험 (501): 계획 완료 기준 ③ · ⑩
    def test_scan_failure_and_missing_meta(self):
        """읽기 예외는 빈 결과이고 meta가 없으면 실행 시간으로 과금한다."""
        state = ea.AsyncSample(self.rows[0], self.args())
        run = state.next_run()
        run.update(folder=self.root, job=SimpleNamespace(wall_s=1.23456))
        row = state.record(run, ea.empty_scan())
        self.assertEqual((row["result"], row["wall_s"], state.reserved), ("meta", 1.235, 0))
        self.assertIsNone(state.next_run())
        self.assertEqual(state.end, "exhausted")
        with self.patches(), mock.patch.object(ea.ef, "scan_task", side_effect=ValueError("fixture")):
            self.assertEqual(ea.main(self.argv()), 0)
        self.assertTrue(all(row["base"] == "scan" for row in self.table("-samples")))

    def wall_clock(self, base=1, child=4):
        """시작·완료·읽기와 활성 창을 같은 가짜 시계로 기록한다."""
        self.clock, self.activations, self.read_at = 0.0, {}, {}
        self.wall_lengths = base, child
        stack = self.patches()
        stack.enter_context(mock.patch.object(ea.time, "monotonic", side_effect=lambda: self.clock))
        stack.enter_context(mock.patch.object(ea.time, "sleep", side_effect=self.wall_sleep))
        stack.enter_context(mock.patch.object(ea.rr, "start_job", side_effect=self.wall_start))
        stack.enter_context(mock.patch.object(ea.rr, "reap", side_effect=self.wall_reap))
        stack.enter_context(mock.patch.object(self, "submit", side_effect=self.wall_submit))
        activate = ea.AsyncSample.activate
        def remember(state, now, cpu):
            """샘플별 창 시작과 실제 활성화를 함께 남긴다."""
            self.activations[state.row["sha256"]] = now
            activate(state, now, cpu)
        stack.enter_context(mock.patch.object(ea.AsyncSample, "activate", new=remember))
        return stack

    def wall_sleep(self, seconds):
        """실제 기다림 없이 시계를 한 초 민다."""
        self.clock += 1

    def wall_start(self, ctx, set_name, exe, sha, folder, policy):
        """실행 시작 시각과 한도 안에서 끝날 시각을 남긴다."""
        job = self.start(ctx, set_name, exe, sha, folder, policy)
        duration = self.wall_lengths[policy["id"] != "empty"]
        job.wall_s = min(duration, ctx["timeout"])
        job.until = self.clock + job.wall_s
        self.started[-1].update(at=self.clock, until=job.until)
        return job

    def wall_reap(self, jobs, timeout, progress):
        """가짜 실행 시간이 지난 작업만 로그를 쓰고 거둔다."""
        still = []
        for job in jobs:
            if self.clock < job.until:
                still.append(job)
                continue
            self.fake_run(job.folder, job.set_name, job.sha, job.policy, job.wall_s)
            self.live.remove(job.key)
            self.finished.append(job.key)
            self.read_at[job.sha] = self.clock
            progress.counts["ran"] += 1
        return still

    def wall_submit(self, function, task):
        """마지막 로그 읽기가 끝난 시각도 실행과 별도로 기록한다."""
        future = AsyncTest.submit(self, function, task)
        self.read_at[task[1]] = self.clock
        return future

    def wall_argv(self, *extra):
        """최소 실행 시간을 짧게 둔 벽시계 인자를 만든다."""
        return self.argv("--wall-s", "12", "--cap", "0", "--timeout", "10", "--min-run", "3", *extra)

    def wall_pilot(self, count=1):
        """새 시험에서만 선택할 가짜 샘플 수를 줄인다."""
        self.rows = self.rows[:count]
        self.write(self.pilot, ea.ec.csv_text(("set", "sha256", "category"), self.rows))

    def wall_base(self, wall=180, rows=None, timeout=10):
        """같은 판의 가짜 기준 회차와 기준 실행 폴더를 만든다."""
        args = ea.parse_args(self.wall_argv("--timeout", str(timeout)))
        info = ea.settings(args, ea.rr.file_sha256(self.emulator))
        self.write(os.path.join(self.runs, "round89", "runner.json"), json.dumps(info))
        for row in self.rows if rows is None else rows:
            folder = os.path.join(self.runs, "round89", row["set"], row["sha256"], "empty")
            self.fake_run(folder, row["set"], row["sha256"], dict(id="empty", rules=[]), wall)

    def wall_child(self, sample, node):
        """각 자식에 고유한 파일 규칙을 붙여 새로움을 보장한다."""
        rule = dict(syscall="NtOpenFile", target=f"C:\\child{sample.made}", nth=0,
                    op="fail", status="0xc0000034")
        return node["rules"] + [rule], ["fail"]

    # @brief 샘플 창은 마지막 읽기 뒤에만 다음 샘플로 넘어간다.
    # @note 우리 시험 (509): 계획 완료 기준 1
    def test_wall_sequential_deadlines(self):
        """실행 한도가 창 안에 있고 짧은 남은 창에서는 멈춘다."""
        self.wall_pilot(2)
        with self.wall_clock(base=4, child=4):
            self.assertEqual(ea.main(self.wall_argv()), 0)
        first, second = (row["sha256"] for row in self.rows)
        second_start = next(row["at"] for row in self.started if row["sha"] == second)
        self.assertGreaterEqual(second_start, self.read_at[first])
        for row in self.started:
            self.assertLessEqual(row["at"] + row["limit"], self.activations[row["sha"]] + 12)
            self.assertGreaterEqual(row["limit"], 3)
        self.assertEqual([row["end"] for row in self.table("-samples")], ["wall", "wall"])

    # @brief 열린 조가 기다리는 동안 빈 일꾼을 같은 부모로 채운다.
    # @note 우리 시험 (509): 계획 완료 기준 2
    def test_wall_idle_fill(self):
        """느린 자식이 끝나기 전에 첫 조 여덟과 보충 넷이 뜬다."""
        self.wall_pilot()
        options = self.wall_argv("--workers", "12", "--energy", "8,8,4,4", "--cap", "12",
                                 "--wall-s", "200", "--timeout", "180")
        states = []
        original = ea.AsyncSample.start_epoch
        def track(state):
            """열린 조 상태를 검증할 샘플을 보관한다."""
            states.append(state)
            return original(state)
        with self.wall_clock(child=60), mock.patch.object(ea.AsyncSample, "start_epoch", new=track), \
                mock.patch.object(ea.PaperPicker, "child", new=lambda picker, s, n: self.wall_child(s, n)):
            self.assertEqual(ea.main(options), 0)
        children = [row for row in self.started if row["policy"] != "empty"]
        self.assertEqual(len([r for r in children if r["at"] < children[0]["until"]]), 12)
        records = self.table()[1:]
        self.assertEqual([r["epoch"] for r in records], ["1"] * 8 + ["2"] * 4)
        self.assertEqual({r["parent"] for r in records}, {"empty"})
        self.assertEqual((states[0].backtrack, states[0].fills), (False, 1))

    # @brief 기준 평균 시간으로 조를 자르면 다음 세대가 일찍 열린다.
    # @note 우리 시험 (509): 계획 완료 기준 3
    def test_wall_epoch_size_and_generations(self):
        """재사용 기준 180초와 창 270초에서 첫 조는 네 자식이다."""
        self.wall_pilot()
        self.wall_base(timeout=180)
        with self.wall_clock(child=10), \
                mock.patch.object(ea.PaperPicker, "child", new=lambda picker, s, n: self.wall_child(s, n)):
            self.assertEqual(ea.main(self.wall_argv("--base-round", "89", "--workers", "4", "--cap", "8",
                                                  "--wall-s", "270", "--timeout", "180")), 0)
        children = self.table()[1:]
        expected = min(8, 4 * max(1, int(270 // 180)))
        self.assertEqual(len([r for r in children if r["epoch"] == "1"]), expected)
        self.assertTrue(all(r["parent"] != "empty" for r in children[expected:]))
        self.assertGreaterEqual(self.started[expected]["at"], self.started[0]["until"])
        self.assertEqual(self.table("-samples")[0]["gens"], "2")

    # @brief 재사용 기준은 원본 inode를 보존하고 없으면 새로 실행한다.
    # @note 우리 시험 (509): 계획 완료 기준 4
    def test_wall_reuse_and_fallback(self):
        """기준이 있는 샘플만 링크하고 같은 로그의 접근 수를 유지한다."""
        self.wall_pilot(2)
        self.wall_base(rows=self.rows[:1])
        source = os.path.join(self.runs, "round89", "normal", self.rows[0]["sha256"], "empty")
        self.write(os.path.join(source, "nested", "ignored"), "fixture")
        os.symlink("meta.json", os.path.join(source, "ignored-link"))
        with self.wall_clock():
            self.assertEqual(ea.main(self.wall_argv("--base-round", "89", "--cap", "1")), 0)
        reused, fresh = self.table("-samples")
        self.assertEqual((reused["base_from"], fresh["base_from"]), ("89", "run"))
        self.assertEqual(reused["accesses"], fresh["accesses"])
        bases = [row for row in self.started if row["policy"] == "empty"]
        self.assertEqual([row["sha"] for row in bases], [fresh["sha256"]])
        self.assertEqual(next(r for r in self.started if r["sha"] == fresh["sha256"])["policy"], "empty")
        dest = os.path.join(self.runs, "round90", "normal", reused["sha256"], "empty")
        self.assertEqual(set(os.listdir(dest)), {"meta.json", "events.jsonl", "blocks.txt"})
        for name in os.listdir(dest):
            self.assertEqual(os.stat(os.path.join(source, name)).st_ino, os.stat(os.path.join(dest, name)).st_ino)

    # @brief 다른 판은 출력 파일을 만들거나 바꾸기 전에 거부한다.
    # @note 우리 시험 (509): 계획 완료 기준 5
    def test_wall_base_preflight(self):
        """해시·API 불일치와 없는 판·잘못된 판을 모두 거부한다."""
        self.wall_base()
        path = os.path.join(self.runs, "round89", "runner.json")
        good = ea.read_json(path)
        cases = [dict(good, emulator_sha256="different"), dict(good, api="exe_sys"), [], None]
        for info in cases:
            with self.subTest(info=info):
                self.write(path, json.dumps(info))
                before = self.snapshot()
                with self.wall_clock():
                    self.assertEqual(ea.main(self.wall_argv("--base-round", "89")), 2)
                self.assertEqual(self.snapshot(), before)
        os.unlink(path)
        before = self.snapshot()
        with self.wall_clock():
            self.assertEqual(ea.main(self.wall_argv("--base-round", "89")), 2)
        self.assertEqual(self.snapshot(), before)

    def wall_standing(self):
        """동률 차이와 표 밖을 포함한 역순 표를 만든다."""
        shas = [str(i) * 64 for i in range(1, 8)]
        self.rows = [dict(set="normal", sha256=sha, category="fixture") for sha in reversed(shas)]
        for row in self.rows:
            self.write(ea.ed.exe_path(self.root, row["set"], row["sha256"]), "fixture")
        self.write(self.pilot, ea.ec.csv_text(("set", "sha256", "category"), self.rows))
        kinds = [("tie", 0), ("lose", 1), ("lose", 1), ("lose", 2), ("both0", 0), ("win", -1)]
        rows = [dict(sha256=sha, standing_fold=word, ours_total_fold=2, theirs_total_fold=2 + diff)
                for sha, (word, diff) in zip(shas, kinds)]
        path = os.path.join(self.root, "standing.csv")
        self.write(path, ea.ec.csv_text(("sha256", "standing_fold", "ours_total_fold", "theirs_total_fold"), rows))
        return path, shas

    # @brief 비김·짐은 차이 오름차순이며 같은 차이는 해시 차례다.
    # @note 우리 시험 (509): 계획 완료 기준 6
    def test_wall_standing_order(self):
        """표 차례를 샘플 순서와 이어 돌리기 번호에 반영한다."""
        path, expected = self.wall_standing()
        with self.wall_clock():
            self.assertEqual(ea.main(self.wall_argv("--standing", path, "--cap", "1")), 0)
        samples = self.table("-samples")
        self.assertEqual([r["sha256"] for r in samples], expected)
        self.assertEqual([int(r["order"]) for r in samples], list(range(1, len(expected) + 1)))
        for text in ("sha256,standing_fold\nx,tie\n",
                     "sha256,standing_fold,ours_total_fold,theirs_total_fold\nx,unknown,0,0\n",
                     "sha256,standing_fold,ours_total_fold,theirs_total_fold\nx,tie,no,0\n"):
            self.write(path, text)
            before = self.snapshot()
            with self.wall_clock():
                self.assertEqual(ea.main(self.wall_argv("--standing", path, "--cap", "1")), 2)
            self.assertEqual(self.snapshot(), before)

    # @brief 벽시계 완료는 건너뛰고 끊긴 둘째만 보존 후 다시 돌린다.
    # @note 우리 시험 (509): 계획 완료 기준 7
    def test_wall_resume_after_interrupt(self):
        """다시 시작한 둘째는 cut1 뒤 기준부터 돌고 번호는 둘이다."""
        self.wall_pilot(2)
        second = self.rows[1]["sha256"]
        def interrupt(ctx, set_name, exe, sha, folder, policy):
            """첫 샘플이 끝난 뒤 둘째의 첫 실행에서만 끊는다."""
            if sha == second:
                raise KeyboardInterrupt
            return self.wall_start(ctx, set_name, exe, sha, folder, policy)
        with self.wall_clock(base=2, child=2), \
                mock.patch.object(ea.rr, "start_job", side_effect=interrupt):
            ea.main(self.wall_argv("--wall-s", "6", "--min-run", "2"))
        self.assertEqual(self.table("-samples")[0]["end"], "wall")
        self.started.clear()
        with self.wall_clock(base=2, child=2):
            self.assertEqual(ea.main(self.wall_argv("--wall-s", "6", "--min-run", "2")), 0)
        self.assertEqual({r["sha"] for r in self.started}, {second})
        self.assertEqual(self.started[0]["policy"], "empty")
        self.assertTrue(os.path.isdir(os.path.join(self.runs, "round90", "normal", second + ".cut1")))
        first = self.rows[0]["sha256"]
        self.assertFalse(os.path.exists(os.path.join(self.runs, "round90", "normal", first + ".cut1")))
        self.assertEqual([r["order"] for r in self.table("-samples")], ["1", "2"])

    def wall_cpu_contract(self):
        """CPU 모드의 기존 설정 열쇠와 두 CSV 머리를 글자로 고정한다."""
        keys = {"pick", "seed", "budget_s", "timeout", "min_run", "cap", "expect_rules", "time_p",
                "weights", "energy", "api", "mem", "log_max", "emulator_sha256", "top_count", "top_scale", "rest_scale"}
        columns = ("set", "sha256", "policy", "parent", "epoch", "launch", "finish", "start_utc",
                   "limit_s", "wall_s", "result", "rules", "ops", "rejected", "new_queries",
                   "new_items", "new_blocks", "kept", "significance")
        samples = ("set", "sha256", "base", "accesses", "runs", "kept", "epochs", "refills",
                   "budget_s", "spent_s", "end")
        self.assertEqual(set(ea.settings(self.args(), "fixture")), keys)
        self.assertEqual(tuple(self.table()[0]), columns)
        self.assertEqual(tuple(self.table("-samples")[0]), samples)
        self.assertFalse({"wall_s", "base_round"} & set(self.table("-samples")[0]))

    # @brief 벽시계 옵션이 없으면 기존 설정과 표를 그대로 쓴다.
    # @note 우리 시험 (509): 계획 완료 기준 8
    def test_wall_cpu_compatibility(self):
        """CPU 계약을 유지하고 섞인 옵션과 잘못된 창을 거부한다."""
        self.assertEqual(self.call(), 0)
        self.wall_cpu_contract()
        cases = [("--budget-s", "600", "--wall-s", "300"), ("--base-round", "89"),
                 ("--standing", "standing.csv"), ("--wall-s", "-1"), ("--wall-s", "nan"),
                 ("--wall-s", "inf"), ("--wall-s", "300", "--base-round", "90")]
        with contextlib.redirect_stderr(io.StringIO()):
            for extra in cases:
                with self.subTest(extra=extra), self.assertRaises(SystemExit) as caught:
                    self.args(*extra)
                self.assertEqual(caught.exception.code, 2)

    # @brief 창 시간·실행 합·CPU 차이로 사용률을 계산한다.
    # @note 우리 시험 (509): 계획 완료 기준 9
    def test_wall_summary_usage(self):
        """열 칸을 추가하고 재사용 기준 시간은 실행 합에서 뺀다."""
        self.wall_pilot()
        self.wall_base(wall=7)
        with self.wall_clock(child=4), mock.patch.object(ea.dr, "slice_cpu_stat",
                side_effect=lambda round_id: None if self.clock == 0 else
                dict(usage_usec=int(self.clock * 2e6), user_usec=0, system_usec=0)):
            self.assertEqual(ea.main(self.wall_argv("--base-round", "89", "--cap", "2")), 0)
        row = self.table("-samples")[0]
        extra = ("order", "base_from", "base_wall_s", "start_utc", "wall_s", "run_wall_s",
                 "core_use", "cpu_s", "gens", "fills")
        self.assertEqual(tuple(row)[-10:], extra)
        wall, run_wall = float(row["wall_s"]), float(row["run_wall_s"])
        self.assertAlmostEqual(float(row["core_use"]), run_wall / (wall * 2), places=4)
        self.assertEqual(run_wall, sum(float(r["wall_s"]) for r in self.table() if r["policy"] != "empty"))
        self.assertEqual((float(row["base_wall_s"]), float(row["cpu_s"])), (7, wall * 2))
        self.assertEqual(row["budget_s"], "0.0")
        dormant = ea.AsyncSample(self.rows[0], ea.parse_args(self.wall_argv()))
        self.assertTrue(all(dormant.summary()[key] == "" for key in extra))

    # @brief 재사용 기준도 기존 비교 도구에서 실행 한 개로 읽힌다.
    # @note 우리 시험 (509): 계획 완료 기준 10
    def test_wall_compare_reused_tree(self):
        """자식 수 더하기 하나가 실행 표와 폴더 수에 모두 같다."""
        self.wall_pilot()
        self.wall_base(wall=2)
        with self.wall_clock():
            self.assertEqual(ea.main(self.wall_argv("--base-round", "89", "--cap", "3")), 0)
        sample = self.table("-samples")[0]
        folder = os.path.join(self.runs, "round90", sample["set"], sample["sha256"])
        _, runs = pc.explore_items(folder, pc.vocabulary(set(), set()), pc.empty_counts())
        self.assertEqual(runs, int(sample["runs"]) + 1)
        self.assertEqual(runs, len(self.table()))
        self.assertEqual(runs, len(os.listdir(folder)))


    @contextlib.contextmanager
    def fork_env(self):
        """소켓과 신호 없이 fork 상태 전이와 파일 계약만 준비한다."""
        self.clock, self.fork_started = 0.0, []
        with self.patches() as stack:
            stack.enter_context(mock.patch.object(ea.time, "monotonic", side_effect=lambda: self.clock))
            stack.enter_context(mock.patch.object(ea.ForkDirector, "open_socket"))
            stack.enter_context(mock.patch.object(ea.rr, "start_job", side_effect=self.fork_start))
            stack.enter_context(mock.patch.object(ea.rr, "poll_emulator", side_effect=self.fork_poll))
            stack.enter_context(mock.patch.object(ea.rr, "box_tree_done", return_value=True))
            stack.enter_context(mock.patch.object(ea.rr, "start_pack"))
            stack.enter_context(mock.patch.object(ea.rr, "poll_packers", return_value=True))
            stack.enter_context(mock.patch.object(ea.os, "pidfd_open", return_value=123))
            stack.enter_context(mock.patch.object(ea.signal, "pidfd_send_signal"))
            stack.enter_context(mock.patch.object(ea.dr, "branch_rss", return_value=0))
            args = self.args("--fork", "--wall-s", "120", "--min-run", "1", "--cap", "0")
            ctx = ea.preflight(args)
            state = ea.AsyncSample(self.rows[0], args, ctx["jobs"])
            state.activate(self.clock, dict(usage_usec=0))
            self.feed(state, state.next_run(), self.result(accesses=[]), wall=2)
            loop = ea.AsyncLoop(ctx, [state], [], [], self.pool(), ea.rr.Progress(0))
            try:
                yield ctx, state, loop, loop.director
            finally:
                loop.director.close()

    def fork_start(self, ctx, set_name, exe, sha, folder, policy, branch=None):
        """가지 상자도 실제 실행 없이 시작 시각과 정책을 보관한다."""
        proc = mock.Mock(pid=101, returncode=None)
        proc.poll.return_value = None
        box = ea.rr.Job(set_name, exe, sha, folder, "fixture.exe", proc, self.clock,
                        "fixture-start", policy=policy)
        self.fork_started.append(dict(box=box, branch=branch, limit=ctx["timeout"]))
        return box

    def fork_poll(self, box, limit):
        """가짜 상자가 끝나거나 한도에 닿은 때만 끝 시각을 기록한다."""
        if box.proc.poll() is not None or self.clock - box.start_mono > limit:
            box.wall_s = self.clock - box.start_mono
            box.timed_out = box.proc.poll() is None

    def fork_rule(self, index, **extra):
        """서로 다른 질문 열쇠의 nth 영인 새 규칙을 만든다."""
        return dict(dict(syscall="NtOpenFile", target=f"file{index}", nth=0,
                         op="fail", status="0xc0000034"), **extra)

    def fork_run(self, state, indexes=(1,), parent_rules=(), rules=None):
        """부모 접근 seq와 epoch 예약을 가진 자식 하나를 만든다."""
        rules = list(parent_rules) + [self.fork_rule(i) for i in indexes] if rules is None else rules
        state.made += 1
        epoch = dict(number=state.made, remaining=0, pending=1, fresh=[])
        state.opened.append(epoch)
        node = dict(rules=list(parent_rules), accesses=[dict(syscall="NtOpenFile", target=f"file{i}", seq=i)
                                                       for i in (0, 1, 2, 3)])
        run = dict(id=f"p{state.made:03d}", rules=rules, parent="empty", epoch=epoch["number"],
                   ops=[r["op"] for r in rules], gen=1)
        return state.reserve(ea.fork_child(run, node), state.limit())

    def fork_seed(self, ctx, state, run):
        """launch를 통해 자식을 붙이고 지금 root를 돌려준다."""
        self.assertIsNone(ea.launch(ctx, state, run, ctx["director"].loop.progress))
        return next(node for node in reversed(ctx["director"].nodes)
                    if node["kind"] == "root" and node["owner"] is state
                    and node["parent"] == run["parent"])

    def fork_hello(self, director, node):
        """전달 계층 없이 인사하고 가짜 pidfd만 붙인다."""
        self.assertIs(director.hello(node["id"], 101, self.clock), node)
        node["pidfd"] = 123 + director.nodes.index(node)

    def fork_ask(self, director, seed, index, seq=None):
        """소켓 없이 물음 상태 전이를 바로 부른다."""
        return director.question(seed, dict(name="NtOpenFile", target=f"file{index}",
                                            seq=index if seq is None else seq), self.clock)

    # @brief 부모 보존과 엔진 질문 가능성을 함께 검사한다.
    # @note 우리 시험 (510): 계획 완료 기준 1
    def test_fork_classification(self):
        """특수 연산자·수정·삭제·nth·덮인 열쇠를 새 실행으로 보낸다."""
        with self.fork_env() as (_, state, _, _):
            parent = [self.fork_rule(0)]
            invalid = [[*parent, self.fork_rule(1, op=op)]
                       for op in ("clock", "cpuid", "image_dir", "image_path")]
            invalid += [[self.fork_rule(0, status="changed"), self.fork_rule(1)],
                        [self.fork_rule(1)], [*parent, self.fork_rule(1, nth=1)],
                        [*parent, self.fork_rule(0, status="changed")],
                        [*parent, self.fork_rule(1), self.fork_rule(1)],
                        [*parent, self.fork_rule(9)]]
            for rules in invalid:
                with self.subTest(rules=rules):
                    self.assertNotIn("fork_rules", self.fork_run(state, parent_rules=parent, rules=rules))
            for indexes in ((1,), (1, 2)):
                with self.subTest(indexes=indexes):
                    run = self.fork_run(state, indexes, parent)
                    self.assertEqual(len(run["fork_rules"]), len(indexes))
            broad = [self.fork_rule(0, target="")]
            self.assertNotIn("fork_rules", self.fork_run(state, parent_rules=broad))

    # @brief 한 규칙 가지의 정책과 T1 meta를 기존 읽기로 넘긴다.
    # @note 우리 시험 (510): 계획 완료 기준 2
    def test_fork_single_branch(self):
        """씨앗과 가지의 다른 시간 원점을 표에 구별하여 기록한다."""
        with self.fork_env() as (ctx, state, loop, director):
            run = self.fork_run(state)
            seed = self.fork_seed(ctx, state, run)
            self.fork_hello(director, seed)
            self.assertEqual(self.fork_ask(director, seed, 0), dict(branches=[]))
            reply = self.fork_ask(director, seed, 1)
            self.assertEqual(len(reply["branches"]), 1)
            node = seed["children"][0]
            with open(node["policy"]["path"], encoding="utf-8") as file:
                self.assertEqual(file.read(), ea.ed.policy_text(run["id"], run["rules"]))
            self.assertEqual(node["rules"], seed["rules"] + [self.fork_rule(1)])
            self.clock = 2
            self.fork_hello(director, node)
            self.assertEqual(self.fork_ask(director, node, 2), dict(branches=[]))
            self.write(reply["branches"][0]["events"], json.dumps(dict(ev="run_end", exit=7)) + "\n")
            self.clock = 7
            director.ended(node)
            director.packs()
            meta = ea.read_json(os.path.join(node["folder"], "meta.json"))
            self.assertEqual(meta["branch"], dict(seed=seed["id"], seq=1))
            self.assertEqual((meta["wall_s"], meta["exit_code"]), (7 - seed["box"].start_mono, 7))
            loop.collect()
            self.assertEqual((loop.records[0]["via"], loop.records[0]["fork_seq"]), ("branch", 1))
            self.assertEqual((state.run_wall, loop.run_wall_s), (2 + 5, 5))

    # @brief 같은 첫 규칙은 사슬 하나를 공유한다.
    # @note 우리 시험 (510): 계획 완료 기준 3
    def test_fork_chain(self):
        """두 열쇠 자식은 사슬 인사 뒤 두 번째 질문에서 가지가 된다."""
        with self.fork_env() as (ctx, state, _, director):
            seed = self.fork_seed(ctx, state, self.fork_run(state, (1, 2)))
            self.fork_seed(ctx, state, self.fork_run(state, (1, 3)))
            self.fork_hello(director, seed)
            self.assertEqual(len(self.fork_ask(director, seed, 1)["branches"]), 1)
            chain = seed["children"][0]
            self.assertEqual((chain["kind"], len(chain["attached"])), ("chain", 2))
            self.assertEqual(chain["rules"], seed["rules"] + [self.fork_rule(1)])
            self.fork_hello(director, chain)
            director.prune()
            self.assertTrue(seed["killed"])
            director.ended(seed)
            self.assertEqual(len(self.fork_ask(director, chain, 2)["branches"]), 1)
            branch = chain["children"][0]
            self.fork_hello(director, branch)
            director.ended(branch)
            director.packs()
            self.assertEqual(len(self.fork_ask(director, chain, 3)["branches"]), 1)
            self.fork_hello(director, chain["children"][1])
            director.prune()
            self.assertTrue(chain["killed"])
            self.assertEqual(state.fork_counts["chains"], 1)

    # @brief 질문 전의 지금 씨앗만 재사용한다.
    # @note 우리 시험 (510): 계획 완료 기준 4
    def test_fork_attach(self):
        """같은 부모 둘째는 붙고 물은 열쇠의 자식은 새 root를 쓴다."""
        with self.fork_env() as (ctx, state, loop, director):
            seed = self.fork_seed(ctx, state, self.fork_run(state))
            other = self.fork_seed(ctx, state, self.fork_run(state, (2,)))
            self.assertIs(seed, other)
            self.assertEqual((len(self.fork_started), loop.runs, len(loop.running)), (1, 0, 0))
            self.fork_hello(director, seed)
            self.fork_ask(director, seed, 1)
            later = self.fork_seed(ctx, state, self.fork_run(state))
            self.assertIsNot(seed, later)
            self.assertEqual([n["id"] for n in (seed, later)], ["s001", "s002"])

    def fork_fallback_case(self, reason):
        """물러남 원인 하나를 만들고 같은 예약으로 새 실행하는지 본다."""
        with self.fork_env() as (ctx, state, loop, director):
            run = self.fork_run(state)
            seed = self.fork_seed(ctx, state, run)
            self.fork_hello(director, seed)
            if reason == "gate":
                with mock.patch.object(director, "admit", return_value=False):
                    self.fork_ask(director, seed, 1)
            elif reason == "hello":
                self.fork_ask(director, seed, 1)
                self.clock += ea.HELLO_SECONDS
                director.expire(self.clock)
                self.assertIsNone(director.hello(run["id"], 101, self.clock))
            elif reason == "seed":
                director.ended(seed)
            else:
                self.fork_ask(director, seed, 2)
            launch, pending = state.launch, state.pending
            with mock.patch.object(state, "make_child", side_effect=AssertionError("fallback first")):
                retry = state.next_run()
            self.assertEqual((retry["id"], retry["via"]), (run["id"], "fallback"))
            self.assertEqual((state.launch, state.pending), (launch, pending))
            actual = ea.launch(ctx, state, retry, loop.progress)
            self.assertEqual(actual["via"], "fallback")
            self.assertIsNone(self.fork_started[-1]["branch"])

    # @brief 받기 문·인사 기한·씨앗 끝·지나침은 FIFO로 물러난다.
    # @note 우리 시험 (510): 계획 완료 기준 5
    def test_fork_fallback(self):
        """네 경로 모두 다음 자식을 뽑기 전에 같은 자식을 다시 띄운다."""
        for reason in ("gate", "hello", "seed", "passed"):
            with self.subTest(reason=reason):
                self.fork_fallback_case(reason)
        with self.subTest(reason="waiting"):
            self.fork_waiting_fallback()

    def fork_waiting_fallback(self):
        """보관한 일반 자식보다 뒤에 생긴 fallback을 먼저 실행한다."""
        with self.fork_env() as (_, state, loop, director):
            waiting = self.fork_run(state, (2,))
            retry = self.fork_run(state)
            retry["via"] = "fallback"
            state.fallback.append(retry)
            loop.waiting = state, waiting
            with mock.patch.object(loop.gate, "allows", return_value=True), \
                    mock.patch.object(state, "next_run", return_value=None):
                loop.launch_fork_ready()
            self.assertFalse(loop.running)
            self.assertEqual(loop.waiting, (state, waiting))
            with mock.patch.object(loop.gate, "allows", side_effect=(True, False)), \
                    mock.patch.object(director, "new_root") as new_root:
                loop.launch_fork_ready()
            self.assertEqual([(run["id"], run["via"]) for run in loop.running],
                             [(retry["id"], "fallback")])
            self.assertEqual(loop.waiting, (state, waiting))
            self.assertFalse(state.fallback)
            new_root.assert_not_called()
            self.assertEqual(state.fork_counts["seeds"], 0)

    # @brief 약속 인사 전에 씨앗을 끊지 않고 한 번만 신호한다.
    # @note 우리 시험 (510): 계획 완료 기준 6
    def test_fork_kill_cleanup(self):
        """상자 종료 뒤 root와 사슬 정책·폴더를 모두 지운다."""
        with self.fork_env() as (ctx, state, _, director):
            seed = self.fork_seed(ctx, state, self.fork_run(state, (1, 2)))
            self.fork_hello(director, seed)
            self.fork_ask(director, seed, 1)
            chain = seed["children"][0]
            director.prune()
            ea.signal.pidfd_send_signal.assert_not_called()
            self.fork_hello(director, chain)
            director.prune()
            director.prune()
            ea.signal.pidfd_send_signal.assert_called_once_with(seed["pidfd"], ea.signal.SIGKILL)
            self.clock = 4
            seed["box"].proc.poll.return_value = 0
            director.poll_boxes()
            self.assertEqual((state.seeding, len(director.boxes)), (0, 0))
            for node in (seed, chain):
                self.assertFalse(os.path.exists(node["folder"]))
                self.assertFalse(os.path.exists(node["policy"]["path"]))
            self.assertEqual(state.fork_counts["seed_wall_s"], 4 + 4)

    # @brief 붙은 수와 빌림 상한은 서로 다른 문을 쓴다.
    # @note 우리 시험 (510): 계획 완료 기준 7
    def test_fork_slots(self):
        """W를 넘은 자식은 새 실행이고 B까지 빌린 동안 새 상자는 막힌다."""
        with self.fork_env() as (ctx, state, loop, director):
            seed = self.fork_seed(ctx, state, self.fork_run(state))
            self.fork_seed(ctx, state, self.fork_run(state, (2,)))
            run = self.fork_run(state, (3,))
            self.assertFalse(director.eligible(state, run))
            actual = ea.launch(ctx, state, run, loop.progress)
            self.assertEqual(actual["via"], "run")
            self.fork_hello(director, seed)
            self.fork_ask(director, seed, 1)
            self.fork_ask(director, seed, 2)
            workers = ctx["jobs"]
            bound = max(workers, min(workers + (workers + 1) // 2, ctx["physical_cores"]))
            self.assertEqual(loop.slots(), bound)
            self.assertFalse(director.admit())
            self.assertFalse(loop.gate.allows(loop.slots()))
            with mock.patch.object(ea, "read_meminfo", return_value=(100, 0)):
                self.assertFalse(director.admit())
            ctx["physical_cores"] = 1
            self.assertFalse(director.admit())

    # @brief 창 끝은 실행 없는 예약을 unrun으로 닫는다.
    # @note 우리 시험 (510): 계획 완료 기준 8
    def test_fork_unrun(self):
        """시간 과금 없이 epoch와 pending을 닫고 표 실행 수를 줄인다."""
        with self.fork_env() as (ctx, state, loop, director):
            self.fork_seed(ctx, state, self.fork_run(state))
            before = (state.spent, state.run_wall, state.finished_runs)
            self.clock = state.deadline
            director.expire(self.clock)
            self.assertEqual((state.pending, len(state.opened)), (0, 0))
            self.assertEqual((state.spent, state.run_wall, state.finished_runs), before)
            row = loop.records[0]
            self.assertEqual((row["result"], row["wall_s"], row["kept"], row["via"]), ("unrun", 0, 0, ""))
            self.assertEqual(state.summary()["runs"], state.made - state.fork_counts["unrun"])
            self.assertEqual(state.summary()["unrun"], 1)
            self.assertTrue(loop.dirty)

    # @brief 끔 설정과 CSV 머리는 509 글자 그대로다.
    # @note 우리 시험 (510): 계획 완료 기준 9
    def test_fork_off_compatibility(self):
        """새 열쇠는 켬에서만 생기고 벽시계 없는 fork는 종료 2다."""
        with self.fork_env() as (ctx, state, _, _):
            args = self.args()
            expected = {"pick", "seed", "budget_s", "timeout", "min_run", "cap", "expect_rules", "time_p",
                        "weights", "energy", "api", "mem", "log_max", "emulator_sha256", "top_count",
                        "top_scale", "rest_scale"}
            self.assertEqual(set(ea.settings(args, "fixture")), expected)
            ctx["fork"], ctx["wall_s"] = False, 0
            ea.write_outputs(ctx, [state], [], [])
            stem = os.path.join(ctx["out"], "async-p")
            for suffix, columns in (("", ea.ASYNC_COLUMNS), ("-samples", ea.ASYNC_SAMPLE_COLUMNS)):
                with open(stem + suffix + ".csv", encoding="utf-8", newline="") as file:
                    self.assertEqual(tuple(next(csv.reader(file))), columns)
            with self.assertRaises(SystemExit) as caught:
                self.args("--fork", "--wall-s", "0")
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(set(ea.settings(state.args, "fixture")), expected | {"wall_s", "base_round", "fork"})

    def prio_node(self, accesses=None, rules=(), **extra):
        """우선 추첨 시험에 필요한 최소 부모 노드를 만든다."""
        return dict(accesses=accesses if accesses is not None else [self.access()], rules=list(rules),
                    time=None, self_copy=[], cpuid=None, **extra)

    def prio_picker(self, **weights):
        """독립된 우선 고르개에 시험용 무게만 덮어쓴다."""
        picker = ea.PrioPicker(self.rows[0], self.args("--pick", "prio"), {})
        picker.weights = dict(ea.PRIO_WEIGHTS, **weights)
        return picker

    def prio_weight_fixture(self):
        """작은 API 하나와 큰 API 여섯 및 기존 규칙·CPU를 준비한다."""
        picker = self.prio_picker()
        accesses = [dict(self.access(), caller="exe", api_fn="small")]
        for index in range(1, 7):
            accesses.append(dict(self.access(index), caller="anon", api_fn="large",
                                 choices=[("succeed", (), "world", ("fixture",))]))
            picker.touched.add((accesses[-1]["syscall"], accesses[-1]["target"]))
        rules = [dict(syscall="NtOpenFile", target="old", nth=0, op="fail", status="0xc0000034"),
                 dict(syscall="", target="", nth=0, op="clock", value=ea.ef.CLOCK_RATES[0])]
        node = self.prio_node(accesses, rules)
        node["cpuid"] = 1
        w = ea.PRIO_WEIGHTS
        weights = [w["small_api"] * w["fail"] * w["untouched"], *([w["anon"]] * 6),
                   w["untouched"], w["rule"], w["rule_keep"]]
        return picker, node, weights

    def prio_coin_check(self, picker, node, weights, selected):
        """각 문턱 바로 아래의 항목만 뽑히고 나머지는 위에서 빠지는지 본다."""
        items, _ = picker.split(node)
        thresholds = [min(1.0, picker.args.expect_rules * w / sum(weights)) for w in weights]
        coins = [p - 1e-9 if i == selected else p + 1e-9 for i, p in enumerate(thresholds)]
        picker.rng = mock.Mock(wraps=random.Random(1))
        picker.rng.random.side_effect = coins
        with mock.patch.object(ea.ef, "rules_for_accesses", return_value=[]) as make, \
                mock.patch.object(picker, "mutate", return_value=(None, "drop")) as mutate:
            picker.draw(node)
        item = items[selected]
        self.assertEqual(make.call_args.args[1], [] if "rule_index" in item else [item])
        self.assertEqual(mutate.call_count, int("rule_index" in item))
        picker.rng.choices.assert_not_called()

    # @brief 질문 무게와 개별 문턱 및 모두 뒷면일 때의 재추첨을 확인한다.
    # @note 우리 시험 (514): 계획 완료 기준 ①
    def test_prio_weight_coins(self):
        """무게의 곱과 모든 동전의 경계가 지정한 계산을 따른다."""
        picker, node, weights = self.prio_weight_fixture()
        items, _ = picker.split(node)
        groups = ea.Counter(a["api_fn"] for a in node["accesses"])
        self.assertEqual([picker.weight(a, node, groups) for a in items], weights)
        for selected in range(len(items)):
            self.prio_coin_check(picker, node, weights, selected)
        picker.rng = mock.Mock(wraps=random.Random(2))
        picker.rng.random.return_value = 1.0
        picker.rng.choices.return_value = [items[0]]
        picker.draw(node)
        picker.rng.choices.assert_called_once_with(items, weights=weights)
        self.assertEqual(picker.rng.random.call_count, len(items))

    def prio_image_draw(self, node, seed, image_seed, coin=None):
        """일반 난수열과 exe 자리 난수열을 따로 바꾼 결과를 낸다."""
        picker = self.prio_picker()
        picker.rng = random.Random(seed)
        picker.image_rng = mock.Mock(wraps=random.Random(image_seed))
        if coin is not None:
            picker.image_rng.random.return_value = coin
        rules, _ = picker.draw(node)
        return rules, picker

    # @brief exe 자리의 동전과 값이 일반 난수열에 영향을 주지 않는다.
    # @note 우리 시험 (514): 계획 완료 기준 ②
    def test_prio_image_independence(self):
        """exe 자리는 독립 추첨하며 홀로 남으면 동전 없이 늘 넣는다."""
        image = dict(syscall="", target="", nth=0,
                     choices=[("image_dir", (), "world", ea.ef.IMAGE_DIRS)])
        node = self.prio_node([self.access(), image])
        first, _ = self.prio_image_draw(node, 1, 5, 0)
        self.assertEqual(sum(r["op"] == "image_dir" for r in first), 1)
        second, _ = self.prio_image_draw(node, 2, 5, 0)
        self.assertEqual([r for r in first if r["op"] == "image_dir"],
                         [r for r in second if r["op"] == "image_dir"])
        other, _ = self.prio_image_draw(node, 1, 6, 0)
        self.assertEqual([r for r in first if r["syscall"]], [r for r in other if r["syscall"]])
        absent, _ = self.prio_image_draw(node, 1, 5, 1)
        self.assertFalse(any(r["op"] == "image_dir" for r in absent))
        only, picker = self.prio_image_draw(self.prio_node([image]), 1, 5)
        self.assertEqual(len(only), 1)
        picker.image_rng.random.assert_not_called()
        node["rules"] = [next(r for r in first if r["op"] == "image_dir")]
        self.assertIsNone(picker.split(node)[1])
        self.assertEqual(picker.weight(dict(rule_index=0), node, {}), ea.PRIO_WEIGHTS["rule_keep"])

    def prio_front_rng(self):
        """모든 동전이 앞면이며 첫 후보를 고르는 가짜 난수열을 만든다."""
        return SimpleNamespace(random=lambda: 0, choice=lambda values: values[0])

    # @brief 중복으로 버린 추첨과 받아들인 새 규칙을 구별한다.
    # @note 우리 시험 (514): 계획 완료 기준 ③
    def test_prio_touched_after_acceptance(self):
        """중복이면 건드림을 남기지 않고 새 syscall·CPU만 기록한다."""
        picker = self.prio_picker()
        node = self.prio_node([self.access()])
        node.update(cpuid=1, time=1, self_copy=["fixture.exe"])
        node["rules"] = [dict(syscall="NtOpenFile", target="old", nth=0, op="fail", status="0xc0000034")]
        picker.rng = picker.image_rng = picker.clock_rng = self.prio_front_rng()
        rules, _ = picker.draw(node)
        picker.policies.add(ea.policy_key(rules))
        self.assertIsNone(picker.child(None, node))
        self.assertEqual(picker.touched, set())
        picker.policies.remove(ea.policy_key(rules))
        before = picker.weight(node["accesses"][0], node, {})
        self.assertIsNotNone(picker.child(None, node))
        self.assertEqual(picker.touched, {("NtOpenFile", self.access()["target"]), ("cpuid", "")})
        self.assertEqual(before, picker.weight(node["accesses"][0], node, {}) * ea.PRIO_WEIGHTS["untouched"])

    # @brief prio 실행의 이름과 설정 변경 거부를 확인한다.
    # @note 우리 시험 (514): 계획 완료 기준 ⑤
    def test_prio_cli_settings(self):
        """가짜 실행도 r 이름을 쓰며 무게가 달라진 이어 돌리기를 거부한다."""
        self.assertEqual(self.call("--pick", "prio"), 0)
        folder = os.path.join(self.runs, "round90")
        self.assertTrue(os.path.isfile(os.path.join(folder, "async-r.json")))
        self.assertEqual(ea.read_json(os.path.join(folder, "runner.json"))["async"], "prio")
        for suffix in ("", "-samples"):
            self.assertTrue(os.path.isfile(os.path.join(self.out, "round90", f"async-r{suffix}.csv")))
        self.assertTrue(any(row["policy"] == "r001" for row in self.started))
        config = ea.settings(self.args("--pick", "prio"), "fixture")
        self.assertEqual(config["prio"], ea.PRIO_WEIGHTS)
        self.assertEqual(json.loads(json.dumps(config))["prio"], ea.PRIO_WEIGHTS)
        self.assertEqual(set(ea.settings(self.args(), "fixture")), set(config) - {"prio"})
        with mock.patch.dict(ea.PRIO_WEIGHTS, untouched=ea.PRIO_WEIGHTS["untouched"] + 1):
            self.assertEqual(self.call("--pick", "prio"), ea.rr.EXIT_START)

    def prio_release_run(self, wall, release, suffix):
        """완료 자료를 놓는 길과 유지하는 길의 표 및 상태를 모은다."""
        states, output = [], io.StringIO()
        original_resume, original_release = ea.resume, ea.AsyncSample.release
        def resume(ctx, args):
            """복원된 샘플을 시험에서 관찰할 수 있게 보관한다."""
            result = original_resume(ctx, args)
            states.extend(result[0])
            return result
        def drop(state):
            """요약이 그대로인지를 놓기 전과 뒤에 비교한다."""
            before = state.summary()
            original_release(state)
            self.assertEqual(before, state.summary())
        out, runs = os.path.join(self.root, "out" + suffix), os.path.join(self.root, "runs" + suffix)
        with (self.wall_clock() if wall else self.patches()), \
                mock.patch.object(ea, "resume", side_effect=resume), \
                mock.patch.object(ea.AsyncSample, "release", new=drop if release else lambda state: None), \
                mock.patch.object(ea.rr, "utc_now", return_value="fixed"), \
                mock.patch.object(ea, "read_rss_mb", return_value=123), contextlib.redirect_stdout(output):
            argv = self.wall_argv() if wall else self.argv()
            self.assertEqual(ea.main(argv + ["--runs-root", runs, "--out-root", out]), 0)
        tables = []
        for name in ("async-p.csv", "async-p-samples.csv"):
            with open(os.path.join(out, "round90", name), "rb") as file:
                tables.append(file.read())
        return states, tables, output.getvalue()

    # @brief 완료 자료 놓기가 표를 바꾸지 않고 RSS를 표시한다.
    # @note 우리 시험 (514): 계획 완료 기준 ⑥
    def test_prio_release_and_rss(self):
        """벽시계 셋과 CPU 둘에서 메모리를 놓아도 결과 표는 같다."""
        for wall in (True, False):
            if not wall:
                self.wall_pilot(2)
            states, released, output = self.prio_release_run(wall, True, str(wall) + "drop")
            _, retained, _ = self.prio_release_run(wall, False, str(wall) + "keep")
            self.assertEqual(released, retained)
            self.assertEqual(len(states), 3 if wall else 2)
            for state in states:
                self.assertTrue(state.released)
                self.assertEqual((state.queue, state.opened, state.records), ([], [], []))
                self.assertIsNone(state.picker)
                state.release()
            if wall:
                self.assertIn("rss_mb=123", output)
        path = os.path.join(self.root, "status")
        self.write(path, "Name: fixture\nVmRSS:\t12345 kB\n")
        self.assertEqual(ea.read_rss_mb(path), 12345 // 1024)
        for text in ("Name: fixture\n", "VmRSS: bad kB\n", "VmRSS:\n"):
            self.write(path, text)
            self.assertEqual(ea.read_rss_mb(path), "?")
        self.assertEqual(ea.read_rss_mb(path + "missing"), "?")

    def prio_dry_count(self, node, cls, count, untouched=None):
        """실행 없이 자식을 뽑아 작은 무리 선택과 고유 대상 수를 센다."""
        picker = cls(self.rows[0], self.args("--pick", "prio"), {})
        if untouched is not None:
            picker.weights = dict(ea.PRIO_WEIGHTS, untouched=untouched)
        small, targets = 0, set()
        small_targets = {a["target"] for a in node["accesses"][:20]}
        for _ in range(count):
            picked = picker.child(None, node)
            self.assertIsNotNone(picked)
            for rule in picked[0]:
                small += rule["target"] in small_targets
                targets.add((rule["syscall"], rule["target"]))
        return small, len(picker.touched) if isinstance(picker, ea.PrioPicker) else len(targets)

    # @brief 작은 질문 무리와 첫 선택 덤의 마른 추첨 성질을 확인한다.
    # @note 우리 시험 (514): 계획 완료 기준 ⑦
    def test_prio_dry_properties(self):
        """고정 씨앗에서 작은 무리 선택과 고유 접근 수가 기대 방향을 따른다."""
        accesses = [dict(self.access(i), caller="exe", api_fn=f"small{i // 5}" if i < 20 else "large")
                    for i in range(200)]
        node = self.prio_node(accesses)
        self.assertGreater(self.prio_dry_count(node, ea.PrioPicker, 40)[0],
                           self.prio_dry_count(node, ea.PaperPicker, 40)[0])
        self.assertGreaterEqual(self.prio_dry_count(node, ea.PrioPicker, 200)[1],
                                self.prio_dry_count(node, ea.PrioPicker, 200, untouched=1)[1])


if __name__ == "__main__":
    unittest.main()
