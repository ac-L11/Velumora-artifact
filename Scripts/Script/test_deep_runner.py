#!/usr/bin/env python3
"""깊이 실행기를 임시 파일과 가짜 실행기로 확인한다."""
import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deep_runner as dr


class DeepRunnerTest(unittest.TestCase):
    """계획 완료 기준 a부터 h까지 확인한다."""

    # @brief set 지정으로 중복 샘플을 가르고 폴더만의 샘플도 찾는다.
    # @note 우리 시험 (431): set 지정으로 중복 샘플을 가르고 폴더만의 샘플도 찾는다.
    def test_pfuzzer_sample_selection(self):
        """set 지정으로 중복 샘플을 가르고 폴더만의 샘플도 찾는다."""

        path = os.path.join(self.args.samples_root, "pfuzzer", self.sha + ".exe")
        self.write(path, "fake")
        with self.assertRaisesRegex(ValueError, "sample prefix matches 2 files"):
            dr.select_sample(self.args)
        self.args.set = "pfuzzer"
        found = dr.select_sample(self.args)
        self.assertEqual((found["set"], found["exe"]), ("pfuzzer", path))
        sha = dr.round_runner.file_sha256(self.sample)
        os.unlink(self.sample)
        self.args.set = None
        found = dr.select_sample(self.args)
        self.assertEqual((found["set"], found["exe"], found["sha"]), ("pfuzzer", path, sha))


    def setUp(self):
        """모든 입력과 출력을 임시 폴더에 둔다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.emulator = os.path.join(self.root, "emulator")
        self.write(self.emulator, "fake")
        self.sha = dr.round_runner.file_sha256(self.emulator)
        self.sample = os.path.join(self.root, "samples", dr.round_runner.SET_DIRS["normal"],
                                   "samples", self.sha + ".exe")
        self.write(self.sample, "fake")
        self.args = dr.parser().parse_args(["--sample", self.sha[:12], "--round", "90", "--emulator", self.emulator,
                                           "--samples-root", os.path.join(self.root, "samples"),
                                           "--runs-root", os.path.join(self.root, "runs"),
                                           "--out-root", os.path.join(self.root, "out"), "--cap", "2", "--jobs", "1"])
        self.started = []

    def write(self, path, text):
        """임시 글 파일을 쓴다."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)

    def phase(self, pid="1"):
        """은퇴 사건을 만든다."""
        return dict(ev="phase", fn=dr.ed.RETIRE_FN, pid=pid)

    def event(self, target=r"\??\C:\Users\u\a.txt", **fields):
        """성공한 파일 열기 사건을 만든다."""
        return dict(ev="syscall", name="NtOpenFile", pid="1", obj_name=target, status="0x00000000", **fields)

    def access(self, target=r"\??\C:\Users\u\a.txt"):
        """적격 접근 하나를 만든다."""
        scan = dr.DeepScan([])
        scan.feed(self.phase())
        scan.feed(self.event(target))
        return scan.accesses[0]

    def meta(self, folder, ident):
        """분류기가 읽는 최소 meta를 만든다."""
        data = dict(sha256=self.sha, set="normal", policy=dict(id=ident), start_utc="2026-01-01T00:00:00Z",
                    wall_s=1.0, timed_out=False, signal=None, exit_code=0)
        self.write(os.path.join(folder, "meta.json"), json.dumps(data))

    def start(self, ctx, set_name, exe, sha, folder, policy):
        """진짜 실행 대신 로그를 쓴다."""
        self.started.append(policy["id"])
        events = [self.phase(), self.event()] if policy["id"] == dr.ed.BASE_ID else []
        self.write(os.path.join(folder, "events.jsonl"), "".join(json.dumps(e) + "\n" for e in events))
        return types.SimpleNamespace(folder=folder, policy=policy, start_utc="2026-01-01T00:00:00Z")

    def reap(self, jobs, timeout, progress):
        """가짜 실행을 meta를 남기며 끝낸다."""
        for job in jobs:
            self.meta(job.folder, job.policy["id"])
            progress.counts["ran"] += 1
        return []

    def patches(self):
        """호스트 실행과 한도 설정을 모두 가짜로 바꾼다."""
        stack = contextlib.ExitStack()
        for name, value in (("check_tools", None), ("check_emulator", (self.root, self.root)),
                            ("find_libs", []), ("set_round_slice", None), ("stop_round_slice", None),
                            ("disk_low", False), ("repo_state", (None, False))):
            stack.enter_context(mock.patch.object(dr.round_runner, name, return_value=value))
        stack.enter_context(mock.patch.object(dr.round_runner, "start_job", side_effect=self.start))
        stack.enter_context(mock.patch.object(dr.round_runner, "reap", side_effect=self.reap))
        stack.enter_context(mock.patch.object(dr.os, "nice"))
        stack.enter_context(mock.patch.object(dr, "slice_cpu_stat", return_value=dict(usage_usec=0, user_usec=0, system_usec=0)))
        stack.enter_context(mock.patch.object(dr.time, "sleep"))
        stack.enter_context(mock.patch.object(dr, "mem_available_kb", return_value=100 << 20))
        stack.enter_context(mock.patch.object(dr.concurrent.futures, "ProcessPoolExecutor", self.pool))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        return stack

    def pool(self, **kwargs):
        """평가는 즉시 실행하되 실제 Future로 완료 수거를 확인한다."""
        pool = mock.Mock()
        pool.submit.side_effect = self.submit
        return pool

    def submit(self, function, task):
        """동기 평가 결과도 Future를 통해 전달한다."""
        future = dr.concurrent.futures.Future()
        try:
            future.set_result(function(task))
        except Exception as error:
            future.set_exception(error)
        return future

    def run_args(self):
        """가짜 환경에서 시작 검사와 실행을 한다."""
        with self.patches():
            return dr.main(self.argv())

    def argv(self):
        """현재 설정을 명령줄로 옮긴다."""
        return [part for key, value in vars(self.args).items() if value is not None
                for part in ((["--" + key.replace("_", "-")] if value else []) if isinstance(value, bool)
                             else ("--" + key.replace("_", "-"), str(value)))]

    # @brief 은퇴 경계를 지키고 32 비트 (WoW64) pid 도 은퇴 뒤면 같게 본다.
    # @note 우리 시험 (BU01): 계획 완료 기준 a · BX04Wa 뒤집음
    def test_eligibility(self):
        """은퇴 뒤 pid는 WoW64 표지와 상관없이 값마다 자식을 만든다."""
        scan = dr.DeepScan([])
        scan.feed(self.event())
        self.assertEqual(scan.accesses, [])
        scan.feed(self.phase())
        scan.feed(self.event())
        self.assertEqual(len(list(dr.child_rules(scan.accesses[0]))), len(dr.ef.FAIL_STATUSES["NtOpenFile"]))
        wow = dr.DeepScan([])
        wow.feed(self.phase())
        wow.feed(dict(ev="image_map", name="WoW64.DLL", pid="1"))
        wow.feed(self.event())
        self.assertEqual(len(list(dr.child_rules(wow.accesses[0]))), len(dr.ef.FAIL_STATUSES["NtOpenFile"]))

    # @brief 접은 질문은 첫 부모에서만 자식을 낸다.
    # @note 우리 시험 (BU01): 계획 완료 기준 b
    def test_first_parent(self):
        """무작위 숫자 이름과 성공 여부를 열쇠에 반영한다."""
        tree = dr.Tree(8)
        first, second = self.access("RGI1234.tmp"), self.access("RGI5678.tmp")
        self.assertEqual(dr.question_key(first), dr.question_key(second))
        tail = types.SimpleNamespace(scan=types.SimpleNamespace(accesses=[first]), sent=0)
        tree.consume(tree.base, tail)
        parent = next(node for ident, node in tree.nodes.items() if ident != dr.ed.BASE_ID)
        tail = types.SimpleNamespace(scan=types.SimpleNamespace(accesses=[second]), sent=0)
        tree.consume(parent, tail)
        self.assertEqual(parent["row"]["children"], 0)
        self.assertEqual(tree.base["row"]["new_questions"], 1)
        self.assertNotEqual(dr.question_key(first), dr.question_key(dict(first, ok=False)))

    # @brief 규칙 순서는 정책 id를 바꾸지 않는다.
    # @note 우리 시험 (BU01): 계획 완료 기준 c
    def test_policy_dedup(self):
        """같은 규칙 묶음은 대기열에 한 번만 들어간다."""
        rules = list(dr.child_rules(self.access()))[:2]
        tree = dr.Tree(8)
        self.assertEqual(dr.policy_id(rules), dr.policy_id(rules[::-1]))
        self.assertTrue(tree.offer(tree.base, rules, 1))
        self.assertFalse(tree.offer(tree.base, rules[::-1], 1))
        self.assertEqual(dr.ed.policy_text(dr.policy_id(rules), dr.sorted_rules(rules)),
                         dr.ed.policy_text(dr.policy_id(rules), dr.sorted_rules(rules[::-1])))
        reordered = [dict(reversed(list(rule.items()))) for rule in rules]
        self.assertEqual(dr.ed.policy_text(dr.policy_id(rules), dr.sorted_rules(rules)),
                         dr.ed.policy_text(dr.policy_id(reordered), dr.sorted_rules(reordered)))

    # @brief 제외 대상과 최대 깊이를 지킨다.
    # @note 우리 시험 (BU01): 계획 완료 기준 d
    def test_exclusions(self):
        """.local 성공과 DLL 접근 및 깊이 초과를 제외한다."""
        access = dict(self.access(), target="thing.Local\\", choices=[("succeed", (), "world", ("x",))])
        self.assertEqual(list(dr.child_rules(access)), [])
        scan = dr.DeepScan([])
        scan.feed(self.phase())
        scan.feed(self.event("a.dll"))
        self.assertEqual(scan.accesses, [])
        tree = dr.Tree(1)
        self.assertFalse(tree.offer(tree.base, list(dr.child_rules(self.access()))[:2], 1))

    # @brief 깊이 다음 무게 다음 삽입 순서다.
    # @note 우리 시험 (BU01): 계획 완료 기준 e
    def test_queue_order(self):
        """네 가지 후보의 꺼내는 순서를 검사한다."""
        tree = dr.Tree(8)
        tree.queue.clear()
        rules = list(dr.child_rules(self.access()))
        tree.offer(tree.base, [rules[0]], 1)
        tree.offer(tree.base, [rules[1]], 5)
        tree.offer(tree.base, [rules[2]], 5)
        tree.offer(tree.base, rules[:2], 0)
        popped = [dr.heapq.heappop(tree.queue)[-1]["rules"] for _ in range(4)]
        self.assertEqual(popped, [rules[:2], [rules[1]], [rules[2]], [rules[0]]])

    # @brief 꼬리 읽기는 한도와 반 줄을 지킨다.
    # @note 우리 시험 (BU01): 계획 완료 기준 f
    def test_tail_fragments(self):
        """작은 읽기 한도와 줄 끝 없는 마지막 사건을 처리한다."""
        path = os.path.join(self.root, "events.jsonl")
        text = json.dumps(self.phase()) + "\n" + json.dumps(self.event())
        self.write(path, text[:10])
        tail = dr.Tail(self.root, [])
        self.addCleanup(tail.close)
        with mock.patch.object(dr, "TAIL_LIMIT", 7):
            self.assertEqual(tail.poll(), 7)
            self.assertEqual(tail.poll(), 3)
            self.assertEqual(tail.scan.accesses, [])
            self.write(path, text)
            tail.drain()
        self.assertEqual(len(tail.scan.accesses), 1)
        self.assertIsNone(tail.fd)

    def test_tail_repeat_fragments(self):
        """502: 두 poll에 걸친 repeat와 마지막 날 조각을 구분한다."""
        path = os.path.join(self.root, "events.jsonl")
        first = b'{"seq":0,"ev":"phase","pid":"0x1","tid":"0x2"}'
        repeat = b'{"seq":1,"ev":"repeat","pid":"0x1","tid":"0x2","period":1,"lines":2}'
        self.write(path, (first + b"\n" + repeat[:30]).decode())
        tail = dr.Tail(self.root, [])
        self.addCleanup(tail.close)
        seen = []
        tail.feed_line = seen.append
        tail.poll()
        self.assertEqual(seen, [first])
        self.write(path, (first + b"\n" + repeat + b"\n" + repeat).decode())
        tail.poll()
        self.assertEqual(seen, [first, first.replace(b'"seq":0', b'"seq":1'),
                                first.replace(b'"seq":0', b'"seq":2')])
        tail.drain()
        self.assertEqual(seen[-1], repeat)

    # @brief 가용 메모리와 cap을 검사한다.
    # @note 우리 시험 (BU01): 계획 완료 기준 g
    def test_memory_gate_and_cap(self):
        """메모리 파일의 변화를 읽고 실행 cap에서 멈춘다."""
        path = os.path.join(self.root, "meminfo")
        ctx = dict(jobs=2, cap=1, min_avail_gb=1)
        tree = dr.Tree(8)
        for kb, expected in ((1, False), (2 << 20, True)):
            self.write(path, f"MemAvailable: {kb} kB\n")
            available = dr.mem_available_kb(path)
            with mock.patch.object(dr, "mem_available_kb", return_value=available):
                self.assertEqual(dr.gate(ctx, [], tree), expected)
        self.assertEqual(self.run_args(), 0)
        self.assertEqual(len(self.started), self.args.cap + 1)

    # @brief 시작 오류는 쓰기 전에 종료한다.
    # @note 우리 시험 (BU01): 계획 완료 기준 h
    def test_start_guards(self):
        """샘플 0·2개, 기존 장부, 판 불일치를 거부한다."""
        with self.patches():
            original = self.args.sample
            self.args.sample = "0" * 12
            self.assertEqual(dr.main(self.argv()), 2)
            self.args.sample = original
            duplicate = self.sample[:-4] + "a.exe"
            self.write(duplicate, "fake")
            self.assertEqual(dr.main(self.argv()), 2)
            os.unlink(duplicate)
            ctx = dr.preflight(self.args)
            self.write(ctx["ledger"], "{}")
            self.assertEqual(dr.main(self.argv()), 2)
            os.unlink(ctx["ledger"])
            runner = dict(mode="explore", emulator_sha256="different")
            self.write(os.path.join(ctx["round_dir"], "runner.json"), json.dumps(runner))
            self.assertEqual(dr.main(self.argv()), 2)
            self.assertEqual(self.started, [])

    # @brief 압축된 기존 기준은 다시 띄우지 않는다.
    # @note 우리 시험 (BU01): 계획 완료 기준 h
    def test_existing_packed_base(self):
        """기준 압축 로그의 질문에서 자식만 띄운다."""
        with self.patches():
            ctx = dr.preflight(self.args)
            self.meta(ctx["base_dir"], dr.ed.BASE_ID)
            data = (json.dumps(self.phase()) + "\n" + json.dumps(self.event())).encode()
            path = os.path.join(ctx["base_dir"], "events.jsonl.zst")
            with open(path, "wb") as file:
                subprocess.run(dr.round_runner.PACK_CMD, input=data, stdout=file, check=True)
            self.assertEqual(dr.main(self.argv()), 0)
        self.assertNotIn(dr.ed.BASE_ID, self.started)
        self.assertEqual(len(self.started), self.args.cap)

    # @brief 기준이 끝나기 전에 자식을 띄운다.
    # @note 우리 시험 (BU01): 계획 완료 기준 a · g
    def test_live_child(self):
        """기준 회수를 늦춰도 읽은 질문에서 바로 자식을 띄운다."""
        self.args.jobs = 2
        snapshots = []

        def delayed(jobs, timeout, progress):
            """첫 기준 회수만 늦추고 다음 회수에서 동시 실행을 기록한다."""
            if jobs:
                snapshots.append([job.policy["id"] for job in jobs])
            if len(snapshots) == 1:
                return jobs
            return self.reap(jobs, timeout, progress)

        with self.patches(), mock.patch.object(dr.round_runner, "reap", side_effect=delayed):
            self.assertEqual(dr.main(self.argv()), 0)
        self.assertEqual(snapshots[0], [dr.ed.BASE_ID])
        self.assertEqual(len(snapshots[1]), 2)
        self.assertIn(dr.ed.BASE_ID, snapshots[1])

    # @brief 디스크 부족은 실행을 시작하지 않는다.
    # @note 우리 시험 (BU01): 계획 완료 기준 g
    def test_disk_stop(self):
        """디스크 중단의 종료 값과 slice 정리를 확인한다."""
        with self.patches(), mock.patch.object(dr.round_runner, "disk_low", return_value=True), \
                mock.patch.object(dr.round_runner, "stop_round_slice") as stop:
            self.assertEqual(dr.main(self.argv()), dr.round_runner.EXIT_DISK)
            stop.assert_called_once_with("90")
        self.assertEqual(self.started, [])

    # @brief 끊기는 실행기를 통해 정리한다.
    # @note 우리 시험 (BU01): 계획 완료 기준 g
    def test_interrupt(self):
        """인터럽트 때 도는 작업을 죽이고 slice를 멈춘다."""
        with self.patches(), mock.patch.object(dr.time, "sleep", side_effect=KeyboardInterrupt), \
                mock.patch.object(dr.round_runner, "kill_all") as kill, \
                mock.patch.object(dr.round_runner, "stop_round_slice") as stop:
            self.assertEqual(dr.main(self.argv()), dr.round_runner.EXIT_INTERRUPT)
            self.assertEqual(len(kill.call_args.args[0]), 1)
            stop.assert_called_once_with("90")


    def novelty_fixture(self):
        """기준과 새 항목·블록 자식 둘을 비교 가능한 로그로 만든다."""
        tree = dr.Tree(8)
        tree.queue.clear()
        ctx = dict(csv=os.path.join(self.root, "table.csv"), set="normal", sha=self.sha,
                   round_dir=self.root, base_meta=None)
        drop = dict(ev="syscall", pid="0x1", name="NtCreateFile", status="0xc0000001", by="team",
                    obj_name="\\??\\C:\\A", args=["0x0", "0x40000000", "0x0", "0x0", "0x0",
                                                   "0x0", "0x0", "0x2", "0x0"])
        paths = {}
        for ident, extra, blocks in ((dr.ed.BASE_ID, [], "a\n"),
                                     ("qitem", [drop], "a\n"), ("qblock", [], "a\nb\n")):
            node = tree.base if ident == dr.ed.BASE_ID else tree.node(ident, dr.ed.BASE_ID, [])
            dr.register_node(ctx, tree, node)
            paths[ident] = node["folder"]
            self.meta(node["folder"], ident)
            events = [dict(ev="run_start"), dict(ev="note", by="explore"), *extra, dict(ev="run_end")]
            self.write(os.path.join(node["folder"], "events.jsonl"),
                       "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events))
            self.write(os.path.join(node["folder"], "blocks.txt"), blocks)
            dr.finish_node(ctx, tree, node)
        ctx["base_dir"] = paths[dr.ed.BASE_ID]
        return ctx, tree, paths

    # @note 우리 시험 (BU02): 계획 완료 기준 a
    def test_novelty_csv(self):
        """표 세 칸이 기존 전체 평가의 비교 결과와 같다."""
        ctx, tree, paths = self.novelty_fixture()
        evaluations = dr.Evaluations(ctx, self.pool())
        for node in tree.nodes.values():
            evaluations.finish(node)
        evaluations.collect(tree)
        expected, _ = dr.explore_eval.read_sample_runs(paths, "normal", self.sha, dr.ed.BASE_ID)
        with open(ctx["csv"], newline="") as file:
            rows = {row["policy"]: row for row in csv.DictReader(file)}
        for row in expected:
            if row["policy"] != dr.ed.BASE_ID:
                for column, key in (("shaky", "shaky_cmp"), ("new_items", "new_cmp"),
                                    ("new_blocks", "blocks_new")):
                    self.assertEqual(rows[row["policy"]][column], str(row[key]))
        self.assertEqual(rows["qitem"]["new_items"], "1")
        self.assertEqual(rows["qblock"]["new_items"], "0")
        self.assertEqual(rows["qblock"]["new_blocks"], "1")
        self.assertEqual(rows[dr.ed.BASE_ID]["shaky"], "")
        self.assertEqual(evaluations.evaluated, 2)

    # @note 우리 시험 (BU02): 계획 완료 기준 b
    def test_parent_novelty_order(self):
        """평가 전 깊이 3, 평가 뒤 새로움 부모의 깊이 2가 먼저다."""
        tree = dr.Tree(8)
        tree.queue.clear()
        rules = list(dr.child_rules(self.access()))
        rich = tree.node("rich", dr.ed.BASE_ID, rules[:1])
        poor = tree.node("poor", dr.ed.BASE_ID, rules[:2])
        tree.offer(rich, rules[1:3], 1)
        tree.offer(poor, rules[:3], 9)
        self.assertEqual(tree.queue[0][-1]["row"]["depth"], 3)
        tree.evaluate(rich, dict(shaky=0, new_items=1, new_blocks=2))
        self.assertEqual(rich["score"], 102)
        self.assertEqual(dr.heapq.heappop(tree.queue)[-1]["row"]["depth"], 2)
        tree.evaluate(poor, dict(shaky=1, new_items=999, new_blocks=999))
        self.assertEqual(poor["score"], 0)

    # @note 우리 시험 (BU02): 계획 완료 기준 c
    def test_evaluation_gate_and_base_wait(self):
        """평가가 칸을 차지하고 기준 finish 뒤 대기 자식을 끝난 차례로 보낸다."""
        ctx, tree, _ = self.novelty_fixture()
        ctx.update(jobs=1, cap=10, min_avail_gb=0)
        pool = self.pool()
        evaluations = dr.Evaluations(ctx, pool)
        with mock.patch.object(dr, "mem_available_kb", return_value=100 << 20):
            self.assertFalse(dr.gate(ctx, [], tree, evaluating=1))
        children = [tree.nodes["qblock"], tree.nodes["qitem"]]
        for node in children:
            evaluations.finish(node)
        pool.submit.assert_not_called()
        dr.finish_node(ctx, tree, tree.base)
        evaluations.finish(tree.base)
        self.assertEqual([call.args[1][-1] for call in pool.submit.call_args_list], ["qblock", "qitem"])
        self.assertEqual(evaluations.waiting, [])
        evaluations.collect(tree)
        self.assertEqual(evaluations.evaluated, 2)

    def spin(self, folder=None):
        """fd가 시험 뒤 남지 않는 감시기를 만든다."""
        spin = dr.Spin(folder or self.root, 0)
        self.addCleanup(spin.close)
        return spin

    def repeated(self, number):
        """제거 대상 필드만 다른 같은 사건을 만든다."""
        return (f'{{"seq":{number},"call":{number},"chain":{number},'
                f'"rip":"0x{number:x}","ev":"api_ret","value":0}}\n').encode()

    # @note 우리 시험 (BU02): 계획 완료 기준 d
    def test_spin_repeat_cut_once(self):
        """순번과 주소만 다른 반복은 Q 뒤 한 번만 끊는다."""
        self.assertEqual(self.args.spin_quiet, 120.0)
        spin = self.spin()
        tail = dr.Tail(self.root, [])
        tail.spin = spin
        self.addCleanup(tail.close)
        path = os.path.join(self.root, "events.jsonl")
        self.write(path, self.repeated(1).decode())
        tail.poll(0)
        with open(path, "ab") as file:
            file.write(self.repeated(2))
        tail.poll(120)
        node = dict(tail=tail, job=object())
        with mock.patch.object(dr.round_runner, "cut_emulator") as cut:
            dr.cut_spinning(dict(spin_quiet=120), [node], 120)
            dr.cut_spinning(dict(spin_quiet=120), [node], 121)
        cut.assert_called_once_with(node["job"], "spin-repeat")

    # @note 우리 시험 (BU02): 계획 완료 기준 d
    def test_spin_repeat_guards(self):
        """새 사건·새 블록·뒤처진 꼬리·오래된 마지막 줄은 끊지 않는다."""
        for guard in ("new", "blocks", "behind", "old"):
            spin = self.spin(os.path.join(self.root, guard))
            spin.feed(self.repeated(1), 10, 0)
            spin.feed(self.repeated(2), dr.TAIL_LIMIT if guard == "behind" else 10,
                      110 if guard == "old" else 120)
            if guard == "new":
                spin.feed(b'{"ev":"new"}\n', 10, 120)
            if guard == "blocks":
                self.write(os.path.join(spin.folder, "blocks.txt"), "new\n")
            self.assertIsNone(spin.check(120, 120), guard)
        tail = types.SimpleNamespace(spin=None)
        with mock.patch.object(dr.round_runner, "cut_emulator") as cut:
            dr.cut_spinning(dict(spin_quiet=120), [dict(tail=tail)], 120)
            tail.spin = self.spin()
            dr.cut_spinning(dict(spin_quiet=0), [dict(tail=tail)], 120)
        cut.assert_not_called()

    def progress_lines(self, count, blocks=1, change_seq=False):
        """실제 diag와 같은 진행 줄을 만든다."""
        return "".join(f"INFO RunUserThread progress tid=1 rip=0 rsp=0 seq={i if change_seq else 7} "
                       f"insn=9 blocks={blocks} kusd_exe=0\n" for i in range(count))

    # @note 우리 시험 (BU02): 계획 완료 기준 e
    def test_spin_cpu_thresholds(self):
        """Q별 진행 수 경계와 여러 블록·바뀐 seq를 검사한다."""
        for quiet in (60, self.args.spin_quiet):
            threshold = int(quiet / dr.SPIN_PROGRESS_SECONDS - 1)
            for count, blocks, changed, expected in ((threshold, 1, False, "spin-cpu"),
                                                     (threshold - 1, 1, False, None),
                                                     (threshold, 55, False, None),
                                                     (threshold, 1, True, None)):
                folder = os.path.join(self.root, str(quiet), str((count, blocks, changed)))
                spin = self.spin(folder)
                text = self.progress_lines(count, blocks, changed)
                self.write(os.path.join(folder, "diag.log"), text[:-1])
                self.assertIsNone(spin.check(quiet - 1, quiet))
                with open(os.path.join(folder, "diag.log"), "a") as file:
                    file.write("\n")
                self.assertEqual(spin.check(quiet, quiet), expected)

    # @note 우리 시험 (BU02): 계획 완료 기준 e
    def test_spin_overflow_and_cpu_cut(self):
        """집합 넘침은 새것으로 취급하고 CPU 고리는 한 번 끊는다."""
        spin = self.spin()
        spin.progress.append((7, 1))
        with mock.patch.object(dr, "SPIN_SEEN_LIMIT", 1):
            spin.feed(b'a\nb\n', 4, 120)
        self.assertEqual(spin.seen, set())
        self.assertEqual(spin.last_new, 120)
        self.assertEqual(spin.progress, [])
        self.assertIsNone(spin.check(120, 120))
        spin = self.spin(os.path.join(self.root, "cpu"))
        self.write(os.path.join(spin.folder, "diag.log"), self.progress_lines(11))
        node = dict(tail=types.SimpleNamespace(spin=spin), job=object())
        with mock.patch.object(dr.round_runner, "cut_emulator") as cut:
            dr.cut_spinning(dict(spin_quiet=60), [node], 60)
            dr.cut_spinning(dict(spin_quiet=60), [node], 61)
        cut.assert_called_once_with(node["job"], "spin-cpu")

    # @note 우리 시험 (BU02): 계획 완료 기준 c
    def test_evaluation_exception_and_start_error(self):
        """평가 실패는 빈칸으로 거두고 음수 Q는 쓰기 전에 거부한다."""
        ctx, tree, _ = self.novelty_fixture()
        evaluations = dr.Evaluations(ctx, self.pool())
        future = dr.concurrent.futures.Future()
        future.set_exception(ValueError("bad evaluation"))
        evaluations.pending.append((tree.nodes["qitem"], future))
        with mock.patch.object(dr.round_runner, "warn") as warn:
            evaluations.collect(tree)
        warn.assert_called_once()
        self.assertEqual(tree.nodes["qitem"]["row"]["shaky"], "")
        self.args.spin_quiet = -1
        with self.patches(), mock.patch.object(dr, "select_sample") as select:
            self.assertEqual(dr.main(self.argv()), 2)
        select.assert_not_called()


class BranchRunnerTest(unittest.TestCase):
    """우리 시험 (BU04, D230): 프로세스·소켓은 가짜로 두고 가지 규칙을 검사한다."""

    setUp = DeepRunnerTest.setUp
    write = DeepRunnerTest.write
    phase = DeepRunnerTest.phase
    event = DeepRunnerTest.event
    access = DeepRunnerTest.access
    meta = DeepRunnerTest.meta
    start = DeepRunnerTest.start
    reap = DeepRunnerTest.reap
    patches = DeepRunnerTest.patches
    pool = DeepRunnerTest.pool
    submit = DeepRunnerTest.submit
    argv = DeepRunnerTest.argv

    def director(self):
        """기존 fixture에 가짜 소켓과 상자를 붙인다."""
        with self.patches():
            ctx = dr.preflight(self.args)
        ctx.update(jobs=8, cap=12, min_avail_gb=0, min_free_gb=0)
        tree = dr.Tree(8)
        tree.queue.clear()
        self.write(ctx["csv"], "")
        selector = mock.Mock()
        selector.get_map.return_value = {}
        with mock.patch.object(dr.selectors, "DefaultSelector", return_value=selector), \
                mock.patch.object(dr.socket, "socket"):
            director = dr.BranchDirector(ctx, tree, dr.round_runner.Progress(13), dr.Evaluations(ctx, self.pool()))
        self.addCleanup(director.close)
        box = types.SimpleNamespace(set_name="normal", exe=self.sample, sha=self.sha, box_exe="/sample/a.exe",
                                    proc=mock.Mock(), start_mono=10, start_utc="2026-01-01T00:00:00Z",
                                    wall_s=None, timed_out=False)
        director.prepare(tree.base)
        director.attach(tree.base, box)
        director.boxes.append(box)
        return director, tree.base

    def ask(self, director, parent, target=r"\??\C:\Users\u\a.txt"):
        """물음 N과 앞 사건을 원문 로그로 만든다."""
        events = [self.phase(), self.event(target, seq=7)]
        self.write(parent["tail"].path, "".join(json.dumps(e) + "\n" for e in events))
        with mock.patch.object(dr, "mem_available_kb", return_value=100 << 20), \
                mock.patch.object(dr.round_runner, "disk_low", return_value=False):
            return director.question(parent, dict(seq=7, name="NtOpenFile", target=target))

    def test_branch_question_paths_and_policy(self):
        """가지 답 네 경로·정책·표·약속이 한 노드를 가리킨다."""
        director, root = self.director()
        reply = self.ask(director, root)
        self.assertGreater(len(reply["branches"]), 0)
        self.assertEqual(len(reply["branches"]), director.ctx["branched"])
        for paths, child in zip(reply["branches"], root["children"]):
            self.assertEqual(set(paths), {"policy", "events", "diag", "blocks"})
            self.assertTrue(all(os.path.isabs(p) for p in paths.values()))
            with open(paths["policy"], encoding="utf-8") as file:
                self.assertEqual(json.load(file), dict(id=child["id"], rules=dr.sorted_rules(child["rules"])))
            self.assertEqual(child["state"], "promised")
            self.assertIn(child["row"], director.tree.rows)
            self.assertEqual(child["branch"], dict(parent="empty", seq=7))
        self.assertEqual(director.tree.queue, [])

    def test_branch_gate_queues(self):
        """문이 닫히면 가지 대신 새 실행 대기만 남긴다."""
        director, root = self.director()
        director.ctx["jobs"] = 1
        self.assertEqual(self.ask(director, root), dict(branches=[]))
        self.assertGreater(len(director.tree.queue), 0)
        self.assertEqual(len(director.tree.rows), 1)

    def test_branch_missing_and_seen_empty(self):
        """N 접근이 없거나 이미 본 열쇠면 빈 답이다."""
        director, root = self.director()
        self.assertEqual(director.question(root, dict(seq=99)), dict(branches=[]))
        self.ask(director, root)
        self.assertEqual(director.question(root, dict(seq=7)), dict(branches=[]))
        self.assertEqual(root["row"]["new_questions"], 1)

    def test_branch_disk_stops_and_queues(self):
        """디스크 부족은 후보를 보존하고 그 뒤 가지를 막는다."""
        director, root = self.director()
        access = dict(self.access(), seq=7)
        with mock.patch.object(dr, "mem_available_kb", return_value=100 << 20), \
                mock.patch.object(dr.round_runner, "disk_low", return_value=True):
            self.assertEqual(director.offer(root, access, 7), [])
        self.assertEqual(director.stop, "disk")
        self.assertGreater(len(director.tree.queue), 0)
        self.assertEqual(root["children"], [])

    def test_branch_prior_access_queues(self):
        """N 앞 접근은 가지로 만들지 않고 기존 나무 대기에 놓는다."""
        director, root = self.director()
        events = [self.phase(), self.event(r"\??\C:\one.txt", seq=6),
                  self.event(r"\??\C:\two.txt", seq=7)]
        self.write(root["tail"].path, "".join(json.dumps(e) + "\n" for e in events))
        with mock.patch.object(dr, "mem_available_kb", return_value=100 << 20), \
                mock.patch.object(dr.round_runner, "disk_low", return_value=False):
            director.question(root, dict(seq=7))
        self.assertGreater(len(director.tree.queue), 0)
        self.assertTrue(all(item[-1]["rules"][-1]["target"].endswith("one.txt")
                            for item in director.tree.queue))

    def test_branch_packing_waits_for_hello_or_lost(self):
        """인사 전에는 부모를 안 싸고 인사·lost 뒤에는 싼다."""
        for state in ("live", "lost"):
            director, root = self.director()
            self.ask(director, root)
            director.ended(root)
            with mock.patch.object(dr.round_runner, "start_pack") as pack:
                director.start_pack(root)
                pack.assert_not_called()
                for child in root["children"]:
                    child["state"] = state
                director.start_pack(root)
                self.assertEqual(pack.call_count, 3)

    def test_branch_meta_run_end_and_signal(self):
        """meta의 키 차례와 실제 run_end 종료 코드·신호를 확인한다."""
        director, root = self.director()
        self.ask(director, root)
        child = root["children"][0]
        self.write(child["tail"].path, '{"ev":"run_end","exit":23}\n')
        director.ended(child)
        with mock.patch.object(dr.round_runner, "start_pack"):
            director.start_pack(child)
        child["job"].pack_s = 0.1
        meta = director.meta(child)
        self.assertEqual(list(meta), ["sha256", "set", "exe", "box_exe", "start_utc", "wall_s",
                                     "exit_code", "signal", "timed_out", "max_rss_kb", "diag_bytes",
                                     "events_bytes", "events_zst_bytes", "diag_zst_bytes", "pack_s",
                                     "policy", "branch"])
        self.assertEqual(meta["exit_code"], 23)
        self.assertIsNone(meta["signal"])
        child.update(killed=True, rss=456)
        child["job"].cut = "mem"
        meta = director.meta(child)
        self.assertEqual((meta["signal"], meta["cut"], meta["max_rss_kb"]), (9, "mem", 456))
        self.assertEqual(meta["branch"], dict(parent="empty", seq=7))

    def test_branch_mem_cut_only_pid_once(self):
        """기준도 VmRSS 한도를 넘으면 그 pidfd만 한 번 끊는다."""
        director, root = self.director()
        root.update(state="live", pid=123, pidfd=45)
        with mock.patch.object(dr, "branch_rss", return_value=5 << 20), \
                mock.patch.object(dr.signal, "pidfd_send_signal") as kill:
            director.watch(120)
            director.watch(121)
        kill.assert_called_once_with(45, dr.signal.SIGKILL)
        self.assertEqual(root["cut"], "mem")
        self.assertEqual(root["rss"], 5 << 20)
        root["box"].proc.kill.assert_not_called()

    def test_branch_spin_cut_only_pid(self):
        """맴돎은 이웃 실행이나 상자에 신호를 보내지 않는다."""
        director, root = self.director()
        self.ask(director, root)
        child = root["children"][0]
        child.update(state="live", pid=124, pidfd=46)
        child["tail"].spin = mock.Mock()
        child["tail"].spin.check.return_value = "spin-cpu"
        with mock.patch.object(dr, "branch_rss", return_value=1), \
                mock.patch.object(dr.signal, "pidfd_send_signal") as kill:
            director.watch(120)
            director.watch(121)
        kill.assert_called_once_with(46, dr.signal.SIGKILL)
        self.assertFalse(root["killed"])
        child["box"].proc.kill.assert_not_called()

    def test_branch_lost_no_meta_and_base_ready(self):
        """인사 없는 실행은 lost이며 기준이면 평가 대기를 푼다."""
        director, root = self.director()
        with mock.patch.object(dr.round_runner, "poll_emulator") as poll, \
                mock.patch.object(dr.round_runner, "box_tree_done", return_value=True), \
                mock.patch.object(director, "service"), mock.patch.object(dr.round_runner, "warn") as warn:
            root["box"].wall_s = 1
            director.poll_boxes()
        poll.assert_not_called()
        self.assertEqual(root["row"]["result"], "lost")
        self.assertFalse(os.path.exists(os.path.join(root["folder"], "meta.json")))
        self.assertTrue(director.evaluations.ready)
        self.assertEqual(director.ctx["lost"], 1)
        warn.assert_called_once()

    def test_branch_hello_peer_pid_and_duplicate(self):
        """상자 pid를 버리고 호스트 pid로 pidfd를 열며 중복을 거부한다."""
        director, root = self.director()
        connection, state = mock.Mock(), dict(node=None)
        connection.getsockopt.return_value = dr.struct.pack("3i", 321, 1000, 1000)
        with mock.patch.object(dr.os, "pidfd_open", return_value=77) as pidfd:
            director.hello(connection, state, dict(hello="empty", pid=2))
        pidfd.assert_called_once_with(321)
        self.assertEqual(root["pid"], 321)
        with self.assertRaises(ValueError):
            director.hello(connection, state, dict(hello="empty", pid=2))

    def test_branch_missing_pid_immediately_ended(self):
        """인사 직후 사라진 pid도 종료 처리한다."""
        director, root = self.director()
        connection = mock.Mock()
        connection.getsockopt.return_value = dr.struct.pack("3i", 321, 1000, 1000)
        with mock.patch.object(dr.os, "pidfd_open", side_effect=ProcessLookupError):
            director.hello(connection, dict(node=None), dict(hello="empty", pid=2))
        self.assertEqual(root["state"], "ended")

    def test_branch_eof_does_not_end_run(self):
        """소켓 EOF만으로 살아 있는 실행을 끝내지 않는다."""
        director, root = self.director()
        root["state"] = "live"
        connection = mock.Mock()
        connection.recv.return_value = b""
        director.read_connection(connection, dict(node=root, buffer=b"", out=b""))
        self.assertEqual(root["state"], "live")

    def test_branch_timeout_marks_all_box_runs(self):
        """상자 시간 끝은 그 상자의 살아 있는 실행·약속에 같이 붙는다."""
        director, root = self.director()
        self.ask(director, root)
        root["box"].timed_out = True
        with mock.patch.object(dr.round_runner, "poll_emulator"), \
                mock.patch.object(dr.round_runner, "box_tree_done", return_value=False):
            director.poll_boxes()
        self.assertTrue(all(n["timed_out"] and n["killed"] for n in director.active()))

    def test_branch_existing_base_start_error(self):
        """기존 기준 meta가 있는 --branch는 쓰기 전에 종료 2다."""
        with self.patches():
            ctx = dr.preflight(self.args)
            self.meta(ctx["base_dir"], "empty")
            self.args.branch = True
            self.assertEqual(dr.main(self.argv()), 2)
        self.assertFalse(os.path.exists(ctx["ledger"]))

    def test_branch_reply_partial_write_and_disconnect(self):
        """답을 부분 쓰기해도 모두 보내며 끊긴 답의 약속은 보존한다."""
        director, root = self.director()
        self.ask(director, root)
        connection = mock.Mock()
        connection.fileno.return_value = 80
        connection.send.return_value = 2
        state = dict(node=root, buffer=b"", out=b"answer\n")
        director.service_connection(connection, state, dr.selectors.EVENT_WRITE)
        self.assertEqual(state["out"], b"swer\n")
        connection.send.return_value = 5
        director.service_connection(connection, state, dr.selectors.EVENT_WRITE)
        self.assertEqual(state["out"], b"")
        state["out"] = b"answer\n"
        connection.send.side_effect = BrokenPipeError
        with mock.patch.object(dr.round_runner, "warn"):
            director.service_connection(connection, state, dr.selectors.EVENT_WRITE)
        self.assertTrue(all(n["state"] == "promised" for n in root["children"]))
        connection.close.assert_called_once()

    def test_branch_bad_first_message_warns(self):
        """인사 전 물음은 경고하고 이음을 닫는다."""
        director, root = self.director()
        connection = mock.Mock()
        connection.fileno.return_value = 81
        connection.recv.return_value = b'{"seq":7}\n'
        state = dict(node=None, buffer=b"", out=b"")
        with mock.patch.object(dr.round_runner, "warn") as warn:
            director.service_connection(connection, state, dr.selectors.EVENT_READ)
        warn.assert_called_once()
        connection.close.assert_called_once()
        self.assertEqual(root["state"], "promised")

    def test_branch_finished_root_meta_without_branch(self):
        """뿌리도 압축 뒤 meta와 표를 쓰고 평가 기준을 연다."""
        director, root = self.director()
        self.write(root["tail"].path, '{"ev":"run_end","exit":0}\n')
        director.ended(root)
        with mock.patch.object(dr.round_runner, "start_pack"), \
                mock.patch.object(dr.round_runner, "poll_packers", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            director.packs()
        with open(os.path.join(root["folder"], "meta.json")) as file:
            meta = json.load(file)
        self.assertNotIn("branch", meta)
        self.assertEqual((meta["exit_code"], root["state"], root["row"]["result"]), (0, "done", "exit=0"))
        self.assertTrue(director.evaluations.ready)

    def test_branch_loop_interrupt_cleans_boxes_and_sockets(self):
        """인터럽트는 상자들을 죽인 뒤 소켓 폴더를 지운다."""
        director, root = self.director()
        with mock.patch.object(dr, "BranchDirector", return_value=director), \
                mock.patch.object(director, "service", side_effect=KeyboardInterrupt), \
                mock.patch.object(dr.round_runner, "kill_all") as kill, \
                mock.patch.object(director, "close", wraps=director.close) as close:
            self.assertEqual(dr.run_branch_loop(director.ctx, director.tree, director.progress,
                                               director.evaluations), "interrupt")
        self.assertEqual(kill.call_args_list[0].args[0], [root["box"]])
        close.assert_called_once()
        self.assertFalse(os.path.exists(director.socket_dir))

    def test_branch_long_socket_path_start_error(self):
        """108바이트 이상 소켓 경로는 종료 2로 정리한다."""
        long_dir = os.path.join(self.root, "x" * 108)
        os.makedirs(long_dir)
        self.args.branch = True
        with self.patches(), mock.patch.object(dr.tempfile, "mkdtemp", return_value=long_dir):
            self.assertEqual(dr.main(self.argv()), 2)
        self.assertFalse(os.path.exists(long_dir))


    def test_BU05_wait_answers_before_deadline(self):
        """BU05: 물음 읽기와 답 쓰기를 틱 마감 전에 끝낸다."""
        director, root = self.director()
        connection = mock.Mock()
        connection.fileno.return_value = 80
        connection.recv.return_value = b'{"seq":7}\n'
        connection.send.side_effect = len
        state = dict(node=root, buffer=b"", out=b"")
        key = types.SimpleNamespace(fileobj=connection, data=("conn", state))
        deadline = 10 + dr.round_runner.POLL_SECONDS
        director.selector.select.side_effect = [[(key, dr.selectors.EVENT_READ)],
                                                [(key, dr.selectors.EVENT_WRITE)]]
        with mock.patch.object(director, "question", return_value=dict(branches=[])), \
                mock.patch.object(dr.time, "monotonic", side_effect=[10, 10, deadline]):
            director.wait(deadline)
        connection.send.assert_called_once()
        self.assertEqual(state["out"], b"")
        for call in director.selector.select.call_args_list:
            self.assertGreater(call.args[0], 0)
            self.assertLessEqual(call.args[0], dr.round_runner.POLL_SECONDS + 1e-12)
        with mock.patch.object(dr.time, "monotonic", return_value=deadline):
            director.wait(deadline)
        self.assertEqual(director.selector.select.call_count, 2)

    def test_BU05_loop_waits_without_sleep(self):
        """BU05: 틱 작업 뒤 마감 시각으로 기다리고 고정 sleep은 안 쓴다."""
        director = mock.Mock()
        director.done.side_effect = [False, True]
        director.stop = None
        evaluations = mock.Mock()
        with mock.patch.object(dr, "BranchDirector", return_value=director), \
                mock.patch.object(dr.time, "monotonic", return_value=10), \
                mock.patch.object(dr.time, "sleep", side_effect=AssertionError):
            self.assertIsNone(dr.run_branch_loop({}, object(), object(), evaluations))
        director.wait.assert_called_once_with(10 + dr.round_runner.POLL_SECONDS)
        director.close.assert_called_once()

    def test_BU05_slice_cpu_stat(self):
        """BU05: 가짜 cgroup 파일의 세 정수만 읽고 실패는 비운다."""
        path = os.path.join(self.root, "a", "pe_round90.slice", "cpu.stat")
        with mock.patch.object(dr.round_runner, "run_quiet", return_value=(0, "/a/pe_round90.slice\n")) as run:
            self.assertIsNone(dr.slice_cpu_stat(90, self.root))
            for text in ("usage_usec 1\n", "usage_usec bad\nuser_usec 2\nsystem_usec 3\n"):
                self.write(path, text)
                self.assertIsNone(dr.slice_cpu_stat(90, self.root))
            for values in ((100, 60, 40), (900, 500, 400)):
                expected = dict(zip(("usage_usec", "user_usec", "system_usec"), values))
                self.write(path, "".join(f"{key} {value}\n" for key, value in expected.items()))
                self.assertEqual(dr.slice_cpu_stat(90, self.root), expected)
            run.assert_called_with(["systemctl", "--user", "show", "-p", "ControlGroup", "--value",
                                    dr.round_runner.slice_name(90)])
        for result in ((0, "\n"), (1, "/a")):
            with mock.patch.object(dr.round_runner, "run_quiet", return_value=result):
                self.assertIsNone(dr.slice_cpu_stat(90, self.root))

    def BU05_ledger(self, branch, cpu0, cpu1):
        """BU05: 실행 고리를 가짜로 두고 실제 공통 종료 장부를 읽는다."""
        self.args.branch = branch
        self.args.runs_root = os.path.join(self.args.runs_root, "next")
        with self.patches(), mock.patch.object(dr, "slice_cpu_stat", side_effect=[cpu0, cpu1]), \
                mock.patch.object(dr, "run_tree", return_value=None), \
                mock.patch.object(dr.round_runner, "end_round", return_value=7), \
                mock.patch.object(dr.round_runner, "warn") as warn:
            ctx = dr.preflight(self.args)
            self.assertEqual(dr.execute(self.args, ctx), 7)
        with open(ctx["ledger"], encoding="utf-8") as file:
            return json.load(file), warn

    def test_BU05_cpu_delta_both_modes(self):
        """BU05: 두 모드 장부는 끝 CPU에서 시작 CPU를 뺀다."""
        cpu0 = dict(usage_usec=123456, user_usec=100000, system_usec=23456)
        cpu1 = dict(usage_usec=987654, user_usec=700000, system_usec=287654)
        for branch in (False, True):
            ledger, warn = self.BU05_ledger(branch, cpu0, cpu1)
            for name, key in (("cpu", "usage_usec"), ("user", "user_usec"), ("sys", "system_usec")):
                self.assertEqual(ledger[f"box_{name}_s"], round((cpu1[key] - cpu0[key]) / 1e6, 6))
            for key in ("wall_s", "runner_cpu_s"):
                self.assertIsInstance(ledger[key], (int, float))
                self.assertGreaterEqual(ledger[key], 0)
            self.assertEqual(list(ledger)[-8:] if branch else list(ledger)[-5:],
                             ["wall_s", "box_cpu_s", "box_user_s", "box_sys_s", "runner_cpu_s"]
                             + (["asks", "branched", "lost"] if branch else []))
            warn.assert_not_called()

    def test_BU05_missing_cpu_start_and_end(self):
        """BU05: 시작 없음은 0, 끝 읽기 실패는 null과 경고 한 번이다."""
        cpu1 = dict(usage_usec=987654, user_usec=700000, system_usec=287654)
        ledger, warn = self.BU05_ledger(False, None, cpu1)
        for name, key in (("cpu", "usage_usec"), ("user", "user_usec"), ("sys", "system_usec")):
            self.assertEqual(ledger[f"box_{name}_s"], round(cpu1[key] / 1e6, 6))
        warn.assert_not_called()
        ledger, warn = self.BU05_ledger(True, cpu1, None)
        self.assertTrue(all(ledger[f"box_{name}_s"] is None for name in ("cpu", "user", "sys")))
        warn.assert_called_once_with(f"WARN: slice cpu.stat unreadable: {dr.round_runner.slice_name(90)}")

    def test_BU05_main_cpu_file_delta(self):
        """BU05: fork 끔 main 장부에 가짜 cpu.stat 파일의 전후 차이를 쓴다."""
        path = os.path.join(self.root, "cgroup", "cpu.stat")
        cpu0 = dict(usage_usec=123456, user_usec=100000, system_usec=23456)
        cpu1 = dict(usage_usec=987654, user_usec=700000, system_usec=287654)
        read_stat = dr.slice_cpu_stat

        def write_stat(values):
            """BU05: 현재 누적 CPU 값을 가짜 파일에 쓴다."""
            self.write(path, "".join(f"{key} {value}\n" for key, value in values.items()))

        def run_tree(*args):
            """BU05: 가짜 실행 동안 CPU 누적값만 늘린다."""
            write_stat(cpu1)

        write_stat(cpu0)
        with self.patches(), mock.patch.object(dr.round_runner, "run_quiet", return_value=(0, "/cgroup\n")), \
                mock.patch.object(dr, "slice_cpu_stat", side_effect=lambda rid: read_stat(rid, self.root)), \
                mock.patch.object(dr, "run_tree", side_effect=run_tree):
            ctx = dr.preflight(self.args)
            self.assertEqual(dr.main(self.argv()), 0)
        with open(ctx["ledger"], encoding="utf-8") as file:
            ledger = json.load(file)
        for name, key in (("cpu", "usage_usec"), ("user", "user_usec"), ("sys", "system_usec")):
            self.assertEqual(ledger[f"box_{name}_s"], round((cpu1[key] - cpu0[key]) / 1e6, 6))
        self.assertGreaterEqual(ledger["wall_s"], 0)
        self.assertGreaterEqual(ledger["runner_cpu_s"], 0)

    def test_BU05_mkdtemp_start_error(self):
        """BU05: 소켓 폴더 생성 실패만 종료 2로 정리한다."""
        self.args.branch = True
        with self.patches(), mock.patch.object(dr.tempfile, "mkdtemp", side_effect=OSError("mkdir")), \
                mock.patch.object(dr.selectors, "DefaultSelector") as selector, \
                mock.patch.object(dr.round_runner, "stop_round_slice") as stop:
            selector.return_value.get_map.return_value = {}
            self.assertEqual(dr.main(self.argv()), 2)
        selector.return_value.close.assert_called_once()
        stop.assert_called_once_with(self.args.round)

    def test_BU05_runtime_error_propagates_and_cleans(self):
        """BU05: 가짜 소켓 시작 뒤 watch 오류는 올라가고 폴더는 지워진다."""
        self.args.branch = True
        folders = []
        original = dr.tempfile.mkdtemp

        def make_folder(**kwargs):
            """BU05: 실제 소켓 폴더 위치를 기록한다."""
            folder = original(**kwargs)
            folders.append(folder)
            return folder

        selector = mock.Mock()
        selector.get_map.return_value = {}
        selector.select.return_value = []
        with self.patches(), mock.patch.object(dr.socket, "socket"), \
                mock.patch.object(dr.selectors, "DefaultSelector", return_value=selector), \
                mock.patch.object(dr.tempfile, "mkdtemp", side_effect=make_folder), \
                mock.patch.object(dr.BranchDirector, "watch", side_effect=OSError("watch")), \
                mock.patch.object(dr.round_runner, "kill_all"):
            with self.assertRaisesRegex(OSError, "watch"):
                dr.main(self.argv())
        self.assertEqual(len(folders), 1)
        self.assertFalse(os.path.exists(folders[0]))


if __name__ == "__main__":
    unittest.main()
