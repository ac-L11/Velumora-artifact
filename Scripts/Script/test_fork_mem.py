#!/usr/bin/env python3
"""사용: python3 -B -m unittest test_fork_mem — 가짜 실행만 확인한다.

계획 = _workspace/00_planner/513_fork-mem.md
"""
import collections
import contextlib
import csv
import io
import json
import math
import os
import signal
import socket
import struct
import sys
import tempfile
import types
import unittest
import zlib
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fork_mem as fm

EXPECTED_TICKS = ("t_s", "phase", "asks", "held", "parent_rss_kb", "parent_pss_kb", "parent_pss_anon_kb", "parent_private_clean_kb", "parent_private_dirty_kb", "parent_swap_kb", "parent_anon_huge_kb", "parent_minflt", "parent_utime_s", "parent_stime_s", "held_rss_kb", "held_pss_kb", "held_pss_anon_kb", "held_private_clean_kb", "held_private_dirty_kb", "held_swap_kb", "held_anon_huge_kb", "slice_current_kb", "slice_anon_kb", "slice_file_kb", "mem_available_kb", "director_rss_kb", "tick_s")
EXPECTED_SLEEPERS = ("seq", "name", "target", "t_s", "pid", "candidates", "held", "skip", "answer_ms", "end_reason", "end_t_s", "rss_kb", "pss_kb", "private_dirty_kb", "exclusive_kb", "f")
EXPECTED_VMAS = ("t_s", "seq", "pid", "row", "class", "rank", "size_kb", "private_dirty_kb", "perms", "name")
EXPECTED_SUMMARY = ("sha256", "set", "hold", "from_seq", "keep", "emulator_sha256", "parent_end", "parent_wall_s", "parent_utime_s", "parent_stime_s", "box_cpu_s", "parent_minflt", "parent_last_seq", "asks", "held_total", "held_max", "ambiguous", "skips", "evicted_mem", "evicted_keep", "gone", "oom_kill", "slice_anon_max_kb", "slice_anon_after_kb", "private_dirty_kb_p50", "private_dirty_kb_p90", "private_dirty_kb_max", "private_dirty_kb_sum", "private_dirty_kb_mean", "exclusive_kb", "base_kb", "base_from", "fit_46gib", "pages", "zero_pct", "dup_pct", "zlib_ratio", "content_errors", "content_cut", "vma_top_classes", "answer_ms_p50", "answer_ms_max", "director_rss_max_kb", "tick_s_max", "box_end", "left_procs", "socket_dir_left", "end")


class ForkMemTest(unittest.TestCase):
    """일곱 완료 기준을 가짜 proc와 수명 핸들로 확인한다."""

    def setUp(self):
        """임시 나무와 가짜 시계 및 신호 창구를 준비한다."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name
        self.proc = os.path.join(self.root, "proc")
        self.cgroup = os.path.join(self.root, "groups")
        self.group = "/ours.slice"
        self.folder = os.path.join(self.cgroup, self.group.lstrip("/"))
        self.clock, self.fd_pid, self.signals, self.dead = 0, {}, [], set()
        self.stop_allowed, self.reduce_anon = True, False
        self.args = fm.parse_args(["--sample", "a" * 12, "--hold", "all", "--round", "fm513",
                                  "--emulator", "fake", "--out", os.path.join(self.root, "out")])
        self.args.hold_bytes = fm.rr.parse_size(self.args.hold_mem)
        self.ctx = dict(group=self.group, sha="a" * 64, set="pfuzzer", emulator_sha256="b" * 64)
        self.write(os.path.join(self.folder, "cgroup.procs"), "")
        self.memory(0)
        self.write(os.path.join(self.folder, "memory.events"), "oom_kill 0\n")
        self.write(os.path.join(self.proc, "meminfo"), "MemAvailable: 1000 kB\n")
        self.write(os.path.join(self.proc, str(os.getpid()), "status"), "VmRSS: 20 kB\n")
        for target, effect in (("now", self.now), ("pidfd_open", self.open_fd),
                               ("pidfd_done", lambda fd: fd in self.dead), ("send_signal", self.send)):
            patch = mock.patch.object(fm, target, side_effect=effect)
            patch.start()
            self.addCleanup(patch.stop)
        self.patch("time.sleep", return_value=None)
        self.patch("dr.slice_cpu_stat", return_value=None)

    def patch(self, name, **kwargs):
        """가짜 창구를 붙이고 시험 뒤 자동으로 돌린다."""
        patch = mock.patch("fork_mem." + name, **kwargs)
        result = patch.start()
        self.addCleanup(patch.stop)
        return result

    def now(self):
        """기다림 없이 단조 시각을 조금씩 늘린다."""
        self.clock += 0.01
        return self.clock

    def write(self, path, text):
        """임시 나무에 UTF-8 파일을 쓴다."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)

    def memory(self, anon):
        """가짜 slice의 익명 바이트와 현재량을 맞춘다."""
        self.write(os.path.join(self.folder, "memory.stat"), f"anon {anon}\nfile 1024\n")
        self.write(os.path.join(self.folder, "memory.current"), str(anon + 1024))

    def child(self, pid, start, state="S", group=None):
        """괄호와 공백이 든 이름으로 proc stat과 소속을 만든다."""
        fields = [state] + ["0"] * 19
        fields[7], fields[11], fields[12], fields[19] = "11", "12", "13", str(start)
        base = os.path.join(self.proc, str(pid))
        self.write(os.path.join(base, "stat"), f"{pid} (name ) spaced) " + " ".join(fields))
        self.write(os.path.join(base, "cgroup"), "0::" + (group or self.group) + "\n")
        self.write(os.path.join(base, "comm"), "pe_emulator\n")
        self.write(os.path.join(base, "smaps_rollup"), "\n".join(
            f"{name}: {index + 1} kB" for index, name in enumerate(fm.ROLLUP)))
        return pid, start

    def children(self, parent, pids):
        """부모의 자식 목록을 만든다."""
        self.write(os.path.join(self.proc, str(parent), "task", str(parent), "children"),
                   " ".join(map(str, pids)))

    def open_fd(self, pid):
        """진짜 pidfd 대신 임시 일반 파일의 fd를 쓴다."""
        fd = os.open(os.path.join(self.proc, str(pid), "stat"), os.O_RDONLY)
        self.fd_pid[fd] = pid
        self.dead.discard(fd)
        self.addCleanup(self.close_fd, fd)
        return fd

    def close_fd(self, fd):
        """이미 닫힌 시험 fd도 안전하게 치운다."""
        try:
            os.close(fd)
        except OSError:
            pass

    def send(self, fd, sig):
        """신호를 기록하고 가짜 상태와 메모리만 바꾼다."""
        self.signals.append((self.fd_pid[fd], sig))
        pid = self.fd_pid[fd]
        if sig == signal.SIGSTOP and self.stop_allowed:
            stat = fm.proc_stat(pid, self.proc)
            self.child(pid, stat["starttime"], "T")
        if sig == signal.SIGKILL:
            self.dead.add(fd)
            if self.reduce_anon:
                anon = fm.group_fields(self.folder, "memory.stat")["anon"]
                self.memory(max(0, anon - self.args.hold_bytes // 2))

    def director(self):
        """가짜 부모와 연결된 지휘자를 만든다."""
        self.child(100, 1)
        result = fm.Director(self.args, self.ctx, self.proc, self.cgroup)
        result.parent, result.parent_fd = 100, self.open_fd(100)
        self.addCleanup(result.selector.close)
        return result

    def ask(self, director, pid, seq):
        """새 자식 하나의 물음을 소켓 쌍으로 보내고 답을 확인한다."""
        self.child(pid, seq)
        self.children(100, [pid])
        left, right = socket.socketpair()
        with left, right:
            director.conn = left
            director.answer(dict(seq=seq, name="NtOpenFile", target="fake"))
            self.assertEqual(right.recv(128), b'{"branches":[]}\n')
        director.conn = None
        return director.rows[-1]

    # @brief 아는 자식과 다른 slice를 빼고 최신 후보를 고른다.
    # @note 우리 시험 (513): 계획 완료 기준 ①
    def test_new_child(self):
        """알려진 자식·동률·빈 후보의 처리와 ambiguous를 확인한다."""
        d = self.director()
        for pid, start in ((201, 2), (202, 4), (203, 4)):
            self.child(pid, start)
        self.child(204, 9, group="/other.slice")
        self.child(205, 9, state="Z")
        self.children(100, [201, 202, 203, 204, 205])
        d.known.add((201, 2))
        selected, count = fm.new_child(100, d.known, self.group, self.proc)
        self.assertEqual(selected, (203, 4))
        self.assertEqual(count, len([202, 203]))
        d.decide(dict(seq=1, held=0, end_reason=""))
        self.assertEqual(d.ambiguous, 0)
        self.children(100, [204, 205])
        row = dict(seq=2, held=0, end_reason="")
        d.decide(row)
        self.assertEqual((row["skip"], d.ambiguous), ("none_found", 1))
        self.assertFalse(any(pid == 204 for pid, _ in self.signals))
        self.children(100, [201, 202, 203])
        d.known.clear()
        d.decide(dict(seq=3, held=0, end_reason=""))
        self.assertEqual(d.ambiguous, 2)

    # @brief 변형과 cap 및 keep과 멈춤 실패를 확인한다.
    # @note 우리 시험 (513): 계획 완료 기준 ②
    def test_hold_variants(self):
        """문턱 앞뒤와 보유 상한을 비교하고 오래된 복제를 끝낸다."""
        d = self.director()
        self.args.from_seq = 5
        cases = [("none", 5, 0, "variant"), ("all", 5, 0, ""),
                 ("late", 4, 0, "from_seq"), ("late", 5, 0, ""),
                 ("all", 5, self.args.max_held, "cap")]
        for variant, seq, held, expected in cases:
            with self.subTest(variant=variant, seq=seq, held=held):
                self.args.hold = variant
                self.assertEqual(fm.hold_skip(self.args, seq, held, 0), expected)
        self.args.hold, self.args.keep = "keep", 1
        first = self.ask(d, 201, 1)
        self.ask(d, 202, 2)
        self.assertEqual(first["end_reason"], "keep")
        self.assertEqual(self.signals.count((201, signal.SIGKILL)), 1)
        self.stop_allowed = False
        failed = self.ask(d, 203, 3)
        self.assertEqual(failed["skip"], "stop_fail")
        self.assertEqual(self.signals.count((203, signal.SIGKILL)), 1)
        self.patch("new_child", side_effect=ValueError("decision"))
        self.assertEqual(self.ask(d, 204, 4)["skip"], "error")

    # @brief 메모리 문에서 새 복제를 거절하고 이른 것부터 내보낸다.
    # @note 우리 시험 (513): 계획 완료 기준 ③
    def test_memory_gate(self):
        """익명 메모리가 문턱 아래면 추가 퇴거를 멈춘다."""
        d = self.director()
        first, second = self.ask(d, 201, 1), self.ask(d, 202, 2)
        self.memory(self.args.hold_bytes)
        rejected = self.ask(d, 203, 3)
        self.assertEqual(rejected["skip"], "mem")
        self.reduce_anon = True
        d.evict_memory()
        self.assertEqual(first["end_reason"], "mem")
        self.assertEqual(second["end_reason"], "")
        self.assertEqual([p for p, s in self.signals if s == signal.SIGKILL], [first["pid"]])
        d.tick("run")
        self.assertEqual(d.ticks[-1]["held"], len(d.live()))

    def map_text(self, entries):
        """주소와 권한 및 이름으로 짧은 smaps 입력을 만든다."""
        return "".join(f"{lo:x}-{hi:x} {perms} 0000 00:00 0 {name}\n"
                       f"Private_Dirty: {dirty} kB\nPrivate_Clean: {clean} kB\n"
                       for lo, hi, perms, name, dirty, clean in entries)

    def make_maps(self, pid, entries):
        """가짜 smaps 내용을 쓴다."""
        self.write(os.path.join(self.proc, str(pid), "smaps"), self.map_text(entries))

    def page_files(self, pid, pages, bits=None):
        """작은 주소의 pagemap과 mem을 실제 쪽 내용으로 만든다."""
        size = os.sysconf("SC_PAGE_SIZE")
        folder = os.path.join(self.proc, str(pid))
        values = bits or [(1 << 63) | (1 << 56)] * len(pages)
        with open(os.path.join(folder, "pagemap"), "wb") as file:
            file.write(b"".join(struct.pack("<Q", value) for value in values))
        with open(os.path.join(folder, "mem"), "wb") as file:
            for index, page in enumerate(pages):
                os.pwrite(file.fileno(), page, index * size)
        self.make_maps(pid, [(0, len(pages) * size, "rw-p", "", len(pages) * size // 1024, 0)])

    # @brief proc 칸과 VMA 갈래 및 pagemap 두 비트를 확인한다.
    # @note 우리 시험 (513): 계획 완료 기준 ④
    def test_readers(self):
        """이름의 괄호에도 stat 칸과 VMA 정렬을 정확히 읽는다."""
        self.child(201, 123)
        result = fm.proc_stat(201, self.proc)
        self.assertEqual((result["state"], result["starttime"], result["minflt"]), ("S", 123, 11))
        self.assertEqual(result["utime_s"], 12 / os.sysconf("SC_CLK_TCK"))
        self.assertEqual(result["stime_s"], 13 / os.sysconf("SC_CLK_TCK"))
        self.assertEqual(fm.rollup(201, self.proc), {value: i + 1 for i, value in enumerate(fm.ROLLUP.values())})
        entries = [(i * 4096, (i + 1) * 4096, perms, name, i + 1, 0) for i, (perms, name) in enumerate(
            [("rw-p", "[heap]"), ("rw-p", "[stack]"), ("rwxp", ""), ("rw-p", "[anon:foo]"),
             ("r--p", "/fake"), ("r--p", "[vvar]")] * 2)]
        self.make_maps(201, entries)
        rows = fm.vma_rows(dict(pid=201, seq=1), 0, self.proc)
        self.assertEqual({r["class"] for r in rows}, {"heap", "stack", "anon_rwx", "anon_rw", "file", "other"})
        self.assertEqual([r["private_dirty_kb"] for r in rows if r["row"] == "top"],
                         sorted([e[4] for e in entries], reverse=True)[:10])
        page = b"a" * os.sysconf("SC_PAGE_SIZE")
        self.page_files(201, [page] * 3, [1 << 63, 1 << 56, (1 << 63) | (1 << 56)])
        content = fm.Content(float("inf"), self.proc)
        row = dict(pid=201)
        content.measure(row)
        self.assertEqual(row["exclusive_kb"], len(page) / 1024)

    # @brief 쪽 영 내용과 복제 사이 중복 및 읽기 실패를 확인한다.
    # @note 우리 시험 (513): 계획 완료 기준 ⑤
    def test_content(self):
        """중복은 복제 전체에서 세며 기한과 VMA 오류를 기록한다."""
        size = os.sysconf("SC_PAGE_SIZE")
        zero, same = bytes(size), b"a" * size
        content = fm.Content(float("inf"), self.proc)
        for pid, pages in ((201, [zero, same]), (202, [same])):
            self.child(pid, pid)
            self.page_files(pid, pages)
            content.measure(dict(pid=pid))
        expected = [zero, same, same]
        result = fm.content_summary(content)
        self.assertEqual(content.pages, len(expected))
        self.assertEqual(content.compressed, sum(len(zlib.compress(p, 1)) for p in expected))
        self.assertEqual(result["zero_pct"], 100 / len(expected))
        self.assertEqual(result["dup_pct"], 100 / len(expected))
        self.assertEqual(result["zlib_ratio"], round(content.compressed / sum(map(len, expected)), 4))
        self.make_maps(202, [(size * 9, size * 10, "rw-p", "", 1, 0)])
        content.measure(dict(pid=202))
        self.assertTrue(content.errors)
        content.deadline = self.clock
        content.measure(dict(pid=201))
        self.assertTrue(content.cut)

    def prepare_cleanup(self, d):
        """생존·gone·퇴거 복제를 섞고 가짜 상자를 붙인다."""
        rows = [self.ask(d, 201 + i, i + 1) for i in range(3)]
        self.dead.add(d.handles[id(rows[1])])
        d.read_sleeper(rows[1])
        d.finish(rows[2], "mem")
        proc = mock.Mock()
        proc.poll.return_value = None
        d.job = types.SimpleNamespace(proc=proc, sample_dir=os.path.join(self.root, "box"))
        return rows

    def outside_hello(self, d):
        """다른 slice의 인사 이음은 닫고 신호가 없는지 본다."""
        self.child(900, 1, group="/elsewhere.slice")
        conn = mock.Mock()
        conn.getsockopt.return_value = struct.pack("3i", 900, 0, 0)
        d.listener = mock.Mock()
        d.listener.accept.return_value = conn, None
        before = list(self.signals)
        d.accept()
        conn.close.assert_called_once()
        self.assertEqual(self.signals, before)
        self.rejected_receive_hello()

    def ended_fd(self, pid):
        """열자마자 끝난 가짜 pidfd를 만든다."""
        fd = self.open_fd(pid)
        self.dead.add(fd)
        return fd

    def rejected_receive_hello(self):
        """slice 밖 peer와 이미 끝난 pidfd의 인사를 거절한다."""
        for group, opener in (("/elsewhere.slice", self.open_fd), (self.group, self.ended_fd)):
            with self.subTest(group=group):
                peer, _ = self.child(900, 1, group=group)
                d = fm.Director(self.args, self.ctx, self.proc, self.cgroup)
                self.addCleanup(d.selector.close)
                d.peer, d.hello, d.parent_fd = peer, False, None
                left, right = socket.socketpair()
                with left, right:
                    d.conn = left
                    d.selector.register(left, fm.selectors.EVENT_READ, "conn")
                    right.sendall(b'{"hello":"m001","pid":1}\n')
                    before = list(self.signals)
                    with mock.patch.object(fm, "pidfd_open", side_effect=opener), \
                            mock.patch.object(fm.os, "close", wraps=os.close) as closed:
                        d.receive()
                    closed.assert_called_once()
                    fd = closed.call_args.args[0]
                    self.assertEqual(self.fd_pid[fd], peer)
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                    self.assertIsNone(d.parent_fd)
                    self.assertIsNone(d.conn)
                    self.assertEqual(left.fileno(), -1)
                    self.assertEqual(self.signals, before)

    # @brief 정상과 틱 예외 모두 종료 신호를 한 번만 보낸다.
    # @note 우리 시험 (513): 계획 완료 기준 ⑥
    def test_cleanup(self):
        """gone·퇴거 중복 신호와 slice 밖 인사 및 폴더 잔류를 막는다."""
        d = self.director()
        rows = self.prepare_cleanup(d)
        self.outside_hello(d)
        d.socket_setup()
        path = d.socket_dir
        self.patch("rr.stop_round_slice")
        self.patch("Director.launch", return_value=None)
        self.patch("Director.resolve_group", return_value=None)
        self.patch("Director.find_parent", return_value=None)
        self.patch("Director.tick", side_effect=ValueError("tick failed"))
        self.assertEqual(d.execute(), 1)
        self.assertFalse(os.path.lexists(path))
        with open(os.path.join(self.args.out, "summary.json"), encoding="utf-8") as file:
            self.assertEqual(json.load(file)["end"], "error:ValueError")
        kills = [pid for pid, sig in self.signals if sig == signal.SIGKILL]
        self.assertEqual(kills.count(rows[0]["pid"]), 1)
        self.assertEqual(kills.count(rows[1]["pid"]), 0)
        self.assertEqual(kills.count(rows[2]["pid"]), 1)
        self.assertEqual(kills[-1], d.parent)
        self.check_normal_cleanup()

    def check_normal_cleanup(self):
        """정상 끝 측정 뒤 정리에서도 복제 종료를 반복하지 않는다."""
        d = self.director()
        row = self.ask(d, 210, 10)
        proc = mock.Mock()
        d.job = types.SimpleNamespace(proc=proc)
        d.finish(row, "parent_end")
        d.cleanup_processes()
        d.close()
        self.assertEqual(self.signals.count((row["pid"], signal.SIGKILL)), 1)

    def check_headers(self, d):
        """출력 파일 머리와 JSON 열쇠를 별도 명세 글자와 비교한다."""
        fm.write_outputs(d)
        for name, columns in (("ticks", EXPECTED_TICKS), ("sleepers", EXPECTED_SLEEPERS), ("vmas", EXPECTED_VMAS)):
            with open(os.path.join(self.args.out, name + ".csv"), encoding="utf-8") as file:
                self.assertEqual(tuple(next(csv.reader(file))), columns)
        with open(os.path.join(self.args.out, "summary.json"), encoding="utf-8") as file:
            self.assertEqual(set(json.load(file)), set(EXPECTED_SUMMARY))
        self.assertEqual(set(fm.SUMMARY_KEYS), set(EXPECTED_SUMMARY))

    # @brief 표 글자와 백분위 및 메모리 추정과 옵션 오류를 확인한다.
    # @note 우리 시험 (513): 계획 완료 기준 ⑦
    def test_tables(self):
        """별도 입력으로 분포·기준 메모리·46 GiB 셈을 검증한다."""
        d = self.director()
        values = [3, 7, 11, 19]
        d.rows = [dict(seq=i, held=1, skip="", answer_ms=i, end_reason="parent_end",
                       private_dirty_kb=value, exclusive_kb=value - 1) for i, value in enumerate(values)]
        d.after = sum(values) * 2
        result = fm.memory_summary(d)
        self.assertEqual(result["private_dirty_kb_p50"], sorted(values)[math.ceil(len(values) * .5) - 1])
        self.assertEqual(result["private_dirty_kb_p90"], sorted(values)[math.ceil(len(values) * .9) - 1])
        base = d.after - sum(v - 1 for v in values)
        self.assertEqual(result["base_kb"], base)
        self.assertEqual(result["fit_46gib"], math.floor((46 * 1024 ** 2 - base) / (sum(values) / len(values))))
        d.content.cut = True
        self.assertEqual(fm.memory_summary(d)["base_kb"], d.after - sum(values))
        self.assertIsNone(fm.percentile([], .5))
        self.check_headers(d)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            fm.parse_args(["--sample", "a" * 12, "--hold", "late", "--round", "fm513",
                           "--emulator", "fake", "--out", self.args.out])
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
