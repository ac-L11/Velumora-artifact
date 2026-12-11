#!/usr/bin/env python3
"""round_runner 순수 함수 시험 (bwrap·systemd 없이 돎).

python3 -m unittest discover -s Script -p 'test_round_runner.py' -v
"""

import argparse
import contextlib
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_runner  # noqa: E402

HEADER = "sha256,set,subsystem,dotnet,gui_dll_imports,r01_bottleneck,r01_note\n"
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
SHA_E = "e" * 64
# 긴 실행 글롭 (D80 — 진짜 글 그대로) 과 make_match_csv 에서 맞는 줄 (normal 먼저 · sha 차례)
MATCH_GLOBS = ("entry → time_limit → no_events", "* → log_limit → exe_calls")
MATCH_TARGETS = [("normal", f"/root/NormalSamples/samples/{SHA_A}.exe"),
                 ("normal", f"/root/NormalSamples/samples/{SHA_C}.exe"),
                 ("malware", f"/root/MalwareSamples/samples/{SHA_A}.exe"),
                 ("malware", f"/root/MalwareSamples/samples/{SHA_C}.exe")]


def write_temp(test, text, name):
    """임시 폴더에 글 파일 하나를 쓰고 경로를 준다."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    path = os.path.join(folder.name, name)
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)
    return path


def bind_pairs(args, flag):
    """상자 인자에서 flag (`--ro-bind`·`--bind`) 뒤 (src, dest) 짝을 모은다."""
    return [(args[i + 1], args[i + 2]) for i, arg in enumerate(args) if arg == flag]


class ListTargetsTest(unittest.TestCase):
    """고른 CSV의 경로 검증과 입력 차례를 확인한다."""

    # @brief 샘플 없이 임시 CSV만 준비한다.
    # @note 우리 시험 (486)
    def setUp(self):
        """샘플 파일을 열면 실패할 빈 루트를 쓴다."""
        import round_pick
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.listing = os.path.join(self.root, "selected.csv")
        self.columns = list(round_pick.NORMAL_COLUMNS)
        self.rows = [[SHA_B, "normal", "cui", "0", "", "x86", "b", "b/b.exe"],
                     [SHA_C, "malware", "gui", "0", "", "x64", "c", "c.exe"],
                     [SHA_A, "normal", "gui", "0", "", "x64", "a", "a.exe"]]

    # @brief 고른 CSV를 저장하고 targets 명령의 출력을 받는다.
    # @note 우리 시험 (486)
    def run_list(self, *extra):
        """stdout과 stderr는 별도로 검사한다."""
        import csv
        with open(self.listing, "w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(self.columns)
            writer.writerows(self.rows)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = round_runner.main(["targets", "--samples-root", self.root,
                                      "--list", self.listing, *extra])
        return code, out.getvalue(), err.getvalue()

    # @brief set·path만으로 파일 차례를 보존한다.
    # @note 우리 시험 (486)
    def test_targets_list(self):
        """샘플 파일이 없어도 목록 경로를 출력한다."""
        code, out, err = self.run_list()
        self.assertEqual((code, err), (0, ""))
        expected = [f"{row[1]},{os.path.join(self.root, round_runner.SET_DIRS[row[1]], row[-1])}\n"
                    for row in self.rows]
        self.assertEqual(out, "".join(expected))

    # @brief 금지 set·경로·열과 상충 인자를 거부한다.
    # @note 우리 시험 (486)
    def test_targets_list_rejected(self):
        """목록 전체를 검사하므로 실패할 때 stdout도 비어 있다."""
        original_columns, original_rows = self.columns[:], [row[:] for row in self.rows]
        modes = ("pfuzzer", "unknown", "absolute", "parent", "column", "set", "match", "round", "first")
        extras = {"set": ("--set", "pfuzzer"), "match": ("--match", "*"),
                  "round": ("--round", "01"), "first": ("--first-per-set", "1")}
        for mode in modes:
            with self.subTest(mode=mode):
                self.columns, self.rows = original_columns[:], [row[:] for row in original_rows]
                if mode in ("pfuzzer", "unknown"):
                    self.rows[0][1] = mode
                elif mode in ("absolute", "parent"):
                    self.rows[0][-1] = os.path.join(self.root, "abs.exe") if mode == "absolute" else "a/../b.exe"
                elif mode == "column":
                    self.columns[-1] = "other"
                code, out, err = self.run_list(*extras.get(mode, ()))
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("round_runner:"))

    # @brief 목록 없는 폴더 set은 categories를 읽지 않는다.
    # @note 우리 시험 (486)
    def test_sample_categories_folder_set(self):
        """SET_DIRS에 없는 set도 KeyError를 내지 않는다."""
        self.assertEqual(round_runner.sample_categories(self.root, "pfuzzer"), {})


class BranchBoxTest(unittest.TestCase):
    """우리 시험 (BU04, D230): 가지 상자와 기본 인자의 호환성을 확인한다."""

    def test_branch_binds_and_default(self):
        """기본 쓰기는 실행 폴더, 가지 쓰기는 sha 폴더이며 소켓은 읽기 전용이다."""
        args = ("/work/emu", [], ["/dump"], "/samples/a.exe", "/runs/sha/empty", False)
        plain, exe = round_runner.build_bwrap_args(*args)
        self.assertEqual(bind_pairs(plain, "--bind"), [("/runs/sha/empty", "/runs/sha/empty")])
        branch = dict(write="/runs/sha", policies="/runs/policies/sha", socket_dir="/host/socket")
        branched, branch_exe = round_runner.build_bwrap_args(*args, branch=branch)
        self.assertEqual(exe, branch_exe)
        self.assertEqual(bind_pairs(branched, "--bind"), [("/runs/sha", "/runs/sha")])
        self.assertIn(("/runs/policies/sha", "/runs/policies/sha"), bind_pairs(branched, "--ro-bind"))
        self.assertIn(("/host/socket", "/deep"), bind_pairs(branched, "--ro-bind"))
        self.assertEqual(branched.count("--die-with-parent"), 1)
        with self.assertRaises(ValueError):
            round_runner.build_bwrap_args(*args, branch=dict(branch, write="/runs/other"))

    def test_branch_command_default_unchanged(self):
        """선택 인자가 없으면 명령은 같고 가지 옵션은 exe 바로 앞에 붙는다."""
        args = ("/work/emu", [], "/sample/a.exe", "/runs/sha/empty", "none", "90", 4, 8, 180)
        plain = round_runner.build_command(*args)
        explicit = round_runner.build_command(*args, deep_branch=None, tasks_max=16)
        self.assertEqual(plain, explicit)
        self.assertIn("TasksMax=16", plain)
        cmd = round_runner.build_command(*args, explore_out="/runs/sha/empty/blocks.txt",
                                         deep_branch=round_runner.BRANCH_SOCKET, tasks_max=24)
        self.assertIn("TasksMax=24", cmd)
        index = cmd.index("--deep-branch=/deep/s")
        self.assertEqual(cmd[index - 1], "--explore-out=/runs/sha/empty/blocks.txt")
        self.assertEqual(cmd[index + 1], "/sample/a.exe")

    def test_branch_start_job_shared_limits(self):
        """가지 상자에는 mem-total과 16+2*jobs를 건다."""
        with tempfile.TemporaryDirectory() as folder:
            ctx = dict(emulator="/work/emu", libs=[], system32="/dump", nls="/dump", keep_exe_dir=False,
                       api="none", round="90", jobs=4, sizes=dict(mem=4, mem_total=12, log_max=8), timeout=180)
            branch = dict(write=folder, policies="/policies/sha", socket_dir="/host/socket")
            with mock.patch.object(round_runner, "dump_mounts", return_value=[]), \
                    mock.patch.object(round_runner.subprocess, "Popen") as popen:
                round_runner.start_job(ctx, "normal", "/samples/a.exe", SHA_A, folder,
                                       dict(path="/policies/base.json", id="empty"), branch)
            cmd = popen.call_args.args[0]
            self.assertIn("MemoryMax=12", cmd)
            self.assertIn("TasksMax=24", cmd)
            self.assertIn("--deep-branch=/deep/s", cmd)
            self.assertEqual(cmd.count("--die-with-parent"), 1)


class CarryTargetsTest(unittest.TestCase):
    """carry 는 빈칸 대상에서 빼고 글롭에서는 출처 값으로 맞춘다."""

    # [추측] 도구 규칙 — D147 (328)
    def carry_csv(self, note="r01", source="done"):
        """두 회차짜리 임시 결과 CSV."""
        return write_temp(self, "sha256,set,r01_bottleneck,r01_note,r02_bottleneck,r02_note\n"
                          + f"{SHA_A},normal,{source},,carry,{note}\n", "carry.csv")

    def test_blank_and_match(self):
        path = self.carry_csv()
        self.assertEqual(round_runner.select_targets(path, "02", "/root"), [])
        got = round_runner.select_targets(path, "02", "/root", patterns=["do*"])
        self.assertEqual(got, [("normal", f"/root/NormalSamples/samples/{SHA_A}.exe")])

    def test_bad_source(self):
        for note, source in (("r1", "done"), ("rx2", "done"), ("r09", "done"),
                             ("r01", ""), ("r01", "carry"), ("r01", "skip")):
            with self.subTest(note=note, source=source):
                path = self.carry_csv(note, source)
                with self.assertRaises(ValueError):
                    round_runner.select_targets(path, "02", "/root", patterns=["*"])
                with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                    code = round_runner.main(["targets", "--round", "02", "--csv", path,
                                              "--samples-root", "/root", "--match", "*"])
                self.assertEqual(code, round_runner.EXIT_START)


class TargetsTest(unittest.TestCase):
    """targets — 빈칸 줄 고르기·차례·앞 N·열 없음."""

    def make_csv(self):
        rows = [
            f"{SHA_D},malware,gui,no,0,,\n",
            f"{SHA_C},normal,cui,no,0,,\n",
            f"{SHA_E},normal,gui,no,0,skip,\"dll, not exe\"\n",
            f"{SHA_B},malware,gui,no,0,,\n",
            f"{SHA_A},normal,gui,no,0,,\n",
        ]
        return write_temp(self, HEADER + "".join(rows), "result.csv")

    def test_order_and_blank(self):
        targets = round_runner.select_targets(self.make_csv(), "01", "/root")
        self.assertEqual([t[0] for t in targets], ["normal", "normal", "malware", "malware"])
        self.assertEqual(targets[0][1], f"/root/NormalSamples/samples/{SHA_A}.exe")
        self.assertEqual(targets[1][1], f"/root/NormalSamples/samples/{SHA_C}.exe")
        self.assertEqual(targets[2][1], f"/root/MalwareSamples/samples/{SHA_B}.exe")
        self.assertEqual(targets[3][1], f"/root/MalwareSamples/samples/{SHA_D}.exe")

    def test_first_per_set(self):
        targets = round_runner.select_targets(self.make_csv(), "01", "/root", first_per_set=1)
        self.assertEqual(targets, [("normal", f"/root/NormalSamples/samples/{SHA_A}.exe"),
                                   ("malware", f"/root/MalwareSamples/samples/{SHA_B}.exe")])

    def test_missing_column(self):
        with self.assertRaises(ValueError):
            round_runner.select_targets(self.make_csv(), "02", "/root")

    def make_match_csv(self):
        """r01 값이 든 줄 — 긴 실행 세 꼴 · 다른 세부 · done · skip · 빈칸 (계획 Q02 D)."""
        rows = [
            f"{SHA_C},normal,cui,no,0,init → log_limit → exe_calls,n\n",
            f"{SHA_B},normal,cui,no,0,entry → log_limit → NtDelayExecution,n\n",
            f"{SHA_A},normal,cui,no,0,entry → time_limit → no_events,n\n",
            f"{SHA_D},normal,cui,no,0,done,n\n",
            f"{SHA_E},normal,cui,no,0,,\n",
            f"{SHA_C},malware,cui,no,0,entry → time_limit → no_events,n\n",
            f"{SHA_A},malware,cui,no,0,entry → log_limit → exe_calls,n\n",
            f"{SHA_B},malware,gui,no,0,skip,GUI DLL import\n",
            f"{SHA_D},malware,cui,no,0,,\n",
        ]
        return write_temp(self, HEADER + "".join(rows), "result.csv")

    def test_match_two_globs(self):
        targets = round_runner.select_targets(self.make_match_csv(), "01", "/root", patterns=list(MATCH_GLOBS))
        self.assertEqual(targets, MATCH_TARGETS)

    def test_match_star_skips_blank(self):
        targets = round_runner.select_targets(self.make_match_csv(), "01", "/root", patterns=["*"])
        names = [(name, os.path.basename(path)[0]) for name, path in targets]
        self.assertEqual(names, [("normal", "a"), ("normal", "b"), ("normal", "c"), ("normal", "d"),
                                 ("malware", "a"), ("malware", "b"), ("malware", "c")])

    def test_match_first_per_set(self):
        targets = round_runner.select_targets(self.make_match_csv(), "01", "/root", first_per_set=1,
                                              patterns=list(MATCH_GLOBS))
        self.assertEqual(targets, [MATCH_TARGETS[0], MATCH_TARGETS[2]])

    def test_match_command_line(self):
        out = io.StringIO()
        argv = ["targets", "--round", "01", "--csv", self.make_match_csv(), "--samples-root", "/root",
                "--match", MATCH_GLOBS[0], "--match", MATCH_GLOBS[1]]
        with contextlib.redirect_stdout(out):
            code = round_runner.main(argv)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), "".join(f"{name},{path}\n" for name, path in MATCH_TARGETS))

    def test_no_patterns_means_blank(self):
        for patterns in (None, []):
            with self.subTest(patterns=patterns):
                targets = round_runner.select_targets(self.make_match_csv(), "01", "/root", patterns=patterns)
                self.assertEqual(targets, [("normal", f"/root/NormalSamples/samples/{SHA_E}.exe"),
                                           ("malware", f"/root/MalwareSamples/samples/{SHA_D}.exe")])

    def test_read_targets(self):
        path = write_temp(self, "# list\n\nnormal,/x/a.exe\nmalware,/y/b.exe\n", "list.txt")
        self.assertEqual(round_runner.read_targets(path), [("normal", "/x/a.exe"), ("malware", "/y/b.exe")])
        bad = write_temp(self, "other,/x/a.exe\n", "bad.txt")
        with self.assertRaises(ValueError):
            round_runner.read_targets(bad)

    # @brief x86 set의 대상 차례와 샘플 경로를 확인한다.
    # @note 우리 시험 (369b): 계획 시험 표 1행.
    def test_targets_x86_set(self):
        """세 set의 빈칸 줄과 x86 직접 목록."""
        rows = [f"{sha},{name},gui,0,,,\n" for name, sha in
                (("malware_x86", SHA_C), ("malware", SHA_B), ("normal", SHA_A))]
        path = write_temp(self, HEADER + "".join(rows), "x86.csv")
        targets = round_runner.select_targets(path, "01", "/root")
        self.assertEqual([name for name, _ in targets], ["normal", "malware", "malware_x86"])
        self.assertEqual(targets[-1][1], f"/root/MalwareSamples2/samples/{SHA_C}.exe")
        listing = write_temp(self, "malware_x86,/z/c.exe\n", "x86.txt")
        self.assertEqual(round_runner.read_targets(listing), [("malware_x86", "/z/c.exe")])


class CategoryTargetsTest(unittest.TestCase):
    """BF01: 앞 N 선택은 보존하고 유형별로 모은다."""

    def fixture(self, lists=True):
        """실제 샘플 없이 목록과 결과 CSV만 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = folder.name
        if lists:
            for name, text in (("malware", "sha256,categories\n"
                                f"{SHA_A},stealer\n{SHA_B}, apt_c2_framework;miner\n{SHA_C},\n"),
                               ("normal", f"sha256\n{SHA_A}\n")):
                directory = os.path.join(root, round_runner.SET_DIRS[name])
                os.makedirs(directory)
                with open(os.path.join(directory, round_runner.SET_LISTS[name]), "w",
                          encoding="utf-8-sig") as file:
                    file.write(text)
        path = os.path.join(root, "result.csv")
        with open(path, "w") as file:
            file.write("sha256,set,r01_bottleneck\n")
            file.writelines(f"{sha},{name},\n" for name in ("malware", "normal")
                            for sha in (SHA_D, SHA_C, SHA_B, SHA_A))
        return root, path

    def selected(self, lists=True, first=None):
        """선택 결과를 set과 sha 첫 글자로 줄인다."""
        root, path = self.fixture(lists)
        return [(name, os.path.basename(exe)[0]) for name, exe in
                round_runner.select_targets(path, "01", root, first_per_set=first)]

    def test_targets_category_order(self):
        """첫 유형·빈 유형·목록에 없는 sha·normal의 열 없음."""
        self.assertEqual(self.selected(), [("normal", c) for c in "abcd"]
                         + [("malware", c) for c in "bacd"])

    def test_first_per_set_then_category(self):
        """sha 앞 두 개를 고른 뒤 유형순으로 정렬한다."""
        self.assertEqual(self.selected(first=2), [("normal", c) for c in "ab"]
                         + [("malware", c) for c in "ba"])

    def test_categories_missing_list(self):
        """목록이 없으면 기존 sha 차례를 유지한다."""
        self.assertEqual(self.selected(lists=False), [(name, c) for name in ("normal", "malware")
                                                    for c in "abcd"])


class BoxTest(unittest.TestCase):
    """상자 인자 — 숨김·쓰기 하나·덤프·샘플 자리·끝 remount."""

    EMU = "/fake/build/pe_emulator"
    LIBS = ["/lib/x86_64-linux-gnu/libfake.so.6", "/lib64/ld-fake.so.2", "/usr/lib/x86_64-linux-gnu/libz.so"]
    DUMP = "/fake/dump/WINDOWS/System32"
    EXE = "/fake/samples/abc.exe"
    OUT = "/fake/out/round01/normal/abc"

    def build(self, keep_exe_dir=False):
        return round_runner.build_bwrap_args(self.EMU, self.LIBS, round_runner.dump_mounts(self.DUMP, self.DUMP),
                                             self.EXE, self.OUT, keep_exe_dir)

    def test_dump_mounts_without_root_subdirectories(self):
        with tempfile.TemporaryDirectory() as folder:
            system32 = os.path.join(folder, "WINDOWS", "System32")
            os.makedirs(system32)
            nls = os.path.join(system32, "nls")
            self.assertEqual(round_runner.dump_mounts(system32, nls),
                             [system32, nls, round_runner.registry_snapshot_path(system32), round_runner.directory_snapshot_path(system32)])

    def test_dump_mounts_sorting_only(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            sorting = os.path.join(windows, "Globalization", "Sorting")
            os.makedirs(system32)
            os.makedirs(sorting)
            nls = os.path.join(system32, "nls")
            self.assertEqual(round_runner.dump_mounts(system32 + os.sep, nls),
                             [system32 + os.sep, nls, round_runner.registry_snapshot_path(system32), round_runner.directory_snapshot_path(system32), sorting])

    def test_dump_mounts_root_subdirectories_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            globalization = os.path.join(windows, "Globalization")
            sorting = os.path.join(globalization, "Sorting")
            resources = os.path.join(windows, "SystemResources")
            icu = os.path.join(globalization, "ICU")
            for path in (system32, sorting, resources, icu):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32), round_runner.directory_snapshot_path(system32),
                                      sorting, resources, icu])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            writable = bind_pairs(args, "--bind")
            for path in (sorting, resources, round_runner.directory_snapshot_path(system32)):
                self.assertIn((path, path), ro)
                self.assertNotIn((path, path), writable)
            sources = [src for src, _ in ro]
            for path in (windows, globalization):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief Windows 아래 덤프 폴더 셋만 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (378): Io.h 차례 그대로 · 부모 폴더와 System32 아래 통째 폴더는 따로 안 붙인다.
    def test_dump_mounts_dump_directories_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            globalization = os.path.join(windows, "Globalization")
            icu = os.path.join(globalization, "ICU")
            apppatch = os.path.join(windows, "apppatch")
            fonts = os.path.join(windows, "Fonts")
            wbem = os.path.join(system32, "wbem")
            for path in (system32, icu, apppatch, fonts, os.path.join(wbem, "ko-KR")):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), icu, apppatch, fonts])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            writable = bind_pairs(args, "--bind")
            for path in (icu, apppatch, fonts):
                self.assertIn((path, path), ro)
                self.assertNotIn((path, path), writable)
            sources = [src for src, _ in ro]
            for path in (windows, globalization, wbem):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief COM+ 카탈로그 폴더 Registration 을 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (435): Io.h 차례 끝 · 하위 CRMLog 는 따로 안 붙인다.
    def test_dump_mounts_registration_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            registration = os.path.join(windows, "Registration")
            crmlog = os.path.join(registration, "CRMLog")
            for path in (system32, crmlog):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), registration])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            writable = bind_pairs(args, "--bind")
            self.assertIn((registration, registration), ro)
            self.assertNotIn((registration, registration), writable)
            sources = [src for src, _ in ro]
            for path in (windows, crmlog):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief 두 .NET 런타임 폴더만 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (I01): Io.h 경로 표와 같은 차례이며 부모 폴더는 붙이지 않는다.
    def test_dump_mounts_dotnet_runtime_directories(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            dotnet = os.path.join(windows, "Microsoft.NET")
            framework64 = os.path.join(dotnet, "Framework64")
            framework = os.path.join(dotnet, "Framework")
            framework64_v4 = os.path.join(framework64, "v4.0.30319")
            framework_v4 = os.path.join(framework, "v4.0.30319")
            for path in (system32, framework64_v4, framework_v4):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), framework64_v4, framework_v4])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            writable = bind_pairs(args, "--bind")
            for path in (framework64_v4, framework_v4):
                self.assertIn((path, path), ro)
                self.assertNotIn((path, path), writable)
            sources = [src for src, _ in ro]
            for path in (dotnet, framework64, framework):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief .NET GAC 뿌리 하나만 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (Y01): 하위 폴더마다 붙이지 않고 assembly 하나로 모두 보인다.
    def test_dump_mounts_dotnet_assembly_subtree(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            dotnet = os.path.join(windows, "Microsoft.NET")
            assembly = os.path.join(dotnet, "assembly")
            gac = os.path.join(assembly, "GAC_MSIL")
            child = os.path.join(gac, "x")
            for path in (system32, child):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), assembly])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            self.assertIn((assembly, assembly), ro)
            self.assertNotIn((assembly, assembly), bind_pairs(args, "--bind"))
            sources = [src for src, _ in ro]
            for path in (dotnet, gac, child):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief WinSxS 뿌리 하나를 assembly 뒤에 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (468c): Io.h 통째 이름 끝 WinSxS · 하위 폴더는 따로 안 붙인다.
    def test_dump_mounts_winsxs_subtree(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            assembly = os.path.join(windows, "Microsoft.NET", "assembly")
            winsxs = os.path.join(windows, "WinSxS")
            child = os.path.join(winsxs, "x")
            leaf = os.path.join(child, "y")
            syswow64 = os.path.join(windows, "SysWOW64")
            for path in (system32, os.path.join(assembly, "GAC_MSIL"), leaf, syswow64):
                os.makedirs(path)
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), assembly, winsxs, syswow64])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            self.assertIn((winsxs, winsxs), ro)
            self.assertNotIn((winsxs, winsxs), bind_pairs(args, "--bind"))
            sources = [src for src, _ in ro]
            for path in (windows, child, leaf):
                self.assertNotIn(path, sources)

    ##########################################################################
    # @brief 덤프 SysWOW64 폴더를 있을 때만 읽기 전용으로 붙이는지 확인한다.
    # @note 우리 시험 (358): 엔진이 System32 부모/SysWOW64/ntdll.dll 을 읽는다 (SystemDll.cpp _GetWowNtdllHostPath).
    def test_dump_mounts_syswow64_read_only(self):
        with tempfile.TemporaryDirectory() as folder:
            windows = os.path.join(folder, "WINDOWS")
            system32 = os.path.join(windows, "System32")
            sorting = os.path.join(windows, "Globalization", "Sorting")
            syswow64 = os.path.join(windows, "SysWOW64")
            for path in (system32, sorting, syswow64):
                os.makedirs(path)
            with open(os.path.join(syswow64, "ntdll.dll"), "wb"):
                pass
            nls = os.path.join(system32, "nls")
            mounts = round_runner.dump_mounts(system32, nls)
            self.assertEqual(mounts, [system32, nls, round_runner.registry_snapshot_path(system32),
                                      round_runner.directory_snapshot_path(system32), sorting, syswow64])
            args, _ = round_runner.build_bwrap_args(self.EMU, self.LIBS, mounts,
                                                    self.EXE, self.OUT, False)
            ro = bind_pairs(args, "--ro-bind")
            self.assertIn((syswow64, syswow64), ro)
            self.assertNotIn((syswow64, syswow64), bind_pairs(args, "--bind"))
            self.assertNotIn(windows, [src for src, _ in ro])

    def test_options(self):
        args, _ = self.build()
        for flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertEqual(args[args.index("--proc") + 1], "/proc")
        self.assertNotIn("--share-net", args)
        self.assertEqual(args[-2:], ["--remount-ro", "/"])
        self.assertEqual(args.count("--remount-ro"), 1)

    def test_single_writable_bind(self):
        args, _ = self.build()
        self.assertEqual(bind_pairs(args, "--bind"), [(self.OUT, self.OUT)])

    def test_no_forbidden_source(self):
        home = os.path.normpath(os.path.expanduser("~"))
        for keep in (False, True):
            args, _ = self.build(keep)
            sources = [os.path.normpath(s) for s, _ in bind_pairs(args, "--ro-bind") + bind_pairs(args, "--bind")]
            for forbidden in ("/", home, "/usr", "/usr/bin", "/opt", "/etc"):
                self.assertNotIn(forbidden, sources)

    def test_forbidden_source_refused(self):
        home = os.path.normpath(os.path.expanduser("~"))
        with self.assertRaises(ValueError):
            round_runner.build_bwrap_args(self.EMU, [], [], os.path.join(home, "x.exe"), self.OUT, True)

    def test_dump_and_libs(self):
        ro = bind_pairs(self.build()[0], "--ro-bind")
        self.assertEqual(ro.count((self.DUMP, self.DUMP)), 1)
        snap = round_runner.registry_snapshot_path(self.DUMP)
        self.assertIn((snap, snap), ro)
        directory = round_runner.directory_snapshot_path(self.DUMP)
        self.assertIn((directory, directory), ro)
        self.assertIn((self.EMU, self.EMU), ro)
        self.assertIn(("/usr/bin/time", "/usr/bin/time"), ro)
        dests = [d for _, d in ro]
        self.assertIn("/usr/lib/x86_64-linux-gnu/libfake.so.6", dests)
        self.assertIn("/usr/lib64/ld-fake.so.2", dests)
        self.assertIn("/usr/lib/x86_64-linux-gnu/libz.so", dests)
        self.assertEqual(len(dests), len(set(dests)))

    def test_sample_alone(self):
        args, box_exe = self.build()
        self.assertEqual(box_exe, "/sample/abc.exe")
        self.assertIn((self.EXE, "/sample/abc.exe"), bind_pairs(args, "--ro-bind"))

    def test_keep_exe_dir(self):
        args, box_exe = self.build(keep_exe_dir=True)
        self.assertEqual(box_exe, self.EXE)
        self.assertIn(("/fake/samples", "/fake/samples"), bind_pairs(args, "--ro-bind"))

    def test_parse_ldd(self):
        text = ("\tlinux-vdso.so.1 (0x00007ffd)\n"
                "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f00)\n"
                "\t/lib64/ld-linux-x86-64.so.2 (0x00007f11)\n")
        self.assertEqual(round_runner.parse_ldd(text),
                         ["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2"])

    def test_command_chain(self):
        cmd = round_runner.build_command(self.EMU, ["--x"], "/sample/abc.exe", self.OUT, "exe_exe",
                                         "01", 32 * 1024 * 1024, 100000, 0.2)
        self.assertEqual(cmd[:5], ["prlimit", "--fsize=100000", "--core=0", "--cpu=11", "--"])
        self.assertIn("--slice=pe_round01.slice", cmd)
        self.assertIn(f"MemoryMax={32 * 1024 * 1024}", cmd)
        self.assertIn("maxrss_kb=%M wall=%e exit=%x", cmd)
        self.assertEqual(cmd[-5:], [self.EMU, "--api=exe_exe", "/sample/abc.exe",
                                    self.OUT + "/diag.log", self.OUT + "/events.jsonl"])


class StatusTest(unittest.TestCase):
    """결과 풀기·최대 메모리."""

    def test_interpret(self):
        self.assertEqual(round_runner.interpret_status(0, False), (0, None))
        self.assertEqual(round_runner.interpret_status(1, False), (1, None))
        self.assertEqual(round_runner.interpret_status(153, False), (None, 25))
        self.assertEqual(round_runner.interpret_status(-9, True), (None, 9))
        self.assertEqual(round_runner.interpret_status(137, False), (None, 9))

    def test_max_rss(self):
        text = "Command terminated by signal 25\nmaxrss_kb=18136 wall=0.08 exit=0\n"
        self.assertEqual(round_runner.parse_max_rss(text), 18136)
        self.assertEqual(round_runner.parse_max_rss("maxrss_kb=52640 wall=0.5 exit=1\n"), 52640)
        self.assertIsNone(round_runner.parse_max_rss(""))


class CacheAndSizeTest(unittest.TestCase):
    """빌드 캐시 읽기·크기 글."""

    def test_missing_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            emulator = os.path.join(folder, "build", "pe_emulator")
            system32 = os.path.join(folder, "ms", "bin", "win-full", "WINDOWS", "System32")
            os.makedirs(system32)
            os.makedirs(os.path.dirname(emulator))
            for path in (emulator, os.path.join(system32, "ntdll.dll")):
                with open(path, "w"):
                    pass
            with open(os.path.join(os.path.dirname(emulator), "CMakeCache.txt"), "w") as handle:
                handle.write(f"EMU_SYSTEM32_DIR:PATH={system32}\nEMU_NLS_DIR:PATH={system32}\n")
            with self.assertRaisesRegex(ValueError, "no registry snapshot"):
                round_runner.check_emulator(emulator)
            snap = round_runner.registry_snapshot_path(system32)
            os.makedirs(os.path.dirname(snap))
            with open(snap, "w"):
                pass
            with self.assertRaisesRegex(ValueError, "no directory snapshot"):
                round_runner.check_emulator(emulator)
            with open(round_runner.directory_snapshot_path(system32), "w"):
                pass
            self.assertEqual((system32, system32), round_runner.check_emulator(emulator))

    def test_cache(self):
        text = ("# This is the CMakeCache file.\n"
                "//folder with ntdll\n"
                "CMAKE_BUILD_TYPE:STRING=Release\n"
                "EMU_NLS_DIR:PATH=/dump/nls\n"
                "EMU_SYSTEM32_DIR:PATH=/dump/System32\n")
        path = write_temp(self, text, "CMakeCache.txt")
        self.assertEqual(round_runner.read_cmake_cache(path), ("/dump/System32", "/dump/nls"))

    def test_cache_missing_key(self):
        path = write_temp(self, "EMU_SYSTEM32_DIR:PATH=/dump/System32\n", "CMakeCache.txt")
        with self.assertRaises(ValueError):
            round_runner.read_cmake_cache(path)

    def test_parse_size(self):
        self.assertEqual(round_runner.parse_size("4G"), 4 * 1024 ** 3)
        self.assertEqual(round_runner.parse_size("16G"), 16 * 1024 ** 3)
        self.assertEqual(round_runner.parse_size("32M"), 32 * 1024 ** 2)
        self.assertEqual(round_runner.parse_size("64M"), 64 * 1024 ** 2)
        self.assertEqual(round_runner.parse_size("100000"), 100000)
        self.assertEqual(round_runner.parse_size("8K"), 8192)
        for bad in ("", "4X", "-1", "1.5G"):
            with self.assertRaises(ValueError):
                round_runner.parse_size(bad)


class _Alarm(Exception):
    """시험 시간 상한에 걸림."""


class BoxFileTest(unittest.TestCase):
    """상자 폴더의 링크·FIFO 를 따라가지 않음 (211 계획 N)."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round_dir = os.path.join(self.root, "round01")
        self.sample_dir = os.path.join(self.round_dir, "normal", SHA_A)
        os.makedirs(self.sample_dir)
        self.victim = os.path.join(self.root, "victim.txt")
        with open(self.victim, "w", encoding="utf-8") as file:
            file.write("maxrss_kb=999\n")

    def limit_time(self, seconds=5):
        """멈추면 예외로 끊는다 (SIGALRM)."""
        def on_alarm(signum, frame):
            raise _Alarm()
        old = signal.signal(signal.SIGALRM, on_alarm)
        self.addCleanup(signal.signal, signal.SIGALRM, old)
        self.addCleanup(signal.alarm, 0)
        signal.alarm(seconds)

    def job(self):
        return round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                                proc=None, start_mono=0.0, start_utc="2026-01-01T00:00:00Z")

    def plant(self, name, target=None):
        os.symlink(target or self.victim, os.path.join(self.sample_dir, name))

    def tmp_names(self):
        names = os.listdir(self.sample_dir) + os.listdir(self.round_dir)
        return [n for n in names if n.endswith(".tmp")]

    def test_meta_over_links(self):
        self.plant("meta.json")
        self.plant("meta.json.tmp")
        planted = self.tmp_names()
        round_runner.write_meta(self.job(), 1.0, 0)
        with open(self.victim, encoding="utf-8") as file:
            self.assertEqual(file.read(), "maxrss_kb=999\n")
        meta_path = os.path.join(self.sample_dir, "meta.json")
        self.assertFalse(os.path.islink(meta_path))
        with open(meta_path, encoding="utf-8") as file:
            meta = json.load(file)
        self.assertEqual((meta["sha256"], meta["set"]), (SHA_A, "normal"))
        self.assertEqual(self.tmp_names(), planted)  # 새로 생긴 .tmp 없음 (심은 링크만 남음)

    def test_meta_old_temp_in_round(self):
        old = os.path.join(self.round_dir, f".meta.normal.{SHA_A}.tmp")
        os.symlink(self.victim, old)
        round_runner.write_meta(self.job(), 1.0, 0)
        with open(self.victim, encoding="utf-8") as file:
            self.assertEqual(file.read(), "maxrss_kb=999\n")
        self.assertEqual(self.tmp_names(), [])

    def test_time_link(self):
        self.plant("time.txt")
        self.assertIsNone(round_runner.write_meta(self.job(), 1.0, 0)["max_rss_kb"])

    def test_time_fifo(self):
        os.mkfifo(os.path.join(self.sample_dir, "time.txt"))
        self.limit_time()
        self.assertIsNone(round_runner.write_meta(self.job(), 1.0, 0)["max_rss_kb"])

    def test_sizes(self):
        self.plant("diag.log")
        with open(os.path.join(self.sample_dir, "events.jsonl"), "w", encoding="utf-8") as file:
            file.write("x" * 123)
        meta = round_runner.write_meta(self.job(), 1.0, 0)
        self.assertIsNone(meta["diag_bytes"])
        self.assertEqual(meta["events_bytes"], 123)

    def test_meta_done(self):
        self.assertFalse(round_runner.meta_done(self.sample_dir))
        self.plant("meta.json")
        self.assertFalse(round_runner.meta_done(self.sample_dir))
        os.unlink(os.path.join(self.sample_dir, "meta.json"))
        with open(os.path.join(self.sample_dir, "meta.json"), "w", encoding="utf-8") as file:
            file.write("{}\n")
        self.assertTrue(round_runner.meta_done(self.sample_dir))

    def test_read_limit(self):
        path = os.path.join(self.sample_dir, "big.txt")
        with open(path, "w", encoding="utf-8") as file:
            file.write("y" * 10240)
        self.assertEqual(len(round_runner.read_box_text(path, 4096)), 4096)
        fd = round_runner.open_box_file(path)
        self.assertIsNotNone(fd)
        os.close(fd)
        self.assertIsNone(round_runner.open_box_file(self.sample_dir))
        self.assertIsNone(round_runner.read_box_text(os.path.join(self.sample_dir, "none"), 10))


def make_proc(root, pid, status=None, children=None):
    """가짜 /proc 에 pid 하나 — status 글 · task/<tid>/children 글 (tid → 글)."""
    folder = os.path.join(root, str(pid))
    os.makedirs(os.path.join(folder, "task"), exist_ok=True)
    if status is not None:
        with open(os.path.join(folder, "status"), "w", encoding="utf-8") as file:
            file.write(status)
    for tid, text in (children or {}).items():
        os.makedirs(os.path.join(folder, "task", str(tid)), exist_ok=True)
        with open(os.path.join(folder, "task", str(tid), "children"), "w", encoding="utf-8") as file:
            file.write(text)


def hwm_status(name, kb):
    """`Name:`·`VmPeak:`·`VmHWM:` 줄이 있는 status 글 (둘째 VmHWM 줄은 무시돼야 함)."""
    return f"Name:\t{name}\nVmPeak:\t  999999 kB\nVmHWM:\t  {kb} kB\nVmHWM:\t  888888 kB\n"


class TreePeakTest(unittest.TestCase):
    """프로세스 나무 VmHWM 가장 큰 값 (계획 Q03 1) — 가짜 /proc 폴더."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name

    def make_tree(self, loop=False):
        """100 → 101 → 102 · 100 → 103 (손주 102 가 가장 큼). loop 면 102 의 children 에 100."""
        make_proc(self.root, 100, hwm_status("prlimit", 10), {100: "101 ", 105: "103 "})
        make_proc(self.root, 101, hwm_status("bwrap", 20), {101: "102 "})
        make_proc(self.root, 102, hwm_status("pe_emulator", 5000), {102: "100 " if loop else ""})
        make_proc(self.root, 103, hwm_status("time", 30), {103: ""})

    def test_three_levels(self):
        self.make_tree()
        self.assertEqual(round_runner.tree_peak_rss_kb(100, self.root), 5000)

    def test_vanished_pid(self):
        self.make_tree()
        make_proc(self.root, 103, None, {103: "104 "})  # 104 는 폴더 없음 (사라짐)
        self.assertEqual(round_runner.tree_peak_rss_kb(100, self.root), 5000)
        self.assertIsNone(round_runner.proc_hwm_kb(self.root, 104))

    def test_nothing_readable(self):
        make_proc(self.root, 200, "Name:\tx\nVmPeak:\t 10 kB\n", {200: "abc 201"})
        make_proc(self.root, 201, hwm_status("y", 77))
        self.assertIsNone(round_runner.tree_peak_rss_kb(200, self.root))   # children 숫자 아님 → 건너뜀
        self.assertIsNone(round_runner.tree_peak_rss_kb(999, self.root))   # 뿌리 없음
        self.assertEqual(round_runner.proc_children(self.root, 200), [])

    def test_loop(self):
        self.make_tree(loop=True)
        self.assertEqual(round_runner.tree_peak_rss_kb(100, self.root), 5000)


class PeakMetaTest(unittest.TestCase):
    """write_meta 대체 값 · reap 진짜 자식 (계획 Q03 1)."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sample_dir = os.path.join(folder.name, "round01", "normal", SHA_A)
        os.makedirs(self.sample_dir)

    def peak_job(self, peak):
        return round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                                proc=None, start_mono=0.0, start_utc="2026-01-01T00:00:00Z", peak_rss_kb=peak)

    def write_time(self, text):
        with open(os.path.join(self.sample_dir, "time.txt"), "w", encoding="utf-8") as file:
            file.write(text)

    def test_empty_time_uses_peak(self):
        self.write_time("")
        self.assertEqual(round_runner.write_meta(self.peak_job(1234), 1.0, -9)["max_rss_kb"], 1234)

    def test_time_wins(self):
        self.write_time("maxrss_kb=999 wall=1.00 exit=0\n")
        self.assertEqual(round_runner.write_meta(self.peak_job(1234), 1.0, 0)["max_rss_kb"], 999)

    def test_neither(self):
        self.assertIsNone(round_runner.write_meta(self.peak_job(None), 1.0, 0)["max_rss_kb"])

    def test_reap_timeout(self):
        proc = subprocess.Popen(["sleep", "30"], stdin=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        time.sleep(0.2)  # 막 띄운 자식은 VmHWM 이 아주 작음 — 0 이 될 틈을 없앰
        job = round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                               proc=proc, start_mono=time.monotonic(), start_utc="2026-01-01T00:00:00Z")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(round_runner.reap([job], 0, round_runner.Progress(1)), [])
        self.assertTrue(job.timed_out)
        with open(os.path.join(self.sample_dir, "meta.json"), encoding="utf-8") as file:
            meta = json.load(file)
        self.assertEqual(meta["signal"], 9)
        self.assertIsInstance(meta["max_rss_kb"], int)
        self.assertGreater(meta["max_rss_kb"], 0)
        self.assertFalse(os.path.exists(os.path.join(self.sample_dir, "time.txt")))


    # @note 우리 시험 (BU02): 계획 완료 기준 f
    def test_reap_cut(self):
        """조기 종료는 SIGKILL과 RSS를 남기고 시간 끝으로 기록하지 않는다."""
        self.assertNotIn("cut", round_runner.write_meta(self.peak_job(1234), 1.0, 0))
        proc = subprocess.Popen(["sleep", "30"], stdin=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        time.sleep(0.2)
        job = round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                               proc=proc, start_mono=time.monotonic(), start_utc="2026-01-01T00:00:00Z")
        self.assertTrue(round_runner.cut_emulator(job, "spin-repeat"))
        self.assertFalse(round_runner.cut_emulator(job, "spin-cpu"))
        jobs = [job]
        with contextlib.redirect_stdout(io.StringIO()):
            while jobs:
                jobs = round_runner.reap(jobs, 30, round_runner.Progress(1))
                if jobs:
                    time.sleep(round_runner.POLL_SECONDS)
        with open(os.path.join(self.sample_dir, "meta.json"), encoding="utf-8") as file:
            meta = json.load(file)
        self.assertEqual(meta["cut"], "spin-repeat")
        self.assertEqual(meta["signal"], 9)
        self.assertFalse(meta["timed_out"])
        self.assertGreater(meta["max_rss_kb"], 0)


SHOW_07 = ["systemctl", "--user", "show", "-p", "TasksCurrent", "--value", "pe_round07.slice"]
STOP_07 = ["systemctl", "--user", "stop", "pe_round07.slice"]


class StopSliceTest(unittest.TestCase):
    """회차 끝 slice 멈춤 (계획 Q03 2 (Q1 가)) — 진짜 systemctl 은 안 부름."""

    def run_stop(self, shows, stop_result=(0, "")):
        """show 답 목록 (끝은 되풀이) · stop 답 → (부른 명령, 잠 수, 표준 오류)."""
        calls = []

        def fake(cmd, cwd=None):
            calls.append(cmd)
            if cmd == STOP_07:
                return stop_result
            return shows[min(calls.count(SHOW_07), len(shows)) - 1]
        err = io.StringIO()
        with mock.patch.object(round_runner, "run_quiet", side_effect=fake), \
                mock.patch.object(round_runner.time, "sleep") as sleep, contextlib.redirect_stderr(err):
            round_runner.stop_round_slice("07")
        return calls, sleep.call_count, err.getvalue()

    def test_empty_first(self):
        calls, sleeps, err = self.run_stop([(0, "0\n")])
        self.assertEqual(calls, [SHOW_07, STOP_07])
        self.assertEqual((sleeps, err), (0, ""))

    def test_empties_later(self):
        calls, sleeps, err = self.run_stop([(0, "2\n"), (0, "2\n"), (0, "0\n")])
        self.assertEqual(calls, [SHOW_07] * 3 + [STOP_07])
        self.assertEqual((sleeps, err), (2, ""))

    def test_stop_fails(self):
        calls, _, err = self.run_stop([(0, "0\n")], stop_result=(1, ""))
        self.assertEqual(calls[-1], STOP_07)
        self.assertEqual(err, "WARN: failed: systemctl --user stop pe_round07.slice\n")

    def test_never_empty(self):
        calls, _, err = self.run_stop([(0, "3\n")])
        self.assertEqual(calls, [SHOW_07] * 50)
        self.assertEqual(err, "WARN: slice pe_round07.slice still has 3 tasks — not stopped\n")

    def test_show_unavailable(self):
        calls, _, err = self.run_stop([(None, "")])
        self.assertNotIn(STOP_07, calls)
        self.assertEqual(err, "WARN: slice pe_round07.slice still has ? tasks — not stopped\n")


class CmdRunSliceTest(unittest.TestCase):
    """cmd_run 끝에 slice 멈춤 — 멈춤 까닭 셋 · 시작 실패 (계획 Q03 2)."""

    def run_main(self, stop=None, preflight_error=None):
        """바꿔 끼운 cmd_run → (종료 코드, stop_round_slice 목)."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        setup = {"emulator": "x", "system32": "s", "nls": "n", "targets": [], "libs": [],
                 "sizes": {"mem": 1, "mem_total": 2, "log_max": 3}}
        argv = ["run", "--round", "07", "--emulator", "x", "--targets", "y", "--out-root", folder.name]
        with mock.patch.object(round_runner, "preflight", return_value=setup,
                               side_effect=preflight_error), \
                mock.patch.object(round_runner, "run_all", return_value=stop), \
                mock.patch.object(round_runner.os, "nice"), \
                mock.patch.object(round_runner, "runner_info", return_value={"round": "07"}), \
                mock.patch.object(round_runner, "stop_round_slice") as stop_slice, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = round_runner.main(argv)
        return code, stop_slice

    def test_stop_reasons(self):
        for stop, expected in ((None, 0), ("disk", 3), ("interrupt", 130)):
            with self.subTest(stop=stop):
                code, stop_slice = self.run_main(stop)
                self.assertEqual(code, expected)
                stop_slice.assert_called_once_with("07")

    def test_start_fails(self):
        code, stop_slice = self.run_main(preflight_error=ValueError("no"))
        self.assertEqual(code, 2)
        stop_slice.assert_not_called()


class ExploreRunnerTest(unittest.TestCase):
    """정책별 작업·동시 상한·탐색 로그 보존을 목과 임시 파일로 확인한다."""

    # @brief 탐색 시험 파일을 임시 폴더에 가둔다.
    # @note 우리 시험 (BM04): 계획 시험 표 공통 재료.
    def setUp(self):
        """가짜 실행 파일·정책·회차 폴더를 준비한다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round_dir = os.path.join(self.root, "round07")
        self.exe = self.put("sample.exe", "fake exe")
        self.sha = round_runner.file_sha256(self.exe)
        self.p1 = self.policy("p1")
        self.p2 = self.policy("p2")

    # @brief 파일을 쓰고 절대 경로를 돌려준다.
    # @note 우리 시험 (BM04): 계획 시험 표 공통 재료.
    def put(self, name, text):
        """임시 뿌리 아래 UTF-8 파일 하나를 쓴다."""
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
        return path

    # @brief 정책 메타의 실제 해시를 만든다.
    # @note 우리 시험 (BM04): 계획 시험 표 공통 재료.
    def policy(self, policy_id):
        """규칙 없는 정책 파일과 메타를 만든다."""
        path = self.put(policy_id + ".json", json.dumps({"id": policy_id, "rules": []}))
        return {"id": policy_id, "path": path, "sha256": round_runner.file_sha256(path)}

    # @brief 공용 작업 문맥을 만든다.
    # @note 우리 시험 (BM04): 계획 시험 표 6·9행 재료.
    def context(self, targets, per_sample=1):
        """스케줄러가 쓰는 최소 문맥을 만든다."""
        os.makedirs(self.round_dir, exist_ok=True)
        return {"round_dir": self.round_dir, "targets": targets, "jobs": 3,
                "timeout": 60, "min_free_gb": 0, "per_sample": per_sample}

    # @brief 정책별 Job을 실제 프로세스 없이 만든다.
    # @note 우리 시험 (BM04): 계획 시험 표 7·8행 재료.
    def job(self, policy=None):
        """정책별 작업 폴더를 만들고 Job을 돌려준다."""
        policy = policy or self.p1
        path = os.path.join(self.round_dir, "normal", self.sha, policy["id"])
        os.makedirs(path, exist_ok=True)
        return round_runner.Job("normal", self.exe, self.sha, path, "/sample/sample.exe",
                                None, 0, "2026-01-01T00:00:00Z", policy=policy)

    # @brief 세 칸 목록의 경로와 오류를 확인한다.
    # @note 우리 시험 (BM04): 계획 시험 표 1행.
    def test_read_explore_targets(self):
        """주석·빈 줄은 건너뛰고 잘못된 칸은 거부한다."""
        path = self.put("jobs.txt", "# comment\n\nnormal,relative.exe,relative.json\n")
        self.assertEqual(round_runner.read_explore_targets(path),
                         [("normal", os.path.abspath("relative.exe"), os.path.abspath("relative.json"))])
        for line in ("normal,a", "normal,a,", "unknown,a,p", ",a,p", "normal,a,p,extra"):
            with self.subTest(line=line), self.assertRaisesRegex(ValueError, "bad line"):
                round_runner.read_explore_targets(self.put("jobs.txt", line))

    # @brief id만 검사하고 정책 규칙은 건드리지 않는다.
    # @note 우리 시험 (BM04): 계획 시험 표 2행.
    def test_policy_check(self):
        """이름 범위·JSON 객체·일반 파일을 확인한다."""
        for value in ("t1", "a.b-c_9", "a" * 64):
            path = self.put("valid.json", json.dumps({"id": value, "rules": "unchecked"}))
            self.assertEqual(round_runner.read_policy_id(path), value)
        invalid = [{}, [], {"id": 1}]
        invalid += [{"id": value} for value in ("", "a" * 65, ".", "..", "a/b")]
        for data in invalid:
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "bad policy"):
                round_runner.read_policy_id(self.put("invalid.json", json.dumps(data)))
        for path in (self.put("broken.json", "{"), os.path.join(self.root, "missing"), self.root):
            with self.assertRaisesRegex(ValueError, "bad policy"):
                round_runner.read_policy_id(path)

    # @brief 같은 파일을 여러 정책으로 읽을 때 해시를 캐시한다.
    # @note 우리 시험 (BM04): 계획 시험 표 3행.
    def test_same_job_twice(self):
        """(sha, id)는 전역 중복이며 파일별 해시는 한 번만 센다."""
        line = f"normal,{self.exe},{self.p1['path']}\n"
        path = self.put("jobs.txt", line + line)
        with mock.patch.object(round_runner, "file_sha256", wraps=round_runner.file_sha256) as digest:
            with self.assertRaisesRegex(ValueError, "same sha256"):
                round_runner.check_explore_targets(path)
            self.assertEqual(digest.call_args_list.count(mock.call(self.exe)), 1)
            self.assertEqual(digest.call_args_list.count(mock.call(self.p1["path"])), 1)
        path = self.put("jobs.txt", line + f"normal,{self.exe},{self.p2['path']}\n")
        with mock.patch.object(round_runner, "file_sha256", wraps=round_runner.file_sha256) as digest:
            self.assertEqual(len(round_runner.check_explore_targets(path)), 2)
            self.assertEqual(digest.call_args_list.count(mock.call(self.exe)), 1)
        other = self.put("copy.exe", "fake exe")
        path = self.put("jobs.txt", line + f"malware,{other},{self.p1['path']}\n")
        with self.assertRaisesRegex(ValueError, "same sha256"):
            round_runner.check_explore_targets(path)
        named = self.put(SHA_A + ".exe", "fake exe")
        path = self.put("jobs.txt", f"normal,{named},{self.p1['path']}\n")
        with mock.patch.object(round_runner, "warn") as warn:
            round_runner.check_explore_targets(path)
        warn.assert_called_once_with(f"WARN: file name differs from sha256: {named} ({self.sha})")
        path = self.put("jobs.txt", f"normal,{named}.missing,{self.p1['path']}\n")
        with self.assertRaisesRegex(ValueError, "no target file"):
            round_runner.check_explore_targets(path)

    # @brief 정책 파일은 읽기 전용으로, 작업 폴더만 쓰기로 붙인다.
    # @note 우리 시험 (BM04): 계획 시험 표 4행.
    def test_policy_bind_and_command(self):
        """정책 bind와 명령 인자 순서·기본 명령 호환을 확인한다."""
        job = self.job()
        args, exe = round_runner.build_bwrap_args("/emu", [], [], self.exe, job.sample_dir,
                                                  False, policy=self.p1["path"])
        self.assertIn((self.p1["path"], round_runner.POLICY_BOX_PATH), bind_pairs(args, "--ro-bind"))
        self.assertEqual(bind_pairs(args, "--bind"), [(job.sample_dir, job.sample_dir)])
        inputs = ("/emu", args, exe, job.sample_dir, "none", "07", 1, 2, 60)
        base = round_runner.build_command(*inputs)
        cmd = round_runner.build_command(*inputs, policy_box=round_runner.POLICY_BOX_PATH)
        self.assertEqual(cmd[-6:], ["/emu", "--api=none", "--policy=" + round_runner.POLICY_BOX_PATH,
                                   exe, os.path.join(job.sample_dir, "diag.log"),
                                   os.path.join(job.sample_dir, "events.jsonl")])
        self.assertEqual([arg for arg in cmd if not arg.startswith("--policy=")], base)
        with self.assertRaises(ValueError):
            round_runner.build_bwrap_args("/emu", [], [], self.exe, job.sample_dir, False, policy="/etc")

    # @brief 곁 파일 옵션을 정책 옵션 바로 뒤에 넣는다.
    # @note 우리 시험 (BR05): 계획 시험 표 7행.
    def test_explore_out_command(self):
        """곁 파일 인자를 생략하면 기존 정책 명령과 같다."""
        job = self.job()
        inputs = ("/emu", [], "/sample/a.exe", job.sample_dir, "all", "07", 1, 2, 60)
        policy = round_runner.POLICY_BOX_PATH
        base = round_runner.build_command(*inputs, policy_box=policy)
        self.assertEqual(base, round_runner.build_command(*inputs, policy_box=policy, explore_out=None))
        path = os.path.join(job.sample_dir, round_runner.EXPLORE_BLOCKS_FILE)
        cmd = round_runner.build_command(*inputs, policy_box=policy, explore_out=path)
        index = cmd.index("--policy=" + policy) + 1
        self.assertEqual(cmd[index], "--explore-out=" + path)
        self.assertEqual(cmd[:index] + cmd[index + 1:], base)

    # @brief 상한에 막힌 샘플 뒤에서 다른 샘플을 고른다.
    # @note 우리 시험 (BM04): 계획 시험 표 5행.
    def test_pick_per_sample(self):
        """K가 비면 첫 줄, K가 차면 다음 샘플을 고른다."""
        pending = [("normal", "x", sha, policy) for sha, policy in
                   ((SHA_A, "p1"), (SHA_A, "p2"), (SHA_B, "p1"), (SHA_A, "p3"))]
        busy = round_runner.collections.Counter({SHA_A: 1})
        self.assertEqual(round_runner.pick_pending(pending, busy, 1), 2)
        self.assertEqual(round_runner.pick_pending(pending[1:], busy, 2), 0)
        busy[SHA_B] = 1
        self.assertIsNone(round_runner.pick_pending(pending, busy, 1))
        self.assertEqual(round_runner.pick_pending(pending, busy, None), 0)
        self.assertIsNone(round_runner.pick_pending([], busy, None))

    # @brief 만든 다섯 작업을 목 스케줄러로 거둔다.
    # @note 우리 시험 (BM04): 계획 시험 표 6행 재료.
    def run_cap(self, targets, cap):
        """매 순간의 실행 중 sha를 기록하고 한 작업씩 거둔다."""
        active, started, snapshots = [], [], []

        def start(ctx, set_name, exe, sha, sample_dir, policy=None):
            """실제 실행 대신 sha만 가진 잡을 기록한다."""
            job = type("FakeJob", (), {"sha": sha})()
            active.append(job)
            started.append((sha, policy["id"]))
            snapshots.append(round_runner.collections.Counter(j.sha for j in active))
            return job

        def reap(running, timeout, progress):
            """가장 앞선 잡 하나가 끝난 것으로 처리한다."""
            active.remove(running[0])
            return running[1:]

        with mock.patch.object(round_runner, "start_job", side_effect=start), \
                mock.patch.object(round_runner, "reap", side_effect=reap), \
                mock.patch.object(round_runner.time, "sleep"), \
                mock.patch.object(round_runner, "disk_low", return_value=False):
            self.assertIsNone(round_runner.run_all(self.context(targets, cap), round_runner.Progress(len(targets))))
        return started, snapshots

    # @brief K를 바꿔도 해시 캐시는 유지되고 다섯 작업은 한 번씩 돈다.
    # @note 우리 시험 (BM04): 계획 시험 표 6행.
    def test_run_all_per_sample_cap(self):
        """전체 jobs와 샘플별 K를 동시에 지킨다."""
        other = self.put("other.exe", "other fake exe")
        policies = [self.p1, self.p2, self.policy("p3")]
        lines = [f"normal,{exe},{policy['path']}\n" for exe, selected in
                 ((self.exe, policies), (other, policies[:2])) for policy in selected]
        with mock.patch.object(round_runner, "file_sha256", wraps=round_runner.file_sha256) as digest:
            targets = round_runner.check_explore_targets(self.put("jobs.txt", "".join(lines)))
            for exe in (self.exe, other):
                self.assertEqual(digest.call_args_list.count(mock.call(exe)), 1)
        expected = [(target[2], target[3]["id"]) for target in targets]
        for cap in (1, 2):
            started, snapshots = self.run_cap(targets, cap)
            self.assertCountEqual(started, expected)
            self.assertTrue(all(max(counts.values()) <= cap for counts in snapshots))
            self.assertTrue(all(sum(counts.values()) <= 3 for counts in snapshots))
            if cap == 2:
                self.assertTrue(any(counts[self.sha] == cap for counts in snapshots))

    # @brief 정책 메타 하나만 기존 메타에 더한다.
    # @note 우리 시험 (BM04): 계획 시험 표 7행.
    def test_job_dir_and_meta(self):
        """작업 경로와 정책 메타·키 수를 확인한다."""
        job = self.job()
        meta = round_runner.write_meta(job, 1, 0)
        self.assertEqual(meta["policy"], self.p1)
        self.assertEqual(list(meta["policy"]), ["id", "path", "sha256"])
        self.assertEqual(job.sample_dir, os.path.join(self.round_dir, "normal", self.sha, "p1"))
        with open(os.path.join(job.sample_dir, "meta.json"), encoding="utf-8") as file:
            self.assertEqual(json.load(file), meta)
        job.policy = None
        base = round_runner.write_meta(job, 1, 0)
        self.assertEqual(len(meta), len(base) + 1)
        self.assertNotIn("policy", base)

    # @brief 심은 임시 링크를 따라가지 않고 정책별 이름으로 쓴다.
    # @note 우리 시험 (BM04): 계획 시험 표 8행.
    def test_temp_names_per_policy(self):
        """메타·싸기 임시는 회차 폴더에서 서로 안 겹친다."""
        jobs = [self.job(self.p1), self.job(self.p2)]
        victim = self.put("victim", "untouched")
        seen = []
        for job in jobs:
            for kind, name in (("meta", None), ("pack", "events.jsonl")):
                temp = round_runner.job_temp_path(job, kind, name)
                self.assertEqual(os.path.dirname(temp), self.round_dir)
                self.assertIn(f".{job.policy['id']}.", temp)
                seen.append(temp)
                os.symlink(victim, temp)
            self.put(os.path.relpath(os.path.join(job.sample_dir, "events.jsonl"), self.root), "raw")
            round_runner.write_meta(job, 0, 0)
            proc = mock.Mock()
            with mock.patch.object(round_runner.subprocess, "Popen", return_value=proc):
                round_runner.start_pack(job, "events.jsonl")
            name, _, temp = job.packers.pop()
            self.assertFalse(os.path.islink(temp))
            round_runner.finish_pack(job, name, temp, 0)
        self.assertEqual(len(seen), len(set(seen)))
        with open(victim, encoding="utf-8") as file:
            self.assertEqual(file.read(), "untouched")
        self.assertFalse(any(name.endswith(".tmp") for name in os.listdir(self.round_dir)))

    # @brief 완료 정책은 남기고 끊긴 정책만 비운다.
    # @note 우리 시험 (BM04): 계획 시험 표 9행.
    def test_skip_and_reset_one_policy(self):
        """p2 재시작이 p1 완료 폴더를 건드리지 않는다."""
        first, second = self.job(self.p1), self.job(self.p2)
        round_runner.write_meta(first, 0, 0)
        keep = self.put(os.path.relpath(os.path.join(first.sample_dir, "keep"), self.root), "keep")
        stale = self.put(os.path.relpath(os.path.join(second.sample_dir, "stale"), self.root), "old")
        targets = [("normal", self.exe, self.sha, policy) for policy in (self.p1, self.p2)]
        ctx, progress = self.context(targets), round_runner.Progress(len(targets))
        pending = list(targets)
        out = io.StringIO()
        with mock.patch.object(round_runner, "start_job", return_value=second) as start, \
                mock.patch.object(round_runner, "disk_low", return_value=False), contextlib.redirect_stdout(out):
            self.assertEqual(round_runner.launch_next(ctx, pending, progress), (None, None))
            self.assertEqual(round_runner.launch_next(ctx, pending, progress), (second, None))
        start.assert_called_once_with(ctx, "normal", self.exe, self.sha, second.sample_dir, policy=self.p2)
        self.assertTrue(os.path.isfile(keep))
        self.assertFalse(os.path.exists(stale))
        self.assertEqual(progress.counts["skipped"], 1)
        self.assertIn(f"{self.sha[:12]} p1 skip", out.getvalue())

    # @brief 두 모드가 같은 회차를 덮지 못하게 한다.
    # @note 우리 시험 (BM04): 계획 시험 표 10행.
    def test_round_dir_mode_guard(self):
        """모드 충돌·깨진 기존 JSON은 사전 검사 전에 거부한다."""
        cases = [("run", '{"mode":"explore"}'), ("explore", '{}'),
                 ("explore", '{'), ("explore", '[]')]
        for command, content in cases:
            path = self.put("round07/runner.json", content)
            argv = [command, "--round", "07", "--emulator", self.exe,
                    "--targets", "unused", "--out-root", self.root]
            with mock.patch.object(round_runner, "preflight") as preflight, \
                    mock.patch.object(round_runner.os, "nice") as nice, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(round_runner.main(argv), round_runner.EXIT_START)
            preflight.assert_not_called()
            nice.assert_not_called()
            with open(path, encoding="utf-8") as file:
                self.assertEqual(file.read(), content)
        round_runner.check_round_mode(self.round_dir, None)
        self.put("round07/runner.json", '{"mode":"explore"}')
        round_runner.check_round_mode(self.round_dir, round_runner.MODE_EXPLORE)

    # @brief cmd_explore를 외부 프로그램 없이 호출한다.
    # @note 우리 시험 (BM04): 계획 시험 표 11행 재료.
    def command(self, stop):
        """실행·사전 검사·레포 조회를 목으로 바꾸고 runner.json을 읽는다."""
        setup = {"emulator": self.exe, "system32": "s", "nls": "n", "targets": [], "libs": [],
                 "sizes": {"mem": 1, "mem_total": 2, "log_max": 3}}
        argv = ["explore", "--round", "07", "--emulator", self.exe,
                "--targets", "unused", "--out-root", self.root, "--per-sample", "2"]
        with mock.patch.object(round_runner, "preflight", return_value=setup), \
                mock.patch.object(round_runner, "run_all", return_value=stop) as run_all, \
                mock.patch.object(round_runner.os, "nice"), \
                mock.patch.object(round_runner, "repo_state", return_value=(None, None)), \
                mock.patch.object(round_runner, "stop_round_slice") as stop_slice, \
                contextlib.redirect_stdout(io.StringIO()):
            code = round_runner.main(argv)
        stop_slice.assert_called_once_with("07")
        self.assertEqual(run_all.call_args.args[0]["per_sample"], 2)
        with open(os.path.join(self.round_dir, "runner.json"), encoding="utf-8") as file:
            info = json.load(file)
        return code, info

    # @brief 정상·디스크·중단의 종료와 CLI 검사를 확인한다.
    # @note 우리 시험 (BM04): 계획 시험 표 11행.
    def test_cmd_explore(self):
        """탐색 설정을 기록하고 모든 종료에서 slice를 한 번 멈춘다."""
        for stop, expected in ((None, 0), ("disk", 3), ("interrupt", 130)):
            code, info = self.command(stop)
            self.assertEqual(code, expected)
            self.assertEqual((info["mode"], info["per_sample"]), ("explore", 2))
            self.assertEqual(info["stop_reason"], stop)
        for value in ("0", "-1", "bad"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                round_runner.main(["explore", "--round", "07", "--emulator", self.exe,
                                   "--targets", "unused", "--per-sample", value])
            self.assertEqual(error.exception.code, 2)


class PackTest(unittest.TestCase):
    """끝난 로그 싸기와 원문 보존 (368a)."""

    setUp = BoxFileTest.setUp
    limit_time = BoxFileTest.limit_time
    plant = BoxFileTest.plant
    tmp_names = BoxFileTest.tmp_names

    # @brief 끝났거나 아직 도는 진짜 자식으로 잡을 만든다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②·⑦·⑧ 재료.
    def job(self, command=("true",)):
        """진짜 자식을 띄우고 종료·정리까지 맡긴 잡."""
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        if command == ("true",):
            proc.wait()
        job = round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                               proc=proc, start_mono=time.monotonic(), start_utc="2026-01-01T00:00:00Z")
        self.addCleanup(round_runner.kill_all, [job])
        return job

    # @brief 원문 바이트를 샘플 폴더에 쓴다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②~⑧ 재료.
    def write_raw(self, name, data):
        """글로 바꾸지 않고 원문을 쓴다."""
        with open(os.path.join(self.sample_dir, name), "wb") as file:
            file.write(data)

    # @brief 잡을 거둘 때까지 기다리되 멈춤에 상한을 둔다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②~⑦ 공통 확인.
    def drain(self, job, timeout=30):
        """반복 reap 의 잡음을 잡고 표준 오류 글을 돌려준다."""
        self.limit_time()
        err = io.StringIO()
        running = [job]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            while running:
                running = round_runner.reap(running, timeout, round_runner.Progress(1))
                if running:
                    time.sleep(0.01)
        return err.getvalue()

    # @brief 마지막에 쓴 meta 를 읽는다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②~⑦ 크기·종료 확인.
    def meta(self):
        """샘플 meta.json 을 읽는다."""
        with open(os.path.join(self.sample_dir, "meta.json"), encoding="utf-8") as file:
            return json.load(file)

    # @brief 압축 결과가 일반 파일이고 원문과 같은지 본다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②·③·⑤·⑦ 왕복 확인.
    def assert_packed(self, name, data):
        """진짜 zstd 로 풀어 바이트를 비교하고 압축 크기를 돌려준다."""
        path = os.path.join(self.sample_dir, name)
        info = os.lstat(path + ".zst")
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertFalse(os.path.lexists(path))
        done = subprocess.run(["zstd", "-dc", path + ".zst"], stdout=subprocess.PIPE, check=True)
        self.assertEqual(done.stdout, data)
        return info.st_size

    # @brief 압축을 건너뛰거나 실패한 events 크기를 본다.
    # @note 우리 시험 (368a): 계획 완료 기준 ③·④·⑥ null 확인.
    def assert_not_packed(self, meta, name, size=None):
        """압축 파일 없음과 meta 의 원문·압축 크기를 확인한다."""
        key = "events" if name == "events.jsonl" else "diag"
        self.assertFalse(os.path.lexists(os.path.join(self.sample_dir, name + ".zst")))
        self.assertEqual(meta[key + "_bytes"], size)
        self.assertIsNone(meta[key + "_zst_bytes"])

    # @brief 기본 로그 한도가 prlimit 에 2 GiB 로 전달된다.
    # @note 우리 시험 (368a): 계획 완료 기준 ①.
    def test_default_log_max(self):
        """실제 파서의 기본값과 명령줄 바이트 한도."""
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers()
        round_runner.add_run_parser(subparsers)
        round_runner.add_explore_parser(subparsers)
        args = parser.parse_args(["run", "--round", "01", "--emulator", "e", "--targets", "t"])
        self.assertEqual(args.log_max, "2G")
        self.assertEqual(args.out_root, "lab/runs")
        self.assertEqual(parser.parse_args(["explore", "--round", "01", "--emulator", "e", "--targets", "t"])
                         .out_root, "lab/runs/explore")
        cmd = round_runner.build_command("e", [], "/sample/a.exe", self.sample_dir, "none", "01",
                                         1, round_runner.parse_size(args.log_max), 60)
        self.assertEqual(cmd[1], f"--fsize={2 * 1024 ** 3}")

    # @brief 줄 끝·UTF-8 여부와 상관없이 원문 바이트를 보존한다.
    # @note 우리 시험 (368a): 계획 완료 기준 ②.
    def test_pack_round_trip(self):
        """로그 둘을 싸고 meta 의 원문·압축 크기 넷을 확인한다."""
        logs = {"events.jsonl": b'{"event":"x"}\n\xff\xfe', "diag.log": b"diagnostic\n" * 17}
        for name, data in logs.items():
            self.write_raw(name, data)
        self.assertEqual(self.drain(self.job()), "")
        meta = self.meta()
        for name, data in logs.items():
            key = "events" if name == "events.jsonl" else "diag"
            self.assertEqual(meta[key + "_bytes"], len(data))
            self.assertEqual(meta[key + "_zst_bytes"], self.assert_packed(name, data))
        self.assertIsInstance(meta["pack_s"], (int, float))
        self.assertEqual(self.tmp_names(), [])

    # @brief 정책 작업만 블록 곁 파일을 싼다.
    # @note 우리 시험 (BR05): 계획 시험 표 8행.
    def test_explore_packs_blocks(self):
        """정책이 없으면 곁 파일 원문을 그대로 둔다."""
        name = round_runner.EXPLORE_BLOCKS_FILE
        data = b"exe +0x10 a.exe\nanon 0x2a0000\n"
        self.write_raw(name, data)
        self.assertEqual(self.drain(self.job()), "")
        path = os.path.join(self.sample_dir, name)
        with open(path, "rb") as file:
            self.assertEqual(file.read(), data)
        self.assertFalse(os.path.lexists(path + ".zst"))
        self.sample_dir = os.path.join(self.sample_dir, "empty")
        os.makedirs(self.sample_dir)
        self.write_raw(name, data)
        job = self.job()
        job.policy = {"id": "empty", "path": os.path.join(self.root, "empty.json"), "sha256": SHA_A}
        self.assertEqual(self.drain(job), "")
        self.assert_packed(name, data)

    # @brief 원문 링크는 열지 않고 일반 diag 만 싼다.
    # @note 우리 시험 (368a): 계획 완료 기준 ③.
    def test_pack_skips_link(self):
        """링크 대상이 바뀌지 않고 events 크기는 null."""
        self.plant("events.jsonl")
        data = b"diag\n"
        self.write_raw("diag.log", data)
        self.assertEqual(self.drain(self.job()), "")
        with open(self.victim, "rb") as file:
            self.assertEqual(file.read(), b"maxrss_kb=999\n")
        self.assert_not_packed(self.meta(), "events.jsonl")
        self.assert_packed("diag.log", data)

    # @brief FIFO 를 읽다 기다리지 않는다.
    # @note 우리 시험 (368a): 계획 완료 기준 ④.
    def test_pack_skips_fifo(self):
        """FIFO 원문은 싸지 않고 크기를 null 로 적는다."""
        os.mkfifo(os.path.join(self.sample_dir, "events.jsonl"))
        self.assertEqual(self.drain(self.job()), "")
        self.assert_not_packed(self.meta(), "events.jsonl")

    # @brief 결과·옛 임시에 심은 링크를 따라 쓰지 않는다.
    # @note 우리 시험 (368a): 계획 완료 기준 ⑤.
    def test_pack_over_planted_links(self):
        """victim 을 보존하고 결과 이름을 일반 압축 파일로 바꾼다."""
        data = b"events\xff\xfe"
        self.write_raw("events.jsonl", data)
        self.plant("events.jsonl.zst")
        temp = os.path.join(self.round_dir, f".pack.normal.{SHA_A}.events.jsonl.tmp")
        os.symlink(self.victim, temp)
        self.assertEqual(self.drain(self.job()), "")
        with open(self.victim, "rb") as file:
            self.assertEqual(file.read(), b"maxrss_kb=999\n")
        self.assert_packed("events.jsonl", data)
        self.assertEqual(self.tmp_names(), [])

    # @brief 종료 실패·실행 실패면 원문 둘과 meta 를 남긴다.
    # @note 우리 시험 (368a): 계획 완료 기준 ⑥.
    def test_pack_command_fails(self):
        """싸개가 실패해도 원문 바이트는 지우지 않는다."""
        logs = {"events.jsonl": b"event\xff", "diag.log": b"diag\n"}
        commands = (("false",), (os.path.join(self.root, "no-such-zstd"),))
        for index, command in enumerate(commands):
            with self.subTest(command=command):
                self.sample_dir = os.path.join(self.round_dir, "normal", str(index))
                os.makedirs(self.sample_dir)
                for name, data in logs.items():
                    self.write_raw(name, data)
                with mock.patch.object(round_runner, "PACK_CMD", command):
                    err = self.drain(self.job())
                self.assertEqual(sum("not packed" in line for line in err.splitlines()), len(logs))
                meta = self.meta()
                for name, data in logs.items():
                    with open(os.path.join(self.sample_dir, name), "rb") as file:
                        self.assertEqual(file.read(), data)
                    self.assert_not_packed(meta, name, len(data))
                self.assertEqual(self.tmp_names(), [])

    # @brief 시간 끝으로 죽인 에뮬레이터의 로그도 싼다.
    # @note 우리 시험 (368a): 계획 완료 기준 ⑦.
    def test_reap_timeout_packs(self):
        """에뮬레이터만 시간 제한하고 압축 뒤 종료 정보를 남긴다."""
        data = b"partial event\xff"
        self.write_raw("events.jsonl", data)
        job = self.job(("sleep", "30"))
        self.assertEqual(self.drain(job, timeout=0), "")
        meta = self.meta()
        self.assertEqual(meta["signal"], signal.SIGKILL)
        self.assertTrue(meta["timed_out"])
        self.assertIsInstance(meta["pack_s"], (int, float))
        self.assertEqual(meta["events_bytes"], len(data))
        self.assert_packed("events.jsonl", data)

    # @brief 중단하면 살아 있는 싸개도 죽이고 임시를 지운다.
    # @note 우리 시험 (368a): 계획 완료 기준 ⑧.
    def test_kill_all_kills_packer(self):
        """압축 중 meta 는 없고 중단 뒤 원문은 남는다."""
        data = b"keep raw\xff"
        self.write_raw("events.jsonl", data)
        job = self.job()
        self.limit_time()
        with mock.patch.object(round_runner, "PACK_CMD", ("sleep", "30")):
            self.assertEqual(round_runner.reap([job], 0, round_runner.Progress(1)), [job])
        self.assertFalse(round_runner.meta_done(self.sample_dir))
        self.assertEqual(len(job.packers), 1)
        packer = job.packers[0][1]
        round_runner.kill_all([job])
        self.assertEqual(packer.returncode, -signal.SIGKILL)
        self.assertFalse(round_runner.meta_done(self.sample_dir))
        self.assertEqual(self.tmp_names(), [])
        with open(os.path.join(self.sample_dir, "events.jsonl"), "rb") as file:
            self.assertEqual(file.read(), data)

    # @brief 자손이 남는 셸 잡을 띄우고 세션 전체를 정리한다.
    # @note 우리 시험 (369a): 계획 시험 표 1·2행 재료.
    def box_job(self, script, *args):
        """셸 인자로 경로를 넘기는 새 세션 잡."""
        proc = subprocess.Popen(["sh", "-c", script, "sh", *args],
                                stdin=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(proc.wait)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        job = round_runner.Job("normal", "/x/a.exe", SHA_A, self.sample_dir, "/sample/a.exe",
                               proc=proc, start_mono=time.monotonic(), start_utc="2026-01-01T00:00:00Z")
        self.addCleanup(round_runner.kill_all, [job])

        def kill_group():
            """남은 자손을 같은 세션의 프로세스 그룹으로 정리한다."""
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        self.addCleanup(kill_group)
        return job

    # @brief 자손의 늦은 쓰기까지 기다린 뒤 크기를 재고 싼다.
    # @note 우리 시험 (369a): 계획 시험 표 1행.
    def test_reap_timeout_waits_box_tree(self):
        """늦은 바이트와 meta 크기를 보존하고 pidfd를 닫는다."""
        self.write_raw("events.jsonl", b"early\n")
        before = len(os.listdir("/proc/self/fd"))
        job = self.box_job('(sleep 0.3; printf late >> "$1") & exec sleep 30',
                           os.path.join(self.sample_dir, "events.jsonl"))
        time.sleep(0.1)
        err = self.drain(job, timeout=0)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        data = b"early\n" + b"late"
        self.assertEqual(err, "")
        meta = self.meta()
        self.assertEqual(meta["events_bytes"], len(data))
        self.assert_packed("events.jsonl", data)
        self.assertEqual(meta["signal"], signal.SIGKILL)
        self.assertTrue(meta["timed_out"])

    # @brief 기다림 상한이면 경고 한 줄 뒤 meta를 쓴다.
    # @note 우리 시험 (369a): 계획 시험 표 2행.
    def test_reap_timeout_box_wait_limit(self):
        """자손이 살아 있어도 상한 뒤 진행하고 pidfd를 닫는다."""
        before = len(os.listdir("/proc/self/fd"))
        job = self.box_job('(sleep 30) & exec sleep 30')
        time.sleep(0.1)
        with mock.patch.object(round_runner, "BOX_EXIT_WAIT_SECONDS", 0.2):
            err = self.drain(job, timeout=0)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        lines = err.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("WARN: box processes still alive after kill: "))
        self.assertIn(self.sample_dir, lines[0])
        self.assertTrue(round_runner.meta_done(self.sample_dir))
        meta = self.meta()
        self.assertTrue(meta["timed_out"])
        self.assertEqual(meta["signal"], signal.SIGKILL)


class LogReadTest(unittest.TestCase):
    """압축 로그 읽기와 자원 정리 (368b)."""

    setUp = BoxFileTest.setUp
    limit_time = BoxFileTest.limit_time
    plant = BoxFileTest.plant

    # @brief 진짜 zstd로 시험 로그를 만든다.
    # @note 우리 시험 (368b): 계획 완료 기준 ①~⑤ 재료.
    def packed(self, data, name="events.jsonl.zst"):
        """원문을 압축해 쓰고 경로를 준다."""
        path = os.path.join(self.sample_dir, name)
        packed = subprocess.run(round_runner.PACK_CMD, input=data, stdout=subprocess.PIPE, check=True).stdout
        with open(path, "wb") as file:
            file.write(packed)
        return path

    # @brief 줄 끝과 인코딩을 바꾸지 않는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ①.
    def test_zst_only_same_bytes(self):
        """원문 이름과 압축 이름 모두 같은 바이트를 읽는다."""
        data = b"first\nlast\xff\xfe"
        path = self.packed(data)
        for source in (path[:-4], path):
            with round_runner.open_box_log(source) as file:
                self.assertEqual(b"".join(file), data)

    # @brief 원문 이름이 있으면 압축으로 넘어가지 않는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ②.
    def test_raw_name_wins(self):
        """일반 원문을 우선하고 원문 링크는 거부한다."""
        path = self.packed(b"packed")[:-4]
        data = b"raw\xff"
        with open(path, "wb") as file:
            file.write(data)
        with round_runner.open_box_log(path) as file:
            self.assertEqual(b"".join(file), data)
        os.unlink(path)
        self.plant("events.jsonl")
        self.assertIsNone(round_runner.open_box_log(path))

    # @brief 링크와 기다리는 파일을 열지 않는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ③.
    def test_zst_not_regular(self):
        """압축 이름의 링크·FIFO·폴더를 모두 거부한다."""
        self.limit_time()
        for name, make in (("link.zst", self.plant), ("fifo.zst", lambda n: os.mkfifo(
                os.path.join(self.sample_dir, n))), ("dir.zst", lambda n: os.mkdir(
                os.path.join(self.sample_dir, n)))):
            make(name)
            self.assertIsNone(round_runner.open_box_log(os.path.join(self.sample_dir, name)))

    # @brief 풀기 실패를 별도 예외로 알리고 fd를 닫는다.
    # @note 우리 시험 (368b): 계획 완료 기준 ④.
    def test_unpack_errors(self):
        """잘린 압축과 없는 풀개는 OSError가 아닌 예외다."""
        path = self.packed(b"event\n" * 100)
        with open(path, "rb+") as file:
            file.truncate(os.fstat(file.fileno()).st_size - 3)
        before = len(os.listdir("/proc/self/fd"))
        for command in (round_runner.UNPACK_CMD, (os.path.join(self.root, "no-such-zstd"),)):
            with mock.patch.object(round_runner, "UNPACK_CMD", command):
                with self.assertRaises(round_runner.LogUnpackError) as caught:
                    with round_runner.open_box_log(path) as file:
                        b"".join(file)
            self.assertNotIsInstance(caught.exception, OSError)
            self.assertEqual(caught.exception.args[0], path)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    # @brief 되감기와 중간 종료 때 풀개를 거둔다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑤.
    def test_seek_and_close(self):
        """두 번 읽기와 파이프가 찬 자식 종료를 확인한다."""
        self.limit_time()
        data = b"line\n" * (4 * 1024 * 1024 // 5)
        path = self.packed(data, "diag.log.zst")
        with round_runner.open_box_log(path) as file:
            self.assertIsNone(file.proc)
            self.assertEqual(file.seek(0), 0)
            self.assertEqual(b"".join(file), data)
            self.assertEqual(file.seek(0), 0)
            self.assertEqual(b"".join(file), data)
            with self.assertRaises(io.UnsupportedOperation):
                file.seek(1)
            file.seek(0)
            iterator = iter(file)
            next(iterator)
            proc = file.proc
            file.close()
            self.assertIsNotNone(proc.poll())
            file.close()


class EventUnfolderTest(unittest.TestCase):
    """502: 바이트 보존, 되감기, 깨진 repeat와 명령 종료를 확인한다."""

    @staticmethod
    def line(seq, kind="api_call", link="chain", value=None):
        value = seq if value is None else value
        return (f'{{"seq":{seq},"ev":"{kind}","pid":"0x1","tid":"0x2",'
                f'"{link}":{value},"fn":"f"}}').encode()

    @staticmethod
    def repeat(seq, period, count):
        return (f'{{"seq":{seq},"ev":"repeat","pid":"0x1","tid":"0x2",'
                f'"period":{period},"lines":{count}}}').encode()

    def test_api_pair_and_chain(self):
        unfolder = round_runner.EventUnfolder()
        first = self.line(0)
        second = self.line(1, "api_ret", "call", 0)
        self.assertEqual(list(unfolder.feed(first)), [first])
        self.assertEqual(list(unfolder.feed(second)), [second])
        self.assertEqual(list(unfolder.feed(self.repeat(2, 2, 4))),
                         [self.line(2), self.line(3, "api_ret", "call", 2),
                          self.line(4), self.line(5, "api_ret", "call", 4)])

    def test_two_caps(self):
        unfolder = round_runner.EventUnfolder()
        list(unfolder.feed(self.line(0)))
        for start in (1, 4097):
            self.assertEqual(list(unfolder.feed(self.repeat(start, 1, 4096))),
                             [self.line(seq) for seq in range(start, start + 4096)])
        self.assertEqual(len(unfolder.history), 4096)

    def test_maximum_period(self):
        unfolder = round_runner.EventUnfolder()
        for seq in range(4096):
            list(unfolder.feed(self.line(seq)))
        self.assertEqual(list(unfolder.feed(self.repeat(4096, 4096, 3))),
                         [self.line(seq) for seq in range(4096, 4099)])

    def test_invalid_and_insufficient(self):
        unfolder = round_runner.EventUnfolder()
        for line in (self.repeat(0, 1, 2), self.repeat(0, 0, 2),
                     self.repeat(0, 4097, 2), self.repeat(0, 1, 0), self.repeat(0, 1, 2)[:-1]):
            self.assertEqual(list(unfolder.feed(line)), [line])
        self.assertEqual(len(unfolder.history), 0)

    def test_raw_packed_seek_and_diag(self):
        data = self.line(0) + b"\n" + self.repeat(1, 1, 2) + b"\n" + b"broken"
        expected = b"\n".join(self.line(i) for i in range(3)) + b"\nbroken"
        with tempfile.TemporaryDirectory() as folder:
            for packed in (False, True):
                name = "other.jsonl" + (".zst" if packed else "")
                path = os.path.join(folder, name)
                payload = subprocess.run(round_runner.PACK_CMD, input=data, capture_output=True,
                                         check=True).stdout if packed else data
                with open(path, "wb") as file:
                    file.write(payload)
                with round_runner.open_box_log(path) as file:
                    for _ in range(2):
                        self.assertEqual(b"".join(file), expected)
                        self.assertEqual(file.seek(0), 0)
                    with self.assertRaises(io.UnsupportedOperation):
                        file.seek(1)
                    self.assertGreaterEqual(file.fileno(), 0)
                file.close()
            path = os.path.join(folder, "diag.log")
            with open(path, "wb") as file:
                file.write(data)
            with round_runner.open_box_log(path) as file:
                self.assertEqual(b"".join(file), data)
            with round_runner.open_box_log(path, unfold=True) as file:
                self.assertEqual(b"".join(file), expected)

    def test_unfold_command(self):
        stdout, stderr = mock.Mock(), io.StringIO()
        stdout.buffer = io.BytesIO()
        data = self.line(0) + b"\n" + self.repeat(1, 1, 1) + b"\n"
        with mock.patch.object(round_runner.sys, "stdout", stdout), contextlib.redirect_stderr(stderr):
            with mock.patch.object(round_runner, "open_box_log", return_value=round_runner.UnfoldedLog(io.BytesIO(data))):
                self.assertEqual(round_runner.main(["unfold", "dummy"]), 0)
            self.assertEqual(stdout.buffer.getvalue(), self.line(0) + b"\n" + self.line(1) + b"\n")
            with mock.patch.object(round_runner, "open_box_log", return_value=None):
                self.assertEqual(round_runner.main(["unfold", "missing"]), 2)
            with mock.patch.object(round_runner, "open_box_log", side_effect=round_runner.LogUnpackError("bad")):
                self.assertEqual(round_runner.main(["unfold", "bad"]), 1)
            with mock.patch.object(round_runner, "open_box_log", side_effect=BrokenPipeError):
                self.assertEqual(round_runner.main(["unfold", "pipe"]), 1)


class FolderTargetsTest(unittest.TestCase):
    """폴더 묶음 추가와 CSV 묶음의 독립성을 확인한다 (422)."""

    # @brief 공용 set 차례와 두 샘플 경로를 확인한다.
    # @note 우리 시험 (431): 공용 set 차례와 두 샘플 경로를 확인한다.
    def test_shared_sets_and_paths(self):
        """공용 set 차례와 두 샘플 경로를 확인한다."""

        self.assertEqual(round_runner.ALL_SETS, round_runner.SET_ORDER + ("pfuzzer",))
        self.assertEqual(round_runner.samples_dir("root", "malware_x86"),
                         os.path.join("root", "MalwareSamples2", "samples"))
        self.assertEqual(round_runner.samples_dir("root", "pfuzzer"), os.path.join("root", "pfuzzer"))
        with self.assertRaises(KeyError):
            round_runner.samples_dir("root", "unknown")


    def setUp(self):
        """TMPDIR 아래 폴더 묶음을 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.folder = os.path.join(self.root, "pfuzzer")
        os.mkdir(self.folder)
        for sha in (SHA_B, SHA_A):
            with open(os.path.join(self.folder, sha + ".exe"), "w", encoding="utf-8"):
                pass

    def test_folder_targets(self):
        """이름·파일 종류·정렬·상한·다음 부름의 새 파일을 확인한다."""
        for name in ("failed_hashes.txt", SHA_D.upper() + ".exe"):
            with open(os.path.join(self.folder, name), "w", encoding="utf-8"):
                pass
        os.mkdir(os.path.join(self.folder, SHA_E + ".exe"))
        os.symlink(SHA_A + ".exe", os.path.join(self.folder, SHA_D + ".exe"))
        expected = [("pfuzzer", os.path.join(self.folder, sha + ".exe")) for sha in (SHA_A, SHA_B)]
        self.assertEqual(round_runner.folder_targets(self.root, "pfuzzer"), expected)
        self.assertEqual(round_runner.folder_targets(self.root, "pfuzzer", 1), expected[:1])
        with open(os.path.join(self.folder, SHA_C + ".exe"), "w", encoding="utf-8"):
            pass
        self.assertEqual(len(round_runner.folder_targets(self.root, "pfuzzer")), 3)

    def test_targets_set(self):
        """회차·CSV 없이 폴더 목록을 출력하고 round는 무시한다."""
        for extra in ([], ["--round", "22"]):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = round_runner.main(["targets", "--set", "pfuzzer", "--samples-root", self.root,
                                          "--csv", "not-read", "--first-per-set", "1"] + extra)
            self.assertEqual(code, 0)
            self.assertEqual(output.getvalue(), f"pfuzzer,{self.folder}/{SHA_A}.exe\n")

    def test_targets_rejected(self):
        """match 병용·선택 누락·없는 폴더는 경고와 2를 돌려준다."""
        for args in (["--set", "pfuzzer", "--match", "*"], [],
                     ["--set", "pfuzzer", "--samples-root", os.path.join(self.root, "missing")]):
            with contextlib.redirect_stderr(io.StringIO()) as error:
                self.assertEqual(round_runner.main(["targets"] + args), 2)
            self.assertTrue(error.getvalue().startswith("round_runner:"))

    def test_read_folder_set(self):
        """기준·탐색 작업 목록 모두 새 set을 받는다."""
        path = write_temp(self, "pfuzzer,example.exe\n", "targets.txt")
        self.assertEqual(round_runner.read_targets(path), [("pfuzzer", os.path.abspath("example.exe"))])
        path = write_temp(self, "pfuzzer,example.exe,policy.json\n", "explore.txt")
        self.assertEqual(round_runner.read_explore_targets(path),
                         [("pfuzzer", os.path.abspath("example.exe"), os.path.abspath("policy.json"))])


class ImagePathBoxTest(unittest.TestCase):
    """정책의 통째 exe 경로에 맞춰 상자 안 이름만 고르는지 확인한다."""

    # @brief 정책 유무에 따른 상자 인자를 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — g 공통 입력
    def build(self, policy=None, keep_exe_dir=False):
        """BoxTest와 같은 가짜 경로에 정책만 더한다."""
        return round_runner.build_bwrap_args(BoxTest.EMU, BoxTest.LIBS,
                                             round_runner.dump_mounts(BoxTest.DUMP, BoxTest.DUMP),
                                             BoxTest.EXE, BoxTest.OUT, keep_exe_dir, policy=policy)

    # @brief 정책 파일을 쓴다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — g 공통 입력
    def write_policy(self, path, rules):
        """정책 이름을 고정하고 규칙만 바꿔 쓴다."""
        with open(path, "w", encoding="utf-8") as file:
            json.dump(dict(id="p", rules=rules), file)

    # @brief image_path 꼬리로 샘플 파일만 붙인다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — g
    def test_image_path_box_name(self):
        """이름 변경과 정책 bind 및 안전하지 않은 꼬리 거부를 확인한다."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            rule = dict(syscall="", target="", nth=0, op="image_path", world="C:\\Temp\\ygjrvfj.exe")
            self.write_policy(path, [rule])
            args, exe = self.build(path)
            self.assertEqual(exe, "/sample/ygjrvfj.exe")
            triples = [args[i:i + 3] for i, word in enumerate(args) if word == "--ro-bind"]
            self.assertIn(["--ro-bind", BoxTest.EXE, exe], triples)
            self.assertIn(["--ro-bind", path, round_runner.POLICY_BOX_PATH], triples)
            with self.assertRaisesRegex(ValueError, "image_path needs the sample alone"):
                self.build(path, keep_exe_dir=True)
            for world in ("C:\\Temp\\", "C:\\Temp\\a/b.exe", "C:\\Temp\\.", "C:\\Temp\\..", "C:\\Temp\\a\0b"):
                self.write_policy(path, [dict(rule, world=world)])
                self.assertIsNone(round_runner.policy_image_name(path))

    # @brief 통째 경로 규칙이 없으면 기존 상자 인자가 유지된다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — g
    def test_image_path_default_unchanged(self):
        """같은 정책 경로의 빈 규칙·일반 규칙·깨진 파일·없는 파일을 비교한다."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            self.write_policy(path, [])
            outputs = [self.build(path)]
            self.write_policy(path, [dict(syscall="NtOpenFile", op="fail")])
            outputs.append(self.build(path))
            with open(path, "w", encoding="utf-8") as file:
                file.write("{")
            outputs.append(self.build(path))
            os.unlink(path)
            outputs.append(self.build(path))
            for args, exe in outputs:
                self.assertEqual((args, exe), outputs[0])
                self.assertEqual(exe, "/sample/abc.exe")
                triples = [args[i:i + 3] for i, word in enumerate(args) if word == "--ro-bind"]
                self.assertIn(["--ro-bind", BoxTest.EXE, exe], triples)
        self.assertEqual(self.build(), BoxTest().build())


if __name__ == "__main__":
    unittest.main()
