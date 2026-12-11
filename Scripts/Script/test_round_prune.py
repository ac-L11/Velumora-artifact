#!/usr/bin/env python3
"""round_prune 시험 — 임시 폴더에 가짜 레포를 만들어 --repo 로 준다 (진짜 lab/·build/ 는 안 읽음).

python3 -B -m unittest discover -s Script -p 'test_round_prune.py' -v
계획 = _workspace/00_planner/228_round-prune.md "완료 기준" 2 (rounds 9 · builds 6).
갈래 시험 계획 = _workspace/00_planner/361_prune-lanes.md "완료 기준" (LaneTest 5) — 임시 폴더 git init · worktree add.
글자 꼬리 시험 계획 = _workspace/00_planner/362_build-names.md "완료 기준" (BuildsTest 2).
"""

import contextlib
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_prune  # noqa: E402


def sha(char):
    """가짜 샘플 이름 (한 글자 64 번)."""
    return char * 64


SHA_A, SHA_B, SHA_C = sha("a"), sha("b"), sha("c")
SHA_D, SHA_E, SHA_F, SHA_G = sha("d"), sha("e"), sha("f"), sha("0")
SHA_P, SHA_Q, SHA_H, SHA_R = sha("1"), sha("2"), sha("3"), sha("4")
SHA_S1, SHA_S2, SHA_L = "ab" * 6 + "1" * 52, "ab" * 6 + "2" * 52, sha("9")
SAMPLE_FILES = {"events.jsonl": 101, "diag.log": 37, "meta.json": 11,
                "time.txt": 5, "stdout.txt": 7, "stderr.txt": 3}
DAY = 24 * 60 * 60


def write(path, data):
    """파일 만들기 (부모 폴더도)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(data)


def make_sample(set_dir, name, bump=0):
    """샘플 폴더 하나 (파일마다 다른 길이) → events.jsonl·diag.log 길이 합."""
    for file_name, length in SAMPLE_FILES.items():
        write(os.path.join(set_dir, name, file_name), "x" * (length + bump))
    return SAMPLE_FILES["events.jsonl"] + SAMPLE_FILES["diag.log"] + 2 * bump


def snapshot(root):
    """뿌리 아래 모든 마디 (링크 안 따라감) → {상대경로: (종류, 크기, sha256 또는 링크 글)}."""
    result = {}
    for top, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = os.path.join(top, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                result[rel] = ("link", 0, os.readlink(path))
            elif os.path.isdir(path):
                result[rel] = ("dir", 0, "")
            else:
                with open(path, "rb") as handle:
                    data = handle.read()
                result[rel] = ("file", len(data), hashlib.sha256(data).hexdigest())
    return result


def age_tree(root, seconds=DAY):
    """모든 마디 mtime 을 seconds 전으로 — 아래에서 위로 (링크는 링크 자체)."""
    stamp = time.time() - seconds
    for top, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        for name in filenames + dirnames:
            os.utime(os.path.join(top, name), (stamp, stamp), follow_symlinks=False)
    os.utime(root, (stamp, stamp), follow_symlinks=False)


def run(argv):
    """main 을 직접 부름 → (종료, 표준 출력, 표준 오류)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = round_prune.main(argv)
    return code, out.getvalue(), err.getvalue()


def last_line(text):
    """출력 끝 한 줄."""
    return text.strip().split("\n")[-1]


def table_row(text, first):
    """첫 칸이 first 인 표 줄의 칸 목록."""
    for line in text.split("\n"):
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells[0] == first:
            return cells
    return None


class RoundsTest(unittest.TestCase):
    """rounds 하위 명령 (계획 228 B)."""

    def setUp(self):
        """임시 폴더 = 바깥 + 가짜 레포."""
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        self.runs = os.path.join(self.repo, "lab", "runs")
        self.outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(self.outside)

    def tearDown(self):
        """임시 폴더 지움."""
        self.tmp.cleanup()

    def make_repo(self, report=True, reps=True):
        """기본 가짜 레포 — round01 (A 회차 글 · B r01 줄 · C 없음) · round02 · round03 → C 바이트."""
        r01 = os.path.join(self.runs, "round01")
        make_sample(os.path.join(r01, "malware"), SHA_A, 1)
        make_sample(os.path.join(r01, "normal"), SHA_B, 2)
        c_bytes = make_sample(os.path.join(r01, "malware"), SHA_C, 3)
        for name in ("classify.csv", "runner.json", "targets_all.txt", "old_213/x.jsonl", "old_213/events.jsonl"):
            write(os.path.join(r01, name), name)
        make_sample(os.path.join(self.runs, "round02", "malware"), SHA_D, 4)
        make_sample(os.path.join(self.runs, "round03", "normal"), SHA_E, 5)
        if report:
            text = f"| {SHA_A[:12]} (앞 12) | malware | x |\n" if reps else "| 없음 |\n"
            write(os.path.join(self.repo, "_workspace", "04_qa", "900_round01.md"), text)
        if reps:
            write(os.path.join(self.repo, "_workspace", "00_planner", "901_note.md"),
                  f"앞 줄\nr01 {SHA_B[:12]} seq 1 ~ 2 — 메모\n")
        write(os.path.join(self.repo, "other", "events.jsonl"), "o")
        write(os.path.join(self.repo, "_workspace", "x", "events.jsonl"), "w")
        write(os.path.join(self.repo, "build", "r1_c1", "events.jsonl"), "b")
        return c_bytes

    def sample_path(self, round_name, set_name, name, *file_name):
        """샘플 폴더 또는 그 안 경로."""
        return os.path.join(self.runs, round_name, set_name, name, *file_name)

    # @brief 탐색 로그는 정리 대상 표에도 지움에도 들어가지 않는다.
    # @note 우리 시험 (BM04): 계획 시험 표 12행.
    def test_explore_untouched(self):
        """탐색 작업 둘의 압축 로그 넷을 더해도 표와 바이트를 보존한다."""
        self.make_repo()
        argv = ["rounds", "--upto", "01", "--repo", self.repo]
        expected = run(argv)
        explore = os.path.join(self.runs, "explore")
        for policy_id in ("p1", "p2"):
            for name in ("events.jsonl.zst", "diag.log.zst"):
                write(os.path.join(explore, "round01", "malware", SHA_A, policy_id, name),
                      policy_id + name)
        before = snapshot(explore)
        self.assertEqual(run(argv), expected)
        self.assertEqual(run(argv + ["--apply"])[0], 0)
        self.assertEqual(snapshot(explore), before)

    def test_dry_run_changes_nothing(self):
        """1 dry-run — 트리 그대로 · 지울 파일 2 · 바이트 = C 의 둘."""
        c_bytes = self.make_repo()
        before = snapshot(self.tmp.name)
        code, out, err = run(["rounds", "--upto", "01", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.tmp.name), before)
        self.assertIn(f"rounds dry-run: 지울 파일 2 · {c_bytes} 바이트", last_line(out))
        self.assertIn("대표 2", last_line(out))
        row = table_row(out, "01")
        self.assertEqual(row[1:5], ["lab/runs/round01", "3", "2", "2"])
        self.assertIn("_workspace/04_qa/900_round01.md:1", out)
        self.assertIn("_workspace/00_planner/901_note.md:2", out)

    def test_apply_deletes_only_logs_of_non_reps(self):
        """2 --apply — C 의 events.jsonl·diag.log 만 없어짐."""
        c_bytes = self.make_repo()
        before = snapshot(self.runs)
        code, out, err = run(["rounds", "--upto", "1", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        gone = {os.path.join("round01", "malware", SHA_C, name) for name in ("events.jsonl", "diag.log")}
        expected = {key: value for key, value in before.items() if key not in gone}
        self.assertEqual(snapshot(self.runs), expected)
        self.assertTrue(last_line(out).startswith(f"rounds 지움: 파일 2 · {c_bytes} 바이트"))
        for name in ("meta.json", "time.txt", "stdout.txt", "stderr.txt"):
            self.assertTrue(os.path.isfile(self.sample_path("round01", "malware", SHA_C, name)))

    def test_longrun_same_rule(self):
        """3 긴 실행 — Script/*.py 의 round01 줄 대표 남김 · 나머지 둘 지움."""
        c_bytes = self.make_repo()
        longrun = os.path.join(self.runs, "longrun", "round01")
        make_sample(os.path.join(longrun, "malware"), SHA_F, 6)
        g_bytes = make_sample(os.path.join(longrun, "normal"), SHA_G, 7)
        write(os.path.join(self.repo, "Script", "t.py"), f"# round01 {SHA_F[:12]} 긴 실행\n")
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "01")[1], "lab/runs/round01")
        self.assertIn("| 01 | lab/runs/longrun/round01 | 2 | 1 | 2 |", out)
        self.assertIn(f"| 01 | {SHA_F[:12]} | malware | 긴 | Script/t.py:1 |", out)
        self.assertIn(f"rounds 지움: 파일 4 · {g_bytes + c_bytes} 바이트", last_line(out))
        self.assertEqual(len(os.listdir(os.path.join(longrun, "malware", SHA_F))), 6)
        self.assertEqual(sorted(os.listdir(os.path.join(longrun, "normal", SHA_G))),
                         ["meta.json", "stderr.txt", "stdout.txt", "time.txt"])

    def test_matching_rules(self):
        """4 짝 짓기 — r02 줄·r01_note·0x hex 는 아님 · round01 줄·12 자 앞부분 둘은 대표."""
        self.make_repo()
        malware = os.path.join(self.runs, "round01", "malware")
        for name in (SHA_P, SHA_Q, SHA_H, SHA_R, SHA_S1, SHA_S2):
            make_sample(malware, name)
        notes = (f"r02 {SHA_P[:12]}\nr01_note {SHA_Q[:12]}\nround01 {SHA_R[:16]}\n"
                 f"r01 묶음 {SHA_S1[:12]}\n")
        write(os.path.join(self.repo, "_workspace", "00_planner", "902_more.md"), notes)
        write(os.path.join(self.repo, "_workspace", "04_qa", "900_round01.md"),
              f"| {SHA_A[:12]} |\n주소 0x{SHA_H[:16]}\n")
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        for name in (SHA_P, SHA_Q, SHA_H, SHA_C):
            self.assertFalse(os.path.exists(os.path.join(malware, name, "events.jsonl")), name[:4])
        for name in (SHA_A, SHA_R, SHA_S1, SHA_S2):
            self.assertTrue(os.path.exists(os.path.join(malware, name, "events.jsonl")), name[:4])
        self.assertIn("대표 5", last_line(out))

    def test_newest_round_and_bad_upto(self):
        """5 가장 새 회차 · --upto 0 · 너무 큰 번호 → 종료 2 · 트리 그대로."""
        self.make_repo()
        before = snapshot(self.tmp.name)
        for upto in ("03", "0", "04"):
            code, out, err = run(["rounds", "--upto", upto, "--apply", "--repo", self.repo])
            self.assertEqual(code, 2, upto)
            self.assertIn("ERROR:", err)
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_check_missing_report_blocks_all(self):
        """6 (a)(c) round02 보고서 없음 → 종료 1 · round01 도 안 지움 (dry-run 도 1)."""
        self.make_repo()
        before = snapshot(self.tmp.name)
        for extra in (["--apply"], []):
            code, out, err = run(["rounds", "--upto", "02", "--repo", self.repo] + extra)
            self.assertEqual(code, 1, extra)
            self.assertIn("CHECK: round 02", err)
            self.assertNotIn("CHECK: round 01", err)
            self.assertTrue(last_line(out).startswith("rounds 검사 걸림: 안 지움 · 지울 뻔한 파일 4"))
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_check_zero_reps(self):
        """6 (b) 보고서는 있는데 대표 0 → 종료 1 · 트리 그대로."""
        self.make_repo(report=True, reps=False)
        before = snapshot(self.tmp.name)
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 1)
        self.assertIn("CHECK: round 01 — 0 representative", err)
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_links_not_followed(self):
        """7 (a) 샘플 폴더 링크 · (b) events.jsonl 링크 → 대상 그대로 · 건너뜀에 셈."""
        self.make_repo()
        make_sample(self.outside, "dir_l")
        write(os.path.join(self.outside, "file_e"), "outside")
        os.symlink(os.path.join(self.outside, "dir_l"), self.sample_path("round01", "malware", SHA_L))
        c_events = self.sample_path("round01", "malware", SHA_C, "events.jsonl")
        os.remove(c_events)
        os.symlink(os.path.join(self.outside, "file_e"), c_events)
        before_outside = snapshot(self.outside)
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.outside), before_outside)
        self.assertTrue(os.path.islink(self.sample_path("round01", "malware", SHA_L)))
        self.assertTrue(os.path.islink(c_events))
        self.assertFalse(os.path.exists(self.sample_path("round01", "malware", SHA_C, "diag.log")))
        self.assertIn("rounds 지움: 파일 1 · 40 바이트", last_line(out))
        self.assertIn("건너뜀 2", last_line(out))

    def test_runs_root_link(self):
        """7 (c) lab/runs 가 링크 → 종료 2 · 대상 그대로."""
        self.make_repo()
        moved = os.path.join(self.outside, "runs")
        os.rename(self.runs, moved)
        os.symlink(moved, self.runs)
        before = snapshot(self.outside)
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", err)
        self.assertEqual(snapshot(self.outside), before)

    def test_apply_again_is_zero(self):
        """8 다시 --apply → 지울 것 0 · 종료 0."""
        self.make_repo()
        run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        self.assertTrue(last_line(out).startswith("rounds 지움: 파일 0 · 0 바이트"))

    def test_fence_outside_runs(self):
        """9 울타리 — 레포 전체에서 지운 두 파일만 빠짐."""
        self.make_repo()
        before = snapshot(self.repo)
        code, out, err = run(["rounds", "--upto", "01", "--apply", "--repo", self.repo])
        self.assertEqual(code, 0, err)
        runs_c = os.path.join("lab", "runs", "round01", "malware", SHA_C)
        gone = {os.path.join(runs_c, "events.jsonl"), os.path.join(runs_c, "diag.log")}
        self.assertEqual(snapshot(self.repo), {k: v for k, v in before.items() if k not in gone})

    # @brief 대표 아닌 압축 로그만 지우고 링크는 보존한다.
    # @note 우리 시험 (368b): 계획 완료 기준 ⑩.
    def test_zst_logs(self):
        """압축 파일의 dry-run 셈과 적용 결과."""
        old_bytes = self.make_repo()
        names = ("events.jsonl.zst", "diag.log.zst")
        for sha_value in (SHA_A, SHA_C):
            for name in names:
                write(self.sample_path("round01", "malware", sha_value, name), name)
        folder = self.sample_path("round01", "malware", SHA_F)
        os.makedirs(folder)
        outside = os.path.join(self.outside, "victim")
        write(outside, "keep")
        link = os.path.join(folder, names[0])
        os.symlink(outside, link)
        before = snapshot(self.outside)
        args = ["rounds", "--upto", "01", "--repo", self.repo]
        code, out, err = run(args)
        self.assertEqual(code, 0, err)
        total = old_bytes + sum(len(name.encode()) for name in names)
        self.assertIn(f"지울 파일 4 · {total} 바이트", last_line(out))
        self.assertIn("건너뜀 1", last_line(out))
        self.assertEqual(run(args + ["--apply"])[0], 0)
        for name in names:
            self.assertFalse(os.path.lexists(self.sample_path("round01", "malware", SHA_C, name)))
            self.assertTrue(os.path.isfile(self.sample_path("round01", "malware", SHA_A, name)))
        self.assertTrue(os.path.islink(link))
        self.assertEqual(snapshot(self.outside), before)

    # @brief x86 로그도 대표를 남기고 같은 규칙으로 지운다.
    # @note 우리 시험 (369b): 계획 시험 표 4행.
    def test_x86_set_logs(self):
        """x86 두 샘플 중 대표 아닌 로그 둘만 정리한다."""
        old_bytes = self.make_repo()
        folder = os.path.join(self.runs, "round01", "malware_x86")
        make_sample(folder, SHA_F, 6)
        removed_bytes = make_sample(folder, SHA_G, 7)
        write(os.path.join(self.repo, "_workspace", "00_planner", "903_x86.md"), f"r01 {SHA_F[:12]}\n")
        before = snapshot(self.runs)
        args = ["rounds", "--upto", "01", "--repo", self.repo]
        code, out, err = run(args)
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "01")[2:5], [str(3 + 2), str(2 + 1), str(2 * 2)])
        self.assertEqual(snapshot(self.runs), before)
        code, out, err = run(args + ["--apply"])
        self.assertEqual(code, 0, err)
        self.assertIn(f"파일 {2 * 2} · {old_bytes + removed_bytes} 바이트", last_line(out))
        gone = {os.path.join("round01", name, value, log) for name, value in
                (("malware", SHA_C), ("malware_x86", SHA_G)) for log in ("events.jsonl", "diag.log")}
        self.assertEqual(snapshot(self.runs), {key: value for key, value in before.items() if key not in gone})


class BuildsTest(unittest.TestCase):
    """builds 하위 명령 (계획 228 C)."""

    def setUp(self):
        """임시 폴더 = 바깥 + 가짜 레포."""
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        self.build = os.path.join(self.repo, "build")
        self.outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(self.outside)

    def tearDown(self):
        """임시 폴더 지움."""
        self.tmp.cleanup()

    def make_build(self, qa=True, base=True):
        """기본 가짜 build/ (mtime 하루 전) → 지울 셋의 파일 길이 합."""
        files = {"r100_c1/a.txt": 13, "r101_rv1/log.txt": 17, "r099_qa/x": 19,
                 "CMakeCache.txt": 2, "syscall/x": 3, "claude_coder_last.log": 4, "rS01_c1/y": 5}
        if base:
            files["r100_rv1/new/pe_emulator"] = 23
        else:
            files["r100_rv1/new/other"] = 23
        if qa:
            files["r102_qa/pe_emulator"] = 29
        else:
            del files["r099_qa/x"]
        for rel, length in files.items():
            write(os.path.join(self.build, rel), "y" * length)
        age_tree(self.build)
        return 13 + 17 + 19

    def builds(self, *extra):
        """builds 를 가짜 레포에 부름."""
        return run(["builds", "--repo", self.repo] + list(extra))

    def test_dry_run_table(self):
        """1 dry-run — 지움 셋 · 남김 QA·기준 · 규칙 밖 · 트리 그대로."""
        doomed_bytes = self.make_build()
        before = snapshot(self.tmp.name)
        code, out, err = self.builds()
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.tmp.name), before)
        for name in ("r099_qa", "r100_c1", "r101_rv1"):
            self.assertEqual(table_row(out, name)[2:], ["지움", "—"], name)
        self.assertEqual(table_row(out, "r102_qa")[2:], ["남김", "QA"])
        self.assertEqual(table_row(out, "r100_rv1")[2:], ["남김", "기준"])
        self.assertIn("규칙 밖 (손 안 댐) — 폴더 2: rS01_c1 · syscall · 링크 0: — · 파일 2 개", out)
        self.assertIn(f"builds dry-run: 지울 폴더 3 · {doomed_bytes} 바이트", last_line(out))
        self.assertIn("남김 2 · 규칙 밖 4", last_line(out))
        self.assertNotIn("WARN", out)

    def test_apply_removes_exactly_three(self):
        """2 --apply — 정확히 셋만 없어짐."""
        doomed_bytes = self.make_build()
        before = snapshot(self.build)
        code, out, err = self.builds("--apply")
        self.assertEqual(code, 0, err)
        doomed = ("r099_qa", "r100_c1", "r101_rv1")
        expected = {k: v for k, v in before.items() if k.split(os.sep)[0] not in doomed}
        self.assertEqual(snapshot(self.build), expected)
        self.assertTrue(last_line(out).startswith(f"builds 지움: 폴더 3 · {doomed_bytes} 바이트"))

    def test_keep(self):
        """3 --keep 이름은 남김 · 없는 이름·규칙 밖 이름은 종료 2."""
        self.make_build()
        code, out, err = self.builds("--keep", "r100_c1")
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "r100_c1")[2:], ["남김", "--keep"])
        before = snapshot(self.tmp.name)
        for name in ("nope", "syscall"):
            code, out, err = self.builds("--keep", name, "--apply")
            self.assertEqual(code, 2, name)
            self.assertIn("ERROR:", err)
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_no_qa_blocks(self):
        """4 _qa 없음 → 종료 1 · 트리 그대로."""
        self.make_build(qa=False)
        before = snapshot(self.tmp.name)
        code, out, err = self.builds("--apply")
        self.assertEqual(code, 1)
        self.assertIn("CHECK: no r<N>_qa build", err)
        self.assertTrue(last_line(out).startswith("builds 검사 걸림: 안 지움 · 지울 뻔한 폴더 2"))
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_links(self):
        """5 (a) 지울 폴더 안 링크 · (b) 후보 이름 링크 → 바깥 그대로."""
        doomed_bytes = self.make_build()
        write(os.path.join(self.outside, "dir", "big.bin"), "z" * 1000)
        link = os.path.join(self.build, "r100_c1", "out")
        os.symlink(os.path.join(self.outside, "dir"), link)
        os.symlink(os.path.join(self.outside, "dir"), os.path.join(self.build, "r103_c1"))
        age_tree(self.build)
        link_size = os.lstat(link).st_size
        before = snapshot(self.outside)
        code, out, err = self.builds("--apply")
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.outside), before)
        self.assertTrue(os.path.islink(os.path.join(self.build, "r103_c1")))
        self.assertIn("링크 1: r103_c1", out)
        self.assertIn(f"builds 지움: 폴더 3 · {doomed_bytes + link_size} 바이트", last_line(out))

    def test_build_root_link(self):
        """5 (c) build 가 링크 → 종료 2."""
        self.make_build()
        moved = os.path.join(self.outside, "build")
        os.rename(self.build, moved)
        os.symlink(moved, self.build)
        before = snapshot(self.outside)
        code, out, err = self.builds("--apply")
        self.assertEqual(code, 2)
        self.assertEqual(snapshot(self.outside), before)

    def test_recent_kept(self):
        """6 최근 (Q1 나) — 새 r104_c1 남김 · --recent-min 0 이면 지움 · 음수는 종료 2."""
        self.make_build()
        write(os.path.join(self.build, "r104_c1", "fresh.txt"), "f")
        code, out, err = self.builds()
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "r104_c1")[2], "남김")
        self.assertTrue(table_row(out, "r104_c1")[3].startswith("최근 (0 분 전)"))
        code, out, err = self.builds("--recent-min", "0")
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "r104_c1")[2:], ["지움", "—"])
        code, out, err = self.builds("--recent-min", "-1")
        self.assertEqual(code, 2)

    def test_base_rules(self):
        """기준 없음 → WARN · r105_rv (k 없음) 도 기준 · r100_rv2/new 링크는 기준 아님."""
        self.make_build(base=False)
        code, out, err = self.builds()
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("WARN: no base build"))
        write(os.path.join(self.outside, "new", "pe_emulator"), "e")
        os.makedirs(os.path.join(self.build, "r100_rv2"))
        os.symlink(os.path.join(self.outside, "new"), os.path.join(self.build, "r100_rv2", "new"))
        write(os.path.join(self.build, "r105_rv", "pe_emulator"), "e")
        age_tree(self.build)
        code, out, err = self.builds()
        self.assertEqual(code, 0, err)
        self.assertNotIn("WARN", out)
        self.assertEqual(table_row(out, "r105_rv")[2:], ["남김", "기준"])
        self.assertEqual(table_row(out, "r100_rv2")[2:], ["지움", "—"])

    def make_letter_build(self):
        """1 글자 꼬리 — 가짜 build/ 를 더하고 지울 바이트와 --keep 파일 길이를 돌려줌."""
        doomed = self.make_build()
        files = {"r100a_c1/b.txt": 7, "r100a_rv3/pe_emulator": 5,
                 "r100b_rv1/new/pe_emulator": 11, "r102a_qa/pe_emulator": 31,
                 "r100ab_c1/z": 1, "r101A_c1/z": 1, "rAZ06_rv1/z": 1}
        for rel, length in files.items():
            write(os.path.join(self.build, rel), "y" * length)
        age_tree(self.build)
        doomed += files["r100a_c1/b.txt"] + files["r100a_rv3/pe_emulator"]
        doomed += os.path.getsize(os.path.join(self.build, "r100_rv1/new/pe_emulator"))
        doomed += os.path.getsize(os.path.join(self.build, "r102_qa/pe_emulator"))
        return doomed, files["r100a_c1/b.txt"]

    def test_letter_tail_table(self):
        """1 글자 꼬리 — 표 차례·QA·기준·규칙 밖과 정확한 지움을 확인."""
        doomed, _ = self.make_letter_build()
        before = snapshot(self.tmp.name)
        build_before = snapshot(self.build)
        code, out, err = self.builds()
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.tmp.name), before)
        self.assertNotIn("WARN", out)
        names = ["r099_qa", "r100_c1", "r100_rv1", "r100a_c1", "r100a_rv3",
                 "r100b_rv1", "r101_rv1", "r102_qa", "r102a_qa"]
        self.assertEqual([line.split("|")[1].strip() for line in out.splitlines() if line.startswith("| r")], names)
        self.assertEqual(table_row(out, "r100b_rv1")[2:], ["남김", "기준"])
        self.assertEqual(table_row(out, "r102a_qa")[2:], ["남김", "QA"])
        removed = [name for name in names if name not in ("r100b_rv1", "r102a_qa")]
        for name in removed:
            self.assertEqual(table_row(out, name)[2:], ["지움", "—"], name)
        self.assertIn(
            "규칙 밖 (손 안 댐) — 폴더 5: r100ab_c1 · r101A_c1 · rAZ06_rv1 · rS01_c1 · syscall · 링크 0: — · 파일 2 개", out)
        self.assertEqual(last_line(out),
                         f"builds dry-run: 지울 폴더 7 · {doomed} 바이트 ({round_prune.human_size(doomed)}) · 남김 2 · 규칙 밖 7")
        code, out, err = self.builds("--apply")
        self.assertEqual(code, 0, err)
        self.assertTrue(last_line(out).startswith(f"builds 지움: 폴더 7 · {doomed} 바이트"))
        expected = {k: v for k, v in build_before.items() if k.split(os.sep)[0] not in removed}
        self.assertEqual(snapshot(self.build), expected)

    def test_letter_tail_keep(self):
        """1 글자 꼬리 — --keep 허용과 두 글자 거부 시 트리 보존을 확인."""
        doomed, kept = self.make_letter_build()
        code, out, err = self.builds("--keep", "r100a_c1")
        self.assertEqual(code, 0, err)
        self.assertEqual(table_row(out, "r100a_c1")[2:], ["남김", "--keep"])
        self.assertIn(f"지울 폴더 6 · {doomed - kept} 바이트", last_line(out))
        before = snapshot(self.tmp.name)
        code, out, err = self.builds("--keep", "r100ab_c1", "--apply")
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", err)
        self.assertEqual(snapshot(self.tmp.name), before)


@unittest.skipUnless(shutil.which("git"), "git 이 있어야 갈래 시험을 함")
class LaneTest(unittest.TestCase):
    """임시 저장소에서 열린 갈래 보호를 확인 (계획 361)."""

    make_repo = RoundsTest.make_repo
    make_build = BuildsTest.make_build

    def setUp(self):
        """git 이 진짜 레포로 올라가지 않도록 임시 폴더에 가둠."""
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, "repo")
        self.runs = os.path.join(self.repo, "lab", "runs")
        self.build = os.path.join(self.repo, "build")
        self.outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(self.outside)
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_CEILING_DIRECTORIES=os.path.realpath(self.tmp.name))
        for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
            env.pop(key, None)
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, cwd, *args):
        """사용자 설정에 기대지 않고 시험용 git 을 부름."""
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                               "-c", "commit.gpgsign=false", *args], cwd=cwd, check=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def init_repo(self):
        """오래된 재료 중 _workspace 만 main 에 커밋."""
        workspace = os.path.join(self.repo, "_workspace")
        if not os.path.isdir(workspace):
            write(os.path.join(workspace, "00_planner", "900_main.md"), "main\n")
        age_tree(self.repo)
        self.git(self.repo, "init", "-b", "main")
        self.git(self.repo, "add", "_workspace")
        self.git(self.repo, "commit", "-m", "main")

    def add_lane(self, letters="AZ", branch=None):
        """worktree 는 가짜 레포 밖에 만듦."""
        path = os.path.join(self.tmp.name, "repo-" + letters)
        self.git(self.repo, "worktree", "add", "-b", branch or f"lane/{letters}-x", path)
        return path

    def commands(self):
        """두 하위 명령을 같은 가짜 레포에 부름."""
        return [["builds", "--repo", self.repo], ["rounds", "--upto", "01", "--repo", self.repo]]

    def lane_build_docs(self, lane):
        """커밋한 설계 글과 안 올린 진행 글에 main 빌드 절대 경로를 적음."""
        planner = "_workspace/00_planner/wow.md"
        progress = "_workspace/orchestrator/AZ00_x.md"
        write(os.path.join(lane, planner), os.path.abspath(self.repo) + "/build/r100_c1.\n")
        self.git(lane, "add", planner)
        self.git(lane, "commit", "-m", "lane")
        write(os.path.join(lane, progress), "기준\n`" + os.path.realpath(self.repo)
              + "/build/r101_rv1/new/pe_emulator`\n")

    def test_no_lane_same_bytes(self):
        """계획 361 완료 기준 1 — git 아님과 prunable 갈래의 출력 바이트가 같음."""
        self.make_repo()
        self.make_build()
        age_tree(self.repo)
        expected = [run(argv) for argv in self.commands()]
        self.init_repo()
        shutil.rmtree(self.add_lane())
        self.assertEqual([run(argv) for argv in self.commands()], expected)

    def test_builds_keep_lane_paths(self):
        """계획 361 완료 기준 2 — main 빌드 절대 경로 두 개를 지킴."""
        self.make_build()
        self.init_repo()
        lane = self.add_lane()
        self.lane_build_docs(lane)
        before = snapshot(lane)
        code, out, err = run(self.commands()[0])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "열린 갈래 1: AZ")
        self.assertEqual(table_row(out, "r101_rv1")[2:],
                         ["남김", "갈래 AZ _workspace/orchestrator/AZ00_x.md:2"])
        self.assertEqual(table_row(out, "r100_c1")[2:], ["남김", "갈래 AZ _workspace/00_planner/wow.md:1"])
        size = os.path.getsize(os.path.join(self.build, "r099_qa", "x"))
        self.assertIn(f"지울 폴더 1 · {size} 바이트", last_line(out))
        self.assertIn("남김 4", last_line(out))
        self.assertEqual(run(self.commands()[0] + ["--apply"])[0], 0)
        for name in ("r101_rv1", "r100_c1"):
            self.assertTrue(os.path.isdir(os.path.join(self.build, name)))
        self.assertEqual(snapshot(lane), before)

    def test_builds_lane_scope(self):
        """계획 361 완료 기준 3 — main 에서 물려받은 글과 상대 빌드 경로는 제외."""
        size = self.make_build()
        write(os.path.join(self.repo, "_workspace/01_coder/263_x.md"),
              os.path.realpath(self.repo) + "/build/r100_c1\n")
        self.init_repo()
        lane = self.add_lane()
        write(os.path.join(lane, "_workspace/01_coder/AZ01_y.md"), "build/r100_c1\n")
        self.add_lane("B", "lane/B-y")
        code, out, err = run(self.commands()[0])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "열린 갈래 2: B · AZ")
        self.assertEqual(table_row(out, "r100_c1")[2:], ["지움", "—"])
        self.assertIn(f"지울 폴더 3 · {size} 바이트", last_line(out))

    def test_rounds_lane_chunks(self):
        """계획 361 완료 기준 4 — 갈래 hex 는 회차 말 없이도 대표이고 main 근거가 먼저."""
        size = self.make_repo()
        write(os.path.join(self.repo, "_workspace/00_planner/905_old.md"), f"| {SHA_C[:12]} |\n")
        self.init_repo()
        lane = self.add_lane()
        self.assertIn(f"지울 파일 2 · {size} 바이트", last_line(run(self.commands()[1])[1]))
        write(os.path.join(lane, "_workspace/02_reviewer/AZ01_y.md"),
              f"제목\n\n| {SHA_C[:12]} |\n{SHA_A[:12]}\n")
        before_runs, before_lane = snapshot(self.runs), snapshot(lane)
        code, out, err = run(self.commands()[1])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "열린 갈래 1: AZ")
        self.assertEqual(table_row(out, "01")[1:5], ["lab/runs/round01", "3", "3", "0"])
        self.assertIn("지울 파일 0 · 0 바이트", last_line(out))
        self.assertIn("대표 3", last_line(out))
        reps = out.split("| 회차 | sha 앞 12 |", 1)[1]
        cells = [line for line in reps.splitlines() if line.startswith("| 01 |")]
        self.assertIn(f"| 01 | {SHA_C[:12]} | malware | 본 | 갈래 AZ _workspace/02_reviewer/AZ01_y.md:3 |", cells)
        self.assertIn(f"| 01 | {SHA_A[:12]} | malware | 본 | _workspace/04_qa/900_round01.md:1 |", cells)
        self.assertEqual(run(self.commands()[1] + ["--apply"])[0], 0)
        self.assertEqual(snapshot(self.runs), before_runs)
        self.assertEqual(snapshot(lane), before_lane)

    def check_blocked(self, code_expected, marker):
        """검사·오류 모두 apply 를 막고 임시 트리를 보존하는지 확인."""
        before = snapshot(self.tmp.name)
        for argv in self.commands():
            code, out, err = run(argv + ["--apply"])
            self.assertEqual(code, code_expected, err)
            self.assertIn(marker, err)
            if code_expected == 1:
                self.assertIn("검사 걸림: 안 지움", last_line(out))
        self.assertEqual(snapshot(self.tmp.name), before)

    def test_check_non_lane_and_broken_git(self):
        """계획 361 완료 기준 5 — 갈래 아닌 worktree 와 깨진 git 은 삭제를 막음."""
        self.make_repo()
        self.make_build()
        self.init_repo()
        lane = self.add_lane(branch="exp/x")
        self.check_blocked(1, f"CHECK: worktree {os.path.realpath(lane)} is not on a lane/")
        os.rename(os.path.join(self.repo, ".git"), os.path.join(self.tmp.name, "saved-git"))
        write(os.path.join(self.repo, ".git"), "x")
        self.check_blocked(2, "ERROR:")


if __name__ == "__main__":
    unittest.main()
