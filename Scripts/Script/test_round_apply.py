#!/usr/bin/env python3
"""round_classify apply 시험 — 임시 폴더에 가짜 결과 CSV·classify.csv·결정·원인 말 표를 만들어 채우기를 본다.

python3 -B -m unittest discover -s Script -p 'test_round_apply.py' -v
계획 = _workspace/00_planner/212_round-apply.md "만들 것" 2 ·
       _workspace/00_planner/Q02_round-open.md (r02 채우기 · 나빠짐 · open) ·
       _workspace/00_planner/319_apply-rules.md (r06 규칙 done · --longrun 긴 실행 바꿈) ·
       _workspace/00_planner/403b_x86-wall-words.md (긴 실행 줄 sha 결정 경고).
"""

import contextlib
import csv
import io
import os
import sys
import tempfile
import unicodedata
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_classify  # noqa: E402

ARROW = round_classify.ARROW
SHA_M1, SHA_D, SHA_S, SHA_N1 = "1" * 64, "2" * 64, "3" * 64, "4" * 64
SHA_N2, SHA_N3, SHA_F, SHA_X = "5" * 64, "6" * 64, "7" * 64, "8" * 64
RESULT_HEADER = "sha256,set,subsystem,dotnet,gui_dll_imports,r01_bottleneck,r01_note"
# 줄 번호 (머리 0): M1 1 · D 악성 2 · S 3 (skip) · N1 4 · N2 5 · N3 6 · D 정상 7 · F 8 (이미 done)
RESULT_ROWS = [f"{SHA_M1},malware,cui,false,false,,", f"{SHA_D},malware,cui,false,false,,",
               f"{SHA_S},malware,gui,false,true,skip,GUI DLL import", f"{SHA_N1},normal,cui,false,false,,",
               f"{SHA_N2},normal,cui,false,false,,", f"{SHA_N3},normal,cui,false,false,,",
               f"{SHA_D},normal,cui,false,false,,", f"{SHA_F},normal,cui,false,false,done,old"]
TYPES = ("cpu_exception", "proc_not_found", "dll_not_found", "unknown")
CPU = f"init{ARROW}cpu_exception{ARROW}UC_ERR_READ_UNMAPPED"
PROC = f"init{ARROW}proc_not_found{ARROW}ordinal"
DLL = f"init{ARROW}dll_not_found"
STANDARD_DECISIONS = ["done,,", f"init{ARROW}cpu_exception,,", f"{PROC},,QA 확인"]


def crow(sha, set_name, candidate, note=""):
    """classify.csv 한 줄 사전 (CSV_COLUMNS 칸 전부, 없는 칸 None)."""
    row = {column: None for column in round_classify.CSV_COLUMNS}
    row.update({"sha256": sha, "set": set_name, "candidate": candidate, "note": note})
    parts = candidate.split(ARROW)
    if len(parts) > 1:
        row.update({"stage": parts[0], "cause": parts[1], "detail": parts[2] if len(parts) > 2 else None})
    return row


STANDARD_CLASSIFY = [crow(SHA_M1, "malware", CPU, "stop seq 10"), crow(SHA_D, "malware", PROC, "hard seq 5"),
                     crow(SHA_D, "normal", PROC, "hard seq 6"), crow(SHA_N1, "normal", "done", "정상 종료"),
                     crow(SHA_N2, "normal", DLL, "dll"), crow(SHA_N3, "normal", "rerun", "meta 없음"),
                     crow(SHA_S, "malware", "done", "끝"), crow(SHA_F, "normal", "done", "끝")]


def old_clean_text(text, limit=round_classify.CELL_LIMIT):
    """고치기 전 clean_text (바꾼 뒤 자르기) — 계획 P 기준."""
    out = ["?" if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp") else ch for ch in str(text)]
    return "".join(out[:limit])


def bare_pipes(line):
    """앞 `\\` 가 짝수 개 (0 포함) 인 `|` 수 — 표 칸 나눔."""
    count = 0
    for at, ch in enumerate(line):
        if ch == "|":
            back = len(line[:at]) - len(line[:at].rstrip("\\"))
            count += back % 2 == 0
    return count


class ApplyCase(unittest.TestCase):
    """가짜 결과 CSV·회차 폴더 도우미 (ROUND = 채울 회차)."""

    ROUND = "01"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.dir = os.path.join(self.root, f"round{self.ROUND}")
        os.makedirs(self.dir)
        self.csv = os.path.join(self.root, "result.csv")
        self.types = os.path.join(self.root, "types.csv")
        self.md = os.path.join(self.dir, "apply.md")
        self.write_result(RESULT_ROWS)
        self.write_types(TYPES)

    def write_bytes(self, path, data):
        with open(path, "wb") as file:
            file.write(data)

    def write_result(self, rows, header=RESULT_HEADER, mode=0o664):
        self.write_bytes(self.csv, "".join(line + "\r\n" for line in [header] + rows).encode())
        os.chmod(self.csv, mode)

    def write_types(self, causes, header="cause,detail,meaning,first_round"):
        lines = [header] + [f"{cause},,뜻,01" for cause in causes]
        self.write_bytes(self.types, "\n".join(lines).encode() + b"\n")

    def write_classify(self, rows):
        self.write_bytes(os.path.join(self.dir, "classify.csv"), round_classify.csv_text(rows).encode())

    def write_decisions(self, lines, header="match,bottleneck,note", bom=b""):
        text = "\n".join([header] + list(lines)) + "\n"
        self.write_bytes(os.path.join(self.dir, "decisions.csv"), bom + text.encode())

    def setup_round(self, rows=None, decisions=None):
        self.write_classify(STANDARD_CLASSIFY if rows is None else rows)
        self.write_decisions(STANDARD_DECISIONS if decisions is None else decisions)

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = round_classify.main(argv)
        return code, out.getvalue(), err.getvalue()

    def run_apply(self, *extra):
        argv = ["apply", "--round", self.ROUND, "--dir", self.dir, "--csv", self.csv, "--types", self.types]
        return self.run_main(argv + list(extra))

    def run_open(self, round_id="02"):
        return self.run_main(["open", "--round", round_id, "--csv", self.csv])

    def result_data(self):
        with open(self.csv, "rb") as file:
            return file.read()

    def snapshot(self):
        info = os.stat(self.csv)
        return self.result_data(), info.st_mtime_ns, info.st_ino

    def values(self, round_id=None):
        """(sha256, set) → (rRR_bottleneck, rRR_note) — csv.DictReader 로 다시 읽음 (기본 = ROUND)."""
        name = f"r{round_id or self.ROUND}"
        with open(self.csv, newline="", encoding="utf-8") as file:
            return {(row["sha256"], row["set"]): (row[f"{name}_bottleneck"], row[f"{name}_note"])
                    for row in csv.DictReader(file)}

    def apply_md(self):
        with open(self.md, encoding="utf-8") as file:
            return file.read()


class ReducedOpenTest(ApplyCase):
    """줄임 열기 우선순위와 오류 시 원본 보존."""

    # [추측] 도구 규칙 — D147 (328)
    HEADER = "sha256,set,r01_bottleneck,r01_note,r02_bottleneck,r02_note"

    def prepare(self):
        """skip·결함·못 가름·충실·환경·감시조 여섯 줄."""
        values = ["skip", CPU, PROC, "done", DLL, "done"]
        words = ["faithful", "fault", "undecided", "faithful", "environment", "faithful"]
        self.rows = [f"{str(i + 1) * 64},normal,done,,{value},old" for i, value in enumerate(values)]
        self.grades = [dict(zip(round_classify.GRADE_COLUMNS,
                               (str(i + 1) * 64, "normal", value, word, "done", word, "done", 10, 0)))
                       for i, (value, word) in enumerate(zip(values, words))]
        self.grade = os.path.join(self.root, "grade.csv")
        self.watch = os.path.join(self.root, "watch.csv")
        self.write_bytes(self.watch, f"sha256,set\n{'6' * 64},normal\n".encode())
        self.save_inputs()

    def save_inputs(self):
        """가짜 입력을 디스크에 쓴다."""
        self.write_result(self.rows, self.HEADER)
        self.write_bytes(self.grade, round_classify.grade_csv_text(self.grades).encode())

    def reduced(self, *extra):
        """줄임 open 입구."""
        return self.run_main(["open", "--round", "03", "--csv", self.csv, "--reduced",
                              "--grade", self.grade, "--watch", self.watch, *extra])

    def test_basic_bytes_counts(self):
        self.prepare()
        before = self.result_data().splitlines()
        code, out, err = self.reduced()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("blank 3 (watch 1 · fault 1 · undecided 1)", out)
        self.assertIn("carry 2", out)
        self.assertIn("skip 1", out)
        self.assertEqual(list(self.values("03").values()),
                         [("skip", "old"), ("", ""), ("", ""), ("carry", "r02"), ("carry", "r02"), ("", "")])
        self.assertTrue(all(new.startswith(old + b",") for old, new in
                            zip(before, self.result_data().splitlines())))

    def test_carry_chain_and_full_open(self):
        self.prepare()
        self.rows[3] = f"{'4' * 64},normal,done,,carry,r01"
        self.save_inputs()
        self.assertEqual(self.reduced()[0], 0)
        self.assertEqual(self.values("03")[("4" * 64, "normal")], ("carry", "r01"))
        self.save_inputs()
        code, out, err = self.run_open("03")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("opened r03: blank 5 "))
        self.assertEqual(self.values("03")[("4" * 64, "normal")], ("", ""))

    def test_stops_preserve_file(self):
        for mode in ("missing_grade", "mismatch", "missing_watch", "skip_watch", "blank"):
            with self.subTest(mode=mode):
                self.prepare()
                if mode == "missing_grade":
                    self.grades.pop(1)
                elif mode == "mismatch":
                    self.grades[1]["bottleneck"] = "done"
                elif mode == "missing_watch":
                    self.write_bytes(self.watch, f"sha256,set\n{'9' * 64},normal\n".encode())
                elif mode == "skip_watch":
                    self.write_bytes(self.watch, f"sha256,set\n{'1' * 64},normal\n".encode())
                else:
                    self.rows[1] = f"{'2' * 64},normal,done,,,"
                self.save_inputs()
                before = self.snapshot()
                self.assertEqual(self.reduced()[0], 1)
                self.assertEqual(self.snapshot(), before)

    def test_bad_carry(self):
        for note, source in (("r1", "done"), ("rx2", "done"), ("r09", "done"), ("r01", "")):
            with self.subTest(note=note, source=source):
                self.prepare()
                self.rows[3] = f"{'4' * 64},normal,{source},,carry,{note}"
                self.save_inputs()
                before = self.snapshot()
                self.assertEqual(self.reduced()[0], 2)
                self.assertEqual(self.snapshot(), before)

    def test_input_errors(self):
        for name in ("grade", "watch"):
            for mode in ("missing", "header"):
                with self.subTest(name=name, mode=mode):
                    self.prepare()
                    path = getattr(self, name)
                    if mode == "missing":
                        os.unlink(path)
                    else:
                        self.write_bytes(path, b"wrong\n")
                    before = self.snapshot()
                    self.assertEqual(self.reduced()[0], 2)
                    self.assertEqual(self.snapshot(), before)
        for flag in ("--watch", "--grade"):
            self.prepare()
            self.assertEqual(self.run_main(["open", "--round", "03", "--csv", self.csv, flag, self.watch])[0], 2)

    # 357 ⑤ (QA 356) r17 정상 빈칸 [추측] 도구 규칙
    def test_prev_unrun_reduced(self):
        for name in ("normal", "malware"):
            self.prepare()
            self.rows[1] = f"{'2' * 64},normal,done,,,"
            self.save_inputs()
            before = self.snapshot()
            code, out, err = self.reduced("--prev-unrun", name)
            if name == "normal":
                self.assertEqual((code, err), (0, ""))
                self.assertIn("blank 3 (watch 1 · fault 0 · undecided 1 · prev unrun 1)", out)
                self.assertEqual(self.values("03")[("2" * 64, "normal")], ("", ""))
            else:
                self.assertEqual(code, 1)
                self.assertEqual(self.snapshot(), before)


class CarryApplyTest(ApplyCase):
    """지난 done 출처와 이번 carry 통계를 함께 검사한다."""

    ROUND = "03"
    # [추측] 도구 규칙 — D147 (328)

    def prepare_carry(self, current="", previous="carry", note="r01"):
        """세 회차 한 줄과 CPU 결정."""
        header = ReducedOpenTest.HEADER + ",r03_bottleneck,r03_note"
        self.write_result([f"{SHA_N1},normal,done,,{previous},{note},{current},"
                           + ("r02" if current else "")], header)
        self.setup_round([crow(SHA_N1, "normal", CPU)], ["init,,"])

    def test_previous_done_regression(self):
        self.prepare_carry()
        self.assertEqual(self.run_apply()[0], 0)
        self.assertTrue(self.values()[(SHA_N1, "normal")][1].startswith("나빠짐 (r01 까지 done)"))
        self.assertIn("나빠짐 1 (악성 0 / 정상 1)", self.apply_md())

    def test_current_carry_counts_done(self):
        self.prepare_carry("carry", "done", "old")
        self.assertEqual(self.run_apply()[0], 0)
        md = self.apply_md()
        self.assertIn("| 이어 봄 (carry → rSS 값으로 셈) | 1 (악성 0 / 정상 1) |", md)
        self.assertIn("| done | 0 | 1 | 1 |", md)
        self.assertIn("나빠짐 0 (악성 0 / 정상 0)", md)
        self.assertNotIn("| carry |", md)
        self.prepare_carry(previous="done", note="old")
        self.assertEqual(self.run_apply()[0], 0)
        self.assertNotIn("이어 봄", self.apply_md())

    def test_previous_carry_r06(self):
        self.prepare_carry()
        self.write_types(TYPES + ("syscall_default",))
        self.setup_round([crow(SHA_N1, "normal", R06_CANDIDATE, R06_NORMAL)], [])
        self.assertEqual(self.run_apply()[0], 0)
        self.assertEqual(self.values()[(SHA_N1, "normal")][0], "done")

    def test_bad_carry_no_write(self):
        self.prepare_carry(note="r1")
        before = self.snapshot()
        self.assertEqual(self.run_apply()[0], 2)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(os.path.exists(self.md))

    # 357 ⑥ (QA 356) r17 carry done 의 출처 [추측] 도구 규칙
    def test_worse_source_round(self):
        self.prepare_carry()
        self.assertEqual(self.run_apply()[0], 0)
        md = self.apply_md()
        self.assertIn("나빠짐 1 (악성 0 / 정상 1) · 지난 done 잰 회차 r01 1\n", md)
        self.assertIn("| sha256 앞 12 | set | 지난 done 잰 회차 | 이번 병목 |", md)
        self.assertIn(f"| 444444444444 | normal | r01 | {CPU} |", md)
        self.prepare_carry(previous="done", note="old")
        self.assertEqual(self.run_apply()[0], 0)
        md = self.apply_md()
        self.assertIn("나빠짐 1 (악성 0 / 정상 1)\n", md)
        self.assertIn("| sha256 앞 12 | set | 이번 병목 |", md)
        self.assertNotIn("지난 done 잰 회차", md)


class WatchTest(ApplyCase):
    """감시조 분위 선택과 출력 보호."""

    # [추측] 도구 규칙 — D147 (328)
    def prepare_watch(self):
        """set 마다 후보 다섯과 각 배제 조건을 만든다."""
        self.grade = os.path.join(self.root, "grade.csv")
        self.out = os.path.join(self.root, "watch.csv")
        rows, grades = [], []
        for name in round_classify.round_runner.SET_ORDER:
            for i in range(8):
                sha = f"{i:064x}"
                values = ["done", "done", "done"]
                if i == 5:
                    values[0] = CPU
                rows.append(f"{sha},{name},{values[0]},,{values[1]},,{values[2]},")
                grades.append(dict(zip(round_classify.GRADE_COLUMNS, (sha, name, "done",
                              "fault" if i == 6 else "faithful", "other" if i == 7 else "done",
                              "faithful", "done", i * 10, 0))))
        self.write_result(rows, ReducedOpenTest.HEADER + ",r03_bottleneck,r03_note")
        self.write_bytes(self.grade, round_classify.grade_csv_text(grades).encode())

    def watch_main(self, count):
        """감시조 수만 작게 바꿔 명령을 부른다."""
        from unittest import mock
        with mock.patch.object(round_classify, "WATCH_PER_SET", count):
            return self.run_main(["watch", "--round", "03", "--csv", self.csv,
                                  "--grade", self.grade, "--out", self.out])

    def test_quantiles_and_existing(self):
        self.prepare_watch()
        self.assertEqual(self.watch_main(2)[0], 0)
        with open(self.out, "rb") as file:
            data = file.read()
        indices = [(2 * k + 1) * 5 // (2 * 2) for k in range(2)]
        expected = "sha256,set\n" + "".join(f"{i:064x},{name}\n" for name in ("malware", "normal") for i in indices)
        self.assertEqual(data, expected.encode())
        self.assertEqual(self.watch_main(2)[0], 2)
        with open(self.out, "rb") as file:
            self.assertEqual(file.read(), data)

    def test_shortage_no_write(self):
        self.prepare_watch()
        self.assertEqual(self.watch_main(6)[0], 1)
        self.assertFalse(os.path.exists(self.out))

    def test_missing_round_and_early(self):
        self.prepare_watch()
        for rr in ("02", "04"):
            code, _, _ = self.run_main(["watch", "--round", rr, "--csv", self.csv,
                                        "--grade", self.grade, "--out", self.out])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(self.out))


class FillTest(ApplyCase):
    """채움 기본 (계획 C·I)."""

    def test_basic_fill(self):
        self.setup_round()
        code, out, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        values = self.values()
        self.assertEqual(values[(SHA_M1, "malware")], (CPU, "stop seq 10"))          # 앞부분 결정
        self.assertEqual(values[(SHA_N1, "normal")], ("done", "정상 종료"))           # done
        self.assertEqual(values[(SHA_D, "malware")], (PROC, "QA 확인 · hard seq 5"))   # 통째 + note 붙임
        self.assertEqual(values[(SHA_D, "normal")], (PROC, "QA 확인 · hard seq 6"))
        self.assertEqual(values[(SHA_S, "malware")], ("skip", "GUI DLL import"))     # 안 건드림
        self.assertEqual(values[(SHA_F, "normal")], ("done", "old"))
        self.assertEqual(values[(SHA_N2, "normal")], ("", ""))                        # 결정 없음
        self.assertEqual(values[(SHA_N3, "normal")], ("", ""))                        # rerun
        self.assertEqual(out, "filled 4 (done 1 / bottleneck 3) · untouched 2 · left blank 2 "
                              f"(rerun 1 / no decision 1) → {self.csv} {self.md}\n")

    def test_apply_md(self):
        self.setup_round()
        self.run_apply()
        text = self.apply_md()
        self.assertTrue(text.startswith("# round01 채우기\n\n## 항목\n"))
        for line in ("| dry-run | 아니오 |", "| classify 줄 | 8 (악성 3 / 정상 5) |", "| 결정 줄 | 3 |",
                     "| 이번에 채움 | 4 (done 1 / 병목 3) |", "| 안 건드림 | 2 |",
                     "| 빈칸 남김 | 2 (rerun 1 / 결정 없음 1) |", "| 결과 CSV r01 빈칸 | 2 (악성 0 / 정상 2) |",
                     "| done | - | - | 1 | 2 | 1 |", f"| {PROC} | - | 있음 | 1 | 1 | 2 |"):
            self.assertIn(line + "\n", text)
        r01 = text.split("## r01 병목 (단계 → 원인)\n")[1]
        self.assertEqual(r01, "| 병목 | 악성 | 정상 |\n|---|---|---|\n| (빈칸) | 0 | 2 |\n| done | 0 | 2 |\n"
                              f"| init{ARROW}proc_not_found | 1 | 1 |\n| init{ARROW}cpu_exception | 1 | 0 |\n"
                              "| skip | 1 | 0 |\n")
        self.assertTrue(text.endswith("|\n") and "\n\n\n" not in text)

    def test_sha_beats_whole_and_both_sets(self):
        rows = [crow(SHA_D, "malware", PROC), crow(SHA_D, "normal", PROC), crow(SHA_N1, "normal", PROC, "t")]
        self.setup_round(rows, [f"{PROC},,", f"{SHA_D.upper()},init{ARROW}proc_not_found{ARROW}comctl32,"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        values = self.values()
        changed = f"init{ARROW}proc_not_found{ARROW}comctl32"
        self.assertEqual(values[(SHA_D, "malware")][0], changed)
        self.assertEqual(values[(SHA_D, "normal")][0], changed)
        self.assertEqual(values[(SHA_N1, "normal")], (PROC, "t"))

    def test_long_prefix_beats_short(self):
        rows = [crow(SHA_M1, "malware", CPU), crow(SHA_N2, "normal", DLL)]
        new = f"init{ARROW}cpu_exception{ARROW}read_unmapped"
        self.setup_round(rows, [f"init,init{ARROW}unknown,", f"init{ARROW}cpu_exception,{new},"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.values()[(SHA_M1, "malware")][0], new)
        self.assertEqual(self.values()[(SHA_N2, "normal")][0], f"init{ARROW}unknown")
        self.assertIn(f"| init | init{ARROW}unknown | - | 0 | 1 | 1 |", self.apply_md())

    def test_note_clean_cut_and_qa_only(self):
        rows = [crow(SHA_N1, "normal", "done", "tool1"), crow(SHA_N2, "normal", "done", "tool2"),
                crow(SHA_N3, "normal", "done", "")]
        self.setup_round(rows, [f"{SHA_N1},,a\x07b", f"{SHA_N2},," + "x" * 400, f"{SHA_N3},,QA만"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        values = self.values()
        self.assertEqual(values[(SHA_N1, "normal")][1], "a?b · tool1")
        self.assertEqual(values[(SHA_N2, "normal")][1], "x" * 300)
        self.assertEqual(values[(SHA_N3, "normal")][1], "QA만")


class BytesTest(ApplyCase):
    """바뀐 줄만 바뀜 (계획 H)."""

    def test_only_changed_lines(self):
        self.write_result(RESULT_ROWS, mode=0o640)
        before = self.result_data().split(b"\r\n")
        self.setup_round()
        self.assertEqual(self.run_apply()[0], 0)
        data = self.result_data()
        after = data.split(b"\r\n")
        self.assertEqual(len(after), len(before))
        self.assertEqual({n for n, (a, b) in enumerate(zip(before, after)) if a != b}, {1, 2, 4, 7})
        self.assertEqual(after[0], RESULT_HEADER.encode())
        self.assertEqual(data.count(b"\r\n"), len(RESULT_ROWS) + 1)
        self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
        self.assertNotIn(b"\r", data.replace(b"\r\n", b""))
        self.assertEqual(os.stat(self.csv).st_mode & 0o777, 0o640)
        names = os.listdir(self.root) + os.listdir(self.dir)
        self.assertEqual([name for name in names if name.endswith(".tmp")], [])

    def test_comma_note_quoted(self):
        self.setup_round([crow(SHA_N1, "normal", "done", "t")], ["done,,\"a, b \"\"q\"\"\""])
        self.assertEqual(self.run_apply()[0], 0)
        line = self.result_data().split(b"\r\n")[4].decode()
        self.assertEqual(line, f"{SHA_N1},normal,cui,false,false,done,\"a, b \"\"q\"\" · t\"")
        self.assertEqual(self.values()[(SHA_N1, "normal")], ("done", "a, b \"q\" · t"))


class LeaveTest(ApplyCase):
    """빈칸 남김·안 건드림 (계획 C·D·G)."""

    def test_left_rows_listed(self):
        self.setup_round()
        self.run_apply()
        left = self.apply_md().split("## 결정 없이 남은 후보\n")[1].split("\n\n")[0]
        self.assertEqual(left, f"| 후보 | 악성 | 정상 |\n|---|---|---|\n| {DLL} | 0 | 1 |\n| rerun | 0 | 1 |")

    def test_rerun_blank_decision_stays_blank(self):
        self.setup_round([crow(SHA_N3, "normal", "rerun", "m")], ["rerun,,QA"])
        code, out, _ = self.run_apply()
        self.assertEqual(code, 0)
        self.assertEqual(self.values()[(SHA_N3, "normal")], ("", ""))
        self.assertTrue(out.startswith("filled 0 (done 0 / bottleneck 0) · untouched 0 · left blank 1 (rerun 1 /"))

    def test_rerun_sha_decision_fills(self):
        self.setup_round([crow(SHA_N3, "normal", "rerun", "meta 없음")], [f"{SHA_N3},load{ARROW}unknown,늘 실패"])
        self.assertEqual(self.run_apply()[0], 0)
        self.assertEqual(self.values()[(SHA_N3, "normal")], (f"load{ARROW}unknown", "늘 실패 · meta 없음"))

    def test_twice_second_fills_nothing(self):
        self.setup_round()
        self.assertEqual(self.run_apply()[0], 0)
        before = self.snapshot()
        code, out, _ = self.run_apply()
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("filled 0 (done 0 / bottleneck 0) · untouched 6 · left blank 2"))
        self.assertEqual(self.snapshot(), before)

    def test_dry_run(self):
        self.setup_round()
        before = self.snapshot()
        code, out, _ = self.run_apply("--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(out.startswith("dry-run filled 4 (done 1 / bottleneck 3)"))
        self.assertEqual(out.count("\n"), 1)
        text = self.apply_md()
        self.assertIn("| dry-run | 예 |\n", text)
        self.assertIn("| (빈칸) | 0 | 2 |\n| done | 0 | 2 |\n", text)

    def test_decision_bom(self):
        self.write_classify(STANDARD_CLASSIFY)
        self.write_decisions(STANDARD_DECISIONS, bom=b"\xef\xbb\xbf")
        code, out, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count("\n"), 1)


class StopTest(ApplyCase):
    """멈춤 E ① ~ ⑧ — 종료 1, 아무것도 안 씀 (계획 E)."""

    def assert_stop(self, *needles):
        before = self.snapshot()
        code, out, err = self.run_apply()
        self.assertEqual((code, out), (1, ""))
        self.assertTrue(err.startswith("round_classify: apply stopped — "), err)
        for needle in needles:
            self.assertIn(needle, err)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(os.path.exists(self.md))
        return err

    def test_1_cause_not_in_types(self):
        self.setup_round(decisions=STANDARD_DECISIONS + [f"init,init{ARROW}foo_bar,"])
        self.assert_stop(f"init{ARROW}foo_bar", "cause not in types")
        self.write_types(("cpu_exception",))
        self.setup_round()
        self.assert_stop(f"{SHA_D} malware: cause not in types: {PROC}", f"{SHA_D} normal")

    def test_2_bad_shape(self):
        for value in (f"init{ARROW}bad name", f"boot{ARROW}unknown", "init", f"init{ARROW}{ARROW}x"):
            with self.subTest(value=value):
                self.setup_round(decisions=STANDARD_DECISIONS + [f"init,{value},"])
                self.assert_stop(f"bad bottleneck: {value}")

    def test_3_skip_rerun(self):
        for value in ("skip", "rerun"):
            with self.subTest(value=value):
                self.setup_round(decisions=STANDARD_DECISIONS + [f"init,{value},"])
                self.assert_stop(f"bottleneck cannot be skip/rerun: {value}")

    def test_4_decision_file(self):
        cases = ((["done,,", "x,y"], "line 3 has 2 fields"), (["done,,", "  ,,"], "line 3: empty match"),
                 (["done,,", "done,,"], "line 3: duplicate match done"),
                 ([f"{SHA_D},,", f"{SHA_D.upper()},,"], f"duplicate match {SHA_D.upper()}"))
        for lines, needle in cases:
            with self.subTest(needle=needle):
                self.setup_round(decisions=lines)
                self.assert_stop(needle)
        self.setup_round()
        self.write_decisions(STANDARD_DECISIONS, header="match,bottleneck")
        err = self.assert_stop("decisions.csv header is not match,bottleneck,note")
        self.assertNotIn("matches no classify.csv row", err)

    def test_5_unmatched(self):
        self.setup_round(decisions=STANDARD_DECISIONS + [f"init{ARROW}no_such,,"])
        self.assert_stop(f"decisions.csv line 5: matches no classify.csv row: init{ARROW}no_such")
        self.setup_round([crow(SHA_N2, "normal", DLL)], ["init,,", f"{DLL},,"])
        self.assert_stop("line 2: matches no classify.csv row: init")

    def test_6_classify_file(self):
        cases = ((crow("A" * 64, "normal", "done"), "bad sha256 " + "A" * 64),
                 (crow(SHA_N1, "both", "done"), "bad set both"),
                 (crow(SHA_X, "normal", "init"), "bad candidate init"),
                 (crow(SHA_M1, "malware", "done"), f"duplicate {SHA_M1} malware"))
        for row, needle in cases:
            with self.subTest(needle=needle):
                self.setup_round(STANDARD_CLASSIFY + [row])
                self.assert_stop("classify.csv line 10: " + needle)
        self.setup_round()
        self.write_bytes(os.path.join(self.dir, "classify.csv"), b"sha256,set\n" + SHA_N1.encode() + b",normal\n")
        err = self.assert_stop("classify.csv header differs")
        self.assertNotIn("matches no classify.csv row", err)

    def test_6_field_count(self):
        self.setup_round()
        text = round_classify.csv_text(STANDARD_CLASSIFY) + f"{SHA_X},normal,done\n"
        self.write_bytes(os.path.join(self.dir, "classify.csv"), text.encode())
        self.assert_stop(f"classify.csv line 10: has 3 fields, expected {len(round_classify.CSV_COLUMNS)}")

    def test_7_not_in_result(self):
        self.setup_round(STANDARD_CLASSIFY + [crow(SHA_X, "normal", "done")])
        self.assert_stop(f"{SHA_X} normal: not in result CSV")

    def test_8_note_without_bottleneck(self):
        rows = list(RESULT_ROWS)
        rows[3] = f"{SHA_N1},normal,cui,false,false,,남은 글"
        self.write_result(rows)
        self.setup_round()
        self.assert_stop(f"{SHA_N1} normal: r01_bottleneck is blank but r01_note has text")

    def test_more_than_twenty(self):
        self.setup_round(decisions=[f"init{ARROW}nothing_{n},," for n in range(25)])
        err = self.assert_stop("25 problem(s)", "round_classify:   … 5 more")
        self.assertEqual(len(err.splitlines()), 22)


class InputTest(ApplyCase):
    """종료 2 F — 인자·파일 (계획 F)."""

    def assert_input(self, needle, *extra):
        before = self.snapshot()
        code, out, err = self.run_apply(*extra)
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("round_classify: ") and needle in err, err)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(os.path.exists(self.md))

    def test_round_00(self):
        self.setup_round()
        self.assert_input("apply needs round 01 or later", "--round", "00")       # 계획 Q02 C (R10)

    def test_round_02_not_opened(self):
        self.setup_round()
        self.assert_input("no column r02_bottleneck", "--round", "02")            # 안 연 CSV (R9)

    def test_missing_files(self):
        self.setup_round()
        for name, needle in (("classify.csv", "no classify.csv"), ("decisions.csv", "no decisions.csv")):
            with self.subTest(name=name):
                os.rename(os.path.join(self.dir, name), os.path.join(self.root, name))
                self.assert_input(needle)
                os.rename(os.path.join(self.root, name), os.path.join(self.dir, name))
        self.assert_input("no types CSV", "--types", os.path.join(self.root, "none.csv"))
        self.assert_input("no round folder", "--dir", os.path.join(self.root, "none"))
        os.rename(self.csv, self.csv + ".away")
        code, _, err = self.run_apply()
        self.assertEqual(code, 2)
        self.assertIn("no result CSV", err)

    def test_types_without_cause(self):
        self.setup_round()
        self.write_types(TYPES, header="word,detail,meaning,first_round")
        self.assert_input("no column cause")

    def test_result_columns(self):
        self.setup_round()
        for column in ("r01_bottleneck", "r01_note"):
            with self.subTest(column=column):
                header = RESULT_HEADER.replace(column, "other")
                self.write_result(RESULT_ROWS, header=header)
                self.assert_input(f"no column {column}")

    def test_result_shape(self):
        self.setup_round()
        good = "".join(line + "\r\n" for line in [RESULT_HEADER] + RESULT_ROWS).encode()
        cases = ((good.replace(b"\r\n", b"\n"), "does not end with CRLF"), (good[:-2], "line 9 does not end"),
                 (b"\xef\xbb\xbf" + good, "starts with BOM"),
                 (good + f"{SHA_X},normal\r\n".encode(), "line 10 has 2 fields, header has 7"),
                 (good + f"{RESULT_ROWS[0]}\r\n".encode(), "line 10 repeats sha256,set of line 2"))
        for data, needle in cases:
            with self.subTest(needle=needle):
                self.write_bytes(self.csv, data)
                self.assert_input(needle)


# ---------------------------------------------------------------- r02 채우기 (계획 Q02 C)

R2_HEADER = RESULT_HEADER + ",r02_bottleneck,r02_note"
WORSE = "나빠짐 (r01 까지 done)"
WORSE_LINE = "| 나빠짐 (r01 done → 이번 병목) | 2 (악성 1 / 정상 1) |\n"
UNKNOWN = f"entry{ARROW}unknown"


def r2row(sha, set_name, last, last_note="", value="", note=""):
    """r01·r02 네 칸이 든 결과 CSV 한 줄 (칸 글에 쉼표 없음)."""
    return f"{sha},{set_name},cui,false,false,{last},{last_note},{value},{note}"


# 줄 번호 (머리 0): M1 1 · D 악성 2 (r01 done) · S 3 (skip) · N1 4 · N2 5 · N3 6 · D 정상 7 · F 8 (rerun)
R2_ROWS = [r2row(SHA_M1, "malware", CPU, "old"), r2row(SHA_D, "malware", "done", "old"),
           r2row(SHA_S, "malware", "skip", "GUI DLL import", "skip", "GUI DLL import"),
           r2row(SHA_N1, "normal", "done", "old"), r2row(SHA_N2, "normal", UNKNOWN, "old"),
           r2row(SHA_N3, "normal", "done", "old"), r2row(SHA_D, "normal", PROC, "old"),
           r2row(SHA_F, "normal", "done", "old")]
R2_CLASSIFY = [crow(SHA_M1, "malware", CPU, "stop seq 10"), crow(SHA_D, "malware", PROC, "hard seq 5"),
               crow(SHA_S, "malware", "done", "끝"), crow(SHA_N1, "normal", "done", "정상 종료"),
               crow(SHA_N2, "normal", "done", "끝"), crow(SHA_N3, "normal", DLL, "dll"),
               crow(SHA_D, "normal", PROC, "hard seq 6"), crow(SHA_F, "normal", "rerun", "meta 없음")]
R2_DECISIONS = ["done,,", f"init{ARROW}cpu_exception,,", f"{PROC},,QA 확인", f"{DLL},,"]
# 지시서 "01 이 정한 것" ⑥ 예 — ④ 표 몸 + ⑤ 절 통째
R2_TABLES = ("| 병목 | 악성 | 정상 | 지난 회차 |\n|---|---|---|---|\n| done | 0 | 2 | 4 |\n"
             f"| init{ARROW}proc_not_found | 1 | 1 | 1 |\n| (빈칸) | 0 | 1 | 0 |\n"
             f"| init{ARROW}cpu_exception | 1 | 0 | 1 |\n| init{ARROW}dll_not_found | 0 | 1 | 0 |\n"
             f"| skip | 1 | 0 | 1 |\n| entry{ARROW}unknown | 0 | 0 | 1 |\n\n"
             "## 나빠짐\n나빠짐 2 (악성 1 / 정상 1)\n\n| sha256 앞 12 | set | 이번 병목 |\n|---|---|---|\n"
             f"| 222222222222 | malware | {PROC} |\n| 666666666666 | normal | {DLL} |\n")


class RoundTwoCase(ApplyCase):
    """r02 두 열이 열린 결과 CSV 도우미."""

    ROUND = "02"

    def setUp(self):
        super().setUp()
        self.write_result(R2_ROWS, header=R2_HEADER)

    def setup_round(self, rows=None, decisions=None):
        super().setup_round(R2_CLASSIFY if rows is None else rows, R2_DECISIONS if decisions is None else decisions)

    def tail(self):
        """apply.md 의 ④ 표 + ⑤ 절."""
        return self.apply_md().split("## r02 병목 (단계 → 원인)\n")[1]


class RoundTwoFillTest(RoundTwoCase):
    """r02 채우기 — 값·나빠짐 앞글 (계획 Q02 C, R1 ~ R4)."""

    def test_fill(self):
        self.setup_round()
        before, last = self.result_data().split(b"\r\n"), self.values("01")
        code, out, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "filled 6 (done 2 / bottleneck 4) · untouched 1 · left blank 1 "
                              f"(rerun 1 / no decision 0) → {self.csv} {self.md}\n")
        values = self.values()
        self.assertEqual(values[(SHA_M1, "malware")], (CPU, "stop seq 10"))            # 병목 → 병목
        self.assertEqual(values[(SHA_D, "malware")], (PROC, f"{WORSE} · QA 확인 · hard seq 5"))
        self.assertEqual(values[(SHA_N1, "normal")], ("done", "정상 종료"))             # done → done 다시 적음
        self.assertEqual(values[(SHA_N2, "normal")], ("done", "끝"))                    # 좋아짐
        self.assertEqual(values[(SHA_N3, "normal")], (DLL, f"{WORSE} · dll"))
        self.assertEqual(values[(SHA_D, "normal")], (PROC, "QA 확인 · hard seq 6"))
        after = self.result_data().split(b"\r\n")
        self.assertEqual({n for n, (a, b) in enumerate(zip(before, after)) if a != b}, {1, 2, 4, 5, 6, 7})
        self.assertEqual(self.values("01"), last)                                       # r01 두 칸 그대로

    def test_worse_prefix_shapes(self):
        self.setup_round([crow(SHA_D, "malware", PROC, "hard seq 5"), crow(SHA_N3, "normal", DLL, "dll"),
                          crow(SHA_N1, "normal", DLL, "")], [f"{PROC},,QA 확인", f"{DLL},,"])
        self.assertEqual(self.run_apply()[0], 0)
        values = self.values()
        self.assertEqual(values[(SHA_D, "malware")][1], f"{WORSE} · QA 확인 · hard seq 5")
        self.assertEqual(values[(SHA_N3, "normal")][1], f"{WORSE} · dll")
        self.assertEqual(values[(SHA_N1, "normal")][1], WORSE)

    def test_not_worse(self):
        self.setup_round()
        self.assertEqual(self.run_apply()[0], 0)
        values = self.values()
        for key in ((SHA_N1, "normal"), (SHA_M1, "malware"), (SHA_N2, "normal"), (SHA_D, "normal")):
            self.assertNotIn("나빠짐", values[key][1])

    def test_worse_long_note(self):
        self.setup_round([crow(SHA_N1, "normal", DLL, "t")], [f"{SHA_N1},," + "x" * 400])
        self.assertEqual(self.run_apply()[0], 0)
        note = self.values()[(SHA_N1, "normal")][1]
        self.assertTrue(note.startswith(f"{WORSE} · xxx"))
        self.assertEqual(len(note), 300)


class RoundTwoReportTest(RoundTwoCase):
    """r02 apply.md — 나빠짐 줄·지난 회차 칸·⑤ (계획 Q02 C, R5 ~ R7 · R12)."""

    def test_a1_stage_back(self):
        """진입 뒤에서 진입 전으로 물러난 줄만 마지막 표에 남긴다."""
        # r10 → r11 4cd313662dab exit → init (05 정정 3) [추측] 도구 규칙
        last = "exit → syscall_default → NtQueryInformationProcess"
        value = "init → cpu_exception → UC_ERR_WRITE_UNMAPPED"
        other_last = "exit → syscall_default → X"
        other_value = "entry → deadlock → NtWaitForSingleObject"
        self.write_types(TYPES + ("syscall_default", "deadlock"))
        self.write_result([r2row(SHA_M1, "malware", last), r2row(SHA_D, "malware", other_last)], header=R2_HEADER)
        self.setup_round([crow(SHA_M1, "malware", value), crow(SHA_D, "malware", other_value)],
                         [f"{value},,", f"{other_value},,"])
        self.assertEqual(self.run_apply()[0], 0)
        expected = ("## 진입 전으로 물러남\n진입 전으로 물러남 1 (악성 1 / 정상 0)\n\n"
                    "| sha256 앞 12 | set | 지난 병목 | 이번 병목 |\n|---|---|---|---|\n"
                    f"| {SHA_M1[:12]} | malware | {last} | {value} |\n")
        self.assertTrue(self.apply_md().endswith(expected))
        self.assertNotIn(SHA_D[:12], self.apply_md().split("## 진입 전으로 물러남\n")[1])

    def test_apply_md(self):
        self.setup_round()
        self.run_apply()
        text = self.apply_md()
        self.assertTrue(text.startswith("# round02 채우기\n\n## 항목\n"))
        self.assertIn("| 결과 CSV r02 빈칸 | 1 (악성 0 / 정상 1) |\n" + WORSE_LINE + "\n", text)
        self.assertEqual(self.tail(), R2_TABLES)
        self.assertTrue(text.endswith("|\n") and "\n\n\n" not in text)

    def test_twice(self):
        self.setup_round()
        self.assertEqual(self.run_apply()[0], 0)
        before, first = self.snapshot(), self.apply_md()
        code, out, _ = self.run_apply()
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("filled 0 (done 0 / bottleneck 0) · untouched 7 · left blank 1"))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.tail(), R2_TABLES)
        self.assertIn(WORSE_LINE, first)
        self.assertIn(WORSE_LINE, self.apply_md())

    def test_dry_run(self):
        self.setup_round()
        before = self.snapshot()
        code, out, _ = self.run_apply("--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(out.startswith("dry-run filled 6 (done 2 / bottleneck 4)"))
        self.assertIn(WORSE_LINE, self.apply_md())                         # 채웠을 때 수
        self.assertEqual(self.tail(), R2_TABLES)

    def test_fifty_one_worse(self):
        shas = [f"{number:02x}" * 32 for number in range(100, 151)]
        self.write_result([r2row(sha, "normal", "done") for sha in reversed(shas)], header=R2_HEADER)
        self.setup_round([crow(sha, "normal", DLL, "dll") for sha in shas], [f"{DLL},,"])
        self.assertEqual(self.run_apply()[0], 0)
        text = self.apply_md()
        self.assertIn("| 나빠짐 (r01 done → 이번 병목) | 51 (악성 0 / 정상 51) |\n", text)
        head, body = text.split("## 나빠짐\n")[1].split("|---|---|---|\n")
        self.assertEqual(head, "나빠짐 51 (악성 0 / 정상 51)\n\n| sha256 앞 12 | set | 이번 병목 |\n")
        self.assertEqual(body, "".join(f"| {sha[:12]} | normal | {DLL} |\n" for sha in shas[:50]))


class RoundTwoStopTest(RoundTwoCase):
    """r02 멈춤·종료 2 (계획 Q02 C, R8 · R11)."""

    def assert_nothing_written(self, code, needle):
        before = self.snapshot()
        got, out, err = self.run_apply()
        self.assertEqual((got, out), (code, ""))
        self.assertTrue(err.startswith("round_classify: ") and needle in err, err)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(os.path.exists(self.md))

    def test_no_previous_column(self):
        self.setup_round()
        self.write_result(R2_ROWS, header=R2_HEADER.replace("r01_bottleneck", "other"))
        self.assert_nothing_written(2, "no column r01_bottleneck")

    def test_note_without_bottleneck(self):
        rows = list(R2_ROWS)
        rows[3] = r2row(SHA_N1, "normal", "done", "old", "", "남은 글")
        self.write_result(rows, header=R2_HEADER)
        self.setup_round()
        self.assert_nothing_written(1, f"{SHA_N1} normal: r02_bottleneck is blank but r02_note has text")


# r13 00fff202b71c (normal) · 22d12b8f0a3d (malware) [추측] 도구 규칙
R06_NORMAL = ("combase.dll!CoInitializeEx 안 기본 대답 NtQueryInformationProcess "
              "(unsupported_process_info_class) seq 734 → rax 0x0 → 끝 (process_exit 0x00000001 seq 862)")
R06_MALWARE = ("advapi32.dll!RegLoadMUIStringW 안 기본 대답 NtQueryVirtualMemory "
               "(region_commit_charge_unavailable) seq 20230 → rax 0x0 → 끝 (process_exit 0x00000001 seq 20278)")
R06_EXPECT_NORMAL = ("[추측] CoInitializeEx rax 0 = 성공 — 그 안 NtQueryInformationProcess "
                     "(unsupported_process_info_class) 기본 대답 seq 734 은 결과에 안 닿음 · 끝은 앱 몫 (r06 규칙)")
R06_EXPECT_MALWARE = ("[추측] RegLoadMUIStringW rax 0 = 성공 — 그 안 NtQueryVirtualMemory "
                      "(region_commit_charge_unavailable) 기본 대답 seq 20230 은 결과에 안 닿음 · 끝은 앱 몫 (r06 규칙)")
R06_CANDIDATE = "exit → syscall_default → NtQueryInformationProcess"
R06_ROWS = [crow(SHA_M1, "malware", "exit → syscall_default → NtQueryVirtualMemory", R06_MALWARE),
            crow(SHA_N1, "normal", R06_CANDIDATE, R06_NORMAL)]
# 357 ⑨ (QA 356) r17 classify.csv 225 · 1149 줄의 candidate · note 그대로 [추측] 도구 규칙
R06_ZERO_FAIL_ROWS = [
    crow(SHA_M1, "malware", "exit → syscall_default → NtQueryInformationProcess",
         ("SHELL32.dll!ShellExecuteExW 안 기본 대답 NtQueryInformationProcess "
          "(unsupported_process_info_class) seq 984 → rax 0x0 → 끝 (process_exit 0x00000000 seq 4807)")),
    crow(SHA_D, "malware", "exit → syscall_default → NtOpenKeyEx",
         ("wininet.dll!InternetOpenUrlA 안 기본 대답 NtOpenKeyEx (wow64_view_unsupported) "
          "seq 3297 → rax 0x0 → 끝 (process_exit 0x00000000 seq 4741) · 이름 .DEFAULT (root 0x1c4)"))]
R06_ZERO_FAIL_467B_ROWS = [
    crow(SHA_M1, "malware", "exit → syscall_default → NtCreateFile",
         ("KERNEL32.DLL!CreateFileA 안 기본 대답 NtCreateFile (path_prefix_unsupported) "
          "seq 4896 → rax 0x0 → 끝 (process_exit 0x00000000 seq 4964) · 이름 \\??\\SICE")),
    crow(SHA_D, "malware", "exit → syscall_default → NtQueryVirtualMemory",
         ("PSAPI.DLL!GetMappedFileNameW 안 기본 대답 NtQueryVirtualMemory (mapped_filename_unavailable) "
          "seq 54104 → rax 0x0 → 끝 (process_exit 0x00000000 seq 54322)")),
    crow(SHA_N1, "normal", "exit → syscall_default → NtAllocateVirtualMemory",
         ("KERNEL32.DLL!VirtualAllocExNuma 안 기본 대답 NtAllocateVirtualMemory (allocation_options_unsupported) "
          "seq 902 → rax 0x0 → 끝 (process_exit 0x00000000 seq 921)"))]
LONG_CANDIDATE = "entry → time_limit → no_events"
LONG_CPU = "entry → cpu_exception → UC_ERR_READ_UNMAPPED → combase.dll+0x55b5a"
LONG_NOTE = "exception UC_ERR_READ_UNMAPPED seq 3894 → process_exit 0xc0000005 seq 3903"
LONG_EXPECT = ("[긴 실행 (D139 Q4) — 본 실행은 entry → time_limit → no_events (끝 seq 180)] " + LONG_NOTE)


class R06RoundOneTest(ApplyCase):
    """r01 에서는 지난 done 규칙을 쓰지 않는다."""

    def test_r06_round_one(self):
        # r13 00fff202b71c · 22d12b8f0a3d [추측] 도구 규칙
        self.write_types(TYPES + ("syscall_default",))
        self.setup_round(R06_ROWS, ["exit,,"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        for row in R06_ROWS:
            self.assertEqual(self.values()[(row["sha256"], row["set"])], (row["candidate"], row["note"]))
        self.assertNotIn("r06 규칙 done", self.apply_md())


class ApplyRulesTest(RoundTwoCase):
    """QA r06 규칙과 긴 실행 바꿈 (계획 319)."""

    def prepare_r06(self, mode):
        """규칙 우선순위·배제 조건별 입력과 기대값."""
        rows = [dict(row) for row in R06_ROWS]
        normal = rows[1]
        last = CPU if mode == "previous" else "done"
        decisions = ["exit,,"]
        expected = ("done", f"{R06_EXPECT_NORMAL} · {R06_NORMAL}")
        if mode == "rax":
            normal["note"] = R06_NORMAL.replace("rax 0x0", "rax 0x1")
        if mode == "prefix":
            normal["candidate"] = R06_CANDIDATE.replace("syscall_default", "syscall_fail")
        if mode in ("previous", "rax", "prefix"):
            head = "" if mode == "previous" else "나빠짐 (r01 까지 done) · "
            expected = (normal["candidate"], head + normal["note"])
        if mode == "sha":
            value = "exit → syscall_default → X"
            decisions.append(f"{SHA_N1},{value},QA")
            expected = (value, "나빠짐 (r01 까지 done) · QA · " + R06_NORMAL)
        if mode == "exact":
            decisions.append(f"{R06_CANDIDATE},entry → unknown,")
            rows.append(crow(SHA_N2, "normal", R06_CANDIDATE, R06_NORMAL))
        rows.append(crow(SHA_D, "malware", "exit → unknown"))
        result = [r2row(row["sha256"], row["set"], last if row is normal else CPU) for row in rows]
        result[0] = r2row(SHA_M1, "malware", "done")
        self.write_result(result, header=R2_HEADER)
        self.setup_round(rows, decisions)
        return expected

    def test_r06_done(self):
        # r13 00fff202b71c · 22d12b8f0a3d [추측] 도구 규칙
        self.write_types(TYPES + ("syscall_default", "syscall_fail"))
        for mode in ("base", "previous", "rax", "sha", "exact", "prefix"):
            with self.subTest(mode=mode):
                expected = self.prepare_r06(mode)
                code, _, err = self.run_apply()
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(self.values()[(SHA_N1, "normal")], expected)
                self.assertEqual(self.values()[(SHA_M1, "malware")],
                                 ("done", f"{R06_EXPECT_MALWARE} · {R06_MALWARE}"))
                count = "2 (악성 1 / 정상 1)" if mode in ("base", "exact") else "1 (악성 1 / 정상 0)"
                self.assertIn(f"| r06 규칙 done | {count} |", self.apply_md())

    def prepare_longrun(self, folder, sha=False):
        """본 실행 두 줄과 긴 실행 두 줄을 분리해 쓴다."""
        # r13 0170c6a860c5 (malware) · c3c023856522 (normal) [추측] 도구 규칙
        rows = [crow(SHA_M1, "malware", LONG_CANDIDATE), crow(SHA_N1, "normal", LONG_CANDIDATE)]
        rows[0]["end_seq"], rows[1]["end_seq"] = "180", "3287"
        longrun = [crow(SHA_M1, "malware", LONG_CPU, LONG_NOTE),
                   crow(SHA_N1, "normal", LONG_CANDIDATE, "시간 한도 300.0 초 · 마지막 seq 3646")]
        decisions = ["entry,,"]
        if sha:
            decisions.append(f"{SHA_M1},entry → unknown,QA 글")
        self.write_types(TYPES + ("time_limit",))
        self.write_result([r2row(SHA_M1, "malware", CPU), r2row(SHA_N1, "normal", CPU)], header=R2_HEADER)
        self.setup_round(rows, decisions)
        os.makedirs(folder, exist_ok=True)
        self.write_bytes(os.path.join(folder, "classify.csv"), round_classify.csv_text(longrun).encode())

    def test_longrun_fill(self):
        # r13 0170c6a860c5 · c3c023856522 [추측] 도구 규칙
        original = os.getcwd()
        self.addCleanup(os.chdir, original)
        for mode in ("explicit", "off", "default", "sha"):
            with self.subTest(mode=mode):
                os.chdir(self.root)
                folder = os.path.join(self.root, "lab", "runs", "longrun", "round02")
                self.prepare_longrun(folder, mode == "sha")
                extra = [] if mode == "off" else ["--longrun"]
                if mode in ("explicit", "sha"):
                    extra.append(folder)
                code, _, err = self.run_apply(*extra)
                self.assertEqual((code, err), (0, ""))
                value = LONG_CANDIDATE if mode == "off" else "entry → unknown" if mode == "sha" else LONG_CPU
                note = "" if mode == "off" else ("QA 글 · " if mode == "sha" else "") + LONG_EXPECT
                self.assertEqual(self.values()[(SHA_M1, "malware")], (value, note))
                self.assertEqual(self.values()[(SHA_N1, "normal")][0], LONG_CANDIDATE)
                if mode == "off":
                    self.assertNotIn("긴 실행 바꿈", self.apply_md())
                else:
                    self.assertIn("| 긴 실행 바꿈 | 2 (악성 1 / 정상 1) |", self.apply_md())

    def test_longrun_stop(self):
        # r13 0170c6a860c5 · c3c023856522 [추측] 도구 규칙
        for mode in ("folder", "file", "extra", "header"):
            with self.subTest(mode=mode):
                folder = os.path.join(self.root, mode)
                self.prepare_longrun(os.path.join(self.root, "valid"))
                code, needle = 2, "no longrun folder: "
                if mode != "folder":
                    os.makedirs(folder)
                    needle = "no longrun classify.csv: "
                if mode == "extra":
                    row = crow(SHA_X, "malware", "done")
                    self.write_bytes(os.path.join(folder, "classify.csv"), round_classify.csv_text([row]).encode())
                    code, needle = 1, f"longrun classify.csv: {SHA_X} malware not in classify.csv"
                if mode == "header":
                    self.write_bytes(os.path.join(folder, "classify.csv"), b"bad,header\n")
                    code, needle = 1, "longrun classify.csv header differs from round_classify.py CSV_COLUMNS"
                before = self.snapshot()
                got, out, err = self.run_apply("--longrun", folder)
                self.assertEqual((got, out), (code, ""))
                self.assertTrue(err.startswith("round_classify: ") and needle in err, err)
                self.assertEqual(self.snapshot(), before)
                self.assertFalse(os.path.exists(self.md))

    def test_longrun_sha_warn(self):
        """긴 실행에 sha 결정을 덮으면 후보 둘과 결정을 경고 표에 남긴다."""
        # QA 398 ④ · r22 42afece193b0 [추측] 도구 규칙
        for sha in (True, False):
            with self.subTest(sha=sha):
                self.setUp()
                folder = os.path.join(self.root, "longrun")
                self.prepare_longrun(folder, sha)
                code, _, err = self.run_apply("--longrun", folder)
                self.assertEqual((code, err), (0, ""))
                md = self.apply_md()
                if sha:
                    self.assertEqual(self.values()[(SHA_M1, "malware")],
                                     ("entry → unknown", "QA 글 · " + LONG_EXPECT))
                    self.assertIn("| 긴 실행 줄 sha 결정 | 1 (악성 1 / 정상 0) |", md)
                    self.assertIn("## 긴 실행 줄 sha 결정", md)
                    self.assertIn(f"| {SHA_M1} | malware | {LONG_CANDIDATE} | {LONG_CPU} | entry → unknown |", md)
                else:
                    self.assertNotIn("긴 실행 줄 sha 결정", md)

    # 357 ⑨ (QA 356) r17 15e8c703e4f1 · 7b2b66166e8f [추측] 도구 규칙
    def test_r06_zero_fail(self):
        self.write_types(TYPES + ("syscall_default",))
        self.write_result([r2row(row["sha256"], row["set"], "done") for row in R06_ZERO_FAIL_ROWS], R2_HEADER)
        self.setup_round(R06_ZERO_FAIL_ROWS, ["exit,,"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        for row in R06_ZERO_FAIL_ROWS:
            self.assertEqual(self.values()[(row["sha256"], row["set"])],
                             (row["candidate"], "나빠짐 (r01 까지 done) · " + row["note"]))
        self.assertIn("| r06 규칙 done | 0 (악성 0 / 정상 0) |", self.apply_md())

    def test_r06_zero_fail_467b(self):
        # p03 081a04c3abb6 seq 4896 · 08565f345878 seq 54104 · 6c8946a725a8 seq 902 — rax 0 셋 모두 성공 아님, r06 done 0.
        self.write_types(TYPES + ("syscall_default",))
        self.write_result([r2row(row["sha256"], row["set"], "done") for row in R06_ZERO_FAIL_467B_ROWS], R2_HEADER)
        self.setup_round(R06_ZERO_FAIL_467B_ROWS, ["exit,,"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        for row in R06_ZERO_FAIL_467B_ROWS:
            self.assertEqual(self.values()[(row["sha256"], row["set"])],
                             (row["candidate"], "나빠짐 (r01 까지 done) · " + row["note"]))
        self.assertIn("| r06 규칙 done | 0 (악성 0 / 정상 0) |", self.apply_md())


# ---------------------------------------------------------------- open (계획 Q02 B)

# r01 이 다 채워진 결과 CSV — skip 둘 (하나는 note 에 쉼표), 대상 여섯
OPEN_ROWS = [f"{SHA_M1},malware,cui,false,false,{CPU},stop seq 10", f"{SHA_D},malware,cui,false,false,done,끝",
             f"{SHA_S},malware,gui,false,true,skip,GUI DLL import", f"{SHA_N1},normal,cui,false,false,done,정상 종료",
             f"{SHA_N2},normal,cui,false,false,skip,\"dll, not exe\"", f"{SHA_N3},normal,cui,false,false,{DLL},dll",
             f"{SHA_D},normal,cui,false,false,{PROC},QA 확인 · hard seq 6", f"{SHA_F},normal,cui,false,false,done,old"]
OPEN_SKIPS = {(SHA_S, "malware"): ("skip", "GUI DLL import"), (SHA_N2, "normal"): ("skip", "dll, not exe")}


class OpenCase(ApplyCase):
    """r01 이 채워진 결과 CSV 도우미."""

    def setUp(self):
        super().setUp()
        self.write_result(OPEN_ROWS)

    def assert_refused(self, code, needle, round_id="02"):
        before = self.snapshot()
        got, out, err = self.run_open(round_id)
        self.assertEqual((got, out), (code, ""))
        self.assertTrue(err.startswith("round_classify: ") and needle in err, err)
        self.assertEqual(self.snapshot(), before)


class FirstOpenTest(OpenCase):
    """처음 한 번 목록을 전체 열기에 적용한다."""

    # [추측] 도구 규칙 — D151 (331)
    def prepare_first(self):
        self.write_result(OPEN_ROWS + [f"{SHA_X},normal,gui,false,true,skip,third"])
        self.first = os.path.join(self.root, "first.csv")
        self.list_rows = [[SHA_S, "malware", "gui", "false", "true"],
                          [SHA_N2, "normal", "cui", "false", "false"]]
        self.save_first(self.list_rows)

    def save_first(self, rows, path=None, header=None):
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(header or round_classify.FIRST_COLUMNS)
        writer.writerows(rows)
        self.write_bytes(path or self.first, buffer.getvalue().encode())

    def first_open(self, *extra):
        return self.run_main(["open", "--round", "02", "--csv", self.csv, "--first", self.first, *extra])

    def test_full_first_bytes_counts(self):
        self.prepare_first()
        before = self.result_data().splitlines()
        code, out, err = self.first_open()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"opened r02: blank {len(OPEN_ROWS)} (first 2) "
                         f"(malware 3 / normal 5) · skip 1 (malware 0 / normal 1) → {self.csv}\n")
        values = self.values("02")
        for sha, name, *_ in self.list_rows:
            self.assertEqual(values[(sha, name)], ("", ""))
        self.assertEqual(values[(SHA_X, "normal")], ("skip", "third"))
        self.assertTrue(all(new.startswith(old + b",") for old, new in
                            zip(before, self.result_data().splitlines())))
        self.assertNotIn(b"\n", self.result_data().replace(b"\r\n", b""))

    def test_multiple_lists(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate):
                self.prepare_first()
                second = os.path.join(self.root, "second.csv")
                self.save_first(self.list_rows[:1])
                self.save_first(self.list_rows[:1] if duplicate else self.list_rows[1:], second)
                before = self.snapshot()
                code, out, err = self.first_open("--first", second)
                self.assertEqual(code, 1 if duplicate else 0)
                if duplicate:
                    self.assertIn("open stopped", err)
                    self.assertEqual(self.snapshot(), before)
                else:
                    self.assertIn("(first 2)", out)
                    self.assertTrue(all(self.values("02")[(r[0], r[1])] == ("", "") for r in self.list_rows))

    def test_first_problems_preserve(self):
        for mode in ("absent", "not_skip", "attributes", "duplicate"):
            with self.subTest(mode=mode):
                self.prepare_first()
                rows = [r[:] for r in self.list_rows]
                if mode == "absent":
                    rows[0][0] = "a" * 64
                elif mode == "not_skip":
                    rows[0] = [SHA_M1, "malware", "cui", "false", "false"]
                elif mode == "attributes":
                    rows[0][2] = "cui"
                else:
                    rows.append(rows[0])
                self.save_first(rows)
                before = self.snapshot()
                code, out, err = self.first_open()
                self.assertEqual((code, out), (1, ""))
                self.assertIn("open stopped", err)
                self.assertEqual(self.snapshot(), before)

    def test_first_input_errors(self):
        for mode in ("missing", "header", "width", "result_header"):
            with self.subTest(mode=mode):
                self.prepare_first()
                if mode == "missing":
                    os.unlink(self.first)
                elif mode == "header":
                    self.save_first(self.list_rows, header=["wrong"] * 5)
                elif mode == "width":
                    self.save_first([self.list_rows[0][:-1]])
                else:
                    self.write_result(OPEN_ROWS, RESULT_HEADER.replace("subsystem", "other"))
                before = self.snapshot()
                self.assertEqual(self.first_open()[0], 2)
                self.assertEqual(self.snapshot(), before)

    def test_first_extra_columns(self):
        self.prepare_first()
        self.save_first([row + ["unused"] for row in self.list_rows],
                        header=list(round_classify.FIRST_COLUMNS) + ["extra"])
        self.assertEqual(self.first_open()[0], 0)


class FirstReducedTest(ApplyCase):
    """줄임 열기의 처음 듦과 감시조 우선 검사를 확인한다."""

    # [추측] 도구 규칙 — D151 (331)
    prepare = ReducedOpenTest.prepare
    reduced = ReducedOpenTest.reduced
    save_first = FirstOpenTest.save_first
    HEADER = "sha256,set,subsystem,dotnet,gui_dll_imports,r01_bottleneck,r01_note,r02_bottleneck,r02_note"

    def save_inputs(self):
        rows = [row.replace(",normal,", ",normal,gui,false,true,", 1) for row in self.rows]
        self.write_result(rows, self.HEADER)
        self.write_bytes(self.grade, round_classify.grade_csv_text(self.grades).encode())
        self.first = os.path.join(self.root, "first.csv")
        self.save_first([["1" * 64, "normal", "gui", "false", "true"]])

    def test_reduced_first(self):
        self.prepare()
        before = self.result_data().splitlines()
        code, out, err = self.reduced("--first", self.first)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("blank 4 (watch 1 · fault 1 · undecided 1 · first 1)", out)
        self.assertIn("carry 2", out)
        self.assertIn("skip 0", out)
        self.assertEqual(list(self.values("03").values()),
                         [("", ""), ("", ""), ("", ""), ("carry", "r02"), ("carry", "r02"), ("", "")])
        self.assertTrue(all(new.startswith(old + b",") for old, new in
                            zip(before, self.result_data().splitlines())))

    def test_reduced_first_stops(self):
        for mode in ("not_skip", "skip_watch"):
            with self.subTest(mode=mode):
                self.prepare()
                if mode == "not_skip":
                    self.save_first([["2" * 64, "normal", "gui", "false", "true"]])
                else:
                    self.write_bytes(self.watch, f"sha256,set\n{'1' * 64},normal\n".encode())
                before = self.snapshot()
                code, out, err = self.reduced("--first", self.first)
                self.assertEqual((code, out), (1, ""))
                self.assertIn("open stopped", err)
                self.assertEqual(self.snapshot(), before)


class OpenTest(OpenCase):
    """열 열기 — 바이트·표준 출력·권한 (계획 Q02 B, O1 ~ O3)."""

    def test_bytes(self):
        old = self.result_data().split(b"\r\n")
        code, _, err = self.run_open()
        self.assertEqual((code, err), (0, ""))
        data = self.result_data()
        new = data.split(b"\r\n")
        self.assertEqual(new[0], (RESULT_HEADER + ",r02_bottleneck,r02_note").encode())
        self.assertEqual((len(new), new[-1]), (len(old), b""))
        self.assertNotIn(b"\n", data.replace(b"\r\n", b""))
        for before, after in zip(old[1:-1], new[1:-1]):
            self.assertTrue(after.startswith(before + b","), after)       # 옛 줄이 새 줄의 앞부분
        self.assertTrue(new[3].endswith(b",skip,GUI DLL import,skip,GUI DLL import"))
        self.assertTrue(new[5].endswith(b",skip,\"dll, not exe\",skip,\"dll, not exe\""))
        for number in (1, 2, 4, 6, 7, 8):
            self.assertEqual(new[number], old[number] + b",,")               # 대상 줄 끝 `,,`
        values = self.values("02")
        self.assertEqual({key: value for key, value in values.items() if value != ("", "")}, OPEN_SKIPS)

    def test_stdout(self):
        code, out, _ = self.run_open()
        self.assertEqual(code, 0)
        self.assertEqual(out, "opened r02: blank 6 (malware 2 / normal 4) · skip 2 (malware 1 / normal 1) "
                              f"→ {self.csv}\n")

    def test_mode_kept(self):
        self.write_result(OPEN_ROWS, mode=0o640)
        self.assertEqual(self.run_open()[0], 0)
        self.assertEqual(os.stat(self.csv).st_mode & 0o777, 0o640)
        self.assertEqual([name for name in os.listdir(self.root) if name.endswith(".tmp")], [])

    # 357 ⑤ (QA 356) r17 정상 빈칸 [추측] 도구 규칙
    def test_prev_unrun_open(self):
        self.write_result([f"{SHA_N1},normal,cui,false,false,,", OPEN_ROWS[0], OPEN_ROWS[4]])
        before = self.snapshot()
        for extra in ([], ["--prev-unrun", "malware"]):
            code, _, err = self.run_main(["open", "--round", "02", "--csv", self.csv, *extra])
            self.assertEqual(code, 1)
            self.assertIn("r01_bottleneck is blank in 1 row(s) (malware 0 / normal 1)", err)
            self.assertEqual(self.snapshot(), before)
        code, out, err = self.run_main(["open", "--round", "02", "--csv", self.csv, "--prev-unrun", "normal"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, f"opened r02: blank 2 (prev unrun normal 1) (malware 1 / normal 1) · skip 1 (malware 0 / normal 1) → {self.csv}\n")
        values = self.values("02")
        self.assertEqual(values[(SHA_N1, "normal")], ("", ""))
        self.assertEqual(values[(SHA_M1, "malware")], ("", ""))
        self.assertEqual(values[(SHA_N2, "normal")], ("skip", "dll, not exe"))
        for old, new in zip(before[0].splitlines(), self.result_data().splitlines()):
            self.assertTrue(new.startswith(old + b","))


class OpenRefuseTest(OpenCase):
    """열 열기 거절 — 종료 2·1, 아무것도 안 씀 (계획 Q02 B, O4 ~ O9)."""

    def test_already_open(self):
        self.assertEqual(self.run_open()[0], 0)
        self.assert_refused(2, "column r02_bottleneck already exists")

    def test_note_column_exists(self):
        self.write_result([row + "," for row in OPEN_ROWS], header=RESULT_HEADER + ",r02_note")
        self.assert_refused(2, "column r02_note already exists")

    def test_no_previous_round(self):
        self.assert_refused(2, "no column r02_bottleneck", "03")

    def test_round_too_small(self):
        for round_id in ("01", "00"):
            with self.subTest(round_id=round_id):
                self.assert_refused(2, "open needs round 02 or later", round_id)

    def test_previous_blank(self):
        self.write_result(RESULT_ROWS)
        self.assert_refused(1, "open stopped — r01_bottleneck is blank in 6 row(s) (malware 2 / normal 4), "
                               "nothing written")

    def test_result_shape(self):
        good = "".join(line + "\r\n" for line in [RESULT_HEADER] + OPEN_ROWS).encode()
        cases = ((b"\xef\xbb\xbf" + good, "starts with BOM"), (good.replace(b"\r\n", b"\n"), "does not end with CRLF"),
                 (good + f"{SHA_X},normal\r\n".encode(), "line 10 has 2 fields, header has 7"))
        for data, needle in cases:
            with self.subTest(needle=needle):
                self.write_bytes(self.csv, data)
                self.assert_refused(2, needle)

    def test_no_csv(self):
        os.rename(self.csv, self.csv + ".away")
        code, out, err = self.run_open()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no result CSV", err)
        self.assertEqual(sorted(os.listdir(self.root)), ["result.csv.away", "round01", "types.csv"])


class OpenChainTest(OpenCase):
    """열 열기 뒤 잇기 — apply·다음 회차·targets (계획 Q02 B, O10 ~ O12)."""

    def fill_round_02(self):
        """r02 를 열고 대상 여섯 줄을 모두 done 으로 채운다."""
        self.assertEqual(self.run_open()[0], 0)
        self.setup_round([crow(sha, set_name, "done", "끝") for (sha, set_name), value in self.values("02").items()
                          if value[0] != "skip"], ["done,,"])
        return self.run_apply("--round", "02")

    def test_apply_after_open(self):
        code, out, err = self.fill_round_02()
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("filled 6 (done 6 / bottleneck 0) · untouched 0 · left blank 0"))
        values = self.values("02")
        self.assertEqual(sorted(value for value in values.values() if value[0] != "skip"), [("done", "끝")] * 6)
        self.assertEqual({key: value for key, value in values.items() if value[0] == "skip"}, OPEN_SKIPS)

    def test_next_round(self):
        self.assertEqual(self.fill_round_02()[0], 0)
        code, out, err = self.run_open("03")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("opened r03: blank 6 (malware 2 / normal 4) · skip 2 "))
        values = self.values("03")
        self.assertEqual({key: value for key, value in values.items() if value != ("", "")}, OPEN_SKIPS)

    def test_targets_after_open(self):
        select = round_classify.round_runner.select_targets
        self.write_result([row if ",skip," in row else row.split(",false,")[0] + ",false,false,,"
                           for row in OPEN_ROWS])                                # r01 열을 처음 연 꼴
        first = select(self.csv, "01", "/root")
        self.write_result(OPEN_ROWS)
        self.assertEqual(self.run_open()[0], 0)
        targets = select(self.csv, "02", "/root")
        self.assertEqual(targets, first)                                         # r01 때 고른 줄과 같음
        self.assertEqual(len(targets), 6)
        self.assertFalse([path for _, path in targets if SHA_S in path or SHA_N2 in path])


class AddOpenTest(ApplyCase):
    """새 줄을 추가하는 전체 열기와 실패 시 보존."""

    # @brief 기존 줄과 추가 목록을 준비한다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def prepare_add(self):
        """기존 두 set과 새 x86 두 줄을 만든다."""
        self.old = [f"{SHA_M1},malware,cui,0,,done,,done,",
                    f"{SHA_N1},normal,gui,0,,done,,done,"]
        self.write_result(self.old, RESULT_HEADER + ",r02_bottleneck,r02_note")
        self.listing = os.path.join(self.root, "add.csv")
        self.new = [f"{sha},malware_x86,gui,0," for sha in (SHA_X, SHA_F)]
        self.save_add(self.new)

    # @brief 주어진 추가 목록을 CSV로 쓴다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def save_add(self, rows):
        """추가 목록을 LF CSV로 쓴다."""
        self.write_bytes(self.listing, (",".join(round_classify.FIRST_COLUMNS) + "\n" +
                                       "\n".join(rows) + "\n").encode())

    # @brief 추가 목록으로 회차를 열어 결과를 모은다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def open_add(self, *extra):
        """준비한 목록으로 r03을 연다."""
        return self.run_main(["open", "--round", "03", "--csv", self.csv, "--add", self.listing, *extra])

    # @brief 새 줄의 자리와 기존 줄 바이트 보존을 확인한다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def test_add_rows(self):
        """기존 바이트에 두 칸을 더하고 새 줄은 정렬해 끼운다."""
        self.prepare_add()
        before = self.result_data().splitlines()
        code, out, err = self.open_add()
        self.assertEqual((code, err), (0, ""))
        data = self.result_data()
        rows = list(csv.reader(io.StringIO(data.decode())))
        self.assertEqual([(r[1], r[0]) for r in rows[1:]], sorted((r[1], r[0]) for r in rows[1:]))
        lines = data.splitlines()
        for line in before[1:]:
            self.assertIn(line + b",,", lines)
        added = [row for row in rows[1:] if row[1] == "malware_x86"]
        self.assertEqual(len(added), len(self.new))
        for row in added:
            self.assertEqual(len(row), len(rows[0]))
            self.assertEqual(row[5:], [""] * (len(rows[0]) - 5))
        self.assertIn(f"(added malware_x86 {len(added)})", out)
        self.assertIn(f" / malware_x86 {len(added)}", out)
        self.assertEqual(data.count(b"\r\n"), len(rows))

    # @brief 기존 줄의 전 회차 빈칸만 열기를 막는지 확인한다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def test_add_prev_blank_stops(self):
        """추가 줄의 빈칸은 멈춤 사유가 아니다."""
        self.prepare_add()
        fields = self.old[0].split(",")
        fields[-2] = ""
        self.write_result([",".join(fields), self.old[1]], RESULT_HEADER + ",r02_bottleneck,r02_note")
        before = self.snapshot()
        code, _, err = self.open_add()
        self.assertEqual(code, 1)
        self.assertEqual(self.snapshot(), before)
        self.assertNotIn("malware_x86", err)

    # @brief 잘못된 추가 목록은 쓰기 전에 거절한다.
    # @note 우리 시험 (369b): 계획 시험 표 3행.
    def test_add_refused(self):
        """중복·잘못된 키·줄임 열기에서 결과 파일 보존."""
        cases = (([f"{SHA_M1},malware_x86,gui,0,"], (), "already in result CSV"),
                 (None, (), "repeats in add lists"), (None, ("twice",), "repeats in add lists"),
                 (None, ("--reduced",), "--add cannot be used with --reduced"),
                 ([f"{SHA_X},other,gui,0,"], (), "bad set"), (["bad,malware_x86,gui,0,"], (), "bad sha256"))
        for rows, extra, message in cases:
            with self.subTest(message=message, extra=extra):
                self.prepare_add()
                if rows is not None:
                    self.save_add(rows)
                elif not extra:
                    self.save_add(self.new + self.new[:1])
                if extra == ("twice",):
                    extra = ("--add", self.listing)
                before = self.snapshot()
                code, _, err = self.open_add(*extra)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
                self.assertEqual(self.snapshot(), before)


class ApplySetTest(RoundTwoCase):
    """x86 채우기와 기존 악성·정상 표의 경계를 확인한다."""

    # @brief pfuzzer 한 줄을 채우고 x86 항목에 센다.
    # @note 우리 시험 (431): pfuzzer 한 줄을 채우고 x86 항목에 센다.
    def test_pfuzzer_fill(self):
        """pfuzzer 한 줄을 채우고 x86 항목에 센다."""

        sha = "a" * 64
        row = crow(sha, "pfuzzer", DLL, "dll")
        self.write_result(R2_ROWS + [r2row(sha, "pfuzzer", "done")], header=R2_HEADER)
        self.setup_round(R2_CLASSIFY + [row], R2_DECISIONS + [f"{sha},,QA pfuzzer"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.values()[sha, "pfuzzer"][0], DLL)
        self.assertIn("x86 set (pfuzzer) | classify 1 · 채움 1", self.apply_md())


    # @brief 항목 표의 기존 줄과 x86 전용 줄을 확인한다.
    # @note 우리 시험 (369c): 계획 시험 표 2행.
    def check_items(self, before, after, rows):
        """기존 항목은 결정 수·나빠짐 꼬리만 바뀐다."""
        old = before.split("## 항목\n")[1].split("\n\n")[0].splitlines()
        new = after.split("## 항목\n")[1].split("\n\n")[0].splitlines()
        for line in old:
            if line.startswith("| 결정 줄 |"):
                line = f"| 결정 줄 | {len(R2_DECISIONS) + len(rows[:1])} |"
            if line.startswith("| 나빠짐 ("):
                line = line[:-2] + f" · x86 {len(rows[:1])} |"
            self.assertIn(line, new)
        done = sum(row["candidate"] == "done" for row in rows)
        values = self.values()
        blank = sum(not values[row["sha256"], row["set"]][0] for row in rows)
        self.assertEqual(new[-1], f"| x86 set (malware_x86) | classify {len(rows)} · 채움 {len(rows) - blank} "
                         f"(done {done}) · 결과 CSV 빈칸 {blank} |")

    # @brief x86 병목 표와 결정의 맞은 수를 확인한다.
    # @note 우리 시험 (369c): 계획 시험 표 2행.
    def check_tables(self, before, after, rows):
        """기존 병목 표는 그대로이고 x86 표에는 두 열쇠만 있다."""
        title = f"## r{self.ROUND} 병목 (단계 → 원인)"
        old = before.split(title + "\n")[1].split("\n\n## 나빠짐")[0]
        new = after.split(title + "\n")[1].split("\n\n" + title + " — x86")[0]
        self.assertEqual(old, new)
        section = after.split(title + " — x86\n")[1].split("\n\n")[0]
        keys = {round_classify.bottleneck_key(row) for row in rows}
        self.assertEqual(len(keys), len(rows))
        self.assertEqual(len(section.splitlines()) - 2, len(keys))
        for key in keys:
            count = sum(round_classify.bottleneck_key(row) == key for row in rows)
            self.assertIn(f"| {key} | {count} |", section)
        self.assertNotIn("맞은 x86", before)
        self.assertIn("| 맞은 정상 | 맞은 x86 | 이번에 채움 |", after)
        self.assertIn(f"| {rows[0]['sha256']} | - | 있음 | 0 | 0 | {len(rows[:1])} | {len(rows[:1])} |", after)
        label = after.split("## 나빠짐\n")[1].splitlines()[0]
        self.assertTrue(label.endswith(f" · x86 {len(rows[:1])}"))

    # @brief x86 두 줄의 채우기와 이전 회차 비교를 확인한다.
    # @note 우리 시험 (369c): 계획 시험 표 2행.
    def test_x86_counts(self):
        """x86 결정은 독립 집계되고 결과 CSV에 반영된다."""
        self.setup_round()
        self.assertEqual(self.run_apply()[0], 0)
        before = self.apply_md()
        x1, x2 = "a" * 64, "b" * 64
        rows = [crow(x1, "malware_x86", DLL, "dll"), crow(x2, "malware_x86", "done", "끝")]
        self.write_result(R2_ROWS + [r2row(x1, "malware_x86", "done"),
                                    r2row(x2, "malware_x86", CPU)], header=R2_HEADER)
        self.setup_round(R2_CLASSIFY + rows, R2_DECISIONS + [f"{x1},,QA x86"])
        code, _, err = self.run_apply()
        self.assertEqual((code, err), (0, ""))
        after = self.apply_md()
        self.check_items(before, after, rows)
        self.check_tables(before, after, rows)
        for row in rows:
            self.assertEqual(self.values()[row["sha256"], row["set"]][0], row["candidate"])


class PatchTest(unittest.TestCase):
    """211 남은 작은 정정 (계획 P)."""

    def test_md_cell_backslash(self):
        cell = round_classify.md_cell("a\\|b")
        self.assertEqual(cell, "a\\\\\\|b")
        self.assertEqual(bare_pipes("| " + cell + " |"), 2)
        self.assertEqual(bare_pipes("| " + round_classify.md_cell("x\\") + " |"), 2)

    def test_clean_text_same_as_before(self):
        texts = ("", "plain", "a\x00b\x7f", "‎ x", "x" * 79 + "\x07y", "x" * 80 + "\x07",
                 "가" * 300, "\ud800z", 12345, None)
        for text in texts:
            for limit in (0, 1, 80, 81, 200, 300):
                with self.subTest(text=repr(text)[:20], limit=limit):
                    self.assertEqual(round_classify.clean_text(text, limit), old_clean_text(text, limit))


if __name__ == "__main__":
    unittest.main()
