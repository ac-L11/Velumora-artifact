#!/usr/bin/env python3
"""꾸민 CSV·정상 로그로 악성 이름 거름과 승패 출력을 확인한다 (522)."""

import sys

sys.dont_write_bytecode = True

import os

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from contextlib import redirect_stderr, redirect_stdout
import csv
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import malicious_count as tool
from test_pfuzzer_compare import api, start, log_bytes, plant_notes, write_text

A, B, C, D = (letter * 64 for letter in "abcd")


def item(sha, name, col="나", ours="base", kind="API", via="", offset="0001"):
    """항목 하나를 입력 CSV 칸으로 만든다."""
    return dict(zip(tool.ITEM_FIELDS, (sha, kind, name, offset, "", ours, col, via)))


def standing(sha, ours, theirs, copy=None, fold=None, their_fold=None):
    """세 규칙의 같은 낱말 수와 승패를 만든다."""
    copy = ours if copy is None else copy
    fold = ours if fold is None else fold
    their_fold = theirs if their_fold is None else their_fold
    return dict(zip(tool.compare.STANDING_FIELDS,
                    (sha, tool.compare.standing_result(ours, theirs), ours, theirs, "no",
                     tool.compare.standing_result(copy, theirs), copy, 0,
                     tool.compare.standing_result(fold, their_fold), fold, their_fold)))


class MaliciousCountTest(unittest.TestCase):
    """임시 자료만 읽고 실제 PE 실행 없이 계약을 확인한다."""

    def setUp(self):
        """notes·낱말·세 CSV와 정상 로그 네 폴더를 준비한다."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.notes, self.normal, self.compare = [self.root / p for p in ("notes", "normal", "compare")]
        plant_notes(self.notes)
        self.compare.mkdir()
        self.vocab = self.root / "vocab.tsv"
        write_text(self.vocab, "name\tlayer\nGetModuleHandle\tapi\nRegOpenKeyEx\tapi\nShowWindow\tapi\n"
                   "NtCommon\tsyscall\nNtRare\tsyscall\nNtOs\tsyscall\n")
        self.items = [item(A, "Same", "가", offset=str(i)) for i in range(5)]
        self.items += [item(A, "RegOpenKeyExA"), item(A, "NtRare", "다", kind="SYS", via="direct"),
                       item(A, "GetModuleHandleA"), item(A, "GetModuleHandleW", ours="explore"),
                       item(A, "NtCommon", "다", kind="SYS", via="api:Unknown"),
                       item(B, "RegOpenKeyExW", ours="explore"),
                       item(B, "NtRare", "다os", kind="SYS", via="direct")]
        self.standings = [standing(A, 5, 6, copy=6, fold=4, their_fold=5), standing(B, 0, 0), standing(C, 0, 0)]
        self.samples = [dict(sha256=sha, category=category, group="group") for sha, category in
                        ((A, "Strong additions"), (B, tool.compare.NO_CATEGORY), (C, "No extra activity"))]
        self.save_inputs()
        self.plant_normal()

    def save_inputs(self):
        """변경한 꾸밈 자료를 입력 파일에 쓴다."""
        tool.write_csv(self.compare / "items.csv", tool.ITEM_FIELDS, self.items)
        tool.write_csv(self.compare / "standing.csv", tool.compare.STANDING_FIELDS, self.standings)
        tool.write_csv(self.compare / "compare.csv", ("sha256", "category", "group"), self.samples)

    def plant_normal(self):
        """자기 코드 둘·다른 모듈 하나·로그 없음 하나를 만든다."""
        calls = [api("GetModuleHandleW", "0x401001", seq=1),
                 dict(ev="api_ret", call=1), api("GetModuleHandleW", "0x401002", seq=2),
                 dict(ev="api_ret", call=2),
                 dict(ev="syscall", name="NtCommon", pid="0x1004", tid="0x100c", rip="0x402000")]
        self.write_log(A, start(A) + calls, True)
        self.write_log(B, start(B) + [api("GetModuleHandleA", "0x401001", from_mod=B + ".exe")])
        self.write_log(C, start(C) + [api("RegOpenKeyExW", "0x401001", from_mod="other.dll", callee="sys")])
        (self.normal / D).mkdir()
        (self.normal / "not-a-sha").mkdir()

    def write_log(self, sha, events, broken=False):
        """원문 로그를 TMPDIR 아래에만 쓴다."""
        folder = self.normal / sha
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "events.jsonl").write_bytes(log_bytes(events, broken))

    def invoke(self, *extra, out="out", code=0, normal_table=None):
        """CLI를 불러 상태와 표준 출력을 검사한다."""
        folder = self.root / out
        normal = ["--normal", str(self.normal)] if normal_table is None else ["--normal-table", str(normal_table)]
        args = ["--compare", str(self.compare)] + normal + ["--notes", str(self.notes),
                "--vocab", str(self.vocab), "--out", str(folder)] + list(map(str, extra))
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            actual = tool.main(args)
        self.assertEqual(actual, code, stderr.getvalue())
        if code == 2:
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
            self.assertTrue(stderr.getvalue().startswith("malicious_count: "))
        return folder, stdout.getvalue(), stderr.getvalue()

    def rows(self, folder, filename):
        """출력 CSV를 읽는다."""
        with (folder / filename).open(encoding="utf-8", newline="") as file:
            return list(csv.DictReader(file))

    def table(self, folder, label):
        """지정 규칙의 범주 표를 셀 목록으로 읽는다."""
        summary = (folder / "summary.md").read_text(encoding="utf-8")
        section = summary.split("## " + label + "\n", 1)[1].split("## ", 1)[0]
        return [[c.strip() for c in line.strip("|").split("|")] for line in section.splitlines()
                if line.startswith("|")][2:]

    def test_01_name_keys(self):
        """A/W 접기 조건과 syscall 대소문자 보존을 확인한다."""
        for name, expected in (("GetModuleHandleA", "getmodulehandle"), ("GetModuleHandleW", "getmodulehandle"),
                               ("ShowWindow", "showwindow"), ("RegOpenKeyExA", "regopenkeyex"),
                               ("X1W", "x1"), ("XYW", "xyw"), ("A", "a")):
            self.assertEqual(tool.name_key("API", name), expected)
        self.assertEqual(tool.name_key("SYS", "NtOpenFileA"), "NtOpenFileA")

    def test_02_denominator_and_symmetric_names(self):
        """중복 호출은 샘플당 한 번, 자기 코드 없는 로그는 세지 않는다."""
        folder, stdout, _ = self.invoke()
        names = {(r["kind"], r["key"]): r for r in self.rows(folder, "normal_names.csv")}
        common = names["API", "getmodulehandle"]
        self.assertEqual((common["normal_total"], common["normal_samples"], common["normal_rate"]), ("2", "2", "1.0000"))
        self.assertEqual(names["API", "regopenkeyex"]["normal_samples"], "0")
        self.assertEqual(names["SYS", "NtCommon"]["normal_samples"], "1")
        summary = (folder / "summary.md").read_text(encoding="utf-8")
        self.assertIn("폴더 4 · 읽힘 3 · 없음 1 · 깨진 로그 0 · 깨진 줄 1 · 분모 2", summary)
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertIn("normal 2 · malicious keys API 1 SYS 1 · kept items 3 · D317 win 2 lose 0", stdout)

    def test_03_strict_boundary(self):
        """5%는 버리고 4%와 정상에서 없는 이름은 남긴다."""
        self.assertFalse(tool.is_malicious(5, 100, 0.05))
        self.assertTrue(tool.is_malicious(4, 100, 0.05))
        self.assertTrue(tool.is_malicious(0, 100, 0.05))
        self.assertFalse(tool.is_malicious(100, 100, 1))

    def test_04_direct_and_excluded_columns(self):
        """직접 syscall 부분집합과 API 기본·탐색을 분리한다."""
        folder, _, _ = self.invoke()
        rows = self.rows(folder, "standing.csv")
        self.assertEqual([r["sha256"] for r in rows], [A, B, C])
        self.assertEqual([rows[0][f] for f in tool.OUT_FIELDS[3:8]], ["1", "0", "1", "1", "2"])
        self.assertEqual([rows[1][f] for f in tool.OUT_FIELDS[3:8]], ["0", "1", "0", "0", "1"])
        self.assertEqual([rows[2][f] for f in tool.OUT_FIELDS[3:8]], ["0"] * 5)
        self.assertEqual(list(rows[0]), tool.OUT_FIELDS)

    def test_05_three_standings(self):
        """짐·둘 다 0에서 이김으로 바뀌고 fold의 그들 칸을 따로 쓴다."""
        folder, _, _ = self.invoke()
        rows = self.rows(folder, "standing.csv")
        for suffix, same, total, other in (("", 5, 7, 6), ("_copy", 6, 8, 6), ("_fold", 4, 6, 5)):
            self.assertEqual([rows[0][f + suffix] for f in ("ours_same", "ours_total", "theirs_total", "standing")],
                             [str(same), str(total), str(other), "win"])
            self.assertEqual(rows[1]["standing" + suffix], "win")
            self.assertEqual(rows[2]["standing" + suffix], "both0")
        summary = (folder / "summary.md").read_text(encoding="utf-8")
        self.assertIn("- D317: 이김 0 → 2 · 비김 0 → 0 · 둘 다 0 2 → 1 · 짐 1 → 0", summary)
        self.assertIn("우리 합 5 → 8 ↔ 그들 6 · 바뀐 샘플 2 · 나빠진 샘플 0", summary)
        self.assertIn("- D412: 이김 0 → 2 · 비김 1 → 0", summary)

    def test_06_same_count_mismatch(self):
        """(가) 수 불일치를 정상 로그 읽기 전에 거절한다."""
        self.items.pop(0)
        self.save_inputs()
        with mock.patch.object(tool, "load_vocab", side_effect=AssertionError("heavy work")):
            folder, _, _ = self.invoke(code=2)
        self.assertFalse(folder.exists())

    def test_07_foreign_sha(self):
        """items에만 있는 SHA를 거절한다."""
        self.items.append(item(D, "Rare"))
        self.save_inputs()
        folder, _, _ = self.invoke(code=2)
        self.assertFalse(folder.exists())

    def test_08_existing_out(self):
        """파일·폴더·끊어진 링크도 있는 출력으로 본다."""
        write_text(self.root / "existing", "keep")
        self.invoke(out="existing", code=2)
        self.assertEqual((self.root / "existing").read_text(), "keep")
        (self.root / "directory").mkdir()
        self.invoke(out="directory", code=2)
        (self.root / "link").symlink_to(self.root / "absent")
        self.invoke(out="link", code=2)
        self.assertTrue((self.root / "link").is_symlink())

    def test_09_jobs_identical(self):
        """fork 풀 두 개와 직렬 실행의 네 출력 바이트가 같다."""
        first, _, _ = self.invoke("--jobs", "1", out="one")
        second, _, _ = self.invoke("--jobs", "2", out="two")
        self.assertEqual(sorted(p.name for p in first.iterdir()),
                         ["malicious_items.csv", "normal_names.csv", "normal_table.csv", "standing.csv", "summary.md"])
        for path in first.iterdir():
            self.assertEqual(path.read_bytes(), (second / path.name).read_bytes())
            self.assertNotIn(b"\r\n", path.read_bytes())

    def test_10_category_order_and_sums(self):
        """빈 범주를 포함한 legend 차례와 모든 수 칸의 합계를 확인한다."""
        folder, _, _ = self.invoke()
        expected = ["No extra activity", "Mild additions", "Strong additions", "Fully evasive",
                    tool.compare.NO_CATEGORY, "합계"]
        for label in tool.LABELS:
            rows = self.table(folder, label)
            self.assertEqual([r[0] for r in rows], expected)
            self.assertEqual(rows[1][1:], ["0", "0", "0", "0 (0 + 0)", "0 (0)", "0", "0", "0", "0", "0"])
            for i in (1, 2, 3, 6, 7, 8, 9, 10):
                self.assertEqual(int(rows[-1][i]), sum(int(r[i]) for r in rows[:-1]))
            self.assertEqual(rows[-1][4:6], ["2 (1 + 1)", "1 (1)"])

    def test_11_item_order_and_spellings(self):
        """남은 항목 차례와 후보 이름의 표기·중복 수를 확인한다."""
        folder, _, _ = self.invoke()
        items = self.rows(folder, "malicious_items.csv")
        self.assertEqual([r["name"] for r in items], ["RegOpenKeyExA", "NtRare", "RegOpenKeyExW"])
        self.assertEqual(list(items[0]), tool.ITEM_FIELDS + ["key", "normal_rate"])
        names = self.rows(folder, "normal_names.csv")
        self.assertEqual([(r["kind"], r["key"]) for r in names],
                         [("API", "getmodulehandle"), ("API", "regopenkeyex"), ("SYS", "NtCommon"), ("SYS", "NtRare")])
        self.assertEqual([names[1][k] for k in ("spellings", "items", "samples", "malicious")],
                         ["RegOpenKeyExA;RegOpenKeyExW", "2", "2", "yes"])

    def test_12_sha_duplicates_and_sets(self):
        """compare·standing의 중복 및 서로 다른 SHA 모임을 거절한다."""
        for index, target in enumerate((self.samples, self.standings)):
            target.append(target[0].copy())
            self.save_inputs()
            folder, _, _ = self.invoke(out="dup" + str(index), code=2)
            self.assertFalse(folder.exists())
            target.pop()
        self.standings.pop()
        self.save_inputs()
        folder, _, _ = self.invoke(code=2)
        self.assertFalse(folder.exists())

    def test_13_bad_headers(self):
        """입력 셋의 머리를 무거운 처리 전에 확인한다."""
        for index, filename in enumerate(("items.csv", "standing.csv", "compare.csv")):
            self.save_inputs()
            write_text(self.compare / filename, "wrong\n")
            with mock.patch.object(tool, "load_vocab", side_effect=AssertionError("heavy work")):
                folder, _, _ = self.invoke(out="bad" + str(index), code=2)
            self.assertFalse(folder.exists())

    def test_14_invalid_options(self):
        """잘못된 경계·jobs·없는 폴더를 출력 생성 전에 거절한다."""
        cases = [("--rare", value) for value in ("0", "-1", "2", "nan", "inf")]
        cases += [("--jobs", "0"), ("--normal", self.root / "absent"),
                  ("--notes", self.root / "absent"), ("--compare", self.root / "absent")]
        for index, flags in enumerate(cases):
            with self.subTest(flags=flags):
                folder, _, _ = self.invoke(*flags, out="bad" + str(index), code=2)
                self.assertFalse(folder.exists())

    def test_15_vocab_and_zero_denominator(self):
        """낱말 실패와 분모 0에서는 출력 폴더를 만들지 않는다."""
        write_text(self.vocab, "wrong\n")
        folder, _, _ = self.invoke(code=2)
        self.assertFalse(folder.exists())
        write_text(self.vocab, "name\tlayer\n")
        for sha in (A, B):
            self.write_log(sha, start(sha))
        folder, _, stderr = self.invoke(out="zero", code=2)
        self.assertFalse(folder.exists())
        self.assertIn("denominator is zero", stderr)

    def test_16_integer_and_missing_file(self):
        """정수가 아닌 수와 없는 필수 CSV를 거절한다."""
        self.standings[0]["ours_total_fold"] = "bad"
        self.save_inputs()
        folder, _, _ = self.invoke(code=2)
        self.assertFalse(folder.exists())
        self.standings[0]["ours_total_fold"] = 4
        self.save_inputs()
        (self.compare / "items.csv").unlink()
        folder, _, _ = self.invoke(out="missing", code=2)
        self.assertFalse(folder.exists())

    def test_17_broken_log_counts_and_no_names(self):
        """깨진 로그 수를 합치며 분모 밖 이름은 빼고 빈 후보도 허용한다."""
        counts, names = tool.merge_normal([(False, True, {"key"}, {"NtX"}, 1, 3),
                                           (False, False, {"ignored"}, {"NtY"}, 2, 4),
                                           (True, False, set(), set(), 0, 0)])
        self.assertEqual(counts, dict(folders=3, read=2, missing=1, bad_logs=3, broken=7, normal_total=1))
        self.assertEqual(names, {("API", "key"): 1, ("SYS", "NtX"): 1})
        self.items = self.items[:5]
        self.save_inputs()
        folder, _, _ = self.invoke()
        self.assertEqual(self.rows(folder, "normal_names.csv"), [])
        self.assertEqual(self.rows(folder, "malicious_items.csv"), [])

    def test_18_api_syscall_and_os_filter(self):
        """(다)는 API 아래 syscall도 세되 sys_os 항목은 빼고 읽는다."""
        events = start(A) + [api("Unknown", "0x401001", seq=1),
                            dict(ev="syscall", name="NtRare", pid="0x1004", tid="0x100c"),
                            dict(ev="syscall", name="NtOs", pid="0x1004", tid="0x100c")]
        self.write_log(A, events)
        vocab = tool.load_vocab(self.notes, self.vocab)
        vocab["layer"].remove("NtOs")
        result = tool.scan_normal(str(self.normal), A, vocab)
        self.assertEqual(result[:2], (False, True))
        self.assertEqual(result[3], {"NtRare"})

    def test_19_pers_mixed_with_api(self):
        """ext에 섞인 2칸 PERS 항목을 건너뛰고 API 이름만 읽는다."""
        vocab = tool.load_vocab(self.notes, self.vocab)
        key = sorted(vocab["keys"])[0]
        event = dict(ev="syscall", name="NtCreateKey", pid="0x1004", obj_root="0x0", obj_name=key,
                     status="0x00000000", args=["0x7f00", "0xf003f", "0x7f10"], out=dict(KeyHandle="0x20"))
        self.write_log(A, start(A) + [api("GetModuleHandleA", "0x401001"), event])
        log = tool.compare.read_log(str(self.normal / A), vocab, tool.compare.empty_counts(), "base")
        self.assertIn(("PERS", key), log["ext"])
        result = tool.scan_normal(str(self.normal), A, vocab)
        self.assertEqual(result[2], {"getmodulehandle"})
        self.invoke()


    def normal_table_rows(self):
        """분모 100·API 다섯 건의 표를 손으로 만든다."""
        # [추측] 도구 규칙 D494 (523): 판정 칸 없이 수와 지문만 준비한다.
        values = (100, 100, 0, 0, 0, 100)
        rows = [dict(kind="COUNT", key=key, value=str(value)) for key, value in zip(tool.COUNT_KEYS, values)]
        fingerprint = tool.vocab_fingerprint(tool.load_vocab(self.notes, self.vocab))
        return rows + [dict(kind="META", key="vocab_sha256", value=fingerprint),
                       dict(kind="API", key="regopenkeyex", value="5")]

    def save_normal_table(self, rows=None):
        """꾸민 정상 표를 임시 폴더에 쓴다."""
        path = self.root / "normal_table.csv"
        tool.write_csv(path, tool.TABLE_FIELDS, self.normal_table_rows() if rows is None else rows)
        return path

    def test_20_log_table(self):
        """정상 로그에서 나온 전수 표의 수·차례·지문을 확인한다."""
        folder, _, _ = self.invoke()
        rows = self.rows(folder, "normal_table.csv")
        expected = [("COUNT", key, str(value)) for key, value in
                    zip(tool.COUNT_KEYS, (4, 3, 1, 0, 1, 2))]
        fingerprint = tool.vocab_fingerprint(tool.load_vocab(self.notes, self.vocab))
        expected += [("META", "vocab_sha256", fingerprint),
                     ("API", "getmodulehandle", "2"), ("SYS", "NtCommon", "1")]
        self.assertEqual([tuple(row.values()) for row in rows], expected)
        self.assertNotIn(b"\r", (folder / "normal_table.csv").read_bytes())

    def test_21_table_roundtrip(self):
        """표 길은 로그를 읽지 않고 네 CSV와 요약 본문을 그대로 쓴다."""
        first, _, _ = self.invoke()
        path = first / "normal_table.csv"
        with mock.patch.object(tool, "collect_normal", side_effect=AssertionError("normal log")), \
                mock.patch.object(tool.compare, "read_log", side_effect=AssertionError("read log")):
            second, _, _ = self.invoke("--jobs", "7", normal_table=path, out="table")
        for filename in ("normal_names.csv", "malicious_items.csv", "standing.csv", "normal_table.csv"):
            self.assertEqual((first / filename).read_bytes(), (second / filename).read_bytes())
        before = (first / "summary.md").read_text(encoding="utf-8").splitlines()
        after = (second / "summary.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual([(a, b) for a, b in zip(before, after) if a != b],
                         [(f"- normal: {self.normal.resolve()}", f"- normal: {path.resolve()}")])
        self.assertEqual(len(before), len(after))

    def test_22_table_rare_boundary(self):
        """같은 표로 경계를 바꾸며 없는 이름은 0으로 읽는다."""
        path = self.save_normal_table()
        for index, rare in enumerate(("0.05", "0.06")):
            folder, _, _ = self.invoke("--rare", rare, normal_table=path, out="rare" + str(index))
            names = {(r["kind"], r["key"]): r for r in self.rows(folder, "normal_names.csv")}
            self.assertEqual(names["API", "regopenkeyex"]["malicious"], "no" if index == 0 else "yes")
            absent = names["API", "getmodulehandle"]
            self.assertEqual((absent["normal_samples"], absent["malicious"]), ("0", "yes"))

    def invalid_table_cases(self):
        """구조·중복·수 범위 오류를 정상 표의 작은 변경으로 만든다."""
        rows = self.normal_table_rows()
        cases = [rows[1:], rows + [rows[0]], rows + [rows[-1]], rows[:6] + rows[7:]]
        for index, field, values in (
                (0, "kind", ("OTHER",)), (0, "key", ("unknown",)),
                (6, "key", ("unknown",)), (6, "value", ("bad", "A" * 64)),
                (0, "value", ("x", "+1", " 1", "01", "1_0", "１", "-1")),
                (7, "value", ("0", "101", "x", "+1", " 1")),
                (5, "value", ("0",)), (1, "value", ("99",))):
            for value in values:
                changed = [row.copy() for row in rows]
                changed[index][field] = value
                cases.append(changed)
        return cases

    def test_23_table_invalid_structure(self):
        """나쁜 표는 낱말을 읽기 전에 한 줄 오류로 거절한다."""
        cases = self.invalid_table_cases()
        for index, rows in enumerate(cases):
            with self.subTest(index=index):
                path = self.save_normal_table(rows)
                with mock.patch.object(tool, "load_vocab", side_effect=AssertionError("heavy work")):
                    folder, _, _ = self.invoke(normal_table=path, out="badtable" + str(index), code=2)
                self.assertFalse(folder.exists())

    def test_24_table_csv_shape(self):
        """머리와 칸 수가 다른 표를 무거운 처리 전에 거절한다."""
        texts = ("wrong\n", "key,kind,value\n", "kind,key,value\nAPI,name\n",
                 "kind,key,value\nAPI,name,1,extra\n")
        for index, text in enumerate(texts):
            with self.subTest(index=index):
                path = self.root / "shape.csv"
                write_text(path, text)
                with mock.patch.object(tool, "load_vocab", side_effect=AssertionError("heavy work")):
                    folder, _, _ = self.invoke(normal_table=path, out="shape" + str(index), code=2)
                self.assertFalse(folder.exists())

    def test_25_table_fingerprint_changed(self):
        """표 생성 뒤 syscall 낱말이 늘면 지문 불일치로 거절한다."""
        path = self.save_normal_table()
        with self.vocab.open("a", encoding="utf-8") as file:
            file.write("NtExtra\tsyscall\n")
        folder, _, stderr = self.invoke(normal_table=path, code=2)
        self.assertFalse(folder.exists())
        self.assertIn("fingerprint differs", stderr)

    def test_26_normal_input_exclusive(self):
        """정상 입력은 둘 중 정확히 하나만 받아 argparse가 오류를 낸다."""
        for index, normal in enumerate(([], ["--normal", str(self.normal), "--normal-table", "table.csv"])):
            with self.subTest(index=index):
                folder = self.root / ("exclusive" + str(index))
                args = ["--compare", str(self.compare), "--out", str(folder)] + normal
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                    tool.main(args)
                self.assertEqual(raised.exception.code, 2)
                self.assertFalse(folder.exists())

    def test_27_missing_table(self):
        """없는 정상 표 파일은 출력 폴더를 만들지 않는다."""
        folder, _, _ = self.invoke(normal_table=self.root / "absent.csv", code=2)
        self.assertFalse(folder.exists())


if __name__ == "__main__":
    unittest.main()
