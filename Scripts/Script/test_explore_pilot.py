#!/usr/bin/env python3
"""탐색 시범 묶음 시험 — 임시 CSV·로그·가짜 PE만 쓴다.

python3 -B -m unittest discover -s Script -p 'test_explore_pilot.py'
계획 = _workspace/00_planner/BM01_pilot.md.
"""
import contextlib
import csv
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explore_pilot as ep


class ExplorePilotTest(unittest.TestCase):
    """실제 입력 경계를 거쳐 고르기·출력·오류를 확인한다."""

    # @brief 임시 입력을 준비한다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def setUp(self):
        """임시 입력 폴더와 빈 표를 준비한다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.round_dir = os.path.join(self.root, "round20")
        self.samples = os.path.join(self.root, ep.round_runner.SET_DIRS["malware"])
        os.makedirs(self.round_dir)
        os.makedirs(os.path.join(self.samples, "samples"))
        self.result, self.classified, self.grades, self.categories = [], [], [], []
        self.out = os.path.join(self.root, "output", "pilot.csv")

    # @brief 주어진 열과 줄 끝으로 CSV를 쓴다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def write_csv(self, path, columns, rows, ending="\n", encoding="utf-8"):
        """지정한 열 차례와 줄 끝으로 시험 CSV를 쓴다."""
        with open(path, "w", encoding=encoding, newline="") as file:
            writer = csv.DictWriter(file, fieldnames=columns, lineterminator=ending)
            writer.writeheader()
            writer.writerows({key: row.get(key, "") for key in columns} for row in rows)

    # @brief 연결된 입력 표들을 쓴다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def inputs(self):
        """기존 도구가 요구하는 머리와 CRLF 결과표를 쓴다."""
        self.write_csv(os.path.join(self.root, "result.csv"),
                       (*ep.rc.FIRST_COLUMNS, "r20_bottleneck", "r20_note"), self.result, "\r\n")
        self.write_csv(os.path.join(self.root, "classify.csv"), ep.rc.CSV_COLUMNS, self.classified)
        self.write_csv(os.path.join(self.round_dir, "grade.csv"), ep.rc.GRADE_COLUMNS, self.grades)
        self.write_csv(os.path.join(self.samples, ep.round_runner.SET_LISTS["malware"]),
                       ("sha256", "categories"), self.categories, encoding="utf-8-sig")

    # @brief 이름·서수 import가 있는 가짜 PE를 만든다.
    # @note 우리 시험 (BM01): 계획 시험 표 3행
    def fake_pe(self, names):
        """PE32+ 구역 하나에 이름 표와 서수 칸을 만든다."""
        data, pe = bytearray(8192), 0x80
        data[:2], data[pe:pe + 4] = b"MZ", b"PE\0\0"
        struct.pack_into("<I", data, 0x3c, pe)
        struct.pack_into("<HH", data, pe + 4, 0x8664, 1)
        struct.pack_into("<H", data, pe + 20, 240)
        opt = pe + 24
        struct.pack_into("<H", data, opt, 0x20b)
        struct.pack_into("<I", data, opt + 108, 16)
        struct.pack_into("<II", data, opt + 120, 0x1000, 40)
        struct.pack_into("<IIII", data, opt + 240 + 8, 0x1800, 0x1000, 0x1800, 0x200)
        struct.pack_into("<IIIII", data, 0x200, 0x1100, 0, 0, 0x1080, 0x1100)
        struct.pack_into("<Q", data, 0x300, (1 << 63) | 7)
        for index, name in enumerate(names):
            raw = 0x500 + index * 0x100
            struct.pack_into("<Q", data, 0x308 + index * 8, raw - 0x200 + 0x1000)
            encoded = name.encode("latin-1")
            data[raw + 2:raw + 2 + len(encoded)] = encoded
        return data

    # @brief 루트 프로세스의 로그 사건을 만든다.
    # @note 우리 시험 (BM01): 계획 시험 표 2행
    def events(self, count=1, question=True):
        """루트 진입 뒤 syscall과 종료 사건을 만든다."""
        calls = [{"ev": "syscall", "pid": "0x1004", "name": "NtOpenFile" if question else "NtClose",
                  "obj_name": "same"} for _ in range(count)]
        return [{"ev": "start", "pid": "0x1004"}, {"ev": "entry", "pid": "0x1004"},
                *calls, {"ev": "process_exit", "pid": "0x1004"}]

    # @brief 표와 로그·PE가 연결된 샘플 하나를 만든다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def add(self, number, b="done", grade="faithful", beh="", send=0, category="alpha",
            set_name="malware", events=True, names=()):
        """연결되는 표 한 줄과 읽기 전용 입력 역할의 PE·로그를 만든다."""
        sha = f"{number:064x}"
        common = {"sha256": sha, "set": set_name}
        self.result.append(dict(common, r20_bottleneck=b))
        self.classified.append(dict(common, candidate="done", beh_try=beh, winhttp_send_false=str(send)))
        self.grades.append(dict(common, grade=grade))
        self.categories.append({"sha256": sha, "categories": category})
        with open(os.path.join(self.samples, "samples", sha + ".exe"), "wb") as file:
            file.write(self.fake_pe(names))
        if events is not None:
            path = os.path.join(self.round_dir, "malware", sha)
            os.makedirs(path)
            with open(os.path.join(path, "events.jsonl"), "w") as file:
                file.write("broken\n[]\n")
                for event in self.events() if events is True else events:
                    file.write(json.dumps(event) + "\n")
        return sha

    # @brief main을 불러 출력과 종료값을 모은다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def call(self, *extra, out=None):
        """main을 직접 부르고 종료값과 양쪽 출력을 모은다."""
        stdout, stderr = io.StringIO(), io.StringIO()
        args = ["--round", "20", "--csv", os.path.join(self.root, "result.csv"),
                "--classify", os.path.join(self.root, "classify.csv"), "--runs-root", self.root,
                "--samples-root", self.root, "--jobs", "1", "--out", out or self.out, *extra]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = ep.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    # @brief 출력 CSV를 읽는다.
    # @note 우리 시험 (BM01): 계획 시험 표 1 ~ 8행 공통
    def output_rows(self, out=None):
        """만들어진 CSV를 칸 이름으로 읽는다."""
        with open(out or self.out, newline="") as file:
            return list(csv.DictReader(file))

    # @brief 출력 파일의 바이트를 읽는다.
    # @note 우리 시험 (BM01): 계획 시험 표 5 ~ 7행
    def output_bytes(self, out=None):
        """출력 바이트를 그대로 읽는다."""
        with open(out or self.out, "rb") as file:
            return file.read()

    # @brief 제외 겹침과 done·fill 세 가지 및 대상 set 경계를 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 1행
    def test_pools_and_exclusions(self):
        """제외는 겹쳐 세고 faithful인 대상만 고른다."""
        excluded = [("done", "faithful", 1), ("entry → nsi_notify_rpc", "faithful", 1),
                    ("entry → time_limit → NtReadFile", "faithful", 0), ("done", "fault", 0)]
        for number, (b, grade, send) in enumerate(excluded, 1):
            self.add(number, b=b, grade=grade, send=send)
        done = self.add(10)
        fills = [self.add(20 + i, b=f"entry → {cause}")
                 for i, cause in enumerate(("time_limit", "log_limit", "deadlock"))]
        self.add(30, b="entry → engine_failed")
        self.add(31, grade="undecided")
        for i, name in enumerate(("normal", "malware_x86")):
            self.add(40 + i, set_name=name)
        self.inputs()
        code, text, err = self.call()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual({row["sha256"] for row in self.output_rows()}, {done, *fills})
        counts = [sum(send > 0 for _, _, send in excluded),
                  sum("nsi_notify_rpc" in b for b, _, _ in excluded),
                  sum("NtReadFile" in b for b, _, _ in excluded), sum(g == "fault" for _, g, _ in excluded)]
        summary = " · ".join(f"{name} {count}" for name, count in zip(ep.EXCLUSIONS, counts))
        self.assertIn(f"excluded {len(excluded)} ({summary})", text)
        self.assertIn(f"fill {len(fills)}", text)

    # @brief 100·101 경계와 루트 창 밖 사건이 섞이지 않는지 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 2행
    def test_env_end_boundary(self):
        """자식과 종료 뒤 호출은 루트 syscall 수에서 뺀다."""
        bound = ep.rc.DONE_BUSY_SYSCALLS
        events = self.events(bound)
        events.insert(2, {"ev": "syscall", "pid": "0x2000", "name": "NtOpenOther"})
        events.append({"ev": "syscall", "pid": "0x1004", "name": "NtOpenLate"})
        shas = [self.add(1, events=events), self.add(2, events=self.events(bound + 1)),
                self.add(3, events=self.events(question=False))]
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        rows = {row["sha256"]: row for row in self.output_rows()}
        self.assertEqual([rows[sha]["env_end"] for sha in shas], ["1", "0", "0"])
        self.assertEqual(int(rows[shas[0]]["entry_syscalls"]), bound)
        self.assertEqual(int(rows[shas[1]]["entry_syscalls"]), bound + 1)
        self.assertEqual(int(rows[shas[0]]["question_points"]), len({("NtOpenFile", "same")}))

    # @brief 이름 import와 서수·전체 pid 부름·깨진 PE를 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 3행
    def test_uncalled_imports(self):
        """부른 행위 API와 일반 API를 빼고 남은 이름만 U에 쓴다."""
        names = ("CreateProcessW", "WriteProcessMemory", "GetLastError")
        events = self.events() + [{"ev": "api_call", "pid": "0x2000", "fn": "kernel32!CreateProcessW",
                                   "chain": ["anything"]}]
        good = self.add(1, names=names, events=events)
        bad = self.add(2)
        with open(os.path.join(self.samples, "samples", bad + ".exe"), "wb") as file:
            file.write(b"bad PE")
        short_names = ("GetLastError", "WriteProcessMemory")
        short = self.add(3, names=short_names)
        end = 0x500 + (len(short_names) - 1) * 0x100 + 2 + len(short_names[-1].encode("latin-1")) + 1
        with open(os.path.join(self.samples, "samples", short + ".exe"), "wb") as file:
            file.write(self.fake_pe(short_names)[:end])
        self.inputs()
        code, text, err = self.call()
        self.assertEqual((code, err), (0, ""))
        rows = {row["sha256"]: row for row in self.output_rows()}
        self.assertEqual(rows[good]["uncalled_beh"], ";".join(sorted((set(names) & ep.BEHAVIOR_CALLS)
                                                                 - {"CreateProcessW"})))
        self.assertEqual(rows[bad]["uncalled_beh"], "")
        self.assertEqual(rows[short]["uncalled_beh"], ";".join(sorted(set(short_names) & ep.BEHAVIOR_CALLS)))
        self.assertIn(f"imports_unreadable {len({bad})}", text)

    # @brief 표 겹침과 모자란 유형을 준비한다.
    # @note 우리 시험 (BM01): 계획 시험 표 4 ~ 5행
    def mixed_rows(self):
        """겹친 표와 표 없는 done·fill을 두 유형에 준비한다."""
        self.add(1, beh="n", names=("CreateProcessW",))
        self.add(2, beh="p", events=self.events(question=False))
        self.add(3, names=("CreateProcessW",), events=self.events(question=False))
        self.add(4, events=self.events(question=False))
        self.add(5, b="entry → deadlock", beh="rf")
        self.add(6, events=self.events(question=False), category="beta")
        self.add(7, b="entry → time_limit", category="beta")
        self.inputs()

    # @brief 중복 표를 건너뛰고 d·f까지 채우는 순서를 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 4행
    def test_round_robin_pick(self):
        """이미 고른 sha는 다른 표의 큐에서도 건너뛴다."""
        self.mixed_rows()
        self.assertEqual(self.call()[0], 0)
        rows = self.output_rows()
        expected = {"alpha": "EHUdf", "beta": "df"}
        for category, kinds in expected.items():
            chosen = [row for row in rows if row["category"] == category]
            self.assertEqual("".join(row["kind"] for row in chosen), kinds)
            self.assertEqual([int(row["rank"]) for row in chosen], list(range(1, len(kinds) + 1)))
        self.assertEqual(len({row["sha256"] for row in rows}), sum(map(len, expected.values())))

    # @brief 반복과 프로세스 풀의 결과 바이트 및 fill 빈칸을 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 5행
    def test_csv_bytes(self):
        """jobs 수와 관계없이 LF CSV의 순서와 바이트가 같다."""
        self.mixed_rows()
        paths = [os.path.join(self.root, f"pick{i}.csv") for i in range(3)]
        for path, jobs in zip(paths, (1, 1, 2)):
            self.assertEqual(self.call("--jobs", str(jobs), out=path)[0], 0)
        data = [self.output_bytes(path) for path in paths]
        self.assertTrue(all(value == data[0] for value in data))
        self.assertNotIn(b"\r", data[0])
        header = ("category,rank,kind,sha256,set,env_end,beh_try,uncalled_beh,entry_syscalls,"
                  "question_points,r20_bottleneck")
        self.assertEqual(data[0].splitlines()[0].decode(), header)
        for row in self.output_rows(paths[0]):
            if row["kind"] == "f":
                self.assertTrue(all(row[key] == "" for key in
                                    ("env_end", "uncalled_beh", "entry_syscalls", "question_points")))

    # @brief 압축 로그의 동등성과 없는 로그의 기본값을 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 6행
    def test_zst_and_missing_log(self):
        """압축 전후 바이트가 같고 없는 로그는 import도 읽지 않는다."""
        sha = self.add(1, names=("CreateProcessW",))
        missing = self.add(2, events=None)
        os.unlink(os.path.join(self.samples, "samples", missing + ".exe"))
        self.inputs()
        self.assertEqual(self.call()[0], 0)
        before = self.output_bytes()
        path = os.path.join(self.round_dir, "malware", sha, "events.jsonl")
        with open(path, "rb") as source, open(path + ".zst", "wb") as target:
            subprocess.run(ep.round_runner.PACK_CMD, stdin=source, stdout=target, check=True)
        os.unlink(path)
        other = os.path.join(self.root, "packed.csv")
        code, text, err = self.call(out=other)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(before, self.output_bytes(other))
        self.assertIn(f"log_missing {len({missing})} · imports_unreadable {len(set())}", text)
        row = next(row for row in self.output_rows(other) if row["sha256"] == missing)
        self.assertEqual([row[key] for key in ("env_end", "entry_syscalls", "question_points")], ["0"] * 3)

    # @brief 입력 오류가 파일을 만들지 않았는지 확인한다.
    # @note 우리 시험 (BM01): 계획 시험 표 7행
    def assert_bad(self, *args):
        """입력 오류가 새 출력 폴더를 만들지 않는지 확인한다."""
        code, _, err = self.call(*args)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("explore_pilot: "))
        self.assertFalse(os.path.lexists(os.path.dirname(self.out)))

    # @brief 출력 존재·누락된 입력·잘못된 칸을 쓰기 전에 막는다.
    # @note 우리 시험 (BM01): 계획 시험 표 7행
    def test_bad_inputs(self):
        """입력 오류는 종료 2이고 빈 선택은 종료 1이다."""
        existing = os.path.join(self.root, "exists.csv")
        with open(existing, "wb") as file:
            file.write(b"preserved")
        self.assertEqual(self.call(out=existing)[0], 2)
        self.assertEqual(self.output_bytes(existing), b"preserved")
        self.add(1)
        self.inputs()
        for option in ("--jobs", "--per-category"):
            self.assert_bad(option, "0")
        self.grades.clear()
        self.inputs()
        self.assert_bad()
        self.grades.append(dict(self.result[0], grade="faithful"))
        self.classified[0]["winhttp_send_false"] = "bad"
        self.inputs()
        self.assert_bad()
        self.classified[0]["winhttp_send_false"] = "0"
        self.inputs()
        self.write_csv(os.path.join(self.root, "result.csv"), ("sha256", "set"), self.result, "\r\n")
        self.assert_bad()
        self.result.clear()
        self.inputs()
        self.assertEqual(self.call()[0], 1)
        self.assertFalse(os.path.lexists(os.path.dirname(self.out)))

    # @brief 유형 줄과 끝 줄 전체를 입력에서 계산한 문자열과 견준다.
    # @note 우리 시험 (BM01): 계획 시험 표 8행
    def test_summary_line(self):
        """겹친 표 수와 고른 kind 수는 따로 출력한다."""
        self.add(1, beh="n", names=("CreateProcessW",))
        self.add(2, b="entry → deadlock")
        self.add(3, send=1, category="excluded")
        self.inputs()
        code, text, err = self.call()
        self.assertEqual((code, err), (0, ""))
        rows = self.output_rows()
        kinds = ep.collections.Counter(row["kind"] for row in rows)
        chosen = " · ".join(f"{kind} {kinds[kind]}" for kind in ep.KINDS)
        all_count, done_count, fill_count = len(self.result), len(self.grades[:1]), len(self.grades[1:2])
        flags = " · ".join(f"{kind} {done_count}" for kind in "EHU")
        excluded = " · ".join(f"{kind} {len(self.result[2:]) if kind == 'send' else len([])}"
                               for kind in ep.EXCLUSIONS)
        expected = [f"alpha: all {done_count + fill_count} · done {done_count} · fill {fill_count} → Ef",
                    f"excluded: all {len(self.result[2:])} · done {len([])} · fill {len([])} → ",
                    f"pilot r20: malware {all_count} · excluded {len(self.result[2:])} ({excluded})"
                    f" · done {done_count} ({flags} · log_missing {len([])} · imports_unreadable {len([])})"
                    f" · fill {fill_count} → picked {len(rows)} ({chosen}) → {self.out}"]
        self.assertEqual(text, "\n".join(expected) + "\n")


if __name__ == "__main__":
    unittest.main()
