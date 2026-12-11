#!/usr/bin/env python3
"""round_pick skip 시험 — 임시 결과 CSV 로 고르기와 쓰기 전 검사를 본다.

python3 -B -m unittest discover -s Script -p 'test_round_pick.py' -v
계획 = _workspace/00_planner/331_first-targets.md.
"""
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
import round_pick as rp


class SkipPickTest(unittest.TestCase):
    """후보 조건·차례·실패 시 파일 보존."""

    # [추측] 도구 규칙 — D151 (331)
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.csv = os.path.join(self.root, "result.csv")
        self.out = os.path.join(self.root, "sub", "list.csv")
        self.header = list(rp.rc.FIRST_COLUMNS) + ["r01_bottleneck", "r01_note", "r02_bottleneck", "r02_note"]
        self.rows = [[str(i) * 64, name, "gui", "false", "true", "done", "", "skip", rp.SKIP_REASON]
                     for name, ids in (("malware", (3, 1, 2)), ("normal", (7, 5, 4, 6))) for i in ids]
        self.rows += [["8" * 64, "normal", "cui", "true", "false", "done", "", "skip", "other"]]
        self.rows += [[str(i) * 64, "normal", "cui", "false", "false", "done", "", "done", ""]
                      for i in (9, 0)]
        self.save()

    def save(self):
        with open(self.csv, "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file, lineterminator="\r\n")
            writer.writerow(self.header)
            writer.writerows(self.rows)

    def run_pick(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rp.main(["skip", "--round", "03", "--csv", self.csv, "--out", self.out, *extra])
        return code, out.getvalue(), err.getvalue()

    def read(self):
        with open(self.out, "rb") as file:
            return file.read()

    def test_basic(self):
        code, out, err = self.run_pick("--malware", "all", "--normal", "2")
        self.assertEqual((code, err), (0, ""))
        data = self.read()
        self.assertNotIn(b"\r", data)
        rows = list(csv.reader(io.StringIO(data.decode())))
        expected = sorted([r[:5] for r in self.rows[:3]], key=lambda r: (r[1], r[0]))
        expected += sorted([r[:5] for r in self.rows[3:7]], key=lambda r: r[0])[:2]
        self.assertEqual(rows, [list(rp.rc.FIRST_COLUMNS)] + expected)
        self.assertEqual(out, "picked skip r03: malware 3 / normal 2 "
                         f"(candidates malware 3 / normal 4) → {self.out}\n")

    def test_large_count_deterministic(self):
        self.assertEqual(self.run_pick("--normal", "10")[0], 0)
        before = self.read()
        self.assertEqual(len(before.splitlines()) - 1, len(self.rows[3:7]))
        self.out = os.path.join(self.root, "again.csv")
        self.assertEqual(self.run_pick("--normal", "10")[0], 0)
        self.assertEqual(self.read(), before)

    def test_bad_counts_and_round(self):
        for extra in (("--normal", "-1"), ("--normal", "x"), ("--normal", ""), ("--round", "01")):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_pick(*extra)[0], 2)
                self.assertFalse(os.path.exists(os.path.dirname(self.out)))

    def test_bad_inputs(self):
        original_header, original_rows = self.header[:], [r[:] for r in self.rows]
        for mode in ("opened", "previous", "attribute", "missing", "width"):
            with self.subTest(mode=mode):
                self.header, self.rows = original_header[:], [r[:] for r in original_rows]
                if mode == "opened":
                    self.header.append("r03_bottleneck")
                    self.rows = [r + [""] for r in self.rows]
                elif mode in ("previous", "attribute"):
                    self.header[-2 if mode == "previous" else 2] = "other_column"
                elif mode == "width":
                    self.rows[0].pop()
                self.save()
                if mode == "missing":
                    os.unlink(self.csv)
                self.assertEqual(self.run_pick("--malware", "all")[0], 2)
                self.assertFalse(os.path.exists(os.path.dirname(self.out)))

    def test_existing_output(self):
        os.mkdir(os.path.dirname(self.out))
        with open(self.out, "wb") as file:
            file.write(b"keep")
        self.assertEqual(self.run_pick("--malware", "all")[0], 2)
        self.assertEqual(self.read(), b"keep")

    def test_empty_selection(self):
        code, out, err = self.run_pick()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no skip rows selected", err)
        self.assertFalse(os.path.exists(os.path.dirname(self.out)))


# @brief 선택 조건과 import를 담은 가짜 PE를 만든다.
# @note 우리 시험 (369b): 계획 시험 표 2행.
def fake_pe(machine=0x14c, chars=0, subsystem=2, dotnet=False, bad_import=False):
    """구역 하나와 import 셋이 있는 가짜 PE 머리를 만든다."""
    data = bytearray(4096)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, machine, 1)
    struct.pack_into("<HH", data, 0x94, 224, chars)
    opt = 0x80 + 24
    struct.pack_into("<H", data, opt, 0x10b)
    struct.pack_into("<H", data, opt + 68, subsystem)
    struct.pack_into("<I", data, opt + 92, 16)
    struct.pack_into("<II", data, opt + 104, 0x9000 if bad_import else 0x1000, 80)
    struct.pack_into("<I", data, opt + 96 + 14 * 8, 0x1800 if dotnet else 0)
    struct.pack_into("<IIII", data, opt + 224 + 8, 0x1000, 0x1000, 0xe00, 0x200)
    for index, name in enumerate((b"GDI32.DLL", b"KERNEL32.dll", b"USER32.dll")):
        struct.pack_into("<I", data, 0x200 + index * 20 + 12, 0x1100 + index * 0x100)
        data[0x300 + index * 0x100:0x300 + index * 0x100 + len(name)] = name
    return data


class X86PickTest(unittest.TestCase):
    """가짜 PE만으로 x86 선택과 출력 보호를 확인한다."""

    # @brief x86 선택 조건마다 가짜 파일 하나씩 준비한다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def setUp(self):
        """임시 목록과 조건별 가짜 PE를 준비한다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.out = folder.name, os.path.join(folder.name, "out.csv")
        self.folder = os.path.join(self.root, rp.round_runner.SET_DIRS[rp.X86_SET])
        os.makedirs(os.path.join(self.folder, "samples"))
        self.specs = ([{} for _ in range(4)] + [{"subsystem": 3}, {"dotnet": True},
                      {"chars": 0x2000}, {"machine": 0x8664}, {}, {}, {"bad_import": True}])
        self.shas = [f"{i:064x}" for i in range(len(self.specs))]
        rows = []
        for i, (sha, spec) in enumerate(zip(self.shas, self.specs)):
            path = os.path.join(self.folder, "samples", sha + ".exe")
            with open(path, "wb") as file:
                file.write(b"broken MZ" if i == 9 else fake_pe(**spec))
                if i == 8:
                    file.truncate(32 * 2**20 + 1)
            rows.append([sha, "family;extra" if i < 4 else f"cat{i}", "sig", "unused"])
        self.listing = os.path.join(self.folder, rp.X86_LIST)
        with open(self.listing, "w", encoding="utf-8-sig", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(["sha256", "categories", "signature", "extra"])
            writer.writerows(reversed(rows))
        self.expected_ids = list(range(min(3, 4))) + [4, 5, 10]

    # @brief 임시 목록에 x86 선택 명령을 적용한다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def run_x86(self, *extra):
        """x86 명령의 종료 코드와 출력을 모은다."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rp.main(["x86", "--samples-root", self.root, "--out", self.out, *extra])
        return code, out.getvalue(), err.getvalue()

    # @brief 출력 바이트와 CSV 칸을 함께 읽는다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def output_rows(self):
        """쓴 CSV를 바이트와 줄 목록으로 읽는다."""
        with open(self.out, "rb") as file:
            data = file.read()
        return data, list(csv.reader(io.StringIO(data.decode())))

    # @brief sha 차례와 가족 상한 및 PE 속성을 확인한다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def test_pick_rows(self):
        """import DLL은 정해진 차례로 쓰고 결과는 LF이다."""
        code, _, err = self.run_x86()
        self.assertEqual((code, err), (0, ""))
        data, rows = self.output_rows()
        self.assertNotIn(b"\r", data)
        expected = [[self.shas[i], rp.X86_SET, "cui" if self.specs[i].get("subsystem") == 3 else "gui",
                     "1" if self.specs[i].get("dotnet") else "0",
                     "" if self.specs[i].get("bad_import") else "user32.dll;gdi32.dll"]
                    for i in self.expected_ids]
        self.assertEqual(rows, [list(rp.rc.FIRST_COLUMNS)] + expected)

    # @brief 제외 조건과 선택 결과의 통계를 확인한다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def test_pick_skips(self):
        """DLL·x64·큰 파일·깨진 머리는 빠지고 import 실패는 빈칸이다."""
        code, out, err = self.run_x86()
        self.assertEqual((code, err), (0, ""))
        _, rows = self.output_rows()
        self.assertEqual([row[0] for row in rows[1:]], [self.shas[i] for i in self.expected_ids])
        total = sum(i != 9 and not spec.get("chars") and spec.get("machine", 0x14c) == 0x14c
                    for i, spec in enumerate(self.specs))
        net = sum(bool(self.specs[i].get("dotnet")) for i in self.expected_ids)
        cui = sum(self.specs[i].get("subsystem") == 3 for i in self.expected_ids)
        unreadable = sum(bool(self.specs[i].get("bad_import")) for i in self.expected_ids)
        self.assertEqual(out, f"picked x86 {len(self.expected_ids)} (.NET {net} / CUI {cui}) "
                         f"from x86 exe {total} (over 32 MiB {sum(i == 8 for i in range(len(self.specs)))} "
                         f"· imports unreadable {unreadable}) → {self.out}\n")
        self.assertEqual(rows[-1][-1], "")

    # @brief 기존 출력과 목록 오류에서 파일을 보존한다.
    # @note 우리 시험 (369b): 계획 시험 표 2행.
    def test_existing_output_x86(self):
        """기존 출력 검사는 목록을 읽기 전에 끝낸다."""
        os.unlink(self.listing)
        for existing in (True, False):
            with self.subTest(existing=existing):
                if existing:
                    with open(self.out, "wb") as file:
                        file.write(b"keep")
                code, _, err = self.run_x86()
                self.assertEqual(code, 2)
                if existing:
                    self.assertIn("output already exists", err)
                    self.assertEqual(self.output_rows()[0], b"keep")
                    os.unlink(self.out)
                else:
                    self.assertFalse(os.path.lexists(self.out))


# @brief 정적·지연 import와 이름·서수 썽크를 가진 PE를 만든다.
# @note 우리 시험 (486)
def normal_fake_pe(machine=0x8664, chars=0, subsystem=2, dotnet=False,
                   imports=None, delay=(), bad_import=False, tag=""):
    """머리와 구역 하나를 만들고 import 표는 별도 도우미가 채운다."""
    data = bytearray(16384)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    wide = machine != 0x14c
    opt, optsz = 0x98, 240 if wide else 224
    struct.pack_into("<HH", data, 0x84, machine, 1)
    struct.pack_into("<HH", data, 0x94, optsz, chars)
    struct.pack_into("<H", data, opt, 0x20b if wide else 0x10b)
    struct.pack_into("<H", data, opt + 68, subsystem)
    struct.pack_into("<Q" if wide else "<I", data, opt + (24 if wide else 28), 0x400000)
    directory = opt + (112 if wide else 96)
    struct.pack_into("<I", data, directory - 4, 16)
    struct.pack_into("<I", data, directory + 8, 0x90000 if bad_import else 0x1200)
    struct.pack_into("<I", data, directory + 14 * 8, 0x1500 if dotnet else 0)
    struct.pack_into("<IIII", data, opt + optsz + 8, 0x4000, 0x1000, 0x3e00, 0x200)
    normal_fake_imports(data, wide, imports or {}, delay, directory)
    data[-256:-256 + len(tag.encode())] = tag.encode()
    return data


# @brief 가짜 PE의 정적 import와 썽크 표를 채운다.
# @note 우리 시험 (486)
def normal_fake_imports(data, wide, imports, delay, directory):
    """RVA는 파일 위치보다 0xe00 큰 한 구역 안에 있다."""
    for index, (dll, names) in enumerate(imports.items()):
        name_at, thunk_at = 0x800 + index * 256, 0x1800 + index * 256
        struct.pack_into("<IIIII", data, 0x400 + index * 20,
                         thunk_at + 0xe00, 0, 0, name_at + 0xe00, 0)
        data[name_at:name_at + len(dll)] = dll.encode()
        size, form = (8, "<Q") if wide else (4, "<I")
        struct.pack_into(form, data, thunk_at, (1 << (63 if wide else 31)) | 7)
        for number, name in enumerate(names, 1):
            at = 0x2800 + index * 512 + number * 256
            data[at + 2:at + 2 + len(name)] = name.encode()
            struct.pack_into(form, data, thunk_at + number * size, at + 0xe00)
    if delay:
        struct.pack_into("<I", data, directory + 13 * 8, 0x1400)
    for index, (name, attributes) in enumerate(delay):
        at = 0x1000 + index * 256
        value = at + 0xe00 + (0 if attributes & 1 else 0x400000)
        struct.pack_into("<II", data, 0x600 + index * 32, attributes, value)
        data[at:at + len(name)] = name.encode()


class NormalPickTest(unittest.TestCase):
    """정상 PE만 고르는 결정적 목록과 쓰기 전 검사를 확인한다."""

    # @brief 덤프와 목록을 임시 폴더 안에 준비한다.
    # @note 우리 시험 (486)
    def setUp(self):
        """기대 결과는 fixture의 sha와 속성에서 계산한다."""
        import hashlib
        from pathlib import Path
        self.hashlib = hashlib
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.samples = self.root / "samples"
        self.folder = self.samples / rp.round_runner.SET_DIRS["normal"]
        self.folder.mkdir(parents=True)
        self.windows = self.root / "WINDOWS"
        for directory in ("System32", "SysWOW64"):
            dump = self.windows / directory
            dump.mkdir(parents=True)
            for name in ("kernel32.dll", "user32.dll", "gdi32.dll", "sechost.dll", "ADVAPI32.DLL"):
                (dump / name).touch()
        (self.windows / "System32" / "onlyx64.dll").touch()
        self.rows, self.left = [], []
        self.make_survivors()
        self.make_rejected()
        self.listing = self.folder / rp.NORMAL_LIST
        self.columns = ["sha256", "package_sha256", "source", "package", "sample_path"]
        self.save_normal()
        self.out = self.root / "out" / "chosen.csv"

    # @brief fixture 파일의 실제 해시로 목록 줄을 만든다.
    # @note 우리 시험 (486)
    def add_sample(self, name, spec=None, package=None, source="scoop", broken=False, big=False):
        """남는 샘플은 호출자가 따로 표시한다."""
        spec = dict(spec or {}, tag=name)
        data = b"broken MZ" if broken else normal_fake_pe(**spec)
        path = self.folder / (name + ".exe")
        with path.open("wb") as file:
            file.write(data)
            if big:
                file.truncate(2**20 + 1)
        sha = self.hashlib.sha256(path.read_bytes()).hexdigest()
        row = dict(sha256=sha, package_sha256=package or name, source=source,
                   package=package or name, sample_path=path.name)
        self.rows.append(row)
        return row

    # @brief 네 칸과 꾸러미 중복·API set·지연 import를 만든다.
    # @note 우리 시험 (486)
    def make_survivors(self):
        """각 칸에는 별도 꾸러미가 있고 공유 꾸러미는 한 칸 안에 둔다."""
        self.expected_meta = {}
        for machine, subsystem in ((0x8664, 2), (0x8664, 3), (0x14c, 2), (0x14c, 3)):
            for number in range(2):
                name = f"keep-{machine}-{subsystem}-{number}"
                spec = dict(machine=machine, subsystem=subsystem,
                            imports={"GDI32.DLL": [], "USER32.dll": [],
                                     "api-ms-win-core-synch-l1-2-0.dll": [], "ADVAPI32.DLL": []},
                            delay=[("user32", 1), ("kernel32.dll", 0)])
                if machine == 0x8664 and subsystem == 3 and number == 0:
                    spec["imports"]["GDI32.DLL"].append("?" + "a" * 199)
                row = self.add_sample(name, spec)
                self.left.append(row)
                self.expected_meta[row["sha256"]] = ("x64" if machine == 0x8664 else "x86",
                                                     "gui" if subsystem == 2 else "cui")
        for number in range(2):
            row = self.add_sample(f"shared-{number}", package="shared")
            self.left.append(row)
            self.expected_meta[row["sha256"]] = ("x64", "gui")

    # @brief 제외 사유마다 하나씩 독립 입력을 만든다.
    # @note 우리 시험 (486)
    def make_rejected(self):
        """중복 파일은 열지 않아도 되도록 경로만 둔다."""
        self.add_sample("source", source="vmdk")
        duplicate = dict(self.left[0], sample_path="zz-duplicate.exe")
        self.rows.append(duplicate)
        self.add_sample("not_pe", broken=True)
        for name, spec in (("machine", {"machine": 0xaa64}), ("dll", {"chars": 0x2000}),
                           ("subsystem", {"subsystem": 1}), ("imports_unreadable", {"bad_import": True}),
                           ("dotnet", {"dotnet": True}),
                           ("service", {"imports": {"sechost.dll": ["StartServiceCtrlDispatcherW"]}}),
                           ("missing_dll", {"machine": 0x14c, "imports": {"onlyx64.dll": []}}),
                           ("missing_delay_dll", {"delay": [("nodelay.dll", 1)]})):
            self.add_sample(name, spec)
        self.add_sample("too_big", big=True)

    # @brief 수정 가능한 목록을 BOM과 CRLF로 저장한다.
    # @note 우리 시험 (486)
    def save_normal(self):
        """입력 순서를 뒤집어도 출력은 sha 차례여야 한다."""
        with self.listing.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=self.columns, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(reversed(self.rows))

    # @brief 정상 선택 명령의 출력과 종료 코드를 모은다.
    # @note 우리 시험 (486)
    def run_normal(self, *extra):
        """실제 샘플 루트 대신 임시 꾸밈만 전달한다."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rp.main(["normal", "--samples-root", str(self.samples), "--windows-dir", str(self.windows),
                            "--per-stratum", "1", "--max-mb", "1", "--out", str(self.out), *extra])
        return code, out.getvalue(), err.getvalue()

    # @brief fixture 정보만으로 꾸러미 상한과 칸별 기대값을 계산한다.
    # @note 우리 시험 (486)
    def expected_normal(self):
        """프로덕션 선택 함수를 호출하지 않는다."""
        packages = {}
        for row in sorted(self.left, key=lambda r: r["sha256"]):
            packages.setdefault(row["package_sha256"], row)
        strata = {key: [] for key in rp.NORMAL_STRATA}
        for row in packages.values():
            strata[self.expected_meta[row["sha256"]]].append(row)
        chosen = sorted((rows[0] for rows in strata.values()), key=lambda r: r["sha256"])
        return strata, chosen

    # @brief CSV 열·sha 차례·속성과 정확한 stdout을 검사한다.
    # @note 우리 시험 (486)
    def test_normal_rows(self):
        """네 칸에서 하나씩 선택하고 GUI DLL 차례를 지킨다."""
        code, out, err = self.run_normal()
        self.assertEqual((code, err), (0, ""))
        data = self.out.read_bytes()
        self.assertNotIn(b"\r", data)
        rows = list(csv.reader(io.StringIO(data.decode())))
        strata, chosen = self.expected_normal()
        expected = []
        for row in chosen:
            machine, subsystem = self.expected_meta[row["sha256"]]
            imports = "user32.dll;gdi32.dll" if row["sample_path"].startswith("keep-") else ""
            expected.append([row["sha256"], "normal", subsystem, "0", imports, machine,
                             row["package"], row["sample_path"]])
        self.assertEqual(rows, [list(rp.NORMAL_COLUMNS)] + expected)
        self.assertEqual(len({row["package_sha256"] for row in chosen}), len(chosen))
        self.assertEqual(out, f"picked normal {len(chosen)} (x64 gui 1 · x64 cui 1 · x86 gui 1 · x86 cui 1) "
                         f"from rows {len(self.rows)} (left {len(self.left)} · one per package "
                         f"{sum(map(len, strata.values()))}) → {self.out}\n")

    # @brief 사유별 통계와 덤프별 누락 DLL을 검사한다.
    # @note 우리 시험 (486)
    def test_normal_reasons(self):
        """모든 제외 사유를 하나씩 세고 남은 수의 합이 맞는다."""
        self.assertEqual(self.run_normal()[0], 0)
        text = self.out.with_suffix(".md").read_text()
        for reason in rp.NORMAL_REASONS:
            self.assertIn(f"| {reason} | 1 |\n", text)
        strata, chosen = self.expected_normal()
        self.assertIn(f"입력 줄 {len(self.rows)} · 고유 sha256 {len({r['sha256'] for r in self.rows})}", text)
        self.assertIn(f"남음 {len(self.left)} · 꾸러미당 하나 뒤 {sum(map(len, strata.values()))}", text)
        for key, rows in strata.items():
            self.assertIn(f"| {' '.join(key)} | {len(rows)} | 1 |", text)
        self.assertIn("| onlyx64.dll | 1 |", text)
        self.assertNotIn("--out", text)
        self.assertEqual(len(self.rows) - len(rp.NORMAL_REASONS), len(self.left))

    # @brief 가장 작은 칸보다 많이 요구하면 아무것도 쓰지 않는다.
    # @note 우리 시험 (486)
    def test_normal_short_stratum(self):
        """부족한 칸은 종료 1로 알린다."""
        strata, _ = self.expected_normal()
        count = min(map(len, strata.values())) + 1
        code, _, err = self.run_normal("--per-stratum", str(count))
        self.assertEqual(code, 1)
        self.assertIn("stratum", err)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.out.with_suffix(".md").exists())

    # @brief 선택될 파일이 목록과 다르면 쓰기 전에 거부한다.
    # @note 우리 시험 (486)
    def test_normal_sha_mismatch(self):
        """PE 머리를 보존한 파일 끝 변경도 탐지한다."""
        _, chosen = self.expected_normal()
        with (self.folder / chosen[0]["sample_path"]).open("ab") as file:
            file.write(b"x")
        code, _, err = self.run_normal()
        self.assertEqual(code, 2)
        self.assertIn("sha256 differs", err)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.out.with_suffix(".md").exists())

    # @brief 잘못된 경로·열·sha를 목록 전체에서 검사한다.
    # @note 우리 시험 (486)
    def test_normal_bad_list(self):
        """파일을 열기 전 목록 오류가 종료 2가 된다."""
        original = [dict(row) for row in self.rows]
        for mode in ("absolute", "parent", "empty", "column", "sha"):
            with self.subTest(mode=mode):
                self.rows = [dict(row) for row in original]
                self.columns = ["sha256", "package_sha256", "source", "package", "sample_path"]
                if mode == "column":
                    self.columns.remove("sample_path")
                elif mode == "sha":
                    self.rows[0]["sha256"] = "bad"
                else:
                    self.rows[0]["sample_path"] = {"absolute": str(self.root / "abs.exe"),
                                                    "parent": "../x.exe", "empty": ""}[mode]
                self.save_normal()
                self.assertEqual(self.run_normal()[0], 2)
                self.assertFalse(self.out.exists())
                self.assertFalse(self.out.with_suffix(".md").exists())

    # @brief 기존 CSV·MD와 잘못된 확장자를 보호한다.
    # @note 우리 시험 (486)
    def test_normal_existing_output(self):
        """출력 검사는 입력 목록보다 먼저 한다."""
        self.listing.unlink()
        self.out.parent.mkdir()
        for existing in (self.out, self.out.with_suffix(".md")):
            existing.write_bytes(b"keep")
            code, _, err = self.run_normal()
            self.assertEqual(code, 2)
            self.assertIn("output already exists", err)
            self.assertEqual(existing.read_bytes(), b"keep")
            other = self.out.with_suffix(".md") if existing == self.out else self.out
            self.assertFalse(other.exists())
            existing.unlink()
        self.assertEqual(self.run_normal("--out", str(self.root / "x.txt"))[0], 2)

    # @brief 출력 폴더가 달라도 두 결과의 바이트는 같다.
    # @note 우리 시험 (486)
    def test_normal_deterministic(self):
        """MD에는 출력 경로와 시각이 들어가지 않는다."""
        self.assertEqual(self.run_normal()[0], 0)
        before = (self.out.read_bytes(), self.out.with_suffix(".md").read_bytes())
        self.out = self.root / "other" / "same.csv"
        self.assertEqual(self.run_normal()[0], 0)
        self.assertEqual(before, (self.out.read_bytes(), self.out.with_suffix(".md").read_bytes()))


if __name__ == "__main__":
    unittest.main()
