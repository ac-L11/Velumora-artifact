#!/usr/bin/env python3
"""탐색 드라이버 2 판 시험 — 임시 파일과 목 실행기만 쓴다.

python3 -B -m unittest discover -s Script -p 'test_explore_fuzz.py'
계획 = _workspace/00_planner/BR06_explore-fuzz.md "b" · 완료 기준 1.
"""
import contextlib
import csv
import io
import json
import os
import random
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import explore_fuzz as ef

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ExploreFuzzTest(unittest.TestCase):
    """합성 로그로 연산자 표·접근·대기열·흐름 경계를 확인한다."""

    # @brief 참 경로 다섯 개를 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — a ~ f 공통 입력
    def image_path_worlds(self):
        """자기 복사 대상으로 허용할 경로를 낸다."""
        profile = ef.IMAGE_DIR_BASE.rsplit("\\", 1)[0]
        return [profile + "\\AppData\\Local\\Temp\\ygjrvfj.exe", "C:\\Windows\\system32\\drivers\\spools.exe",
                "C:\\Program Files (x86)\\Spy-Net\\server.exe", profile + "\\Local Settings\\Application Data\\cftmon.exe",
                "C:\\Windows\\svchosvt.exe"]

    # @brief 복사 API 입력을 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — a ~ f 공통 입력
    def copy_event(self, seq=100, fn="KERNEL32.DLL!CopyFileA", source=None, target=None, **fields):
        """원본·대상 문자열이 있는 복사 호출을 낸다."""
        return dict(self.api(seq, **fields), fn=fn, texts=dict(lpExistingFileName=source or ef.IMAGE_DIR_BASE + "\\a.exe",
                                                             lpNewFileName=target or self.image_path_worlds()[0]))

    # @brief 뿌리 exe 매핑을 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — a ~ f 공통 입력
    def root_map(self):
        """복사 원본과 같은 경로의 첫 이미지 매핑을 낸다."""
        return self.image_events()[0]

    # @brief 복사 후보 수집을 마무리한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — a
    def copy_scan(self, events):
        """은퇴·뿌리 매핑 뒤 사건을 읽은 스캐너를 낸다."""
        scan = ef.FuzzScan([], "d", asked=True)
        for event in [self.phase(), self.root_map(), *events]:
            scan.feed(event)
        scan.finish()
        return scan

    # @brief 자기 복사 후보의 경계와 상한을 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — a
    def test_image_path_self_copy(self):
        """직접 부른 자기 복사만 세고 중복을 빼며 앞 셋을 보존한다."""
        cases = [(dict(), True), (dict(fn="KERNELBASE.dll!CopyFileExW"), True),
                 (dict(fn="KERNEL32.DLL!MoveFileExA"), True), (dict(caller="anon"), True),
                 (dict(source=(ef.IMAGE_DIR_BASE + "\\a.exe").upper()), True),
                 (dict(caller="dll"), False), (dict(caller="sys"), False), (dict(chain=40), False),
                 (dict(source="C:\\other\\a.exe"), False), (dict(target="C:\\WINDOWS\\system32\\x.exe"), False),
                 (dict(target="C:\\a\\\\b.exe"), False), (dict(target=ef.IMAGE_DIR_BASE + "\\a.exe"), False),
                 (dict(fn="KERNEL32.DLL!GetModuleFileNameW"), False)]
        for fields, accepted in cases:
            scan = self.copy_scan([self.copy_event(**fields)])
            self.assertEqual(scan.self_copy, [self.image_path_worlds()[0]] if accepted else [])
            self.assertEqual(scan.accesses, [])
        self.assertEqual(self.copy_scan([self.copy_event(), self.copy_event(101)]).self_copy, self.image_path_worlds()[:1])
        scan = self.copy_scan([self.copy_event(target=world) for world in self.image_path_worlds()[:4]])
        self.assertEqual(scan.self_copy, self.image_path_worlds()[:ef.IMAGE_PATH_LIMIT])
        self.assertEqual(scan.accesses, [])
        scan = ef.FuzzScan([], "d", asked=True)
        for event in [self.root_map(), self.copy_event(), self.phase()]:
            scan.feed(event)
        scan.finish()
        self.assertEqual((scan.self_copy, scan.accesses), ([], []))

    # @brief 엔진 경로 표와 Python 표를 대조한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — b 원문 대조
    def check_image_path_tables(self):
        """C 문자열의 탈출을 풀어 경로 표의 철자와 차례를 확인한다."""
        address = self.read(os.path.join(REPO, "Src", "nt", "AddressSpace.h"))
        root = re.search(r'KUSD_NT_SYSTEM_ROOT\s*=\s*"([^"]+)"', address).group(1).replace("\\\\", "\\")
        self.assertEqual(ef.PATH_TABLE_ROOT, root)
        system = self.read(os.path.join(REPO, "Src", "nt", "SystemDll.cpp"))
        self.assertIn('std::string(KUSD_NT_SYSTEM_ROOT) + "\\\\System32"', system)
        self.assertEqual(ef.PATH_TABLE_SYSTEM32, root + "\\System32")
        header = self.read(os.path.join(REPO, "Src", "nt", "Io.h"))
        tables = dict(re.findall(r'const char\* const\s+(SYSTEM\w*_NAMES)\[\]\s*= \{(.*?)\};', header, re.S))
        for actual, name in ((ef.PATH_TABLE_LANGUAGES, "SYSTEM_LANGUAGE_DIRECTORY_NAMES"),
                             (ef.PATH_TABLE_ROOT_DIRS, "SYSTEM_ROOT_SUBDIRECTORY_NAMES"),
                             (ef.PATH_TABLE_SYSTEM32_DIRS, "SYSTEM32_SUBDIRECTORY_NAMES"),
                             (ef.PATH_TABLE_SUBTREES, "SYSTEM_ROOT_SUBTREE_NAMES")):
            self.assertEqual(actual, tuple(text.replace("\\\\", "\\") for text in re.findall(r'"([^"]*)"', tables[name])))

    # @brief 거부 경로 목록을 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — b 엔진과 같은 꼴
    def bad_image_paths(self):
        """gtest와 같은 꼴·길이·경로 표 충돌 사례를 낸다."""
        return ["ygjrvfj.exe", "x\\y.exe", "C:\\x.exe", "C:\\a\\\\b.exe", "C:\\a\\", "C:\\a\\.\\b.exe",
                "C:\\a\\..\\b.exe", "C:\\a/b.exe", "C:\\a\\b?.exe", "C:\\a\\b:c.exe", "D:\\a\\b.exe", "c:\\a\\b.exe",
                "C:\\a\\é.exe", "C:\\" + "a" * (260 - 9) + "\\x.exe", "C:\\Windows\\SYSTEM32\\x.exe",
                "C:\\WINDOWS\\SysWOW64\\x.exe", "C:\\Windows\\Fonts\\x.exe", "C:\\Windows\\System32\\ko-KR\\x.exe",
                "C:\\Windows\\System32\\wbem\\x.exe", "C:\\Windows\\Microsoft.NET\\assembly\\GAC\\x.exe"]

    # @brief 자기 복사 후보가 있는 탐색 상태를 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — b ~ d 공통 입력
    def image_path_state(self, rules=(), skip=(), copies=True):
        """기존 clock 상태에 복사 후보와 부모 규칙을 더한다."""
        state = self.clock_state([self.flip_access(f"K{i}") for i in range(4)], skip=skip)
        state.queue[0].update(rules=list(rules), self_copy=self.image_path_worlds()[:2] if copies else [])
        return state

    # @brief 경로 표와 규칙 직렬화 및 추첨 순서를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — b
    def test_image_path_rule(self):
        """엔진과 같은 경로를 받고 독립 난수열에서 동전 뒤 대상을 뽑는다."""
        self.check_image_path_tables()
        for world in self.image_path_worlds() + ["C:\\" + "a" * (259 - 9) + "\\x.exe"]:
            self.assertTrue(ef.image_path_ok(world), world)
        for world in self.bad_image_paths():
            self.assertFalse(ef.image_path_ok(world), world)
        children = self.image_path_state().plan_wave(1)
        rng, expected, actual = random.Random(f"0:d:{'a' * 64}:image_path"), [], []
        for child in children:
            coin = rng.random() < ef.IMAGE_PATH_SHARE
            world = rng.choice(self.image_path_worlds()[:2])
            expected.append(world if coin else None)
            paths = [rule for rule in child["rules"] if rule["op"] == "image_path"]
            self.assertLessEqual(len(paths), 1)
            actual.append(paths[0]["world"] if paths else None)
            for rule in paths:
                self.assertEqual(list(rule), ["syscall", "target", "nth", "op", "world"])
                self.assertEqual([rule[k] for k in ("syscall", "target", "nth", "op")], ["", "", 0, "image_path"])
                self.assertIn(rule["world"], self.image_path_worlds()[:2])
        self.assertTrue(children)
        self.assertEqual(actual, expected)

    # @brief 짝 실행의 정책과 표를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — c 표
    def check_image_path_pairs(self, runs, outs):
        """일반 정책 16개와 parent·ops·skip 설정이 맞는지 본다."""
        counts = [0, 0]
        for sha in ("a" * 64, "b" * 64):
            for number in range(1, 9):
                pairs = [json.loads(self.read(ef.ed.policy_path(os.path.join(run, "round90"), sha,
                                                               f"d{number}")))["rules"] for run in runs]
                self.assertEqual(*[[r for r in rules if r["op"] != "image_path"] for rules in pairs])
                for index, rules in enumerate(pairs):
                    count = sum(r["op"] == "image_path" for r in rules)
                    self.assertLessEqual(count, 1)
                    counts[index] += count
        self.assertGreater(counts[0], 0)
        self.assertEqual(counts[1], 0)
        for index, out in enumerate(outs):
            with open(os.path.join(out, "round90", "fuzz-d.csv"), encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(len(rows), 16)
            self.assertTrue(all(row["parent"] == "empty" for row in rows))
            self.assertEqual(sum("image_path" in row["ops"].split(";") for row in rows), counts[index])
        settings = json.loads(self.read(os.path.join(runs[1], "round90", "fuzz-d.json")))
        self.assertEqual(settings["skip_op"], ["image_path"])

    # @brief image_path 켬·끔 실행을 짝지어 비교한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — c
    def test_image_path_pairing(self):
        """자기 복사 경로만 별도로 붙고 일반 정책은 그대로다."""
        events = self.base_events() + [self.root_map(), self.copy_event(100)]
        runs = [os.path.join(self.root, "image-path-" + name) for name in ("a", "b")]
        outs = [path + "-out" for path in runs]
        with mock.patch.object(self, "base_events", return_value=events), \
                mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner([])):
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", runs=runs[0], out=outs[0]), 0)
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", "--skip-op", "image_path",
                                       runs=runs[1], out=outs[1]), 0)
        self.check_image_path_pairs(runs, outs)

    # @brief 상속·제외·후보 없음의 난수 소비를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — d 보조
    def check_image_path_inherit_rng(self):
        """폴더 규칙이면 추첨은 소비하고 제외·후보 없음이면 소비하지 않는다."""
        directory = dict(syscall="", target="", nth=0, op="image_dir", world=ef.IMAGE_DIRS[0])
        state = self.image_path_state([directory])
        children = state.plan_wave(1)
        rng = random.Random(f"0:d:{'a' * 64}:image_path")
        for child in children:
            rng.random()
            rng.choice(self.image_path_worlds()[:2])
            self.assertFalse(any(r["op"] == "image_path" for r in child["rules"]))
        self.assertEqual(state.image_path_rng.getstate(), rng.getstate())
        skipped = self.image_path_state(skip=["image_path"])
        self.assertIsNone(skipped.image_path_rng)
        plain, enabled = skipped.plan_wave(1), self.image_path_state().plan_wave(1)
        self.assertEqual([c["rules"] for c in plain], [[r for r in c["rules"] if r["op"] != "image_path"] for c in enabled])
        state = self.image_path_state(copies=False)
        before = state.image_path_rng.getstate()
        self.assertFalse(any(r["op"] == "image_path" for c in state.plan_wave(1) for r in c["rules"]))
        self.assertEqual(state.image_path_rng.getstate(), before)

    # @brief 상속 정책과 폴더 질문의 혼합 방지를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — d
    def test_image_path_inherit(self):
        """부모의 통째 경로 규칙은 추첨 없이 하나만 이어받는다."""
        rule = dict(syscall="", target="", nth=0, op="image_path", world=self.image_path_worlds()[0])
        state = self.image_path_state([rule])
        before = state.image_path_rng.getstate()
        children = state.plan_wave(1)
        self.assertTrue(children)
        for child in children:
            self.assertEqual([r for r in child["rules"] if r["op"] == "image_path"], [rule])
            self.assertFalse(any(r["op"] == "image_path" for r in child["new"]))
        self.assertEqual(state.image_path_rng.getstate(), before)
        self.check_image_path_inherit_rng()
        scan = ef.FuzzScan([rule], "d", asked=True)
        for event in [self.phase(), *self.image_events()]:
            scan.feed(event)
        scan.finish()
        self.assertEqual(scan.accesses, [])
        self.assertTrue(self.flip_state([self.flip_access("K")], wave=1).plan_wave(1))

    # @brief 접기 비교용 실행 파일을 만든다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — e 끝까지 비교
    def image_path_fold_run(self, folder, sha, world, rules):
        """meta·경로 사건·블록을 쓰고 같은 scan_task 길로 읽는다."""
        self.write(os.path.join(folder, "meta.json"), json.dumps(dict(sha256=sha, set="malware", policy=dict(id="p"))))
        parent, name = world.rsplit("\\", 1)
        events = [self.phase(), dict(self.root_map(), path=world),
                  self.event("NtCreateFile", "\\??\\" + world),
                  dict(self.api(120), fn="KERNEL32.DLL!DeleteFileW", texts=dict(lpFileName=parent + "\\cfg.ini"))]
        self.write(os.path.join(folder, "events.jsonl"), "".join(json.dumps(event) + "\n" for event in events))
        self.write(os.path.join(folder, "blocks.txt"), "exe +0x10 " + name + "\n")
        return ef.scan_task(("malware", sha, folder, "p", rules, "d"))

    # @brief 경로·이벤트·블록의 집계 접기를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — e
    def test_image_path_fold(self):
        """이름과 한 단계 부모 경로만 접고 두 실행의 집계를 맞춘다."""
        world, exe = self.image_path_worlds()[0], "s.exe"
        parent = world.rsplit("\\", 1)[0]
        for text, expected in ((world, ef.IMAGE_DIR_BASE + "\\" + exe),
                               ("\\??\\" + world.upper(), "\\??\\" + ef.IMAGE_DIR_BASE + "\\" + exe),
                               (parent, ef.IMAGE_DIR_BASE), (parent + "\\cfg.ini", ef.IMAGE_DIR_BASE + "\\cfg.ini"),
                               (parent + "\\sub\\y", parent + "\\sub\\y"), ("C:\\other\\x", "C:\\other\\x"), ("", "")):
            self.assertEqual(ef.fold_image_path(text, world, exe), expected)
        event = dict(path=world, texts=dict(name=parent))
        self.assertEqual(ef.fold_image_event(event, world), dict(path=ef.IMAGE_DIR_BASE, texts=dict(name=parent)))
        blocks = {b"exe +0x10 ygjrvfj.exe", b"exe +0x20 other.exe", b"anon 0x30", b"exe +0x40 x ygjrvfj.exe"}
        expected = (blocks - {b"exe +0x10 ygjrvfj.exe"}) | {b"exe +0x10 s.exe"}
        self.assertEqual(ef.fold_image_blocks(blocks, world, exe), expected)
        self.assertIsNone(ef.fold_image_blocks(None, world, exe))
        sha = "a" * 64
        rule = dict(syscall="", target="", nth=0, op="image_path", world=world)
        with tempfile.TemporaryDirectory(dir=self.root) as first, tempfile.TemporaryDirectory(dir=self.root) as second:
            a = self.image_path_fold_run(first, sha, world, [rule])
            b = self.image_path_fold_run(second, sha, ef.IMAGE_DIR_BASE + "\\" + sha + ".exe", [])
        self.assertEqual((a["status"], b["status"]), ("ok", "ok"))
        self.assertEqual([a[key] for key in ef.NOVELTY], [b[key] for key in ef.NOVELTY])

    # @brief 깊이 스캐너와 옛 스캐너의 경계를 확인한다.
    # @note 우리 시험 (CK03): 계획 완료 기준 — f
    def test_image_path_deep(self):
        """asked 스캐너만 자기 복사 대상을 수집한다."""
        import deep_runner as dr
        scans = [dr.DeepScan([]), ef.FuzzScan([], "d"), ef.FuzzScan([], "d", asked=True)]
        for scan, count in zip(scans, (0, 0, 1)):
            for event in [self.phase(), self.root_map(), self.copy_event()]:
                scan.feed(event)
            scan.finish()
            self.assertEqual(len(getattr(scan, "self_copy", [])), count)

    # @brief CPUID 진단 줄을 만든다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — a ~ f 입력
    def cpuid_line(self, leaf, rip="0x401010"):
        """실제 진단 접두사와 CPUID 질문 자리를 낸다."""
        return ("2026-12-06 06:08:00.000 [p1|t1|e1] INFO  pe_emulator - "
                f"CpuidExe pid=0x4 rip={rip} leaf={leaf}\n")

    # @brief CPUID 질문이 있는 기준 탐색 상태를 만든다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — b ~ f 입력
    def cpuid_state(self, accesses, cpuid="0x401010", skip=(), cap=8, wave=8, time=None, self_copy=()):
        """독립 난수열과 다른 두 독립 연산자를 함께 비교할 상태를 낸다."""
        base = dict(status="ok", accesses=accesses, queries=set(), items=set(), blocks=set(),
                    cpuid=cpuid, time=time, self_copy=list(self_copy))
        args = types.SimpleNamespace(cap=cap, wave=wave, seed=0, skip_op=list(skip))
        return ef.SampleFuzz(self.sample_rows[0], args, "d", base)

    # @brief 진단에서 잎 1만 골라 첫 자리를 읽는지 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — a
    def test_cpuid_diag(self):
        """잎 접두사가 같은 0x10도 거르고 엔진의 실제 줄 형식과 맞춘다."""
        folder = os.path.join(self.root, "cpuid-diag")
        path = os.path.join(folder, "diag.log")
        self.assertIsNone(ef.read_cpuid(folder))
        self.write(path, "noise\n" + self.cpuid_line("0x0") + self.cpuid_line("0x1", "0x401020")
                   + self.cpuid_line("0x1", "0x401030"))
        self.assertEqual(ef.read_cpuid(folder), "0x401020")
        for leaf in ("0x0", "0x10", "0x40000000"):
            self.write(path, self.cpuid_line(leaf))
            self.assertIsNone(ef.read_cpuid(folder))
        source = self.read(os.path.join(REPO, "Src", "nt", "SetupMeasure.cpp"))
        fmt = re.search(r'"(CpuidExe [^"]*)"', source).group(1).replace("%llx", "%x")
        self.assertIsNotNone(ef.CPUID_EXE_RE.search((fmt % (4, 0x401000, 1)).encode()))
        self.assertIsNone(ef.CPUID_EXE_RE.search((fmt % (4, 0x401000, 0x10)).encode()))

    # @brief 엔진 표·직렬화·독립 동전 추첨을 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — b
    def test_cpuid_rule(self):
        """엔진과 같은 값 하나를 쓰고 자식마다 동전 하나만 소비한다."""
        source = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.cpp"))
        block = re.search(r"arrExploreCpuidHypervisorBits\[\] = \{(.*?)\n\t\};", source, re.S).group(1)
        values = tuple(re.search(r"0x[0-9a-f]+", line.split("//", 1)[0]).group(0)
                       for line in block.splitlines() if "0x" in line.split("//", 1)[0])
        self.assertEqual(ef.CPUID_VALUES, values)
        header = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.h"))
        self.assertEqual(ef.OPERATORS, tuple(re.findall(r'const char EXPLORE_OP_\w+\[\] = "(\w+)";', header)))
        children = self.cpuid_state([self.flip_access(f"K{i}") for i in range(4)]).plan_wave(1)
        rng, expected, actual = random.Random(f"0:d:{'a' * 64}:cpuid"), [], []
        self.assertEqual(len(children), 8)
        for child in children:
            expected.append(rng.random() < ef.CPUID_SHARE)
            rules = [rule for rule in child["rules"] if rule["op"] == "cpuid"]
            self.assertLessEqual(len(rules), 1)
            actual.append(bool(rules))
            for rule in rules:
                self.assertEqual(list(rule), ["syscall", "target", "nth", "op", "value"])
                self.assertEqual(list(rule.values()), ["", "", 0, "cpuid", "0x0"])
        self.assertEqual(actual, expected)

    # @brief 부모 CPUID 규칙을 추첨 없이 이어받는지 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — d
    def test_cpuid_inherit(self):
        """상속된 규칙은 new에 없고 CPUID 난수열도 그대로다."""
        state = self.cpuid_state([self.flip_access(f"K{i}") for i in range(4)])
        rule = dict(syscall="", target="", nth=0, op="cpuid", value="0x0")
        state.queue[0]["rules"] = [rule]
        before = state.cpuid_rng.getstate()
        children = state.plan_wave(1)
        self.assertTrue(children)
        for child in children:
            self.assertEqual([r for r in child["rules"] if r["op"] == "cpuid"], [rule])
            self.assertFalse(any(r["op"] == "cpuid" for r in child["new"]))
        self.assertEqual(state.cpuid_rng.getstate(), before)

    # @brief 질문 없음·제외 설정·옛 입력의 호환성을 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — e
    def test_cpuid_not_asked(self):
        """추첨을 소비하지 않고 CPUID를 뺀 자식 여덟은 같다."""
        accesses = [self.flip_access(f"K{i}") for i in range(4)]
        state = self.cpuid_state(accesses, cpuid=None)
        before = state.cpuid_rng.getstate()
        children = state.plan_wave(1)
        self.assertEqual(len(children), 8)
        self.assertFalse(any(r["op"] == "cpuid" for c in children for r in c["rules"]))
        self.assertEqual(state.cpuid_rng.getstate(), before)
        skipped = self.cpuid_state(accesses, skip=["cpuid"])
        self.assertIsNone(skipped.cpuid_rng)
        plain, enabled = skipped.plan_wave(1), self.cpuid_state(accesses).plan_wave(1)
        self.assertEqual(len(plain), 8)
        self.assertEqual([c["rules"] for c in plain],
                         [[r for r in c["rules"] if r["op"] != "cpuid"] for c in enabled])
        legacy = self.flip_state(accesses, wave=8).plan_wave(1)
        self.assertTrue(legacy)
        self.assertFalse(any(r["op"] == "cpuid" for c in legacy for r in c["rules"]))

    # @brief CPUID 추첨이 다른 독립 추첨을 바꾸지 않는지 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — f
    def test_cpuid_keeps_other_draws(self):
        """clock·image_path까지 같은 자식에 CPUID만 더 붙는다."""
        accesses = [self.flip_access(f"K{i}") for i in range(4)]
        worlds = self.image_path_worlds()[:2]
        enabled = self.cpuid_state(accesses, time=5, self_copy=worlds).plan_wave(1)
        plain = self.cpuid_state(accesses, cpuid=None, time=5, self_copy=worlds).plan_wave(1)
        self.assertEqual(len(enabled), 8)
        self.assertEqual([[r for r in c["rules"] if r["op"] != "cpuid"] for c in enabled],
                         [c["rules"] for c in plain])
        self.assertGreater(sum(r["op"] == "cpuid" for c in enabled for r in c["rules"]), 0)
        for op in ("clock", "image_path"):
            self.assertTrue(any(r["op"] == op for c in enabled for r in c["rules"]))

    # @brief CPUID 켬·끔 두 실행의 정책과 표를 비교한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — c
    def test_cpuid_pairing(self):
        """두 샘플의 일반 정책 16개와 부모는 같고 CPUID만 따로 붙는다."""
        runs = [os.path.join(self.root, "cpuid-" + name) for name in ("a", "b")]
        outs = [path + "-out" for path in runs]
        original = self.fake_run

        def run_with_cpuid(round_dir, set_name, sha, policy_path, reject):
            """목 실행마다 실제 형식의 진단 로그를 쓴다."""
            result = original(round_dir, set_name, sha, policy_path, reject)
            policy_id = json.loads(self.read(policy_path))["id"]
            self.write(os.path.join(round_dir, set_name, sha, policy_id, "diag.log"), self.cpuid_line("0x1"))
            return result

        with mock.patch.object(self, "fake_run", side_effect=run_with_cpuid), \
                mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner([])):
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", runs=runs[0], out=outs[0]), 0)
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", "--skip-op", "cpuid",
                                       runs=runs[1], out=outs[1]), 0)
        count = self.check_cpuid_pair_policies(runs)
        self.assertGreater(count, 0)
        self.check_cpuid_pair_rows(runs, outs, count)

    # @brief 짝 실행의 정책 16개에서 CPUID만 다른지 본다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — c 정책
    def check_cpuid_pair_policies(self, runs):
        """제외한 쪽 CPUID는 없고 켠 쪽도 정책당 하나 이하다."""
        count = 0
        for sha in ("a" * 64, "b" * 64):
            for number in range(1, 9):
                pairs = [json.loads(self.read(ef.ed.policy_path(os.path.join(run, "round90"), sha,
                                                               f"d{number}")))["rules"] for run in runs]
                self.assertEqual([r for r in pairs[0] if r["op"] != "cpuid"], pairs[1])
                found = sum(r["op"] == "cpuid" for r in pairs[0])
                self.assertLessEqual(found, 1)
                self.assertFalse(any(r["op"] == "cpuid" for r in pairs[1]))
                count += found
        return count

    # @brief 짝 실행의 부모·ops·제외 설정을 확인한다.
    # @note 우리 시험 (CK04): 계획 완료 기준 — c 표
    def check_cpuid_pair_rows(self, runs, outs, count):
        """정책의 CPUID 수와 표의 새 연산자 수가 같은지 본다."""
        for index, out in enumerate(outs):
            with open(os.path.join(out, "round90", "fuzz-d.csv"), encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(len(rows), 16)
            self.assertTrue(all(row["parent"] == "empty" for row in rows))
            self.assertEqual(sum("cpuid" in row["ops"].split(";") for row in rows), count if index == 0 else 0)
        settings = json.loads(self.read(os.path.join(runs[1], "round90", "fuzz-d.json")))
        self.assertEqual(settings["skip_op"], ["cpuid"])

    # @brief 시간 API 호출을 만든다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — a ~ e 입력
    def time_event(self, seq=10, caller="exe", pid="0x1", fn="KERNEL32.DLL!GetTickCount", **fields):
        """호출자·프로세스와 시간 함수가 있는 사건을 낸다."""
        return dict(self.api(seq, caller, pid=pid, **fields), fn=fn)

    # @brief 시간 질문 스캐너를 마무리한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — a
    def time_scan(self, events):
        """은퇴 뒤 입력 사건을 먹이고 스캐너를 낸다."""
        scan = ef.FuzzScan([], "d", asked=True)
        for event in [self.phase(), *events]:
            scan.feed(event)
        scan.finish()
        return scan

    # @brief 시간 질문이 있는 기준 탐색 상태를 만든다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — b ~ e
    def clock_state(self, accesses, time=5, skip=(), cap=8, wave=8):
        """같은 씨앗에서 clock 제외와 시간 질문 유무만 바꾼 상태를 낸다."""
        base = dict(status="ok", accesses=accesses, queries=set(), items=set(), blocks=set(), time=time)
        args = types.SimpleNamespace(cap=cap, wave=wave, seed=0, skip_op=list(skip))
        return ef.SampleFuzz(self.sample_rows[0], args, "d", base)

    # @brief 시간 질문의 호출자·은퇴·프로세스 경계를 확인한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — a
    def test_clock_time_asked(self):
        """자식까지 은퇴한 샘플의 첫 직접 시간 질문만 기억하고 접근은 늘리지 않는다."""
        cases = [(dict(), 10), (dict(caller="anon"), 10), (dict(pid="0x2"), 10),
                 (dict(caller="dll"), None), (dict(caller="sys"), None), (dict(chain=40), None),
                 (dict(pid="0x3"), None), (dict(fn="KERNEL32.DLL!Probe"), None)]
        for fields, expected in cases:
            scan = self.time_scan([self.phase("0x2"), self.time_event(**fields)])
            self.assertEqual(scan.time, expected)
            self.assertEqual(scan.accesses, [])
        for name in ef.TIME_APIS:
            self.assertEqual(self.time_scan([self.time_event(fn="KERNELBASE.dll!" + name)]).time, 10)
        self.assertEqual(self.time_scan([self.time_event(10), self.time_event(11)]).time, 10)
        for asked, events in ((True, [self.time_event(), self.phase()]),
                              (False, [self.phase(), self.time_event()])):
            scan = ef.FuzzScan([], "d", asked=asked)
            for event in events:
                scan.feed(event)
            scan.finish()
            self.assertIsNone(scan.time)
            self.assertEqual(scan.accesses, [])

    # @brief 엔진 표와 규칙 직렬화 및 독립 뽑기 차례를 확인한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — b
    def test_clock_rule(self):
        """엔진과 같은 배율·연산자 목록을 쓰고 동전 뒤 값을 늘 뽑는다."""
        policy = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.cpp"))
        block = re.search(r"arrExploreClockRates\[\] = \{(.*?)\n\t\};", policy, re.S).group(1)
        rates = tuple(re.search(r"0x[0-9a-f]+", line.split("//", 1)[0]).group(0)
                      for line in block.splitlines() if "0x" in line.split("//", 1)[0])
        self.assertEqual(ef.CLOCK_RATES, rates)
        header = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.h"))
        self.assertEqual(ef.OPERATORS, tuple(re.findall(r'const char EXPLORE_OP_\w+\[\] = "(\w+)";', header)))
        children = self.clock_state([self.flip_access(f"K{i}") for i in range(4)]).plan_wave(1)
        rng, expected, actual = random.Random(f"0:d:{'a' * 64}:clock"), [], []
        for child in children:
            coin = rng.random() < ef.CLOCK_SHARE
            value = rng.choice(ef.CLOCK_RATES)
            expected.append(value if coin else None)
            clocks = [rule for rule in child["rules"] if rule["op"] == "clock"]
            self.assertLessEqual(len(clocks), 1)
            actual.append(clocks[0]["value"] if clocks else None)
            for rule in clocks:
                self.assertEqual(list(rule), ["syscall", "target", "nth", "op", "value"])
                self.assertEqual([rule[k] for k in ("syscall", "target", "nth", "op")], ["", "", 0, "clock"])
                self.assertIn(rule["value"], ef.CLOCK_RATES)
        self.assertEqual(actual, expected)

    # @brief 부모의 시계 규칙을 추첨 없이 이어받는지 확인한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — d
    def test_clock_inherit(self):
        """clock은 하나만 상속하고 new와 독립 난수열은 건드리지 않는다."""
        state = self.clock_state([self.flip_access(f"K{i}") for i in range(4)])
        clock = dict(syscall="", target="", nth=0, op="clock", value=ef.CLOCK_RATES[0])
        state.queue[0]["rules"] = [clock]
        before = state.clock_rng.getstate()
        children = state.plan_wave(1)
        self.assertTrue(children)
        for child in children:
            self.assertEqual([rule for rule in child["rules"] if rule["op"] == "clock"], [clock])
            self.assertFalse(any(rule["op"] == "clock" for rule in child["new"]))
        self.assertEqual(state.clock_rng.getstate(), before)

    # @brief 시간 질문 없음과 제외 설정 및 옛 입력의 호환성을 확인한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — e
    def test_clock_without_time(self):
        """clock을 못 붙이면 추첨을 소비하지 않고 일반 자식 여덟은 같다."""
        accesses = [self.flip_access(f"K{i}") for i in range(4)]
        state = self.clock_state(accesses, time=None)
        before = state.clock_rng.getstate()
        children = state.plan_wave(1)
        self.assertEqual(len(children), 8)
        self.assertFalse(any(r["op"] == "clock" for c in children for r in c["rules"]))
        self.assertEqual(state.clock_rng.getstate(), before)
        skipped = self.clock_state(accesses, skip=["clock"])
        self.assertIsNone(skipped.clock_rng)
        plain = skipped.plan_wave(1)
        enabled = self.clock_state(accesses).plan_wave(1)
        self.assertEqual(len(plain), 8)
        self.assertEqual([c["rules"] for c in plain],
                         [[r for r in c["rules"] if r["op"] != "clock"] for c in enabled])
        legacy = self.flip_state(accesses, wave=8).plan_wave(1)
        self.assertTrue(legacy)
        self.assertFalse(any(r["op"] == "clock" for c in legacy for r in c["rules"]))

    # @brief clock 켬·끔 두 실행의 정책과 표를 비교한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — c
    def test_clock_pairing(self):
        """두 샘플의 일반 정책 16개는 같고 clock만 별도로 붙는다."""
        events = self.base_events() + [self.time_event(100)]
        runs = [os.path.join(self.root, "clock-" + name) for name in ("a", "b")]
        outs = [path + "-out" for path in runs]
        with mock.patch.object(self, "base_events", return_value=events), \
                mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner([])):
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", runs=runs[0], out=outs[0]), 0)
            self.assertEqual(self.call("ours", "--cap", "8", "--wave", "4", "--skip-op", "clock",
                                       runs=runs[1], out=outs[1]), 0)
        counts = [0, 0]
        for sha in ("a" * 64, "b" * 64):
            for number in range(1, 9):
                pairs = [json.loads(self.read(ef.ed.policy_path(os.path.join(run, "round90"), sha,
                                                               f"d{number}")))["rules"] for run in runs]
                self.assertEqual([[r for r in rules if r["op"] != "clock"] for rules in pairs][0],
                                 [[r for r in rules if r["op"] != "clock"] for rules in pairs][1])
                for index, rules in enumerate(pairs):
                    count = sum(r["op"] == "clock" for r in rules)
                    self.assertLessEqual(count, 1)
                    counts[index] += count
        self.assertGreater(counts[0], 0)
        self.assertEqual(counts[1], 0)
        self.check_clock_pair_rows(runs, outs, counts[0])

    # @brief 짝 실행의 부모와 ops 및 제외 설정을 확인한다.
    # @note 우리 시험 (CK02): 계획 완료 기준 — c 표
    def check_clock_pair_rows(self, runs, outs, count):
        """첫 epoch 자식의 부모와 새 clock 수가 정책 파일과 맞는지 본다."""
        for index, out in enumerate(outs):
            with open(os.path.join(out, "round90", "fuzz-d.csv"), encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))
            self.assertEqual(len(rows), 16)
            self.assertTrue(all(row["parent"] == "empty" for row in rows))
            self.assertEqual(sum("clock" in row["ops"].split(";") for row in rows), count if index == 0 else 0)
        settings = json.loads(self.read(os.path.join(runs[1], "round90", "fuzz-d.json")))
        self.assertEqual(settings["skip_op"], ["clock"])

    # @brief API 호출 머리와 이어짐 사건을 만든다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — 호출 더미 입력
    def api(self, seq, caller="exe", pid="0x1", tid="0x1", **fields):
        """호출자·스레드·머리 번호가 있는 API 사건을 낸다."""
        return dict(ev="api_call", seq=seq, caller=caller, callee="sys", fn="Probe", pid=pid, tid=tid, **fields)

    # @brief API 반환 사건을 만든다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — 호출 더미 반환
    def api_return(self, call, pid="0x1", tid="0x1"):
        """주어진 스레드에서 호출 머리로 돌아오는 사건을 낸다."""
        return dict(ev="api_ret", call=call, pid=pid, tid=tid)

    # @brief 샘플 호출 필터로 합성 사건을 읽는다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — asked 스캐너
    def asked_scan(self, events, prefix="c", rules=()):
        """은퇴 뒤 사건을 먹이고 fan까지 마무리한 접근을 낸다."""
        scan = ef.FuzzScan(rules, prefix, asked=True)
        for event in [self.phase(), *events]:
            scan.feed(event)
        scan.finish()
        return scan.accesses

    # @brief 단일 값 접근을 만든다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — 다 뒤집기와 중복 입력
    def flip_access(self, target, fan=1, weight=1):
        """값 하나인 fail 접근에 호출 자리 질문 수와 무게를 붙인다."""
        return dict(syscall="NtOpenKey", target=target, nth=1, fan=fan, weight=weight,
                    choices=[("fail", (), "status", ("0xc0000034",))])

    # @brief 주어진 접근으로 탐색 상태를 만든다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — 자식 생성 입력
    def flip_state(self, accesses, prefix="d", cap=8, wave=1):
        """같은 씨앗과 샘플로 탐색 상태를 낸다."""
        base = dict(status="ok", accesses=accesses, queries=set(), items=set(), blocks=set())
        return ef.SampleFuzz(self.sample_rows[0], types.SimpleNamespace(cap=cap, wave=wave, seed=0), prefix, base)

    # @brief 되부름·스레드·이어짐의 호출자를 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — a 더미
    def test_asked_stack(self):
        """더미 맨 위가 샘플인 질문만 남고 꺼진 스캐너는 일곱을 모두 남긴다."""
        question = lambda n, tid="0x1": self.event("NtOpenKey", f"K{n}", tid=tid)
        events = [self.api(10), question(1), self.api(11, "sys"), question(2), self.api_return(11), question(3),
                  self.api_return(10), self.api(20, "anon"), question(4), self.api(21, "sys"), self.api_return(20),
                  question(5), self.api(30), question(6, "0x2"), self.api_return(30), self.api(40),
                  self.api(41, "exe", chain=40), question(7), self.api_return(999)]
        accesses = self.asked_scan(events)
        self.assertEqual([a["target"] for a in accesses], ["K1", "K3", "K4", "K7"])
        self.assertEqual([a["site"] for a in accesses], [10, 10, 20, 40])
        legacy = self.scan(events)
        self.assertEqual(len(legacy), 7)
        self.assertTrue(all("site" not in a and "fan" not in a for a in legacy))

    # @brief OS 질문이 첫 샘플 질문을 가리지 않는지 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — b 앞 OS 줄
    def test_asked_os_before(self):
        """OS 줄도 nth에는 세지만 후보 상태와 done은 첫 샘플 줄이 정한다."""
        target = "\\Registry\\Machine\\Software\\X"
        events = [self.event("NtOpenKey", target, tid="0x1"), self.event("NtOpenKey", "OS", tid="0x1"),
                  self.api(10), self.event("NtOpenKey", target, "0xc0000034", tid="0x1")]
        accesses = self.asked_scan(events)
        self.assertEqual(len(accesses), 1)
        self.assertEqual((accesses[0]["target"], accesses[0]["nth"]), (target, 2))
        self.assertEqual(accesses[0]["choices"], [("succeed", (), "world", (target,))])

    # @brief 호출 자리별 질문 수와 무게를 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — c fan
    def test_asked_fan(self):
        """같은 질문은 한 번 세고 D만 fan 계수를 곱한다."""
        groups = [(10, [("NtOpenKey", f"K{i}") for i in range(3)]),
                  (20, [("NtQueryAttributesFile", "\\??\\C:\\app.exe")]),
                  (30, [("NtOpenKey", f"J{i}") for i in range(4)])]
        events, expected = [], []
        for site, questions in groups:
            events.append(self.api(site))
            for name, target in questions + questions[:1]:
                events.append(self.event(name, target, tid="0x1"))
            events.append(self.api_return(site))
            fan = len(questions)
            scale = ef.FAN_SINGLE_SCALE if fan == 1 else ef.FAN_NEAR_SCALE if fan <= ef.NEAR_FAN else ef.FAN_OTHER_SCALE
            expected.extend((fan, ef.target_weight(name, target, target) * scale) for name, target in questions)
        self.assertEqual([(a["fan"], a["weight"]) for a in self.asked_scan(events, "d")], expected)
        self.assertEqual([a["weight"] for a in self.asked_scan(events)], [1] * len(expected))

    # @brief 후보에서 빠진 질문도 fan에 들어가는지 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — c 거름 앞 fan
    def test_asked_fan_before_filters(self):
        """explore·ruled·후보 없음 질문도 같은 호출 자리의 fan을 늘린다."""
        events = [self.api(10), self.event("NtOpenKey", "K", tid="0x1"),
                  self.event("NtOpenKey", "K", tid="0x1"),
                  dict(self.event("NtOpenKey", "explored", tid="0x1"), by="explore")]
        events.extend([self.event("NtOpenKey", "ruled", tid="0x1"),
                       self.event("NtOpenKey", "unsupported", "0xc0000022", tid="0x1")])
        accesses = self.asked_scan(events, "d", [dict(syscall="NtOpenKey", target="ruled", op="fail")])
        self.assertEqual(len(accesses), 1)
        self.assertEqual((accesses[0]["fan"], accesses[0]["weight"]),
                         (4, ef.target_weight("NtOpenKey", "K", None) * ef.FAN_OTHER_SCALE))

    # @brief D 첫 자식의 가까운 접근 정렬과 상한을 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — d 다 뒤집기
    def test_first_flip(self):
        """가까운 접근만 무게 내림·동률 원래 차례로 최대 상한까지 뒤집는다."""
        near = [self.flip_access(f"K{i}", weight=w) for i, w in enumerate((1, 3, 3, 2, 1))]
        far = [self.flip_access(f"F{i}", fan=ef.NEAR_FAN + 1, weight=100) for i in range(2)]
        rules = self.flip_state(near + far).plan_wave(1)[0]["rules"]
        expected = sorted(near, key=lambda a: -a["weight"])
        self.assertEqual([r["target"] for r in rules], [a["target"] for a in expected])
        self.assertTrue(all(r["nth"] == 0 for r in rules))
        many = [self.flip_access(f"K{i}") for i in range(ef.FLIP_LIMIT + 4)]
        rules = self.flip_state(many).plan_wave(1)[0]["rules"]
        self.assertEqual(len(rules), ef.FLIP_LIMIT)

    # @brief 가까운 접근이 없거나 C면 기존 난수 순서를 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — d 보통 뽑기
    def test_first_flip_fallback(self):
        """D 먼 접근과 C 가까운 접근은 기존 pick_rules와 첫 자식이 같다."""
        for prefix, fan in (("d", ef.NEAR_FAN + 1), ("c", 1)):
            with self.subTest(prefix=prefix):
                accesses = [self.flip_access(f"K{i}", fan=fan) for i in range(5)]
                rng = random.Random(f"0:{prefix}:{self.sample_rows[0]['sha256']}")
                expected = ef.pick_rules(rng, accesses, prefix)
                self.assertEqual(self.flip_state(accesses, prefix).plan_wave(1)[0]["rules"], expected)

    # @brief 같은 정책을 반복 실행하지 않는지 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — e 같은 정책
    def test_policy_exhausted(self):
        """후보 하나·값 하나면 두 팔 모두 자식 하나 뒤 끝나며 재충전하지 않는다."""
        for prefix in ("c", "d"):
            with self.subTest(prefix=prefix):
                state = self.flip_state([self.flip_access("K")], prefix, cap=8, wave=4)
                children = state.plan_wave(1)
                self.assertEqual(len(children), 1)
                state.take(children, [self.result()])
                self.assertEqual((state.plan_wave(2), state.active, state.made), ([], False, 1))
                self.assertEqual(state.refills, 0)
        rules = [dict(syscall="NtOpenKey", target="한글", nth=0, op="fail", status="0xc0000034")]
        self.assertEqual(ef.rules_key(rules), ef.rules_key([dict(reversed(list(rules[0].items())))]))

    # @brief .local 성공 후보만 asked에서 빠지는지 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — f .local
    def test_asked_local(self):
        """기존 스캐너에는 있는 .Local 억지 성공이 asked에서는 없다."""
        event = self.event("NtQueryAttributesFile", "\\??\\C:\\Users\\me\\app.exe.Local", "0xc0000034", tid="0x1")
        self.assertEqual(self.asked_scan([self.api(10), event]), [])
        self.assertEqual([choice[0] for choice in self.scan([event])[0]["choices"]], ["succeed"])

    # @brief API 옵션과 이전 설정을 실행 전에 거르는지 확인한다.
    # @note 우리 시험 (CD01): 계획 완료 기준 — f 옵션과 설정
    def test_asked_guards(self):
        """API 경계를 빠뜨린 옵션과 pick 없는 설정은 파일 변경 없이 종료 2다."""
        with mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner([])) as runner:
            self.assertEqual(self.call("ours", "--api", "exe_dll,dll_sys"), 2)
            runner.assert_not_called()
            self.assertFalse(os.path.exists(self.round))
            self.assertEqual(self.call("ours", "--api", "all",
                                       runs=os.path.join(self.root, "all-runs"), out=os.path.join(self.root, "all-out")), 0)
            self.assertEqual(self.call("ours"), 0)
            path = os.path.join(self.round, "fuzz-d.json")
            settings = json.loads(self.read(path))
            self.assertEqual(settings.pop("pick"), "asked")
            self.write(path, json.dumps(settings))
            snapshot = lambda: {os.path.relpath(os.path.join(d, f), self.round): self.read(os.path.join(d, f), "rb")
                                for d, _, names in os.walk(self.round) for f in names}
            before, calls = snapshot(), runner.call_count
            self.assertEqual(self.call("ours"), 2)
            self.assertEqual((snapshot(), runner.call_count), (before, calls))

    # @brief 폴더 묶음을 고르면 원본 경로 작업 줄을 쓴다.
    # @note 우리 시험 (431): 폴더 묶음을 고르면 원본 경로 작업 줄을 쓴다.
    def test_pfuzzer_folder_jobs(self):
        """폴더 묶음을 고르면 원본 경로 작업 줄을 쓴다."""

        sha = "a" * 64
        path = os.path.join(self.root, "pfuzzer", sha + ".exe")
        self.write(path, "fake sample")
        os.unlink(self.pilot)
        with mock.patch.object(ef.round_runner, "main", return_value=0) as runner:
            self.assertEqual(self.call("pfuzzer", "--set", "pfuzzer"), 0)
        self.assertTrue(runner.called)
        jobs = self.read(os.path.join(self.round, "jobs-base.txt")).splitlines()
        self.assertTrue(jobs)
        self.assertTrue(all(line.startswith(f"pfuzzer,{path},") for line in jobs))


    # @brief 임시 입력을 준비한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 공통
    def setUp(self):
        """pilot과 가짜 에뮬레이터를 임시 폴더에 만든다."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.runs = os.path.join(self.root, "runs")
        self.round = os.path.join(self.runs, "round90")
        self.out = os.path.join(self.root, "out")
        self.emulator = os.path.join(self.root, "emulator")
        self.write(self.emulator, "fake emulator")
        self.pilot = os.path.join(self.root, "pilot.csv")
        self.sample_rows = [dict(set="malware", sha256=char * 64, category=char) for char in "ab"]
        self.write(self.pilot, ef.explore_eval.csv_text(("set", "sha256", "category"), self.sample_rows))

    # @brief 임시 글 파일을 쓴다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 공통
    def write(self, path, text):
        """부모 폴더를 만들고 UTF-8 파일을 쓴다."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as file:
            file.write(text)

    # @brief 임시 파일을 읽는다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 공통
    def read(self, path, mode="r"):
        """글 또는 바이트를 그대로 낸다."""
        with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as file:
            return file.read()

    # @brief syscall 사건을 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 공통
    def event(self, name, target=None, status="0x00000000", pid="0x1", **fields):
        """기본 성공 상태와 pid를 붙이고 대상이 있으면 obj_name에 둔다."""
        event = dict(ev="syscall", name=name, pid=pid, status=status, by="team", **fields)
        if target is not None:
            event["obj_name"] = target
        return event

    # @brief 은퇴 표지를 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — nth 셈
    def phase(self, pid="0x1"):
        """주어진 pid의 은퇴 사건을 낸다."""
        return dict(ev="phase", fn=ef.ed.RETIRE_FN, pid=pid)

    # @brief 사건을 스캐너에 먹인다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 표 칸 · nth 셈 · 상대 world
    def scan(self, events, rules=(), prefix="c"):
        """은퇴 표지 뒤 사건을 먹이고 접근 목록을 낸다."""
        scan = ef.FuzzScan(list(rules), prefix)
        for event in [self.phase(), *events]:
            scan.feed(event)
        return scan.accesses

    # @brief 연산자 후보만 꺼낸다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 표 칸
    def choices(self, event, prefix="c"):
        """사건 하나의 접근 연산자 후보를 낸다 (접근 아니면 빈 목록)."""
        accesses = self.scan([event], prefix=prefix)
        return accesses[0]["choices"] if accesses else []

    # @brief 엔진 표를 원문에서 읽는다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 표 칸
    def engine_table(self):
        """ExplorePolicy.cpp 배열과 NtStatus.h 상태 이름을 읽는다."""
        text = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.cpp"))
        names = dict(re.findall(r"#define (STATUS_\w+)\s+\(\(NTSTATUS\)(0x[0-9A-F]+)\)",
                                self.read(os.path.join(REPO, "Src", "nt", "NtStatus.h"))))
        block = lambda name: re.search(name + r"\[\] = \{(.*?)\n\t\};", text, re.S).group(1)
        arrays = {name: tuple(int(names[s], 16) for s in re.findall(r"(STATUS_\w+),", body))
                  for name, body in re.findall(r"NTSTATUS (arrExploreFail\w+)\[\] = \{(.*?)\n\t\};", text, re.S)}
        fail = {call: arrays[array] for call, array in re.findall(r'\{ "(Nt\w+)", (arrExploreFail\w+),', text)}
        langs = {int(value, 16) for value in re.findall(r"(0x[0-9A-F]{4}),", block("arrExploreLanguages"))}
        names_of = lambda name: tuple(re.findall(r'"(Nt\w+)"', block(name)))
        return fail, langs, names_of("arrExploreSucceed"), names_of("arrExploreSucceedKey"), names_of("arrExploreSucceedValue"), names_of("arrExploreSucceedMutant")

    # @brief 연산자 표 칸이 엔진과 같은지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 표 칸
    def test_operator_table(self):
        """fail 상태·LCID·succeed 이름이 엔진 원문과 같고 후보가 상태에 맞다."""
        fail, langs, files, keys, values, mutants = self.engine_table()
        self.assertEqual(fail, ef.FAIL_STATUSES)
        self.assertEqual(langs, set(ef.LOCALES) | {0x412})
        self.assertEqual((files, keys, values, mutants), (ef.SUCCEED_FILE, ef.SUCCEED_KEY, ef.SUCCEED_VALUE, ef.SUCCEED_MUTANT))
        self.assertEqual(self.choices(self.event("NtOpenFile", "\\??\\C:\\a.txt", args=["0x0"] * 6)),
                         [("fail", (), "status", ("0xc0000034", "0xc000003a", "0xc0000022"))])
        locale = self.choices(self.event("NtQueryDefaultLocale"))
        self.assertEqual((locale[0][:3], len(locale[0][3]), "0x0412" in locale[0][3]), (("sub", (), "value"), 11, False))
        self.assertEqual(self.choices(self.event("NtQueryFullAttributesFile", "\\??\\C:\\a.ini")), [])
        self.assertEqual(self.choices(self.event("NtQueryFullAttributesFile", "\\??\\C:\\a.ini", "0xc000003a")),
                         [("succeed", (), "world", ("\\??\\C:\\a.ini",))])
        self.assertEqual(self.choices(self.event("NtOpenKey", "\\Registry\\Machine\\Software\\X\\", "0xc0000034")),
                         [("succeed", (), "world", ("\\Registry\\Machine\\Software\\X",))])
        self.assertEqual(self.choices(self.event("NtOpenFile", "\\??\\C:\\a.txt", "0x80000005", args=["0x0"] * 6)), [])
        self.assertEqual(self.choices(self.event("NtQueryAttributesFile", "\\Device\\X\\a.txt", "0xc0000034")), [])

    # @brief 뮤턴트 부모 조건과 세계 경계를 확인한다.
    # @note 우리 시험 (CD03)
    def test_mutant_choices(self):
        """뮤턴트 만들기·열기 부모 조건과 세계 경계가 엔진과 같다."""
        name = "_x_X_UPDATE_X_x_"
        expected = [("succeed", (), "world", (ef.MUTANT_ROOT + name,))]
        self.assertEqual(expected, self.choices(self.event("NtCreateMutant", name, "0x0", obj_attr="0x80")))
        self.assertEqual([], self.choices(self.event("NtCreateMutant", name, "0x40000000", obj_attr="0x80")))
        self.assertEqual([], self.choices(self.event("NtCreateMutant", name, "0x0", obj_attr="0x40")))
        self.assertEqual([], self.choices(self.event("NtCreateMutant", name, "0x0")))
        self.assertEqual([("succeed", (), "world", (ef.MUTANT_ROOT + "M",))],
                         self.choices(self.event("NtOpenMutant", "M", "0xc0000034")))
        self.assertEqual([], self.choices(self.event("NtOpenMutant", "M", "0x0")))
        self.assertEqual([("succeed", (), "world", (ef.MUTANT_ROOT + "Global\\X",))],
                         self.choices(self.event("NtCreateMutant", "Global\\X", "0x0", obj_attr="0x80")))
        for target, world in ((ef.MUTANT_ROOT, ef.MUTANT_ROOT), ("X", "\\BaseNamedObjects\\X"),
                              ("X", ef.MUTANT_ROOT + "AX"), ("", ef.MUTANT_ROOT + "X")):
            self.assertFalse(ef.is_mutant_world(target, world))

    # @brief asked 접근만 바깥 API와 호출자 정보를 보존한다.
    # @note 우리 시험 (514): 계획 완료 기준 ④
    def test_asked_api_metadata(self):
        """안쪽 sys 호출과 구별한 바깥 API 정보가 경로 질문에도 붙는다."""
        import deep_runner as dr
        events = [self.phase(), *self.image_events(), self.api_return(10)]
        for seq, caller in ((20, "exe"), (30, "anon")):
            events.extend([dict(self.api(seq, caller), fn=f"KERNEL32.DLL!Outer{seq}"),
                           self.api(seq + 1, "sys", chain=seq),
                           self.event("NtOpenKey", f"key{seq}", tid="0x1"), self.api_return(seq)])
        for scan in (ef.FuzzScan([], "p", asked=True), ef.FuzzScan([], "c"), dr.DeepScan([])):
            for event in events:
                scan.feed(event)
            scan.finish()
            if isinstance(scan, ef.FuzzScan) and scan.asked:
                self.assertEqual(len(scan.accesses), 3)
                self.assertEqual([(a["caller"], a["api_fn"]) for a in scan.accesses],
                                 [("exe", "KERNEL32.DLL!GetModuleFileNameW"),
                                  ("exe", "KERNEL32.DLL!Outer20"), ("anon", "KERNEL32.DLL!Outer30")])
            else:
                self.assertTrue(scan.accesses)
                self.assertTrue(all("caller" not in a and "api_fn" not in a for a in scan.accesses))

    # @brief exe와 DLL 매핑 및 자기 경로 질문을 만든다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — a ~ e 공통 입력
    def image_events(self, seq=10, caller="exe", pid="0x1", handle="0x0", **fields):
        """pid 없는 뿌리 exe 매핑 뒤 DLL 매핑과 경로 질문을 낸다."""
        return [dict(ev="image_map", fn="MmMapViewOfSectionEx", name="a.exe",
                     path=ef.IMAGE_DIR_BASE + "\\a.exe", base="0x400000"),
                dict(ev="image_map", name="b.dll", base="0x10000000"),
                dict(self.api(seq, caller, pid=pid, **fields), fn="KERNEL32.DLL!GetModuleFileNameW",
                     args=[handle, "0x0", "0x104"])]

    # @brief 자기 exe 경로 질문의 호출자·프로세스·핸들 경계를 확인한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — a
    def test_image_dir_asked(self):
        """은퇴한 뿌리 샘플이 자기 exe 경로를 물을 때 실행당 접근 하나만 낸다."""
        cases = [(dict(), 1), (dict(caller="anon"), 1), (dict(handle="0x400000"), 1),
                 (dict(handle="0x10000000"), 0), (dict(caller="dll"), 0),
                 (dict(caller="sys"), 0), (dict(chain=40), 0), (dict(pid="0x2"), 0)]
        for fields, count in cases:
            with self.subTest(fields=fields):
                events = [self.phase("0x2"), *self.image_events(**fields)]
                self.assertEqual(len(self.asked_scan(events)), count)
        events = self.image_events()
        accesses = self.asked_scan(events + [dict(events[-1], seq=11)])
        self.assertEqual(len(accesses), 1)
        access = accesses[0]
        self.assertEqual((access["syscall"], access["target"], access["nth"], access["site"],
                          access["fan"], access["weight"]), ("", "", 0, 10, 1, 1))
        self.assertEqual(access["choices"], [("image_dir", (), "world", ef.IMAGE_DIRS)])
        expected = ef.target_weight("NtOpenFile", "\\??\\C:\\x.exe", "\\??\\C:\\x.exe") * ef.FAN_SINGLE_SCALE
        self.assertEqual(self.asked_scan(events, "d")[0]["weight"], expected)
        events[-1] = dict(events[-1], fn="KERNEL32.DLL!GetModuleFileNameA")
        self.assertEqual(len(self.asked_scan(events)), 1)
        scan = ef.FuzzScan([], "d", asked=True)
        for event in [*events, self.phase()]:
            scan.feed(event)
        scan.finish()
        self.assertEqual(scan.accesses, [])
        for handle, count in (("0x0", 1), ("0x400000", 0), ("bad", 0)):
            self.assertEqual(len(self.asked_scan([dict(events[-1], args=[handle])])), count)

    # @brief 엔진 원문의 폴더 목록과 기본 폴더를 읽는다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — b 원문 대조
    def engine_image_dirs(self):
        """사용자 이름 매크로와 C 문자열을 풀어 엔진의 실제 폴더를 낸다."""
        process = self.read(os.path.join(REPO, "Src", "nt", "Process.cpp"))
        user = re.search(r'#define GUEST_USER_NAME "([^"]+)"', process).group(1)
        profile = re.search(r'PROCESS_USER_PROFILE_GUEST_DIRECTORY = "([^"]+)" GUEST_USER_NAME;', process).group(1)
        profile = profile.replace("\\\\", "\\") + user
        desktop = re.search(r'#define GUEST_DESKTOP "([^"]+)" GUEST_USER_NAME "([^"]+)"', process)
        base = desktop.group(1).replace("\\\\", "\\") + user + desktop.group(2).replace("\\\\", "\\")
        self.assertIn("PROCESS_IMAGE_GUEST_DIRECTORY = GUEST_DESKTOP;", process)
        policy = self.read(os.path.join(REPO, "Src", "nt", "ExplorePolicy.cpp"))
        block = re.search(r'arrDirectories\[\] = \{(.*?)\n\t\t\};', policy, re.S).group(1)
        worlds = []
        for line in block.splitlines():
            code = line.split("//", 1)[0]
            strings = re.findall(r'"([^"]*)"', code)
            if strings:
                worlds.append((profile if "PROCESS_USER_PROFILE_GUEST_DIRECTORY" in code else "")
                              + "".join(strings).replace("\\\\", "\\"))
        return tuple(worlds), base

    # @brief 폴더 규칙의 엔진 값·직렬화·부모 중복 제외를 확인한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — b
    def test_image_dir_rule(self):
        """두 팔의 image_dir 규칙은 빈 조건과 nth 0을 쓰고 부모 규칙을 반복하지 않는다."""
        self.assertEqual((ef.IMAGE_DIRS, ef.IMAGE_DIR_BASE), self.engine_image_dirs())
        events = self.image_events() + [self.api_return(10), self.api(20), self.event("NtOpenKey", "K", tid="0x1")]
        accesses = self.asked_scan(events, "d")
        rules = self.flip_state(accesses).plan_wave(1)[0]["rules"]
        rule = next(rule for rule in rules if rule["op"] == "image_dir")
        self.assertEqual(list(rule), ["syscall", "target", "nth", "op", "world"])
        self.assertEqual([rule[key] for key in ("syscall", "target", "nth", "op")], ["", "", 0, "image_dir"])
        self.assertIn(rule["world"], ef.IMAGE_DIRS)
        c_accesses = self.asked_scan(self.image_events())
        self.assertEqual(c_accesses[0]["weight"], 1)
        c_rules = ef.pick_rules(random.Random(0), c_accesses, "c")
        self.assertEqual((c_rules[0]["op"], c_rules[0]["nth"]), ("image_dir", 0))
        parent = dict(syscall="", target="", nth=0, op="image_dir", world=ef.IMAGE_DIRS[0])
        remaining = self.asked_scan(events, "d", [parent])
        self.assertEqual([access["syscall"] for access in remaining], ["NtOpenKey"])

    # @brief 폴더마다 같은 행위를 합성한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — c 접기 입력
    def image_fold_events(self, folder):
        """현재 폴더 열기·파일 질문·파일 쓰기·DLL 매핑·API 글을 낸다."""
        return [self.phase(), self.api(10),
                self.event("NtOpenFile", "\\??\\" + folder + "\\", args=["0x0"] * 6, tid="0x1"),
                self.event("NtQueryAttributesFile", "\\??\\" + folder + "\\cfg.ini", "0xc0000034", tid="0x1"),
                self.event("NtCreateFile", "\\??\\" + folder + "\\drop.txt", tid="0x1",
                           args=["0x0", "0x40000000"] + ["0x0"] * 5 + ["0x2", "0x0"]),
                dict(ev="image_map", name="b.dll", path=folder + "\\b.dll"),
                dict(self.api(20), fn="KERNEL32.DLL!DeleteFileW", texts={"lpFileName": folder + "\\cfg.ini"})]

    # @brief 집계 경로만 접고 원본 사건과 접근 경로는 보존하는지 확인한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — c
    def test_image_dir_fold(self):
        """폴더 자체와 바로 아래만 접으며 다른 폴더·하위 폴더·정책 대상은 보존한다."""
        world, base = ef.IMAGE_DIRS[1], ef.IMAGE_DIR_BASE
        pairs = [(world, base), (world + "\\", base + "\\"), (world + "\\x.dll", base + "\\x.dll"),
                 ("\\??\\" + world + "\\x.dll", "\\??\\" + base + "\\x.dll"),
                 (world.upper() + "\\X.DLL", base + "\\X.DLL")]
        for text, expected in pairs:
            self.assertEqual(ef.fold_image_dir(text, world), expected)
        for text in (world + "\\sub\\y", world + "X", ef.IMAGE_DIRS[0] + "\\x.dll", ""):
            self.assertEqual(ef.fold_image_dir(text, world), text)
        unchanged = dict(path=world + "\\sub\\y", texts={"n": 1}, child=dict(image_path=world))
        self.assertIs(ef.fold_image_event(unchanged, world), unchanged)
        original = dict(obj_name=world, value_name=world + "\\", path=world + "\\x.dll",
                        texts={"name": world + "\\cfg.ini", "n": 1})
        snapshot = json.dumps(original)
        folded = ef.fold_image_event(original, world)
        self.assertEqual((folded["obj_name"], folded["value_name"], folded["path"]),
                         (base, base + "\\", base + "\\x.dll"))
        self.assertEqual(folded["texts"], {"name": base + "\\cfg.ini", "n": 1})
        self.assertIsNot(folded["texts"], original["texts"])
        self.assertEqual(json.dumps(original), snapshot)
        events = self.image_fold_events(world)
        snapshot = json.dumps(events)
        rule = dict(syscall="", target="", nth=0, op="image_dir", world=world)
        baseline, changed, raw = (ef.FuzzScan([], "d", asked=True), ef.FuzzScan([rule], "d", asked=True),
                                  ef.FuzzScan([], "d", asked=True))
        for scan, rows in ((baseline, self.image_fold_events(base)), (changed, events), (raw, events)):
            for event in rows:
                scan.feed(event)
            scan.finish()
        self.assertTrue(baseline.items.items())
        self.assertEqual(changed.queries - baseline.queries, set())
        self.assertEqual(changed.items.items() - baseline.items.items(), set())
        self.assertTrue(raw.queries - baseline.queries)
        access = next(access for access in changed.accesses if access["target"].endswith("cfg.ini"))
        self.assertEqual(access["target"], "\\??\\" + world + "\\cfg.ini")
        self.assertEqual(access["choices"], [("succeed", (), "world", (access["target"],))])
        self.assertEqual(json.dumps(events), snapshot)

    # @brief 연산자 제외와 설정 호환성 검사를 확인한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — d
    def test_skip_op(self):
        """기준·물결 후보에서 제외하고 skip_op 없는 옛 설정은 실행 전에 거부한다."""
        image = self.asked_scan(self.image_events())[0]
        both = dict(self.flip_access("K"), choices=[("fail", (), "status", ("0xc0000034",)),
                                                   ("succeed", (), "world", ("K",))])
        sub = dict(self.flip_access(""), choices=[("sub", (), "value", ("0x0409",))])
        results = [self.result(accesses=[image, both, sub])]
        self.assertIs(ef.drop_ops(results, frozenset()), results)
        dropped = ef.drop_ops(results, {"image_dir"})
        self.assertEqual(dropped[0]["accesses"], [both, sub])
        self.assertEqual([choice[0] for choice in ef.drop_ops(results, {"succeed"})[0]["accesses"][1]["choices"]],
                         ["fail"])
        self.assertEqual(len(results[0]["accesses"]), 3)
        self.assertEqual(len(both["choices"]), 2)
        calls = []
        # 목 실행기에 자기 경로 질문을 더해 기준·물결 양쪽에서 제외되는지 확인한다.
        base_events = self.base_events()
        with mock.patch.object(self, "base_events", return_value=base_events + self.image_events(seq=100)), \
                mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner(calls)) as runner:
            self.assertEqual(self.call("ours", "--skip-op", "image_dir", "--skip-op", "fail"), 0)
            settings = json.loads(self.read(os.path.join(self.round, "fuzz-d.json")))
            self.assertEqual(settings["skip_op"], ["fail", "image_dir"])
            for folder, _, names in os.walk(os.path.join(self.round, "policies")):
                for name in names:
                    if name.startswith("d") and name.endswith(".json"):
                        rules = json.loads(self.read(os.path.join(folder, name)))["rules"]
                        self.assertFalse({rule["op"] for rule in rules} & {"fail", "image_dir"})
            runs, out = os.path.join(self.root, "skip-runs"), os.path.join(self.root, "skip-out")
            self.assertEqual(self.call("ours", runs=runs, out=out), 0)
            round_dir = os.path.join(runs, "round90")
            path = os.path.join(round_dir, "fuzz-d.json")
            settings = json.loads(self.read(path))
            self.assertEqual(settings.pop("skip_op"), [])
            self.write(path, json.dumps(settings))
            snapshot = lambda: {os.path.relpath(os.path.join(d, f), round_dir): self.read(os.path.join(d, f), "rb")
                                for d, _, names in os.walk(round_dir) for f in names}
            before, count = snapshot(), runner.call_count
            self.assertEqual(self.call("ours", runs=runs, out=out), 2)
            self.assertEqual((snapshot(), runner.call_count), (before, count))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.call("ours", "--skip-op", "bogus")

    # @brief asked를 쓰지 않는 스캐너의 동작을 확인한다.
    # @note 우리 시험 (CK01): 계획 완료 기준 — e
    def test_image_dir_deep(self):
        """DeepScan과 기본 FuzzScan은 후보를 내지 않고 asked 스캐너만 낸다."""
        import deep_runner as dr
        for scan, count in ((dr.DeepScan([]), 0), (ef.FuzzScan([], "d"), 0),
                            (ef.FuzzScan([], "d", asked=True), 1)):
            for event in [self.phase(), *self.image_events()]:
                scan.feed(event)
            scan.finish()
            self.assertEqual(len(scan.accesses), count)

    # @brief 본 수 셈과 첫 적격 자리를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 nth 셈
    def test_nth_count(self):
        """처분 조건·은퇴 앞 부름 (32 비트 pid 포함) 도 세고 첫 적격 줄의 nth만 쓴다."""
        create = lambda disposition, **fields: self.event("NtCreateFile", "\\??\\C:\\t.txt",
                                                           args=["0x0"] * 7 + [disposition, "0x0"], **fields)
        events = [create("0x1"), self.phase(), create("0x2"), dict(ev="image_map", name="WOW64.DLL", pid="0x2"),
                  dict(create("0x7ffa00000001"), pid="0x2"), self.phase("0x2"), create("0x7ffa00000001"),
                  create("0x1"), self.event("NtOpenKey", "K"), dict(self.event("NtOpenKey", "E"), by="explore"),
                  self.event("NtOpenKey", "E"), self.event("NtOpenKey", "R"), self.event("NtOpenKey", "x\x01")]
        scan = ef.FuzzScan([dict(syscall="NtOpenKey", target="R", nth=1, op="fail")], "c")
        for event in events:
            scan.feed(event)
        self.assertEqual([(a["syscall"], a["target"], a["nth"]) for a in scan.accesses],
                         [("NtCreateFile", "\\??\\C:\\t.txt", 3), ("NtOpenKey", "K", 1)])
        self.assertEqual(scan.counts["NtCreateFile", "\\??\\C:\\t.txt"], 4)
        self.assertEqual(scan.counts["NtOpenKey", "E"], 2)

    # @brief 상대 대상의 world를 핸들 표로 푸는지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 상대 world
    def test_relative_world(self):
        """탐색 줄이 연 핸들도 쓰고 부모 끝 역슬래시는 떼며 못 풀면 succeed가 없다."""
        events = [dict(self.event("NtOpenKey", "\\Registry\\Machine\\Software\\Parent\\", out={"KeyHandle": "0x10"}),
                       by="explore"),
                  self.event("NtOpenKey", "Child\\", "0xc0000034", obj_root="0x10"),
                  self.event("NtOpenFile", "\\??\\C:\\Users\\me\\Desktop\\", out={"FileHandle": "0x20"},
                             args=["0x0"] * 5 + ["0x21"]),
                  self.event("NtCreateFile", "new.txt", "0xc0000034", obj_root="0x20", args=["0x0"] * 7 + ["0x1", "0x0"]),
                  self.event("NtOpenKey", "Lost", "0xc0000034", obj_root="0x99"),
                  self.event("NtQueryValueKey", None, "0xc0000034", args=["0x10"], value_name="V"),
                  self.event("NtQueryValueKey", None, "0xc0000034", args=["0x10"], value_name="")]
        worlds = [(a["target"], a["choices"]) for a in self.scan(events)]
        self.assertEqual(worlds, [
            ("Child\\", [("succeed", (), "world", ("\\Registry\\Machine\\Software\\Parent\\Child",))]),
            ("\\??\\C:\\Users\\me\\Desktop\\", [("fail", (), "status", ("0xc0000034", "0xc000003a", "0xc0000022"))]),
            ("new.txt", [("succeed", (), "world", ("\\??\\C:\\Users\\me\\Desktop\\new.txt",))]),
            ("V", [("succeed", (("world", "\\Registry\\Machine\\Software\\Parent"),), "type", ("0x1", "0x4"))])])
        self.assertTrue(ef.is_registry_world("\\REGISTRY\\MACHINE\\A\\B"))
        for world in ("\\Registry\\Machine\\A", "\\Registry\\Machine\\A\\B\\", "\\Registry\\Machine\\A\\\\B",
                      "\\Registry\\Other\\A\\B"):
            self.assertFalse(ef.is_registry_world(world))
        self.assertTrue(ef.is_file_world("X.TXT", "\\??\\C:\\dir\\x.txt"))
        self.assertFalse(ef.is_file_world("x.txt", "\\??\\C:\\dir\\ax.txt"))
        self.assertFalse(ef.is_file_world("\\??\\D:\\x.txt", "\\??\\D:\\x.txt"))

    # @brief 디렉터리 열기는 succeed에서 빠지는지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 디렉터리 뺌
    def test_directory_excluded(self):
        """FILE_DIRECTORY_FILE이 켜진 열기·만들기는 succeed 후보가 없다."""
        target = "\\??\\C:\\Users\\dir"
        cases = [("NtOpenFile", ["0x0"] * 5 + ["0x1"], []), ("NtOpenFile", ["0x0"] * 5 + ["0x20"], [target]),
                 ("NtCreateFile", ["0x0"] * 7 + ["0x1", "0x21"], []),
                 ("NtCreateFile", ["0x0"] * 7 + ["0x1", "0x40"], [target])]
        for name, args, expected in cases:
            with self.subTest(name=name, args=args[-1]):
                choices = self.choices(self.event(name, target, "0xc0000034", args=args))
                self.assertEqual([choice[3][0] for choice in choices], expected)

    # @brief 팔 D 대상 무게를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 D 무게 0
    def test_weights(self):
        """팔 D는 .dll·.mui·.nls 파일을 빼고 exe 5 · C 밖 Windows 3 · 그 밖 1, 팔 C는 모두 1이다."""
        cases = [("\\??\\C:\\Windows\\System32\\a.DLL", 0), ("\\??\\C:\\x\\b.mui", 0), ("\\??\\C:\\c.nls", 0),
                 ("\\??\\C:\\Users\\m.exe", 5), ("\\??\\C:\\Users\\m.txt", 3), ("\\??\\C:\\Windows\\m.txt", 1),
                 ("\\Device\\Mup\\m.txt", 1)]
        for target, weight in cases:
            event = self.event("NtQueryAttributesFile", target)
            self.assertEqual([a["weight"] for a in self.scan([event], prefix="d")], [weight] if weight else [])
            self.assertEqual([a["weight"] for a in self.scan([event], prefix="c")], [1])
        self.assertEqual([a["weight"] for a in self.scan([self.event("NtOpenKey", "x.dll")], prefix="d")], [1])

    # @brief 팔 D의 일관과 nth를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 일관
    def test_consistency(self):
        """같은 소문자 대상에 fail과 succeed를 함께 걸지 않고 D nth는 0이다."""
        parent = [dict(syscall="NtQueryAttributesFile", target="\\??\\C:\\X.txt", nth=1, op="fail")]
        missing = self.event("NtOpenFile", "\\??\\c:\\x.txt", "0xc0000034", args=["0x0"] * 6)
        self.assertEqual(self.scan([missing], parent, "d"), [])
        self.assertEqual(len(self.scan([missing], parent, "c")), 1)
        events = [self.event("NtQueryAttributesFile", "\\??\\C:\\Y.txt"), self.event("NtQueryAttributesFile", "pad"),
                  self.event("NtOpenFile", "\\??\\c:\\y.txt", "0xc0000034", args=["0x0"] * 6)]
        for prefix, ops, nth in (("d", ["fail"], {0}), ("c", ["fail", "succeed"], {1})):
            accesses = [a for a in self.scan(events, prefix=prefix) if a["target"] != "pad"]
            rules = ef.pick_rules(random.Random(0), accesses, prefix)
            self.assertEqual(([rule["op"] for rule in rules], {rule["nth"] for rule in rules}), (ops, nth))
            self.assertEqual(list(rules[0]), ["syscall", "target", "nth", "op", "status"])

    # @brief 같은 씨앗은 같은 자식을 만드는지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 씨앗 같음
    def test_seed_same(self):
        """씨앗·팔·샘플이 같으면 자식 규칙이 같고 씨앗이 다르면 달라진다."""
        accesses = self.scan([self.event("NtOpenKey", f"K{i}") for i in range(6)] + [self.event("NtQueryDefaultLocale")])
        base = dict(status="ok", accesses=accesses, queries=set(), items=set(), blocks=set())
        make = lambda seed: [c["rules"] for c in ef.SampleFuzz(
            self.sample_rows[0], types.SimpleNamespace(cap=8, wave=8, seed=seed), "c", base).plan_wave(1)]
        self.assertEqual(make(0), make(0))
        self.assertNotEqual(make(0), make(1))
        self.assertEqual(len(make(0)), 8)

    # @brief 물결 결과를 직접 넣는 상태를 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 epoch 끝 · 되돌아가기
    def state(self, cap, wave):
        """접근 하나짜리 기준으로 샘플 상태를 낸다."""
        base = dict(status="ok", accesses=self.scan([self.event("NtOpenKey", f"K{i}") for i in range(6)] +
                    [self.event("NtQueryDefaultLocale")]), queries=set(), items=set(), blocks=set())
        return ef.SampleFuzz(self.sample_rows[0], types.SimpleNamespace(cap=cap, wave=wave, seed=0), "c", base)

    # @brief 합성 실행 결과를 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 epoch 끝 · 되돌아가기
    def result(self, items=0, tag="", accesses=None):
        """서로 다른 항목 수와 접근을 가진 ok 결과를 낸다."""
        return dict(status="ok", rejected=0, accesses=accesses or [], queries=set(), blocks=set(),
                    items={("f", "try", f"{tag}{i}") for i in range(items)})

    # @brief epoch 끝의 점수·에너지를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 epoch 끝
    def test_epoch_end(self):
        """새 정책 위 둘은 ×2 · 에너지 8, 나머지는 ×0.5 · 4, id 차례로 붙고 부모는 0이다."""
        state = self.state(20, 4)
        first = state.plan_wave(1)
        state.take(first, [self.result(3, "a"), self.result(), self.result(1, "b"), self.result(2, "c")])
        self.assertEqual((len(state.queue), state.budget), (1, 4))
        second = state.plan_wave(2)
        self.assertEqual([c["epoch"] for c in first + second], [1] * 8)
        state.take(second, [self.result(1, "d"), self.result(), self.result(), self.result()])
        self.assertEqual([(p["id"], p["score"], p["energy"]) for p in state.queue],
                         [("empty", 0, 0), ("c01", 600, 8), ("c03", 50.0, 4), ("c04", 400, 8), ("c05", 50.0, 4)])
        self.assertEqual([r["kept"] for r in state.records], [1, 0, 1, 1, 1, 0, 0, 0])

    # @brief 에너지가 다 떨어진 뒤 되돌아가기를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 되돌아가기
    def test_backtrack(self):
        """모두 0이면 접근 있는 정책에 4를 주고 그 뒤로 오래된 것부터 고르며, 접근이 없으면 끝난다."""
        state = self.state(30, 8)
        access = state.queue[0]["accesses"]
        state.take(state.plan_wave(1), [self.result(1, "a", access)] + [self.result()] * 7)
        state.take(state.plan_wave(2), [self.result()] * 8)
        self.assertEqual((state.current["id"], state.epochs, state.refills), ("c01", 2, 0))
        state.take(state.plan_wave(3), [self.result()] * 8)
        self.assertEqual((state.current["id"], state.epochs, state.refills, state.backtrack), ("empty", 3, 1, True))
        self.assertEqual([p["energy"] for p in state.queue], [0, 4])
        lone = self.state(30, 8)
        lone.take(lone.plan_wave(1), [self.result()] * 8)
        lone.queue[0]["accesses"] = []
        self.assertEqual((lone.plan_wave(2), lone.active, lone.refills), ([], False, 0))

    # @brief 목 실행기의 기준 로그를 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 흐름
    def base_events(self):
        """두 팔 모두 접근이 생기는 질문 여섯을 은퇴 뒤에 놓는다."""
        questions = [
                self.event("NtOpenKey", "\\Registry\\Machine\\Software\\Vendor", out={"KeyHandle": "0x10"}),
                self.event("NtQueryValueKey", None, "0xc0000034", args=["0x10"], value_name="Setting"),
                self.event("NtOpenFile", "\\??\\C:\\Users\\me\\app.exe", args=["0x0"] * 6),
                self.event("NtQueryAttributesFile", "\\??\\C:\\Windows\\System32\\x.dll"),
                self.event("NtQueryDefaultLocale"), self.event("NtQueryFullAttributesFile", "\\??\\C:\\cfg.ini", "0xc0000034")]
        events = [dict(ev="run_start"), self.phase()]
        for seq, event in enumerate(questions, 1):
            events.extend([self.api(seq), dict(event, tid="0x1"), self.api_return(seq)])
        return events

    # @brief 정책 하나를 가짜로 돌린다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 흐름
    def fake_run(self, round_dir, set_name, sha, policy_path, reject):
        """meta가 있으면 건너뛰고, 없으면 규칙마다 새 파일 항목과 블록 줄을 더한 로그를 쓴다."""
        policy = json.loads(self.read(policy_path))
        folder = os.path.join(round_dir, set_name, sha, policy["id"])
        if os.path.exists(os.path.join(folder, "meta.json")):
            return 0
        self.write(os.path.join(folder, "meta.json"), json.dumps(dict(sha256=sha, set=set_name, policy=dict(id=policy["id"]))))
        if policy["id"] in reject:
            self.write(os.path.join(folder, "stderr.txt"), "policy load failed: /policy/policy.json: rules\n")
            return 1
        drops = [self.event("NtCreateFile", "\\??\\C:\\out\\" + "-".join(str(v) for v in rule.values()),
                            args=["0x0", "0x40000000"] + ["0x0"] * 5 + ["0x2", "0x0"]) for rule in policy["rules"]]
        self.write(os.path.join(folder, "events.jsonl"), "".join(json.dumps(e) + "\n" for e in self.base_events() + drops))
        self.write(os.path.join(folder, "blocks.txt"), "".join(f"exe +0x{len(r['op'])} s\n" for r in policy["rules"]))
        return 1

    # @brief 흐름 시험의 목 실행기를 만든다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 흐름
    def fake_runner(self, calls, reject=()):
        """작업 목록을 기록하고 줄마다 가짜 실행을 쓴 뒤 0을 낸다."""
        def runner(argv):
            """인자·작업 목록과 실제로 쓴 실행 수를 기록한다."""
            jobs = self.read(argv[argv.index("--targets") + 1])
            round_dir = os.path.join(argv[argv.index("--out-root") + 1], "round" + argv[argv.index("--round") + 1])
            ran = sum(self.fake_run(round_dir, line.split(",")[0], os.path.basename(line.split(",")[1])[:-4],
                                    line.split(",")[2], reject) for line in jobs.splitlines())
            calls.append((list(argv), jobs, ran))
            return 0
        return runner

    # @brief 드라이버를 조용히 부른다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 흐름
    def call(self, arm, *extra, runs=None, out=None):
        """임시 경로·상한 6·물결 2·scan-jobs 1로 main을 부른다."""
        argv = ["--arm", arm, "--round", "90", "--emulator", self.emulator, "--pilot", self.pilot,
                "--samples-root", self.root, "--runs-root", runs or self.runs, "--out-root", out or self.out,
                "--scan-jobs", "1", "--cap", "6", "--wave", "2", *extra]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return ef.main(argv)

    # @brief 출력 CSV와 정책 파일 바이트를 모은다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 K 1 ↔ 2 같음
    def outputs(self, runs, out):
        """두 csv 바이트와 회차 안 정책 파일 바이트를 상대 경로로 낸다."""
        result = {name: self.read(os.path.join(out, "round90", name), "rb")
                  for name in os.listdir(os.path.join(out, "round90"))}
        policies = os.path.join(runs, "round90", "policies")
        for folder, _, names in os.walk(policies):
            for name in names:
                result[os.path.relpath(os.path.join(folder, name), policies)] = self.read(os.path.join(folder, name), "rb")
        return result

    # @brief 기준부터 물결까지 흐름과 실행기 동시 수 무관함을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 K 1 ↔ 2 같음 · 이어 돌리기
    def test_flow_per_sample(self):
        """두 팔이 샘플마다 자식 6을 만들고 K 1 · 2 와 다시 부름의 정책·표 바이트가 같다."""
        calls = []
        with mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner(calls)):
            for arm in ("pfuzzer", "ours"):
                self.assertEqual(self.call(arm), 0)
            self.assertEqual([len(text.splitlines()) for _, text, _ in calls], [4] + [4] * 3 + [4] + [4] * 3)
            self.assertEqual([ran for _, _, ran in calls], [4, 4, 4, 4, 0, 4, 4, 4])
            first = [line.rsplit("/", 2)[-2:] for line in calls[1][1].splitlines()]
            self.assertEqual(first, [[s * 64, f"c{i}.json"] for i in (1, 2) for s in "ab"])
            before = self.outputs(self.runs, self.out)
            for arm in ("pfuzzer", "ours"):
                self.assertEqual(self.call(arm), 0)
            self.assertEqual(sum(ran for _, _, ran in calls[8:]), 0)
            self.assertEqual(self.outputs(self.runs, self.out), before)
            other_runs, other_out = os.path.join(self.root, "runs2"), os.path.join(self.root, "out2")
            for arm in ("pfuzzer", "ours"):
                self.assertEqual(self.call(arm, "--per-sample", "2", runs=other_runs, out=other_out), 0)
            self.assertEqual(self.outputs(other_runs, other_out), before)
            self.assertEqual(calls[-1][0][calls[-1][0].index("--per-sample") + 1], "2")
        self.check_flow_rows()

    # @brief 흐름 뒤 두 표의 칸을 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 흐름
    def check_flow_rows(self):
        """rejected 0 · 자식 6 · C nth ≥ 1 · D nth 0 · D dll 대상 0을 본다."""
        for prefix, accesses in (("c", "6"), ("d", "5")):
            rows = ef.explore_eval.csv.DictReader(io.StringIO(self.read(os.path.join(self.out, "round90", f"fuzz-{prefix}.csv"))))
            rows = list(rows)
            self.assertEqual((len(rows), {r["rejected"] for r in rows}), (12, {"0"}))
            samples = list(ef.explore_eval.csv.DictReader(io.StringIO(
                self.read(os.path.join(self.out, "round90", f"fuzz-{prefix}-samples.csv")))))
            self.assertEqual([(s["base"], s["accesses"], s["runs"]) for s in samples], [("ok", accesses, "6")] * 2)
            self.assertTrue(all(s["near"] == s["accesses"] for s in samples))
            if prefix == "d":
                first = json.loads(self.read(os.path.join(self.round, "policies", "a" * 64, "d1.json")))
                self.assertEqual(len(first["rules"]), int(accesses))
            for name in os.listdir(os.path.join(self.round, "policies", "a" * 64)):
                rules = json.loads(self.read(os.path.join(self.round, "policies", "a" * 64, name)))["rules"]
                if name.startswith(prefix):
                    self.assertTrue(all(r["nth"] >= 1 if prefix == "c" else r["nth"] == 0 for r in rules))
                    self.assertFalse(prefix == "d" and any(r["target"].lower().endswith(".dll") for r in rules))

    # @brief 설정 어긋남이 회차를 바꾸지 않는지 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 설정 어긋남 종료 2
    def test_settings_mismatch(self):
        """fuzz 설정·drive.json 판·시간이 다르거나 못 읽으면 실행 전에 종료 2다."""
        calls = []
        with mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner(calls)) as runner:
            self.assertEqual(self.call("pfuzzer"), 0)
            value = json.loads(self.read(os.path.join(self.round, "fuzz-c.json")))
            self.assertEqual(list(value)[-3:], ["arm", "seed", "wave"])
            snapshot = lambda: {f: self.read(os.path.join(d, f), "rb") for d, _, fs in os.walk(self.round) for f in fs}
            drive = os.path.join(self.round, "drive.json")
            cases = [(("--seed", "1"), None), (("--wave", "3"), None), ((), dict(value, timeout=61.0)), ((), "{bad")]
            for extra, drive_value in cases:
                if drive_value is not None:
                    self.write(drive, drive_value if isinstance(drive_value, str) else json.dumps(drive_value))
                before, count = snapshot(), runner.call_count
                self.assertEqual(self.call("pfuzzer", *extra), 2)
                self.assertEqual((snapshot(), runner.call_count), (before, count))
            self.write(drive, json.dumps(dict(value, cap=4)))
            self.assertEqual(self.call("pfuzzer"), 0)

    # @brief 정책 거부와 두 팔 새로움 신호를 확인한다.
    # @note 우리 시험 (BR06): 계획 완료 기준 1 — 드라이버 rejected · 새로움
    def test_rejected_and_novelty(self):
        """정책 읽기 실패 실행은 rejected 1 · kept 0 · 빈 칸, 새 질문만이면 C만 남긴다."""
        calls = []
        with mock.patch.object(ef.round_runner, "main", side_effect=self.fake_runner(calls, reject=("c2",))):
            self.assertEqual(self.call("pfuzzer"), 0)
        rows = list(ef.explore_eval.csv.DictReader(io.StringIO(self.read(os.path.join(self.out, "round90", "fuzz-c.csv")))))
        row = next(r for r in rows if r["policy"] == "c2")
        self.assertEqual((row["rejected"], row["kept"], row["significance"], row["new_items"]), ("1", "0", "", ""))
        child = dict(id="x1", order=1, rules=[], new=[], parent="empty", epoch=1, wave=1)
        query = dict(self.result(), queries={("NtOpenKey", "Q", True)})
        for prefix, kept in (("c", 1), ("d", 0)):
            state = self.state(8, 1)
            state.prefix = prefix
            state.record(child, query)
            self.assertEqual((state.records[0]["new_queries"], state.records[0]["kept"]), (1, kept))
