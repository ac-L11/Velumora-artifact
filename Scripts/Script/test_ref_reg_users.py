#!/usr/bin/env python3
"""ref_reg_users 시험 — 임시 폴더에 가짜 묶음을 만들어 check·key 를 부른다 + 수집 .ps1 정적 검사.

python3 -B -m unittest discover -s Script -p 'test_ref_reg_users.py' -v
계획 = _workspace/00_planner/229_collect-reg-users.md G (사례 ① ~ ㉓) + 지시서 ⑯b.
진짜 ms/bin 은 읽지 않는다. 가짜 SID·이름은 진짜 VM 값·에뮬레이터 값이 아니다.
"""

import contextlib
import csv
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import ref_reg_users  # noqa: E402

PS1 = os.path.join(SCRIPT_DIR, "collect_ref_reg_users.ps1")
SID = "S-1-5-21-1-2-3-1001"
PROFILE = r"C:\Users\tester"
SOFT = r"\Registry\Machine\SOFTWARE"
SYS = r"\Registry\Machine\SYSTEM"
HW = r"\Registry\Machine\HARDWARE"
USER = "\\Registry\\User\\" + SID
CLASSES = USER + "_Classes"
CV = SOFT + r"\Microsoft\Windows NT\CurrentVersion"
CS1 = SYS + r"\ControlSet001"
EXPLORER = USER + r"\Software\Microsoft\Windows\CurrentVersion\Explorer"

# 계획 229 B4 · C2 대상 글 (시험 ㉒)
K1_TARGETS = (
    r"Explorer\RecentDocs", r"Explorer\RunMRU", r"Explorer\TypedPaths", r"Explorer\UserAssist",
    r"Explorer\ComDlg32", r"Explorer\WordWheelQuery", r"Explorer\FeatureUsage",
    r"Internet Explorer\TypedURLs", r"Internet Explorer\TypedURLsTime", r"Shell\BagMRU", r"Shell\Bags",
    r"Shell\MuiCache", "IdentityCRL", "Terminal Server Client", r"AppCompatFlags\Compatibility Assistant",
    r"Services\bam\State\UserSettings",
)
V_TARGETS = ("MRU", "password", "productkey", "DigitalProductId", "AppCompatCache")
D1_TARGETS = (
    r"AppData\Local\Microsoft\Windows\INetCache", r"AppData\Local\Microsoft\Windows\INetCookies",
    r"AppData\Local\Microsoft\Windows\WebCache", r"AppData\Local\Microsoft\Windows\History",
    r"AppData\Roaming\Microsoft\Windows\Recent", r"AppData\Local\Google\Chrome\User Data",
    r"AppData\Local\Microsoft\Edge\User Data", r"AppData\Roaming\Mozilla\Firefox\Profiles",
    r"AppData\Local\Mozilla\Firefox\Profiles",
)
A_FILES = (
    "reg-users.tar.gz", "reg-users.tar.gz.sha256", "info.txt", "manifest.csv", "identity.csv", "errors.log",
    "machine_software.jsonl", "machine_system.jsonl", "machine_hardware.jsonl", "user.jsonl",
    "user_classes.jsonl", "excluded.jsonl", "tree.csv",
)
BANNED = ("reg save", "reg export", "regsavekey", "regloadkey", "reg load", "getvalue(", '$"', "?.", "nameof(")


def sz(text):
    """REG_SZ 바이트 hex (끝 NUL 포함)."""
    return (text + "\0").encode("utf-16-le").hex()


def line(key, values=(), **mark):
    """키 줄 하나 (칸 차례 key · 표시 · values)."""
    obj = {"key": key}
    obj.update(mark)
    obj["values"] = [{"name": name, "type": kind, "hex": data} for name, kind, data in values]
    return json.dumps(obj, separators=(",", ":"))


def software_lines():
    """machine_software.jsonl 줄."""
    return [line(SOFT), line(SOFT + r"\Microsoft"), line(SOFT + r"\Microsoft\Windows NT"),
            line(CV, [("CurrentBuild", 1, sz("26100"))]), line(CV + r"\Image File Execution Options")]


def system_lines():
    """machine_system.jsonl 줄 (CurrentControlSet 링크 · WPA denied)."""
    return [line(SYS), line(CS1), line(CS1 + r"\Control"), line(CS1 + r"\Control\ComputerName"),
            line(CS1 + r"\Control\ComputerName\ComputerName", [("ComputerName", 1, sz("TESTPC"))]),
            line(CS1 + r"\Control\Nls"), line(CS1 + r"\Control\Nls\CodePage", [("ACP", 1, sz("1252"))]),
            line(SYS + r"\CurrentControlSet", link=r"\REGISTRY\MACHINE\SYSTEM\ControlSet001"),
            line(SYS + r"\WPA", denied=5)]


def hardware_lines():
    """machine_hardware.jsonl 줄."""
    cpu = HW + r"\DESCRIPTION\System\CentralProcessor"
    return [line(HW), line(HW + r"\DESCRIPTION"), line(HW + r"\DESCRIPTION\System"), line(cpu),
            line(cpu + r"\0", [("~MHz", 4, "e8030000")])]


def user_lines():
    """user.jsonl 줄 (Software\\Classes 링크 · RecentDocs K1)."""
    return [line(USER), line(USER + r"\Environment", [("TEMP", 2, sz(r"%USERPROFILE%\AppData\Local\Temp"))]),
            line(USER + r"\Software"),
            line(USER + r"\Software\Classes", link="\\REGISTRY\\USER\\" + SID + "_Classes"),
            line(USER + r"\Software\Microsoft"), line(USER + r"\Software\Microsoft\Windows"),
            line(USER + r"\Software\Microsoft\Windows\CurrentVersion"), line(EXPLORER),
            line(EXPLORER + r"\RecentDocs", skipped="K1")]


def standard_registry():
    """좋은 묶음의 JSONL 다섯."""
    return {"machine_software": software_lines(), "machine_system": system_lines(),
            "machine_hardware": hardware_lines(), "user": user_lines(),
            "user_classes": [line(CLASSES), line(CLASSES + r"\.txt", [("", 1, sz("txtfile"))])]}


def standard_tree():
    """좋은 묶음의 tree.csv 줄 (Path, Kind)."""
    return [("C:\\", "dir"), (r"C:\Users", "dir"), (PROFILE, "dir"), (PROFILE + r"\AppData", "dir"),
            (PROFILE + r"\AppData\Local", "dir"), (PROFILE + r"\AppData\Local\Temp", "dir"),
            (PROFILE + r"\AppData\Roaming", "dir"), (PROFILE + r"\Application Data", "link"),
            (PROFILE + r"\AppData\Local\Microsoft\Windows\INetCache", "skip"),
            (r"C:\ProgramData", "dir"), (r"C:\ProgramData\Microsoft", "dir"), (r"C:\ProgramData\x.ini", "file"),
            (r"C:\Windows", "dir"), (r"C:\Windows\Temp", "dir"), (r"C:\Windows\System32\config", "denied")]


EXCLUDED = [
    json.dumps({"kind": "key", "key": EXPLORER + r"\RecentDocs", "rule": "K1"}, separators=(",", ":")),
    json.dumps({"kind": "value", "key": CV, "name": "DigitalProductId", "type": 3, "size": 164, "rule": "V1"},
               separators=(",", ":")),
]
IDENTITY = [("user_name", "tester"), ("user_domain", "TESTPC"), ("user_sid", SID), ("user_profile", PROFILE),
            ("computer_name", "TESTPC"), ("dns_host_name", "TESTPC"), ("machine_guid", "guid"),
            ("interactive_user", r"TESTPC\tester")]


def write_bytes(path, data):
    """파일 쓰기 (폴더도)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def write_csv(path, header, rows):
    """BOM + 모두 따옴표 + CRLF CSV (PowerShell Export-Csv 꼴)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
        writer.writerow(header)
        writer.writerows(rows)


def tree_rows(entries):
    """(Path, Kind) → tree.csv 줄."""
    return [(path, kind, 7 if kind == "file" else 0, 16 if kind != "file" else 32, "", "") for path, kind in entries]


def write_inner(root, registry, tree):
    """묶음 안 일곱 파일 → {RelPath: 줄 수}."""
    rows = {}
    for stem, lines in registry.items():
        write_bytes(os.path.join(root, "registry", stem + ".jsonl"), "".join(x + "\n" for x in lines).encode())
        rows[f"registry/{stem}.jsonl"] = len(lines)
    write_bytes(os.path.join(root, "registry", "excluded.jsonl"), "".join(x + "\n" for x in EXCLUDED).encode())
    rows["registry/excluded.jsonl"] = len(EXCLUDED)
    write_csv(os.path.join(root, "disk", "tree.csv"), ref_reg_users.TREE_HEADER, tree_rows(tree))
    rows["disk/tree.csv"] = len(tree)
    return rows


def write_outer(root, build, rows):
    """info.txt · identity.csv · manifest.csv (마지막 내용으로 계산)."""
    info = [("full_build", build), ("disk_root_windows", r"C:\Windows"), ("disk_root_program_data", r"C:\ProgramData")]
    text = "".join(f"{name:<28}: {value}\r\n" for name, value in info)
    write_bytes(os.path.join(root, "info.txt"), b"\xef\xbb\xbf" + text.encode())
    write_csv(os.path.join(root, "identity.csv"), ["Kind", "Value", "Source"], [(k, v, "x") for k, v in IDENTITY])
    manifest = []
    for rel, count in rows.items():
        with open(os.path.join(root, *rel.split("/")), "rb") as handle:
            data = handle.read()
        manifest.append((rel, len(data), hashlib.sha256(data).hexdigest().upper(), count))
    write_csv(os.path.join(root, "manifest.csv"), ["RelPath", "Size", "SHA256", "Rows"], manifest)


def write_archive(root):
    """reg-users.tar.gz + .sha256."""
    archive = os.path.join(root, "reg-users.tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(os.path.join(root, "registry"), arcname="registry")
        tar.add(os.path.join(root, "disk"), arcname="disk")
    with open(archive, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    write_bytes(archive + ".sha256", f"{digest}  reg-users.tar.gz\n".encode())


def make_bundle(root, build="26100.9457", registry=None, tree=None, archive=True):
    """가짜 묶음 (풀린 폴더) 하나 — 고쳐 넣는 인자로 걸림 사례를 만든다."""
    rows = write_inner(root, standard_registry() if registry is None else registry,
                       standard_tree() if tree is None else tree)
    write_outer(root, build, rows)
    if archive:
        write_archive(root)


def run_main(argv):
    """main 직접 부름 → (종료, 표준 출력, 표준 오류)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ref_reg_users.main(argv)
    return code, out.getvalue(), err.getvalue()


def ps1_text():
    """진짜 .ps1 (바이트 → 글)."""
    with open(PS1, "rb") as handle:
        return handle.read().decode("ascii", "replace")


def ps1_block(name):
    """'# name begin' ~ '# name end' 사이 글."""
    lines = ps1_text().split("\r\n")
    marks = [i for i, text in enumerate(lines) if text.strip() in (f"# {name} begin", f"# {name} end")]
    return "\r\n".join(lines[marks[0] + 1:marks[1]]).replace("\\\\", "\\")


class BundleCase(unittest.TestCase):
    """임시 폴더 하나에 묶음 하나."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = self.temp.name

    def tearDown(self):
        self.temp.cleanup()

    def check(self, **kwargs):
        make_bundle(self.dir, **kwargs)
        return run_main(["check", self.dir])

    def assert_check_fails(self, word, **kwargs):
        code, _, err = self.check(**kwargs)
        self.assertEqual(code, 1)
        self.assertRegex(err, r"CHECK: .*" + re.escape(word))


class CheckTest(BundleCase):
    """계획 229 G check ① ~ ⑩."""

    def test_01_good_bundle(self):
        code, out, err = self.check()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("판정: 통과", out)
        for text in ref_reg_users.REQUIRED_KEYS:
            self.assertRegex(out, re.escape(text) + r" \| 있음 \| \d+ \| 통과 \|")
        self.assertEqual(out.count("| dir |  | 통과 |"), 2)
        self.assertNotIn(SID, out)
        self.assertNotIn("tester", out)

    def test_02_build_differs(self):
        self.assert_check_fails("full_build", build="26100.1")

    def test_03_manifest_hash_differs(self):
        make_bundle(self.dir)
        path = os.path.join(self.dir, "registry", "user_classes.jsonl")
        with open(path, "rb") as handle:
            data = handle.read()
        write_bytes(path, data.replace(b'"type":1', b'"type":2', 1))
        code, _, err = run_main(["check", self.dir])
        self.assertEqual(code, 1)
        self.assertIn("SHA256", err)

    def test_04_archive_sha_differs(self):
        make_bundle(self.dir)
        write_bytes(os.path.join(self.dir, "reg-users.tar.gz.sha256"), ("0" * 64 + "  reg-users.tar.gz\n").encode())
        code, out, err = run_main(["check", self.dir])
        self.assertEqual(code, 1)
        self.assertIn("sha256", err)

    def test_05_odd_hex(self):
        registry = standard_registry()
        registry["machine_hardware"][-1] = line(HW + r"\DESCRIPTION\System\CentralProcessor\0", [("~MHz", 4, "e80")])
        self.assert_check_fails("hex", registry=registry)

    def test_06_child_before_parent(self):
        registry = standard_registry()
        hw = registry["machine_hardware"]
        hw[2], hw[3] = hw[3], hw[2]
        self.assert_check_fails("parent", registry=registry)

    def test_07_duplicate_key(self):
        registry = standard_registry()
        registry["machine_system"].append(line(SYS + r"\CONTROLSET001"))
        self.assert_check_fails("duplicate", registry=registry)

    def test_08_unknown_tree_kind(self):
        self.assert_check_fails("Kind", tree=standard_tree() + [(r"C:\Windows\odd", "weird")])

    def test_09_required_key_missing(self):
        registry = standard_registry()
        registry["machine_system"] = [x for x in registry["machine_system"] if "ComputerName\\\\ComputerName" not in x]
        self.assert_check_fails("ComputerName", registry=registry)

    def test_10_no_archive(self):
        code, out, err = self.check(archive=False)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("건너뜀", out)


class KeyTest(BundleCase):
    """계획 229 G key ⑪ ~ ⑭ (+ 뿌리 밖)."""

    def setUp(self):
        super().setUp()
        make_bundle(self.dir)

    def test_11_link_followed(self):
        code, out, _ = run_main(["key", self.dir, r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"])
        self.assertEqual(code, 0)
        self.assertIn("따라간 링크: 1", out)
        self.assertIn("| ComputerName | REG_SZ | TESTPC |", out)

    def test_12_user_classes(self):
        code, out, _ = run_main(["key", self.dir, r"HKCU\Software\Classes\.txt"])
        self.assertEqual(code, 0)
        self.assertIn(CLASSES + r"\.txt", out)
        self.assertIn("| (기본) | REG_SZ | txtfile |", out)

    def test_13_missing_key(self):
        code, out, _ = run_main(["key", self.dir, r"HKLM\SOFTWARE\Microsoft\Nope"])
        self.assertEqual(code, 1)
        self.assertIn("not found", out)
        self.assertIn("nearest: " + SOFT + r"\Microsoft", out)

    def test_14_skipped_key(self):
        code, out, _ = run_main(["key", self.dir, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"])
        self.assertEqual(code, 0)
        self.assertIn("표시: skipped K1", out)
        self.assertIn("| key |  | K1 |", out)

    def test_14b_outside_bundle(self):
        code, out, _ = run_main(["key", self.dir, r"HKU\.DEFAULT\Environment"])
        self.assertEqual(code, 1)
        self.assertIn("not in bundle", out)


class ArgsTest(unittest.TestCase):
    """계획 229 G 인자 ⑮ ⑯ + 지시서 ⑯b."""

    def test_15_missing_folder(self):
        code, _, err = run_main(["check", "/nonexistent"])
        self.assertEqual(code, 2)
        self.assertIn("ERROR:", err)

    def test_16_unknown_command(self):
        with self.assertRaises(SystemExit) as caught:
            run_main(["nope", "/tmp"])
        self.assertEqual(caught.exception.code, 2)

    def test_16b_no_arguments(self):
        with self.assertRaises(SystemExit) as caught:
            run_main([])
        self.assertEqual(caught.exception.code, 2)


class Ps1Test(unittest.TestCase):
    """계획 229 G .ps1 정적 ⑰ ~ ㉓ (PowerShell 이 이 호스트에 없음)."""

    def test_17_ascii_crlf(self):
        with open(PS1, "rb") as handle:
            data = handle.read()
        self.assertTrue(all(byte < 0x80 for byte in data))
        self.assertTrue(data.endswith(b"\r\n"))
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))
        self.assertEqual(data.count(b"\r"), data.count(b"\r\n"))

    def test_18_help_and_param(self):
        text = ps1_text()
        for word in (".SYNOPSIS", ".DESCRIPTION", ".PARAMETER Dest", ".PARAMETER Force", ".EXAMPLE", "param(",
                     '[string]$Dest = "C:\\ref"', "[switch]$Force", "$ErrorActionPreference = 'Stop'"):
            self.assertIn(word, text)

    def test_19_preflight_words(self):
        text = ps1_text()
        for word in ("Is64BitProcess", "Administrator", "tar.exe", "Add-Type", "CurrentBuild", "UBR",
                     "DisplayVersion", "26100.9457", "-reg-users", "ms/bin"):
            self.assertIn(word, text)

    def test_20_help_lists_files(self):
        text = ps1_text()
        help_text = text[text.index("<#"):text.index("#>")]
        for name in A_FILES:
            self.assertIn(name, help_text)

    def test_21_roots_block(self):
        block = ps1_block("roots")
        roots = set(re.findall(r"Nt = '([^']*)'", block))
        self.assertEqual(roots, {SOFT, SYS, HW, r"\Registry\User\<SID>", r"\Registry\User\<SID>_Classes"})
        self.assertEqual(block.lower().count("\\registry\\"), 5)

    def test_22_rules_block(self):
        block = ps1_block("rules")
        for word in K1_TARGETS + V_TARGETS + D1_TARGETS:
            self.assertIn(f"'{word}'", block)
        self.assertIn("SymbolicLinkValue", ps1_text())

    def test_23_banned_words(self):
        text = ps1_text().lower()
        for word in BANNED:
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
