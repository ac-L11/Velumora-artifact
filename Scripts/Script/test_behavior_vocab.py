"""행위 낱말표 시험 — 외부 레포 대신 임시 가짜 나무를 쓴다."""

import sys

sys.dont_write_bytecode = True

import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import behavior_vocab as vocab


DERIVATIONS = '''def _syscall_derivations(event, payload):
    match symbol:
        case "NtClose":
            return _handle_close(event, payload)
        case "NtHandle":
            return _handle_acquire(event, payload)
        case "NtOne" | "NtTwo":
            return (_handle_acquire(event, payload)
                    + _handle_close(event, payload)
                    + _effect(event, payload))
        case "NtGuard" if payload.get("direct") is True:
            return _effect(event, payload)


_API_RULES = {
    "shared": _api_transfer("network.send", "s", "lpSubKey"),
    **dict.fromkeys(("derive", "tuple"), _api_dns_query("name", None)),
}
'''


def write(path, text):
    """가짜 입력을 임시 나무 안에 쓴다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def capa_text(apis, scope="call", tags="    mbc: ['Effect [C0001]']\n", os_name=None):
    """작은 capa 규칙 YAML."""
    features = "".join(f"    - api: '{name}'\n" for name in apis)
    if os_name:
        features += f"    - os: {os_name}\n"
    return f"rule:\n  meta:\n    scopes:\n      dynamic: {scope}\n{tags}  features:\n{features}"


def run(petri, capa, out):
    """실제 main의 종료 코드와 두 출력 스트림을 받는다."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = vocab.main(["--petri", str(petri), "--capa-rules", str(capa), "--out", str(out)])
    return code, stdout.getvalue(), stderr.getvalue()


class VocabTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.petri, self.capa = self.root / "petri", self.root / "capa"
        self.out = self.root / "out.tsv"
        write(self.petri / "engine/derivations.py", DERIVATIONS)
        write(self.petri / "rules/behavior/a.yml", '''id: B-1
ref: capa v10.0.0 behavior/ref.yml
mbc: ['Effect [C0002.001]']
match:
  any:
    - api: Shared
    - all:
        - api: RuleOnly
''')
        write(self.petri / "rules/behavior/b.yml", '''id: B-2
ref: capa behavior/ref.yml
match:
  api: shared
''')
        write(self.capa / "behavior/ref.yml", capa_text(
            ["ExcludedRef"], tags="    att&ck: ['Technique [T0001.002]']\n"))
        write(self.capa / "behavior/good.yml", capa_text(["kernel32.NewApi = explanation", "SHARED"]))

    def test_derivations(self):
        self.assertEqual(vocab.derivation_names(DERIVATIONS),
                         (["shared", "derive", "tuple"], ["NtOne", "NtTwo", "NtGuard"]))

    def test_petri_merge_and_capa_refs(self):
        write(self.capa / "behavior/z.yml", capa_text(["newapi", "DERIVE"]))
        write(self.capa / "behavior/only-existing.yml", capa_text(["Shared"]))
        rows, petri_count, capa_count = vocab.build(str(self.petri), str(self.capa))
        self.assertEqual(petri_count, len(list((self.petri / "rules/behavior").glob("*.yml"))))
        self.assertEqual(capa_count, len(list((self.capa / "behavior").glob("*.yml"))) - 1)
        self.assertEqual(rows[("api", "shared")], ["Shared", "api", {"petri-rule", "petri-derive"},
                         {"B-1", "B-2", "_API_RULES"}, {"C0002.001"}, {"T0001.002"}])
        self.assertEqual(rows[("api", "newapi")][3], {"behavior/good.yml", "behavior/z.yml"})
        self.assertEqual(rows[("api", "derive")][2:], [{"petri-derive"}, {"_API_RULES"}, set(), set()])
        self.assertNotIn(("api", "excludedref"), rows)

    def test_nonmatching_ref_has_no_attack(self):
        write(self.petri / "rules/behavior/b.yml", '''id: B-2
ref: capa behavior/ref.yml
match:
  api: NoAttack
''')
        rows, _, _ = vocab.build(str(self.petri), str(self.capa))
        self.assertEqual(rows[("api", "noattack")][5], set())

    def test_capa_filters(self):
        cases = [
            ("nursery/bad.yml", capa_text(["Nursery"]), False),
            ("lib/bad.yml", capa_text(["Library"]), False),
            ("behavior/unsupported.yml", capa_text(["Unsupported"], scope="unsupported"), False),
            ("behavior/file.yml", capa_text(["File"], scope="file"), False),
            ("behavior/notags.yml", capa_text(["NoTags"], tags=""), False),
            ("behavior/linux.yml", capa_text(["Linux"], os_name="linux"), False),
            ("behavior/net.yml", capa_text(["Type::Method"]), False),
            ("behavior/dots.yml", capa_text(["System.Threading.Abort"]), False),
            ("behavior/ordinal.yml", capa_text(["ws2_32.#10 = ioctlsocket"]), False),
            ("behavior/windows.yml", capa_text(["Windows"], os_name="windows"), True),
            ("behavior/span.yml", capa_text(["Span"], scope="span of calls"), True),
            ("behavior/thread.yml", capa_text(["Thread"], scope="thread"), True),
            ("behavior/process.yml", capa_text(["Process"], scope="process"), True),
            ("behavior/attack.yml", capa_text(["Attack"], tags="    att&ck: ['X [T0002]']\n"), True),
        ]
        for rel, text, accepted in cases:
            with self.subTest(rel=rel):
                path = self.capa / rel
                write(path, text)
                rows, _, used = vocab.build(str(self.petri), str(self.capa))
                present = any(rel in row[3] for row in rows.values())
                self.assertEqual(present, accepted)
                self.assertEqual(used, 1 + int(accepted))
                path.unlink()

    def test_cli_and_tsv(self):
        rows, petri_count, capa_count = vocab.build(str(self.petri), str(self.capa))
        code, stdout, stderr = run(self.petri, self.capa, self.out)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout, vocab.summary(rows, petri_count, capa_count, self.out) + "\n")
        self.assertEqual(len(stdout.splitlines()), 1)
        first = self.out.read_bytes()
        self.assertEqual(first, vocab.table_text(rows).encode("utf-8"))
        self.assertEqual(run(self.petri, self.capa, self.out)[0], 0)
        self.assertEqual(self.out.read_bytes(), first)
        self.check_table(first.decode("utf-8"))

    def test_stops_without_output(self):
        derivation_path = self.petri / "engine/derivations.py"
        rule_path = self.petri / "rules/behavior/a.yml"
        mutations = {
            "api block missing": (derivation_path, DERIVATIONS.replace("_API_RULES", "_OTHER")),
            "syscall block missing": (derivation_path, DERIVATIONS.replace("def _syscall_derivations", "def other")),
            "empty api": (derivation_path, DERIVATIONS[:DERIVATIONS.index("_API_RULES")] + "_API_RULES = {\n}\n"),
            "empty syscall": (derivation_path, DERIVATIONS.replace("_effect(", "_handle_close(")),
            "missing ref": (rule_path, "id: B-1\nref: capa v10.0.0 missing.yml\nmatch: {api: A}\n"),
            "bad yaml": (rule_path, "[broken"),
            "empty petri api": (rule_path, "id: B-1\nmatch: {}\n"),
            "empty capa": (self.capa / "behavior/good.yml", capa_text(["Only::Dotnet"])),
        }
        # 다른 PEtri 규칙에는 api가 없어야 빈 몫도 확인할 수 있다.
        write(self.petri / "rules/behavior/b.yml", "id: B-2\nmatch: {}\n")
        for label, (path, text) in mutations.items():
            with self.subTest(label=label):
                original = path.read_text(encoding="utf-8")
                write(path, text)
                self.check_stop(self.petri, self.capa)
                write(path, original)
        self.check_stop(self.root / "absent", self.capa)
        self.check_stop(self.petri, self.root / "absent")
        derivation_path.unlink()
        self.check_stop(self.petri, self.capa)

    def check_stop(self, petri, capa):
        code, stdout, stderr = run(petri, capa, self.out)
        self.assertEqual((code, stdout), (2, ""))
        self.assertTrue(stderr.startswith("behavior_vocab: "))
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertFalse(self.out.exists())

    def check_table(self, text):
        self.assertNotIn("\r", text)
        self.assertTrue(text.endswith("\n"))
        lines = [line.split("\t") for line in text.splitlines()]
        self.assertEqual(tuple(lines[0]), vocab.OUT_HEAD)
        keys = []
        for row in lines[1:]:
            self.assertEqual(len(row), len(vocab.OUT_HEAD))
            self.assertIn(row[1], {"api", "syscall"})
            self.assertTrue(set(row[2].split(";")) <= {"petri-rule", "petri-derive", "capa"})
            keys.append((row[1], row[0].lower()))
            for cell in row[2:]:
                self.assertEqual(cell.split(";"), sorted(set(cell.split(";"))))
        self.assertEqual(keys, sorted(set(keys)))

    def test_committed_table(self):
        with open(vocab.DEFAULT_OUT, encoding="utf-8", newline="") as file:
            self.check_table(file.read())


if __name__ == "__main__":
    unittest.main()
