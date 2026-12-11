#!/usr/bin/env python3
"""BF01 로그 포장 시험 — 임시 회차와 목록만 쓴다."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_logs_pack as rp
import round_runner as rr


class LogsPackTest(unittest.TestCase):
    """압축 바이트·크기·분할·실패의 원자성을 확인한다."""

    def setUp(self):
        """원문·압축·둘 다·미완료·링크가 섞인 회차를 만든다."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.raw = b'{"event":"test"}\n' * 100
        self.zst = subprocess.run(rr.PACK_CMD, input=self.raw, capture_output=True, check=True).stdout
        for number, kind in enumerate(("raw", "zst", "both", "unfinished", "link"), 1):
            sample = self.root / "runs" / "round18" / "malware" / f"{number:064x}"
            sample.mkdir(parents=True)
            if kind != "unfinished":
                (sample / "meta.json").write_text("{}")
            if kind in ("raw", "both", "unfinished"):
                (sample / "events.jsonl").write_bytes(self.raw)
            if kind in ("zst", "both", "link"):
                (sample / "events.jsonl.zst").write_bytes(self.zst if kind != "both" else b"wrong")
            if kind == "link":
                (sample / "events.jsonl").symlink_to("events.jsonl.zst")
        self.listing("malware", [(f"{n:064x}", "botnet;miner") for n in range(1, 6)])
        self.sizes = [len(self.zst)] * 3

    def listing(self, name, rows):
        """BOM이 있는 가짜 샘플 유형 목록."""
        folder = self.root / "samples" / rr.SET_DIRS[name]
        folder.mkdir(parents=True)
        text = "sha256,categories\n" + "".join(f"{sha},{category}\n" for sha, category in rows)
        (folder / rr.SET_LISTS[name]).write_text(text, encoding="utf-8-sig")

    def run_pack(self, name, *extra):
        """명령 입구를 부르고 stdout·stderr를 함께 모은다."""
        out = self.root / name
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            code = rp.main(["--round", "18", "--runs-root", str(self.root / "runs"),
                            "--samples-root", str(self.root / "samples"), "--out", str(out), *extra])
        return code, out, text.getvalue()

    def expected_size(self, sizes):
        """tar 헤더·끝 블록·레코드 패딩을 시험에서 별도로 센다."""
        block, record = tarfile.BLOCKSIZE, tarfile.RECORDSIZE
        total = sum(block + ((size + block - 1) // block) * block for size in sizes) + 2 * block
        return ((total + record - 1) // record) * record

    def check_archive(self, path):
        """세 멤버의 메타데이터·압축 내용과 원문 우선 선택을 확인한다."""
        with tarfile.open(path) as archive:
            self.assertEqual(archive.getnames(), [f"malware/{n:064x}/events.jsonl.zst" for n in range(1, 4)])
            for member in archive:
                self.assertEqual((member.mtime, member.mode, member.uid, member.gid,
                                  member.uname, member.gname), (0, 0o644, 0, 0, "", ""))
                data = archive.extractfile(member).read()
                self.assertEqual(data, self.zst)
                raw = subprocess.run(rr.UNPACK_CMD, input=data, capture_output=True, check=True).stdout
                self.assertEqual(raw, self.raw)

    def test_archive_and_reproducibility(self):
        """같은 입력의 tar와 notes는 바이트까지 같다."""
        code, out, _ = self.run_pack("one")
        self.assertEqual(code, 0)
        archive = out / "r18.malware.botnet.tar"
        self.check_archive(archive)
        self.assertEqual(archive.stat().st_size, self.expected_size(self.sizes))
        self.assertEqual(rp.tar_size(self.sizes), self.expected_size(self.sizes))
        code, other, _ = self.run_pack("two")
        self.assertEqual(code, 0)
        for path in out.iterdir():
            self.assertEqual(path.read_bytes(), (other / path.name).read_bytes())
        self.assertFalse((out / ".work").exists())

    def test_split(self):
        """엄격한 한도와 반씩 나눔을 실제 압축 파일 크기로 확인한다."""
        # 레코드 패딩 경계를 넘도록 가짜 압축 입력의 실제 바이트를 늘린다.
        data = subprocess.run(rr.PACK_CMD, input=os.urandom(tarfile.RECORDSIZE),
                              capture_output=True, check=True).stdout
        folder = self.root / "runs" / "round18" / "malware"
        for n in range(1, 4):
            sample = folder / f"{n:064x}"
            raw = sample / "events.jsonl"
            if raw.exists():
                raw.unlink()
            (sample / "events.jsonl.zst").write_bytes(data)
        limit = self.expected_size([len(data)] * 2)
        code, out, _ = self.run_pack("split", "--max-bytes", str(limit))
        self.assertEqual(code, 0)
        paths = sorted(out.glob("*.tar"))
        self.assertEqual([p.name for p in paths], [f"r18.malware.botnet.p{k}of3.tar" for k in range(1, 4)])
        members = []
        for path in paths:
            self.assertEqual(path.stat().st_size, self.expected_size([len(data)]))
            self.assertLess(path.stat().st_size, limit)
            with tarfile.open(path) as archive:
                members += archive.getnames()
        self.assertEqual(len(set(members)), 3)

    def test_counts_and_notes(self):
        """미완료와 링크 로그를 별도로 세고 안내를 쓴다."""
        code, out, text = self.run_pack("counts")
        self.assertEqual(code, 0)
        self.assertEqual(text, f"packed r18: samples 3 · tars 1 · bytes {self.expected_size(self.sizes)} "
                         f"(raw packed 2 · not done 1 · no log 1) → {out}\n")
        notes = (out / "notes.md").read_text()
        self.assertIn(f"| malware | botnet | 3 | r18.malware.botnet.tar | {self.expected_size(self.sizes)} |", notes)
        for value in ("레포 HEAD:", "tar -xf", "event_export.py convert", "by default",
                      "diag.log", "meta.json", "lab/export/round18/classify.csv",
                      "repeat", "v1 변환은 펼쳐 읽음", "python3 -B Script/round_runner.py unfold <파일>"):
            self.assertIn(value, notes)

    def test_failure_cleanup(self):
        """기존 출력은 보존하고 단일 샘플 한도 실패의 임시 폴더는 지운다."""
        existing = self.root / "existing"
        existing.mkdir()
        (existing / "keep").write_bytes(b"keep")
        self.assertEqual(self.run_pack("existing")[0], 2)
        self.assertEqual(list(existing.iterdir()), [existing / "keep"])
        self.assertEqual((existing / "keep").read_bytes(), b"keep")
        code, out, _ = self.run_pack("small", "--max-bytes", str(self.expected_size([len(self.zst)])))
        self.assertEqual(code, 2)
        self.assertFalse(out.exists())
        self.assertFalse(Path(str(out) + ".partial").exists())

    # @brief 목록 없는 pfuzzer 폴더를 마지막 set으로 묶는다.
    # @note 우리 시험 (486)
    def test_pfuzzer_folder_set(self):
        """기본 포장과 set 필터 모두 폴더 묶음을 지원한다."""
        sha = "f" * 64
        sample = self.root / "runs" / "round18" / "pfuzzer" / sha
        sample.mkdir(parents=True)
        (sample / "meta.json").write_text("{}")
        (sample / "events.jsonl.zst").write_bytes(self.zst)
        code, out, _ = self.run_pack("folder")
        self.assertEqual(code, 0)
        filename = "r18.pfuzzer.uncategorized.tar"
        with tarfile.open(out / filename) as archive:
            self.assertEqual(archive.getnames(), [f"pfuzzer/{sha}/events.jsonl.zst"])
        notes = (out / "notes.md").read_text()
        self.assertLess(notes.index("| malware |"), notes.index("| pfuzzer |"))
        code, out, _ = self.run_pack("folder-only", "--set", "pfuzzer")
        self.assertEqual(code, 0)
        self.assertEqual([path.name for path in out.glob("*.tar")], [filename])

    # @brief p 접두사의 파일명·설명·판정 경로를 확인한다.
    # @note 우리 시험 (486)
    def test_prefix_p(self):
        """기본 r 모드의 출력은 옛 시험이 함께 검증한다."""
        code, out, text = self.run_pack("prefix", "--prefix", "p")
        self.assertEqual(code, 0)
        self.assertTrue((out / "p18.malware.botnet.tar").is_file())
        notes = (out / "notes.md").read_text()
        self.assertTrue(notes.startswith("# 회차 p18 이벤트 로그\n"))
        self.assertIn("tar -xf pRR.", notes)
        self.assertIn("lab/pfuzzer/r18/grade.csv", notes)
        self.assertNotIn("lab/export/round18", notes)
        self.assertTrue(text.startswith("packed p18:"))

    def test_filters(self):
        """set·유형 필터는 함께 적용된다."""
        sha = "a" * 64
        sample = self.root / "runs" / "round18" / "normal" / sha
        sample.mkdir(parents=True)
        (sample / "meta.json").write_text("{}")
        (sample / "events.jsonl.zst").write_bytes(self.zst)
        for name, extra, expected in (("filtered", ("--set", "malware", "--category", "botnet"), 1),
                                      ("none", ("--set", "normal", "--category", "botnet"), 0),
                                      ("normal", ("--category", "uncategorized"), 1)):
            code, out, _ = self.run_pack(name, *extra)
            self.assertEqual(code, 0)
            self.assertEqual(len(list(out.glob("*.tar"))), expected)


if __name__ == "__main__":
    unittest.main()
