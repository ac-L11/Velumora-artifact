#!/usr/bin/env python3
"""끝난 회차의 이벤트 로그를 set × 유형 tar로 묶는다.

쓰는 법:
  python3 -B Script/round_logs_pack.py --round RR --out build/logs_rRR [--prefix r|p]
결과: <out>/<prefix>RR.<set>.<유형>[.pKofN].tar · notes.md.
계획 = _workspace/00_planner/BF01_logs-pack.md.
계획 = _workspace/00_planner/486_normal-pick.md.
"""
import sys

sys.dont_write_bytecode = True

import os

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse
import shutil
import subprocess
import tarfile
import tempfile
import round_runner

# [추측] 도구 규칙 — H1 (BF01): 크기·나눔·이름·tar 메타데이터.


def tar_size(sizes):
    """실제 압축 크기들로 기본 tar의 블록·레코드 패딩까지 센다."""
    block, record = tarfile.BLOCKSIZE, tarfile.RECORDSIZE
    size = sum(block + ((size + block - 1) // block) * block for size in sizes) + 2 * block
    return ((size + record - 1) // record) * record


def split_group(entries, max_bytes):
    """(sha, 경로, 크기) 목록을 엄격한 한도 아래가 될 때까지 반으로 나눈다."""
    if tar_size(entry[2] for entry in entries) < max_bytes:
        return [entries]
    if len(entries) <= 1:
        raise ValueError("one sample exceeds tar size limit")
    middle = len(entries) // 2
    return split_group(entries[:middle], max_bytes) + split_group(entries[middle:], max_bytes)


def log_path(sample_dir):
    """원문 이름이 없을 때만 압축 이름을 고른다 (open_box_log와 같은 차례)."""
    path = os.path.join(sample_dir, "events.jsonl")
    try:
        os.lstat(path)
    except FileNotFoundError:
        path += ".zst"
    return path


def packed_entry(sha, path, work):
    """원문은 안전하게 연 fd에서 싸고, 압축 파일은 그대로 쓴다."""
    fd = round_runner.open_box_file(path)
    if fd is None:
        raise ValueError(f"cannot open log: {path}")
    with os.fdopen(fd, "rb") as source:
        if path.endswith(".zst"):
            return (sha, path, os.fstat(source.fileno()).st_size), 0
        with tempfile.NamedTemporaryFile(dir=work, suffix=".zst", delete=False) as target:
            subprocess.run(round_runner.PACK_CMD, stdin=source, stdout=target, check=True)
            size = target.tell()
    return (sha, target.name, size), 1


def collect_set(args, set_name, work, groups, counts):
    """set 하나에서 완료·로그 여부를 세고 유형별 압축 입력을 모은다."""
    folder = os.path.join(args.runs_root, "round" + args.round, set_name)
    if not os.path.isdir(folder):
        return
    categories = round_runner.sample_categories(args.samples_root, set_name)
    for sha in sorted(os.listdir(folder)):
        sample = os.path.join(folder, sha)
        if not os.path.isdir(sample) or os.path.islink(sample):
            continue
        category = categories.get(sha, round_runner.UNCATEGORIZED)
        if args.category is not None and category != args.category:
            continue
        if not round_runner.meta_done(sample):
            counts["not_done"] += 1
            continue
        path = log_path(sample)
        if round_runner.box_file_size(path) is None:
            counts["no_log"] += 1
            continue
        entry, raw = packed_entry(sha, path, work)
        groups.setdefault((set_name, category), []).append(entry)
        counts["raw"] += raw


def write_tar(path, set_name, entries, max_bytes):
    """고정 메타데이터의 멤버를 쓰고 실제 크기를 확인한다."""
    with tarfile.open(path, "w") as archive:
        for sha, source, size in entries:
            fd = round_runner.open_box_file(source)
            if fd is None:
                raise ValueError(f"cannot open packed log: {source}")
            with os.fdopen(fd, "rb") as file:
                info = tarfile.TarInfo(f"{set_name}/{sha}/events.jsonl.zst")
                info.size, info.mtime, info.mode = size, 0, 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                archive.addfile(info, file)
    size = os.path.getsize(path)
    if size != tar_size(entry[2] for entry in entries) or size >= max_bytes:
        raise ValueError(f"tar size mismatch or limit exceeded: {path}")
    return size


def write_groups(args, partial, groups):
    """set·유형·sha 차례로 tar를 쓰고 notes 표 행을 돌려준다."""
    rows = []
    for set_name in round_runner.ALL_SETS:
        for name, category in sorted(groups):
            if name != set_name:
                continue
            if category in (".", "..") or any(c in category for c in ("/", "\\", "\0")):
                raise ValueError(f"unsafe category: {category!r}")
            parts = split_group(groups[(name, category)], args.max_bytes)
            for number, entries in enumerate(parts, 1):
                suffix = f".p{number}of{len(parts)}" if len(parts) > 1 else ""
                filename = f"{args.prefix}{args.round}.{name}.{category}{suffix}.tar"
                size = write_tar(os.path.join(partial, filename), name, entries, args.max_bytes)
                rows.append((name, category, len(entries), filename, size))
    return rows


def write_notes(args, partial, rows, counts):
    """수신자가 묶음의 출처·셈·풀기·변환 방법을 읽을 수 있게 쓴다."""
    head, _ = round_runner.repo_state()
    verdict = (f"lab/export/round{args.round}/classify.csv" if args.prefix == "r"
               else f"lab/pfuzzer/r{args.round}/grade.csv")
    lines = [f"# 회차 {args.prefix}{args.round} 이벤트 로그", "", f"레포 HEAD: {head}", "",
             "| set | 유형 | 샘플 | 파일 | 바이트 |", "|---|---|---:|---|---:|"]
    lines += [f"| {name} | {category} | {count} | {filename} | {size} |"
              for name, category, count, filename, size in rows]
    lines += ["", f"샘플 {sum(row[2] for row in rows)} · tar {len(rows)} · "
              f"바이트 {sum(row[4] for row in rows)} · 원문 압축 {counts['raw']} · "
              f"안 끝남 {counts['not_done']} · 로그 없음 {counts['no_log']}", "",
              "크기: T(g) = ceil10240(Σ(512 + ceil512(zᵢ)) + 1024), zᵢ는 실제 압축 바이트.",
              "", f"풀기: `tar -xf {args.prefix}RR.<set>.<유형>.tar`", "",
              "v1 변환: `python3 Script/event_export.py convert <set>/<sha256>/events.jsonl.zst OUT.jsonl`",
              "repeat는 되풀이 줄을 접은 기록이며 v1 변환은 펼쳐 읽음. `python3 -B Script/round_runner.py unfold <파일>`로 펼침.",
              "", "주의: `by default` 뒤 행동은 진짜 Windows 와 다를 수 있음.", "",
              f"diag.log · meta.json은 포함하지 않음. 판정은 {verdict}."]
    with open(os.path.join(partial, "notes.md"), "w", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(lines) + "\n")


def pack(args):
    """임시 폴더에 전부 완성한 뒤 결과 폴더로 이름을 바꾼다."""
    out = os.path.abspath(args.out)
    partial = out + ".partial"
    if os.path.lexists(out) or os.path.lexists(partial):
        raise ValueError(f"output already exists: {out} or {partial}")
    os.makedirs(partial)
    try:
        work = os.path.join(partial, ".work")
        os.mkdir(work)
        groups, counts = {}, {"raw": 0, "not_done": 0, "no_log": 0}
        for name in round_runner.ALL_SETS:
            if args.set is None or args.set == name:
                collect_set(args, name, work, groups, counts)
        rows = write_groups(args, partial, groups)
        write_notes(args, partial, rows, counts)
        shutil.rmtree(work)
        os.rename(partial, out)
    except BaseException:
        shutil.rmtree(partial)
        raise
    print(f"packed {args.prefix}{args.round}: samples {sum(row[2] for row in rows)} · tars {len(rows)} · "
          f"bytes {sum(row[4] for row in rows)} (raw packed {counts['raw']} · "
          f"not done {counts['not_done']} · no log {counts['no_log']}) → {args.out}")


def main(argv=None):
    """명령 인자를 읽고 실패는 종료 2로 알린다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=round_runner.round_arg, required=True)
    parser.add_argument("--runs-root", default="lab/runs")
    parser.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    parser.add_argument("--out", required=True)
    parser.add_argument("--max-bytes", type=round_runner.parse_size, default="2G")
    parser.add_argument("--set", choices=round_runner.ALL_SETS)
    parser.add_argument("--prefix", choices=("r", "p"), default="r")
    parser.add_argument("--category")
    args = parser.parse_args(argv)
    try:
        pack(args)
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        round_runner.warn(str(error))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
