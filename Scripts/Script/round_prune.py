#!/usr/bin/env python3
"""회차 로그·빌드 폴더 정리 도구 — 기본은 dry-run (지울 목록·크기 표만), --apply 일 때만 지운다.

쓰는 법:
  python3 -B Script/round_prune.py rounds --upto PP
  python3 -B Script/round_prune.py rounds --upto PP --apply
  python3 -B Script/round_prune.py builds [--keep NAME …] [--recent-min N]
  python3 -B Script/round_prune.py builds [--keep NAME …] [--recent-min N] --apply
  ([--repo DIR] 은 시험용 — 기본 = 이 스크립트 레포.)
결과 (rounds): 회차 ≤ PP 의 대표 아닌 샘플 폴더에서 events.jsonl·diag.log (와 그 .zst) 만 지움 (본·긴 실행).
결과 (builds): build/r<숫자>[글자]_<이름> 폴더 중 남김 (QA·기준·--keep·최근) 아닌 것을 통째 지움.
lab/runs/explore/ (탐색 로그, D201) 는 안 봄 — round_dirs 는 lab/runs/round* · longrun/round* 만.
종료: 0 끝 · 1 검사 걸림 (아무것도 안 지움) · 2 인자·경로.
계획 = _workspace/00_planner/228_round-prune.md (D91 — 회차 로그 두 회차만 전체 · 빌드는 최근 QA·기준 하나).
열린 갈래 (git worktree lane/<글자>-<키워드>) 글이 가리키는 빌드·샘플은 남김 — 계획 = _workspace/00_planner/361_prune-lanes.md.
"""

import sys

sys.dont_write_bytecode = True  # Script/__pycache__ 안 생김

import argparse  # noqa: E402
import itertools  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402

EXIT_OK, EXIT_CHECK, EXIT_ARGS = 0, 1, 2  # 계획 228 A 종료 코드
HEX_CHUNK = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]{12,64}(?![0-9A-Za-z])")  # 계획 228 B hex 덩이
ROUND_WORD = re.compile(r"(?<![0-9A-Za-z_])(?:r|round)(\d+)(?![0-9A-Za-z_])")  # 계획 228 B 회차 말
ROUND_DIR = re.compile(r"^round(\d+)$")
ROUND_DOC = re.compile(r"_round(\d+)\.md$")
TUNE_DOC = re.compile(r"_tune(\d+)\.md$")
SAMPLE_DIR = re.compile(r"^[0-9a-f]{64}$")
BUILD_DIR = re.compile(r"^r(\d+)([a-z]?)_(.+)$")  # 계획 228 C 후보 · 계획 362 A (번호 뒤 글자 하나)
BASE_SUFFIX = re.compile(r"^rv(\d*)$")  # 계획 228 C 기준
SETS = ("malware", "normal", "malware_x86")
LOG_FILES = ("events.jsonl", "diag.log", "events.jsonl.zst", "diag.log.zst")
RECENT_MIN_DEFAULT = 120  # 계획 228 C 남김 4 (Q1 나)
DEFAULT_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 갈래 브랜치 lane/<글자>-<키워드> — CLAUDE.md "회차 갈래" 이름 · D138 (계획 361 A).
LANE_BRANCH = re.compile(r"^refs/heads/lane/([A-Z]+)-([a-z0-9-]+)$")


class ArgError(Exception):
    """인자·경로 오류 (종료 2)."""


def warn(message):
    """표준 오류에 한 줄."""
    print(message, file=sys.stderr, flush=True)


def lstat_or_none(path):
    """링크 안 따라간 lstat, 없으면 None."""
    try:
        return os.lstat(path)
    except OSError:
        return None


def is_real_dir(st):
    """lstat 결과가 링크 아닌 폴더인가."""
    return st is not None and stat.S_ISDIR(st.st_mode)


def is_link(st):
    """lstat 결과가 링크인가."""
    return st is not None and stat.S_ISLNK(st.st_mode)


def is_regular(st):
    """lstat 결과가 정규 파일인가."""
    return st is not None and stat.S_ISREG(st.st_mode)


def human_size(n):
    """바이트 → 사람 글 (1024 기준 GiB / MiB)."""
    if n >= 1024 ** 3:
        return "%.2f GiB" % (n / 1024 ** 3)
    return "%.2f MiB" % (n / 1024 ** 2)


def size_text(n):
    """바이트 정수 + (사람 글)."""
    return f"{n} ({human_size(n)})"


def open_root(repo, *parts):
    """뿌리 검사 — 레포가 폴더이고 뿌리가 링크 아닌 폴더여야 함 (계획 228 A)."""
    if not os.path.isdir(repo):
        raise ArgError(f"--repo is not a directory: {repo}")
    root = os.path.join(repo, *parts)
    if not is_real_dir(lstat_or_none(root)):
        raise ArgError(f"root is missing, a symlink or not a directory: {root}")
    return root


def inside_root(path, root):
    """지울 마디의 부모 realpath 가 뿌리 realpath 와 같거나 그 아래인가 (계획 228 A)."""
    parent = os.path.realpath(os.path.dirname(path))
    real_root = os.path.realpath(root)
    return parent == real_root or parent.startswith(real_root + os.sep)


def tree_bytes_mtime(path, st):
    """폴더를 링크 안 따라 걸어 (폴더 아닌 마디 크기 합, 가장 늦은 mtime)."""
    total, latest = 0, st.st_mtime
    stack = [path]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for entry in entries:
            est = entry.stat(follow_symlinks=False)
            latest = max(latest, est.st_mtime)
            if stat.S_ISDIR(est.st_mode):
                stack.append(entry.path)
            else:
                total += est.st_size
    return total, latest


def sorted_names(path):
    """폴더 안 이름 차례 목록 (못 읽으면 빈 목록)."""
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def read_lines(path):
    """글 파일 줄 목록 (utf-8, 깨진 글자는 바꿈)."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().split("\n")


def run_git(cwd, *args):
    """git 읽기 결과 바이트 — 실패하면 지우기 전에 종료 (계획 361 A·B)."""
    try:
        # --no-optional-locks: 갈래 worktree 의 index 도 안 씀 (계획 361 하지 않는 것).
        result = subprocess.run(["git", "--no-optional-locks", "-C", cwd, *args],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            lines = os.fsdecode(result.stderr).strip().splitlines()
            raise OSError(lines[-1] if lines else f"git exited {result.returncode}")
        return result.stdout
    except OSError as error:
        raise ArgError(f"cannot read worktrees: {error}") from error


def worktree_records(repo):
    """porcelain 묶음의 경로·HEAD·브랜치를 읽음."""
    records = []
    for block in os.fsdecode(run_git(repo, "worktree", "list", "--porcelain")).strip().split("\n\n"):
        record = {}
        for line in block.splitlines():
            key, _, value = line.partition(" ")
            record[key] = value
        records.append(record)
    return records


def lane_docs(path, main_head):
    """갈라진 뒤 바뀐 글과 안 올린 글의 합집합을 상대경로 차례로 읽음."""
    base = os.fsdecode(run_git(path, "merge-base", "HEAD", main_head)).strip()
    changed = run_git(path, "diff", "--name-only", "-z", base, "--", "_workspace")
    untracked = run_git(path, "ls-files", "--others", "--exclude-standard", "-z", "--", "_workspace")
    names = {os.fsdecode(name) for name in (changed + untracked).split(b"\0") if name}
    return [(name, read_lines(os.path.join(path, name))) for name in sorted(names)
            if name.endswith(".md") and is_regular(lstat_or_none(os.path.join(path, name)))]


def collect_lanes(repo):
    """열린 갈래 글과 갈래 아닌 worktree 검사 글 (계획 361 A·B)."""
    lanes, failures = [], []
    if lstat_or_none(os.path.join(repo, ".git")) is None:
        return lanes, failures
    records = worktree_records(repo)
    # git help worktree "list": main working tree is listed first (git 2.34.1).
    main_head = records[0]["HEAD"]
    for record in records[1:]:
        path = record["worktree"]
        if os.path.realpath(path) == os.path.realpath(repo) or not is_real_dir(lstat_or_none(path)):
            continue
        match = LANE_BRANCH.fullmatch(record.get("branch", ""))
        if match:
            lanes.append({"letters": match.group(1), "path": path, "docs": lane_docs(path, main_head)})
        else:
            failures.append(f"CHECK: worktree {path} is not on a lane/<letters>-<keyword> branch")
    lanes.sort(key=lambda lane: (len(lane["letters"]), lane["letters"], lane["path"]))
    return lanes, failures


def lane_lines(lanes):
    """갈래 차례·글 차례·줄 차례로 (줄, 근거)를 냄."""
    for lane in lanes:
        for name, lines in lane["docs"]:
            for index, line in enumerate(lines, 1):
                yield line, f"갈래 {lane['letters']} {name}:{index}"


def print_lanes(lanes):
    """갈래가 있을 때만 표 앞 머리 줄."""
    if lanes:
        letters = " · ".join(lane["letters"] for lane in lanes)
        print(f"열린 갈래 {len(lanes)}: {letters}\n")


# ---- rounds (계획 228 B) ----

def round_dirs(runs):
    """회차 폴더 (번호, 쪽, 경로, lstat) 목록 + longrun 링크 건너뜀 수."""
    found, skipped = [], 0
    bases = [("본", runs)]
    longrun = os.path.join(runs, "longrun")
    longrun_st = lstat_or_none(longrun)
    if is_link(longrun_st):
        skipped += 1
    elif is_real_dir(longrun_st):
        bases.append(("긴", longrun))
    for kind, base in bases:
        for name in sorted_names(base):
            match = ROUND_DIR.match(name)
            path = os.path.join(base, name)
            st = lstat_or_none(path)
            if match and (is_real_dir(st) or is_link(st)):
                found.append((int(match.group(1)), kind, path, st))
    found.sort(key=lambda item: (item[0], item[1] != "본"))
    return found, skipped


def round_doc_files(repo, targets):
    """회차 글 (04 *_roundPP.md → 05 *_tunePP.md, 이름 차례) 의 (번호, 경로) — 계획 228 B 대표 1."""
    docs = []
    for folder, pattern in (("04_qa", ROUND_DOC), ("05_tuning_planner", TUNE_DOC)):
        base = os.path.join(repo, "_workspace", folder)
        for name in sorted_names(base):
            match = pattern.search(name)
            path = os.path.join(base, name)
            if not match or not is_regular(lstat_or_none(path)):
                continue
            number = int(match.group(1))
            if number in targets and match.group(1) == f"{number:02d}":
                docs.append((number, path))
    return docs


def text_files(repo):
    """회차 말 줄을 볼 글: _workspace/**/*.md (상대경로 차례) → Script/*.py (이름 차례)."""
    found = []
    for top, dirnames, filenames in os.walk(os.path.join(repo, "_workspace"), followlinks=False):
        for name in filenames:
            path = os.path.join(top, name)
            if name.endswith(".md") and is_regular(lstat_or_none(path)):
                found.append(path)
    found.sort(key=lambda path: os.path.relpath(path, repo))
    script = os.path.join(repo, "Script")
    for name in sorted_names(script):
        path = os.path.join(script, name)
        if name.endswith(".py") and is_regular(lstat_or_none(path)):
            found.append(path)
    return found


def add_chunks(table, line, where, counter):
    """줄의 hex 덩이를 덩이 표에 넣음 (처음 본 곳만)."""
    for chunk in HEX_CHUNK.findall(line):
        if chunk not in table:
            table[chunk] = (next(counter), where)


def collect_chunks(repo, targets, lanes=()):
    """대상 회차마다 {덩이: (차례, 근거)} — 글은 한 번만 읽음 (계획 228 B 대표 1·2)."""
    chunks = {number: {} for number in targets}
    counter, cache = itertools.count(), {}
    for number, path in round_doc_files(repo, targets):
        cache[path] = read_lines(path)
        relpath = os.path.relpath(path, repo)
        for index, line in enumerate(cache[path], 1):
            add_chunks(chunks[number], line, f"{relpath}:{index}", counter)
    for path in text_files(repo):
        lines = cache.pop(path) if path in cache else read_lines(path)
        relpath = os.path.relpath(path, repo)
        for index, line in enumerate(lines, 1):
            numbers = {int(word) for word in ROUND_WORD.findall(line)} & targets
            for number in sorted(numbers):
                add_chunks(chunks[number], line, f"{relpath}:{index}", counter)
    for line, where in lane_lines(lanes):
        for number in sorted(targets):
            add_chunks(chunks[number], line, where, counter)
    return chunks


def chunk_groups(table):
    """덩이 표 → {길이: 덩이 집합} (앞부분 짝 짓기용)."""
    groups = {}
    for chunk in table:
        groups.setdefault(len(chunk), set()).add(chunk)
    return groups


def match_rep(name, table, groups):
    """샘플 이름이 덩이로 시작하면 그 덩이들 중 처음 본 (차례, 근거), 아니면 None."""
    best = None
    for length, members in groups.items():
        chunk = name[:length]
        if chunk in members and (best is None or table[chunk] < best):
            best = table[chunk]
    return best


def scan_set(set_dir, set_name, table, groups, row):
    """malware/normal 한 폴더 — 샘플·대표·지울 파일·건너뜀을 row 에 셈."""
    for name in sorted_names(set_dir):
        sample = os.path.join(set_dir, name)
        st = lstat_or_none(sample)
        if not SAMPLE_DIR.match(name):
            continue
        if is_link(st):
            row["skipped"] += 1
            continue
        if not is_real_dir(st):
            continue
        row["samples"] += 1
        rep = match_rep(name, table, groups)
        if rep is not None:
            row["reps"].append((set_name, name, rep))
            continue
        for log_name in LOG_FILES:
            log_st = lstat_or_none(os.path.join(sample, log_name))
            if is_regular(log_st):
                row["files"].append((os.path.join(sample, log_name), log_st.st_size))
            elif log_st is not None:
                row["skipped"] += 1


def scan_round(repo, entry, table):
    """회차 폴더 하나 → 표 한 줄 사전 (링크면 샘플 0 · 건너뜀 1)."""
    number, kind, path, st = entry
    row = {"number": number, "kind": kind, "rel": os.path.relpath(path, repo),
           "samples": 0, "reps": [], "files": [], "skipped": 0}
    if is_link(st):
        row["skipped"] = 1
        return row
    groups = chunk_groups(table)
    for set_name in SETS:
        set_dir = os.path.join(path, set_name)
        set_st = lstat_or_none(set_dir)
        if is_link(set_st):
            row["skipped"] += 1
        elif is_real_dir(set_st):
            scan_set(set_dir, set_name, table, groups, row)
    return row


def print_round_table(rows):
    """표 ① 회차 폴더마다 한 줄."""
    print("| 회차 | 폴더 | 샘플 | 대표 남김 | 지울 파일 | 지울 크기 | 건너뜀 |")
    print("|---|---|---|---|---|---|---|")
    for row in rows:
        size = sum(item[1] for item in row["files"])
        print(f"| {row['number']:02d} | {row['rel']} | {row['samples']} | {len(row['reps'])} | "
              f"{len(row['files'])} | {size_text(size)} | {row['skipped']} |")
    print()


def print_rep_table(rows):
    """표 ② 대표 (회차, set, 이름) 마다 한 줄."""
    merged = {}
    for row in rows:
        for set_name, name, rep in row["reps"]:
            item = merged.setdefault((row["number"], set_name, name), {"kinds": [], "rep": rep})
            item["kinds"].append(row["kind"])
            item["rep"] = min(item["rep"], rep)
    print("| 회차 | sha 앞 12 | set | 본 · 긴 | 근거 (첫 파일:줄) |")
    print("|---|---|---|---|---|")
    for (number, set_name, name), item in sorted(merged.items()):
        kinds = " · ".join(kind for kind in ("본", "긴") if kind in item["kinds"])
        print(f"| {number:02d} | {name[:12]} | {set_name} | {kinds} | {item['rep'][1]} |")
    print()


def has_report(repo, number):
    """_workspace/04_qa/*_roundPP.md 가 하나 이상 있는가."""
    base = os.path.join(repo, "_workspace", "04_qa")
    suffix = f"_round{number:02d}.md"
    return any(name.endswith(suffix) and is_regular(lstat_or_none(os.path.join(base, name)))
               for name in sorted_names(base))


def check_rounds(repo, rows):
    """지울 파일이 있는 회차마다 보고서·대표 검사 (계획 228 B 검사) → 걸린 글 목록."""
    failures = []
    numbers = sorted({row["number"] for row in rows if row["files"]})
    for number in numbers:
        if not has_report(repo, number):
            failures.append(f"CHECK: round {number:02d} — no _workspace/04_qa/*_round{number:02d}.md report")
        if sum(len(row["reps"]) for row in rows if row["number"] == number) < 1:
            failures.append(f"CHECK: round {number:02d} — 0 representative samples")
    return failures


def delete_files(runs, files):
    """파일 지우기 (직전 lstat·울타리 다시) → (지운 수, 바이트, 건너뜀, 실패)."""
    count = size = skipped = failed = 0
    for path, _ in files:
        st = lstat_or_none(path)
        if not is_regular(st) or not inside_root(path, runs):
            skipped += 1
            continue
        try:
            os.unlink(path)
        except OSError as error:
            warn(f"WARN: cannot delete {path}: {error}")
            failed += 1
            continue
        count += 1
        size += st.st_size
    return count, size, skipped, failed


def round_targets(runs, upto):
    """회차 폴더 목록·가장 새 회차 검사 → (대상 목록, longrun 건너뜀)."""
    entries, skipped = round_dirs(runs)
    newest = max((entry[0] for entry in entries if entry[1] == "본" and is_real_dir(entry[3])),
                 default=None)
    if newest is None:
        raise ArgError(f"no round directory in {runs}")
    if upto < 1 or upto >= newest:
        raise ArgError(f"--upto must be 1 ~ {newest - 1} (newest round {newest:02d} is kept)")
    return [entry for entry in entries if entry[0] <= upto], skipped


def cmd_rounds(args):
    """rounds 하위 명령."""
    runs = open_root(args.repo, "lab", "runs")
    entries, skipped = round_targets(runs, args.upto)
    lanes, failures = collect_lanes(args.repo)
    chunks = collect_chunks(args.repo, {entry[0] for entry in entries}, lanes)
    rows = [scan_round(args.repo, entry, chunks[entry[0]]) for entry in entries]
    print_lanes(lanes)
    return finish_rounds(args, runs, rows, skipped, failures)


def finish_rounds(args, runs, rows, skipped, failures):
    """기존 표·검사·삭제 결과를 출력."""
    print_round_table(rows)
    print_rep_table(rows)
    files = [item for row in rows for item in row["files"]]
    size = sum(item[1] for item in files)
    reps = sum(len(row["reps"]) for row in rows)
    skipped += sum(row["skipped"] for row in rows)
    failures = failures + check_rounds(args.repo, rows)
    if failures:
        for line in failures:
            warn(line)
        print(f"rounds 검사 걸림: 안 지움 · 지울 뻔한 파일 {len(files)} · {size} 바이트 ({human_size(size)})")
        return EXIT_CHECK
    if not args.apply:
        print(f"rounds dry-run: 지울 파일 {len(files)} · {size} 바이트 ({human_size(size)}) · "
              f"대표 {reps} · 건너뜀 {skipped}")
        return EXIT_OK
    count, size, more, failed = delete_files(runs, files)
    tail = f" · 실패 {failed}" if failed else ""
    print(f"rounds 지움: 파일 {count} · {size} 바이트 ({human_size(size)}) · "
          f"대표 {reps} · 건너뜀 {skipped + more}{tail}")
    return EXIT_OK


# ---- builds (계획 228 C) ----

def build_candidates(build):
    """build 바로 안 → (후보 사전 목록, 규칙 밖 {폴더, 링크, 파일})."""
    candidates, outside = [], {"dirs": [], "links": [], "files": 0}
    for name in sorted_names(build):
        path = os.path.join(build, name)
        st = lstat_or_none(path)
        match = BUILD_DIR.match(name)
        if match and is_real_dir(st):
            candidates.append({"name": name, "number": int(match.group(1)),
                               "tail": match.group(2),
                               "suffix": match.group(3), "path": path, "st": st})
        elif is_link(st):
            outside["links"].append(name)
        elif is_real_dir(st):
            outside["dirs"].append(name)
        else:
            outside["files"] += 1
    return candidates, outside


def pick_qa(candidates):
    """이름 끝 _qa 중 (N, 이름) 가장 큰 것, 없으면 None (계획 228 C 남김 1)."""
    qa = [item for item in candidates if item["name"].endswith("_qa")]
    return max(qa, key=lambda item: (item["number"], item["name"]), default=None)


def has_base_exe(path):
    """pe_emulator 또는 new/pe_emulator 가 정규 파일인가 (new 는 링크 아닌 폴더)."""
    if is_regular(lstat_or_none(os.path.join(path, "pe_emulator"))):
        return True
    new = os.path.join(path, "new")
    return is_real_dir(lstat_or_none(new)) and is_regular(lstat_or_none(os.path.join(new, "pe_emulator")))


def pick_base(candidates):
    """r<N>[글자]_rv<k> 중 실행 파일 있는 (N, 글자, k) 가장 큰 것, 없으면 None (계획 228 C 남김 2 · 362 B)."""
    best, best_key = None, None
    for item in candidates:
        match = BASE_SUFFIX.match(item["suffix"])
        if not match or not has_base_exe(item["path"]):
            continue
        key = (item["number"], item["tail"], int(match.group(1) or "0"))
        if best_key is None or key > best_key:
            best, best_key = item, key
    return best


def keep_reasons(candidates, args, now, lanes=()):
    """후보마다 크기·남김 까닭 목록을 채움 (계획 228 C 남김 넷)."""
    names = {item["name"] for item in candidates}
    for name in args.keep:
        if name not in names:
            raise ArgError(f"--keep {name} is not a build/r<N>_<name> directory")
    qa, base = pick_qa(candidates), pick_base(candidates)
    reasons = lane_build_reasons(args.repo, names, lanes)
    for item in candidates:
        item["size"], latest = tree_bytes_mtime(item["path"], item["st"])
        item["reasons"] = []
        if item is qa:
            item["reasons"].append("QA")
        if item is base:
            item["reasons"].append("기준")
        if item["name"] in args.keep:
            item["reasons"].append("--keep")
        item["reasons"].extend(reasons.get(item["name"], ()))
        age = now - latest
        if args.recent_min > 0 and age < args.recent_min * 60:
            item["reasons"].append(f"최근 ({max(0, int(age // 60))} 분 전)")
    return qa, base


def lane_build_reasons(repo, names, lanes):
    """main build 절대 경로만 셈 — 갈래마다 후보의 첫 줄 하나 (계획 361 C)."""
    prefixes = {os.path.realpath(repo) + "/build/", os.path.abspath(repo) + "/build/"}
    pattern = re.compile("(?:" + "|".join(re.escape(prefix) for prefix in sorted(prefixes))
                         + r")([A-Za-z0-9_.-]+)")
    reasons = {}
    for lane in lanes:
        seen = set()
        for line, where in lane_lines([lane]):
            for match in pattern.finditer(line):
                name = match.group(1).rstrip(".")
                if name in names and name not in seen:
                    reasons.setdefault(name, []).append(where)
                    seen.add(name)
    return reasons


def print_build_table(candidates, outside):
    """빌드 표 + 규칙 밖 한 줄."""
    print("| 빌드 폴더 | 크기 | 할 일 | 까닭 |")
    print("|---|---|---|---|")
    for item in candidates:
        action = "남김" if item["reasons"] else "지움"
        reason = " · ".join(item["reasons"]) or "—"
        print(f"| {item['name']} | {size_text(item['size'])} | {action} | {reason} |")
    print()
    print(f"규칙 밖 (손 안 댐) — 폴더 {len(outside['dirs'])}: {' · '.join(outside['dirs']) or '—'} · "
          f"링크 {len(outside['links'])}: {' · '.join(outside['links']) or '—'} · 파일 {outside['files']} 개")
    print()


def delete_dirs(build, doomed):
    """폴더 통째 지우기 (직전 lstat·울타리 다시) → (지운 수, 바이트, 건너뜀, 실패)."""
    count = size = skipped = failed = 0
    for item in doomed:
        if not is_real_dir(lstat_or_none(item["path"])) or not inside_root(item["path"], build):
            warn(f"WARN: skipped {item['path']}: not a real directory inside {build}")
            skipped += 1
            continue
        try:
            shutil.rmtree(item["path"])
        except OSError as error:
            warn(f"WARN: cannot delete {item['path']}: {error}")
            failed += 1
            continue
        count += 1
        size += item["size"]
    return count, size, skipped, failed


def cmd_builds(args):
    """builds 하위 명령."""
    if args.recent_min < 0:
        raise ArgError("--recent-min must be 0 or more")
    if args.apply and not shutil.rmtree.avoids_symlink_attacks:
        raise ArgError("shutil.rmtree is not symlink-attack safe on this platform")
    build = open_root(args.repo, "build")
    candidates, outside = build_candidates(build)
    lanes, failures = collect_lanes(args.repo)
    qa, base = keep_reasons(candidates, args, time.time(), lanes)
    print_lanes(lanes)
    if base is None:
        print("WARN: no base build (r<N>_rv<k> with pe_emulator)")
    if qa is None:
        failures.append("CHECK: no r<N>_qa build")
    return finish_builds(args, build, candidates, outside, failures)


def finish_builds(args, build, candidates, outside, failures):
    """기존 빌드 표·검사·삭제 결과를 출력."""
    print_build_table(candidates, outside)
    doomed = [item for item in candidates if not item["reasons"]]
    size = sum(item["size"] for item in doomed)
    kept = len(candidates) - len(doomed)
    others = len(outside["dirs"]) + len(outside["links"]) + outside["files"]
    if failures:
        for line in failures:
            warn(line)
        print(f"builds 검사 걸림: 안 지움 · 지울 뻔한 폴더 {len(doomed)} · {size} 바이트 ({human_size(size)})")
        return EXIT_CHECK
    if not args.apply:
        print(f"builds dry-run: 지울 폴더 {len(doomed)} · {size} 바이트 ({human_size(size)}) · "
              f"남김 {kept} · 규칙 밖 {others}")
        return EXIT_OK
    count, size, skipped, failed = delete_dirs(build, doomed)
    tail = (f" · 건너뜀 {skipped}" if skipped else "") + (f" · 실패 {failed}" if failed else "")
    print(f"builds 지움: 폴더 {count} · {size} 바이트 ({human_size(size)}) · "
          f"남김 {kept} · 규칙 밖 {others}{tail}")
    return EXIT_OK


def main(argv=None):
    """명령줄 입구."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--apply", action="store_true", help="정말 지움 (없으면 dry-run)")
    common.add_argument("--repo", default=DEFAULT_REPO, help="레포 폴더 (시험용)")
    parser = argparse.ArgumentParser(description="PE_emulator 회차 로그·빌드 폴더 정리")
    subparsers = parser.add_subparsers(dest="command", required=True)
    rounds = subparsers.add_parser("rounds", parents=[common], help="회차 로그 정리")
    rounds.add_argument("--upto", type=int, required=True)
    rounds.set_defaults(func=cmd_rounds)
    builds = subparsers.add_parser("builds", parents=[common], help="바퀴 빌드 폴더 정리")
    builds.add_argument("--keep", action="append", default=[], metavar="NAME")
    builds.add_argument("--recent-min", type=int, default=RECENT_MIN_DEFAULT)
    builds.set_defaults(func=cmd_builds)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ArgError as error:
        warn(f"ERROR: {error}")
        return EXIT_ARGS


if __name__ == "__main__":
    sys.exit(main())
