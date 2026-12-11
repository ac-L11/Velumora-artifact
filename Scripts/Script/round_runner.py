#!/usr/bin/env python3
"""실험 회차 실행기 — 샘플을 bwrap 상자 + 한도 (메모리·로그·시간) 로 pe_emulator 에 돌린다.

쓰는 법:
  python3 -B Script/round_runner.py unfold <파일>
  python3 Script/round_runner.py targets --list lab/first_targets/normal_fixed1000.csv
  python3 Script/round_runner.py targets --set pfuzzer [--first-per-set 50]
  python3 Script/round_runner.py targets --round RR [--first-per-set 50] > list.txt
  python3 Script/round_runner.py targets --round PP --match 'GLOB' [--match …] > list.txt   (긴 실행 목록)
  python3 Script/round_runner.py run --round RR --emulator build/rNN/pe_emulator --targets list.txt
  python3 Script/round_runner.py explore --round RR --emulator … --targets jobs.txt [--per-sample K] (줄 set,exe,policy)
결과: <out-root>/roundRR/<set>/<sha256>/ (diag.log.zst·events.jsonl.zst·stdout.txt·stderr.txt·time.txt·meta.json)
explore: <out-root 기본 lab/runs/explore>/roundRR/<set>/<sha256>/<정책 id>/ (+ meta policy · runner.json mode)
못 싸면 원문 그대로 남긴다.
+ <out-root>/roundRR/runner.json. 계획 = _workspace/00_planner/210_round-runner.md (갈래 A ~ R)
· _workspace/00_planner/Q03_tool-fixes.md (시간 초과 max_rss · 회차 끝 slice 멈춤)
· _workspace/00_planner/368a_log-zstd.md (끝난 로그 zstd 싸기).
· _workspace/00_planner/368b_log-zstd.md (싼 로그 읽기 open_box_log).
· _workspace/00_planner/369a_kill-wait.md (시간 끝은 상자 나무가 끝난 뒤 크기 재기 · 싸기).
· _workspace/00_planner/369b_x86-set.md (<set> 셋 — normal · malware · malware_x86 = MalwareSamples2 의 x86).
· _workspace/00_planner/BF01_logs-pack.md (실행 차례 set → 유형 → sha256).
· _workspace/00_planner/BM04_explore-runner.md (탐색 explore — (샘플, 정책) 작업 · --per-sample K)
targets --match 는 carry 를 실제로 잰 회차 값으로 풀어 맞춘다.
계획 = _workspace/00_planner/422_pfuzzer-set.md (폴더 묶음 pfuzzer).
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
계획 = _workspace/00_planner/486_normal-pick.md.
계획 = _workspace/00_planner/502_log-fold.md (repeat 펼치기).
"""

import argparse
import collections
import csv
import dataclasses
import datetime
import fnmatch
import hashlib
import io
import json
import math
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import time

# 기본 --api= : 12 개 중 sys_sys 만 끔 (계획 N, D70). 이름·차례 = Src/nt/ApiTrace.cpp:18-21
DEFAULT_API = ("exe_exe,exe_dll,exe_sys,dll_exe,dll_dll,dll_sys,"
               "sys_exe,sys_dll,anon_exe,anon_dll,anon_sys")
# [추측] 도구 규칙 — D170 r19 x86 묶음은 set 따로 (369b)
SET_ORDER = ("normal", "malware", "malware_x86")
# [추측] 도구 규칙 — D147 줄인 회차 (328)
CARRY = "carry"
SET_DIRS = {"normal": "NormalSamples", "malware": "MalwareSamples", "malware_x86": "MalwareSamples2"}
# [추측] 도구 규칙 — H1 (BF01)
SET_LISTS = {"normal": "all_normal_samples.csv", "malware": "all_malware_sameples.csv",
             "malware_x86": "malware_samples2.csv"}
# [추측] 도구 규칙 — D267 · 422: 목록 없이 바로 아래 sha256.exe만 고른다.
FOLDER_SETS = {"pfuzzer": "pfuzzer"}
UNCATEGORIZED = "uncategorized"
# [추측] 도구 규칙 — 431: 회차 폴더 set 차례 = 목록 묶음 → 폴더 묶음
ALL_SETS = SET_ORDER + tuple(FOLDER_SETS)
TIME_BIN = "/usr/bin/time"
TIME_FORMAT = "maxrss_kb=%M wall=%e exit=%x"
POLL_SECONDS = 0.05
HASH_CHUNK = 1 << 20
# 상자가 쓴 파일을 읽을 때 상한 (211 계획 M)
META_LIMIT = 64 * 1024
STDERR_LIMIT = 4 * 1024
TIME_LIMIT_BYTES = 4 * 1024
# Src/nt/Io.h SYSTEM_ROOT_SUBDIRECTORY_NAMES 아홉 가운데 SysWOW64 뺀 여덟 (같은 차례) —
# SysWOW64 는 WOW64_SYSTEM_DIRECTORY_NAME (358 · AZ11). 병목 폴더만 (258, I01, 378, 435).
SYSTEM_ROOT_SUBDIRECTORY_NAMES = ("Globalization/Sorting", "SystemResources", "Microsoft.NET/Framework64/v4.0.30319", "Microsoft.NET/Framework/v4.0.30319", "Globalization/ICU", "apppatch", "Fonts", "Registration")
# Src/nt/Io.h SYSTEM_ROOT_SUBTREE_NAMES 가운데 붙일 것만 (Y01 · AN01 · 378 · 468c): 아래 폴더 통째 — 붙이기도 그 폴더 하나 (읽기 전용).
# Framework64\v4.0.30319 는 SYSTEM_ROOT_SUBDIRECTORY_NAMES 한 폴더로, System32\wbem · System32\WindowsPowerShell\v1.0 은 System32 붙이기로 이미 하위 폴더까지 보임 — 여기 더하면 같은 폴더를 두 번 붙임.
# WinSxS: 덤프 852 폴더를 뿌리 하나로 (하위 따로 안 붙임) — 게스트 ntdll 이 \WinSxS\<조립 폴더>\ 를 연다 (468c, D370 ②).
SYSTEM_ROOT_SUBTREE_NAMES = ("Microsoft.NET/assembly", "WinSxS")
# Src/nt/SystemDll.cpp _GetWowNtdllHostPath 가 읽는 자리 — System32 부모/SysWOW64/ntdll.dll (AR02a, 358)
WOW64_SYSTEM_DIRECTORY_NAME = "SysWOW64"

EXIT_OK = 0
EXIT_START = 2
EXIT_DISK = 3
EXIT_INTERRUPT = 130
# 회차 끝 slice 가 빌 때까지 기다림 = 최대 50 × 0.1 초 (계획 Q03 2 (Q1 가)) — 횟수로 셈
SLICE_WAIT_TRIES = 50
SLICE_WAIT_SECONDS = 0.1
# 시간 끝으로 죽인 뒤 상자 안 자손이 끝나길 기다리는 상한 (초) — [추측] 도구 규칙 (계획 369a · 00 실험 최대 0.8 ms)
BOX_EXIT_WAIT_SECONDS = 5
# 끝난 로그 싸기 — stdin → stdout, 호스트 zstd 1.4.8 (D167 · 계획 368a)
PACK_CMD = ("zstd", "-q", "-3", "-c")
PACK_FILES = ("events.jsonl", "diag.log")
# BR05 X8: 정책 작업에서만 싸는 블록 곁 파일.
EXPLORE_BLOCKS_FILE = "blocks.txt"
# 싼 로그 풀기 — stdin → stdout (계획 368b)
UNPACK_CMD = ("zstd", "-q", "-d", "-c")
POLICY_BOX_PATH = "/policy/policy.json"
MODE_EXPLORE = "explore"


# ---------------------------------------------------------------- 순수 함수 (단위 시험이 부름)

def parse_size(text):
    """`4G`·`32M`·`100000` 같은 크기 글을 바이트 수로 바꾼다 (K/M/G = 1024 배수)."""
    match = re.fullmatch(r"(\d+)([KMG]?)", str(text).strip())
    if match is None:
        raise ValueError(f"bad size: {text!r}")
    power = {"": 0, "K": 1, "M": 2, "G": 3}[match.group(2)]
    return int(match.group(1)) * (1024 ** power)


def read_cmake_cache(cache_path):
    """빌드 캐시 (`KEY:TYPE=VALUE`) 의 EMU_SYSTEM32_DIR, EMU_NLS_DIR 는 실행기·시험만 읽고, 에뮬레이터는 실행 때 찾는다."""
    values = {}
    with open(cache_path, encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.rstrip("\n")
            if not line or line.startswith("//") or line.startswith("#"):
                continue
            match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(?::[^=]*)?=(.*)", line)
            if match is not None:
                values[match.group(1)] = match.group(2)
    for key in ("EMU_SYSTEM32_DIR", "EMU_NLS_DIR"):
        if key not in values:
            raise ValueError(f"{cache_path}: no {key}")
    return values["EMU_SYSTEM32_DIR"], values["EMU_NLS_DIR"]


def resolve_round(row, round_id):
    """회차 값과 실제 측정 회차를 돌려준다. carry 는 한 번만 풀고 출처를 검사한다."""
    # [추측] 도구 규칙 — D147 줄인 회차 (328)
    value = row.get(f"r{round_id}_bottleneck") or ""
    if value != CARRY:
        return value, round_id
    note = row.get(f"r{round_id}_note") or ""
    if re.fullmatch(r"r\d{2}", note) is None:
        raise ValueError(f"r{round_id}: bad carry note: {note!r}")
    source = row.get(f"{note}_bottleneck")
    if source in (None, "", CARRY, "skip"):
        raise ValueError(f"r{round_id}: bad carry source: {note}")
    return source, note[1:]


def _is_target(value, patterns):
    """고를 줄인가 — 글롭이 없으면 빈칸 줄, 있으면 빈칸이 아니고 글롭 하나에라도 통째로 맞는 줄 (계획 Q02 D)."""
    if not patterns:
        return not value.strip()
    return bool(value.strip()) and any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def sample_categories(samples_root, set_name):
    """set 목록의 첫 유형을 읽는다. 목록·열·유형이 없으면 기본 유형에 맡긴다."""
    # 폴더 묶음 (pfuzzer) 은 목록이 없음 — 486
    if set_name not in SET_LISTS:
        return {}
    # [추측] 도구 규칙 — H1 (BF01)
    path = os.path.join(samples_root, SET_DIRS[set_name], SET_LISTS[set_name])
    if not os.path.isfile(path):
        return {}
    with open(path, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if "categories" not in (reader.fieldnames or ()):
            return {}
        categories = {}
        for row in reader:
            category = (row.get("categories") or "").split(";")[0].strip()
            if category:
                categories[row["sha256"]] = category
        return categories


def samples_dir(samples_root, set_name):
    """목록 묶음과 폴더 묶음의 원본 샘플 폴더를 낸다."""
    if set_name in FOLDER_SETS:
        return os.path.join(samples_root, FOLDER_SETS[set_name])
    return os.path.join(samples_root, SET_DIRS[set_name], "samples")


def select_targets(csv_path, round_id, samples_root, first_per_set=None, patterns=None):
    """결과 CSV 에서 rRR_bottleneck 이 빈칸인 줄 → [(set, path)] (normal 먼저, (유형, sha256), 계획 L·BF01)."""
    # patterns (글롭 목록) 를 주면 빈칸 줄 대신 값이 글롭에 맞는 줄 — 긴 실행 목록 (계획 Q02 D).
    column = f"r{round_id}_bottleneck"
    by_set = {name: [] for name in SET_ORDER}
    with open(csv_path, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        if column not in (reader.fieldnames or []):
            raise ValueError(f"{csv_path}: no column {column}")
        for row in reader:
            value = resolve_round(row, round_id)[0] if patterns else row.get(column) or ""
            if row.get("set") in by_set and _is_target(value, patterns):
                by_set[row["set"]].append(row["sha256"])
    targets = []
    for name in SET_ORDER:
        hashes = sorted(by_set[name])
        if first_per_set is not None:
            hashes = hashes[:first_per_set]
        # [추측] 도구 규칙 — H1 (BF01): sha 앞 N을 고른 뒤 유형순.
        categories = sample_categories(samples_root, name)
        hashes.sort(key=lambda sha: (categories.get(sha, UNCATEGORIZED), sha))
        for sha in hashes:
            targets.append((name, os.path.join(samples_dir(samples_root, name), sha + ".exe")))
    return targets


def folder_targets(samples_root, set_name, first=None):
    """폴더 바로 아래 일반 sha256.exe 파일을 이름 차례로 고른다."""
    with os.scandir(samples_dir(samples_root, set_name)) as entries:
        names = sorted(entry.name for entry in entries if entry.is_file(follow_symlinks=False)
                       and re.fullmatch(r"[0-9a-f]{64}\.exe", entry.name))
    return [(set_name, os.path.join(samples_dir(samples_root, set_name), name)) for name in names[:first]]


def list_sample_path(path):
    """목록 경로가 set 폴더 아래의 상대 경로인지 검사한다."""
    # [추측] 도구 규칙 — D390 · D391 (486): 목록 경로는 set 폴더 아래 상대만
    if (not path or os.path.isabs(path) or any(c in path for c in ("\\", "\0", "\r", "\n"))
            or ".." in path.split("/")):
        raise ValueError(f"bad sample path: {path!r}")
    return path


def list_targets(samples_root, list_path):
    """고른 CSV의 차례대로 경로를 만들며 샘플은 열지 않는다."""
    targets = []
    with open(list_path, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for name in ("set", "path"):
            if name not in (reader.fieldnames or ()):
                raise ValueError(f"{list_path}: no column {name}")
        for number, row in enumerate(reader, 2):
            name = row["set"]
            if name not in SET_DIRS:
                raise ValueError(f"{list_path}:{number}: bad set {name!r}")
            path = list_sample_path(row["path"])
            targets.append((name, os.path.join(samples_root, SET_DIRS[name], path)))
    return targets


def read_targets(path):
    """대상 목록 파일 (`set,path` 줄) 을 읽는다. 빈 줄·`#` 줄은 무시한다."""
    targets = []
    with open(path, encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            set_name, _, exe = line.partition(",")
            if (set_name not in SET_DIRS and set_name not in FOLDER_SETS) or not exe:
                raise ValueError(f"{path}:{number}: bad line {line!r}")
            targets.append((set_name, os.path.abspath(exe)))
    return targets


def read_explore_targets(path):
    """세 칸 작업 목록을 읽고 exe·정책 경로를 절대 경로로 바꾼다."""
    targets = []
    with open(path, encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split(",")
            if (len(fields) != 3 or not all(fields)
                    or (fields[0] not in SET_DIRS and fields[0] not in FOLDER_SETS)):
                raise ValueError(f"{path}:{number}: bad line {line!r}")
            targets.append((fields[0], os.path.abspath(fields[1]), os.path.abspath(fields[2])))
    return targets


def read_policy_id(path):
    """정책 객체의 id만 검사한다. 규칙 검사는 에뮬레이터가 맡는다."""
    try:
        if not os.path.isfile(path):
            raise ValueError("not a file")
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        policy_id = data.get("id") if isinstance(data, dict) else None
        # Src/nt/ExplorePolicy.h:12 — id 최대 64자, 폴더 이름 .·..는 제외.
        if (not isinstance(policy_id, str) or
                re.fullmatch(r"[0-9A-Za-z._-]{1,64}", policy_id) is None or policy_id in (".", "..")):
            raise ValueError("bad id")
        return policy_id
    except (OSError, ValueError) as error:
        raise ValueError(f"bad policy: {path}: {error}") from error


def check_explore_targets(path):
    """경로별 해시·정책을 한 번 읽고 (sha, id) 중복을 거부한다."""
    hashes, policies, seen, targets = {}, {}, set(), []
    for set_name, exe, policy_path in read_explore_targets(path):
        if exe not in hashes:
            if not os.path.isfile(exe):
                raise ValueError(f"no target file: {exe}")
            hashes[exe] = file_sha256(exe)
            stem = os.path.splitext(os.path.basename(exe))[0]
            if re.fullmatch(r"[0-9a-fA-F]{64}", stem) and stem.lower() != hashes[exe]:
                warn(f"WARN: file name differs from sha256: {exe} ({hashes[exe]})")
        if policy_path not in policies:
            policies[policy_path] = {"id": read_policy_id(policy_path), "path": policy_path,
                                     "sha256": file_sha256(policy_path)}
        sha, policy = hashes[exe], policies[policy_path]
        key = (sha, policy["id"])
        if key in seen:
            raise ValueError(f"same sha256 and policy id twice: {sha} {policy['id']}")
        seen.add(key)
        targets.append((set_name, exe, sha, policy))
    return targets


def parse_ldd(text):
    """`ldd` 출력에서 공유 lib 절대 경로만 뽑는다 (`linux-vdso` 처럼 경로 없는 줄은 버림)."""
    paths = []
    for line in text.splitlines():
        match = re.search(r"(?:=>\s*)?(/\S+)\s+\(", line)
        if match is not None and match.group(1) not in paths:
            paths.append(match.group(1))
    return paths


def _box_lib_dest(path):
    """lib 경로의 앞 `/lib/`·`/lib64/` 를 상자 안 `/usr/lib/`·`/usr/lib64/` 로 바꾼다 (상자 /lib 는 심볼릭 링크)."""
    for prefix in ("/lib/", "/lib64/"):
        if path.startswith(prefix):
            return "/usr" + path
    return path


def _forbidden_sources():
    """상자에 통째로 붙이면 안 되는 폴더 (계획 F — 홈·인증·wine 이 보이면 안 됨)."""
    home = os.path.normpath(os.path.expanduser("~"))
    return {"/", home, "/usr", "/usr/bin", "/opt", "/etc", "/dev", "/tmp"}


# [추측] 도구 규칙 — D365 (CK03): image_path 규칙이 있으면 상자 안 exe 이름 = 그 꼬리 (엔진 꼬리 검사 Src/main.cpp _LoadPolicyFile 와 짝).
def policy_image_name(policy):
    """정책의 첫 image_path 꼬리를 상자 안 파일 이름으로 읽는다."""
    try:
        with open(policy, encoding="utf-8") as file:
            data = json.load(file)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        return None
    for rule in data["rules"]:
        if not isinstance(rule, dict) or rule.get("op") != "image_path":
            continue
        world = rule.get("world")
        if not isinstance(world, str):
            return None
        name = world.rsplit("\\", 1)[-1]
        return name if name not in ("", ".", "..") and "/" not in name and "\0" not in name else None
    return None


def _sample_bind(exe, keep_exe_dir, box_name=None):
    """샘플 읽기 전용 bind와 상자 안 exe 경로를 정한다 (계획 G · image_path 꼬리)."""
    exe = os.path.abspath(exe)
    if box_name is not None:
        if keep_exe_dir:
            raise ValueError("image_path needs the sample alone")
        box_exe = "/sample/" + box_name
        return (exe, box_exe), box_exe
    if keep_exe_dir:
        exe_dir = os.path.dirname(exe)
        return (exe_dir, exe_dir), exe
    # 기본: 파일 혼자. SSD samples/ 폴더를 통째로 붙이면 게스트가 exe 폴더를 훑을 때
    # (부를 때마다 새로 훑음, Src/nt/TeamSyscall.cpp:295-302) 남의 샘플 수천 개를 본다.
    # 게스트가 보는 exe 폴더는 늘 바탕 화면이라 (Src/nt/Process.cpp:1834-1838) 호스트 자리는 상관없다.
    box_exe = "/sample/" + os.path.basename(exe)
    return (exe, box_exe), box_exe


def _ro_binds(emulator, libs, mounts_ro, sample_pair, policy=None):
    """읽기 전용 bind (src, dest) 목록 — 같은 dest 는 한 번, 부모 → 자식 차례."""
    pairs = [(os.path.realpath(lib), _box_lib_dest(lib)) for lib in libs]
    pairs.append((TIME_BIN, TIME_BIN))
    pairs.append((os.path.abspath(emulator), os.path.abspath(emulator)))
    pairs.extend((os.path.abspath(m), os.path.abspath(m)) for m in mounts_ro)
    pairs.append(sample_pair)
    # [추측] 도구 규칙 — D198 · D201 (BM04)
    if policy is not None:
        pairs.append((os.path.abspath(policy), POLICY_BOX_PATH))
    unique = {}
    for src, dest in pairs:
        unique.setdefault(dest, src)
    forbidden = _forbidden_sources()
    for src in unique.values():
        if os.path.normpath(src) in forbidden:
            raise ValueError(f"refuse to bind {src} into the box")
    ordered = sorted(unique.items(), key=lambda item: (item[0].count("/"), item[0]))
    return [(src, dest) for dest, src in ordered]


# [추측] 도구 규칙 — D230 · BU04: 소켓은 읽기 전용 폴더로 공유한다.
BRANCH_BOX_DIR = "/deep"
BRANCH_SOCKET = "/deep/s"


def build_bwrap_args(emulator, libs, mounts_ro, exe, sample_dir, keep_exe_dir, policy=None, branch=None):
    """bwrap 상자 인자와 상자 안 exe 경로를 만든다 (계획 F·G · image_path 이름)."""
    box_name = policy_image_name(policy) if policy is not None else None
    sample_pair, box_exe = _sample_bind(exe, keep_exe_dir, box_name)
    args = ["--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL"]
    args += ["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64"]
    pairs = _ro_binds(emulator, libs, mounts_ro, sample_pair, policy)
    if branch is not None:
        pairs += [(os.path.abspath(branch["policies"]), os.path.abspath(branch["policies"])),
                  (os.path.abspath(branch["socket_dir"]), BRANCH_BOX_DIR)]
    for src, dest in pairs:
        args += ["--ro-bind", src, dest]
    sample_dir = os.path.abspath(sample_dir)
    if branch is not None:
        write = os.path.abspath(branch["write"])
        if os.path.commonpath((write, sample_dir)) != write:
            raise ValueError("sample_dir outside branch write directory")
        sample_dir = write
    args += ["--bind", sample_dir, sample_dir]
    # /proc 없으면 에뮬레이터가 recursive_init_error 로 abort (계획 흉내 2)
    args += ["--proc", "/proc"]
    args += ["--remount-ro", "/"]
    return args, box_exe


def slice_name(round_id):
    """회차 메모리 총량 slice 이름."""
    return f"pe_round{round_id}.slice"


def build_command(emulator, box_args, box_exe, sample_dir, api, round_id,
                  mem_bytes, log_max_bytes, timeout, policy_box=None, explore_out=None,
                  deep_branch=None, tasks_max=16):
    """prlimit → systemd-run scope → bwrap → /usr/bin/time → pe_emulator 한 줄을 만든다."""
    sample_dir = os.path.abspath(sample_dir)
    cmd = ["prlimit", f"--fsize={log_max_bytes}", "--core=0", f"--cpu={math.ceil(timeout) + 10}", "--"]
    cmd += ["systemd-run", "--user", "--scope", "-q", f"--slice={slice_name(round_id)}",
            "-p", f"MemoryMax={mem_bytes}", "-p", "MemorySwapMax=0", "-p", f"TasksMax={tasks_max}", "--"]
    cmd += ["bwrap"] + list(box_args) + ["--"]
    cmd += [TIME_BIN, "-o", os.path.join(sample_dir, "time.txt"), "-f", TIME_FORMAT]
    # pe_emulator [--api=…] [--policy=<file>] [--explore-out…] <exe> <diag-log> <event-log> (Src/main.cpp:456)
    cmd += [os.path.abspath(emulator), f"--api={api}"]
    if policy_box is not None:
        cmd += [f"--policy={policy_box}"]
    if explore_out is not None:
        cmd += [f"--explore-out={explore_out}"]
    if deep_branch is not None:
        cmd += [f"--deep-branch={deep_branch}"]
    cmd += [box_exe, os.path.join(sample_dir, "diag.log"), os.path.join(sample_dir, "events.jsonl")]
    return cmd


def interpret_status(returncode, timed_out):
    """bwrap 종료 코드를 (exit_code, signal) 로 푼다. timed_out 은 풀이에 안 씀 (meta 에 따로, 계획 I)."""
    del timed_out
    if returncode < 0:
        return None, -returncode          # 실행기가 죽임 (Popen 음수)
    if returncode > 128:
        return None, returncode - 128     # 상자 안 신호 — bwrap 이 128+신호로 돌려줌
    return returncode, None               # 에뮬레이터 종료 0·1 (Src/main.cpp:280·:285·:297)


def parse_max_rss(text):
    """time.txt 글에서 최대 메모리 (kB) 를 뽑는다. 없으면 None."""
    match = re.search(r"maxrss_kb=(\d+)", text)
    return int(match.group(1)) if match else None


# ---------------------------------------------------------------- 프로세스 나무 최대 메모리 (계획 Q03 1)
# VmHWM = "Peak resident set size" kB (proc(5)) — time %M (ru_maxrss kB, getrusage(2)) 과 같은 양.

def proc_hwm_kb(proc_root, pid):
    """`<proc_root>/<pid>/status` 의 첫 `VmHWM:` 줄 → kB 정수. 없거나 꼴이 다르거나 못 읽으면 None."""
    try:
        with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8", errors="replace") as file:
            for line in file:
                if line.startswith("VmHWM:"):
                    match = re.fullmatch(r"VmHWM:\s+(\d+)\s+kB\s*", line)
                    return int(match.group(1)) if match else None
    except (OSError, ValueError):
        return None
    return None


def proc_children(proc_root, pid):
    """`<proc_root>/<pid>/task/*/children` 를 모두 읽은 자식 pid 목록. 못 읽는 파일은 건너뜀."""
    task_dir = os.path.join(proc_root, str(pid), "task")
    try:
        tids = os.listdir(task_dir)
    except (OSError, ValueError):
        return []
    children = []
    for tid in tids:
        try:
            with open(os.path.join(task_dir, tid, "children"), encoding="utf-8", errors="replace") as file:
                children += [int(part) for part in file.read().split()]
        except (OSError, ValueError):
            continue
    return children


def tree_walk(pid, proc_root="/proc"):
    """나무의 VmHWM 최댓값과 뿌리를 뺀 자손 pid 목록을 걷은 차례로 돌려준다."""
    seen = set()
    stack = [pid]
    peak = None
    descendants = []
    while stack:
        current = stack.pop()
        if current in seen:
            continue  # pid 재사용으로 고리가 생겨도 안 멈춤
        seen.add(current)
        if current != pid:
            descendants.append(current)
        value = proc_hwm_kb(proc_root, current)
        if value is not None and (peak is None or value > peak):
            peak = value
        stack += proc_children(proc_root, current)
    return peak, descendants


def tree_peak_rss_kb(pid, proc_root="/proc"):
    """pid 와 모든 자손의 VmHWM 중 가장 큰 값 (kB). 하나도 못 읽으면 None. 예외를 안 낸다."""
    return tree_walk(pid, proc_root)[0]


# ---------------------------------------------------------------- 작은 도우미

def utc_now():
    """지금 UTC 시각 (ISO 8601, `Z`)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_sha256(path):
    """파일 바이트의 sha256 (16 진수 소문자)."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json_atomic(path, data):
    """임시 파일에 쓰고 이름 바꾸기로 한 번에 놓는다."""
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)
        file.write("\n")
    os.replace(temp, path)


# ---------------------------------------------------------------- 상자 파일 안전 도우미 (211 계획 M·N)
# 샘플 폴더는 상자 안에서 쓰기 가능 (build_bwrap_args `--bind`) — 링크·FIFO 를 따라가지 않는다.

def open_box_file(path):
    """링크를 안 따라가고 일반 파일만 읽기로 연다. → fd 또는 None (링크·FIFO·폴더·없음)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def box_file_size(path):
    """`lstat` 이 일반 파일일 때만 크기. 링크·FIFO·폴더·없음 → None."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


class LogUnpackError(Exception):
    """싼 로그를 끝까지 풀지 못한 경로와 까닭."""


class PackedLog:
    """일반 파일 fd에서 zstd 로그를 줄 단위로 푼다."""

    def __init__(self, fd, path):
        """열린 압축 파일을 맡고 풀개는 아직 띄우지 않는다."""
        self.fd, self.path, self.proc = fd, path, None

    def __iter__(self):
        """바이트 줄을 내놓고 끝까지 읽은 풀개의 종료를 확인한다."""
        if self.proc is None:
            try:
                self.proc = subprocess.Popen(UNPACK_CMD, stdin=self.fd, stdout=subprocess.PIPE,
                                             stderr=subprocess.DEVNULL)
            except OSError as error:
                raise LogUnpackError(self.path, error.strerror or str(error)) from None
        yield from self.proc.stdout
        code = self.proc.wait()
        if code != 0:
            raise LogUnpackError(self.path, f"exit={code}")

    def _stop(self):
        """풀개를 멈추고 파이프와 자식 프로세스를 거둔다."""
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.stdout.close()
            self.proc.wait()
            self.proc = None

    def seek(self, offset):
        """처음으로만 되감아 다음 순회 때 다시 푼다."""
        if offset != 0:
            raise io.UnsupportedOperation("only seek(0) is supported")
        self._stop()
        return os.lseek(self.fd, 0, os.SEEK_SET)

    def fileno(self):
        """압축 파일 자체의 fd를 돌려준다."""
        return self.fd

    def close(self):
        """풀개와 파일을 닫는다. 여러 번 닫아도 된다."""
        self._stop()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        """with에서 이 로그를 쓴다."""
        return self

    def __exit__(self, *args):
        """with를 벗어나면 모두 닫는다."""
        self.close()


class EventUnfolder:
    """최근 논리 줄에서 repeat의 원래 바이트를 되살린다 (502)."""

    repeat = re.compile(rb'\{"seq":([0-9]+),"ev":"repeat","pid":"0x[0-9a-f]+","tid":"0x[0-9a-f]+","period":([0-9]+),"lines":([0-9]+)\}')
    links = (re.compile(rb'^(\{"seq":)([0-9]+)'),
             re.compile(rb'("call":)([0-9]+)'), re.compile(rb'("chain":)([0-9]+)'))

    def __init__(self):
        self.history = collections.deque(maxlen=4096)

    def feed(self, line):
        """줄바꿈 없는 한 줄을 받아 펼친 줄들을 돌려준다."""
        is_repeat = b',"ev":"repeat",' in line[:64]
        match = self.repeat.fullmatch(line) if is_repeat else None
        if match:
            period, count = int(match[2]), int(match[3])
            if 1 <= period <= 4096 and count >= 1 and len(self.history) >= period:
                for _ in range(count):
                    expanded = self.history[-period]
                    for pattern in self.links:
                        expanded = pattern.sub(lambda m: m[1] + str(int(m[2]) + period).encode(), expanded, count=1)
                    self.history.append(expanded)
                    yield expanded
                return
        if not is_repeat:
            self.history.append(line)
        yield line


class UnfoldedLog:
    """원문과 압축 로그에 같은 줄 단위 펼치기를 적용한다."""

    def __init__(self, inner):
        self.inner, self.unfolder = inner, EventUnfolder()

    def __iter__(self):
        for line in self.inner:
            if line.endswith(b"\n"):
                for expanded in self.unfolder.feed(line[:-1]):
                    yield expanded + b"\n"
            else:
                yield line

    def seek(self, offset):
        if offset != 0:
            raise io.UnsupportedOperation("only seek(0) is supported")
        result = self.inner.seek(0)
        self.unfolder = EventUnfolder()
        return result

    def fileno(self):
        return self.inner.fileno()

    def close(self):
        self.inner.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def open_box_log(path, unfold=None):
    """이벤트 jsonl은 펼쳐 읽고 다른 로그는 원문으로 연다."""
    inner = _open_box_log(path)
    name = path[:-4] if path.endswith(".zst") else path
    enabled = name.endswith(".jsonl") if unfold is None else unfold
    return UnfoldedLog(inner) if inner is not None and enabled else inner


def _open_box_log(path):
    """원문 이름이 없을 때만 .zst를 찾아 안전하게 연다."""
    if not path.endswith(".zst"):
        try:
            os.lstat(path)
        except FileNotFoundError:
            path += ".zst"
        except OSError:
            return None
        else:
            fd = open_box_file(path)
            return os.fdopen(fd, "rb") if fd is not None else None
    fd = open_box_file(path)
    return PackedLog(fd, path) if fd is not None else None


def read_box_text(path, limit):
    """상자 파일 앞 limit 바이트를 글로 읽는다. 못 열면 None."""
    fd = open_box_file(path)
    if fd is None:
        return None
    try:
        data = os.read(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data.decode("utf-8", errors="replace")


def meta_done(sample_dir):
    """샘플 폴더의 meta.json 이 일반 파일 (링크 아님) 인가 — 건너뛰기 검사."""
    return box_file_size(os.path.join(sample_dir, "meta.json")) is not None


def warn(message):
    """표준 오류에 한 줄."""
    print(message, file=sys.stderr, flush=True)


def run_quiet(cmd, cwd=None):
    """명령을 조용히 돌려 (종료 코드, 표준 출력) 을 준다. 못 띄우면 (None, '')."""
    try:
        done = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError:
        return None, ""
    return done.returncode, done.stdout


def find_libs(emulator):
    """`ldd <emulator>` 와 `ldd /usr/bin/time` 의 공유 lib 합."""
    libs = []
    for binary in (emulator, TIME_BIN):
        code, out = run_quiet(["ldd", binary])
        if code != 0:
            raise ValueError(f"ldd {binary} failed")
        libs += [lib for lib in parse_ldd(out) if lib not in libs]
    return libs


# ---------------------------------------------------------------- 시작 전 검사

def check_tools():
    """도구 여섯과 사용자 systemd scope 를 본다 (없으면 한도 없이 안 돌림)."""
    for tool in ("bwrap", "systemd-run", "systemctl", "prlimit", PACK_CMD[0]):
        if shutil.which(tool) is None:
            raise ValueError(f"missing tool: {tool}")
    if not os.access(TIME_BIN, os.X_OK):
        raise ValueError(f"missing tool: {TIME_BIN}")
    code, _ = run_quiet(["systemd-run", "--user", "--scope", "-q", "true"])
    if code != 0:
        raise ValueError("user systemd scope unavailable — refuse to run without limits")


def registry_snapshot_path(system32):
    """System32와 같은 ms/bin 아래 스냅숏 자리 (248)."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.normpath(system32)))),
                        "win11-24H2-26100.9457-reg-users", "registry.snap")


def directory_snapshot_path(system32):
    """System32와 같은 ms/bin 아래 폴더 나무 스냅숏 자리 (268c)."""
    return os.path.join(os.path.dirname(registry_snapshot_path(system32)), "directories.snap")


def dump_mounts(system32, nls):
    """기존 덤프·폴더 스냅숏과 Windows 아래 실제로 있는 병목 폴더, 32비트 ntdll 을 읽는 SysWOW64 를 붙인다 (268c · 358)."""
    mounts = [system32, nls, registry_snapshot_path(system32), directory_snapshot_path(system32)]
    windows = os.path.dirname(os.path.normpath(system32))
    for name in SYSTEM_ROOT_SUBDIRECTORY_NAMES + SYSTEM_ROOT_SUBTREE_NAMES:
        path = os.path.join(windows, name)
        if os.path.isdir(path):
            mounts.append(path)
    path = os.path.join(windows, WOW64_SYSTEM_DIRECTORY_NAME)
    if os.path.isdir(path):
        mounts.append(path)
    return mounts


def check_emulator(emulator):
    """에뮬레이터·빌드 캐시·덤프 두 폴더·ntdll.dll 을 본다 (계획 H). → (system32, nls)."""
    if not os.path.isfile(emulator):
        raise ValueError(f"no emulator: {emulator}")
    cache = os.path.join(os.path.dirname(emulator), "CMakeCache.txt")
    if not os.path.isfile(cache):
        raise ValueError(f"no build cache: {cache}")
    system32, nls = read_cmake_cache(cache)
    for folder in (system32, nls):
        if not os.path.isdir(folder):
            raise ValueError(f"no folder: {folder}")
    if not os.path.isfile(os.path.join(system32, "ntdll.dll")):
        raise ValueError(f"no ntdll.dll in {system32}")
    if not os.path.isfile(registry_snapshot_path(system32)):
        raise ValueError("no registry snapshot")
    if not os.path.isfile(directory_snapshot_path(system32)):
        raise ValueError("no directory snapshot")
    return system32, nls


def check_targets(path):
    """대상 목록을 읽고 sha256 을 센다 (겹침이면 멈춤, 이름과 다르면 WARN). → [(set, exe, sha)]."""
    seen = {}
    result = []
    for set_name, exe in read_targets(path):
        if not os.path.isfile(exe):
            raise ValueError(f"no target file: {exe}")
        sha = file_sha256(exe)
        if sha in seen:
            raise ValueError(f"same sha256 twice: {seen[sha]} and {exe}")
        seen[sha] = exe
        stem = os.path.splitext(os.path.basename(exe))[0]
        if re.fullmatch(r"[0-9a-fA-F]{64}", stem) and stem.lower() != sha:
            warn(f"WARN: file name differs from sha256: {exe} ({sha})")
        result.append((set_name, exe, sha))
    return result


def set_round_slice(round_id, mem_total_bytes):
    """회차 slice 메모리 총량을 건다 (계획 B — 동시 실행 합이 공용 서버 RAM 을 넘지 않게)."""
    cmd = ["systemctl", "--user", "set-property", "--runtime", slice_name(round_id),
           f"MemoryMax={mem_total_bytes}", "MemorySwapMax=0"]
    code, _ = run_quiet(cmd)
    if code != 0:
        raise ValueError(f"failed: {' '.join(cmd)}")


def stop_round_slice(round_id):
    """회차 slice 가 비면 (TasksCurrent 0) 멈추고, 안 비면 WARN 만 남긴다 (계획 Q03 2 (Q1 가))."""
    # 상자 안 프로세스가 bwrap 뒤로 몇 ms 더 남을 수 있어 기다린다. 안 비면 같은 회차 번호로
    # 도는 다른 실행기가 있을 수 있어 멈추지 않는다.
    name = slice_name(round_id)
    tasks = "?"
    for attempt in range(SLICE_WAIT_TRIES):
        code, out = run_quiet(["systemctl", "--user", "show", "-p", "TasksCurrent", "--value", name])
        tasks = out.strip() if code == 0 and out.strip() else "?"
        if tasks == "0":
            break
        if attempt + 1 < SLICE_WAIT_TRIES:
            time.sleep(SLICE_WAIT_SECONDS)
    if tasks != "0":
        warn(f"WARN: slice {name} still has {tasks} tasks — not stopped")
        return
    code, _ = run_quiet(["systemctl", "--user", "stop", name])
    if code != 0:
        warn(f"WARN: failed: systemctl --user stop {name}")


def preflight(args):
    """시작 전 검사 1 ~ 5 를 차례로 하고 실행에 쓸 값을 모은다. 실패는 ValueError/OSError."""
    check_tools()
    emulator = os.path.abspath(args.emulator)
    system32, nls = check_emulator(emulator)
    targets = (check_explore_targets(args.targets) if args.command == MODE_EXPLORE
               else check_targets(args.targets))
    sizes = {"mem": parse_size(args.mem), "mem_total": parse_size(args.mem_total),
             "log_max": parse_size(args.log_max)}
    libs = find_libs(emulator)
    set_round_slice(args.round, sizes["mem_total"])
    return {"emulator": emulator, "system32": system32, "nls": nls,
            "targets": targets, "sizes": sizes, "libs": libs}


# ---------------------------------------------------------------- 돌리기

@dataclasses.dataclass
class Job:
    """돌고 있는 샘플 하나."""
    set_name: str
    exe: str
    sha: str
    sample_dir: str
    box_exe: str
    proc: subprocess.Popen
    start_mono: float
    start_utc: str
    timed_out: bool = False
    peak_rss_kb: int | None = None
    returncode: int | None = None
    wall_s: float | None = None
    raw_bytes: dict | None = None
    pack_start: float | None = None
    packers: list = dataclasses.field(default_factory=list)
    zst_bytes: dict = dataclasses.field(default_factory=dict)
    pack_s: float | None = None
    box_fds: list = dataclasses.field(default_factory=list)
    box_deadline: float | None = None
    policy: dict | None = None
    # [추측] 도구 규칙 — D230 · BU02: 시간 끝과 별도로 조기 종료 까닭을 남긴다.
    cut: str | None = None


def reset_sample_dir(sample_dir):
    """meta.json 없이 남은 폴더 (끊긴 실행) 는 비우고, 빈 샘플 폴더를 만든다 (계획 K)."""
    if os.path.isdir(sample_dir):
        # rmtree 는 리눅스에서 링크를 안 따라감 (shutil.rmtree.avoids_symlink_attacks)
        shutil.rmtree(sample_dir)
    os.makedirs(sample_dir)


def start_job(ctx, set_name, exe, sha, sample_dir, policy=None, branch=None):
    """샘플 하나를 상자 안에서 띄운다."""
    box_args, box_exe = build_bwrap_args(ctx["emulator"], ctx["libs"], dump_mounts(ctx["system32"], ctx["nls"]),
                                         exe, sample_dir, ctx["keep_exe_dir"],
                                         **({"branch": branch} if branch else {}),
                                         **({"policy": policy["path"]} if policy else {}))
    cmd = build_command(ctx["emulator"], box_args, box_exe, sample_dir, ctx["api"], ctx["round"],
                        ctx["sizes"]["mem_total" if branch else "mem"], ctx["sizes"]["log_max"], ctx["timeout"],
                        **({"deep_branch": BRANCH_SOCKET, "tasks_max": 16 + 2 * ctx["jobs"]} if branch else {}),
                        **({"policy_box": POLICY_BOX_PATH,
                            "explore_out": os.path.join(os.path.abspath(sample_dir), EXPLORE_BLOCKS_FILE)}
                           if policy else {}))
    with open(os.path.join(sample_dir, "stdout.txt"), "wb") as out, \
            open(os.path.join(sample_dir, "stderr.txt"), "wb") as err:
        proc = subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err)
    return Job(set_name, exe, sha, sample_dir, box_exe, proc, time.monotonic(), utc_now(), policy=policy)


def job_temp_path(job, kind, name=None):
    """상자 밖 회차 폴더에 정책별로 겹치지 않는 임시 이름을 만든다."""
    # [추측] 도구 규칙 — D198 · D201 (BM04)
    round_dir = os.path.dirname(os.path.dirname(job.sample_dir))
    suffix = f"{job.set_name}.{job.sha}"
    if job.policy is not None:
        round_dir = os.path.dirname(round_dir)
        suffix += f".{job.policy['id']}"
    if name is not None:
        suffix += f".{name}"
    return os.path.join(round_dir, f".{kind}.{suffix}.tmp")


def place_meta(job, meta):
    """meta.json 을 회차 폴더의 임시 파일에 쓰고 샘플 폴더로 갈아 끼운다. 실패면 WARN 한 줄."""
    # 임시 파일은 회차 폴더 (run 두 칸 위 · explore 세 칸 위 — 상자에 안 붙음, 211 계획 N):
    # 샘플 폴더는 상자 안에서 쓰기 가능이라 거기 임시 이름에 링크가 심겨 있을 수 있다.
    temp = job_temp_path(job, "meta")
    try:
        os.unlink(temp)  # 실행기가 쓰다 죽고 남은 옛 임시 (상자 밖이라 지워도 안전)
    except FileNotFoundError:
        pass
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(meta, file, indent=2, ensure_ascii=False)
            file.write("\n")
        # rename 은 목적지 링크를 따라가지 않고 그 이름을 갈아 끼운다
        os.replace(temp, os.path.join(job.sample_dir, "meta.json"))
    except OSError as error:
        try:
            os.unlink(temp)
        except OSError:
            pass
        warn(f"WARN: meta.json not written: {job.sample_dir}: {error}")


def write_meta(job, wall_s, returncode):
    """끝난 샘플의 meta.json 을 쓴다 (계획 I — 사실만, 판정은 211). → meta 사전."""
    exit_code, sig = interpret_status(returncode, job.timed_out)
    time_text = read_box_text(os.path.join(job.sample_dir, "time.txt"), TIME_LIMIT_BYTES)
    max_rss = parse_max_rss(time_text or "")
    if max_rss is None:
        max_rss = job.peak_rss_kb  # 시간 초과면 죽이기 전 VmHWM (Q03) — time 값이 있으면 time 이 이김
    meta = {
        "sha256": job.sha, "set": job.set_name, "exe": job.exe, "box_exe": job.box_exe,
        "start_utc": job.start_utc, "wall_s": round(wall_s, 3),
        "exit_code": exit_code, "signal": sig, "timed_out": job.timed_out,
        "max_rss_kb": max_rss,
        "diag_bytes": raw_log_size(job, "diag.log"),
        "events_bytes": raw_log_size(job, "events.jsonl"),
        "events_zst_bytes": job.zst_bytes.get("events.jsonl"),
        "diag_zst_bytes": job.zst_bytes.get("diag.log"),
        "pack_s": job.pack_s,
    }
    if job.policy is not None:
        meta["policy"] = {key: job.policy[key] for key in ("id", "path", "sha256")}
    if job.cut is not None:
        meta["cut"] = job.cut
    place_meta(job, meta)
    return meta


def raw_log_size(job, name):
    """싸기 전 잰 크기를 쓰고, 아직 안 쟀으면 지금 원문 크기를 읽는다."""
    if job.raw_bytes is not None:
        return job.raw_bytes.get(name)
    return box_file_size(os.path.join(job.sample_dir, name))


def remove_pack_temp(temp):
    """싸기 임시 이름만 지운다 (이미 없거나 지울 수 없으면 넘어감)."""
    try:
        os.unlink(temp)
    except OSError:
        pass


def pack_warning(job, name, reason):
    """싸지 못한 원문 위치와 까닭을 한 줄로 남긴다."""
    warn(f"WARN: {name} not packed: {job.sample_dir}: {reason}")


def start_pack(job, name):
    """일반 원문만 열어 회차 폴더의 안전한 임시 파일로 싸기 시작한다."""
    source = open_box_file(os.path.join(job.sample_dir, name))
    if source is None:
        return
    temp = job_temp_path(job, "pack", name)
    target = None
    try:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        target = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        proc = subprocess.Popen(PACK_CMD, stdin=source, stdout=target, stderr=subprocess.DEVNULL)
        job.packers.append((name, proc, temp))
    except OSError as error:
        pack_warning(job, name, error)
        remove_pack_temp(temp)
    finally:
        os.close(source)
        if target is not None:
            os.close(target)


def open_pidfds(pids):
    """이미 없어진 자손만 건너뛰고 종료를 기다릴 pidfd 목록을 연다."""
    fds = []
    for pid in pids:
        try:
            fds.append(os.pidfd_open(pid))
        except ProcessLookupError:
            pass
    return fds


def box_tree_done(job):
    """자손 종료를 막지 않고 살피며 상한을 넘으면 경고하고 fd를 닫는다."""
    if not job.box_fds:
        return True
    ready, _, _ = select.select(job.box_fds, [], [], 0)
    for fd in ready:
        os.close(fd)
        job.box_fds.remove(fd)
    if not job.box_fds:
        return True
    if time.monotonic() < job.box_deadline:
        return False
    warn(f"WARN: box processes still alive after kill: {job.sample_dir} ({len(job.box_fds)})")
    for fd in job.box_fds:
        os.close(fd)
    job.box_fds.clear()
    return True


def poll_emulator(job, timeout):
    """바깥 프로세스의 시간 한도를 지키고 끝난 시각을 한 번만 적는다."""
    returncode = job.proc.poll()
    if returncode is None and time.monotonic() - job.start_mono > timeout:
        # 계획 Q03 1 — kill 이 --die-with-parent 로 time 도 죽여 time.txt 가 빔
        # bwrap(1) --die-with-parent 는 상자 프로세스를 부모 → 자식 차례로 SIGKILL —
        # wait 뒤에도 에뮬레이터가 몇 ms 더 씀 (계획 369a). 자손 pidfd 를 열어 두고 끝나길 기다리기만
        job.peak_rss_kb, descendants = tree_walk(job.proc.pid)
        job.box_fds = open_pidfds(descendants)
        job.proc.kill()
        job.timed_out = True
        returncode = job.proc.wait()
        job.box_deadline = time.monotonic() + BOX_EXIT_WAIT_SECONDS
    if returncode is None:
        return
    job.wall_s = time.monotonic() - job.start_mono


# [추측] 도구 규칙 — D230 · BU02: 시간 끝과 같은 종료 차례로 끊되 timed_out은 유지한다.
def cut_emulator(job, reason):
    """살아 있는 실행만 자손 종료를 준비하고 끊는다."""
    if job.proc.poll() is not None:
        return False
    job.peak_rss_kb, descendants = tree_walk(job.proc.pid)
    job.box_fds = open_pidfds(descendants)
    job.proc.kill()
    job.cut = reason
    job.proc.wait()
    job.box_deadline = time.monotonic() + BOX_EXIT_WAIT_SECONDS
    return True


def end_emulator(job, timeout):
    """시간 끝이면 상자 안 자손이 끝난 뒤 원문 크기를 재고 싸기를 띄운다."""
    if job.wall_s is None:
        poll_emulator(job, timeout)
    if job.wall_s is None or not box_tree_done(job):
        return
    job.returncode = job.proc.returncode
    job.raw_bytes = {name: box_file_size(os.path.join(job.sample_dir, name)) for name in PACK_FILES}
    job.pack_start = time.monotonic()
    for name in PACK_FILES + (EXPLORE_BLOCKS_FILE,) if job.policy else PACK_FILES:
        start_pack(job, name)


def finish_pack(job, name, temp, returncode):
    """성공한 압축만 이름을 갈아 끼우고 원문을 지운다. 실패면 원문을 남긴다."""
    try:
        if returncode != 0:
            pack_warning(job, name, f"exit={returncode}")
            return
        size = os.lstat(temp).st_size
        path = os.path.join(job.sample_dir, name)
        os.replace(temp, path + ".zst")  # 목적지 링크를 따라가지 않는다
        job.zst_bytes[name] = size
        try:
            os.unlink(path)
        except OSError as error:
            pack_warning(job, name, error)
    except OSError as error:
        pack_warning(job, name, error)
    finally:
        remove_pack_temp(temp)


def poll_packers(job):
    """싸개를 기다리지 않고 살핀다. 모두 끝났으면 참."""
    still = []
    for name, proc, temp in job.packers:
        returncode = proc.poll()
        if returncode is None:
            still.append((name, proc, temp))
        else:
            finish_pack(job, name, temp, returncode)
    job.packers = still
    return not still


def result_word(meta):
    """진행 줄에 쓸 결과 한 마디."""
    if meta["timed_out"]:
        return "timeout"
    if meta["signal"] is not None:
        return f"signal={meta['signal']}"
    return f"exit={meta['exit_code']}"


class Progress:
    """진행 줄 번호와 셈."""

    def __init__(self, total):
        self.total = total
        self.done = 0
        self.counts = {"targets": total, "ran": 0, "skipped": 0, "timed_out": 0, "signaled": 0}

    def line(self, set_name, sha, text, policy=None):
        """`[n/N] set sha12 text` 한 줄."""
        self.done += 1
        if policy is not None:
            text = f"{policy['id']} {text}"
        print(f"[{self.done}/{self.total}] {set_name} {sha[:12]} {text}", flush=True)


def finish_job(job, returncode, progress):
    """끝난 샘플을 정리한다 — meta.json, 셈, 진행 줄."""
    wall_s = job.wall_s
    meta = write_meta(job, wall_s, returncode)
    progress.counts["ran"] += 1
    progress.counts["timed_out"] += int(meta["timed_out"])
    progress.counts["signaled"] += int(meta["signal"] is not None)
    text = f"{result_word(meta)} wall={meta['wall_s']:.2f}"
    progress.line(job.set_name, job.sha, text, **({"policy": job.policy} if job.policy else {}))


def reap(running, timeout, progress):
    """에뮬레이터 종료 뒤 비동기로 싸고, 싸기까지 끝난 샘플만 거둔다."""
    still = []
    for job in running:
        if job.returncode is None:
            end_emulator(job, timeout)
        if job.returncode is None or not poll_packers(job):
            still.append(job)
        else:
            job.pack_s = round(time.monotonic() - job.pack_start, 3)
            finish_job(job, job.returncode, progress)
    return still


def disk_low(path, min_free_gb):
    """결과 파일 시스템 남은 공간이 한도보다 적은가 (계획 E)."""
    return shutil.disk_usage(path).free < min_free_gb * (1024 ** 3)


def pick_pending(pending, busy, per_sample):
    """샘플별 동시 상한 안에서 가장 앞선 작업 번호를 고른다."""
    # [추측] 도구 규칙 — D198 · D201 (BM04)
    if per_sample is None:
        return 0 if pending else None
    return next((i for i, target in enumerate(pending) if busy[target[2]] < per_sample), None)


def launch_next(ctx, pending, progress, index=0):
    """다음 대상 하나를 건너뛰거나 띄운다. → (Job 또는 None, 멈춤 까닭 또는 None)."""
    set_name, exe, sha, *policies = pending[index]
    policy = policies[0] if policies else None
    # [추측] 도구 규칙 — D198 · D201 (BM04)
    sample_dir = os.path.join(ctx["round_dir"], set_name, sha)
    if policy is not None:
        sample_dir = os.path.join(sample_dir, policy["id"])
    if meta_done(sample_dir):
        pending.pop(index)
        progress.counts["skipped"] += 1
        progress.line(set_name, sha, "skip", **({"policy": policy} if policy else {}))
        return None, None
    if disk_low(ctx["round_dir"], ctx["min_free_gb"]):
        return None, "disk"
    pending.pop(index)
    reset_sample_dir(sample_dir)
    return start_job(ctx, set_name, exe, sha, sample_dir, **({"policy": policy} if policy else {})), None


def kill_all(running):
    """돌던 샘플을 모두 죽이고 기다린다 (meta.json 안 씀 → 다음에 다시)."""
    for job in running:
        if job.proc.poll() is None:
            job.proc.kill()
        for _, proc, _ in job.packers:
            if proc.poll() is None:
                proc.kill()
    for job in running:
        job.proc.wait()
        for _, proc, temp in job.packers:
            proc.wait()
            remove_pack_temp(temp)


# 이벤트 줄마다 write 한 번 (Src/EventLog.cpp _WriteEvent) 이라 SIGKILL·한도로 끊겨도 쓴 줄은 남는다
# (마지막 줄은 잘릴 수 있음 — 읽는 쪽 몫). 싸기는 에뮬레이터가 끝난 뒤 (reap).
# 시간 끝은 상자 나무가 끝난 뒤 (369a).
def run_all(ctx, progress):
    """대상을 동시 N 개로 돌린다. → 멈춤 까닭 (None·"disk"·"interrupt")."""
    pending = list(ctx["targets"])
    running = []
    stop = None
    try:
        while running or (pending and stop is None):
            while pending and stop is None and len(running) < ctx["jobs"]:
                busy = collections.Counter(job.sha for job in running)
                index = pick_pending(pending, busy, ctx.get("per_sample"))
                if index is None:
                    break
                job, stop = launch_next(ctx, pending, progress, index)
                if job is not None:
                    running.append(job)
            running = reap(running, ctx["timeout"], progress)
            if running:
                time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        kill_all(running)
        return "interrupt"
    return stop


# ---------------------------------------------------------------- runner.json

def repo_state():
    """스크립트 폴더의 부모 레포 HEAD 와 dirty 여부 (실패면 None)."""
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code, head = run_quiet(["git", "rev-parse", "HEAD"], cwd=repo)
    head = head.strip() if code == 0 else None
    code, status = run_quiet(["git", "status", "--porcelain"], cwd=repo)
    dirty = bool(status.strip()) if code == 0 else None
    return head, dirty


def runner_info(args, setup, out_root):
    """runner.json 의 처음 모습 (설정 다·에뮬레이터·덤프·레포·시각)."""
    head, dirty = repo_state()
    sizes = setup["sizes"]
    info = {
        "round": args.round, "targets_file": os.path.abspath(args.targets), "jobs": args.jobs,
        "timeout": args.timeout, "mem": args.mem, "mem_bytes": sizes["mem"],
        "mem_total": args.mem_total, "mem_total_bytes": sizes["mem_total"],
        "log_max": args.log_max, "log_max_bytes": sizes["log_max"], "min_free_gb": args.min_free_gb,
        "pack": list(PACK_CMD),
        "api": args.api, "out_root": out_root, "keep_exe_dir": args.keep_exe_dir,
        "slice": slice_name(args.round),
        "emulator": setup["emulator"], "emulator_sha256": file_sha256(setup["emulator"]),
        "system32_dir": setup["system32"], "nls_dir": setup["nls"],
        "repo_head": head, "repo_dirty": dirty,
        "start_utc": utc_now(), "end_utc": None, "counts": None, "stop_reason": None,
    }
    if args.command == MODE_EXPLORE:
        info.update({"mode": MODE_EXPLORE, "per_sample": args.per_sample})
    return info


def make_context(args, setup, round_dir):
    """돌리기에 쓸 값 묶음."""
    ctx = dict(setup)
    ctx.update({"round": args.round, "round_dir": round_dir, "jobs": args.jobs,
                "timeout": args.timeout, "min_free_gb": args.min_free_gb,
                "api": args.api, "keep_exe_dir": args.keep_exe_dir})
    if args.command == MODE_EXPLORE:
        ctx["per_sample"] = args.per_sample
    return ctx


def check_round_mode(round_dir, mode):
    """기존 회차와 요청 모드가 다르면 파일을 바꾸기 전에 거부한다."""
    # [추측] 도구 규칙 — D198 · D201 (BM04)
    path = os.path.join(round_dir, "runner.json")
    if not os.path.lexists(path):
        return
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        mode_now = data.get("mode") if isinstance(data, dict) else None
    except (OSError, ValueError):
        mode_now = None
    if (mode == MODE_EXPLORE) != (mode_now == MODE_EXPLORE):
        raise ValueError(f"round mode mismatch: {round_dir}")


def cmd_run(args):
    """`run`·`explore` 두 하위 명령이 같이 쓰는 회차 실행."""
    try:
        round_dir = os.path.join(os.path.abspath(args.out_root), f"round{args.round}")
        check_round_mode(round_dir, MODE_EXPLORE if args.command == MODE_EXPLORE else None)
        setup = preflight(args)
    except (ValueError, OSError) as error:
        warn(f"round_runner: {error}")
        return EXIT_START
    os.nice(10)  # 공용 서버 배려 (계획 M) — 자식이 물려받음
    out_root = os.path.abspath(args.out_root)
    round_dir = os.path.join(out_root, f"round{args.round}")
    os.makedirs(round_dir, exist_ok=True)
    runner_path = os.path.join(round_dir, "runner.json")
    info = runner_info(args, setup, out_root)
    write_json_atomic(runner_path, info)
    progress = Progress(len(setup["targets"]))
    stop = run_all(make_context(args, setup, round_dir), progress)
    info.update({"end_utc": utc_now(), "counts": progress.counts, "stop_reason": stop})
    write_json_atomic(runner_path, info)
    return end_round(args, progress, stop)


def end_round(args, progress, stop):
    """회차 셈을 출력하고 slice를 한 번 멈춘 뒤 종료 코드를 돌려준다."""
    counts = progress.counts
    print(f"done: targets={counts['targets']} ran={counts['ran']} skipped={counts['skipped']} "
          f"timed_out={counts['timed_out']} signaled={counts['signaled']} stop={stop}", flush=True)
    stop_round_slice(args.round)  # 계획 Q03 2 — 멈춤 까닭 모두 같은 자리
    return {None: EXIT_OK, "disk": EXIT_DISK, "interrupt": EXIT_INTERRUPT}[stop]


def cmd_explore(args):
    """정책별 탐색 작업을 공용 회차 실행 흐름으로 돌린다."""
    return cmd_run(args)


def cmd_targets(args):
    """`targets` 하위 명령 — 경로 글만 만들고 파일은 열지 않는다."""
    try:
        if args.list is not None:
            if args.set or args.match or args.round is not None or args.first_per_set is not None:
                raise ValueError("--list cannot be used with --set, --match, --round or --first-per-set")
            targets = list_targets(args.samples_root, args.list)
        elif args.set:
            if args.match:
                raise ValueError("--set cannot be used with --match")
            targets = folder_targets(args.samples_root, args.set, args.first_per_set)
        else:
            if args.round is None:
                raise ValueError("--round is required without --set or --list")
            targets = select_targets(args.csv, args.round, args.samples_root, args.first_per_set, args.match)
    except (ValueError, OSError) as error:
        warn(f"round_runner: {error}")
        return EXIT_START
    for set_name, path in targets:
        print(f"{set_name},{path}")
    return EXIT_OK


# ---------------------------------------------------------------- 명령줄

def round_arg(text):
    """회차 번호는 두 자리 숫자."""
    if re.fullmatch(r"\d{2}", text) is None:
        raise argparse.ArgumentTypeError("round must be two digits (e.g. 01)")
    return text


def run_parent_parser(out_root):
    """실행·탐색 명령이 기본 한도와 out_root 기본값을 받는다."""
    run = argparse.ArgumentParser(add_help=False)
    run.add_argument("--round", type=round_arg, required=True)
    run.add_argument("--emulator", required=True)
    run.add_argument("--targets", required=True)
    run.add_argument("--jobs", type=int, default=24)
    run.add_argument("--timeout", type=float, default=60.0)
    run.add_argument("--mem", default="4G")
    run.add_argument("--mem-total", default="16G")
    run.add_argument("--log-max", default="2G")  # D167 — 원문 앞 2 GiB (넘으면 SIGXFSZ 25 그대로)
    run.add_argument("--min-free-gb", type=float, default=30.0)
    run.add_argument("--api", default=DEFAULT_API)
    run.add_argument("--out-root", default=out_root)
    run.add_argument("--keep-exe-dir", action="store_true")
    return run


def add_run_parser(subparsers):
    """`run` 인자 (계획 만들 것 1, 기본값 D71)."""
    run = subparsers.add_parser("run", parents=[run_parent_parser("lab/runs")], help="샘플을 상자 안에서 돌린다")
    run.set_defaults(func=cmd_run)


def per_sample_arg(text):
    """샘플당 동시 상한은 1 이상의 정수만 받는다."""
    try:
        value = int(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("per-sample must be an integer >= 1") from error
    if value < 1:
        raise argparse.ArgumentTypeError("per-sample must be an integer >= 1")
    return value


def add_explore_parser(subparsers):
    """탐색은 정책별 작업 목록과 샘플당 동시 상한을 받는다."""
    explore = subparsers.add_parser("explore", parents=[run_parent_parser("lab/runs/explore")],
                                    help="정책별 탐색 작업을 돌린다")
    explore.add_argument("--per-sample", type=per_sample_arg, default=1)
    explore.set_defaults(func=cmd_explore)


def add_targets_parser(subparsers):
    """`targets` 인자."""
    targets = subparsers.add_parser("targets", help="결과 CSV 빈칸 줄 (--match 면 rRR 값이 글롭에 맞는 줄) → set,path")
    targets.add_argument("--round", type=round_arg, default=None)
    targets.add_argument("--list", metavar="CSV")
    targets.add_argument("--set", choices=sorted(FOLDER_SETS))
    targets.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    targets.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    targets.add_argument("--first-per-set", type=int, default=None)
    targets.add_argument("--match", action="append", default=None, metavar="GLOB",
                         help="rRR_bottleneck 값 글롭 (여러 번) — 빈칸 줄 대신 맞는 줄 (계획 Q02 D)")
    targets.set_defaults(func=cmd_targets)


def cmd_unfold(args):
    """펼친 이벤트 바이트를 표준 출력으로 보낸다."""
    try:
        file = open_box_log(args.input, unfold=True)
        if file is None:
            print(f"unfold: cannot open {args.input}", file=sys.stderr)
            return 2
        with file:
            for line in file:
                sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        return 0
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 1
    except LogUnpackError as error:
        print(f"unfold: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"unfold: {error}", file=sys.stderr)
        return 2


def main(argv=None):
    """명령줄 입구."""
    parser = argparse.ArgumentParser(description="PE_emulator 실험 회차 실행기")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_targets_parser(subparsers)
    add_run_parser(subparsers)
    add_explore_parser(subparsers)
    unfold = subparsers.add_parser("unfold", help="repeat 줄을 펼친다")
    unfold.add_argument("input")
    unfold.set_defaults(func=cmd_unfold)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
