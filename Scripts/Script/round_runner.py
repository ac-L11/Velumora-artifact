#!/usr/bin/env python3
"""Run samples in pe_emulator inside a bubblewrap sandbox with memory, log, and time limits."""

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

DEFAULT_API = ("exe_exe,exe_dll,exe_sys,dll_exe,dll_dll,dll_sys,"
               "sys_exe,sys_dll,anon_exe,anon_dll,anon_sys")
SET_ORDER = ("normal", "malware", "malware_x86")
CARRY = "carry"
SET_DIRS = {"normal": "NormalSamples", "malware": "MalwareSamples", "malware_x86": "MalwareSamples2"}
SET_LISTS = {"normal": "all_normal_samples.csv", "malware": "all_malware_sameples.csv",
             "malware_x86": "malware_samples2.csv"}
FOLDER_SETS = {"pfuzzer": "pfuzzer"}
UNCATEGORIZED = "uncategorized"
ALL_SETS = SET_ORDER + tuple(FOLDER_SETS)
TIME_BIN = "/usr/bin/time"
TIME_FORMAT = "maxrss_kb=%M wall=%e exit=%x"
POLL_SECONDS = 0.05
HASH_CHUNK = 1 << 20
META_LIMIT = 64 * 1024
STDERR_LIMIT = 4 * 1024
TIME_LIMIT_BYTES = 4 * 1024
SYSTEM_ROOT_SUBDIRECTORY_NAMES = ("Globalization/Sorting", "SystemResources", "Microsoft.NET/Framework64/v4.0.30319", "Microsoft.NET/Framework/v4.0.30319", "Globalization/ICU", "apppatch", "Fonts", "Registration")
SYSTEM_ROOT_SUBTREE_NAMES = ("Microsoft.NET/assembly", "WinSxS")
WOW64_SYSTEM_DIRECTORY_NAME = "SysWOW64"

EXIT_OK = 0
EXIT_START = 2
EXIT_DISK = 3
EXIT_INTERRUPT = 130
SLICE_WAIT_TRIES = 50
SLICE_WAIT_SECONDS = 0.1
BOX_EXIT_WAIT_SECONDS = 5
PACK_CMD = ("zstd", "-q", "-3", "-c")
PACK_FILES = ("events.jsonl", "diag.log")
EXPLORE_BLOCKS_FILE = "blocks.txt"
UNPACK_CMD = ("zstd", "-q", "-d", "-c")
POLICY_BOX_PATH = "/policy/policy.json"
MODE_EXPLORE = "explore"


def parse_size(text):
    match = re.fullmatch(r"(\d+)([KMG]?)", str(text).strip())
    if match is None:
        raise ValueError(f"bad size: {text!r}")
    power = {"": 0, "K": 1, "M": 2, "G": 3}[match.group(2)]
    return int(match.group(1)) * (1024 ** power)


def read_cmake_cache(cache_path):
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
    if not patterns:
        return not value.strip()
    return bool(value.strip()) and any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def sample_categories(samples_root, set_name):
    if set_name not in SET_LISTS:
        return {}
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
    if set_name in FOLDER_SETS:
        return os.path.join(samples_root, FOLDER_SETS[set_name])
    return os.path.join(samples_root, SET_DIRS[set_name], "samples")


def select_targets(csv_path, round_id, samples_root, first_per_set=None, patterns=None):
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
        categories = sample_categories(samples_root, name)
        hashes.sort(key=lambda sha: (categories.get(sha, UNCATEGORIZED), sha))
        for sha in hashes:
            targets.append((name, os.path.join(samples_dir(samples_root, name), sha + ".exe")))
    return targets


def folder_targets(samples_root, set_name, first=None):
    with os.scandir(samples_dir(samples_root, set_name)) as entries:
        names = sorted(entry.name for entry in entries if entry.is_file(follow_symlinks=False)
                       and re.fullmatch(r"[0-9a-f]{64}\.exe", entry.name))
    return [(set_name, os.path.join(samples_dir(samples_root, set_name), name)) for name in names[:first]]


def list_sample_path(path):
    if (not path or os.path.isabs(path) or any(c in path for c in ("\\", "\0", "\r", "\n"))
            or ".." in path.split("/")):
        raise ValueError(f"bad sample path: {path!r}")
    return path


def list_targets(samples_root, list_path):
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
    try:
        if not os.path.isfile(path):
            raise ValueError("not a file")
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
        policy_id = data.get("id") if isinstance(data, dict) else None
        if (not isinstance(policy_id, str) or
                re.fullmatch(r"[0-9A-Za-z._-]{1,64}", policy_id) is None or policy_id in (".", "..")):
            raise ValueError("bad id")
        return policy_id
    except (OSError, ValueError) as error:
        raise ValueError(f"bad policy: {path}: {error}") from error


def check_explore_targets(path):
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
    paths = []
    for line in text.splitlines():
        match = re.search(r"(?:=>\s*)?(/\S+)\s+\(", line)
        if match is not None and match.group(1) not in paths:
            paths.append(match.group(1))
    return paths


def _box_lib_dest(path):
    for prefix in ("/lib/", "/lib64/"):
        if path.startswith(prefix):
            return "/usr" + path
    return path


def _forbidden_sources():
    home = os.path.normpath(os.path.expanduser("~"))
    return {"/", home, "/usr", "/usr/bin", "/opt", "/etc", "/dev", "/tmp"}


def policy_image_name(policy):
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
    exe = os.path.abspath(exe)
    if box_name is not None:
        if keep_exe_dir:
            raise ValueError("image_path needs the sample alone")
        box_exe = "/sample/" + box_name
        return (exe, box_exe), box_exe
    if keep_exe_dir:
        exe_dir = os.path.dirname(exe)
        return (exe_dir, exe_dir), exe
    box_exe = "/sample/" + os.path.basename(exe)
    return (exe, box_exe), box_exe


def _ro_binds(emulator, libs, mounts_ro, sample_pair, policy=None):
    pairs = [(os.path.realpath(lib), _box_lib_dest(lib)) for lib in libs]
    pairs.append((TIME_BIN, TIME_BIN))
    pairs.append((os.path.abspath(emulator), os.path.abspath(emulator)))
    pairs.extend((os.path.abspath(m), os.path.abspath(m)) for m in mounts_ro)
    pairs.append(sample_pair)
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


BRANCH_BOX_DIR = "/deep"
BRANCH_SOCKET = "/deep/s"


def build_bwrap_args(emulator, libs, mounts_ro, exe, sample_dir, keep_exe_dir, policy=None, branch=None):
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
    args += ["--proc", "/proc"]
    args += ["--remount-ro", "/"]
    return args, box_exe


def slice_name(round_id):
    return f"pe_round{round_id}.slice"


def build_command(emulator, box_args, box_exe, sample_dir, api, round_id,
                  mem_bytes, log_max_bytes, timeout, policy_box=None, explore_out=None,
                  deep_branch=None, tasks_max=16):
    sample_dir = os.path.abspath(sample_dir)
    cmd = ["prlimit", f"--fsize={log_max_bytes}", "--core=0", f"--cpu={math.ceil(timeout) + 10}", "--"]
    cmd += ["systemd-run", "--user", "--scope", "-q", f"--slice={slice_name(round_id)}",
            "-p", f"MemoryMax={mem_bytes}", "-p", "MemorySwapMax=0", "-p", f"TasksMax={tasks_max}", "--"]
    cmd += ["bwrap"] + list(box_args) + ["--"]
    cmd += [TIME_BIN, "-o", os.path.join(sample_dir, "time.txt"), "-f", TIME_FORMAT]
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
    del timed_out
    if returncode < 0:
        return None, -returncode
    if returncode > 128:
        return None, returncode - 128
    return returncode, None


def parse_max_rss(text):
    match = re.search(r"maxrss_kb=(\d+)", text)
    return int(match.group(1)) if match else None


def proc_hwm_kb(proc_root, pid):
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
    seen = set()
    stack = [pid]
    peak = None
    descendants = []
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        if current != pid:
            descendants.append(current)
        value = proc_hwm_kb(proc_root, current)
        if value is not None and (peak is None or value > peak):
            peak = value
        stack += proc_children(proc_root, current)
    return peak, descendants


def tree_peak_rss_kb(pid, proc_root="/proc"):
    return tree_walk(pid, proc_root)[0]


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json_atomic(path, data):
    temp = path + ".tmp"
    with open(temp, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)
        file.write("\n")
    os.replace(temp, path)


def open_box_file(path):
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
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return info.st_size if stat.S_ISREG(info.st_mode) else None


class LogUnpackError(Exception):
    pass


class PackedLog:
    def __init__(self, fd, path):
        self.fd, self.path, self.proc = fd, path, None

    def __iter__(self):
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
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.stdout.close()
            self.proc.wait()
            self.proc = None

    def seek(self, offset):
        if offset != 0:
            raise io.UnsupportedOperation("only seek(0) is supported")
        self._stop()
        return os.lseek(self.fd, 0, os.SEEK_SET)

    def fileno(self):
        return self.fd

    def close(self):
        self._stop()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class EventUnfolder:
    repeat = re.compile(rb'\{"seq":([0-9]+),"ev":"repeat","pid":"0x[0-9a-f]+","tid":"0x[0-9a-f]+","period":([0-9]+),"lines":([0-9]+)\}')
    links = (re.compile(rb'^(\{"seq":)([0-9]+)'),
             re.compile(rb'("call":)([0-9]+)'), re.compile(rb'("chain":)([0-9]+)'))

    def __init__(self):
        self.history = collections.deque(maxlen=4096)

    def feed(self, line):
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
    inner = _open_box_log(path)
    name = path[:-4] if path.endswith(".zst") else path
    enabled = name.endswith(".jsonl") if unfold is None else unfold
    return UnfoldedLog(inner) if inner is not None and enabled else inner


def _open_box_log(path):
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
    return box_file_size(os.path.join(sample_dir, "meta.json")) is not None


def warn(message):
    print(message, file=sys.stderr, flush=True)


def run_quiet(cmd, cwd=None):
    try:
        done = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError:
        return None, ""
    return done.returncode, done.stdout


def find_libs(emulator):
    libs = []
    for binary in (emulator, TIME_BIN):
        code, out = run_quiet(["ldd", binary])
        if code != 0:
            raise ValueError(f"ldd {binary} failed")
        libs += [lib for lib in parse_ldd(out) if lib not in libs]
    return libs


def check_tools():
    for tool in ("bwrap", "systemd-run", "systemctl", "prlimit", PACK_CMD[0]):
        if shutil.which(tool) is None:
            raise ValueError(f"missing tool: {tool}")
    if not os.access(TIME_BIN, os.X_OK):
        raise ValueError(f"missing tool: {TIME_BIN}")
    code, _ = run_quiet(["systemd-run", "--user", "--scope", "-q", "true"])
    if code != 0:
        raise ValueError("user systemd scope unavailable — refuse to run without limits")


def registry_snapshot_path(system32):
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.normpath(system32)))),
                        "win11-24H2-26100.9457-reg-users", "registry.snap")


def directory_snapshot_path(system32):
    return os.path.join(os.path.dirname(registry_snapshot_path(system32)), "directories.snap")


def dump_mounts(system32, nls):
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
    cmd = ["systemctl", "--user", "set-property", "--runtime", slice_name(round_id),
           f"MemoryMax={mem_total_bytes}", "MemorySwapMax=0"]
    code, _ = run_quiet(cmd)
    if code != 0:
        raise ValueError(f"failed: {' '.join(cmd)}")


def stop_round_slice(round_id):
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


@dataclasses.dataclass
class Job:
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
    cut: str | None = None


def reset_sample_dir(sample_dir):
    if os.path.isdir(sample_dir):
        shutil.rmtree(sample_dir)
    os.makedirs(sample_dir)


def start_job(ctx, set_name, exe, sha, sample_dir, policy=None, branch=None):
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
    round_dir = os.path.dirname(os.path.dirname(job.sample_dir))
    suffix = f"{job.set_name}.{job.sha}"
    if job.policy is not None:
        round_dir = os.path.dirname(round_dir)
        suffix += f".{job.policy['id']}"
    if name is not None:
        suffix += f".{name}"
    return os.path.join(round_dir, f".{kind}.{suffix}.tmp")


def place_meta(job, meta):
    temp = job_temp_path(job, "meta")
    try:
        os.unlink(temp)
    except FileNotFoundError:
        pass
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(meta, file, indent=2, ensure_ascii=False)
            file.write("\n")
        os.replace(temp, os.path.join(job.sample_dir, "meta.json"))
    except OSError as error:
        try:
            os.unlink(temp)
        except OSError:
            pass
        warn(f"WARN: meta.json not written: {job.sample_dir}: {error}")


def write_meta(job, wall_s, returncode):
    exit_code, sig = interpret_status(returncode, job.timed_out)
    time_text = read_box_text(os.path.join(job.sample_dir, "time.txt"), TIME_LIMIT_BYTES)
    max_rss = parse_max_rss(time_text or "")
    if max_rss is None:
        max_rss = job.peak_rss_kb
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
    if job.raw_bytes is not None:
        return job.raw_bytes.get(name)
    return box_file_size(os.path.join(job.sample_dir, name))


def remove_pack_temp(temp):
    try:
        os.unlink(temp)
    except OSError:
        pass


def pack_warning(job, name, reason):
    warn(f"WARN: {name} not packed: {job.sample_dir}: {reason}")


def start_pack(job, name):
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
    fds = []
    for pid in pids:
        try:
            fds.append(os.pidfd_open(pid))
        except ProcessLookupError:
            pass
    return fds


def box_tree_done(job):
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
    returncode = job.proc.poll()
    if returncode is None and time.monotonic() - job.start_mono > timeout:
        job.peak_rss_kb, descendants = tree_walk(job.proc.pid)
        job.box_fds = open_pidfds(descendants)
        job.proc.kill()
        job.timed_out = True
        returncode = job.proc.wait()
        job.box_deadline = time.monotonic() + BOX_EXIT_WAIT_SECONDS
    if returncode is None:
        return
    job.wall_s = time.monotonic() - job.start_mono


def cut_emulator(job, reason):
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
    try:
        if returncode != 0:
            pack_warning(job, name, f"exit={returncode}")
            return
        size = os.lstat(temp).st_size
        path = os.path.join(job.sample_dir, name)
        os.replace(temp, path + ".zst")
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
    if meta["timed_out"]:
        return "timeout"
    if meta["signal"] is not None:
        return f"signal={meta['signal']}"
    return f"exit={meta['exit_code']}"


class Progress:
    def __init__(self, total):
        self.total = total
        self.done = 0
        self.counts = {"targets": total, "ran": 0, "skipped": 0, "timed_out": 0, "signaled": 0}

    def line(self, set_name, sha, text, policy=None):
        self.done += 1
        if policy is not None:
            text = f"{policy['id']} {text}"
        print(f"[{self.done}/{self.total}] {set_name} {sha[:12]} {text}", flush=True)


def finish_job(job, returncode, progress):
    wall_s = job.wall_s
    meta = write_meta(job, wall_s, returncode)
    progress.counts["ran"] += 1
    progress.counts["timed_out"] += int(meta["timed_out"])
    progress.counts["signaled"] += int(meta["signal"] is not None)
    text = f"{result_word(meta)} wall={meta['wall_s']:.2f}"
    progress.line(job.set_name, job.sha, text, **({"policy": job.policy} if job.policy else {}))


def reap(running, timeout, progress):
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
    return shutil.disk_usage(path).free < min_free_gb * (1024 ** 3)


def pick_pending(pending, busy, per_sample):
    if per_sample is None:
        return 0 if pending else None
    return next((i for i, target in enumerate(pending) if busy[target[2]] < per_sample), None)


def launch_next(ctx, pending, progress, index=0):
    set_name, exe, sha, *policies = pending[index]
    policy = policies[0] if policies else None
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


def run_all(ctx, progress):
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


def repo_state():
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code, head = run_quiet(["git", "rev-parse", "HEAD"], cwd=repo)
    head = head.strip() if code == 0 else None
    code, status = run_quiet(["git", "status", "--porcelain"], cwd=repo)
    dirty = bool(status.strip()) if code == 0 else None
    return head, dirty


def runner_info(args, setup, out_root):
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
    ctx = dict(setup)
    ctx.update({"round": args.round, "round_dir": round_dir, "jobs": args.jobs,
                "timeout": args.timeout, "min_free_gb": args.min_free_gb,
                "api": args.api, "keep_exe_dir": args.keep_exe_dir})
    if args.command == MODE_EXPLORE:
        ctx["per_sample"] = args.per_sample
    return ctx


def check_round_mode(round_dir, mode):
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
    try:
        round_dir = os.path.join(os.path.abspath(args.out_root), f"round{args.round}")
        check_round_mode(round_dir, MODE_EXPLORE if args.command == MODE_EXPLORE else None)
        setup = preflight(args)
    except (ValueError, OSError) as error:
        warn(f"round_runner: {error}")
        return EXIT_START
    os.nice(10)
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
    counts = progress.counts
    print(f"done: targets={counts['targets']} ran={counts['ran']} skipped={counts['skipped']} "
          f"timed_out={counts['timed_out']} signaled={counts['signaled']} stop={stop}", flush=True)
    stop_round_slice(args.round)
    return {None: EXIT_OK, "disk": EXIT_DISK, "interrupt": EXIT_INTERRUPT}[stop]


def cmd_explore(args):
    return cmd_run(args)


def cmd_targets(args):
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


def round_arg(text):
    if re.fullmatch(r"\d{2}", text) is None:
        raise argparse.ArgumentTypeError("round must be two digits (e.g. 01)")
    return text


def run_parent_parser(out_root):
    run = argparse.ArgumentParser(add_help=False)
    run.add_argument("--round", type=round_arg, required=True)
    run.add_argument("--emulator", required=True)
    run.add_argument("--targets", required=True)
    run.add_argument("--jobs", type=int, default=24)
    run.add_argument("--timeout", type=float, default=60.0)
    run.add_argument("--mem", default="4G")
    run.add_argument("--mem-total", default="16G")
    run.add_argument("--log-max", default="2G")
    run.add_argument("--min-free-gb", type=float, default=30.0)
    run.add_argument("--api", default=DEFAULT_API)
    run.add_argument("--out-root", default=out_root)
    run.add_argument("--keep-exe-dir", action="store_true")
    return run


def add_run_parser(subparsers):
    run = subparsers.add_parser("run", parents=[run_parent_parser("lab/runs")], help="샘플을 상자 안에서 돌린다")
    run.set_defaults(func=cmd_run)


def per_sample_arg(text):
    try:
        value = int(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("per-sample must be an integer >= 1") from error
    if value < 1:
        raise argparse.ArgumentTypeError("per-sample must be an integer >= 1")
    return value


def add_explore_parser(subparsers):
    explore = subparsers.add_parser("explore", parents=[run_parent_parser("lab/runs/explore")],
                                    help="정책별 탐색 작업을 돌린다")
    explore.add_argument("--per-sample", type=per_sample_arg, default=1)
    explore.set_defaults(func=cmd_explore)


def add_targets_parser(subparsers):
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
    parser = argparse.ArgumentParser(description="Experiment round runner")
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
