#!/usr/bin/env python3
"""Check a registry and user-folder collection from the reference VM."""

import sys

sys.dont_write_bytecode = True

import argparse
import csv
import hashlib
import json
import os
import re

EXIT_OK, EXIT_CHECK, EXIT_ARGS = 0, 1, 2
TARGET_BUILD = "26100.9457"
ARCHIVE = "reg-users.tar.gz"
SHA_NAME = ARCHIVE + ".sha256"
SHA_LINE = re.compile(r"([0-9a-f]{64})  reg-users\.tar\.gz\n?")
REG_STEMS = ("machine_software", "machine_system", "machine_hardware", "user", "user_classes")
INNER_FILES = tuple(f"registry/{stem}.jsonl" for stem in REG_STEMS) + ("registry/excluded.jsonl", "disk/tree.csv")
KEY_FIELDS = {"key", "values", "link", "skipped", "denied"}
MARKS = ("link", "skipped", "denied")
VALUE_FIELDS = {"name", "type", "hex"}
HEX_RE = re.compile(r"(?:[0-9a-f]{2})*")
INT_RE = re.compile(r"-?[0-9]+")
EXCLUDED_KEY_FIELDS = {"kind", "key", "rule"}
EXCLUDED_VALUE_FIELDS = {"kind", "key", "name", "type", "size", "rule"}
TREE_HEADER = ["Path", "Kind", "Size", "Attributes", "LinkType", "Target"]
TREE_KINDS = ("dir", "file", "link", "skip", "denied")
IDENTITY_NEEDED = ("user_name", "user_sid", "user_profile", "computer_name")
UINT32_MAX = 0xFFFFFFFF
LINK_LIMIT = 8
SUBKEY_LIMIT = 50
HEX_LIMIT = 64
CHECK_LIMIT = 20
CHUNK = 1 << 20

REG_SZ, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ = 1, 2, 6, 7
REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}
NUMBER_TYPES = {4: (4, "little"), 5: (4, "big"), 11: (8, "little")}

REQUIRED_KEYS = (
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage",
    r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
    r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
    r"HKCU\Environment",
)
REQUIRED_DIRS = (r"AppData\Local\Temp", r"AppData\Roaming")

REPORT_KEYS = (
    (r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName", "226 T4 · S02 02"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\CCG", "226 T4 · S02 02"),
    (r"HKLM\SOFTWARE\Microsoft\Rpc", "226 T4 · S02 02"),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", "226 T14"),
    (r"HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider\Microsoft Enhanced RSA and AES Cryptographic Provider",
     "226 T14"),
    (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WUDF", "226 T14 · 224 02 seq 316"),
    (r"HKLM\SOFTWARE\Microsoft\AppModel\Lookaside\machine", "226 T14"),
    (r"HKLM\SOFTWARE\Microsoft\AppModel\Lookaside\user", "226 T14"),
    (r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
     "Src/nt/Registry.cpp:25"),
    (r"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Session Manager\Segment Heap", "Src/nt/Registry.cpp:30"),
    (r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\test.exe",
     "Src/nt/Registry.cpp:33"),
    (r"\Registry\MACHINE\System\CurrentControlSet\Control\SafeBoot\Option",
     "Src/nt/Registry.cpp:36 · Src/ntdll/LdrInit.cpp:403"),
    (r"\Registry\Machine\System\CurrentControlSet\Control\Srp\GP\DLL",
     "Src/nt/Registry.cpp:36 · Src/ntdll/LdrInit.cpp:405"),
    (r"\Registry\Machine\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers",
     "Src/nt/Registry.cpp:36 · Src/ntdll/LdrInit.cpp:407"),
    (r"\Registry\Machine\System\CurrentControlSet\Control\FileSystem", "Src/nt/Registry.cpp:39"),
    (r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager", "Src/nt/Registry.cpp:42"),
)


class ArgError(Exception):
    pass


def warn(message):
    print(message, file=sys.stderr, flush=True)


def fold(text):
    if text.isascii():
        return text.upper()
    return "".join(c.upper() if len(c.upper()) == 1 else c for c in text)


def safe(text):
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")


def cell(value):
    return safe(str(value)).replace("|", "\\|")


def table(head, rows):
    print("| " + " | ".join(head) + " |")
    print("|" + "---|" * len(head))
    for row in rows:
        print("| " + " | ".join(cell(value) for value in row) + " |")
    print()


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


class Checks:
    def __init__(self):
        self.count = 0
        self.per_where = {}

    def add(self, where, reason):
        self.count += 1
        seen = self.per_where.get(where, 0) + 1
        self.per_where[where] = seen
        if seen <= CHECK_LIMIT:
            warn(f"CHECK: {where}: {safe(reason)}")

    def finish(self):
        for where, seen in self.per_where.items():
            if seen > CHECK_LIMIT:
                warn(f"CHECK: {where}: ... and {seen - CHECK_LIMIT} more")


def bundle_folder(path):
    if not os.path.isdir(path):
        raise ArgError(f"not a folder: {path}")
    return path


def read_info(folder):
    path = os.path.join(folder, "info.txt")
    if not os.path.isfile(path):
        return None
    info = {}
    with open(path, encoding="utf-8-sig", errors="replace") as handle:
        for line in handle:
            name, sep, value = line.partition(":")
            if sep:
                info.setdefault(name.strip(), value.strip())
    return info


def read_identity(folder):
    path = os.path.join(folder, "identity.csv")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8-sig", newline="") as handle:
        return {row["Kind"]: row.get("Value") or "" for row in csv.DictReader(handle) if row.get("Kind")}


def file_stats(path):
    digest, size, lines, last = hashlib.sha256(), 0, 0, b"\n"
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
            lines += chunk.count(b"\n")
            last = chunk[-1:]
    return size, digest.hexdigest(), lines + (last != b"\n")


def csv_records(path):
    with open(path, encoding="utf-8-sig", newline="", errors="replace") as handle:
        return max(sum(1 for _ in csv.reader(handle)) - 1, 0)


def parse_line(raw):
    line = raw[:-1] if raw.endswith(b"\n") else raw
    if b"\r" in line:
        return None, "CR in line"
    try:
        obj = json.loads(line.decode("ascii"))
    except UnicodeDecodeError:
        return None, "not ASCII"
    except ValueError:
        return None, "not JSON"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    return obj, None


def iter_jsonl(path, where, checks):
    with open(path, "rb") as handle:
        for number, raw in enumerate(handle, 1):
            obj, reason = parse_line(raw)
            if reason is None:
                yield number, obj
            elif checks is not None:
                checks.add(where, f"line {number}: {reason}")


def reg_roots(sid):
    return {
        "machine_software": r"\Registry\Machine\SOFTWARE",
        "machine_system": r"\Registry\Machine\SYSTEM",
        "machine_hardware": r"\Registry\Machine\HARDWARE",
        "user": "\\Registry\\User\\" + sid,
        "user_classes": "\\Registry\\User\\" + sid + "_Classes",
    }


def under(path, root):
    folded, folded_root = fold(path), fold(root)
    return folded == folded_root or folded.startswith(folded_root + "\\")


def to_nt(text, sid):
    path = text.rstrip("\\")
    upper = path.upper()
    if upper.startswith("\\REGISTRY\\"):
        return path
    if upper.startswith("HKLM\\"):
        return "\\Registry\\Machine\\" + path[5:]
    if upper.startswith("HKU\\"):
        return "\\Registry\\User\\" + path[4:]
    if upper == "HKCU" or upper.startswith("HKCU\\"):
        return "\\Registry\\User\\" + sid + path[4:]
    raise ArgError(f"key path must start with \\Registry\\, HKLM\\, HKCU or HKU\\: {safe(text)}")


def record_of(obj):
    for mark in MARKS:
        if mark in obj:
            return mark, obj[mark], 0
    return None, None, len(obj["values"])


def find_blocker(index, path, root):
    current = path[:len(root)]
    record = index.get(fold(current))
    parts = path[len(root) + 1:].split("\\") if len(path) > len(root) else []
    for part in parts:
        if record is None or record[0] is not None:
            break
        current = current + "\\" + part
        record = index.get(fold(current))
    return current, record


def status_of(record, current, path):
    if record is None:
        return "없음"
    above = "" if len(current) == len(path) else " (조상)"
    if record[0] == "skipped":
        return f"건너뜀 {record[1]}{above}"
    if record[0] == "denied":
        return f"못 읽음 {record[1]}{above}"
    return "있음"


def resolve(lookup, path, roots):
    for follows in range(LINK_LIMIT + 1):
        root = next((r for r in roots if under(path, r)), None)
        if root is None:
            return "뿌리 밖", None, path, follows
        current, record = find_blocker(lookup(path, root), path, root)
        if record is None or record[0] != "link":
            return status_of(record, current, path), record, current, follows
        path = record[1] + path[len(current):]
    return "링크 고리", None, path, LINK_LIMIT


def check_build(info, checks):
    if info is None:
        checks.add("info.txt", "missing")
        return ""
    build = info.get("full_build", "")
    if build != TARGET_BUILD:
        checks.add("info.txt", f"full_build {build!r} is not {TARGET_BUILD}")
    return build


def check_archive(folder, checks):
    archive = os.path.join(folder, ARCHIVE)
    sha_path = os.path.join(folder, SHA_NAME)
    missing = [name for name, path in ((ARCHIVE, archive), (SHA_NAME, sha_path)) if not os.path.isfile(path)]
    if missing:
        return "건너뜀 (없음: " + ", ".join(missing) + ")"
    with open(sha_path, "rb") as handle:
        match = SHA_LINE.fullmatch(handle.read().decode("ascii", "replace"))
    if not match:
        checks.add(SHA_NAME, "line is not '<sha256>  reg-users.tar.gz'")
        return "다름"
    if match.group(1) != file_stats(archive)[1]:
        checks.add(SHA_NAME, "archive sha256 mismatch")
        return "다름"
    return "맞음"


def check_manifest_row(folder, row, checks, stats):
    rel = row.get("RelPath") or ""
    path = os.path.join(folder, *rel.split("/"))
    if not rel or not os.path.isfile(path):
        checks.add("manifest.csv", f"{rel}: file missing")
        return
    size, sha, lines = file_stats(path)
    if rel.endswith(".csv"):
        lines = csv_records(path)
    stats[rel] = (lines, size)
    want = (str(size), sha.upper(), str(lines))
    have = (row.get("Size"), (row.get("SHA256") or "").upper(), row.get("Rows"))
    for label, expected, got in zip(("Size", "SHA256", "Rows"), want, have):
        if expected != got:
            checks.add("manifest.csv", f"{rel}: {label} {got} != {expected}")


def check_manifest(folder, checks):
    path = os.path.join(folder, "manifest.csv")
    stats = {}
    if not os.path.isfile(path):
        checks.add("manifest.csv", "missing")
        return stats
    with open(path, encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        check_manifest_row(folder, row, checks, stats)
    listed = {row.get("RelPath") for row in rows}
    for rel in INNER_FILES:
        if rel not in listed:
            checks.add("manifest.csv", f"{rel} not listed")
    return stats


def check_identity(folder, checks):
    identity = read_identity(folder)
    if identity is None:
        checks.add("identity.csv", "missing")
        return {}
    for kind in IDENTITY_NEEDED:
        if not identity.get(kind):
            checks.add("identity.csv", f"{kind} missing")
    return identity


def values_reason(values):
    for value in values:
        if not isinstance(value, dict) or set(value) != VALUE_FIELDS:
            return "value fields are not name/type/hex"
        if not isinstance(value["name"], str):
            return "value name is not a string"
        if not is_int(value["type"]) or not 0 <= value["type"] <= UINT32_MAX:
            return "value type is not 0..0xFFFFFFFF"
        if not isinstance(value["hex"], str) or not HEX_RE.fullmatch(value["hex"]):
            return "value hex is not even-length lower-case hex"
    return None


def mark_reason(obj, mark):
    if mark == "link" and (not isinstance(obj["link"], str) or not obj["link"]):
        return "link is not a non-empty string"
    if mark == "skipped" and obj["skipped"] not in ("K1", "K2"):
        return "skipped is not K1/K2"
    if mark == "denied" and not is_int(obj["denied"]):
        return "denied is not an integer"
    return None


def line_reason(obj):
    extra = set(obj) - KEY_FIELDS
    if extra:
        return f"unknown field {sorted(extra)[0]}"
    if not isinstance(obj.get("key"), str) or not obj["key"]:
        return "key is not a string"
    if not isinstance(obj.get("values"), list):
        return "values is not a list"
    marks = [mark for mark in MARKS if mark in obj]
    if len(marks) > 1:
        return "more than one mark field"
    if marks and obj["values"]:
        return f"{marks[0]} key has values"
    return (mark_reason(obj, marks[0]) if marks else None) or values_reason(obj["values"])


def place_reason(key, root, first, index):
    folded = fold(key)
    if not under(key, root):
        return "key is not under the file root"
    if first and folded != fold(root):
        return "first line is not the root key"
    if folded in index:
        return "duplicate key (case-insensitive)"
    if first:
        return None
    parent = index.get(folded.rsplit("\\", 1)[0])
    if parent is None:
        return "parent key line not seen before"
    if parent[0] is not None:
        return f"child of a {parent[0]} key"
    return None


def scan_reg_file(folder, stem, root, index, checks):
    where = f"registry/{stem}.jsonl"
    path = os.path.join(folder, "registry", stem + ".jsonl")
    counts = dict.fromkeys(("keys", "values") + MARKS, 0)
    if not os.path.isfile(path):
        checks.add(where, "missing")
        return counts
    first = True
    for number, obj in iter_jsonl(path, where, checks):
        reason = line_reason(obj) or place_reason(obj["key"], root, first, index)
        first = False
        if reason:
            checks.add(where, f"line {number}: {reason}")
            continue
        record = index[fold(obj["key"])] = record_of(obj)
        counts["keys"] += 1
        counts[record[0] or "values"] += 1 if record[0] else record[2]
    if first and stem != "user_classes":
        checks.add(where, "empty file (no root key line)")
    return counts


def excluded_reason(obj):
    kind = obj.get("kind")
    if kind == "key":
        if set(obj) != EXCLUDED_KEY_FIELDS or obj["rule"] not in ("K1", "K2"):
            return "bad key line (kind, key, rule K1/K2)"
        return None if isinstance(obj["key"], str) else "key is not a string"
    if kind != "value":
        return "kind is not key/value"
    if set(obj) != EXCLUDED_VALUE_FIELDS or obj["rule"] != "V1":
        return "bad value line (kind, key, name, type, size, rule V1)"
    if not (isinstance(obj["key"], str) and isinstance(obj["name"], str)):
        return "key/name is not a string"
    if not (is_int(obj["type"]) and 0 <= obj["type"] <= UINT32_MAX and is_int(obj["size"]) and obj["size"] >= 0):
        return "type/size out of range"
    return None


def check_excluded(folder, checks):
    where = "registry/excluded.jsonl"
    path = os.path.join(folder, "registry", "excluded.jsonl")
    rules = dict.fromkeys(("K1", "K2", "V1"), 0)
    if not os.path.isfile(path):
        checks.add(where, "missing")
        return rules
    for number, obj in iter_jsonl(path, where, checks):
        reason = excluded_reason(obj)
        if reason:
            checks.add(where, f"line {number}: {reason}")
        else:
            rules[obj["rule"]] += 1
    return rules


def tree_row_reason(row):
    if len(row) != len(TREE_HEADER):
        return f"not {len(TREE_HEADER)} fields"
    if row[1] not in TREE_KINDS:
        return f"unknown Kind {row[1]!r}"
    if not (INT_RE.fullmatch(row[2]) and INT_RE.fullmatch(row[3])):
        return "Size/Attributes are not integers"
    return None


def scan_tree(folder, targets, program_data, checks):
    where = "disk/tree.csv"
    path = os.path.join(folder, "disk", "tree.csv")
    kinds, found, children = dict.fromkeys(TREE_KINDS, 0), {}, 0
    if not os.path.isfile(path):
        checks.add(where, "missing")
        return kinds, found, None
    with open(path, encoding="utf-8-sig", newline="", errors="replace") as handle:
        reader = csv.reader(handle)
        if next(reader, None) != TREE_HEADER:
            checks.add(where, "header is not " + ",".join(TREE_HEADER))
        for number, row in enumerate(reader, 2):
            reason = tree_row_reason(row)
            if reason:
                checks.add(where, f"row {number}: {reason}")
                continue
            kinds[row[1]] += 1
            folded = fold(row[0].rstrip("\\"))
            if folded in targets:
                found.setdefault(folded, row[1])
            children += program_data is not None and folded.rsplit("\\", 1)[0] == program_data
    return kinds, found, (children if program_data is not None else None)


def check_disk(folder, info, identity, checks):
    profile = identity.get("user_profile", "").rstrip("\\")
    windows = info.get("disk_root_windows", "").rstrip("\\")
    program_data = info.get("disk_root_program_data", "").rstrip("\\")
    targets = {fold(profile + "\\" + rel) for rel in REQUIRED_DIRS} | {fold(profile)} if profile else set()
    if windows:
        targets.add(fold(windows + "\\Temp"))
    kinds, found, children = scan_tree(folder, targets, fold(program_data) if program_data else None, checks)
    if profile and found.get(fold(profile)) != "dir":
        checks.add("disk/tree.csv", "user_profile is not a dir row")
    dirs = [(f"<user_profile>\\{rel}", found.get(fold(profile + "\\" + rel)) if profile else None)
            for rel in REQUIRED_DIRS]
    windows_temp = (found.get(fold(windows + "\\Temp"), "없음") if windows else "모름")
    return {"kinds": kinds, "dirs": dirs, "windows_temp": windows_temp,
            "program_data": "모름" if children is None else children}


def check_required(index, roots, sid, disk, checks):
    rows = []
    for text in REQUIRED_KEYS:
        status, _, _, follows = resolve(lambda path, root: index, to_nt(text, sid), roots)
        passed = status == "있음"
        if not passed:
            checks.add("required", f"{text}: not found as a plain key")
        rows.append((text, status, follows, "통과" if passed else "걸림"))
    for label, kind in disk["dirs"]:
        passed = kind == "dir"
        if not passed:
            checks.add("required", f"{label}: not a dir row")
        rows.append((label, kind or "없음", "", "통과" if passed else "걸림"))
    return rows


def report_rows(index, roots, sid):
    rows = []
    for text, source in REPORT_KEYS:
        status, record, _, follows = resolve(lambda path, root: index, to_nt(text, sid), roots)
        count = record[2] if status == "있음" else ""
        rows.append((text, source, status, follows, count))
    return rows


def print_counts(result):
    table(("칸", "값"), [("full_build", result["build"]), ("묶음 sha256", result["archive"]),
                       ("identity Kind", ", ".join(sorted(result["identity"])))])
    table(("파일", "줄", "바이트"),
          [(rel,) + result["stats"].get(rel, ("없음", "없음")) for rel in INNER_FILES])
    table(("뿌리", "키", "값", "링크", "건너뜀", "못 읽음"),
          [(stem,) + tuple(counts.values()) for stem, counts in result["reg"].items()])
    table(("뺀 것 규칙", "수"), list(result["rules"].items()))
    table(("tree Kind", "수"), list(result["disk"]["kinds"].items()))


def print_check(result, checks):
    print("# reg-users 묶음 검사\n")
    print_counts(result)
    print("## 반드시 있을 것 (7)\n")
    table(("대상", "상태", "링크", "판정"), result["required"])
    print("## 보고만 (8)\n")
    table(("키", "출처", "상태", "링크", "값 수"), result["report"])
    table(("폴더", "값"), [("<windows>\\Temp Kind", result["disk"]["windows_temp"]),
                         ("<program_data> 바로 아래 줄 수", result["disk"]["program_data"])])
    checks.finish()
    print("판정: 통과" if checks.count == 0 else f"판정: 걸림 (CHECK {checks.count})")


def cmd_check(args):
    folder = bundle_folder(args.folder)
    checks = Checks()
    info = read_info(folder)
    result = {"build": check_build(info, checks), "identity": check_identity(folder, checks)}
    result["archive"] = check_archive(folder, checks)
    result["stats"] = check_manifest(folder, checks)
    sid = result["identity"].get("user_sid", "")
    roots, index = reg_roots(sid), {}
    result["reg"] = {stem: scan_reg_file(folder, stem, roots[stem], index, checks) for stem in REG_STEMS}
    result["rules"] = check_excluded(folder, checks)
    result["disk"] = check_disk(folder, info or {}, result["identity"], checks)
    result["required"] = check_required(index, list(roots.values()), sid, result["disk"], checks)
    result["report"] = report_rows(index, list(roots.values()), sid)
    print_check(result, checks)
    return EXIT_CHECK if checks.count else EXIT_OK


class KeyFinder:
    def __init__(self, folder, roots):
        self.folder = folder
        self.files = {fold(root): stem for stem, root in roots.items()}
        self.lines, self.children = {}, []

    def __call__(self, path, root):
        target = fold(path)
        self.lines, self.children = {}, []
        file = os.path.join(self.folder, "registry", self.files[fold(root)] + ".jsonl")
        if os.path.isfile(file):
            for _, obj in iter_jsonl(file, None, None):
                self.take(obj, target)
        return {folded: record_of(obj) for folded, obj in self.lines.items()}

    def take(self, obj, target):
        if line_reason(obj):
            return
        folded = fold(obj["key"])
        if target == folded or target.startswith(folded + "\\"):
            self.lines[folded] = obj
        elif folded.rsplit("\\", 1)[0] == target:
            self.children.append(obj["key"])


def show_value(type_num, hex_text):
    try:
        data = bytes.fromhex(hex_text)
    except ValueError:
        return hex_text[:HEX_LIMIT]
    if type_num in (REG_SZ, REG_EXPAND_SZ, REG_LINK) and len(data) % 2 == 0:
        return data.decode("utf-16-le", "surrogatepass").rstrip("\0")
    if type_num == REG_MULTI_SZ and len(data) % 2 == 0:
        items = data.decode("utf-16-le", "surrogatepass").split("\0")
        while items and items[-1] == "":
            items.pop()
        return json.dumps(items, ensure_ascii=False)
    size, order = NUMBER_TYPES.get(type_num, (None, None))
    if size == len(data):
        number = int.from_bytes(data, order)
        return f"0x{number:0{size * 2}x} ({number})"
    tail = "..." if len(hex_text) > HEX_LIMIT else ""
    return f"{hex_text[:HEX_LIMIT]}{tail} ({len(data)} 바이트)"


def excluded_for(folder, key):
    path = os.path.join(folder, "registry", "excluded.jsonl")
    rows, target = [], fold(key)
    if os.path.isfile(path):
        for _, obj in iter_jsonl(path, None, None):
            if excluded_reason(obj) is None and fold(obj["key"]) == target:
                rows.append((obj["kind"], obj.get("name", ""), obj["rule"]))
    return rows


def print_key(folder, finder, current, follows):
    obj = finder.lines[fold(current)]
    print(f"키: {safe(obj['key'])}")
    print(f"따라간 링크: {follows}")
    mark = next((name for name in MARKS if name in obj), None)
    if mark:
        print(f"표시: {mark} {safe(str(obj[mark]))}")
    print()
    table(("이름", "종류", "값"), [(value["name"] or "(기본)", REG_TYPES.get(value["type"], f"0x{value['type']:x}"),
                                 show_value(value["type"], value["hex"])) for value in obj["values"]])
    print(f"하위 키: {len(finder.children)}")
    for child in finder.children[:SUBKEY_LIMIT]:
        leaf = child.rsplit("\\", 1)[-1]
        print(f"- {safe(leaf)}")
    excluded = excluded_for(folder, obj["key"])
    if excluded:
        print()
        table(("뺀 것", "이름", "규칙"), excluded)


def print_missing(finder, status, current, path):
    if status == "뿌리 밖":
        print(f"not in bundle: {safe(path)}")
    elif status == "링크 고리":
        print(f"link loop: {safe(path)}")
    else:
        print(f"not found: {safe(path)} ({status})")
        parent = current if status != "없음" else current.rsplit("\\", 1)[0]
        nearest = finder.lines.get(fold(parent))
        print(f"nearest: {safe(nearest['key'] if nearest else parent)}")
    return EXIT_CHECK


def cmd_key(args):
    folder = bundle_folder(args.folder)
    sid = (read_identity(folder) or {}).get("user_sid", "")
    if not sid:
        raise ArgError("identity.csv has no user_sid")
    roots = reg_roots(sid)
    path = to_nt(args.path, sid)
    finder = KeyFinder(folder, roots)
    status, record, current, follows = resolve(finder, path, list(roots.values()))
    if record is None or status.endswith("(조상)"):
        return print_missing(finder, status, current, path)
    print_key(folder, finder, current, follows)
    return EXIT_OK


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the VM registry and user folder bundle")
    subparsers = parser.add_subparsers(dest="command", required=True)
    check = subparsers.add_parser("check", help="묶음 검사")
    check.add_argument("folder")
    check.set_defaults(func=cmd_check)
    key = subparsers.add_parser("key", help="키 하나 찾기")
    key.add_argument("folder")
    key.add_argument("path")
    key.set_defaults(func=cmd_key)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ArgError as error:
        warn(f"ERROR: {error}")
        return EXIT_ARGS


if __name__ == "__main__":
    sys.exit(main())
