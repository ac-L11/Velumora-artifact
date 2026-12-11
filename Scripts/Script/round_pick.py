#!/usr/bin/env python3
"""처음 한 번 대상으로 열 skip 목록을 고른다.

쓰는 법:
  python3 -B Script/round_pick.py skip --round RR [--csv PATH] [--malware N|all] [--normal N|all] --out PATH
  python3 -B Script/round_pick.py x86 [--samples-root DIR] [--cap 3] [--max-mb 32] --out PATH
  python3 -B Script/round_pick.py normal [--samples-root DIR] [--windows-dir DIR] [--per-stratum 250] [--max-mb 128] --out PATH.csv
결과: sha256,set,subsystem,dotnet,gui_dll_imports 다섯 칸 · LF · (set, sha256) 차례.
계획 = _workspace/00_planner/331_first-targets.md.
· _workspace/00_planner/369b_x86-set.md (x86).
계획 = _workspace/00_planner/486_normal-pick.md.
"""
import sys

sys.dont_write_bytecode = True

import os

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse
import csv
import io
import re
import struct
import collections
import round_classify as rc
import round_runner

# [추측] 도구 규칙 — D70 GUI DLL 직접 import skip · D151 풀기 (331)
SKIP_REASON = "GUI DLL import"
X86_SET = "malware_x86"
X86_LIST = round_runner.SET_LISTS[X86_SET]
# D70 GUI DLL 일곱 (decisions_archive.md:574) · 결과 CSV gui_dll_imports 차례 — [추측] 도구 규칙 (369b)
GUI_DLLS = ("user32.dll", "gdi32.dll", "win32u.dll", "comctl32.dll", "gdiplus.dll", "uxtheme.dll", "dwmapi.dll")
# [추측] 도구 규칙 — D390 · D391 (486)
NORMAL_SET = "normal"
NORMAL_LIST = round_runner.SET_LISTS[NORMAL_SET]
NORMAL_SOURCE = "scoop"
NORMAL_REASONS = ("source", "duplicate", "not_pe", "machine", "dll", "subsystem",
                  "imports_unreadable", "dotnet", "service", "missing_dll", "missing_delay_dll", "too_big")
NORMAL_STRATA = (("x64", "gui"), ("x64", "cui"), ("x86", "gui"), ("x86", "cui"))
NORMAL_COLUMNS = rc.FIRST_COLUMNS + ("machine", "package", "path")
SERVICE_IMPORTS = frozenset(("StartServiceCtrlDispatcherA", "StartServiceCtrlDispatcherW"))
API_SET_PREFIXES = ("api-", "ext-")


def normal_metadata(folder):
    """정상 목록 전체를 검사하고 sha·경로 차례로 돌려준다."""
    with open(os.path.join(folder, NORMAL_LIST), encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        for name in ("sha256", "package_sha256", "source", "package", "sample_path"):
            if name not in (reader.fieldnames or ()):
                raise rc.ApplyInputError(f"list: no column {name}")
        rows = list(reader)
    for row in rows:
        if not rc.SHA_RE.fullmatch(row["sha256"] or ""):
            raise rc.ApplyInputError("list: bad sha256")
        round_runner.list_sample_path(row["sample_path"])
    return sorted(rows, key=lambda row: (row["sha256"], row["sample_path"]))


def normal_name(fd, rva, sections, size):
    """끝 표식이 있는 import 이름을 읽는다."""
    data = os.pread(fd, size, rva_offset(rva, sections))
    if b"\0" not in data:
        raise ValueError("unterminated import name")
    return data.split(b"\0", 1)[0].decode("latin-1")


def normal_thunks(fd, rva, sections, wide):
    """서수 import를 건너뛰고 이름 import를 모은다."""
    names = set()
    size, form, ordinal = (8, "<Q", 1 << 63) if wide else (4, "<I", 1 << 31)
    if not rva:
        raise ValueError("missing import thunk table")
    for index in range(4096):
        data = os.pread(fd, size, rva_offset(rva + index * size, sections))
        if len(data) != size:
            raise ValueError("short import thunk")
        value = struct.unpack(form, data)[0]
        if not value:
            return names
        if not value & ordinal:
            # [추측] 도구 규칙 — 02 (486): C++ 꾸민 이름은 128 B 를 넘음 (실데이터 164)
            names.add(normal_name(fd, (value & 0x7fffffff) + 2, sections, 4096))
    raise ValueError("too many import thunks")


# MS Learn PE Format 참고 — import 서술자 20 B · 지연 로드 표 32 B · dir 13 · 14 · ImageBase
def normal_static_imports(fd, rva, sections, wide):
    """정적 DLL과 함수 이름을 각각 모은다."""
    dlls, names = set(), set()
    if not rva:
        return dlls, names
    for index in range(1024):
        data = os.pread(fd, 20, rva_offset(rva + index * 20, sections))
        if len(data) != 20:
            raise ValueError("short import descriptor")
        oft, _, _, name, ft = struct.unpack("<IIIII", data)
        if not name:
            return dlls, names
        dlls.add(normal_name(fd, name, sections, 256).lower())
        names.update(normal_thunks(fd, oft or ft, sections, wide))
    raise ValueError("too many import descriptors")


def normal_delay_imports(fd, rva, sections, image_base):
    """지연 DLL을 읽고 확장자가 없는 이름을 정규화한다."""
    dlls = set()
    if not rva:
        return dlls
    for index in range(256):
        data = os.pread(fd, 32, rva_offset(rva + index * 32, sections))
        if len(data) != 32:
            raise ValueError("short delay descriptor")
        attributes, name = struct.unpack_from("<II", data)
        if not name:
            return dlls
        # [추측] 도구 규칙 — 00 어림 (486): Attributes bit0 0 이면 옛 VA 꼴
        if not attributes & 1:
            name -= image_base
        dll = normal_name(fd, name, sections, 256).lower()
        dlls.add(dll if "." in dll else dll + ".dll")
    raise ValueError("too many delay descriptors")


def normal_imports(fd, header):
    """구역 표와 아키텍처를 읽어 정적·지연 import를 모은다."""
    _, _, _, _, offset, nsec, optsz, pe, directory, nrva = header
    data = os.pread(fd, nsec * 40, offset + 24 + optsz)
    if len(data) != nsec * 40:
        raise ValueError("short section table")
    sections = [struct.unpack_from("<IIII", data, i * 40 + 8) for i in range(nsec)]
    wide = struct.unpack_from("<H", pe, 24)[0] != 0x10b
    base = struct.unpack_from("<Q" if wide else "<I", pe, 48 if wide else 52)[0]
    static_rva = struct.unpack_from("<I", pe, directory + 8)[0] if nrva > 1 else 0
    delay_rva = struct.unpack_from("<I", pe, directory + 13 * 8)[0] if nrva > 13 else 0
    dlls, names = normal_static_imports(fd, static_rva, sections, wide)
    return dlls, names, normal_delay_imports(fd, delay_rva, sections, base)


def normal_pe_reason(fd, header, dumps, max_mb):
    """PE 하나의 첫 제외 사유와 없는 DLL을 돌려준다."""
    if header is None:
        return "not_pe", set(), set()
    machine, chars, subsystem, dotnet = header[:4]
    for failed, reason in ((machine not in dumps, "machine"), (chars & 0x2000, "dll"),
                           (subsystem not in (2, 3), "subsystem")):
        if failed:
            return reason, set(), set()
    try:
        dlls, names, delayed = normal_imports(fd, header)
    except (ValueError, struct.error):
        return "imports_unreadable", set(), set()
    missing = {dll for dll in dlls if not dll.startswith(API_SET_PREFIXES) and dll not in dumps[machine]}
    missing_delay = {dll for dll in delayed if not dll.startswith(API_SET_PREFIXES) and dll not in dumps[machine]}
    for failed, reason in ((dotnet, "dotnet"), (names & SERVICE_IMPORTS, "service"),
                           (missing, "missing_dll"), (missing_delay, "missing_delay_dll"),
                           (os.fstat(fd).st_size > max_mb * 2**20, "too_big")):
        if failed:
            return reason, missing if reason == "missing_dll" else set(), dlls
    return None, set(), dlls


def normal_candidates(args, folder, rows, dumps):
    """source를 지난 sha만 중복으로 세고 남는 PE 속성을 모은다."""
    seen, left, reasons, missing = set(), [], collections.Counter(), collections.Counter()
    for row in rows:
        sha = row["sha256"]
        reason = "source" if row["source"] != NORMAL_SOURCE else "duplicate" if sha in seen else None
        if reason:
            reasons[reason] += 1
            continue
        seen.add(sha)
        fd = os.open(os.path.join(folder, row["sample_path"]), os.O_RDONLY | os.O_CLOEXEC)
        try:
            header = pe_header(fd)
            reason, absent, dlls = normal_pe_reason(fd, header, dumps, args.max_mb)
        finally:
            os.close(fd)
        if reason:
            reasons[reason] += 1
            missing.update(absent)
            continue
        left.append((sha, row["package_sha256"], "x64" if header[0] == 0x8664 else "x86",
                     "gui" if header[2] == 2 else "cui", ";".join(n for n in GUI_DLLS if n in dlls),
                     row["package"], row["sample_path"]))
    return left, reasons, missing


def normal_select(left, count):
    """꾸러미당 sha가 가장 작은 하나를 남긴 뒤 칸별 앞부분을 고른다."""
    packages = {}
    for row in left:
        packages.setdefault(row[1], row)
    strata = {key: [] for key in NORMAL_STRATA}
    for row in packages.values():
        strata[row[2:4]].append(row)
    for key, rows in strata.items():
        if len(rows) < count:
            print(f"round_pick: stratum {' '.join(key)} has {len(rows)} < {count}, nothing written", file=sys.stderr)
            return None, strata
    return sorted(row for rows in strata.values() for row in rows[:count]), strata


def normal_markdown(args, rows, left, strata, picked, reasons, missing):
    """시각·출력 경로 없이 결정적인 선택 근거를 만든다."""
    after = sum(map(len, strata.values()))
    lines = ["# 정상 고정 목록 고르기", "",
             f"명령: `round_pick.py normal --samples-root {args.samples_root} --windows-dir {args.windows_dir} "
             f"--per-stratum {args.per_stratum} --max-mb {args.max_mb}`", "",
             f"입력 줄 {len(rows)} · 고유 sha256 {len({row['sha256'] for row in rows})}", "",
             "| 까닭 | 뺀 줄 |", "|---|---:|"]
    lines += [f"| {reason} | {reasons[reason]} |" for reason in NORMAL_REASONS]
    lines += ["", f"남음 {len(left)} · 꾸러미당 하나 뒤 {after}", "",
              "| 칸 | 있음 | 고름 |", "|---|---:|---:|"]
    lines += [f"| {' '.join(key)} | {len(strata[key])} | {args.per_stratum} |" for key in NORMAL_STRATA]
    lines += ["", f"고름 {len(picked)}", "",
              "## 덤프에 없는 정적 import DLL (위 20 · 까닭 missing_dll 샘플)", "",
              "| DLL | 샘플 |", "|---|---:|"]
    lines += [f"| {name} | {count} |" for name, count in sorted(missing.items(), key=lambda p: (-p[1], p[0]))[:20]]
    return "\n".join(lines) + "\n"


def normal_output(args, folder, rows, left, strata, picked, reasons, missing):
    """선택 파일의 sha를 재검사한 뒤 CSV와 설명을 쓴다."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(NORMAL_COLUMNS)
    for sha, _, machine, subsystem, imports, package, path in picked:
        if round_runner.file_sha256(os.path.join(folder, path)) != sha:
            raise rc.ApplyInputError(f"sha256 differs: {path}")
        writer.writerow([sha, NORMAL_SET, subsystem, "0", imports, machine, package, path])
    markdown = normal_markdown(args, rows, left, strata, picked, reasons, missing)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    rc.write_text_atomic(args.out, buffer.getvalue())
    rc.write_text_atomic(args.out[:-4] + ".md", markdown)
    counts = " · ".join(f"{' '.join(key)} {args.per_stratum}" for key in NORMAL_STRATA)
    print(f"picked normal {len(picked)} ({counts}) from rows {len(rows)} "
          f"(left {len(left)} · one per package {sum(map(len, strata.values()))}) → {args.out}")


def cmd_normal(args):
    """정상 고정 목록을 모든 검사 뒤에만 새로 쓴다."""
    try:
        if not args.out.endswith(".csv") or args.per_stratum < 1 or args.max_mb < 1:
            raise rc.ApplyInputError("out must end in .csv; per-stratum and max-mb must be positive")
        for path in (args.out, args.out[:-4] + ".md"):
            if os.path.lexists(path):
                raise rc.ApplyInputError(f"output already exists: {path}")
        dumps = {machine: {name.lower() for name in os.listdir(os.path.join(args.windows_dir, directory))}
                 for machine, directory in ((0x8664, "System32"), (0x14c, "SysWOW64"))}
        folder = os.path.join(args.samples_root, round_runner.SET_DIRS[NORMAL_SET])
        rows = normal_metadata(folder)
        left, reasons, missing = normal_candidates(args, folder, rows, dumps)
        picked, strata = normal_select(left, args.per_stratum)
        if picked is None:
            return 1
        normal_output(args, folder, rows, left, strata, picked, reasons, missing)
        return 0
    except (ValueError, rc.ApplyInputError, OSError) as error:
        print(f"round_pick: {error}", file=sys.stderr)
        return 2


def add_normal_parser(subparsers):
    """정상 목록 선택의 기본값을 등록한다."""
    normal = subparsers.add_parser("normal", help="정상 exe를 기계·subsystem별로 고른다")
    normal.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    normal.add_argument("--windows-dir", default="ms/bin/win11-24H2-26100.9457-full/WINDOWS")
    normal.add_argument("--per-stratum", type=int, default=250)
    normal.add_argument("--max-mb", type=int, default=128)
    normal.add_argument("--out", required=True)
    normal.set_defaults(func=cmd_normal)


def x86_metadata(folder):
    """목록의 필수 칸과 sha를 모두 검사한다."""
    with open(os.path.join(folder, X86_LIST), encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        for name in ("sha256", "categories", "signature"):
            if name not in (reader.fieldnames or ()):
                raise rc.ApplyInputError(f"list: no column {name}")
        rows = list(reader)
    for row in rows:
        if not rc.SHA_RE.fullmatch(row["sha256"] or ""):
            raise rc.ApplyInputError("list: bad sha256")
    return sorted(rows, key=lambda row: row["sha256"])


def pe_header(fd):
    """hdr2.py와 같은 길이의 PE 머리에서 선택 조건을 읽는다."""
    # MS Learn PE Format 참고 — 05 hdr2.py:11~30 과 같은 바이트 수·조건.
    head = os.pread(fd, 4096, 0)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", head, 0x3c)[0]
    pe = head[offset:offset + 0x108] if offset + 0x108 <= len(head) else os.pread(fd, 0x108, offset)
    if len(pe) < 0x78 or pe[:4] != b"PE\0\0":
        return None
    machine, nsec = struct.unpack_from("<HH", pe, 4)
    optsz, chars = struct.unpack_from("<HH", pe, 20)
    magic = struct.unpack_from("<H", pe, 24)[0]
    subsystem = struct.unpack_from("<H", pe, 24 + 68)[0]
    directory = 24 + (96 if magic == 0x10b else 112)
    nrva = struct.unpack_from("<I", pe, directory - 4)[0] if len(pe) >= directory else 0
    dotnet = nrva > 14 and len(pe) >= directory + 15 * 8
    dotnet = bool(dotnet and struct.unpack_from("<I", pe, directory + 14 * 8)[0])
    return machine, chars, subsystem, dotnet, offset, nsec, optsz, pe, directory, nrva


def rva_offset(rva, sections):
    """RVA를 첫 일치 구역의 파일 위치로 바꾼다."""
    # MS Learn PE Format 참고 — 구역 표의 크기·주소·파일 위치.
    for virtual_size, address, raw_size, raw in sections:
        if address <= rva < address + max(virtual_size, raw_size):
            return raw + rva - address
    raise ValueError("RVA outside sections")


def import_names(fd, rva, sections):
    """import 서술자와 DLL 이름만 읽고 끝 표식을 확인한다."""
    names = set()
    # MS Learn PE Format 참고 — 서술자 20 B, Name +12.
    for index in range(1024):  # [추측] 도구 규칙 (369b): 서술자 상한.
        data = os.pread(fd, 20, rva_offset(rva + index * 20, sections))
        if len(data) != 20:
            raise ValueError("short import descriptor")
        name = struct.unpack_from("<I", data, 12)[0]
        if not name:
            return names
        data = os.pread(fd, 256, rva_offset(name, sections))
        if len(data) != 256 or b"\0" not in data:
            raise ValueError("short import name")
        names.add(data.split(b"\0", 1)[0].decode("latin-1").lower())
    raise ValueError("too many import descriptors")


def gui_imports(fd, header):
    """읽을 수 없는 import는 빈칸과 실패 셈으로 돌려준다."""
    _, _, _, _, offset, nsec, optsz, pe, directory, nrva = header
    if nrva <= 1 or len(pe) < directory + 16:
        return "", False
    rva = struct.unpack_from("<I", pe, directory + 8)[0]
    if not rva:
        return "", False
    try:
        # MS Learn PE Format 참고 — 구역 표는 선택 헤더 바로 뒤, 40 B씩.
        data = os.pread(fd, nsec * 40, offset + 24 + optsz)
        if len(data) != nsec * 40:
            raise ValueError("short section table")
        sections = [struct.unpack_from("<IIII", data, i * 40 + 8) for i in range(nsec)]
        names = import_names(fd, rva, sections)
        return ";".join(name for name in GUI_DLLS if name in names), False
    except ValueError:
        return "", True


def pick_x86(args, folder):
    """sha 순으로 크기와 가족별 상한을 적용하고 고른 줄의 import만 읽는다."""
    seen, picked = collections.Counter(), []
    total = over = unreadable = 0
    for row in x86_metadata(folder):
        fd = os.open(os.path.join(folder, "samples", row["sha256"] + ".exe"), os.O_RDONLY | os.O_CLOEXEC)
        try:
            size, header = os.fstat(fd).st_size, pe_header(fd)
            if header is None or header[0] != 0x14c or header[1] & 0x2000 or header[2] not in (2, 3):
                continue
            total += 1
            if size > args.max_mb * 2**20:
                over += 1
                continue
            # [추측] 도구 규칙 — D170 · 05 366 기준 ① ~ ③.
            key = (row["categories"].split(";")[0], row["signature"], header[3])
            if seen[key] >= args.cap:
                continue
            seen[key] += 1
            imports, failed = gui_imports(fd, header)
            unreadable += failed
            picked.append([row["sha256"], X86_SET, "gui" if header[2] == 2 else "cui",
                           "1" if header[3] else "0", imports])
        finally:
            os.close(fd)
    return picked, total, over, unreadable


def cmd_x86(args):
    """모든 검사를 마친 뒤 x86 첫 회차 목록을 쓴다."""
    try:
        if os.path.lexists(args.out):
            raise rc.ApplyInputError(f"output already exists: {args.out}")
        if args.cap < 1 or args.max_mb < 1:
            raise rc.ApplyInputError("cap and max-mb must be positive")
        folder = os.path.join(args.samples_root, round_runner.SET_DIRS[X86_SET])
        picked, total, over, unreadable = pick_x86(args, folder)
        if not picked:
            print("round_pick: no x86 rows selected, nothing written", file=sys.stderr)
            return 1
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(rc.FIRST_COLUMNS)
        writer.writerows(picked)
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        rc.write_text_atomic(args.out, buffer.getvalue())
        net = sum(row[3] == "1" for row in picked)
        cui = sum(row[2] == "cui" for row in picked)
        print(f"picked x86 {len(picked)} (.NET {net} / CUI {cui}) from x86 exe {total} "
              f"(over {args.max_mb} MiB {over} · imports unreadable {unreadable}) → {args.out}")
        return 0
    except (ValueError, rc.ApplyInputError, OSError) as error:
        print(f"round_pick: {error}", file=sys.stderr)
        return 2


def pick_count(text):
    """개수 글을 검사한다. all 은 자르지 않는다."""
    if text == "all":
        return None
    if not re.fullmatch(r"[0-9]+", text):
        raise rc.ApplyInputError(f"count must be a nonnegative integer or all: {text!r}")
    return int(text)


def skip_candidates(args):
    """쓰기 전에 회차·경로·머리를 검사하고 set 별 후보를 모은다."""
    # [추측] 도구 규칙 — D151 (331)
    if int(args.round) < 2:
        raise rc.ApplyInputError("skip needs round 02 or later")
    if os.path.lexists(args.out):
        raise rc.ApplyInputError(f"output already exists: {args.out}")
    names = rc.round_names(args.round)
    result = rc.load_result(args.csv, (*rc.FIRST_COLUMNS, names["prev"], names["prev_note"]))
    if names["value"] in result["rows"][0]:
        raise rc.ApplyInputError(f"column {names['value']} already exists")
    col = result["col"]
    candidates = {name: [] for name in ("malware", "normal")}
    for fields in result["rows"][1:]:
        name = fields[col["set"]]
        if (name in candidates and fields[col[names["prev"]]] == "skip"
                and fields[col[names["prev_note"]]] == SKIP_REASON):
            candidates[name].append([fields[col[key]] for key in rc.FIRST_COLUMNS])
    return {name: sorted(rows, key=lambda row: row[0]) for name, rows in candidates.items()}


def cmd_skip(args):
    """후보를 결정적으로 고르고 모든 검사를 지난 뒤에만 쓴다."""
    try:
        counts = {name: pick_count(getattr(args, name)) for name in ("malware", "normal")}
        candidates = skip_candidates(args)
        picked = {name: rows[:counts[name]] for name, rows in candidates.items()}
        if not any(picked.values()):
            print("round_pick: no skip rows selected, nothing written", file=sys.stderr)
            return 1
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(rc.FIRST_COLUMNS)
        for name in sorted(picked):
            writer.writerows(picked[name])
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        rc.write_text_atomic(args.out, buffer.getvalue())
        print(f"picked skip r{args.round}: malware {len(picked['malware'])} / normal {len(picked['normal'])} "
              f"(candidates malware {len(candidates['malware'])} / normal {len(candidates['normal'])}) → {args.out}")
        return 0
    except (ValueError, rc.ApplyInputError, OSError) as error:
        print(f"round_pick: {error}", file=sys.stderr)
        return 2


def main(argv=None):
    """skip·x86·normal 하위 명령의 인자를 읽는다."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_normal_parser(subparsers)
    picker = subparsers.add_parser("skip", help="전 회차 GUI import skip 을 고른다")
    picker.add_argument("--round", type=round_runner.round_arg, required=True)
    picker.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    picker.add_argument("--malware", default="0")
    picker.add_argument("--normal", default="0")
    picker.add_argument("--out", required=True)
    picker.set_defaults(func=cmd_skip)
    x86 = subparsers.add_parser("x86", help="x86 exe의 첫 회차 대상을 고른다")
    x86.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    x86.add_argument("--cap", type=int, default=3)
    x86.add_argument("--max-mb", type=int, default=32)
    x86.add_argument("--out", required=True)
    x86.set_defaults(func=cmd_x86)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
