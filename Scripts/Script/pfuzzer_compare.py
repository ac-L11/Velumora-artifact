#!/usr/bin/env python3
"""PFUZZER 견주기: (가) anon 포함 · (나) 확장 낱말 · (다) syscall (428b · 428c · 452 · 466 · 467a · D271 · D317 · D337 · D360 · D361)."""

import argparse
import concurrent.futures
import csv
from html.parser import HTMLParser
import json
import multiprocessing
import os
import re
import sys
import zipfile
import zlib

import explore_fuzz
import round_classify
import round_runner

# [추측] 도구 규칙 — D267 · 422: notes의 돌아갈 주소 아래 16비트와 맞춘다.
OFFSET_MASK = 0xFFFF
# winnt.h: KEY_SET_VALUE 0x2 · KEY_CREATE_SUB_KEY 0x4 · MAXIMUM_ALLOWED 0x02000000
# GENERIC_ALL 0x10000000 · GENERIC_WRITE 0x40000000
KEY_WRITE_ACCESS = 0x52000006
NO_CATEGORY = "(범주 없음)"
# 485b — WER 알아보기용 NtCreateUserProcess
LINE_FILTER = re.compile(rb'"ev":"(?:run_start|image_map|api_call)"|"name":"Nt(?:CreateKey|OpenKey|CreateUserProcess)')
SHA = re.compile(r"[0-9a-f]{64}")
FIELDS = ("sha256,year,family,category,group,their_base,their_fuzz,our_api_lines,our_base,base_both,"
          "base_theirs_only,base_ours_only,fuzz_in_our_base,explore_runs,our_explore_new,fuzz_both,"
          "fuzz_theirs_only,explore_ours_only").split(",")
NEW_FIELDS = ("base_anon", "ext_base", "ext_explore_new", "sys_base", "sys_explore_new", "sys_os")
# [추측] 도구 규칙 — D337 · 452: InTraceLabels.md "Phase 1 - Trace ending".
# HowToInterpretALog.md "Phase 1" Note: 시간 묶음 · PFUZZER 논문 3.4: cpuid.
ZIP_CHUNK = 16 << 20
ENV_KINDS = {"TimeQueryAPIs": "group", "TimeDelayAPIs": "group", "CPUID": "insn"}
ENV_FIELDS = ("env_their", "env_group", "env_hit", "env_name_only")
PERS_FIELDS = ("pers_restored", "pers_restored_hit")
STANDING_FIELDS = ("sha256", "standing", "ours_total", "theirs_total", "tune",
                   "standing_copy", "ours_total_copy", "copy_runs",
                   "standing_fold", "ours_total_fold", "theirs_total_fold")
# [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 3375.
# Src/nt/ApiTrace.cpp:251-258 — 복사 API의 원본·대상 경로 칸.
COPY_APIS = {"CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW"}
COMPARE_CONTEXT = None
# [추측] 도구 규칙 — D360 · 464: 464 "그들 규칙 되짚기" 1,066 / 1,077.
KEY_RECORD = re.compile(rb"Registry key name: ([^\r\n]*)")
THEIR_PERS = re.compile(r"\\currentversion\\(?:run|explorer)|winlogon|image file execution options", re.IGNORECASE)
IOC_RECORD = re.compile(rb"\n\tIoC APIs: (\S+) @ ")
FUZZ_RECORD = re.compile(rb"\n\[\*\] To fuzz: ([^\n]*)")
END_RECORD = re.compile(rb"\n\[\*\] Run terminated")
ITER_RECORD = re.compile(rb"\n\[\*\] P[12]-iteration: ")
# [추측] 도구 규칙 — D431 · 499: 기록 e4170178c833 it 1 NtClose @ 316B764.
# pfuzzer/samples/legend/InTraceLabels.md:42·127·133·150·156 @ <return-address>.
# Logging Unsupported Api도 문서 밖에서 같은 꼴로 기록된다.
SPOT_RECORD = re.compile(rb"\n(?:\[\*\] P[12]-iteration: |(?:\[\*\] (?:New IoC Api|Logging Unsupported Api|New Evasive API|Now Fuzzing Api|Phase1 for Api)|\tIoC APIs): (\S+) @ ([0-9A-Fa-f]+)\b)")
FOLD_NEAR = 0x10000
# [추측] 도구 규칙 — D271 · 428: 표에 있는 자기 프로세스·스레드 손잡이만 거른다.
SELF_HANDLES = {0, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE}
HANDLE_INDEX = {
    "NtAllocateVirtualMemory": 0,  # [정적] semantics NtAllocateVirtualMemory
    "NtFreeVirtualMemory": 0,  # [정적] semantics NtFreeVirtualMemory
    "NtProtectVirtualMemory": 0,  # [정적] semantics NtProtectVirtualMemory
    "NtReadVirtualMemory": 0,  # [정적] semantics NtReadVirtualMemory
    "NtWriteVirtualMemory": 0,  # [정적] semantics NtWriteVirtualMemory
    "NtUnmapViewOfSection": 0,  # [정적] semantics NtUnmapViewOfSection
    "NtUnmapViewOfSectionEx": 0,  # [정적] semantics NtUnmapViewOfSectionEx
    "NtTerminateProcess": 0,  # [정적] semantics NtTerminateProcess
    "NtMapViewOfSection": 1,  # [정적] semantics NtMapViewOfSection
    "NtCreateThread": 3,  # [정적] semantics NtCreateThread
    "NtCreateThreadEx": 3,  # [정적] semantics NtCreateThreadEx
    "NtGetContextThread": 0,  # [정적] semantics NtGetContextThread
    "NtSetContextThread": 0,  # [정적] semantics NtSetContextThread
    "NtSuspendThread": 0,  # [정적] semantics NtSuspendThread
    "NtResumeThread": 0,  # [정적] semantics NtResumeThread
    "NtQueueApcThread": 0,  # [정적] semantics NtQueueApcThread
    "NtTerminateThread": 0,  # [정적] semantics NtTerminateThread
}
RETURN_CALL = re.compile(rb'"call":(\d+)')
# [추측] 도구 규칙 — D271 · 428c
# .dll .mui .mun: PE·자원 이미지 (internals 수집 SystemResources/*.mun·ko-KR/*.dll.mui 머리 MZ).
# .nls: [정적] run164 locale.nls · [관찰] run117 C_949.NLS·l_intl.nls.
# .manifest: SxS (r01 1962e1ad21af seq 3945 CreateActCtxW). .exe·\Device\는 남긴다.
OS_FILE_EXT = (".dll", ".mui", ".mun", ".nls", ".manifest")
CLASS_KEEP = {
    # [정적] semantics NtQueryInformationProcess :36-37 #1·#2, :73·76·77.
    # PEtri rules/behavior/anti-analysis/check-processdebugport.yml·check-for-process-debug-object.yml·check-processdebugflags.yml.
    "NtQueryInformationProcess": (1, {7, 0x1E, 0x1F}, True),
    # [정적] semantics NtSetInformationThread :37-38·76 · PEtri hide-thread-from-debugger.yml.
    "NtSetInformationThread": (1, {0x11}, True),
    # [정적] semantics NtSetInformationFile :42 #5, :67-69·75.
    # PEtri adapters/cape_report.py:734-742 · engine/derivations.py:662 _file_information_change.
    "NtSetInformationFile": (4, {4, 10, 13, 64, 65}, False),
}


def vocabulary(names, keys, api_names=(), sys_names=(), env_names=()):
    """정확 이름·확장 낱말·syscall 이름과 줄 거름을 묶는다."""
    # [추측] 도구 규칙 — D271 · 428: Nt/Zw API 이름은 syscall 낱말에도 넣는다.
    api_names, sys_names = set(api_names), set(sys_names)
    layer = sys_names.copy()
    for name in names | api_names:
        if name.startswith(("Nt", "Zw")):
            sys_names.add("Nt" + name[2:])
    pattern = LINE_FILTER.pattern + rb'|"ev":"api_ret"'
    if sys_names:
        pattern += rb'|"name":"(?:' + b"|".join(re.escape(n.encode()) for n in sorted(sys_names)) + rb')"'
    return dict(names=names, keys=keys, restore={}, ext={n.casefold() for n in names | api_names},
                sys=sys_names, layer=layer, env=set(env_names) - ENV_KINDS.keys(),
                added=len({n.casefold() for n in api_names} - {n.casefold() for n in names}),
                filter=re.compile(pattern))


def read_vocab(path, names, keys, ioc=(), env=()):
    """머리를 검사하고 TSV의 API와 syscall 이름을 읽는다."""
    with open(path, encoding="utf-8") as file:
        if not file.readline().startswith("name\tlayer"):
            raise ValueError("invalid vocab header")
        file.seek(0)
        rows = list(csv.DictReader(file, delimiter="\t"))
    apis, ioc = {r["name"] for r in rows if r["layer"] == "api"}, set(ioc)
    result = vocabulary(names, keys, apis | ioc,
                        {r["name"] for r in rows if r["layer"] == "syscall"}, env)
    result["ioc"] = (len(ioc), len(ioc - names),
                     len({n.casefold() for n in ioc} - {n.casefold() for n in names | apis}))
    return result


def empty_record():
    """읽지 못한 기록 대신 빈 집합을 준비한다."""
    return dict(status="none", base=set(), names=set(), ioc=set(), keys=set(), moving=set())


def close_run(record):
    """비지 않은 실행 자리 집합을 중복 없이 닫는다."""
    if record["spots"]:
        record["runs"].setdefault(frozenset(record["spots"]), None)
    record["spots"] = set()


def record_spots(body, record):
    """실행 경계와 API의 전체 돌아갈 주소를 모은다."""
    for match in SPOT_RECORD.finditer(body):
        if match[1] is None:
            close_run(record)
        else:
            record["spots"].add((match[1].decode("utf-8", errors="replace"), int(match[2], 16)))


def pair_moving(left, right):
    """두 실행에서 함께 옮겨진 자리만 고른다."""
    only_left, only_right = left - right, right - left
    support, chosen, moving = {}, [], set()
    for name, x in only_left:
        for other, y in only_right:
            if name == other:
                support[y - x] = support.get(y - x, 0) + 1
    # [추측] 도구 규칙 — D431 · 499: 기록 03cb3d7b01f2 it 10 ↔ 12.
    # [관찰] 기록 03cb3d7b01f2 it 10 ↔ 12 (0xD0000 옆 0xD00F8).
    # [관찰] 기록 d12ffa8f2fd4 it 9 ↔ 4 (0x40000): 64 KB 배수는 남긴다.
    for delta in sorted(support, key=lambda d: (-support[d], d)):
        if support[delta] < 2:
            break
        if any(abs(delta - old) < FOLD_NEAR for old in chosen):
            continue
        chosen.append(delta)
        if delta & OFFSET_MASK and abs(delta) >= FOLD_NEAR:
            for name, x in only_left:
                if (name, x + delta) in only_right:
                    moving.update(((name, x), (name, x + delta)))
    return moving


def record_moving(runs):
    """서로 다른 실행의 모든 쌍에서 흔들림 자리를 합친다."""
    moving = set()
    for index, left in enumerate(runs):
        for right in runs[index + 1:]:
            moving.update(pair_moving(left, right))
    return moving


def fuzz_entries(value):
    """완전한 세 토큰에서 이름과 돌아갈 주소를 읽는다."""
    tokens = value.split()
    for index in range(0, len(tokens) - 2, 3):
        if re.fullmatch(rb"[0-9a-fA-F]+", tokens[index + 2]):
            yield tokens[index].decode("utf-8", errors="replace"), int(tokens[index + 2], 16) & OFFSET_MASK


def record_boundary(body, record):
    """첫 종료 또는 둘째 실행 경계까지의 첫 실행 범위를 정한다."""
    end = END_RECORD.search(body)
    limit = end.start() if end else len(body)
    for match in ITER_RECORD.finditer(body, 0, limit):
        record["iterations"] += 1
        if record["iterations"] == 2:
            record["status"] = "noend"
            return match.start()
    if end:
        record["status"] = "ok"
    return limit


def record_body(body, record):
    """모든 이름과 첫 실행 항목을 서로 다른 집합에 모은다."""
    record_spots(body, record)
    record["keys"].update(m[1].decode("utf-8", errors="replace").strip() for m in KEY_RECORD.finditer(body))
    record["ioc"].update(m[1].decode("utf-8", errors="replace") for m in IOC_RECORD.finditer(body))
    opened = record["status"] == "open"
    limit = record_boundary(body, record) if opened else 0
    for match in FUZZ_RECORD.finditer(body):
        entries = set(fuzz_entries(match[1]))
        record["names"].update(name for name, _ in entries)
        if opened and match.start() < limit:
            record["base"].update(entries)


def read_record(file):
    """줄 경계를 이어 붙여 기록을 덩이 단위로 읽는다."""
    record = dict(status="open", base=set(), names=set(), ioc=set(), keys=set(), iterations=0,
                  runs={}, spots=set())
    tail = b"\n"
    while True:
        chunk = file.read(ZIP_CHUNK)
        if not chunk:
            break
        buf = tail + chunk
        cut = buf.rfind(b"\n")
        record_body(buf[:cut], record)
        tail = buf[cut:]
    record_body(tail, record)
    if record["status"] != "ok":
        record["status"], record["base"] = "noend", set()
    del record["iterations"]
    close_run(record)
    record["moving"] = record_moving(list(record.pop("runs")))
    del record["spots"]
    return record


def read_record_zip(path, sha):
    """첫 대상 멤버만 열고 파일·압축 실패는 기록 없음으로 둔다."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = sorted(n for n in archive.namelist() if n.endswith(sha + ".txt")
                           and not n.startswith(("configs_", "mappings_")))
            if names:
                with archive.open(names[0]) as file:
                    return read_record(file)
    except (OSError, EOFError, zipfile.BadZipFile, zlib.error):
        pass
    return empty_record()


def read_records(notes_root, notes):
    """견준 여부와 무관하게 모든 notes의 첫 해 실행 기록을 읽는다."""
    return {sha: read_record_zip(os.path.join(notes_root, note["year"].split(";")[0], sha,
                                             "pfuzzer_output.zip"), sha) for sha, note in notes.items()}


def ext_match(name, vocab):
    """대소문자와 마지막 A/W 한 글자만 넓혀 맞춘다."""
    # [추측] 도구 규칙 — D271 · 428: PEtri rule_matcher.py:433-435 (6e3e08f).
    folded = name.casefold()
    return folded in vocab["ext"] or (folded.endswith(("a", "w")) and folded[:-1] in vocab["ext"])


def note_item(line):
    """findings 한 줄을 API 또는 PERS 항목으로 바꾼다."""
    api = re.match(r"^\* \[API \] (\S+)\s+@ ([0-9A-Fa-f]+)", line)
    if api:
        return ("API", api[1], int(api[2], 16) & OFFSET_MASK)
    pers = re.match(r"^\* \[PERS\] (.+)$", line)
    if pers:
        return ("PERS", pers[1].strip().lower().rstrip("\\"))
    return None


def read_note(path):
    """notes 하나에서 가족 이름과 두 findings 절만 읽는다."""
    data = dict(family="", base=set(), fuzz=set())
    section = None
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()
            if line.startswith("Family name:"):
                data["family"] = line.partition(":")[2].strip()
            if line in ("Baseline Findings", "Fuzzing Findings"):
                section = "base" if line == "Baseline Findings" else "fuzz"
            elif line.startswith("["):
                section = None
            elif section:
                item = note_item(line)
                if item:
                    data[section].add(item)
    return data


def read_notes(notes_root):
    """sha별 첫 notes와 모든 해, findings 낱말표를 돌려준다."""
    notes, names, keys = {}, set(), set()
    for year in sorted(os.listdir(notes_root)):
        root = os.path.join(notes_root, year)
        if year == "legend" or not os.path.isdir(root):
            continue
        for sha in sorted(os.listdir(root)):
            path = os.path.join(root, sha, "notes.txt")
            if not SHA.fullmatch(sha) or not os.path.isfile(path):
                continue
            if sha in notes:
                notes[sha]["year"] += ";" + year
                continue
            notes[sha] = read_note(path)
            notes[sha]["year"] = year
            for item in notes[sha]["base"] | notes[sha]["fuzz"]:
                (names if item[0] == "API" else keys).add(item[1])
    return notes, names, keys


class LegendParser(HTMLParser):
    """HTML 표의 행을 colspan만큼 펼친 글 목록으로 읽는다."""

    def __init__(self):
        """행과 현재 셀 상태를 준비한다."""
        super().__init__()
        self.rows, self.row, self.cell = [], [], None
        self.span = 1

    def handle_starttag(self, tag, attrs):
        """행과 셀 시작을 받는다."""
        if tag == "tr":
            self.row = []
        elif tag in ("th", "td"):
            self.cell = []
            self.span = int(dict(attrs).get("colspan", "1"))

    def handle_data(self, data):
        """셀 안 글을 모은다."""
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        """셀 글을 펼치고 완성된 행을 보관한다."""
        if tag in ("th", "td") and self.cell is not None:
            self.row.extend(["".join(self.cell).strip()] * self.span)
            self.cell = None
        elif tag == "tr":
            self.rows.append(self.row)


def read_legend(notes_root):
    """legend 파일 차례로 범주·무리와 sha의 첫 범주를 읽는다."""
    columns, categories = [], {}
    root = os.path.join(notes_root, "legend")
    if not os.path.isdir(root):
        return columns, categories
    for name in sorted(os.listdir(root)):
        if not name.endswith(".md"):
            continue
        parser = LegendParser()
        with open(os.path.join(root, name), encoding="utf-8") as file:
            parser.feed(file.read())
        index = next((i for i, row in enumerate(parser.rows) if "No extra activity" in row), None)
        if index is None:
            continue
        labels = parser.rows[index]
        groups = parser.rows[0]
        for i, label in enumerate(labels):
            if label not in [column[0] for column in columns]:
                columns.append((label, (groups[i] if i < len(groups) else "") or label))
        for row in parser.rows[index + 1:]:
            for label, value in zip(labels, row):
                match = re.search(r"([0-9a-fA-F]{64})$", value)
                if match:
                    categories.setdefault(match[1].lower(), label)
    return columns, categories


def hex_value(value):
    """로그의 16진 글 또는 정수를 읽고 잘못된 값은 None으로 둔다."""
    try:
        return int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def key_path(path):
    """대소문자와 WoW64 넘김 마디를 정규화한다."""
    # [추측] 도구 규칙 — D267 · 422: WoW64 넘김 마디를 지운다.
    return "\\".join(part for part in path.lower().split("\\") if part != "wow6432node").rstrip("\\")


def pers_restore(note, record):
    """첫 낱말로 잘린 PERS만 같은 샘플 기록의 원래 키로 되살린다."""
    # [추측] 도구 규칙 — D360 · 464
    result = {}
    for p in {item[1] for item in note["base"] | note["fuzz"] if item[0] == "PERS"}:
        candidates = [k for k in record["keys"] if k.split() and k.split()[0].lower().rstrip("\\") == p]
        if not candidates or any(k.lower().rstrip("\\") == p for k in candidates):
            continue
        restored = sorted({key_path(k) for k in candidates if THEIR_PERS.search(k)})
        if restored:
            result[p] = restored
    return result


def key_suffix(path, key):
    """키 전체 또는 경로 끝의 같은 키를 맞춘다."""
    return path == key or path.endswith("\\" + key)


def registry_items(event, handles, vocab):
    """프로세스별 핸들을 잇고 쓰기 성격의 키 경로를 맞춘다."""
    name = event.get("name")
    if event.get("ev") != "syscall" or name not in ("NtCreateKey", "NtOpenKey", "NtOpenKeyEx"):
        return set()
    pid = str(event.get("pid", ""))
    root_handle = hex_value(event.get("obj_root"))
    root = handles.get((pid, root_handle), "") if root_handle else ""
    path = event.get("obj_name", "")
    if not isinstance(path, str):
        return set()
    path = root.rstrip("\\") + "\\" + path if root and path else root or path
    status = hex_value(event.get("status"))
    out = event.get("out")
    handle = hex_value(out.get("KeyHandle")) if isinstance(out, dict) else None
    if status is not None and status < 0x80000000 and handle is not None:
        handles[pid, handle] = path
    args = event.get("args", [])
    access = hex_value(args[1]) if isinstance(args, list) and len(args) > 1 else None
    if name != "NtCreateKey" and not ((access or 0) & KEY_WRITE_ACCESS):
        return set()
    # [추측] 도구 규칙 — D267 · 422: WoW64 넘김 마디를 지운 뒤 키 접미사를 맞춘다.
    path = key_path(path)
    return ({("PERS", key) for key in vocab["keys"] if key_suffix(path, key)} |
            {("PERS", p) for p, keys in vocab["restore"].items() if any(key_suffix(path, k) for k in keys)})


def copy_path(value):
    """복사 경로의 구분자·겹친 역슬래시·대소문자를 맞춘다."""
    # [추측] 도구 규칙 — D412 · 491: r25 092826dd362d seq 3291 → 24513.
    if not isinstance(value, str):
        return ""
    return re.sub(r"\\{2,}", lambda _: "\\", value.replace("/", "\\")).casefold()


def copy_source(event, state, name):
    """샘플 자체를 복사한 대상 경로만 기억한다."""
    # [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 3375.
    texts = event.get("texts")
    if (name in COPY_APIS and state["path"] and isinstance(texts, dict)
            and copy_path(texts.get("lpExistingFileName")) == state["path"]):
        target = copy_path(texts.get("lpNewFileName"))
        if target:
            state["copy_to"].add(target)


def copy_child(event, state):
    """사본 경로로 만든 다른 이름 자식의 pid를 기억한다."""
    # [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 20882.
    child = event.get("child")
    if event.get("name") != "NtCreateUserProcess" or not isinstance(child, dict):
        return
    path = child.get("image_path")
    if copy_path(path) not in state["copy_to"]:
        return
    name = re.split(r"[\\/]", path)[-1]
    pid = hex_value(child.get("pid"))
    if name.casefold() != state["exe"].casefold() and pid is not None:
        state["copy_pids"][pid] = name


def copy_call(event, state, vocab):
    """사본 자식 이미지가 직접 부른 낱말 API를 따로 센다."""
    # [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 64760.
    child = state["copy_pids"].get(hex_value(event.get("pid")))
    if (child is None or str(event.get("from_mod", "")).casefold() != child.casefold()
            or event.get("callee") != "sys" or "chain" in event):
        return
    name = str(event.get("fn", "")).partition("!")[2]
    address = hex_value(event.get("from"))
    if name in vocab["names"] and address is not None:
        state["copy"].setdefault(("API", name, address & OFFSET_MASK), child)


def sample_call(event, state, vocab):
    """샘플 프로세스를 먼저 등록하고 직접 부름을 더미에 넣는다."""
    # [추측] 도구 규칙 — D271 · 428: chain도 프로세스 등록에는 쓴다.
    pid = event.get("pid")
    from_exe = bool(state["exe"]) and str(event.get("from_mod", "")).casefold() == state["exe"].casefold()
    if from_exe or event.get("callee") == "exe":
        state["pids"].add(pid)
    if ("chain" in event or event.get("callee") != "sys"
            or not (from_exe or (event.get("caller") == "anon" and pid in state["pids"]))):
        return
    name = str(event.get("fn", "")).partition("!")[2]
    copy_source(event, state, name)
    address = hex_value(event.get("from"))
    thread, seq = (pid, event.get("tid")), event.get("seq")
    state["stacks"].setdefault(thread, []).append((seq, name, address))
    if seq is not None:
        state["open"][seq] = thread
    env_call(event, state, vocab, name, address)
    if address is None:
        return
    item = ("API", name, address & OFFSET_MASK)
    if name in vocab["names"]:
        state["items"].add(item)
        state["exe_items" if from_exe else "anon_items"].add(item)
    if ext_match(name, vocab):
        state["ext"].add(item)


def env_call(event, state, vocab, name, address):
    """샘플 환경 API의 줄 수와 주소 항목을 모은다."""
    if name in vocab["env"]:
        state["env_calls"][name] = state["env_calls"].get(name, 0) + 1
        state["env_open"] += 1
        if address is not None:
            state["env_items"].add((name, address & OFFSET_MASK))


def close_call(event, state, vocab):
    """열린 호출까지 위에 쌓인 호출과 번호표를 함께 지운다."""
    # [추측] 도구 규칙 — D271 · 428: 바깥 호출 반환은 안쪽 미반환 호출도 닫는다.
    call = event.get("call")
    thread = state["open"].get(call)
    if thread is None:
        return
    stack = state["stacks"][thread]
    while stack:
        seq, name, _ = stack.pop()
        if name in vocab["env"]:
            state["env_open"] -= 1
        state["open"].pop(seq, None)
        if seq == call:
            break


def foreign_handle(event):
    """지정된 인자 자리의 자기 손잡이만 제외한다."""
    # [추측] 도구 규칙 — D271 · 428: 자리 없음·해석 실패·표 밖은 센다.
    index, args = HANDLE_INDEX.get(event.get("name")), event.get("args")
    if index is None or not isinstance(args, list) or len(args) <= index:
        return True
    return hex_value(args[index]) not in SELF_HANDLES


def os_class(event):
    """읽을 수 있는 class 중 남길 값 밖의 OS 내부 줄을 고른다."""
    rule, args = CLASS_KEEP.get(event.get("name")), event.get("args")
    if rule is None or not isinstance(args, list):
        return None
    index, keep, self_only = rule
    value = hex_value(args[index]) if len(args) > index else None
    if value is None or value in keep:
        return None
    if self_only and (not args or hex_value(args[0]) not in SELF_HANDLES):
        return None
    return "class"


def os_rule(event, api_name, vocab):
    """제 이름 예외 뒤 이름·파일·class 순서로 OS 내부 줄을 고른다."""
    # [추측] 도구 규칙 — D271 · 428c
    name = event["name"]
    if api_name.startswith(("Nt", "Zw")) and "Nt" + api_name[2:] == name:
        return None
    # PEtri engine/derivations.py:117 _syscall_derivations (6e3e08f): 층 밖은 효과 없음 (428a).
    if name not in vocab["layer"]:
        return "name"
    path = event.get("obj_name")
    if (name in ("NtOpenFile", "NtCreateFile") and isinstance(path, str)
            and path.casefold().endswith(OS_FILE_EXT)):
        return "file"
    return os_class(event)


def syscall_item(event, state, vocab):
    """API 아래 또는 이미지 밖 직접 syscall의 주인을 찾는다."""
    # [추측] 도구 규칙 — D271 · 428: 확장 API가 보이면 syscall로 중복 세지 않는다.
    name, pid = event.get("name"), event.get("pid")
    if pid not in state["pids"] or name not in vocab["sys"] or not foreign_handle(event):
        return
    stack = state["stacks"].get((pid, event.get("tid")), [])
    label = None
    if stack:
        _, api_name, address = stack[-1]
        if ext_match(api_name, vocab):
            return
        via = "api:" + api_name
        label = os_rule(event, api_name, vocab)
    else:
        address, via = hex_value(event.get("rip")), "direct"
        if address is not None and any(base <= address < end for base, end in state["images"]):
            state["unknown"] += 1
            return
    if address is not None:
        state["sys_os" if label else "sys"].setdefault(
            ("SYS", name, address & OFFSET_MASK), f"{label}|{via}" if label else via)


def scan_event(event, state, vocab):
    """한 사건을 로그 전용 상태에 반영한다."""
    kind = event.get("ev")
    if kind == "run_start" and not state["started"]:
        state["exe"] = re.split(r"[/\\]", str(event.get("exe", "")))[-1]
        state["started"] = True
    elif kind == "image_map":
        if str(event.get("name", "")).casefold() == state["exe"].casefold():
            if state["exe"] and not state["path"]:
                state["path"] = copy_path(event.get("path"))
        else:
            base, size = hex_value(event.get("base")), hex_value(event.get("size"))
            if base is not None and size is not None:
                state["images"].append((base, base + size))
    elif kind == "api_call":
        state["api_lines"] += 1
        sample_call(event, state, vocab)
        copy_call(event, state, vocab)
    elif kind == "api_ret":
        close_call(event, state, vocab)
    elif kind == "syscall":
        copy_child(event, state)
        syscall_item(event, state, vocab)
        env_syscall(event, state, vocab)
    state["items"].update(registry_items(event, state["handles"], vocab))


def env_syscall(event, state, vocab):
    """같은 스레드 더미 맨 위 환경 API 아래 syscall만 센다."""
    stack = state["stacks"].get((event.get("pid"), event.get("tid")), [])
    if stack and stack[-1][1] in vocab["env"]:
        pair = (stack[-1][1], event.get("name", ""))
        state["env_sys"][pair] = state["env_sys"].get(pair, 0) + 1


def scan_log(lines, vocab):
    """바이트 줄을 미리 거르고 항목·API 줄 수·깨진 줄 수를 센다."""
    # [추측] 도구 규칙 — D271 · 428: 로그마다 모든 상태를 새로 만든다.
    state = dict(items=set(), ext=set(), sys={}, sys_os={}, exe_items=set(), anon_items=set(), handles={},
                 api_lines=0, broken=0, unknown=0, exe="", started=False, pids=set(), path="", copy_to=set(),
                 stacks={}, open={}, images=[], env_items=set(), env_calls={}, env_sys={}, env_open=0, copy_pids={}, copy={})
    wer = round_classify.WerWatch()
    for line in lines:
        if not vocab["filter"].search(line) and not (state["env_open"] and b'"ev":"syscall"' in line):
            continue
        if b'"ev":"api_ret"' in line:
            call = RETURN_CALL.search(line)
            if call is None or int(call[1]) not in state["open"]:
                continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("not an object")
        except (ValueError, UnicodeError):
            state["broken"] += 1
            continue
        if wer.feed(event) == round_classify.WER_LINE:
            continue
        scan_event(event, state, vocab)
    state["ext"].update(state["items"])
    state["copy_runs"] = int(bool(state["copy_pids"]))
    state["base_anon"] = len(state["anon_items"] - state["exe_items"])
    for item in state["sys"]:
        state["sys_os"].pop(item, None)
    return state


def log_lines(file, counts):
    """풀기 실패까지 내준 줄을 보존하고 깨진 로그를 센다."""
    try:
        yield from file
    except round_runner.LogUnpackError:
        counts["bad_logs"] += 1


def read_log(path, vocab, counts, mode):
    """공통 로그 읽기로 원문 또는 zstd를 열고 누락을 센다."""
    file = round_runner.open_box_log(os.path.join(path, "events.jsonl"))
    if file is None:
        counts[mode] += 1
        return None
    with file:
        result = scan_log(log_lines(file, counts), vocab)
    counts["broken"] += result["broken"]
    counts["unknown_" + mode] += result["unknown"]
    return result


def directories(root):
    """심볼릭 링크를 빼고 바로 아래 폴더를 이름 차례로 돌려준다."""
    if not os.path.isdir(root):
        return []
    with os.scandir(root) as entries:
        return sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))


def explore_items(root, vocab, counts):
    """열린 탐색 로그의 항목 합과 실행 수를 센다."""
    result, runs = dict(items=set(), ext=set(), sys={}, sys_os={}, copy={}, copy_runs=0,
                        anon_items=set(), exe_items=set()), 0
    for policy in directories(root):
        log = read_log(os.path.join(root, policy), vocab, counts, "explore")
        if log is not None:
            merge_explored(result, log)
            runs += 1
    return result, runs


def merge_explored(result, log):
    """항목은 합집합으로, syscall 경로는 먼저 본 값으로 합친다."""
    # [추측] 도구 규칙 — D317 · D318 · D361 q4
    for field in ("items", "ext", "anon_items", "exe_items"):
        result[field].update(log[field])
    for field in ("sys", "sys_os", "copy"):
        for item, via in log[field].items():
            result[field].setdefault(item, via)
    result["copy_runs"] += log["copy_runs"]


def sample_explored(args, sha, vocab, counts):
    """탐색 뿌리 다음 늘린 기준 칸을 명령줄 차례로 합친다."""
    result = dict(items=set(), ext=set(), sys={}, sys_os={}, copy={}, copy_runs=0,
                  anon_items=set(), exe_items=set())
    runs = 0 if args.explore or args.extra_base else None
    for root in args.explore:
        log, n = explore_items(os.path.join(root, args.set, sha), vocab, counts)
        merge_explored(result, log)
        runs += n
    for root in args.extra_base:
        path = os.path.join(root, args.set, sha)
        if os.path.isdir(path):
            log = read_log(path, vocab, counts, "explore")
            if log is not None:
                merge_explored(result, log)
                runs += 1
    return result, runs


def compare_row(sha, note, category, group, baseline, extra, runs):
    """두 집합의 겹침·차이와 퍼징의 기준 도달 수를 만든다."""
    ours, api_lines = baseline["items"], baseline["api_lines"]
    tb, tf = note["base"], note["fuzz"]
    values = [sha, note["year"], note["family"], category, group, len(tb), len(tf), api_lines,
              len(ours), len(tb & ours), len(tb - ours), len(ours - tb), len(tf & ours)]
    values += ([runs, len(extra), len(tf & extra), len(tf - extra), len(extra - tf)]
               if runs is not None else [""] * 5)
    row = dict(zip(FIELDS, values))
    row.update(zip(NEW_FIELDS, [baseline["base_anon"], len(baseline["ext"]), "",
                                len(baseline["sys"]), "", len(baseline["sys_os"])]))
    return row


def item_rows(sha, note, ours, extra):
    """항목별 양쪽 최초 출처를 일정한 차례로 만든다."""
    tb, tf = note["base"], note["fuzz"]
    for item in sorted(tb | tf | ours | extra):
        offset = f"{item[2]:04X}" if item[0] == "API" else ""
        yield [sha, item[0], item[1], offset, "base" if item in tb else "fuzz" if item in tf else "",
               "base" if item in ours else "explore" if item in extra else ""]


def extended_rows(sha, note, baseline, explored, restore):
    """가·나·다 순서로 중복 없는 항목과 첫 syscall 경로를 만든다."""
    # [추측] 도구 규칙 — D271 · 428: 가에는 그들 notes만의 항목도 남긴다.
    old = note["base"] | note["fuzz"] | baseline["items"] | explored["items"]
    for row in item_rows(sha, note, baseline["items"], explored["items"] - baseline["items"]):
        yield row + ["가", ";".join(restore.get(row[2], [])) if row[1] == "PERS" else ""]
    for item in sorted((baseline["ext"] | explored["ext"]) - old):
        yield [sha, item[0], item[1], f"{item[2]:04X}", "",
               "base" if item in baseline["ext"] else "explore", "나", ""]
    for item in sorted(baseline["sys"].keys() | explored["sys"].keys()):
        yield [sha, "SYS", item[1], f"{item[2]:04X}", "",
               "base" if item in baseline["sys"] else "explore", "다",
               baseline["sys"].get(item, explored["sys"].get(item))]
    yield from os_rows(sha, baseline, explored)


def os_rows(sha, baseline, explored):
    """기준·탐색에서 남길 항목을 뺀 OS 내부 항목을 만든다."""
    remaining = baseline["sys"].keys() | explored["sys"].keys()
    for item in sorted((baseline["sys_os"].keys() | explored["sys_os"].keys()) - remaining):
        yield [sha, "SYS", item[1], f"{item[2]:04X}", "",
               "base" if item in baseline["sys_os"] else "explore", "다os",
               baseline["sys_os"].get(item, explored["sys_os"].get(item))]


def sample_result(sha, note, baseline, explored, runs, category, group):
    """세 칸 비교 수와 OS 내부 항목 수를 만든다."""
    extra = explored["items"] - baseline["items"]
    row = compare_row(sha, note, category, group, baseline, extra, runs)
    if runs is not None:
        row["ext_explore_new"] = len(explored["ext"] - baseline["ext"])
        row["sys_explore_new"] = len(explored["sys"].keys() - baseline["sys"].keys())
    return row


def env_result(sha, row, baseline, record, counts):
    """첫 실행 API 항목의 정확 닿음과 이름만 닿음을 센다."""
    theirs = {item for item in record["base"] if item[0] not in ENV_KINDS}
    ours = baseline["env_items"]
    names = {name for name, _ in ours}
    row.update(zip(ENV_FIELDS, (len(theirs), len(record["base"]) - len(theirs), len(theirs & ours),
                               sum(name in names for name, _ in theirs - ours))))
    data = {field: baseline[field] for field in ("env_items", "env_calls", "env_sys")}
    counts["env_data"].append((sha, record, data))


def empty_counts():
    """샘플마다 독립적으로 쓸 누락 수와 환경·되살림 목록을 만든다."""
    return dict(notes=0, base=0, explore=0, bad_logs=0, broken=0, unknown_base=0,
                unknown_explore=0, os_name=0, os_file=0, os_class=0, env_data=[], pers_data=[],
                copy_data=[], copy_rows=[], fold_data=[], fold_rows=[])


def compare_sample(context, folder):
    """샘플 하나의 기준·탐색 비교 줄과 항목·누락 수를 만든다."""
    args, notes, vocab, columns, categories, records = context
    counts = empty_counts()
    sha = folder.lower()
    restore = pers_restore(notes[sha], records[sha]) if sha in notes else {}
    sample_vocab = dict(vocab, restore=restore)
    root = os.path.join(args.base, args.set)
    baseline = read_log(os.path.join(root, folder), sample_vocab, counts, "base")
    if sha not in notes:
        counts["notes"] += 1
    if baseline is None or sha not in notes:
        return None, [], counts
    extra, runs = sample_explored(args, sha, sample_vocab, counts)
    category = categories.get(sha, NO_CATEGORY)
    group = dict(columns).get(category, NO_CATEGORY)
    row = sample_result(sha, notes[sha], baseline, extra, runs, category, group)
    env_result(sha, row, baseline, records[sha], counts)
    pers_result(row, baseline, extra, restore, counts)
    items = list(extended_rows(sha, notes[sha], baseline, extra, restore))
    copy_rows = list(copy_item_rows(sha, notes[sha], baseline, extra))
    counts["copy_rows"] += copy_rows
    counts["copy_data"].append((sha, len(copy_rows), baseline["copy_runs"] + extra["copy_runs"]))
    fold_result(sha, notes[sha], records[sha], baseline, extra, counts)
    for via in baseline["sys_os"].values():
        counts["os_" + via.partition("|")[0]] += 1
    return row, items, counts


def set_compare_context(context):
    """풀 자식이 물려받은 샘플 공통 자료를 지정한다."""
    global COMPARE_CONTEXT
    COMPARE_CONTEXT = context


def compare_folder(folder):
    """폴더 이름만 받아 풀 자식의 공통 자료로 샘플을 비교한다."""
    return compare_sample(COMPARE_CONTEXT, folder)


def merge_results(results, counts):
    """폴더 차례로 샘플 수·목록과 출력 줄을 합친다."""
    rows, items = [], []
    for row, sample_items, sample_counts in results:
        for key, value in sample_counts.items():
            counts[key] += value
        if row is not None:
            rows.append(row)
            items.extend(sample_items)
    return rows, items


def collect(args, notes, vocab, columns, categories, counts, records):
    """기준 sha별 로그와 notes가 있는 샘플을 비교한다."""
    root = os.path.join(args.base, args.set)
    folders = [f for f in sorted(directories(root), key=str.lower) if SHA.fullmatch(f.lower())]
    context = (args, notes, vocab, columns, categories, records)
    if args.jobs == 1:
        return merge_results((compare_sample(context, f) for f in folders), counts)
    # [추측] 도구 규칙 — D317 · D318 · D361 q4
    with concurrent.futures.ProcessPoolExecutor(
            max_workers=args.jobs, mp_context=multiprocessing.get_context("fork"),
            initializer=set_compare_context, initargs=(context,)) as pool:
        return merge_results(pool.map(compare_folder, folders, chunksize=1), counts)


def pers_result(row, baseline, explored, restore, counts):
    """되살린 항목과 기준·탐색 합집합의 닿음을 센다."""
    ours = baseline["items"] | explored["items"]
    hit = sum(("PERS", p) in ours for p in restore)
    row.update(zip(PERS_FIELDS, (len(restore), hit)))
    counts["pers_data"].append((len(restore), sum(len(keys) > 1 for keys in restore.values()), hit))


def summary_table(rows, columns, explored):
    """legend의 빈 범주까지 포함해 수 칸과 양수 샘플 수를 합한다."""
    fields = FIELDS[5:] + list(NEW_FIELDS) + list(ENV_FIELDS) + list(PERS_FIELDS)
    headers = ["범주", "무리", "샘플", "api_call 있는 샘플"] + fields
    headers += ["their_fuzz > 0", "our_explore_new > 0"]
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for category, group in columns + [(NO_CATEGORY, NO_CATEGORY), ("합계", "")]:
        selected = rows if category == "합계" else [row for row in rows if row["category"] == category]
        values = [category, group, len(selected), sum(row["our_api_lines"] > 0 for row in selected)]
        values += [sum(row[field] for row in selected) if explored or field not in
                   FIELDS[13:] + ["ext_explore_new", "sys_explore_new"] else "" for field in fields]
        values += [sum(row["their_fuzz"] > 0 for row in selected),
                   sum(row["our_explore_new"] > 0 for row in selected) if explored else ""]
        lines.append("| " + " | ".join(map(str, values)) + " |")
    return lines


def summary_lines(args, vocab, counts):
    """비교 범위와 낱말표·누락 수를 설명한다."""
    explored = ";".join(args.explore + ["base:" + e for e in args.extra_base])
    return ["# PFUZZER 견주기", f"- base: {args.base}", f"- explore: {explored or '없음'}",
            f"- notes: {args.notes}", f"- set: {args.set}",
            "- 규칙: API = (이름, from & 0xFFFF) · PERS = 레지스트리 키 (syscall 경로라 부른 자리 없음)",
            pers_summary(counts),
            "- 세 칸: (가) notes 낱말 + anon · (나) 확장 낱말 · (다) syscall만 · base_anon = anon에서만 나온 기준 API 수",
            "- (나) · (다) 는 우리만 셈 — 그들 notes 는 그들 낱말 · API 단뿐",
            f"- 넓힌 낱말: {args.vocab} · 그들 {len(vocab['names'])} · 더한 것 {vocab['added']} · S {len(vocab['sys'])}"
            f" · API 아래는 syscall 층 {len(vocab['layer'])}"
            f" · IoC {vocab['ioc'][0]} (findings 밖 {vocab['ioc'][1]} · 낱말에 새로 {vocab['ioc'][2]})",
            "- 환경 조회 닿음 (env_*): 그들 첫 실행 To fuzz (이름, 돌아갈 주소 & 0xFFFF) ↔ 우리 기준 샘플 부름 (이름, from & 0xFFFF) · 묶음 (TimeQueryAPIs · TimeDelayAPIs) · CPUID 는 못 맞춤 — env_group 따로",
            record_summary(vocab, counts),
            f"- 주인 모름 syscall 줄: 기준 {counts['unknown_base']} · 탐색 {counts['unknown_explore']}",
            f"- (다) 거름 (sys_os): 이름 {counts['os_name']} · 파일 {counts['os_file']} · class {counts['os_class']}"
            " — 남은 (다) 도 위 끝 (OS 설정 레지스트리 읽기가 섞임)",
            f"- 낱말표: API 이름 {len(vocab['names'])} · PERS 키 {len(vocab['keys'])}",
            f"- notes 없음: {counts['notes']}", f"- 로그 없음: 기준 {counts['base']} · 탐색 {counts['explore']}",
            f"- 깨진 로그: {counts['bad_logs']}", f"- 깨진 줄: {counts['broken']}", ""]


def pers_summary(counts):
    """견준 샘플의 되살린 항목·샘플·여러 키·닿음을 요약한다."""
    data = counts["pers_data"]
    return ('- PERS 되살림 (D360 C): 그들 PERS 가 그 샘플 기록 "Registry key name:" 의 첫 낱말뿐이면 '
            '그들 꼴 (Run · Explorer · Winlogon · IFEO) 원래 키로도 맞춤 — 우리 규칙 · 그들 수 그대로 '
            f'· 되살린 그들 항목 {sum(n for n, _, _ in data)} (샘플 {sum(n > 0 for n, _, _ in data)} '
            f'· 원래 키 둘 이상 {sum(k for _, k, _ in data)}) · 우리 닿음 {sum(h for _, _, h in data)}')


def record_summary(vocab, counts):
    """견준 샘플의 상태와 전체 기록의 이름 수를 요약한다."""
    records = [record for _, record, _ in counts["env_data"]]
    none = sum(r["status"] == "none" for r in records)
    noend = sum(r["status"] == "noend" for r in records)
    empty = sum(r["status"] == "ok" and not r["base"] for r in records)
    return (f"- 실행 기록 (pfuzzer_output.zip): 견준 샘플 {len(records)} · 기록 없음 {none}"
            f" · 첫 실행 끝 없음 {noend} · To fuzz 빈 {empty} · IoC 이름 {vocab['ioc'][0]}"
            f" · To fuzz 이름 {vocab['env_total']}")


def env_item_rows(data):
    """기준 첫 실행의 API 항목과 우리 쪽 닿음을 차례대로 만든다."""
    for sha, record, baseline in data:
        ours = baseline["env_items"]
        names = {name for name, _ in ours}
        for name, offset in sorted(record["base"]):
            if name not in ENV_KINDS:
                yield [sha, name, f"{offset:04X}", "base" if (name, offset) in ours
                       else "name" if name in names else ""]


def env_map_row(name, data):
    """한 이름의 기준 항목·전체 등장·우리 부름과 syscall 짝을 합한다."""
    bases = [{item for item in r["base"] if item[0] == name} for _, r, _ in data]
    row = [name, ENV_KINDS.get(name, "api"), sum(bool(b) for b in bases), sum(map(len, bases)),
           sum(name in r["names"] for _, r, _ in data)]
    if name in ENV_KINDS:
        return row + [""] * 5
    calls = [b["env_calls"].get(name, 0) for _, _, b in data]
    pairs = {}
    for _, _, baseline in data:
        for (api_name, syscall), count in baseline["env_sys"].items():
            if api_name == name:
                pairs[syscall] = pairs.get(syscall, 0) + count
    ordered = sorted(pairs, key=lambda n: (-pairs[n], n))
    return row + [sum(len(base & baseline["env_items"]) for base, (_, _, baseline) in zip(bases, data)),
                  sum(c > 0 for c in calls), sum(calls),
                  ";".join(f"{n}:{pairs[n]}" for n in ordered),
                  ";".join(n for n in ordered if n in explore_fuzz.TARGET_SYSCALLS)]


def write_env_outputs(out, data):
    """환경 항목과 이름별 짝 표를 LF CSV로 쓴다."""
    names = set().union(*(r["names"] for _, r, _ in data))
    rows = sorted((env_map_row(name, data) for name in names), key=lambda row: (-row[2], row[0]))
    outputs = [("env_items.csv", ["sha256", "name", "offset", "ours"], env_item_rows(data)),
               ("env_map.csv", "name,kind,their_base_samples,their_base_items,their_all_samples,"
                "env_hit,our_samples,our_calls,our_syscalls,explore".split(","), rows)]
    for name, header, values in outputs:
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="") as file:
            writer = csv.writer(file, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(values)


def copy_item_rows(sha, note, baseline, explored):
    """기존 항목과 겹치지 않는 사본 항목을 최초 출처와 함께 만든다."""
    # [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 64760.
    old = baseline["items"] | explored["items"]
    for item in sorted((baseline["copy"].keys() | explored["copy"].keys()) - old):
        their = "base" if item in note["base"] else "fuzz" if item in note["fuzz"] else ""
        ours = "base" if item in baseline["copy"] else "explore"
        child = baseline["copy"].get(item, explored["copy"].get(item))
        yield [sha, "API", item[1], f"{item[2]:04X}", their, ours, child]


def write_copy_outputs(out, rows):
    """사본으로 더한 항목만 UTF-8 LF CSV로 쓴다."""
    with open(os.path.join(out, "copy_items.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["sha256", "kind", "name", "offset", "their", "ours", "child"])
        writer.writerows(rows)


def their_folded(note, moving):
    """notes에 있는 흔들림 항목마다 가장 작은 전체 주소를 고른다."""
    full = {}
    for name, address in moving:
        item = ("API", name, address & OFFSET_MASK)
        full[item] = min(full.get(item, address), address)
    return {item: full[item] for item in note["base"] | note["fuzz"] if item in full}


def fold_item_rows(sha, note, baseline, theirs, ours):
    """접는 항목의 양쪽 출처와 그들 전체 주소를 만든다."""
    for item in sorted(theirs.keys() | ours):
        their = ("base" if item in note["base"] else "fuzz") if item in theirs else ""
        our = ("base" if item in baseline["items"] else "explore") if item in ours else ""
        full = f"{theirs[item]:#x}" if item in theirs else ""
        yield [sha, "API", item[1], f"{item[2]:04X}", their, our, full]


def fold_result(sha, note, record, baseline, explored, counts):
    """그들 흔들림 이름과 같은 우리 익명 항목을 별도로 접는다."""
    # [추측] 도구 규칙 — D431 · 499: 기록 e4170178c833 it 1 ↔ 8.
    theirs = their_folded(note, record["moving"])
    names = {item[1] for item in theirs}
    anon = ((baseline["anon_items"] | explored["anon_items"])
            - baseline["exe_items"] - explored["exe_items"])
    ours = {item for item in anon if item[1] in names}
    p = sum(int(item in note["base"]) + int(item in note["fuzz"]) for item in theirs)
    q, r, s = len(names), len(ours), len({item[1] for item in ours})
    counts["fold_rows"] += list(fold_item_rows(sha, note, baseline, theirs, ours))
    counts["fold_data"].append((sha, r - s, p - q, p, q, r, s))


def write_fold_outputs(out, rows):
    """접은 항목을 전체 주소와 함께 UTF-8 LF CSV로 쓴다."""
    with open(os.path.join(out, "fold_items.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["sha256", "kind", "name", "offset", "their", "ours", "full"])
        writer.writerows(rows)


def write_outputs(args, rows, items, columns, vocab, counts):
    """새 출력 폴더에 UTF-8 LF CSV 일곱과 범주 요약을 쓴다."""
    os.makedirs(args.out)
    with open(os.path.join(args.out, "compare.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, FIELDS + list(NEW_FIELDS) + list(ENV_FIELDS) + list(PERS_FIELDS), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    with open(os.path.join(args.out, "items.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["sha256", "kind", "name", "offset", "their", "ours", "col", "via"])
        writer.writerows(items)
    write_env_outputs(args.out, counts["env_data"])
    standings = standing_rows(rows, {sha: (n, runs) for sha, n, runs in counts["copy_data"]},
                              {sha: (o, t) for sha, o, t, *_ in counts["fold_data"]})
    with open(os.path.join(args.out, "standing.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(STANDING_FIELDS)
        writer.writerows(standings)
    lines = summary_lines(args, vocab, counts)
    lines.insert(lines.index(pers_summary(counts)) + 1, standing_summary(standings))
    lines.insert(lines.index(standing_summary(standings)) + 1, copy_summary(standings))
    lines.insert(lines.index(copy_summary(standings)) + 1, fold_summary(standings, counts["fold_data"]))
    lines += summary_table(rows, columns, bool(args.explore or args.extra_base))
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8", newline="\n") as file:
        file.write("\n".join(lines) + "\n")
    write_copy_outputs(args.out, counts["copy_rows"])
    write_fold_outputs(args.out, counts["fold_rows"])


def standing_result(ours, theirs):
    """양쪽 수로 승패를 하나의 규칙으로 정한다."""
    return ("both0" if ours == theirs == 0 else "win" if ours > theirs
            else "tie" if ours == theirs else "lose")


def standing_rows(rows, copies, folds):
    """가의 기본·탐색 합과 그들 기준·퍼징 합으로 승패를 센다."""
    # [추측] 도구 규칙 — D317 · D318 · D361 q4
    result = []
    for row in rows:
        ours = row["our_base"] + (row["our_explore_new"] or 0)
        theirs = row["their_base"] + row["their_fuzz"]
        standing = standing_result(ours, theirs)
        added, runs = copies.get(row["sha256"], (0, 0))
        our_fold, their_fold = folds.get(row["sha256"], (0, 0))
        of, tf = ours + added - our_fold, theirs - their_fold
        result.append([row["sha256"], standing, ours, theirs, "yes" if standing == "lose" else "no",
                       standing_result(ours + added, theirs), ours + added, runs,
                       standing_result(of, tf), of, tf])
    return result


def fold_summary(rows, data):
    """주소 흔들림을 이름으로 접은 승패와 항목 수를 요약한다."""
    counts = {name: sum(row[8] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D431 승패 (사본 자식 + 그들 주소 흔들림 이름 접음): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[9] for row in rows)} ↔ 그들 {sum(row[10] for row in rows)}"
            f" · 접은 샘플 {sum(row[4] > 0 for row in data)}"
            f" · 그들 항목 {sum(row[3] for row in data)} → 이름 {sum(row[4] for row in data)}"
            f" · 우리 항목 {sum(row[5] for row in data)} → 이름 {sum(row[6] for row in data)}")


def standing_summary(rows):
    """승패별 샘플 수와 양쪽 항목 합계를 한 줄로 만든다."""
    counts = {name: sum(row[1] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D317 승패 (우리 기본 ∪ 탐색 ↔ 그들 기준 ∪ 퍼징): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[2] for row in rows)} ↔ 그들 {sum(row[3] for row in rows)}")


def copy_summary(rows):
    """사본 자식까지 더한 승패와 항목·샘플 수를 요약한다."""
    # [추측] 도구 규칙 — D412 · 491: r25 01af9f64f9db seq 64760.
    counts = {name: sum(row[5] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D412 승패 (자기 사본 자식 부름도 셈): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[6] for row in rows)} ↔ 그들 {sum(row[3] for row in rows)}"
            f" · 사본 자식 샘플 {sum(row[7] > 0 for row in rows)}")


def parse_args(argv):
    """명령줄 경로를 스크립트 기준 기본값과 절대 경로로 준비한다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--explore", action="append")
    parser.add_argument("--extra-base", action="append")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--out", required=True)
    parser.add_argument("--notes", default=os.path.join(os.path.dirname(__file__), "../../pfuzzer/samples"))
    parser.add_argument("--set", default="pfuzzer")
    parser.add_argument("--vocab", default=os.path.join(os.path.dirname(__file__), "../event_schema/behavior_vocab.tsv"))
    args = parser.parse_args(argv)
    for field in ("base", "out", "notes", "vocab"):
        setattr(args, field, os.path.abspath(getattr(args, field)))
    for field in ("explore", "extra_base"):
        setattr(args, field, [os.path.abspath(value) for value in getattr(args, field) or []])
    return args


def main(argv=None):
    """입력 폴더와 새 출력 경로를 검사한 뒤 비교 파일을 만든다."""
    args = parse_args(argv)
    # [추측] 도구 규칙 — D267 · 422: 거절할 입력은 쓰기 전에 모두 검사한다.
    if (os.path.lexists(args.out) or not os.path.isdir(args.notes)
            or not os.path.isdir(os.path.join(args.base, args.set))
            or any(not os.path.isdir(path) for path in args.explore + args.extra_base)
            or args.jobs < 1):
        round_runner.warn("pfuzzer_compare: missing input directory or existing --out")
        return 2
    notes, names, keys = read_notes(args.notes)
    records = read_records(args.notes, notes)
    ioc = set().union(*(r["ioc"] for r in records.values()))
    env = set().union(*(r["names"] for r in records.values()))
    try:
        vocab = read_vocab(args.vocab, names, keys, ioc, env)
        vocab["env_total"] = len(env)
    except (OSError, ValueError, UnicodeError, KeyError):
        round_runner.warn("pfuzzer_compare: missing or invalid --vocab")
        return 2
    columns, categories = read_legend(args.notes)
    counts = empty_counts()
    rows, items = collect(args, notes, vocab, columns, categories, counts, records)
    write_outputs(args, rows, items, columns, vocab, counts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
