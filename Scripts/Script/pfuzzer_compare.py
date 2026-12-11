#!/usr/bin/env python3
"""Compare our baseline and exploration results with the published PFUZZER results."""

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

OFFSET_MASK = 0xFFFF
KEY_WRITE_ACCESS = 0x52000006
NO_CATEGORY = "(범주 없음)"
LINE_FILTER = re.compile(rb'"ev":"(?:run_start|image_map|api_call)"|"name":"Nt(?:CreateKey|OpenKey|CreateUserProcess)')
SHA = re.compile(r"[0-9a-f]{64}")
FIELDS = ("sha256,year,family,category,group,their_base,their_fuzz,our_api_lines,our_base,base_both,"
          "base_theirs_only,base_ours_only,fuzz_in_our_base,explore_runs,our_explore_new,fuzz_both,"
          "fuzz_theirs_only,explore_ours_only").split(",")
NEW_FIELDS = ("base_anon", "ext_base", "ext_explore_new", "sys_base", "sys_explore_new", "sys_os")
ZIP_CHUNK = 16 << 20
ENV_KINDS = {"TimeQueryAPIs": "group", "TimeDelayAPIs": "group", "CPUID": "insn"}
ENV_FIELDS = ("env_their", "env_group", "env_hit", "env_name_only")
PERS_FIELDS = ("pers_restored", "pers_restored_hit")
STANDING_FIELDS = ("sha256", "standing", "ours_total", "theirs_total", "tune",
                   "standing_copy", "ours_total_copy", "copy_runs",
                   "standing_fold", "ours_total_fold", "theirs_total_fold")
COPY_APIS = {"CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW"}
COMPARE_CONTEXT = None
KEY_RECORD = re.compile(rb"Registry key name: ([^\r\n]*)")
THEIR_PERS = re.compile(r"\\currentversion\\(?:run|explorer)|winlogon|image file execution options", re.IGNORECASE)
IOC_RECORD = re.compile(rb"\n\tIoC APIs: (\S+) @ ")
FUZZ_RECORD = re.compile(rb"\n\[\*\] To fuzz: ([^\n]*)")
END_RECORD = re.compile(rb"\n\[\*\] Run terminated")
ITER_RECORD = re.compile(rb"\n\[\*\] P[12]-iteration: ")
SPOT_RECORD = re.compile(rb"\n(?:\[\*\] P[12]-iteration: |(?:\[\*\] (?:New IoC Api|Logging Unsupported Api|New Evasive API|Now Fuzzing Api|Phase1 for Api)|\tIoC APIs): (\S+) @ ([0-9A-Fa-f]+)\b)")
FOLD_NEAR = 0x10000
SELF_HANDLES = {0, 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE}
HANDLE_INDEX = {
    "NtAllocateVirtualMemory": 0,
    "NtFreeVirtualMemory": 0,
    "NtProtectVirtualMemory": 0,
    "NtReadVirtualMemory": 0,
    "NtWriteVirtualMemory": 0,
    "NtUnmapViewOfSection": 0,
    "NtUnmapViewOfSectionEx": 0,
    "NtTerminateProcess": 0,
    "NtMapViewOfSection": 1,
    "NtCreateThread": 3,
    "NtCreateThreadEx": 3,
    "NtGetContextThread": 0,
    "NtSetContextThread": 0,
    "NtSuspendThread": 0,
    "NtResumeThread": 0,
    "NtQueueApcThread": 0,
    "NtTerminateThread": 0,
}
RETURN_CALL = re.compile(rb'"call":(\d+)')
OS_FILE_EXT = (".dll", ".mui", ".mun", ".nls", ".manifest")
CLASS_KEEP = {
    "NtQueryInformationProcess": (1, {7, 0x1E, 0x1F}, True),
    "NtSetInformationThread": (1, {0x11}, True),
    "NtSetInformationFile": (4, {4, 10, 13, 64, 65}, False),
}


def vocabulary(names, keys, api_names=(), sys_names=(), env_names=()):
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
    return dict(status="none", base=set(), names=set(), ioc=set(), keys=set(), moving=set())


def close_run(record):
    if record["spots"]:
        record["runs"].setdefault(frozenset(record["spots"]), None)
    record["spots"] = set()


def record_spots(body, record):
    for match in SPOT_RECORD.finditer(body):
        if match[1] is None:
            close_run(record)
        else:
            record["spots"].add((match[1].decode("utf-8", errors="replace"), int(match[2], 16)))


def pair_moving(left, right):
    only_left, only_right = left - right, right - left
    support, chosen, moving = {}, [], set()
    for name, x in only_left:
        for other, y in only_right:
            if name == other:
                support[y - x] = support.get(y - x, 0) + 1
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
    moving = set()
    for index, left in enumerate(runs):
        for right in runs[index + 1:]:
            moving.update(pair_moving(left, right))
    return moving


def fuzz_entries(value):
    tokens = value.split()
    for index in range(0, len(tokens) - 2, 3):
        if re.fullmatch(rb"[0-9a-fA-F]+", tokens[index + 2]):
            yield tokens[index].decode("utf-8", errors="replace"), int(tokens[index + 2], 16) & OFFSET_MASK


def record_boundary(body, record):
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
    return {sha: read_record_zip(os.path.join(notes_root, note["year"].split(";")[0], sha,
                                             "pfuzzer_output.zip"), sha) for sha, note in notes.items()}


def ext_match(name, vocab):
    folded = name.casefold()
    return folded in vocab["ext"] or (folded.endswith(("a", "w")) and folded[:-1] in vocab["ext"])


def note_item(line):
    api = re.match(r"^\* \[API \] (\S+)\s+@ ([0-9A-Fa-f]+)", line)
    if api:
        return ("API", api[1], int(api[2], 16) & OFFSET_MASK)
    pers = re.match(r"^\* \[PERS\] (.+)$", line)
    if pers:
        return ("PERS", pers[1].strip().lower().rstrip("\\"))
    return None


def read_note(path):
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
    def __init__(self):
        super().__init__()
        self.rows, self.row, self.cell = [], [], None
        self.span = 1

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row = []
        elif tag in ("th", "td"):
            self.cell = []
            self.span = int(dict(attrs).get("colspan", "1"))

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in ("th", "td") and self.cell is not None:
            self.row.extend(["".join(self.cell).strip()] * self.span)
            self.cell = None
        elif tag == "tr":
            self.rows.append(self.row)


def read_legend(notes_root):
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
    try:
        return int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def key_path(path):
    return "\\".join(part for part in path.lower().split("\\") if part != "wow6432node").rstrip("\\")


def pers_restore(note, record):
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
    return path == key or path.endswith("\\" + key)


def registry_items(event, handles, vocab):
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
    path = key_path(path)
    return ({("PERS", key) for key in vocab["keys"] if key_suffix(path, key)} |
            {("PERS", p) for p, keys in vocab["restore"].items() if any(key_suffix(path, k) for k in keys)})


def copy_path(value):
    if not isinstance(value, str):
        return ""
    return re.sub(r"\\{2,}", lambda _: "\\", value.replace("/", "\\")).casefold()


def copy_source(event, state, name):
    texts = event.get("texts")
    if (name in COPY_APIS and state["path"] and isinstance(texts, dict)
            and copy_path(texts.get("lpExistingFileName")) == state["path"]):
        target = copy_path(texts.get("lpNewFileName"))
        if target:
            state["copy_to"].add(target)


def copy_child(event, state):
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
    child = state["copy_pids"].get(hex_value(event.get("pid")))
    if (child is None or str(event.get("from_mod", "")).casefold() != child.casefold()
            or event.get("callee") != "sys" or "chain" in event):
        return
    name = str(event.get("fn", "")).partition("!")[2]
    address = hex_value(event.get("from"))
    if name in vocab["names"] and address is not None:
        state["copy"].setdefault(("API", name, address & OFFSET_MASK), child)


def sample_call(event, state, vocab):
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
    if name in vocab["env"]:
        state["env_calls"][name] = state["env_calls"].get(name, 0) + 1
        state["env_open"] += 1
        if address is not None:
            state["env_items"].add((name, address & OFFSET_MASK))


def close_call(event, state, vocab):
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
    index, args = HANDLE_INDEX.get(event.get("name")), event.get("args")
    if index is None or not isinstance(args, list) or len(args) <= index:
        return True
    return hex_value(args[index]) not in SELF_HANDLES


def os_class(event):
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
    name = event["name"]
    if api_name.startswith(("Nt", "Zw")) and "Nt" + api_name[2:] == name:
        return None
    if name not in vocab["layer"]:
        return "name"
    path = event.get("obj_name")
    if (name in ("NtOpenFile", "NtCreateFile") and isinstance(path, str)
            and path.casefold().endswith(OS_FILE_EXT)):
        return "file"
    return os_class(event)


def syscall_item(event, state, vocab):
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
    stack = state["stacks"].get((event.get("pid"), event.get("tid")), [])
    if stack and stack[-1][1] in vocab["env"]:
        pair = (stack[-1][1], event.get("name", ""))
        state["env_sys"][pair] = state["env_sys"].get(pair, 0) + 1


def scan_log(lines, vocab):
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
    try:
        yield from file
    except round_runner.LogUnpackError:
        counts["bad_logs"] += 1


def read_log(path, vocab, counts, mode):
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
    if not os.path.isdir(root):
        return []
    with os.scandir(root) as entries:
        return sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))


def explore_items(root, vocab, counts):
    result, runs = dict(items=set(), ext=set(), sys={}, sys_os={}, copy={}, copy_runs=0,
                        anon_items=set(), exe_items=set()), 0
    for policy in directories(root):
        log = read_log(os.path.join(root, policy), vocab, counts, "explore")
        if log is not None:
            merge_explored(result, log)
            runs += 1
    return result, runs


def merge_explored(result, log):
    for field in ("items", "ext", "anon_items", "exe_items"):
        result[field].update(log[field])
    for field in ("sys", "sys_os", "copy"):
        for item, via in log[field].items():
            result[field].setdefault(item, via)
    result["copy_runs"] += log["copy_runs"]


def sample_explored(args, sha, vocab, counts):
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
    tb, tf = note["base"], note["fuzz"]
    for item in sorted(tb | tf | ours | extra):
        offset = f"{item[2]:04X}" if item[0] == "API" else ""
        yield [sha, item[0], item[1], offset, "base" if item in tb else "fuzz" if item in tf else "",
               "base" if item in ours else "explore" if item in extra else ""]


def extended_rows(sha, note, baseline, explored, restore):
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
    remaining = baseline["sys"].keys() | explored["sys"].keys()
    for item in sorted((baseline["sys_os"].keys() | explored["sys_os"].keys()) - remaining):
        yield [sha, "SYS", item[1], f"{item[2]:04X}", "",
               "base" if item in baseline["sys_os"] else "explore", "다os",
               baseline["sys_os"].get(item, explored["sys_os"].get(item))]


def sample_result(sha, note, baseline, explored, runs, category, group):
    extra = explored["items"] - baseline["items"]
    row = compare_row(sha, note, category, group, baseline, extra, runs)
    if runs is not None:
        row["ext_explore_new"] = len(explored["ext"] - baseline["ext"])
        row["sys_explore_new"] = len(explored["sys"].keys() - baseline["sys"].keys())
    return row


def env_result(sha, row, baseline, record, counts):
    theirs = {item for item in record["base"] if item[0] not in ENV_KINDS}
    ours = baseline["env_items"]
    names = {name for name, _ in ours}
    row.update(zip(ENV_FIELDS, (len(theirs), len(record["base"]) - len(theirs), len(theirs & ours),
                               sum(name in names for name, _ in theirs - ours))))
    data = {field: baseline[field] for field in ("env_items", "env_calls", "env_sys")}
    counts["env_data"].append((sha, record, data))


def empty_counts():
    return dict(notes=0, base=0, explore=0, bad_logs=0, broken=0, unknown_base=0,
                unknown_explore=0, os_name=0, os_file=0, os_class=0, env_data=[], pers_data=[],
                copy_data=[], copy_rows=[], fold_data=[], fold_rows=[])


def compare_sample(context, folder):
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
    global COMPARE_CONTEXT
    COMPARE_CONTEXT = context


def compare_folder(folder):
    return compare_sample(COMPARE_CONTEXT, folder)


def merge_results(results, counts):
    rows, items = [], []
    for row, sample_items, sample_counts in results:
        for key, value in sample_counts.items():
            counts[key] += value
        if row is not None:
            rows.append(row)
            items.extend(sample_items)
    return rows, items


def collect(args, notes, vocab, columns, categories, counts, records):
    root = os.path.join(args.base, args.set)
    folders = [f for f in sorted(directories(root), key=str.lower) if SHA.fullmatch(f.lower())]
    context = (args, notes, vocab, columns, categories, records)
    if args.jobs == 1:
        return merge_results((compare_sample(context, f) for f in folders), counts)
    with concurrent.futures.ProcessPoolExecutor(
            max_workers=args.jobs, mp_context=multiprocessing.get_context("fork"),
            initializer=set_compare_context, initargs=(context,)) as pool:
        return merge_results(pool.map(compare_folder, folders, chunksize=1), counts)


def pers_result(row, baseline, explored, restore, counts):
    ours = baseline["items"] | explored["items"]
    hit = sum(("PERS", p) in ours for p in restore)
    row.update(zip(PERS_FIELDS, (len(restore), hit)))
    counts["pers_data"].append((len(restore), sum(len(keys) > 1 for keys in restore.values()), hit))


def summary_table(rows, columns, explored):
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
    data = counts["pers_data"]
    return ('- PERS 되살림 (D360 C): 그들 PERS 가 그 샘플 기록 "Registry key name:" 의 첫 낱말뿐이면 '
            '그들 꼴 (Run · Explorer · Winlogon · IFEO) 원래 키로도 맞춤 — 우리 규칙 · 그들 수 그대로 '
            f'· 되살린 그들 항목 {sum(n for n, _, _ in data)} (샘플 {sum(n > 0 for n, _, _ in data)} '
            f'· 원래 키 둘 이상 {sum(k for _, k, _ in data)}) · 우리 닿음 {sum(h for _, _, h in data)}')


def record_summary(vocab, counts):
    records = [record for _, record, _ in counts["env_data"]]
    none = sum(r["status"] == "none" for r in records)
    noend = sum(r["status"] == "noend" for r in records)
    empty = sum(r["status"] == "ok" and not r["base"] for r in records)
    return (f"- 실행 기록 (pfuzzer_output.zip): 견준 샘플 {len(records)} · 기록 없음 {none}"
            f" · 첫 실행 끝 없음 {noend} · To fuzz 빈 {empty} · IoC 이름 {vocab['ioc'][0]}"
            f" · To fuzz 이름 {vocab['env_total']}")


def env_item_rows(data):
    for sha, record, baseline in data:
        ours = baseline["env_items"]
        names = {name for name, _ in ours}
        for name, offset in sorted(record["base"]):
            if name not in ENV_KINDS:
                yield [sha, name, f"{offset:04X}", "base" if (name, offset) in ours
                       else "name" if name in names else ""]


def env_map_row(name, data):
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
    old = baseline["items"] | explored["items"]
    for item in sorted((baseline["copy"].keys() | explored["copy"].keys()) - old):
        their = "base" if item in note["base"] else "fuzz" if item in note["fuzz"] else ""
        ours = "base" if item in baseline["copy"] else "explore"
        child = baseline["copy"].get(item, explored["copy"].get(item))
        yield [sha, "API", item[1], f"{item[2]:04X}", their, ours, child]


def write_copy_outputs(out, rows):
    with open(os.path.join(out, "copy_items.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["sha256", "kind", "name", "offset", "their", "ours", "child"])
        writer.writerows(rows)


def their_folded(note, moving):
    full = {}
    for name, address in moving:
        item = ("API", name, address & OFFSET_MASK)
        full[item] = min(full.get(item, address), address)
    return {item: full[item] for item in note["base"] | note["fuzz"] if item in full}


def fold_item_rows(sha, note, baseline, theirs, ours):
    for item in sorted(theirs.keys() | ours):
        their = ("base" if item in note["base"] else "fuzz") if item in theirs else ""
        our = ("base" if item in baseline["items"] else "explore") if item in ours else ""
        full = f"{theirs[item]:#x}" if item in theirs else ""
        yield [sha, "API", item[1], f"{item[2]:04X}", their, our, full]


def fold_result(sha, note, record, baseline, explored, counts):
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
    with open(os.path.join(out, "fold_items.csv"), "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["sha256", "kind", "name", "offset", "their", "ours", "full"])
        writer.writerows(rows)


def write_outputs(args, rows, items, columns, vocab, counts):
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
    return ("both0" if ours == theirs == 0 else "win" if ours > theirs
            else "tie" if ours == theirs else "lose")


def standing_rows(rows, copies, folds):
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
    counts = {name: sum(row[8] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D431 승패 (사본 자식 + 그들 주소 흔들림 이름 접음): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[9] for row in rows)} ↔ 그들 {sum(row[10] for row in rows)}"
            f" · 접은 샘플 {sum(row[4] > 0 for row in data)}"
            f" · 그들 항목 {sum(row[3] for row in data)} → 이름 {sum(row[4] for row in data)}"
            f" · 우리 항목 {sum(row[5] for row in data)} → 이름 {sum(row[6] for row in data)}")


def standing_summary(rows):
    counts = {name: sum(row[1] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D317 승패 (우리 기본 ∪ 탐색 ↔ 그들 기준 ∪ 퍼징): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[2] for row in rows)} ↔ 그들 {sum(row[3] for row in rows)}")


def copy_summary(rows):
    counts = {name: sum(row[5] == name for row in rows) for name in ("win", "tie", "both0", "lose")}
    return (f"- D412 승패 (자기 사본 자식 부름도 셈): 이김 {counts['win']}"
            f" · 비김 {counts['tie']} · 둘 다 0 {counts['both0']} · 짐 {counts['lose']}"
            f" · (가) 우리 {sum(row[6] for row in rows)} ↔ 그들 {sum(row[3] for row in rows)}"
            f" · 사본 자식 샘플 {sum(row[7] > 0 for row in rows)}")


def parse_args(argv):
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
    args = parse_args(argv)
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
