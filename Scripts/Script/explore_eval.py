#!/usr/bin/env python3
"""Compare new behavior items of exploration runs with the baseline run."""
import sys

sys.dont_write_bytecode = True

import argparse
import array
import collections
import concurrent.futures
import csv
import hashlib
import io
import itertools
import json
import os
import re
import stat
import statistics

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import round_classify as rc
import round_runner

EVAL_SETS = ("malware", "malware_x86", "pfuzzer")
LEVELS = ("try", "reach")
VERDICTS = ("no_base", "no_runs", "no_extra", "strong", "mild", "fully_evasive", "inconclusive")
SPLIT_COLUMNS = ("split", "rejoin", "diff_run", "diff_base")
KEY_FIELDS = ("ev", "name", "fn", "obj_name", "port_name", "value_name", "file_name", "param_strs",
              "status", "path", "reason", "exit", "texts")
CHILD_KEY_FIELDS = ("image_path", "command_line")
SAMPLE_COLUMNS = ("set", "sha256", "base_try", "base_reach", "base_items", "runs", "usable", "shaky",
                  "hit", "split", "new_items", "new_kinds", "evasion_paths", "verdict",
                  "base_end", "usable_cmp", "own_items", "common_items", "own_shapes", "block_runs",
                  "first_own", "evasion_cmp", "verdict2")
RUN_COLUMNS = ("set", "sha256", "policy", "policy_sha256", "ok", "bad", "end", "events", "hit",
               "anchor_seq", "anchor", "shaky", *SPLIT_COLUMNS, "items", "new", "lost", "evasion",
               "exit_status", "exc_code", "shaky_cmp", "new_cmp", "lost_cmp", "new_own", "blocks", "blocks_new")
ITEM_COLUMNS = ("set", "sha256", "kind", "level", "target", "first_policy", "policies",
                "cmp_first", "cmp_policies", "common", "shape")
VERDICTS2 = ("base_stop", *VERDICTS)
TIME_ENDS = ("timeout", "cut")
CONTROL_ID = "empty2"
COMMON_SAMPLES = 4
SID_PATTERN = re.compile(r"s-1-5-21(-\d+)+")
HEX_PATTERN, DIGIT_PATTERN = re.compile(r"[0-9a-f]{8,}"), re.compile(r"\d+")


def line_key(event):
    if event is None:
        return 0
    child = event.get("child")
    values = [event.get(f) for f in KEY_FIELDS]
    values.extend([child.get(f) for f in CHILD_KEY_FIELDS] if isinstance(child, dict) else [None, None])
    data = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.blake2b(data.encode("utf-8", "surrogatepass"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


def divergence(base, run):
    prefix, suffix = 0, 0
    limit = min(len(base), len(run))
    while prefix < limit and base[prefix] == run[prefix]:
        prefix += 1
    if prefix == len(base) == len(run):
        return 0, 0, 0, 0
    while suffix < limit - prefix and base[len(base) - suffix - 1] == run[len(run) - suffix - 1]:
        suffix += 1
    left = collections.Counter(base[prefix:len(base) - suffix])
    right = collections.Counter(run[prefix:len(run) - suffix])
    return (prefix + 1, len(run) - suffix + 1 if suffix else 0,
            sum((right - left).values()), sum((left - right).values()))


def keyed_events(file, keys, all_keys):
    collecting = all_keys
    for index, line in enumerate(file):
        event = parse_event(line)
        if index == 0 and (event is None or event.get("ev") != "run_start"):
            raise ValueError("bad first event")
        collecting |= event is not None and event.get("by") == "explore"
        if collecting:
            keys.append(line_key(event))
        yield index, event


class RecordingSet(set):
    def __init__(self, scan, level):
        super().__init__()
        self.scan, self.level = scan, level

    def add(self, letter):
        item = (letter, self.level, self.scan.target(letter, self.scan.line))
        self.scan.recorded.add(item)
        self.scan.first.setdefault(item, self.scan.index)
        super().add(letter)


class ItemScan(rc.BehaviorScan):
    def __init__(self):
        super().__init__()
        self.recorded, self.line = set(), {}
        self.first, self.index, self.pair_index = {}, None, None
        self.tried, self.reached = RecordingSet(self, "try"), RecordingSet(self, "reach")
        self.handles, self.children = {}, {}
        self.call_targets = collections.OrderedDict()
        self.pair_target = "?"

    def feed(self, event):
        if event.get("by") == "explore":
            return
        self.line = event
        before = self.remote_write
        super().feed(event)
        if not before and self.remote_write:
            self.pair_target = self.process_name(event, rc.BEH_REMOTE_WRITE[1])
        if self.pair_index is None and self.write_call and self.remote_write:
            self.pair_index = self.index
        seq = rc.plain_int(event.get("seq"))
        if event.get("ev") == "api_call" and seq in self.pending:
            self.call_targets[seq] = self.api_target(event)
            if len(self.call_targets) > rc.BEH_PENDING_KEEP:
                self.call_targets.popitem(last=False)
        elif event.get("ev") == "api_ret":
            self.call_targets.pop(rc.plain_int(event.get("call")), None)
        self.update_handles(event)

    def items(self):
        result = self.recorded.copy()
        if self.write_call and self.remote_write:
            result.add(("i", "reach", self.pair_target))
        return result

    def first_lines(self):
        result = dict(self.first)
        item = ("i", "reach", self.pair_target)
        if self.write_call and self.remote_write and self.pair_index is not None:
            result[item] = min(result.get(item, self.pair_index), self.pair_index)
        return result

    def table(self, event):
        return self.handles.setdefault(rc.text_field(event, "pid"), {})

    def argument(self, event, index):
        args = event.get("args")
        return rc.parse_hex(args[index]) if isinstance(args, list) and len(args) > index else None

    def process_name(self, event, index):
        return self.table(event).get(self.argument(event, index), "?")

    def child_image(self, event):
        child = event.get("child")
        return (rc.text_field(child, "image_path") or "?") if isinstance(child, dict) else "?"

    def opened_process(self, event):
        target = event.get("target")
        pid = rc.text_field(target, "pid") if isinstance(target, dict) else None
        return self.children.get(rc.parse_hex(pid), f"pid:{pid}") if pid else "?"

    def api_target(self, event):
        name = rc.api_name(rc.text_field(event, "fn") or "")
        texts = event.get("texts")
        first = next(iter(texts.values()), None) if isinstance(texts, dict) else None
        return name + (":" + first if isinstance(first, str) and first else "")

    def target(self, letter, event):
        if event.get("ev") == "api_ret":
            return self.call_targets.get(rc.plain_int(event.get("call")), "?")
        if event.get("ev") == "api_call":
            name = rc.api_name(rc.text_field(event, "fn") or "")
            index = rc.BEH_INJECT_HANDLE_ARGS.get(name)
            return self.process_name(event, index) if letter == "i" and index is not None else (
                "?" if letter == "i" else self.api_target(event))
        if letter == "r":
            return self.table(event).get(self.argument(event, 0), "?") + "\\" + (
                rc.text_field(event, "value_name") or "")
        if letter == "f":
            return rc.text_field(event, "obj_name") or "?"
        if letter == "p":
            return self.child_image(event)
        if letter == "n":
            return f"afd:0x{rc.ioctl_code(event):x}"
        if letter == "i":
            return self.process_name(event, rc.BEH_REMOTE_ARGS[event.get("name")])
        return "?"

    def update_handles(self, event):
        status = rc.parse_hex(event.get("status"))
        if event.get("ev") != "syscall" or status is None or status >= 0x80000000:
            return
        name, child = event.get("name"), event.get("child")
        if name == "NtCreateUserProcess" and isinstance(child, dict):
            pid = rc.parse_hex(child.get("pid"))
            if pid is not None:
                self.children[pid] = self.child_image(event)
        out = event.get("out")
        if not isinstance(out, dict):
            return
        table = self.table(event)
        key, process = rc.parse_hex(out.get("KeyHandle")), rc.parse_hex(out.get("ProcessHandle"))
        if key is not None:
            root = rc.parse_hex(event.get("obj_root"))
            prefix = table.get(root, "?") + "\\" if root not in (None, 0) else ""
            table[key] = prefix + (rc.text_field(event, "obj_name") or "")
        if process is not None:
            table[process] = self.child_image(event) if name == "NtCreateUserProcess" else (
                self.opened_process(event) if name == "NtOpenProcess" else "?")


def parse_event(line):
    try:
        event = json.loads(line)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def anchor_text(event):
    name = rc.text_field(event, "name") or ""
    target = rc.text_field(event, "obj_name") or rc.text_field(event, "value_name") or ""
    return (name + " " + target).rstrip()


class EndScan:
    def __init__(self):
        self.root, self.exit_status, self.exc_code = None, "", ""

    def feed(self, event):
        pid = rc.parse_hex(event.get("pid"))
        if self.root is None and pid is not None:
            self.root = pid
        kind = event.get("ev")
        if kind == "process_exit" and pid is not None and pid == self.root:
            self.exit_status = rc.clean_token(rc.text_field(event, "status") or "")
        elif kind == "exception" and event.get("first_chance") is False:
            self.exc_code = rc.clean_token(rc.text_field(event, "code") or "")


def scan_log(file, meta, all_keys=False):
    scan, ends, hit, stop, exited = ItemScan(), EndScan(), 0, None, False
    count, anchor, anchor_seq, anchor_pos = 0, "", "", None
    keys = array.array("Q")
    for index, event in keyed_events(file, keys, all_keys):
        count += 1
        if event is None:
            continue
        ends.feed(event)
        if event.get("by") == "explore":
            hit += 1
            if anchor_pos is None:
                anchor, anchor_seq, anchor_pos = anchor_text(event), event.get("seq", ""), index
        else:
            scan.index = index
            scan.feed(event)
        if event.get("ev") == "stop" and stop is None:
            stop = "stop:" + (rc.text_field(event, "reason") or "?")
        exited |= event.get("ev") == "run_end"
    if not count:
        raise ValueError("empty events")
    end = stop or ("exit" if exited else "timeout" if meta.get("timed_out") is True else "cut")
    return dict(end=end, events=count, hit=hit, anchor=anchor, anchor_seq=anchor_seq,
                anchor_pos=anchor_pos, keys=keys, marks=scan.items(), firsts=scan.first_lines(),
                base_try=scan.letters(True), base_reach=scan.letters(False),
                exit_status=ends.exit_status, exc_code=ends.exc_code)


def read_blocks(path):
    file = round_runner.open_box_log(os.path.join(path, round_runner.EXPLORE_BLOCKS_FILE))
    if file is None:
        return None
    try:
        with file:
            return {line.rstrip(b"\n") for line in file}
    except (OSError, round_runner.LogUnpackError):
        return None


def read_run(path, set_name, sha, policy, all_keys=False):
    row = dict.fromkeys(RUN_COLUMNS, "")
    row.update(set=set_name, sha256=sha, policy=policy, ok=0, bad="meta")
    meta, error = rc.load_meta(path, sha, set_name)
    if error:
        return row
    data = meta.get("policy")
    if isinstance(data, dict):
        row["policy_sha256"] = rc.text_field(data, "sha256") or ""
    if not isinstance(data, dict) or data.get("id") != policy:
        row["bad"] = "policy"
        return row
    row["bad"] = "events"
    file = round_runner.open_box_log(os.path.join(path, "events.jsonl"))
    if file is None:
        return row
    try:
        with file:
            result = scan_log(file, meta, all_keys)
    except (ValueError, OSError, round_runner.LogUnpackError):
        return row
    row.update(result, ok=1, bad="", items=len(result["marks"]))
    blocks = read_blocks(path)
    row.update(_blocks=blocks, blocks="" if blocks is None else len(blocks))
    return row


def is_shaky(base_path, path, anchor_pos):
    base = round_runner.open_box_log(os.path.join(base_path, "events.jsonl"))
    other = round_runner.open_box_log(os.path.join(path, "events.jsonl"))
    if base is None or other is None:
        if base is not None:
            base.close()
        if other is not None:
            other.close()
        return True
    with base, other:
        pairs = itertools.zip_longest(base, other)
        if anchor_pos is not None:
            pairs = itertools.islice(pairs, anchor_pos)
        return any(left != right for left, right in pairs)


def verdict(base, usable, new):
    if base is None:
        return "no_base"
    if not usable:
        return "no_runs"
    if not base:
        return "fully_evasive" if new else "inconclusive"
    if not new:
        return "no_extra"
    pairs = {(kind, level) for kind, level, _ in base}
    return "strong" if any((kind, level) not in pairs for kind, level, _ in new) else "mild"


def compare_runs(base, row, paths, base_id):
    if base is None or not row["ok"] or row is base:
        return
    policy = row["policy"]
    row["shaky"] = int(is_shaky(paths[base_id], paths[policy], row["anchor_pos"]))
    new, lost = row["marks"] - base["marks"], base["marks"] - row["marks"]
    row.update(new=len(new), lost=len(lost))
    row["evasion"] = int(not row["shaky"] and row["hit"] > 0 and bool(lost) and not new)
    row["_new"] = new if not row["shaky"] else set()
    if not row["shaky"] and row["hit"] > 0:
        values = divergence(memoryview(base["keys"])[row["anchor_pos"] + 1:], memoryview(row["keys"])[1:])
        row.update(zip(SPLIT_COLUMNS, values))


def compare_cmp(base, row, paths, base_id):
    if base is None or not row["ok"] or row is base:
        return
    base_cut, run_cut = base["end"] in TIME_ENDS, row["end"] in TIME_ENDS
    limit = min(base["events"], row["events"], *(() if row["anchor_pos"] is None else (row["anchor_pos"],)))
    shaky = is_shaky(paths[base_id], paths[row["policy"]], limit) if base_cut or run_cut else row["shaky"]
    new = {i for i in row["marks"] - base["marks"] if not base_cut or row["firsts"][i] < base["events"]}
    lost = {i for i in base["marks"] - row["marks"] if not run_cut or base["firsts"][i] < row["events"]}
    row.update(shaky_cmp=int(shaky), new_cmp=len(new), lost_cmp=len(lost), _cmp=new)
    blocks, base_blocks = row.get("_blocks"), base.get("_blocks")
    if blocks is not None and base_blocks is not None:
        row["blocks_new"] = len(blocks - base_blocks)


def read_sample_runs(paths, set_name, sha, base_id):
    baseline = read_run(paths[base_id], set_name, sha, base_id, True) if base_id in paths else None
    base = baseline if baseline is not None and baseline["ok"] else None
    rows = []
    for name in sorted(paths):
        row = baseline if name == base_id else read_run(paths[name], set_name, sha, name)
        compare_runs(base, row, paths, base_id)
        compare_cmp(base, row, paths, base_id)
        if row is not base:
            drop_scratch(row)
        rows.append(row)
    if base is not None:
        drop_scratch(base)
    return rows, base


def drop_scratch(row):
    for key in ("keys", "firsts", "_blocks"):
        row.pop(key, None)


def item_order(item):
    kind, level, target = item
    return rc.BEH_LETTERS.index(kind), LEVELS.index(level), target


def item_key(item):
    kind, level, target = item
    return kind, level, SID_PATTERN.sub("s-1-5-21-*", target.lower())


def item_shape(target):
    piece = re.split(r"[\\/:]", target)[-1].lower()
    return DIGIT_PATTERN.sub("#", HEX_PATTERN.sub("#", piece))


def is_control(policy, arms):
    return policy == CONTROL_ID or bool(arms) and policy[:1] not in arms


def is_rule_run(policy, base_id, arms):
    return policy != base_id and not is_control(policy, arms)


def arm_rows(rows, base_id, arm, arms):
    return [row for row in rows if arm is None or row["policy"] == base_id or is_control(row["policy"], arms)
            or row["policy"][:1] == arm]


def old_sample(set_name, sha, rows, base, base_id, sources):
    sample = dict.fromkeys(SAMPLE_COLUMNS, "")
    others = [row for row in rows if row["policy"] != base_id]
    sample.update(set=set_name, sha256=sha, runs=len(others), verdict="no_base", verdict2="no_base")
    if base is not None:
        usable = [row for row in others if row["ok"] and row["shaky"] == 0]
        sample.update(base_try=base["base_try"] or "", base_reach=base["base_reach"] or "",
                      base_items=base["items"], usable=len(usable),
                      shaky=sum(row["shaky"] == 1 for row in others), hit=sum(row["hit"] > 0 for row in usable),
                      split=sum(row["split"] != "" and row["split"] >= 1 for row in usable),
                      new_items=len(sources), new_kinds="".join(k for k in rc.BEH_LETTERS
                                                              if any(i[0] == k for i in sources)),
                      evasion_paths=sum(row["evasion"] for row in usable),
                      verdict=verdict(base["marks"], usable, sources))
    return sample


def arm_bundle(set_name, sha, rows, base, base_id):
    sources, cmp_sources = collections.defaultdict(list), collections.defaultdict(list)
    for row in rows:
        for item in row.get("_new", ()):
            sources[item].append(row["policy"])
        for item in row.get("_cmp", ()) if row["shaky_cmp"] == 0 else ():
            cmp_sources[item].append(row["policy"])
    return dict(sample=old_sample(set_name, sha, rows, base, base_id, sources), rows=rows, base=base,
                sources=sources, cmp=cmp_sources)


def sample_task(task):
    set_name, sha, folder, base_id, arms = task
    paths = {name: path for name, path in directories(folder)}
    rows, base = read_sample_runs(paths, set_name, sha, base_id)
    for row in rows:
        row["anchor"] = rc.clean_text(row["anchor"], rc.NOTE_LIMIT)
    keys = {item_key(item) for row in rows if row["shaky_cmp"] == 0 for item in row["_cmp"]}
    bundles = [arm_bundle(set_name, sha, arm_rows(rows, base_id, arm, arms), base, base_id)
               for arm in arms or (None,)]
    return bundles, keys


def common_keys(key_sets):
    counts = collections.Counter(key for keys in key_sets for key in keys)
    return frozenset(key for key, count in counts.items() if count >= COMMON_SAMPLES)


def cmp_sample(rows, base, base_id, arms, common):
    usable = [row for row in rows if row["shaky_cmp"] == 0]
    keys = {item_key(item) for row in usable for item in row["_cmp"]}
    own = keys - common
    rules = [row for row in rows if is_rule_run(row["policy"], base_id, arms)]
    first = next((n for n, row in enumerate(rules, 1) if row["shaky_cmp"] == 0 and row["new_own"] > 0), "")
    rule_ids = {row["policy"] for row in rules}
    return dict(base_end=base["end"], usable_cmp=len(usable), own_items=len(own), common_items=len(keys & common),
                own_shapes=len({(kind, level, item_shape(target)) for kind, level, target in own}),
                block_runs=sum(row["policy"] in rule_ids and row["blocks_new"] not in ("", 0) for row in usable),
                first_own=first,
                evasion_cmp=sum(row["hit"] > 0 and row["lost_cmp"] > 0 and row["new_cmp"] == 0 for row in usable),
                verdict2="base_stop" if base["end"].startswith("stop:") else verdict(base["marks"], usable, own))


def item_rows(sample, sources, cmp_sources, common):
    rows = []
    for item in sorted(set(sources) | set(cmp_sources), key=item_order):
        kind, level, target = item
        old, new = sources.get(item, ()), cmp_sources.get(item, ())
        rows.append(dict(set=sample["set"], sha256=sample["sha256"], kind=kind, level=level,
                         target=rc.clean_text(target, rc.NOTE_LIMIT), first_policy=min(old) if old else "",
                         policies=len(old), cmp_first=min(new) if new else "", cmp_policies=len(new),
                         common=int(item_key(item) in common),
                         shape=rc.clean_text(item_shape(item_key(item)[2]), rc.NOTE_LIMIT)))
    return rows


def finish_bundle(bundle, common, base_id, arms):
    rows, base, sample = bundle["rows"], bundle["base"], bundle["sample"]
    for row in rows:
        if "_cmp" in row:
            row["new_own"] = len({item_key(item) for item in row["_cmp"]} - common)
    if base is not None:
        sample.update(cmp_sample(rows, base, base_id, arms, common))
    return sample, rows, item_rows(sample, bundle["sources"], bundle["cmp"], common)


def directories(path):
    try:
        with os.scandir(path) as entries:
            return sorted((e.name, e.path) for e in entries if e.is_dir(follow_symlinks=False)
                          and not (e.name.startswith(".meta.") and e.name.endswith(".tmp")))
    except FileNotFoundError:
        return []


def load_inputs(args, arms=()):
    if args.jobs < 1 or re.fullmatch(r"[0-9A-Za-z._-]{1,64}", args.base) is None or args.base in (".", ".."):
        raise ValueError("bad jobs or base")
    folder = os.path.join(args.runs_root, "round" + args.round)
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise ValueError("round is not a directory")
    text = round_runner.read_box_text(os.path.join(folder, "runner.json"), round_runner.META_LIMIT)
    runner = json.loads(text) if text is not None else None
    if not isinstance(runner, dict) or runner.get("mode") != round_runner.MODE_EXPLORE:
        raise ValueError("bad explore runner.json")
    sets = dict(directories(folder))
    tasks = [(s, sha, path, args.base, arms) for s in EVAL_SETS if s in sets
             for sha, path in directories(sets[s])]
    return runner, tasks


def csv_text(columns, rows):
    file = io.StringIO(newline="")
    writer = csv.DictWriter(file, fieldnames=columns, lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return file.getvalue()


def split_summary(runs, cell):
    counted = [row for row in runs if row["split"] != ""]
    split = [row for row in counted if row["split"] >= 1]
    totals = (len(counted), len(split), len(counted) - len(split),
              sum(row["rejoin"] >= 1 for row in split), sum(row["rejoin"] == 0 for row in split))
    return ("", "## 갈림 (걸린 usable 실행)", "", "| 걸림 | 갈림 | 안 갈림 | 다시 만남 | 끝까지 다름 |",
            "|---|---|---|---|---|", "| " + " | ".join(cell(n) for n in totals) + " |")


def summary_text(args, runner, samples, runs, items):
    meanings = ("기준 실행 없음 · ok 아님", "쓸 수 있는 실행 0", "기준 행위 있음 · 새 항목 0",
                "새 (글자, 단계) 있음", "대상만 새것", "기준 행위 없음 · 새 항목 있음", "기준 행위 없음 · 새 항목 0")
    counts = collections.Counter(row["verdict"] for row in samples)
    cell = lambda value: rc.md_cell(value) if value not in (None, "") else "-"
    lines = [f"# 탐색 평가 r{args.round}", "", f"- 기준 정책: {cell(args.base)}",
             f"- 에뮬레이터 sha256: {cell(runner.get('emulator_sha256'))}", f"- api: {cell(runner.get('api'))}",
             "", "## 판정", "", "| 판정 | 뜻 | 샘플 |", "|---|---|---|"]
    lines.extend(f"| {cell(v)} | {cell(m)} | {counts[v]} |" for v, m in zip(VERDICTS, meanings))
    others = [row for row in runs if row["policy"] != args.base]
    totals = (len(others), sum(row["ok"] for row in others), sum(row["shaky"] == 1 for row in others),
              sum(int(row["hit"] or 0) for row in samples),
              sum(int(row["evasion_paths"] or 0) for row in samples))
    lines.extend(("", "## 실행 (기준 밖)", "", "| 전체 | ok | 흔들림 | 걸림 | 회피 경로 |",
                  "|---|---|---|---|---|", "| " + " | ".join(cell(n) for n in totals) + " |"))
    lines.extend(split_summary(runs, cell))
    lines.extend(("", "## 새 항목", "", "| 글자 | try | reach |", "|---|---|---|"))
    kinds = collections.Counter((row["kind"], row["level"]) for row in items if row["policies"] > 0)
    lines.extend(f"| {k} | {kinds[k, 'try']} | {kinds[k, 'reach']} |" for k in rc.BEH_LETTERS)
    lines.extend(cmp_summary(samples, cell))
    return "\n".join(lines) + "\n"


def cmp_summary(samples, cell):
    counts = collections.Counter(row["verdict2"] for row in samples)
    totals = [sum(int(row[key] or 0) for row in samples)
              for key in ("usable_cmp", "own_items", "own_shapes", "common_items", "block_runs", "evasion_cmp")]
    lines = ["", "## 같이 간 구간 · 자기 고침 뺌 (05 394 ② ④ ⑥)", "",
             "| usable_cmp | own | 꼴 | common | 블록 새 실행 | 회피 |", "|---|---|---|---|---|---|",
             "| " + " | ".join(cell(n) for n in totals) + " |", "", "| verdict2 | 샘플 |", "|---|---|"]
    lines.extend(f"| {cell(v)} | {counts[v]} |" for v in VERDICTS2)
    return lines


def arm_line(arm, samples, runs, base_id, arms):
    usable = [row for row in runs if is_rule_run(row["policy"], base_id, arms) and row["shaky_cmp"] == 0]
    hits = [row for row in usable if row["hit"] > 0]
    idle = sum(row["new_own"] == 0 and row["blocks_new"] in (0, "") for row in hits)
    firsts = [row["first_own"] for row in samples if row["first_own"] != ""]
    counts = collections.Counter(row["verdict2"] for row in samples)
    totals = [sum(int(row[key] or 0) for row in samples) for key in ("own_items", "own_shapes", "common_items")]
    cells = [arm, sum(is_rule_run(row["policy"], base_id, arms) for row in runs), len(usable), len(hits), *totals,
             *(counts[v] for v in ("strong", "mild", "fully_evasive", "no_extra")),
             f"{statistics.median(firsts):g}" if firsts else "-", f"{idle}/{len(hits)}"]
    return "| " + " | ".join(str(cell) for cell in cells) + " |"


def arms_text(args, runner, arms, tables):
    cell = lambda value: rc.md_cell(value) if value not in (None, "") else "-"
    lines = [f"# 탐색 팔 r{args.round}", "", f"- 기준 정책: {cell(args.base)}",
             f"- 에뮬레이터 sha256: {cell(runner.get('emulator_sha256'))}", f"- api: {cell(runner.get('api'))}", "",
             "| 팔 | 규칙 실행 | usable_cmp | 걸림 | own | 꼴 | common | strong | mild | fully_evasive | no_extra"
             " | first_own 가운데 | 헛시도 |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    lines.extend(arm_line(arm, samples, runs, args.base, arms) for arm, (samples, runs) in zip(arms, tables))
    return "\n".join(lines) + "\n"


def parse_arms(text, base_id):
    if text is None:
        return ()
    arms = tuple(text.split(","))
    if (any(re.fullmatch(r"[a-z0-9]", arm) is None for arm in arms) or len(set(arms)) != len(arms)
            or base_id[:1] in arms):
        raise ValueError(f"bad arms: {text}")
    return arms


def evaluate(tasks, jobs):
    if jobs == 1:
        results = list(map(sample_task, tasks))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(sample_task, tasks))
    results.sort(key=lambda result: (EVAL_SETS.index(result[0][0]["sample"]["set"]), result[0][0]["sample"]["sha256"]))
    return results


def arm_texts(args, runner, bundles, common, arms, prefix):
    finished = [finish_bundle(bundle, common, args.base, arms) for bundle in bundles]
    samples = [sample for sample, _, _ in finished]
    runs = [row for _, rows, _ in finished for row in rows]
    items = [row for _, _, rows in finished for row in rows]
    texts = {prefix + "samples.csv": csv_text(SAMPLE_COLUMNS, samples), prefix + "runs.csv": csv_text(RUN_COLUMNS, runs),
             prefix + "items.csv": csv_text(ITEM_COLUMNS, items),
             prefix + "summary.md": summary_text(args, runner, samples, runs, items)}
    return texts, (samples, runs)


def run(args):
    arms = parse_arms(args.arms, args.base)
    runner, tasks = load_inputs(args, arms)
    results = evaluate(tasks, args.jobs)
    common = common_keys(keys for _, keys in results)
    texts, tables = {}, []
    for index, arm in enumerate(arms or (None,)):
        bundles = [result[0][index] for result in results]
        arm_text, table = arm_texts(args, runner, bundles, common, arms, f"arm-{arm}/" if arm else "")
        texts.update(arm_text)
        tables.append(table)
    if arms:
        texts["arms.md"] = arms_text(args, runner, arms, tables)
    out = os.path.join(args.out_root, "round" + args.round)
    for name, text in texts.items():
        os.makedirs(os.path.dirname(os.path.join(out, name)), exist_ok=True)
        rc.write_text_atomic(os.path.join(out, name), text)
    arm_note = f" arms {','.join(arms)}" if arms else ""
    print(f"explore_eval r{args.round}: samples {len(tables[0][0])} runs {len(tables[0][1])}{arm_note} → {out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=round_runner.round_arg, required=True)
    parser.add_argument("--runs-root", default="lab/runs/explore")
    parser.add_argument("--out-root", default="lab/explore")
    parser.add_argument("--base", default="empty")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--arms", default=None)
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (ValueError, OSError, round_runner.LogUnpackError) as error:
        print(f"explore_eval: {error}", file=sys.stderr)
        return round_runner.EXIT_START


if __name__ == "__main__":
    sys.exit(main())
