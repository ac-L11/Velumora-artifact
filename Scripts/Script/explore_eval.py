#!/usr/bin/env python3
"""탐색 실행의 새 행위 항목을 기준 실행과 견준다.

python3 -B Script/explore_eval.py --round 90 --runs-root lab/runs/explore --out-root lab/explore [--arms f,c,d]
계획 = _workspace/00_planner/BM05_explore-eval.md · BM06_explore-split.md · BR06_explore-fuzz.md "a" · 설계 explore20.md X4a · X4b.
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
"""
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
# [추측] 도구 규칙 — D199 (BM06): 이름·글·결과만 투영하며 pid·tid도 세는 값이라 뺀다 (A).
# 칸 근거: Src/EventLog.cpp:445 param_strs · :517 texts · :955 글 칸 · :1060 ~ :1061 child.
# 뺌: seq·pid·tid·call, 핸들·주소, by·explore 등 우리 표시 (계획 1.1).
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
# [추측] 도구 규칙 — BR06 (05 394 ⑥): 기준이 stop이면 판정을 따로 둔다.
VERDICTS2 = ("base_stop", *VERDICTS)
# [추측] 도구 규칙 — BR06 (05 394 ④): 시간에 끊긴 끝 (scan_log의 end 넷 가운데 둘).
TIME_ENDS = ("timeout", "cut")
# Script/explore_drive.py:33 CONTROL_ID와 같은 대조 정책 (드라이버가 이 파일을 import 하므로 옮겨 적음).
CONTROL_ID = "empty2"
# [추측] 도구 규칙 — BR06 (05 394 ② "3 넘게"): 모든 팔을 합쳐 4 샘플 이상이면 common.
COMMON_SAMPLES = 4
# [추측] 도구 규칙 — BR06 (05 394 ②): 사용자 SID 꼬리를 접는다 (소문자 뒤).
SID_PATTERN = re.compile(r"s-1-5-21(-\d+)+")
# [추측] 도구 규칙 — BR06 (05 394 ②): 꼴은 16 진 8 자 이상을 먼저, 그다음 숫자 묶음을 접는다.
HEX_PATTERN, DIGIT_PATTERN = re.compile(r"[0-9a-f]{8,}"), re.compile(r"\d+")


def line_key(event):
    """투영한 값 목록을 실행마다 같은 64비트 열쇠로 만든다."""
    if event is None:
        return 0
    child = event.get("child")
    values = [event.get(f) for f in KEY_FIELDS]
    values.extend([child.get(f) for f in CHILD_KEY_FIELDS] if isinstance(child, dict) else [None, None])
    data = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.blake2b(data.encode("utf-8", "surrogatepass"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


# [추측] 도구 규칙 — D199 (BM06): 가운데는 개수 차이 (B), 다시 만남은 공통 꼬리 (C).
def divergence(base, run):
    """공통 앞뒤를 빼고 갈림·다시 만남·가운데 개수 차이를 낸다."""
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


# [추측] 도구 규칙 — D199 (BM06): 원문 줄마다 8바이트, 기준 전부·실행 anchor부터 모은다.
def keyed_events(file, keys, all_keys):
    """각 원문 줄을 한 번 풀고 필요한 구간의 열쇠를 모은다."""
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
    """글자가 들어갈 때 현재 줄의 항목도 기록한다."""

    def __init__(self, scan, level):
        """기록할 스캐너와 단계를 받는다."""
        super().__init__()
        self.scan, self.level = scan, level

    def add(self, letter):
        """중복 글자도 대상별로 기록하고 첫 줄 차례를 남긴 뒤 집합에 넣는다."""
        item = (letter, self.level, self.scan.target(letter, self.scan.line))
        self.scan.recorded.add(item)
        self.scan.first.setdefault(item, self.scan.index)
        super().add(letter)


# [추측] 도구 규칙 — D197 (BM05): 항목 규칙은 상속하고 대상만 붙인다.
class ItemScan(rc.BehaviorScan):
    """기존 행위 셈을 대상과 단계가 있는 항목으로 확장한다."""

    def __init__(self):
        """실행 안의 핸들·자식·API 대기표를 준비한다."""
        super().__init__()
        self.recorded, self.line = set(), {}
        # [추측] 도구 규칙 — BR06 (05 394 ④): 항목마다 처음 나온 원문 줄 차례 (index는 scan_log가 줌).
        self.first, self.index, self.pair_index = {}, None, None
        self.tried, self.reached = RecordingSet(self, "try"), RecordingSet(self, "reach")
        self.handles, self.children = {}, {}
        self.call_targets = collections.OrderedDict()
        self.pair_target = "?"

    def feed(self, event):
        """탐색이 만든 줄을 빼고 원래 규칙 다음에 이름표를 갱신한다."""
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
        """마지막 원격 쓰기 짝까지 합친 항목 사본을 낸다."""
        result = self.recorded.copy()
        if self.write_call and self.remote_write:
            result.add(("i", "reach", self.pair_target))
        return result

    def first_lines(self):
        """항목마다 첫 원문 줄 차례를 내며 원격 쓰기 짝은 짝이 선 줄로 둔다."""
        result = dict(self.first)
        item = ("i", "reach", self.pair_target)
        if self.write_call and self.remote_write and self.pair_index is not None:
            result[item] = min(result.get(item, self.pair_index), self.pair_index)
        return result

    def table(self, event):
        """현재 pid의 키·프로세스 핸들 표를 얻는다."""
        return self.handles.setdefault(rc.text_field(event, "pid"), {})

    def argument(self, event, index):
        """인자의 핸들을 정수로 읽되 없는 인자는 None으로 둔다."""
        args = event.get("args")
        return rc.parse_hex(args[index]) if isinstance(args, list) and len(args) > index else None

    def process_name(self, event, index):
        """현재 pid에서 인자 핸들의 프로세스 이름을 찾는다."""
        return self.table(event).get(self.argument(event, index), "?")

    def child_image(self, event):
        """Src/EventLog.cpp:463의 child.image_path를 읽는다."""
        child = event.get("child")
        return (rc.text_field(child, "image_path") or "?") if isinstance(child, dict) else "?"

    def opened_process(self, event):
        """Src/EventLog.cpp:465의 target.pid를 자식 표에서 찾는다."""
        target = event.get("target")
        pid = rc.text_field(target, "pid") if isinstance(target, dict) else None
        return self.children.get(rc.parse_hex(pid), f"pid:{pid}") if pid else "?"

    def api_target(self, event):
        """Src/EventLog.cpp:517의 texts 첫 값만 API 이름 뒤에 붙인다."""
        name = rc.api_name(rc.text_field(event, "fn") or "")
        texts = event.get("texts")
        first = next(iter(texts.values()), None) if isinstance(texts, dict) else None
        return name + (":" + first if isinstance(first, str) and first else "")

    # [추측] 도구 규칙 — D197 (BM05): 대상은 원문 그대로 열쇠에 쓴다.
    # [정적] semantics NtSetValueKey:37 — KeyHandle은 첫 인자.
    def target(self, letter, event):
        """줄 종류에 맞는 대상 이름을 원문으로 돌려준다."""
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

    # Src/nt/Syscall.cpp:808 ~ :812 ProcessHandle · :826 ~ :829 KeyHandle.
    def update_handles(self, event):
        """성공한 syscall의 자식과 out 핸들 이름만 덮어쓴다."""
        status = rc.parse_hex(event.get("status"))
        # [문서] MS-ERREF 2.3 — 성공·알림 상태.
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
    """깨진 줄과 사전 아닌 JSON은 None으로 둔다."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    return event if isinstance(event, dict) else None


def anchor_text(event):
    """첫 탐색 줄의 이름과 대상 글을 합친다."""
    name = rc.text_field(event, "name") or ""
    target = rc.text_field(event, "obj_name") or rc.text_field(event, "value_name") or ""
    return (name + " " + target).rstrip()


# [추측] 도구 규칙 — BR06 (05 394 ⑤): 루트 = 첫 pid 줄 (Script/round_classify.py:2254 W02 표 1과 같은 규칙).
class EndScan:
    """루트 프로세스의 끝 상태와 마지막 둘째 기회 예외 코드를 모은다."""

    def __init__(self):
        """루트 pid와 두 칸을 비워 둔다."""
        self.root, self.exit_status, self.exc_code = None, "", ""

    # Src/EventLog.cpp:337 process_exit status · :311 code · :313 first_chance (값 꼴 :817 · :841 "0x%08x").
    def feed(self, event):
        """첫 pid를 루트로 잡고 끝 상태와 예외 코드를 덮어쓴다."""
        pid = rc.parse_hex(event.get("pid"))
        if self.root is None and pid is not None:
            self.root = pid
        kind = event.get("ev")
        if kind == "process_exit" and pid is not None and pid == self.root:
            self.exit_status = rc.clean_token(rc.text_field(event, "status") or "")
        elif kind == "exception" and event.get("first_chance") is False:
            self.exc_code = rc.clean_token(rc.text_field(event, "code") or "")


# [추측] 도구 규칙 — D197 (BM05): end는 stop, exit, timeout, cut 순서.
def scan_log(file, meta, all_keys=False):
    """원문 줄 수와 첫 걸림·종료 및 항목을 한 번에 모은다."""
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


# BR05 X8 곁 파일 (Script/round_runner.py:84 EXPLORE_BLOCKS_FILE — 정책 작업에서만 생김 · .zst도 찾음).
def read_blocks(path):
    """실행 폴더 블록 파일의 서로 다른 줄 집합을 읽고 없거나 못 읽으면 None을 낸다."""
    file = round_runner.open_box_log(os.path.join(path, round_runner.EXPLORE_BLOCKS_FILE))
    if file is None:
        return None
    try:
        with file:
            return {line.rstrip(b"\n") for line in file}
    except (OSError, round_runner.LogUnpackError):
        return None


def read_run(path, set_name, sha, policy, all_keys=False):
    """실행 경계를 검사하고 실패한 로그의 셈을 모두 버린다."""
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


# [추측] 도구 규칙 — D197 (BM05): anchor 앞 원문만 함께 흘려 읽는다.
def is_shaky(base_path, path, anchor_pos):
    """걸림이 없으면 끝까지, 있으면 그 줄 앞까지만 바이트를 견준다."""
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


# [추측] 도구 규칙 — D197 (BM05) · PFUZZER p.9: 단계까지 새로우면 strong.
def verdict(base, usable, new):
    """기준 유무·쓸 수 있는 실행·새 단계 순으로 판정한다."""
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


# [추측] 도구 규칙 — D197 (BM05): 새 항목은 usable 실행만 합친다 (출처는 팔마다 arm_bundle이 모음).
def compare_runs(base, row, paths, base_id):
    """기준과의 차이를 세고 usable 실행의 새 항목을 행에 남긴다."""
    if base is None or not row["ok"] or row is base:
        return
    policy = row["policy"]
    row["shaky"] = int(is_shaky(paths[base_id], paths[policy], row["anchor_pos"]))
    new, lost = row["marks"] - base["marks"], base["marks"] - row["marks"]
    row.update(new=len(new), lost=len(lost))
    # [추측] 도구 규칙 — D197 (BM05) · PFUZZER p.14: 잃고 새것 없는 길.
    row["evasion"] = int(not row["shaky"] and row["hit"] > 0 and bool(lost) and not new)
    row["_new"] = new if not row["shaky"] else set()
    if not row["shaky"] and row["hit"] > 0:
        values = divergence(memoryview(base["keys"])[row["anchor_pos"] + 1:], memoryview(row["keys"])[1:])
        row.update(zip(SPLIT_COLUMNS, values))


# [추측] 도구 규칙 — BR06 (05 394 ④): 견줄 줄 수 = 짧은 쪽 events와 anchor_pos 가운데 작은 것.
def compare_cmp(base, row, paths, base_id):
    """시간 끝 실행은 기준과 같이 간 구간까지만 바이트·항목을 견준다."""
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
    """기준부터 읽고 실행 하나씩 비교하여 열쇠 배열을 바로 버린다."""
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
    """비교가 끝난 열쇠 배열·첫 줄 표·블록 집합을 버린다."""
    for key in ("keys", "firsts", "_blocks"):
        row.pop(key, None)


def item_order(item):
    """글자·단계·대상 원문 차례로 정렬한다."""
    kind, level, target = item
    return rc.BEH_LETTERS.index(kind), LEVELS.index(level), target


def item_key(item):
    """글자·단계와 소문자·SID 접은 대상을 열쇠로 낸다."""
    kind, level, target = item
    return kind, level, SID_PATTERN.sub("s-1-5-21-*", target.lower())


def item_shape(target):
    """대상 마지막 조각의 16 진·숫자 묶음을 접은 꼴 글을 낸다."""
    piece = re.split(r"[\\/:]", target)[-1].lower()
    return DIGIT_PATTERN.sub("#", HEX_PATTERN.sub("#", piece))


# [추측] 도구 규칙 — BR06: 대조 = empty2, --arms 때는 팔 글자로 시작하지 않는 id까지.
def is_control(policy, arms):
    """대조 실행 id인지 본다."""
    return policy == CONTROL_ID or bool(arms) and policy[:1] not in arms


def is_rule_run(policy, base_id, arms):
    """기준·대조가 아닌 규칙 실행 id인지 본다."""
    return policy != base_id and not is_control(policy, arms)


def arm_rows(rows, base_id, arm, arms):
    """팔 하나에 들어갈 기준·대조·그 팔 실행만 고른다."""
    return [row for row in rows if arm is None or row["policy"] == base_id or is_control(row["policy"], arms)
            or row["policy"][:1] == arm]


def old_sample(set_name, sha, rows, base, base_id, sources):
    """옛 판정 규칙으로 샘플 행의 옛 칸을 채운다."""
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
    """팔 하나의 옛 샘플 칸과 옛·cmp 새 항목 출처를 모은다."""
    sources, cmp_sources = collections.defaultdict(list), collections.defaultdict(list)
    for row in rows:
        for item in row.get("_new", ()):
            sources[item].append(row["policy"])
        for item in row.get("_cmp", ()) if row["shaky_cmp"] == 0 else ():
            cmp_sources[item].append(row["policy"])
    return dict(sample=old_sample(set_name, sha, rows, base, base_id, sources), rows=rows, base=base,
                sources=sources, cmp=cmp_sources)


def sample_task(task):
    """샘플 하나를 한 번 읽고 팔마다 행 묶음과 usable_cmp 새 항목 열쇠를 낸다."""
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
    """샘플마다 한 번씩 센 열쇠 가운데 COMMON_SAMPLES 이상인 것을 낸다."""
    counts = collections.Counter(key for keys in key_sets for key in keys)
    return frozenset(key for key, count in counts.items() if count >= COMMON_SAMPLES)


def cmp_sample(rows, base, base_id, arms, common):
    """같이 간 구간 칸과 자기 고침을 뺀 판정을 낸다."""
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
    """옛 새 항목과 cmp 새 항목을 합쳐 항목 차례로 낸다."""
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
    """common을 안 뒤 실행·샘플 새 칸을 채우고 세 CSV 행 묶음을 낸다."""
    rows, base, sample = bundle["rows"], bundle["base"], bundle["sample"]
    for row in rows:
        if "_cmp" in row:
            row["new_own"] = len({item_key(item) for item in row["_cmp"]} - common)
    if base is not None:
        sample.update(cmp_sample(rows, base, base_id, arms, common))
    return sample, rows, item_rows(sample, bundle["sources"], bundle["cmp"], common)


def directories(path):
    """링크를 따라가지 않고 실제 하위 폴더만 이름 차례로 낸다."""
    try:
        with os.scandir(path) as entries:
            return sorted((e.name, e.path) for e in entries if e.is_dir(follow_symlinks=False)
                          and not (e.name.startswith(".meta.") and e.name.endswith(".tmp")))
    except FileNotFoundError:
        return []


def load_inputs(args, arms=()):
    """출력 폴더를 만들기 전에 회차와 옵션을 검사한다."""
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
    """UTF-8로 쓸 LF CSV 글을 만든다."""
    file = io.StringIO(newline="")
    writer = csv.DictWriter(file, fieldnames=columns, lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return file.getvalue()


def split_summary(runs, cell):
    """걸린 usable 실행의 갈림과 공통 꼬리 유무를 표로 낸다."""
    counted = [row for row in runs if row["split"] != ""]
    split = [row for row in counted if row["split"] >= 1]
    totals = (len(counted), len(split), len(counted) - len(split),
              sum(row["rejoin"] >= 1 for row in split), sum(row["rejoin"] == 0 for row in split))
    return ("", "## 갈림 (걸린 usable 실행)", "", "| 걸림 | 갈림 | 안 갈림 | 다시 만남 | 끝까지 다름 |",
            "|---|---|---|---|---|", "| " + " | ".join(cell(n) for n in totals) + " |")


def summary_text(args, runner, samples, runs, items):
    """판정·실행·새 항목 표를 경로 없이 만든다."""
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
    # 옛 표는 옛 새 항목 (policies > 0) 만 센다 — cmp 만 줄 (BR06) 이 옛 값을 바꾸지 않게.
    kinds = collections.Counter((row["kind"], row["level"]) for row in items if row["policies"] > 0)
    lines.extend(f"| {k} | {kinds[k, 'try']} | {kinds[k, 'reach']} |" for k in rc.BEH_LETTERS)
    lines.extend(cmp_summary(samples, cell))
    return "\n".join(lines) + "\n"


def cmp_summary(samples, cell):
    """같이 간 구간과 자기 고침을 뺀 합계·판정 표를 낸다."""
    counts = collections.Counter(row["verdict2"] for row in samples)
    totals = [sum(int(row[key] or 0) for row in samples)
              for key in ("usable_cmp", "own_items", "own_shapes", "common_items", "block_runs", "evasion_cmp")]
    lines = ["", "## 같이 간 구간 · 자기 고침 뺌 (05 394 ② ④ ⑥)", "",
             "| usable_cmp | own | 꼴 | common | 블록 새 실행 | 회피 |", "|---|---|---|---|---|---|",
             "| " + " | ".join(cell(n) for n in totals) + " |", "", "| verdict2 | 샘플 |", "|---|---|"]
    lines.extend(f"| {cell(v)} | {counts[v]} |" for v in VERDICTS2)
    return lines


# [추측] 도구 규칙 — BR06: 헛시도 = 걸린 usable_cmp 규칙 실행 가운데 own 새 항목·새 블록이 없는 것.
def arm_line(arm, samples, runs, base_id, arms):
    """팔 하나의 규칙 실행·own·판정·첫 own·헛시도를 표 한 줄로 낸다."""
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
    """팔마다 한 줄씩 견줄 표를 경로 없이 만든다."""
    cell = lambda value: rc.md_cell(value) if value not in (None, "") else "-"
    lines = [f"# 탐색 팔 r{args.round}", "", f"- 기준 정책: {cell(args.base)}",
             f"- 에뮬레이터 sha256: {cell(runner.get('emulator_sha256'))}", f"- api: {cell(runner.get('api'))}", "",
             "| 팔 | 규칙 실행 | usable_cmp | 걸림 | own | 꼴 | common | strong | mild | fully_evasive | no_extra"
             " | first_own 가운데 | 헛시도 |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    lines.extend(arm_line(arm, samples, runs, args.base, arms) for arm, (samples, runs) in zip(arms, tables))
    return "\n".join(lines) + "\n"


# [추측] 도구 규칙 — BR06: 팔 글자는 한 자 [a-z0-9] · 겹침 없음 · 기준 id 첫 글자와 다름.
def parse_arms(text, base_id):
    """--arms 글을 팔 글자 튜플로 바꾸고 틀리면 ValueError를 낸다."""
    if text is None:
        return ()
    arms = tuple(text.split(","))
    if (any(re.fullmatch(r"[a-z0-9]", arm) is None for arm in arms) or len(set(arms)) != len(arms)
            or base_id[:1] in arms):
        raise ValueError(f"bad arms: {text}")
    return arms


def evaluate(tasks, jobs):
    """샘플 작업을 일꾼 수대로 돌려 작업 차례로 결과를 낸다."""
    if jobs == 1:
        results = list(map(sample_task, tasks))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
            results = list(pool.map(sample_task, tasks))
    results.sort(key=lambda result: (EVAL_SETS.index(result[0][0]["sample"]["set"]), result[0][0]["sample"]["sha256"]))
    return results


def arm_texts(args, runner, bundles, common, arms, prefix):
    """팔 하나의 네 파일 글과 표 둘을 낸다."""
    finished = [finish_bundle(bundle, common, args.base, arms) for bundle in bundles]
    samples = [sample for sample, _, _ in finished]
    runs = [row for _, rows, _ in finished for row in rows]
    items = [row for _, _, rows in finished for row in rows]
    texts = {prefix + "samples.csv": csv_text(SAMPLE_COLUMNS, samples), prefix + "runs.csv": csv_text(RUN_COLUMNS, runs),
             prefix + "items.csv": csv_text(ITEM_COLUMNS, items),
             prefix + "summary.md": summary_text(args, runner, samples, runs, items)}
    return texts, (samples, runs)


def run(args):
    """샘플별 작업을 모두 마친 뒤 팔마다 네 파일 (팔이 있으면 arms.md도) 을 원자적으로 쓴다."""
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
    """명령 인자를 받고 입력 오류를 종료 2로 돌려준다."""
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
