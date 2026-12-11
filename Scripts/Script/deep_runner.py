#!/usr/bin/env python3
"""실시간 질문에서 자식 정책을 만들어 깊이 우선으로 실행한다.

python3 -B Script/deep_runner.py --sample SHA --round RR --emulator E
계획 = _workspace/00_planner/BU01_deep-runner.md · 설계 deep22.md.
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
계획 = _workspace/00_planner/502_log-fold.md (산 꼬리 repeat 펼치기).
"""
import sys

sys.dont_write_bytecode = True

import argparse
import concurrent.futures
import hashlib
import heapq
import json
import os
import re
import resource
import selectors
import shutil
import signal
import socket
import struct
import tempfile
import time

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import explore_drive as ed
import explore_eval
import explore_fuzz as ef
import round_classify as rc
import round_runner

TAIL_LIMIT = 4 << 20
PREFIX = "q"
CGROUP_ROOT = "/sys/fs/cgroup"
DEEP_COLUMNS = ("order", "policy", "parent", "depth", "syscall", "target", "op", "value", "start_utc",
                "result", "wall_s", "questions", "new_questions", "children",
                "shaky", "new_items", "new_blocks", "cut")
DEEP_FILTER = re.compile(("|".join(sorted(ef.TARGET_SYSCALLS | set(ef.OPEN_HANDLES)))
                          + r"|LdrpInitializeProcess").encode())

# [추측] 도구 규칙 — D230 · BU02: 순번·주소를 접고 새 줄과 진행 상태만 감시한다.
SPIN_SEEN_LIMIT = 250_000
SPIN_LINE_SECONDS = 5.0
SPIN_PROGRESS_SECONDS = 5.0
SPIN_MASK = re.compile(rb'"(?:seq|call|chain|rip)":(?:"[^"]*"|\d+),?')
PROGRESS_LINE = re.compile(rb"RunUserThread progress .*? seq=(\d+) .*? blocks=(\d+)")
BASE_RUNS = {}


class Spin:
    """실행 하나의 새 사건·새 블록과 CPU 진행을 감시한다."""

    def __init__(self, folder, now):
        """시작 시각과 아직 열지 않은 diag 꼬리를 준비한다."""
        self.folder, self.last_new, self.last_line = folder, now, now
        self.seen, self.progress = set(), []
        self.fd, self.fragment, self.blocks = None, b"", 0
        self.caught_up, self.checked = False, False

    def new(self, now):
        """새것이 나온 시각부터 진행 증거를 다시 모은다."""
        self.last_new = now
        self.progress.clear()

    def feed(self, chunk, read_size, now):
        """완성된 줄의 접은 해시만 보관한다."""
        lines = SPIN_MASK.sub(b"", chunk).splitlines()
        if lines:
            self.last_line = now
        fresh = False
        for line in lines:
            key = hash(line)
            fresh |= key not in self.seen
            self.seen.add(key)
        if len(self.seen) > SPIN_SEEN_LIMIT:
            self.seen.clear()
            fresh = True
        if fresh:
            self.new(now)
        self.caught_up = read_size < TAIL_LIMIT

    def read_progress(self):
        """diag 꼬리의 완성된 진행 줄만 모은다."""
        if self.fd is None:
            self.fd = round_runner.open_box_file(os.path.join(self.folder, "diag.log"))
        if self.fd is None:
            return
        data = self.fragment + os.read(self.fd, TAIL_LIMIT)
        end = data.rfind(b"\n") + 1
        self.fragment = data[end:]
        self.progress.extend((int(m[1]), int(m[2])) for m in PROGRESS_LINE.finditer(data[:end]))

    def check(self, now, quiet):
        """충분히 조용한 되풀이 또는 단일 블록 CPU 고리만 판정한다."""
        size = round_runner.box_file_size(os.path.join(self.folder, "blocks.txt")) or 0
        self.read_progress()
        if size > self.blocks:
            self.new(now)
        self.blocks = size
        if now - self.last_new < quiet:
            return None
        if now - self.last_line <= SPIN_LINE_SECONDS and self.caught_up:
            return "spin-repeat"
        if (self.progress and len(self.progress) >= quiet / SPIN_PROGRESS_SECONDS - 1
                and len({seq for seq, _ in self.progress}) == 1
                and all(blocks <= 1 for _, blocks in self.progress)):
            return "spin-cpu"
        return None

    def close(self):
        """열린 diag fd를 닫는다."""
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


# [추측] 도구 규칙 — D230 · BU02: 기준은 평가 일꾼마다 한 번만 읽는다.
def evaluate_run(task):
    """기존 비교와 같은 세 칸을 내고 기준이 없으면 빈칸을 유지한다."""
    base_path, path, set_name, sha, policy = task
    key = base_path, set_name, sha
    if key not in BASE_RUNS:
        base = explore_eval.read_run(base_path, set_name, sha, ed.BASE_ID)
        BASE_RUNS[key] = base if base["ok"] else None
    base = BASE_RUNS[key]
    row = explore_eval.read_run(path, set_name, sha, policy)
    if base is not None and row["ok"]:
        row["shaky"] = int(explore_eval.is_shaky(base_path, path, row["anchor_pos"]))
    explore_eval.compare_cmp(base, row, {ed.BASE_ID: base_path, policy: path}, ed.BASE_ID)
    return dict(shaky=row["shaky_cmp"], new_items=row["new_cmp"], new_blocks=row["blocks_new"])


class NoItems:
    """항목 집계를 끈다."""

    def feed(self, event):
        """항목 사건을 버린다."""
        pass


class DeepScan(ef.FuzzScan):
    """D 팔 적격 검사와 성공 여부만 모은다."""

    def __init__(self, rules):
        """기존 접근 검사를 준비하고 항목 집계를 끈다."""
        super().__init__(rules, "d")
        self.items = NoItems()

    def note_access(self, event, name, explore):
        """새 접근에 원래 대답의 성공 여부를 붙인다."""
        before = len(self.accesses)
        super().note_access(event, name, explore)
        if len(self.accesses) > before:
            self.accesses[-1]["ok"] = ef.nt_success(event)


class Tail:
    """실행 하나의 열린 로그와 미완성 줄을 보관한다."""

    def __init__(self, folder, rules):
        """아직 열지 않은 꼬리를 준비한다."""
        self.path = os.path.join(folder, "events.jsonl")
        self.fd, self.fragment, self.scan, self.sent = None, b"", DeepScan(rules), 0
        self.unfolder = round_runner.EventUnfolder()
        self.spin = None

    def feed_line(self, line):
        """거르개를 지난 줄만 JSON으로 푼다."""
        if DEEP_FILTER.search(line):
            event = explore_eval.parse_event(line)
            if event is not None:
                self.scan.feed(event)

    def poll(self, now=None):
        """한 틱에 한도만 읽고 완성된 줄을 먹인다."""
        if self.fd is None:
            self.fd = round_runner.open_box_file(self.path)
        if self.fd is None:
            return 0
        data = os.read(self.fd, TAIL_LIMIT)
        chunk = self.fragment + data
        end = chunk.rfind(b"\n") + 1
        if self.spin is not None:
            self.spin.feed(chunk[:end], len(data), time.monotonic() if now is None else now)
        lines = chunk.split(b"\n")
        self.fragment = lines.pop()
        for line in lines:
            for expanded in self.unfolder.feed(line):
                self.feed_line(expanded)
        return len(data)

    def drain(self):
        """끝난 로그를 EOF까지 읽고 마지막 조각도 처리한다."""
        try:
            if self.fd is None:
                self.read_packed()
            else:
                while self.poll():
                    pass
                self.feed_line(self.fragment)
                self.fragment = b""
        except (OSError, round_runner.LogUnpackError) as error:
            round_runner.warn(f"WARN: {self.path}: {error}")
        finally:
            self.close()

    def read_packed(self):
        """한 번도 열지 못한 로그는 안전한 압축 읽기로 읽는다."""
        file = round_runner.open_box_log(self.path)
        if file is not None:
            with file:
                for line in file:
                    self.feed_line(line)

    def close(self):
        """열린 fd를 닫는다."""
        if self.spin is not None:
            self.spin.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


# [추측] 도구 규칙 — D230 · BU01: 경로 전체의 SID·16진수·숫자를 접어 질문을 합친다.
def fold_target(text):
    """ASCII 소문자와 경로 꼴로 대상을 접는다."""
    text = explore_eval.SID_PATTERN.sub("s-1-5-21-*", ef.fold(text))
    return explore_eval.DIGIT_PATTERN.sub("#", explore_eval.HEX_PATTERN.sub("#", text))


def question_key(access):
    """질문의 이름·접은 대상·성공 여부를 열쇠로 낸다."""
    return access["syscall"], fold_target(access["target"]), access["ok"]


# [추측] 도구 규칙 — D230 · BU01: 후보 값마다 자식 하나, .local 억지 성공은 제외한다.
def child_rules(access):
    """접근 하나의 후보 규칙을 값마다 낸다."""
    for op, fixed, field, values in access["choices"]:
        if op == "succeed" and ef.fold(access["target"]).rstrip("\\").endswith(".local"):
            continue
        for value in values:
            rule = dict(syscall=access["syscall"], target=access["target"], nth=0, op=op)
            rule.update(fixed)
            rule[field] = value
            yield rule


# [추측] 도구 규칙 — D230 · BU01: 규칙 차례와 무관한 내용 해시로 정책을 한 번만 만든다.
def sorted_rules(rules):
    """규칙을 정규 JSON 글 차례로 정렬한다."""
    texts = [json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":")) for rule in rules]
    return [json.loads(text) for text in sorted(texts)]


def policy_id(rules):
    """정렬한 규칙 JSON의 해시 앞 열두 자를 낸다."""
    texts = [json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
             for rule in sorted_rules(rules)]
    return PREFIX + hashlib.sha256("\n".join(texts).encode("utf-8")).hexdigest()[:12]


class Tree:
    """대기열·발견 집합과 실행별 표 줄을 보관한다."""

    def __init__(self, max_depth):
        """기준 실행을 처음 대기열에 놓는다."""
        self.max_depth, self.queue, self.seen, self.keys = max_depth, [], {ed.BASE_ID}, set()
        self.serial, self.rows, self.nodes = 0, [], {}
        self.base = self.node(ed.BASE_ID, "", [])
        heapq.heappush(self.queue, (0, 0, 0, 0, self.base))

    def node(self, ident, parent, rules):
        """규칙과 비어 있는 표 줄을 만든다."""
        row = dict.fromkeys(DEEP_COLUMNS, "")
        row.update(policy=ident, parent=parent, depth=len(rules), questions=0, new_questions=0, children=0)
        if rules:
            rule = rules[-1]
            row.update({key: rule[key] for key in ("syscall", "target", "op")})
            field = {"fail": "status", "succeed": "type" if "type" in rule else "world", "sub": "value"}[rule["op"]]
            row["value"] = rule[field]
        node = dict(id=ident, rules=rules, row=row, score=0, weight=0, serial=0)
        self.nodes[ident] = node
        return node

    # [추측] 도구 규칙 — D230 · BU01: 깊이·무게·전역 삽입 번호 순으로 꺼낸다.
    def offer(self, parent, rules, weight):
        """깊이와 중복 검사를 지난 정책을 대기열에 넣는다."""
        ident = policy_id(rules)
        if len(rules) > self.max_depth or ident in self.seen:
            return False
        self.seen.add(ident)
        self.serial += 1
        node = self.node(ident, parent["id"], rules)
        node.update(weight=weight, serial=self.serial)
        heapq.heappush(self.queue, self.queue_key(node))
        parent["row"]["children"] += 1
        return True

    # [추측] 도구 규칙 — D230 · BU02: 부모 새로움을 깊이보다 먼저 반영한다.
    def queue_key(self, node):
        """부모 점수·깊이·무게·번호 순의 대기 열쇠를 낸다."""
        parent = self.nodes.get(node["row"]["parent"])
        score = parent["score"] if parent is not None else 0
        return -score, -len(node["rules"]), -node["weight"], node["serial"], node

    def evaluate(self, node, values):
        """비교 결과와 부모 점수를 반영하고 모든 대기를 다시 줄 세운다."""
        node["row"].update(values)
        node["score"] = (ef.SIGNIFICANCE[0] * (values["new_items"] or 0)
                         + ef.SIGNIFICANCE[2] * (values["new_blocks"] or 0)) if values["shaky"] == 0 else 0
        self.queue = [self.queue_key(item[-1]) for item in self.queue]
        heapq.heapify(self.queue)

    def consume(self, node, tail):
        """아직 전달하지 않은 접근 중 새 질문만 자식으로 만든다."""
        for access in tail.scan.accesses[tail.sent:]:
            key = question_key(access)
            if key in self.keys:
                continue
            self.keys.add(key)
            node["row"]["new_questions"] += 1
            for rule in child_rules(access):
                self.offer(node, node["rules"] + [rule], access["weight"])
        tail.sent = len(tail.scan.accesses)


def mem_available_kb(path="/proc/meminfo"):
    """MemAvailable을 kB 정수로 읽고 없으면 실패한다."""
    with open(path, encoding="ascii") as file:
        for line in file:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    raise ValueError(f"no MemAvailable: {path}")


def select_sample(args):
    """앞부분과 맞는 샘플 하나를 찾고 실제 sha를 센다."""
    if re.fullmatch(r"[0-9a-f]{12,64}", args.sample) is None:
        raise ValueError("sample must be 12 to 64 lowercase hex digits")
    matches = []
    for set_name in ((args.set,) if args.set else round_runner.ALL_SETS):
        folder = round_runner.samples_dir(os.path.abspath(args.samples_root), set_name)
        if os.path.isdir(folder):
            matches.extend((set_name, os.path.join(folder, name)) for name in sorted(os.listdir(folder))
                           if name.lower().endswith(".exe") and name.lower().startswith(args.sample))
    if len(matches) != 1:
        raise ValueError(f"sample prefix matches {len(matches)} files")
    set_name, exe = matches[0]
    sha = round_runner.file_sha256(exe)
    if os.path.basename(exe)[:-4].lower() != sha:
        round_runner.warn(f"WARN: file name differs from sha256: {exe} ({sha})")
    return dict(set=set_name, exe=exe, sha=sha)


def check_existing(ctx, args):
    """장부·기존 설정·기준 meta를 쓰기 전에 검사한다."""
    round_runner.check_round_mode(ctx["round_dir"], round_runner.MODE_EXPLORE)
    if os.path.lexists(ctx["ledger"]):
        raise ValueError(f"ledger already exists: {ctx['ledger']}")
    path = os.path.join(ctx["round_dir"], "runner.json")
    if os.path.lexists(path):
        with open(path, encoding="utf-8") as file:
            info = json.load(file)
        expected = dict(vars(args), emulator_sha256=ctx["emulator_sha256"])
        if not isinstance(info, dict) or any(info.get(key) != expected[key] for key in ef.DRIVE_KEYS):
            raise ValueError("runner settings mismatch")
    base_dir = os.path.join(ctx["round_dir"], ctx["set"], ctx["sha"], ed.BASE_ID)
    ctx["base_dir"], ctx["base_meta"] = base_dir, None
    if os.path.lexists(os.path.join(base_dir, "meta.json")):
        if getattr(args, "branch", False):
            raise ValueError("branch mode cannot reuse base meta")
        meta, error = rc.load_meta(base_dir, ctx["sha"], ctx["set"])
        if error or not isinstance(meta.get("policy"), dict) or meta["policy"].get("id") != ed.BASE_ID:
            raise ValueError(error or "base policy mismatch")
        ctx["base_meta"] = meta


def preflight(args):
    """모든 시작 검사를 마친 뒤 회차 한도를 건다."""
    if args.spin_quiet < 0:
        raise ValueError("spin-quiet must be nonnegative")
    ctx = dict(vars(args), **select_sample(args), keep_exe_dir=False)
    ctx["round_dir"] = os.path.join(os.path.abspath(args.runs_root), "round" + args.round)
    stem = "deep-" + ctx["sha"][:12]
    ctx["ledger"] = os.path.join(ctx["round_dir"], stem + ".json")
    ctx["csv"] = os.path.join(os.path.abspath(args.out_root), "round" + args.round, stem + ".csv")
    ctx["emulator"] = os.path.abspath(args.emulator)
    ctx["emulator_sha256"] = round_runner.file_sha256(ctx["emulator"])
    check_existing(ctx, args)
    round_runner.check_tools()
    ctx["system32"], ctx["nls"] = round_runner.check_emulator(ctx["emulator"])
    ctx["libs"] = round_runner.find_libs(ctx["emulator"])
    ctx["sizes"] = {key: round_runner.parse_size(getattr(args, key)) for key in ("mem", "mem_total", "log_max")}
    mem_available_kb()
    round_runner.set_round_slice(args.round, ctx["sizes"]["mem_total"])
    return ctx


def write_runner(args, ctx):
    """새 회차에만 기존 실행기와 같은 타입의 설정을 쓴다."""
    path = os.path.join(ctx["round_dir"], "runner.json")
    if os.path.lexists(path):
        return
    info_args = argparse.Namespace(**vars(args), targets="", keep_exe_dir=False,
                                   command=round_runner.MODE_EXPLORE, per_sample=None)
    info = round_runner.runner_info(info_args, ctx, os.path.abspath(args.runs_root))
    for key in ("targets_file", "per_sample", "end_utc", "counts", "stop_reason"):
        info.pop(key)
    info["deep"] = True
    round_runner.write_json_atomic(path, info)


def write_table(ctx, tree):
    """띄운 실행 모두를 시작 순서로 표에 쓴다."""
    rc.write_text_atomic(ctx["csv"], explore_eval.csv_text(DEEP_COLUMNS, tree.rows))


def finish_node(ctx, tree, node):
    """끝난 실행의 마지막 접근과 meta를 표에 반영한다."""
    tail = node["tail"]
    tail.drain()
    tree.consume(node, tail)
    meta, error = rc.load_meta(node["folder"], ctx["sha"], ctx["set"])
    if error:
        round_runner.warn(f"WARN: {node['folder']}: {error}")
    else:
        node["row"].update(start_utc=meta.get("start_utc", ""), wall_s=meta.get("wall_s", ""),
                            result=round_runner.result_word(meta), cut=meta.get("cut", ""))
    node["row"]["questions"] = len(tail.scan.accesses)
    write_table(ctx, tree)


def register_node(ctx, tree, node):
    """실행의 표 순서와 로그 읽기 상태를 등록한다."""
    node["folder"] = os.path.join(ctx["round_dir"], ctx["set"], ctx["sha"], node["id"])
    node["tail"] = Tail(node["folder"], node["rules"])
    node["row"]["order"] = len(tree.rows)
    tree.rows.append(node["row"])


def launch(ctx, tree, node):
    """정책을 저장하고 기존 실행기로 실행 하나를 띄운다."""
    register_node(ctx, tree, node)
    round_runner.reset_sample_dir(node["folder"])
    path = ed.policy_path(ctx["round_dir"], ctx["sha"] if node["rules"] else "", node["id"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rc.write_text_atomic(path, ed.policy_text(node["id"], sorted_rules(node["rules"])))
    policy = dict(id=node["id"], path=path, sha256=round_runner.file_sha256(path))
    job = round_runner.start_job(ctx, ctx["set"], ctx["exe"], ctx["sha"], node["folder"], policy)
    node["row"]["start_utc"] = job.start_utc
    node["job"] = job
    if node["rules"] and ctx["spin_quiet"] > 0:
        node["tail"].spin = Spin(node["folder"], time.monotonic())
    return node


# [추측] 도구 규칙 — D230 · BU01: 작업 칸·cap·가용 메모리가 모두 허락할 때만 띄운다.
def gate(ctx, running, tree, evaluating=0):
    """기준을 뺀 실행 수와 메모리 문을 검사한다."""
    launched = sum(row["depth"] > 0 for row in tree.rows)
    return (len(running) + evaluating < ctx["jobs"] and launched < ctx["cap"]
            and mem_available_kb() >= ctx["min_avail_gb"] * 1024 * 1024)


def launch_ready(ctx, tree, running, stop, evaluating=0):
    """문이 열린 동안 깊은 정책부터 빈 칸을 채운다."""
    while stop is None and tree.queue and gate(ctx, running, tree, evaluating):
        if round_runner.disk_low(ctx["round_dir"], ctx["min_free_gb"]):
            return "disk"
        node = heapq.heappop(tree.queue)[-1]
        running.append(launch(ctx, tree, node))
    return stop


# [추측] 도구 규칙 — D230 · BU02: 기준 완성 뒤 끝난 차례로 평가를 보내고 완료분만 거둔다.
class Evaluations:
    """기준 대기와 제출한 평가의 순서를 보관한다."""

    def __init__(self, ctx, pool):
        """기존 기준이 있으면 처음부터 평가를 허용한다."""
        self.ctx, self.pool = ctx, pool
        self.ready = ctx["base_meta"] is not None
        self.waiting, self.pending, self.evaluated = [], [], 0

    def finish(self, node):
        """기준 완료를 표시하거나 자식을 끝난 차례로 대기시킨다."""
        if node["id"] == ed.BASE_ID:
            self.ready = True
        else:
            self.waiting.append(node)
        if self.ready:
            for child in self.waiting:
                task = (self.ctx["base_dir"], child["folder"], self.ctx["set"], self.ctx["sha"], child["id"])
                self.pending.append((child, self.pool.submit(evaluate_run, task)))
            self.waiting.clear()

    def collect(self, tree):
        """제출 순서를 지키며 이미 끝난 평가만 표와 대기열에 반영한다."""
        still = []
        for node, future in self.pending:
            if not future.done():
                still.append((node, future))
                continue
            try:
                values = future.result()
            except Exception as error:
                round_runner.warn(f"WARN: evaluation {node['folder']}: {error}")
                values = dict.fromkeys(("shaky", "new_items", "new_blocks"), "")
            tree.evaluate(node, values)
            self.evaluated += 1
            write_table(self.ctx, tree)
        self.pending = still


# [추측] 도구 규칙 — D230 · BU02: 같은 실행에는 끊기를 한 번만 시도한다.
def cut_spinning(ctx, running, now):
    """맴돎 증거가 쌓인 자식만 기존 실행기로 끊는다."""
    for node in running:
        spin = node["tail"].spin
        if spin is None or spin.checked or ctx["spin_quiet"] == 0:
            continue
        reason = spin.check(now, ctx["spin_quiet"])
        if reason is not None:
            spin.checked = True
            round_runner.cut_emulator(node["job"], reason)


def poll_running(ctx, tree, running, progress, evaluations):
    """한 시각으로 꼬리·맴돎을 확인하고 끝난 실행을 평가에 넘긴다."""
    now = time.monotonic()
    for node in running:
        node["tail"].poll(now)
        tree.consume(node, node["tail"])
    cut_spinning(ctx, running, now)
    jobs = round_runner.reap([node["job"] for node in running], ctx["timeout"], progress)
    for node in running:
        if all(node["job"] is not job for job in jobs):
            finish_node(ctx, tree, node)
            evaluations.finish(node)
    return [node for node in running if any(node["job"] is job for job in jobs)]


# [추측] 도구 규칙 — D230 · BU02: 평가도 작업 칸을 차지하고 모두 거둔 뒤 끝낸다.
def run_loop(ctx, tree, progress, evaluations):
    """실시간 꼬리와 끝난 로그를 반영한 뒤 빈 칸을 채운다."""
    running, stop = [], None
    try:
        while True:
            running = poll_running(ctx, tree, running, progress, evaluations)
            evaluations.collect(tree)
            stop = launch_ready(ctx, tree, running, stop, len(evaluations.pending))
            capped = sum(row["depth"] > 0 for row in tree.rows) >= ctx["cap"]
            if (not running and not evaluations.pending and not evaluations.waiting
                    and (not tree.queue or capped or stop)):
                return stop
            time.sleep(round_runner.POLL_SECONDS)
    except KeyboardInterrupt:
        round_runner.kill_all([node["job"] for node in running])
        return "interrupt"
    finally:
        for node in tree.nodes.values():
            if "tail" in node:
                node["tail"].close()


# [추측] 도구 규칙 — D230 · BU04: 가지는 pidfd로 끝을 보고 실행마다 따로 싼다.
class BranchTail(Tail):
    """기존 접근 검사에 실행 종료 코드만 덧붙인다."""

    def __init__(self, folder, rules):
        """종료 코드는 run_end를 볼 때까지 비워 둔다."""
        super().__init__(folder, rules)
        self.exit_code = None

    def feed_line(self, line):
        """거르개 밖 run_end도 싼 바이트 검색 뒤 읽는다."""
        if b'"run_end"' in line:
            event = explore_eval.parse_event(line)
            if event is not None and event.get("ev") == "run_end":
                self.exit_code = event.get("exit")
        super().feed_line(line)

    def catch_up(self):
        """답을 기다리는 실행의 로그를 현재 EOF까지 읽는다."""
        while self.poll():
            pass


def branch_rss(pid):
    """호스트 실행의 현재 VmRSS를 kB로 읽는다."""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as file:
            for line in file:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


# [추측] 도구 규칙 — D230 · BU05: 지휘자 시작 실패만 종료 2로 바꾼다.
class BranchStartError(Exception):
    """가지 지휘자의 소켓 준비 실패를 구분한다."""


class BranchDirector:
    """소켓·약속·실행과 상자 수명을 따로 관리한다. 우리 것 (BU04, D230)."""

    def __init__(self, ctx, tree, progress, evaluations):
        """짧은 임시 소켓을 열고 비동기 이음을 준비한다."""
        self.ctx, self.tree, self.progress, self.evaluations = ctx, tree, progress, evaluations
        self.boxes, self.runs, self.stop = [], {}, None
        self.selector = selectors.DefaultSelector()
        self.socket_dir, listener = None, None
        try:
            self.socket_dir = tempfile.mkdtemp(prefix="deep-")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            path = os.path.join(self.socket_dir, "s")
            if len(os.fsencode(path)) >= 108:
                raise ValueError("branch socket path is at least 108 bytes")
            listener.bind(path)
            listener.listen()
            listener.setblocking(False)
            self.selector.register(listener, selectors.EVENT_READ, ("listen", None))
        except (ValueError, OSError) as error:
            if listener is not None:
                listener.close()
            self.close()
            raise BranchStartError(str(error)) from error
        for key in ("asks", "branched", "lost"):
            ctx[key] = 0

    def active(self):
        """인사 전 약속과 살아 있는 실행을 센다."""
        return [node for node in self.runs.values() if node["state"] in ("promised", "live")]

    def gate(self):
        """평가까지 포함한 실행 칸·cap·가용 메모리를 검사한다."""
        return gate(self.ctx, self.active(), self.tree, len(self.evaluations.pending))

    def prepare(self, node):
        """가지의 폴더·정책·표 줄을 답보다 먼저 만든다."""
        register_node(self.ctx, self.tree, node)
        round_runner.reset_sample_dir(node["folder"])
        node["tail"] = BranchTail(node["folder"], node["rules"])
        path = ed.policy_path(self.ctx["round_dir"], self.ctx["sha"] if node["rules"] else "", node["id"])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        rc.write_text_atomic(path, ed.policy_text(node["id"], sorted_rules(node["rules"])))
        node.update(policy=dict(id=node["id"], path=path, sha256=round_runner.file_sha256(path)),
                    state="promised", children=[], pidfd=None, killed=False, rss=None,
                    timed_out=False, cut=None, cut_attempted=False)
        self.runs[node["id"]] = node

    def attach(self, node, box):
        """상자의 시작 시각을 공유하는 실행별 싸기 상태를 만든다."""
        node["box"] = box
        node["job"] = round_runner.Job(box.set_name, box.exe, box.sha, node["folder"],
                                       box.box_exe, box.proc, box.start_mono, box.start_utc,
                                       policy=node["policy"])
        node["row"]["start_utc"] = box.start_utc

    def launch(self, node):
        """새 상자도 인사 전에는 실행 하나의 약속으로 센다."""
        self.prepare(node)
        policies = os.path.join(self.ctx["round_dir"], "policies", self.ctx["sha"])
        os.makedirs(policies, exist_ok=True)
        branch = dict(write=os.path.dirname(node["folder"]), policies=policies, socket_dir=self.socket_dir)
        box = round_runner.start_job(self.ctx, self.ctx["set"], self.ctx["exe"], self.ctx["sha"],
                                     node["folder"], node["policy"], branch=branch)
        self.boxes.append(box)
        self.attach(node, box)
        write_table(self.ctx, self.tree)

    def offer(self, parent, access, seq):
        """새 정책을 가지로 약속하거나 기존 대기열에 둔다."""
        branches = []
        for rule in child_rules(access):
            rules = parent["rules"] + [rule]
            if not self.tree.offer(parent, rules, access["weight"]):
                continue
            if self.stop is not None or not self.gate():
                continue
            if round_runner.disk_low(self.ctx["round_dir"], self.ctx["min_free_gb"]):
                self.stop = "disk"
                continue
            node = self.tree.nodes[policy_id(rules)]
            self.tree.queue = [item for item in self.tree.queue if item[-1] is not node]
            heapq.heapify(self.tree.queue)
            self.prepare(node)
            self.attach(node, parent["box"])
            node["branch"] = dict(parent=parent["id"], seq=seq)
            parent["children"].append(node)
            branches.append(dict(policy=node["policy"]["path"], events=node["tail"].path,
                                 diag=os.path.join(node["folder"], "diag.log"),
                                 blocks=os.path.join(node["folder"], "blocks.txt")))
            self.ctx["branched"] += 1
        return branches

    def question(self, node, message):
        """현재 질문만 가지로 답하고 그 앞 접근은 새 실행 대기로 보낸다."""
        self.ctx["asks"] += 1
        tail, current = node["tail"], None
        tail.catch_up()
        accesses = tail.scan.accesses[tail.sent:]
        for access in accesses:
            if access["seq"] == message["seq"]:
                current = access
            else:
                self.consume_access(node, access)
        tail.sent = len(tail.scan.accesses)
        if current is None or question_key(current) in self.tree.keys:
            return dict(branches=[])
        self.tree.keys.add(question_key(current))
        node["row"]["new_questions"] += 1
        branches = self.offer(node, current, message["seq"])
        write_table(self.ctx, self.tree)
        return dict(branches=branches)

    def consume_access(self, node, access):
        """물음 바깥의 접근은 기존 consume 규칙으로 대기열에 보낸다."""
        key = question_key(access)
        if key in self.tree.keys:
            return
        self.tree.keys.add(key)
        node["row"]["new_questions"] += 1
        for rule in child_rules(access):
            self.tree.offer(node, node["rules"] + [rule], access["weight"])

    def hello(self, connection, state, message):
        """글 속 번호 대신 SO_PEERCRED로 호스트 pidfd를 연다."""
        if not isinstance(message.get("pid"), int) or message["pid"] <= 0:
            raise ValueError("invalid hello pid")
        node = self.runs.get(message.get("hello"))
        if node is None or node["state"] != "promised":
            raise ValueError("unknown or duplicate hello")
        pid, _, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        state["node"] = node
        node.update(pid=pid, state="live")
        if node["rules"] and self.ctx["spin_quiet"] > 0:
            node["tail"].spin = Spin(node["folder"], time.monotonic())
        try:
            node["pidfd"] = os.pidfd_open(pid)
        except ProcessLookupError:
            self.ended(node)
            return
        self.selector.register(node["pidfd"], selectors.EVENT_READ, ("pid", node))

    def close_connection(self, connection):
        """소켓 EOF는 실행 종료로 취급하지 않는다."""
        self.selector.unregister(connection)
        connection.close()

    def read_connection(self, connection, state):
        """완성된 인사·물음만 처리하고 답은 쓰기 준비 때 마저 보낸다."""
        data = connection.recv(65536)
        if not data:
            self.close_connection(connection)
            return
        state["buffer"] += data
        while b"\n" in state["buffer"]:
            line, state["buffer"] = state["buffer"].split(b"\n", 1)
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("message is not an object")
            if state["node"] is None:
                self.hello(connection, state, message)
            else:
                if not isinstance(message.get("seq"), int) or "hello" in message:
                    raise ValueError("invalid question")
                reply = self.question(state["node"], message)
                state["out"] += (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8")
        if state["out"]:
            self.selector.modify(connection, selectors.EVENT_READ | selectors.EVENT_WRITE, ("conn", state))

    def service_connection(self, connection, state, mask):
        """부분 쓰기와 끊긴 답을 처리하되 약속은 lost 판정까지 둔다."""
        try:
            if mask & selectors.EVENT_READ:
                self.read_connection(connection, state)
            if connection.fileno() >= 0 and mask & selectors.EVENT_WRITE and state["out"]:
                size = connection.send(state["out"])
                state["out"] = state["out"][size:]
                if not state["out"]:
                    self.selector.modify(connection, selectors.EVENT_READ, ("conn", state))
        except BlockingIOError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as error:
            round_runner.warn(f"WARN: deep connection: {error}")
            if connection.fileno() >= 0:
                self.close_connection(connection)

    def service(self):
        """소켓과 pidfd를 모두 막지 않고 처리한다."""
        ready = self.selector.select(0)
        while ready:
            for key, mask in ready:
                self.service_event(key, mask)
            ready = self.selector.select(0)

    # [추측] 도구 규칙 — D230 · BU05: 틱 사이에도 물음과 답을 바로 처리한다.
    def wait(self, deadline):
        """틱 마감까지 남은 시간만 기다리며 준비된 사건을 처리한다."""
        remaining = deadline - time.monotonic()
        while remaining > 0:
            for key, mask in self.selector.select(remaining):
                self.service_event(key, mask)
            remaining = deadline - time.monotonic()

    def service_event(self, key, mask):
        """준비된 이음 또는 실행 종료 하나를 처리한다."""
        kind, state = key.data
        if kind == "listen":
            connection, _ = key.fileobj.accept()
            connection.setblocking(False)
            self.selector.register(connection, selectors.EVENT_READ,
                                   ("conn", dict(node=None, buffer=b"", out=b"")))
        elif kind == "conn" and key.fileobj.fileno() >= 0:
            self.service_connection(key.fileobj, state, mask)
        elif kind == "pid" and state["state"] == "live":
            self.ended(state)

    def ended(self, node):
        """pidfd가 끝난 뒤 남은 접근을 대기열에 보내고 싸기를 기다린다."""
        node["ended"] = time.monotonic()
        node["state"] = "ended"
        if node["pidfd"] is not None:
            self.selector.unregister(node["pidfd"])
            os.close(node["pidfd"])
            node["pidfd"] = None
        node["tail"].catch_up()
        node["tail"].drain()
        self.tree.consume(node, node["tail"])

    def cut(self, node, reason):
        """한 pidfd에 한 번만 SIGKILL을 보내고 이유를 기록한다."""
        if node["cut_attempted"] or node["pidfd"] is None:
            return
        node["cut_attempted"] = True
        try:
            signal.pidfd_send_signal(node["pidfd"], signal.SIGKILL)
        except ProcessLookupError:
            return
        node.update(killed=True, cut=reason)

    def watch(self, now):
        """현재 RSS와 맴돎을 실행마다 검사하고 물음 접근은 소비하지 않는다."""
        for node in self.active():
            if node["state"] != "live":
                continue
            node["tail"].poll(now)
            rss = branch_rss(node["pid"])
            if rss is not None:
                node["rss"] = max(node["rss"] or 0, rss)
                if rss * 1024 > self.ctx["sizes"]["mem"]:
                    self.cut(node, "mem")
            spin = node["tail"].spin
            if spin is not None and not node["killed"]:
                reason = spin.check(now, self.ctx["spin_quiet"])
                if reason is not None:
                    self.cut(node, reason)

    def lost(self, node):
        """상자 끝까지 인사하지 않은 약속은 meta 없이 표에 남긴다."""
        node["state"], node["row"]["result"] = "lost", "lost"
        self.ctx["lost"] += 1
        round_runner.warn(f"WARN: lost {node['id']}")
        if node["id"] == ed.BASE_ID:
            self.evaluations.finish(node)
        write_table(self.ctx, self.tree)

    def poll_boxes(self):
        """상자 시간 한도를 지키고 끝난 상자는 싸거나 meta를 쓰지 않는다."""
        for box in list(self.boxes):
            if box.wall_s is None:
                round_runner.poll_emulator(box, self.ctx["timeout"])
            if box.timed_out:
                for node in self.active():
                    if node["box"] is box:
                        node.update(timed_out=True, killed=True)
            if box.wall_s is not None and round_runner.box_tree_done(box):
                # 인사 소켓에 이미 도착한 줄을 먼저 받아 lost 오판을 막는다.
                self.service()
                for node in self.runs.values():
                    if node["box"] is box and node["state"] == "promised":
                        self.lost(node)
                self.boxes.remove(box)

    def start_pack(self, node):
        """약속한 자식의 인사 또는 lost 뒤에만 부모 원문을 연다."""
        if any(child["state"] == "promised" for child in node["children"]):
            return
        job = node["job"]
        job.wall_s = node["ended"] - job.start_mono
        job.timed_out, job.cut, job.peak_rss_kb = node["timed_out"], node["cut"], node["rss"]
        job.raw_bytes = {name: round_runner.box_file_size(os.path.join(node["folder"], name))
                         for name in round_runner.PACK_FILES}
        job.pack_start = time.monotonic()
        for name in round_runner.PACK_FILES + (round_runner.EXPLORE_BLOCKS_FILE,):
            round_runner.start_pack(job, name)
        node["state"] = "packing"

    def meta(self, node):
        """기존 meta 키 순서를 지키며 실행 자체의 종료 정보를 쓴다."""
        job = node["job"]
        meta = dict(sha256=job.sha, set=job.set_name, exe=job.exe, box_exe=job.box_exe,
                    start_utc=job.start_utc, wall_s=round(job.wall_s, 3),
                    exit_code=node["tail"].exit_code, signal=9 if node["killed"] else None,
                    timed_out=job.timed_out, max_rss_kb=node["rss"],
                    diag_bytes=round_runner.raw_log_size(job, "diag.log"),
                    events_bytes=round_runner.raw_log_size(job, "events.jsonl"),
                    events_zst_bytes=job.zst_bytes.get("events.jsonl"),
                    diag_zst_bytes=job.zst_bytes.get("diag.log"), pack_s=job.pack_s,
                    policy=job.policy)
        if job.cut is not None:
            meta["cut"] = job.cut
        if "branch" in node:
            meta["branch"] = node["branch"]
        round_runner.place_meta(job, meta)
        return meta

    def finish(self, node):
        """압축 뒤 meta·표·평가를 차례로 넘긴다."""
        job = node["job"]
        job.pack_s = round(time.monotonic() - job.pack_start, 3)
        meta = self.meta(node)
        node["row"].update(wall_s=meta["wall_s"], result=round_runner.result_word(meta),
                            cut=meta.get("cut", ""), questions=len(node["tail"].scan.accesses))
        node["state"] = "done"
        self.progress.counts["ran"] += 1
        self.progress.counts["timed_out"] += int(meta["timed_out"])
        self.progress.counts["signaled"] += int(meta["signal"] is not None)
        self.progress.line(job.set_name, job.sha, node["row"]["result"], policy=job.policy)
        write_table(self.ctx, self.tree)
        self.evaluations.finish(node)

    def packs(self):
        """복사 대기를 지난 실행만 싸고 완료분을 거둔다."""
        for node in self.runs.values():
            if node["state"] == "ended":
                self.start_pack(node)
            if node["state"] == "packing" and round_runner.poll_packers(node["job"]):
                self.finish(node)

    def launch_ready(self):
        """가지가 먼저 쓴 칸을 뺀 뒤 대기열의 새 상자를 띄운다."""
        while self.stop is None and self.tree.queue and self.gate():
            if round_runner.disk_low(self.ctx["round_dir"], self.ctx["min_free_gb"]):
                self.stop = "disk"
                break
            self.launch(heapq.heappop(self.tree.queue)[-1])

    def done(self):
        """상자·압축·평가를 모두 거둬야 고리를 끝낸다."""
        capped = sum(row["depth"] > 0 for row in self.tree.rows) >= self.ctx["cap"]
        return (not self.boxes and all(n["state"] in ("done", "lost") for n in self.runs.values())
                and not self.evaluations.pending and not self.evaluations.waiting
                and (not self.tree.queue or capped or self.stop is not None))

    def close(self):
        """소켓·pidfd·로그를 닫고 임시 소켓 폴더를 지운다."""
        for key in list((self.selector.get_map() or {}).values()):
            if isinstance(key.fileobj, int):
                os.close(key.fileobj)
            else:
                key.fileobj.close()
        self.selector.close()
        for node in self.runs.values():
            node["tail"].close()
        if self.socket_dir is not None and os.path.isdir(self.socket_dir):
            shutil.rmtree(self.socket_dir)

    def abort(self):
        """상자와 실행별 압축 프로세스를 모두 정리한다."""
        round_runner.kill_all(self.boxes)
        round_runner.kill_all([node["job"] for node in self.runs.values() if node["state"] == "packing"])


def run_branch_loop(ctx, tree, progress, evaluations):
    """fork 끔 고리와 분리된 가지 지휘자를 끝까지 정리한다."""
    director = BranchDirector(ctx, tree, progress, evaluations)
    try:
        while True:
            tick = time.monotonic()
            director.service()
            director.watch(time.monotonic())
            director.poll_boxes()
            director.packs()
            evaluations.collect(tree)
            director.launch_ready()
            if director.done():
                return director.stop
            director.wait(tick + round_runner.POLL_SECONDS)
    except KeyboardInterrupt:
        director.abort()
        return "interrupt"
    except BaseException:
        director.abort()
        raise
    finally:
        director.close()


def run_tree(args, ctx, tree, progress, evaluations):
    """기존 기준을 반영하고 실행·평가 고리를 시작한다."""
    if getattr(args, "branch", False):
        return run_branch_loop(ctx, tree, progress, evaluations)
    if ctx["base_meta"] is not None:
        heapq.heappop(tree.queue)
        register_node(ctx, tree, tree.base)
        finish_node(ctx, tree, tree.base)
        progress.counts["skipped"] += 1
    return run_loop(ctx, tree, progress, evaluations)


# [추측] 도구 규칙 — D230 · BU05: 상자 CPU는 회차 slice의 누적값으로 잰다.
def slice_cpu_stat(round_id, root=CGROUP_ROOT):
    """회차 cgroup의 CPU 세 누적값을 읽고 읽을 수 없으면 비운다."""
    code, group = round_runner.run_quiet(["systemctl", "--user", "show", "-p", "ControlGroup",
                                          "--value", round_runner.slice_name(round_id)])
    if code != 0 or not group.strip():
        return None
    try:
        path = os.path.join(root, group.strip().lstrip("/"), "cpu.stat")
        with open(path, encoding="ascii") as file:
            fields = dict(line.split() for line in file)
        keys = ("usage_usec", "user_usec", "system_usec")
        if not all(key in fields for key in keys):
            return None
        return {key: int(fields[key]) for key in keys}
    except (OSError, ValueError):
        return None


def deep_metrics(round_id, start_mono, cpu0):
    """slice를 멈추기 전에 상자 CPU와 지휘자의 시간을 모은다."""
    cpu1 = slice_cpu_stat(round_id)
    if cpu1 is None:
        round_runner.warn(f"WARN: slice cpu.stat unreadable: {round_runner.slice_name(round_id)}")
    usage = resource.getrusage(resource.RUSAGE_SELF)
    metrics = dict(wall_s=round(time.monotonic() - start_mono, 3))
    for name, key in (("cpu", "usage_usec"), ("user", "user_usec"), ("sys", "system_usec")):
        metrics[f"box_{name}_s"] = None if cpu1 is None else round((cpu1[key] - cpu0[key]) / 1e6, 6)
    metrics["runner_cpu_s"] = round(usage.ru_utime + usage.ru_stime, 3)
    return metrics


def end_deep(args, ctx, tree, progress, ledger, stop, evaluations, start_mono, cpu0):
    """종료 장부와 실행·끊김·평가 수를 남긴다."""
    launched = sum(row["depth"] > 0 for row in tree.rows)
    depth = max((row["depth"] for row in tree.rows), default=0)
    cuts = sum(bool(row["cut"]) for row in tree.rows)
    ledger.update(launched=launched, queue_left=len(tree.queue), max_depth=depth, cut=cuts,
                  evaluated=evaluations.evaluated,
                  questions_seen=len(tree.keys), stop=stop, end_utc=round_runner.utc_now())
    ledger.update(deep_metrics(args.round, start_mono, cpu0))
    if getattr(args, "branch", False):
        ledger.update({key: ctx.get(key, 0) for key in ("asks", "branched", "lost")})
    round_runner.write_json_atomic(ctx["ledger"], ledger)
    code = round_runner.end_round(args, progress, stop)
    print(f"deep_runner r{args.round} {ctx['sha'][:12]}: launched {launched} "
          f"queue {len(tree.queue)} max_depth {depth} cut {cuts} evaluated {evaluations.evaluated} → {ctx['csv']}")
    return code


def execute(args, ctx):
    """장부를 먼저 쓰고 평가 풀을 반드시 닫은 뒤 종료를 기록한다."""
    os.nice(10)
    start_mono = time.monotonic()
    cpu0 = slice_cpu_stat(args.round) or dict(usage_usec=0, user_usec=0, system_usec=0)
    os.makedirs(ctx["round_dir"], exist_ok=True)
    os.makedirs(os.path.dirname(ctx["csv"]), exist_ok=True)
    write_runner(args, ctx)
    ledger = dict(vars(args), sha=ctx["sha"], set=ctx["set"], exe=ctx["exe"],
                  emulator_sha256=ctx["emulator_sha256"], start_utc=round_runner.utc_now())
    round_runner.write_json_atomic(ctx["ledger"], ledger)
    tree, progress = Tree(args.max_depth), round_runner.Progress(args.cap + 1)
    pool = concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs)
    evaluations = Evaluations(ctx, pool)
    try:
        stop = run_tree(args, ctx, tree, progress, evaluations)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    return end_deep(args, ctx, tree, progress, ledger, stop, evaluations, start_mono, cpu0)


def parser():
    """깊이 모드의 명령줄을 정의한다."""
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--set", choices=round_runner.ALL_SETS, default=None)
    result.add_argument("--sample", required=True)
    result.add_argument("--round", type=round_runner.round_arg, required=True)
    result.add_argument("--emulator", required=True)
    result.add_argument("--branch", action="store_true")
    # [추측] 도구 규칙 — D230 · BU02 · U-2: 늦은 새 행위를 기다리는 기본값은 120초다.
    result.add_argument("--spin-quiet", type=float, default=120.0)
    for name, default in (("jobs", 16), ("cap", 256), ("max-depth", 8)):
        result.add_argument("--" + name, type=ed.positive_int, default=default)
    for name, default in (("min-avail-gb", 12.0), ("timeout", 180.0), ("min-free-gb", 150.0)):
        result.add_argument("--" + name, type=float, default=default)
    for name, default in (("mem", "4G"), ("mem-total", "12G"), ("log-max", "2G"),
                          ("api", round_runner.DEFAULT_API), ("samples-root", "/mnt/pe_samples/Data"),
                          ("runs-root", "lab/runs/explore"), ("out-root", "lab/explore")):
        result.add_argument("--" + name, default=default)
    return result


def main(argv=None):
    """preflight·가지 지휘자 시작 오류만 종료 2로 돌려준다."""
    args = parser().parse_args(argv)
    try:
        ctx = preflight(args)
    except (OSError, ValueError, TypeError) as error:
        print(f"deep_runner: {error}", file=sys.stderr)
        return 2
    try:
        return execute(args, ctx)
    except BranchStartError as error:
        round_runner.stop_round_slice(args.round)
        print(f"deep_runner: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
