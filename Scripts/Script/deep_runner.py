#!/usr/bin/env python3
"""Build child policies from queries seen during a run and run them depth-first."""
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

SPIN_SEEN_LIMIT = 250_000
SPIN_LINE_SECONDS = 5.0
SPIN_PROGRESS_SECONDS = 5.0
SPIN_MASK = re.compile(rb'"(?:seq|call|chain|rip)":(?:"[^"]*"|\d+),?')
PROGRESS_LINE = re.compile(rb"RunUserThread progress .*? seq=(\d+) .*? blocks=(\d+)")
BASE_RUNS = {}


class Spin:
    def __init__(self, folder, now):
        self.folder, self.last_new, self.last_line = folder, now, now
        self.seen, self.progress = set(), []
        self.fd, self.fragment, self.blocks = None, b"", 0
        self.caught_up, self.checked = False, False

    def new(self, now):
        self.last_new = now
        self.progress.clear()

    def feed(self, chunk, read_size, now):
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
        if self.fd is None:
            self.fd = round_runner.open_box_file(os.path.join(self.folder, "diag.log"))
        if self.fd is None:
            return
        data = self.fragment + os.read(self.fd, TAIL_LIMIT)
        end = data.rfind(b"\n") + 1
        self.fragment = data[end:]
        self.progress.extend((int(m[1]), int(m[2])) for m in PROGRESS_LINE.finditer(data[:end]))

    def check(self, now, quiet):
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
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def evaluate_run(task):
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
    def feed(self, event):
        pass


class DeepScan(ef.FuzzScan):
    def __init__(self, rules):
        super().__init__(rules, "d")
        self.items = NoItems()

    def note_access(self, event, name, explore):
        before = len(self.accesses)
        super().note_access(event, name, explore)
        if len(self.accesses) > before:
            self.accesses[-1]["ok"] = ef.nt_success(event)


class Tail:
    def __init__(self, folder, rules):
        self.path = os.path.join(folder, "events.jsonl")
        self.fd, self.fragment, self.scan, self.sent = None, b"", DeepScan(rules), 0
        self.unfolder = round_runner.EventUnfolder()
        self.spin = None

    def feed_line(self, line):
        if DEEP_FILTER.search(line):
            event = explore_eval.parse_event(line)
            if event is not None:
                self.scan.feed(event)

    def poll(self, now=None):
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
        file = round_runner.open_box_log(self.path)
        if file is not None:
            with file:
                for line in file:
                    self.feed_line(line)

    def close(self):
        if self.spin is not None:
            self.spin.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def fold_target(text):
    text = explore_eval.SID_PATTERN.sub("s-1-5-21-*", ef.fold(text))
    return explore_eval.DIGIT_PATTERN.sub("#", explore_eval.HEX_PATTERN.sub("#", text))


def question_key(access):
    return access["syscall"], fold_target(access["target"]), access["ok"]


def child_rules(access):
    for op, fixed, field, values in access["choices"]:
        if op == "succeed" and ef.fold(access["target"]).rstrip("\\").endswith(".local"):
            continue
        for value in values:
            rule = dict(syscall=access["syscall"], target=access["target"], nth=0, op=op)
            rule.update(fixed)
            rule[field] = value
            yield rule


def sorted_rules(rules):
    texts = [json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":")) for rule in rules]
    return [json.loads(text) for text in sorted(texts)]


def policy_id(rules):
    texts = [json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
             for rule in sorted_rules(rules)]
    return PREFIX + hashlib.sha256("\n".join(texts).encode("utf-8")).hexdigest()[:12]


class Tree:
    def __init__(self, max_depth):
        self.max_depth, self.queue, self.seen, self.keys = max_depth, [], {ed.BASE_ID}, set()
        self.serial, self.rows, self.nodes = 0, [], {}
        self.base = self.node(ed.BASE_ID, "", [])
        heapq.heappush(self.queue, (0, 0, 0, 0, self.base))

    def node(self, ident, parent, rules):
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

    def offer(self, parent, rules, weight):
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

    def queue_key(self, node):
        parent = self.nodes.get(node["row"]["parent"])
        score = parent["score"] if parent is not None else 0
        return -score, -len(node["rules"]), -node["weight"], node["serial"], node

    def evaluate(self, node, values):
        node["row"].update(values)
        node["score"] = (ef.SIGNIFICANCE[0] * (values["new_items"] or 0)
                         + ef.SIGNIFICANCE[2] * (values["new_blocks"] or 0)) if values["shaky"] == 0 else 0
        self.queue = [self.queue_key(item[-1]) for item in self.queue]
        heapq.heapify(self.queue)

    def consume(self, node, tail):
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
    with open(path, encoding="ascii") as file:
        for line in file:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    raise ValueError(f"no MemAvailable: {path}")


def select_sample(args):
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
    rc.write_text_atomic(ctx["csv"], explore_eval.csv_text(DEEP_COLUMNS, tree.rows))


def finish_node(ctx, tree, node):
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
    node["folder"] = os.path.join(ctx["round_dir"], ctx["set"], ctx["sha"], node["id"])
    node["tail"] = Tail(node["folder"], node["rules"])
    node["row"]["order"] = len(tree.rows)
    tree.rows.append(node["row"])


def launch(ctx, tree, node):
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


def gate(ctx, running, tree, evaluating=0):
    launched = sum(row["depth"] > 0 for row in tree.rows)
    return (len(running) + evaluating < ctx["jobs"] and launched < ctx["cap"]
            and mem_available_kb() >= ctx["min_avail_gb"] * 1024 * 1024)


def launch_ready(ctx, tree, running, stop, evaluating=0):
    while stop is None and tree.queue and gate(ctx, running, tree, evaluating):
        if round_runner.disk_low(ctx["round_dir"], ctx["min_free_gb"]):
            return "disk"
        node = heapq.heappop(tree.queue)[-1]
        running.append(launch(ctx, tree, node))
    return stop


class Evaluations:
    def __init__(self, ctx, pool):
        self.ctx, self.pool = ctx, pool
        self.ready = ctx["base_meta"] is not None
        self.waiting, self.pending, self.evaluated = [], [], 0

    def finish(self, node):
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


def cut_spinning(ctx, running, now):
    for node in running:
        spin = node["tail"].spin
        if spin is None or spin.checked or ctx["spin_quiet"] == 0:
            continue
        reason = spin.check(now, ctx["spin_quiet"])
        if reason is not None:
            spin.checked = True
            round_runner.cut_emulator(node["job"], reason)


def poll_running(ctx, tree, running, progress, evaluations):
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


def run_loop(ctx, tree, progress, evaluations):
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


class BranchTail(Tail):
    def __init__(self, folder, rules):
        super().__init__(folder, rules)
        self.exit_code = None

    def feed_line(self, line):
        if b'"run_end"' in line:
            event = explore_eval.parse_event(line)
            if event is not None and event.get("ev") == "run_end":
                self.exit_code = event.get("exit")
        super().feed_line(line)

    def catch_up(self):
        while self.poll():
            pass


def branch_rss(pid):
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as file:
            for line in file:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


class BranchStartError(Exception):
    pass


class BranchDirector:
    def __init__(self, ctx, tree, progress, evaluations):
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
        return [node for node in self.runs.values() if node["state"] in ("promised", "live")]

    def gate(self):
        return gate(self.ctx, self.active(), self.tree, len(self.evaluations.pending))

    def prepare(self, node):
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
        node["box"] = box
        node["job"] = round_runner.Job(box.set_name, box.exe, box.sha, node["folder"],
                                       box.box_exe, box.proc, box.start_mono, box.start_utc,
                                       policy=node["policy"])
        node["row"]["start_utc"] = box.start_utc

    def launch(self, node):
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
        key = question_key(access)
        if key in self.tree.keys:
            return
        self.tree.keys.add(key)
        node["row"]["new_questions"] += 1
        for rule in child_rules(access):
            self.tree.offer(node, node["rules"] + [rule], access["weight"])

    def hello(self, connection, state, message):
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
        self.selector.unregister(connection)
        connection.close()

    def read_connection(self, connection, state):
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
        ready = self.selector.select(0)
        while ready:
            for key, mask in ready:
                self.service_event(key, mask)
            ready = self.selector.select(0)

    def wait(self, deadline):
        remaining = deadline - time.monotonic()
        while remaining > 0:
            for key, mask in self.selector.select(remaining):
                self.service_event(key, mask)
            remaining = deadline - time.monotonic()

    def service_event(self, key, mask):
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
        if node["cut_attempted"] or node["pidfd"] is None:
            return
        node["cut_attempted"] = True
        try:
            signal.pidfd_send_signal(node["pidfd"], signal.SIGKILL)
        except ProcessLookupError:
            return
        node.update(killed=True, cut=reason)

    def watch(self, now):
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
        node["state"], node["row"]["result"] = "lost", "lost"
        self.ctx["lost"] += 1
        round_runner.warn(f"WARN: lost {node['id']}")
        if node["id"] == ed.BASE_ID:
            self.evaluations.finish(node)
        write_table(self.ctx, self.tree)

    def poll_boxes(self):
        for box in list(self.boxes):
            if box.wall_s is None:
                round_runner.poll_emulator(box, self.ctx["timeout"])
            if box.timed_out:
                for node in self.active():
                    if node["box"] is box:
                        node.update(timed_out=True, killed=True)
            if box.wall_s is not None and round_runner.box_tree_done(box):
                self.service()
                for node in self.runs.values():
                    if node["box"] is box and node["state"] == "promised":
                        self.lost(node)
                self.boxes.remove(box)

    def start_pack(self, node):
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
        for node in self.runs.values():
            if node["state"] == "ended":
                self.start_pack(node)
            if node["state"] == "packing" and round_runner.poll_packers(node["job"]):
                self.finish(node)

    def launch_ready(self):
        while self.stop is None and self.tree.queue and self.gate():
            if round_runner.disk_low(self.ctx["round_dir"], self.ctx["min_free_gb"]):
                self.stop = "disk"
                break
            self.launch(heapq.heappop(self.tree.queue)[-1])

    def done(self):
        capped = sum(row["depth"] > 0 for row in self.tree.rows) >= self.ctx["cap"]
        return (not self.boxes and all(n["state"] in ("done", "lost") for n in self.runs.values())
                and not self.evaluations.pending and not self.evaluations.waiting
                and (not self.tree.queue or capped or self.stop is not None))

    def close(self):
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
        round_runner.kill_all(self.boxes)
        round_runner.kill_all([node["job"] for node in self.runs.values() if node["state"] == "packing"])


def run_branch_loop(ctx, tree, progress, evaluations):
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
    if getattr(args, "branch", False):
        return run_branch_loop(ctx, tree, progress, evaluations)
    if ctx["base_meta"] is not None:
        heapq.heappop(tree.queue)
        register_node(ctx, tree, tree.base)
        finish_node(ctx, tree, tree.base)
        progress.counts["skipped"] += 1
    return run_loop(ctx, tree, progress, evaluations)


def slice_cpu_stat(round_id, root=CGROUP_ROOT):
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
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--set", choices=round_runner.ALL_SETS, default=None)
    result.add_argument("--sample", required=True)
    result.add_argument("--round", type=round_runner.round_arg, required=True)
    result.add_argument("--emulator", required=True)
    result.add_argument("--branch", action="store_true")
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
