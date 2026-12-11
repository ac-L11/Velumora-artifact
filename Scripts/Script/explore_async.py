#!/usr/bin/env python3
"""사용: explore_async.py --round RR --emulator E --pick paper|ours|prio.

계획 = _workspace/00_planner/501_async-queue.md · 514_explore-prio.md (prio).
"""

import argparse
import concurrent.futures
import csv
import glob
import json
import math
import os
import random
import resource
import selectors
import shutil
import signal
import socket
import stat
import struct
import sys
import tempfile
import time
from collections import Counter, deque
from types import SimpleNamespace

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import deep_runner as dr
import explore_drive as ed
import explore_eval as ec
import explore_fuzz as ef
import round_classify as rc
import round_runner as rr

# [추측] 도구 규칙 — 501: 실행·읽기가 같은 칸을 쓰며 예산에는 기준도 포함한다.
POLL_SECONDS, FLUSH_SECONDS, CPU_WINDOW_S = 0.05, 10.0, 2.0
ASYNC_COLUMNS = ("set", "sha256", "policy", "parent", "epoch", "launch", "finish", "start_utc",
                 "limit_s", "wall_s", "result", "rules", "ops", "rejected", "new_queries",
                 "new_items", "new_blocks", "kept", "significance")
ASYNC_SAMPLE_COLUMNS = ("set", "sha256", "base", "accesses", "runs", "kept", "epochs", "refills",
                        "budget_s", "spent_s", "end")
# [추측] 도구 규칙 — 509 (D452): 벽시계 창과 실제 실행 사용량은 따로 센다.
WALL_SAMPLE_COLUMNS = ("order", "base_from", "base_wall_s", "start_utc", "wall_s",
                       "run_wall_s", "core_use", "cpu_s", "gens", "fills")
# [추측] 도구 규칙 — 510 (D450): 인사 기한과 fork 전용 표는 끔 길과 분리한다.
HELLO_SECONDS = 10.0
FORK_COLUMNS = ("via", "fork_seq", "slot_s")
FORK_SAMPLE_COLUMNS = ("seeds", "chains", "seed_wall_s", "branched", "fallback", "lost", "asks", "unrun")
COMPLETE = frozenset(("budget", "exhausted", "cap", "wall"))
# [추측] 도구 규칙 — 514 (D463): 고르개 이름 · 읽기 글자 · prio 질문 무게 (D467 q1 · q2 · q4).
PICK_PREFIX = {"paper": "p", "ours": "o", "prio": "r"}
SCAN_PREFIX = {"paper": "p", "ours": "d", "prio": "p"}
PRIO_WEIGHTS = {
    # [관찰] r74 · r77 장부 (514 셈) — 같은 API 접근 ≤ 5 ↔ > 30 새 블록 MH 비 1.8 ~ 2.8 ↔ 0.61 ~ 0.80
    "small_api": 2, "small_api_max": 5,
    # [관찰] r74 · r77 장부 (514 셈) — 원래 성공 (fail 후보) I 1.09 ~ 1.19 · B 1.25 ~ 1.29
    "fail": 1.5,
    # [관찰] r74 · r77 장부 (514 셈) — anon ↔ exe I 0.83 ↔ 1.00 · 0.23 ↔ 0.76
    "anon": 0.5,
    # [관찰] r74 · r77 장부 (514 셈) — 처음 ↔ 다시 1.52 ↔ 0.45 · 0.93 ↔ 0.79 · D467 q2
    "untouched": 3,
    # [관찰] r74 · r77 장부 (514 셈) — 물려받은 규칙 고침 0.60 ~ 1.12 · clock~ 3.0 / 3.2
    "rule": 0.5, "rule_keep": 1, "rule_keep_ops": ["clock", "image_dir", "image_path"],
    # [관찰] r74 · r77 장부 (514 셈) — exe 자리 자식 6.1 · 9.2 · D467 q1
    "image_p": 0.5,
}


def fork_child(run, node):
    """부모를 그대로 품고 실제로 물을 수 있는 새 규칙만 가른다."""
    run["parent_rules"] = node["rules"]
    run["parent_seqs"] = {(a["syscall"], a["target"]): a["seq"]
                          for a in reversed(node["accesses"]) if "seq" in a}
    if any(r["op"] in ("clock", "cpuid", "image_dir", "image_path") for r in run["rules"]):
        return run
    parent, child = Counter(policy_key(node["rules"])), Counter(policy_key(run["rules"]))
    if parent - child:
        return run
    added = [json.loads(text) for text, count in (child - parent).items() for _ in range(count)]
    keys = [(r.get("syscall", ""), r.get("target", "")) for r in added]
    if not added or len(set(keys)) != len(keys):
        return run
    for rule, key in zip(added, keys):
        if rule.get("nth", 0) != 0 or not key[0] or key not in run["parent_seqs"]:
            return run
        if any(r.get("syscall") == key[0] and r.get("target", "") in ("", key[1])
               for r in node["rules"]):
            return run
    run["fork_rules"] = dict(zip(keys, added))
    return run


def policy_key(rules):
    """모든 규칙을 포함하여 순서와 무관한 정책 열쇠를 만든다."""
    return tuple(sorted(json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                        for rule in rules))


def rule_values(rule, node):
    """물려받은 규칙의 값 칸과 허용 목록을 낸다."""
    op, name = rule["op"], rule["syscall"]
    if op == "fail":
        return "status", tuple(f"0x{value:08x}" for value in ef.FAIL_STATUSES[name])
    if op == "sub":
        return "value", tuple(f"0x{value:04x}" for value in ef.LOCALES)
    if op == "succeed":
        return ("type", ef.VALUE_TYPES) if name in ef.SUCCEED_VALUE else ("world", (rule["world"],))
    if op == "image_dir":
        return "world", ef.IMAGE_DIRS
    if op == "image_path":
        return "world", tuple(dict.fromkeys([*node["self_copy"], rule["world"]]))
    return "value", ef.CLOCK_RATES if op == "clock" else ef.CPUID_VALUES


class PaperPicker:
    """논문의 같은 무게 접근 추첨과 규칙 변경·삭제를 다룬다."""

    def __init__(self, row, args, base):
        """일반 추첨과 시간 추첨에 독립된 난수열을 준비한다."""
        self.rng = random.Random(f"{args.seed}:p:{row['sha256']}")
        self.clock_rng = random.Random(f"{args.seed}:p:{row['sha256']}:clock")
        self.args, self.policies = args, {policy_key([])}

    def accesses(self, node):
        """새 접근·exe 자리·CPU·기존 규칙을 지정된 차례로 합친다."""
        result = [access for access in node["accesses"] if access["syscall"]]
        ops = {rule["op"] for rule in node["rules"]}
        choices = []
        if not ops & {"image_dir", "image_path"}:
            if any(any(c[0] == "image_dir" for c in a["choices"]) for a in node["accesses"]):
                choices.append(("image_dir", (), "world", ef.IMAGE_DIRS))
            if node["self_copy"]:
                choices.append(("image_path", (), "world", tuple(node["self_copy"])))
        if choices:
            result.append(dict(syscall="", target="", nth=0, choices=choices))
        if node["cpuid"] is not None and "cpuid" not in ops:
            result.append(dict(syscall="", target="", nth=0, choices=[("cpuid", (), "value", ef.CPUID_VALUES)]))
        return result + [dict(rule_index=index) for index in range(len(node["rules"]))]

    def has_accesses(self, node):
        """기존 규칙도 포함하여 바꿀 자리가 있는지 본다."""
        return bool(self.accesses(node))

    def mutate(self, rule, node):
        """값이 다르면 변경과 삭제 중 하나를 고르고 아니면 삭제한다."""
        field, values = rule_values(rule, node)
        others = [value for value in values if value != rule[field]]
        action = self.rng.choice(("change", "drop")) if others else "drop"
        if action == "drop":
            return None, rule["op"] + "-"
        return dict(rule, **{field: self.rng.choice(others)}), rule["op"] + "~"

    # PFUZZER PDF p6: 접근마다 같은 동전, 연산자와 값은 고르게 고른다.
    def draw(self, node):
        """동전을 먼저 모두 던지고 부모 변경 뒤 새 규칙을 붙인다."""
        accesses = self.accesses(node)
        p = min(1.0, self.args.expect_rules / len(accesses))
        coins = [self.rng.random() < p for _ in accesses]
        picked = [a for a, coin in zip(accesses, coins) if coin] or [self.rng.choice(accesses)]
        new = ef.rules_for_accesses(self.rng, [a for a in picked if "rule_index" not in a], "p")
        changed, edits = {}, []
        for access in picked:
            if "rule_index" in access:
                index = access["rule_index"]
                changed[index], op = self.mutate(node["rules"][index], node)
                edits.append(op)
        rules = [changed.get(i, rule) for i, rule in enumerate(node["rules"])]
        clock = self.pick_clock(node)
        return ([rule for rule in rules if rule is not None] + new + clock,
                [rule["op"] for rule in new] + edits + [rule["op"] for rule in clock])

    # PFUZZER PDF p7 각주 3: 시간은 별도 추첨으로 고른다.
    def pick_clock(self, node):
        """시간을 물었고 물려받은 clock이 없을 때 동전과 값을 늘 뽑는다."""
        if node["time"] is None or any(rule["op"] == "clock" for rule in node["rules"]):
            return []
        coin = self.clock_rng.random() < self.args.time_p
        value = self.clock_rng.choice(ef.CLOCK_RATES)
        return [dict(syscall="", target="", nth=0, op="clock", value=value)] if coin else []

    def child(self, sample, node):
        """모든 연산자를 포함한 중복 검사를 통과한 자식 하나를 낸다."""
        for _ in range(ef.PICK_RETRIES + 1):
            rules, ops = self.draw(node)
            key = policy_key(rules)
            if key not in self.policies:
                self.policies.add(key)
                return rules, ops
        return None


class OursPicker:
    """옛 팔 d의 난수 부름과 중복 규칙을 그대로 재사용한다."""

    def __init__(self, row, args, base):
        """옛 고르개 하나를 샘플 수명 동안 유지한다."""
        options = SimpleNamespace(cap=args.cap or sys.maxsize, wave=1, seed=args.seed, skip_op=None)
        self.old = ef.SampleFuzz(row, options, "d", base)

    def has_accesses(self, node):
        """옛 팔처럼 새 접근 유무만 본다."""
        return bool(node["accesses"])

    def child(self, sample, node):
        """일반 규칙·시계·자기 경로·CPU를 옛 차례로 뽑는다."""
        self.old.current, self.old.made = node, sample.made
        self.old.budget = sample.open_epoch()["remaining"]
        new = self.old.new_rules()
        if new is None:
            return None
        new += self.old.pick_clock()
        new += self.old.pick_image_path(node["rules"] + new)
        new += self.old.pick_cpuid()
        return node["rules"] + new, [rule["op"] for rule in new]


# [추측] 도구 규칙 — 514 (D463): paper 목록 위에 질문 무게 동전 · exe 자리 따로 동전 · 처음 건드림 덤 (D467 q1 · q2 · q4).
class PrioPicker(PaperPicker):
    """질문 무게와 독립된 exe 자리 추첨으로 새 접근을 우선한다."""

    def __init__(self, row, args, base):
        """일반·시계·exe 자리 난수열과 받아들인 접근 집합을 만든다."""
        seed = f"{args.seed}:r:{row['sha256']}"
        self.rng = random.Random(seed)
        self.clock_rng = random.Random(seed + ":clock")
        self.image_rng = random.Random(seed + ":image")
        self.args, self.policies = args, {policy_key([])}
        self.weights, self.touched, self.last_new = PRIO_WEIGHTS, set(), []

    def split(self, node):
        """paper 목록에서 새 exe 자리 항목 하나만 따로 뗀다."""
        items, image = [], None
        for item in self.accesses(node):
            if (image is None and "rule_index" not in item and not item["syscall"]
                    and item["choices"][0][0] in ("image_dir", "image_path")):
                image = item
            else:
                items.append(item)
        return items, image

    def weight(self, item, node, groups):
        """규칙 종류와 질문 무리·호출자·첫 선택 여부로 무게를 낸다."""
        if "rule_index" in item:
            op = node["rules"][item["rule_index"]]["op"]
            return self.weights["rule_keep" if op in self.weights["rule_keep_ops"] else "rule"]
        key = (item["syscall"], item["target"]) if item["syscall"] else ("cpuid", "")
        weight = self.weights["untouched"] if key not in self.touched else 1
        if item["syscall"]:
            if item.get("api_fn") and groups[item["api_fn"]] <= self.weights["small_api_max"]:
                weight *= self.weights["small_api"]
            if any(choice[0] == "fail" for choice in item["choices"]):
                weight *= self.weights["fail"]
            if item.get("caller") == "anon":
                weight *= self.weights["anon"]
        return weight

    def draw(self, node):
        """무게 동전을 모두 던진 뒤 새 규칙·부모 고침·시계를 합친다."""
        items, image = self.split(node)
        groups = Counter(a["api_fn"] for a in node["accesses"] if a["syscall"] and a.get("api_fn"))
        weights = [self.weight(item, node, groups) for item in items]
        total = sum(weights)
        coins = [self.rng.random() < min(1.0, self.args.expect_rules * w / total) for w in weights]
        picked = [item for item, coin in zip(items, coins) if coin]
        if items and not picked:
            picked = self.rng.choices(items, weights=weights)
        new = ef.rules_for_accesses(self.rng, [a for a in picked if "rule_index" not in a], "p")
        if image is not None and (not items or self.image_rng.random() < self.weights["image_p"]):
            new += ef.rules_for_accesses(self.image_rng, [image], "p")
        changed, edits = {}, []
        for access in picked:
            if "rule_index" in access:
                index = access["rule_index"]
                changed[index], op = self.mutate(node["rules"][index], node)
                edits.append(op)
        rules = [changed.get(i, rule) for i, rule in enumerate(node["rules"])]
        clock = self.pick_clock(node)
        self.last_new = new
        return ([rule for rule in rules if rule is not None] + new + clock,
                [rule["op"] for rule in new] + edits + [rule["op"] for rule in clock])

    def child(self, sample, node):
        """중복 검사를 통과한 새 syscall과 CPU 접근만 건드림으로 센다."""
        picked = super().child(sample, node)
        if picked is not None:
            for rule in self.last_new:
                if rule["op"] == "cpuid":
                    self.touched.add(("cpuid", ""))
                elif rule["syscall"]:
                    self.touched.add((rule["syscall"], rule["target"]))
        return picked


def empty_scan(status="scan"):
    """읽기 실패를 새로움 없는 결과로 나타낸다."""
    return dict(status=status, rejected=0, accesses=[], queries=set(), items=set(), blocks=set(),
                time=None, self_copy=[], cpuid=None)


def run_meta(run, row):
    """meta가 불완전하면 실행기가 잰 시간으로 대신한다."""
    meta, error = rc.load_meta(run["folder"], row["sha256"], row["set"])
    try:
        if error:
            raise ValueError(error)
        wall = float(meta["wall_s"])
        if not math.isfinite(wall) or wall < 0:
            raise ValueError("invalid wall time")
        return wall, meta["start_utc"], rr.result_word(meta), False
    except (KeyError, TypeError, ValueError):
        return round(run["job"].wall_s if run["job"] is not None else 0.0, 3), "", "meta", True


class AsyncSample:
    """샘플 하나의 과금·예약·열린 epoch와 완료 기록을 보관한다."""

    def __init__(self, row, args, jobs=1, order=0):
        """기준 실행 전의 빈 샘플 상태를 만든다."""
        self.row, self.args = row, args
        self.prefix = PICK_PREFIX[args.pick]
        self.scan_prefix = SCAN_PREFIX[args.pick]
        self.access_count, self.released = "", False
        self.spent = self.reserved = 0.0
        self.made = self.kept = self.epochs = self.refills = self.launch = self.finish = self.pending = 0
        self.seen = {key: set() for key in ef.NOVELTY}
        self.queue, self.opened, self.records, self.exhausted = [], [], [], set()
        self.backtrack, self.base, self.end, self.picker = False, None, None, None
        self.jobs, self.order = jobs, order
        self.t0 = self.deadline = self.wall = self.cpu0 = self.cpu_s = None
        self.start_utc, self.base_from = "", "run"
        self.base_wall = self.run_wall = self.finished_wall = 0.0
        self.gens = self.fills = self.finished_runs = 0
        self.fallback, self.seeding = deque(), 0
        self.fork_counts = dict.fromkeys(FORK_SAMPLE_COLUMNS, 0)

    def activate(self, now, cpu):
        """샘플의 실행 창과 CPU 통계 시작점을 기록한다."""
        self.t0, self.deadline = now, now + self.args.wall_s
        self.start_utc, self.cpu0 = rr.utc_now(), cpu

    def limit_reason(self):
        """실행 최소 시간보다 작아진 한도의 끝말을 낸다."""
        return "wall" if self.args.wall_s else "budget"

    def limit(self):
        """아직 예약하지 않은 예산 안에서 실행 한도를 낸다."""
        if self.args.wall_s:
            value = 0 if self.deadline is None else min(self.args.timeout, self.deadline - time.monotonic())
            return max(0.0, math.floor(value * 1000 + 1e-6) / 1000)
        if not self.args.budget_s:
            return self.args.timeout
        value = min(self.args.timeout, self.args.budget_s - self.spent - self.reserved)
        return max(0.0, math.floor(value * 1000 + 1e-6) / 1000)

    def next_run(self):
        """기준을 먼저 내고 결과를 기다린 뒤 예산 안의 자식을 낸다."""
        if self.end or (self.args.wall_s and self.t0 is None):
            return None
        limit = self.limit()
        if getattr(self.args, "fork", False) and self.fallback:
            if limit >= self.args.min_run:
                return dict(self.fallback.popleft(), limit_s=limit, via="fallback")
            return None
        if not self.launch:
            return self.base_run(limit)
        if self.base is None:
            return None
        reason = (self.limit_reason() if limit < self.args.min_run else
                  "cap" if self.args.cap and self.made >= self.args.cap else None)
        child = None if reason or self.base != "ok" else self.make_child()
        if child is not None:
            return self.reserve(child, limit)
        if not self.pending and not self.seeding:
            self.end = reason or "exhausted"
        return None

    def base_run(self, limit):
        """판 검사를 마친 기준이 있으면 재사용하고 아니면 새로 돌린다."""
        run = dict(id=ed.BASE_ID, rules=[], parent="", epoch=0, ops=[])
        if self.args.wall_s and self.args.base_round:
            folder = os.path.join(os.path.abspath(self.args.runs_root), "round" + self.args.base_round,
                                  self.row["set"], self.row["sha256"], ed.BASE_ID)
            if os.path.isfile(os.path.join(folder, "meta.json")):
                run["reuse"], limit = folder, self.args.timeout
                self.base_from = self.args.base_round
        if self.args.wall_s and not run.get("reuse") and limit < self.args.min_run:
            self.end = "wall"
            return None
        return self.reserve(run, limit)

    def reserve(self, run, limit):
        """실행과 읽기가 모두 끝날 때까지 한도와 작업 수를 예약한다."""
        self.launch += 1
        self.pending += 1
        if not self.args.wall_s:
            self.reserved += limit
        return dict(run, limit_s=limit, launch=self.launch)

    def open_epoch(self):
        """아직 자식을 낼 수 있는 가장 늦은 epoch를 찾는다."""
        return next((epoch for epoch in reversed(self.opened) if epoch["remaining"] > 0), None)

    def refill(self):
        """열린 epoch가 없을 때 사용 가능한 정책만 재충전한다."""
        usable = [node for node in self.queue if node["id"] not in self.exhausted
                  and self.picker.has_accesses(node)]
        if not usable or self.args.energy[3] == 0:
            return False
        for node in usable:
            node["energy"] = self.args.energy[3]
        self.refills += 1
        self.backtrack = True
        return True

    def fill(self):
        """열린 조를 기다리는 빈 칸에 부모 하나의 에너지만 더한다."""
        usable = [node for node in self.queue if node["id"] not in self.exhausted
                  and self.picker.has_accesses(node)]
        if not usable or not self.args.energy[3]:
            return False
        node = (min(usable, key=lambda n: n["order"]) if self.backtrack else
                max(usable, key=lambda n: (n["score"], -n["order"])))
        node["energy"] = self.args.energy[3]
        self.fills += 1
        return True

    def epoch_size(self, remaining):
        """남은 창과 끝난 실행의 평균 시간으로 조 크기를 자른다."""
        if not self.args.wall_s:
            return remaining
        average = self.finished_wall / self.finished_runs if self.finished_runs else self.args.timeout
        length = min(self.args.timeout, max(self.args.min_run, average))
        slots = self.jobs * max(1, math.floor((self.deadline - time.monotonic()) / length))
        return min(remaining, slots)

    # PFUZZER PDF p6: 점수 우선, 재충전 뒤에는 오래된 정책 우선이다.
    def start_epoch(self):
        """살아 있는 부모 에너지를 새 epoch로 옮기거나 결과를 기다린다."""
        while True:
            live = [node for node in self.queue if node["energy"] > 0]
            if not live:
                refill = self.fill if self.args.wall_s and self.opened else self.refill
                if (self.opened and not self.args.wall_s) or not refill():
                    return None
                continue
            node = (min(live, key=lambda n: n["order"]) if self.backtrack else
                    max(live, key=lambda n: (n["score"], -n["order"])))
            energy, node["energy"] = node["energy"], 0
            if not self.picker.has_accesses(node):
                continue
            self.epochs += 1
            remaining = min(energy, self.args.cap - self.made) if self.args.cap else energy
            remaining = self.epoch_size(remaining)
            epoch = dict(number=self.epochs, node=node, remaining=remaining, pending=0, fresh=[])
            self.opened.append(epoch)
            return epoch

    def make_child(self):
        """열린 epoch를 소비하고 다 쓴 부모는 다시 뽑지 않는다."""
        while True:
            epoch = self.open_epoch() or self.start_epoch()
            if epoch is None:
                return None
            picked = self.picker.child(self, epoch["node"])
            if picked is None:
                self.exhausted.add(epoch["node"]["id"])
                epoch["remaining"] = 0
                self.end_epochs()
                continue
            rules, ops = picked
            self.made += 1
            epoch["remaining"] -= 1
            epoch["pending"] += 1
            gen = epoch["node"]["gen"] + 1
            self.gens = max(self.gens, gen)
            run = dict(id=f"{self.prefix}{self.made:03d}", rules=rules, ops=ops, order=self.made,
                       parent=epoch["node"]["id"], epoch=epoch["number"], gen=gen)
            return fork_child(run, epoch["node"]) if getattr(self.args, "fork", False) else run

    def significance(self, result):
        """항목·질문·블록의 고유 수에 설정한 무게를 곱한다."""
        return sum(weight * len(result[key]) for weight, key in
                   zip(self.args.weights, ("items", "queries", "blocks")))

    def node(self, run, result):
        """두 고르개가 공통으로 쓰는 정책 노드를 만든다."""
        sig = self.significance(result)
        return dict(id=run["id"], rules=run["rules"], score=sig, energy=0, order=run.get("order", 0),
                    accesses=result["accesses"], sig=sig, time=result.get("time"),
                    self_copy=result.get("self_copy", []), cpuid=result.get("cpuid"),
                    parent=run["parent"], epoch=run["epoch"], gen=run.get("gen", 0))

    def record_base(self, run, result):
        """기준의 본 집합을 채우고 첫 부모와 고르개를 만든다."""
        self.base = result["status"]
        if self.base != "ok":
            return
        self.seen = {key: set(result[key]) for key in ef.NOVELTY}
        self.picker = {"paper": PaperPicker, "ours": OursPicker, "prio": PrioPicker}[self.args.pick](
            self.row, self.args, result)
        node = self.node(run, result)
        self.access_count = (len(self.picker.accesses(node)) if self.args.pick != "ours"
                             else len(node["accesses"]))
        node["energy"] = self.args.energy[0]
        self.queue.append(node)

    def record_child(self, run, result, row):
        """완료 차례로 새로움을 합치고 살아남은 정책을 epoch에 모은다."""
        epoch = next(e for e in self.opened if e["number"] == run["epoch"])
        epoch["pending"] -= 1
        if result["status"] != "ok":
            return
        counts = [len(set(result[key]) - self.seen[key]) for key in ef.NOVELTY]
        for key in ef.NOVELTY:
            self.seen[key].update(result[key])
        kept = any(counts) if self.args.pick != "ours" else bool(counts[1] or counts[2])
        row.update(zip(("new_queries", "new_items", "new_blocks"), counts))
        row.update(kept=int(kept), significance=self.significance(result))
        if kept:
            self.kept += 1
            epoch["fresh"].append(self.node(run, result))

    # PFUZZER PDF p6: 마지막 자식 기록 뒤에만 점수와 에너지를 배분한다.
    def end_epochs(self):
        """남은 자식과 읽기가 없는 epoch의 새 정책을 대기열에 넣는다."""
        for epoch in list(self.opened):
            if epoch["remaining"] or epoch["pending"]:
                continue
            for rank, node in enumerate(sorted(epoch["fresh"], key=lambda n: (-n["sig"], n["order"]))):
                top = rank < ef.TOP_COUNT
                node["score"] = node["sig"] * (ef.TOP_SCALE if top else ef.REST_SCALE)
                node["energy"] = self.args.energy[1 if top else 2]
            self.queue.extend(sorted(epoch["fresh"], key=lambda n: n["order"]))
            self.opened.remove(epoch)

    def record(self, run, result):
        """meta와 읽기를 반영하고 예약을 실제 실행 시간으로 바꾼다."""
        wall, start, result_word, error = run_meta(run, self.row)
        self.record_wall(run, wall)
        self.spent += min(wall, run["limit_s"])
        if self.args.budget_s:
            self.spent = min(self.spent, self.args.budget_s)
        self.reserved = max(0.0, self.reserved - run["limit_s"])
        self.pending -= 1
        self.finish += 1
        row = dict(self.row, policy=run["id"], parent=run["parent"], epoch=run["epoch"],
                   launch=run["launch"], finish=self.finish, start_utc=start,
                   limit_s=run["limit_s"], wall_s=wall, result=result_word,
                   rules=len(run["rules"]), ops=";".join(run["ops"]), rejected=result["rejected"],
                   new_queries="", new_items="", new_blocks="", kept=0, significance="")
        if getattr(self.args, "fork", False):
            row.update(via="" if run.get("reuse") else run.get("via", "run"),
                       fork_seq=run.get("fork_seq", ""), slot_s=round(run.get("slot_s", wall), 3))
        if error:
            result = empty_scan("meta")
        if run["id"] == ed.BASE_ID:
            self.record_base(run, result)
            row["kept"] = ""
        else:
            self.record_child(run, result, row)
        self.records.append(row)
        self.end_epochs()
        return row

    def record_wall(self, run, wall):
        """재사용도 평균에는 넣고 새 실행만 코어 사용량에 넣는다."""
        self.finished_wall += wall
        self.finished_runs += 1
        self.gens = max(self.gens, run.get("gen", 0))
        if run["id"] == ed.BASE_ID:
            self.base_wall = wall
        if run["job"] is not None:
            self.run_wall += run.get("slot_s", wall) if getattr(self.args, "fork", False) else wall

    def wall_summary(self):
        """닫힌 창의 시간과 코어 사용률을 표 칸으로 낸다."""
        if self.t0 is None or self.wall is None:
            return dict.fromkeys(WALL_SAMPLE_COLUMNS, "")
        wall, run_wall = round(self.wall, 3), round(self.run_wall, 3)
        return dict(order=self.order, base_from=self.base_from, base_wall_s=round(self.base_wall, 3),
                    start_utc=self.start_utc, wall_s=wall, run_wall_s=run_wall,
                    core_use=round(run_wall / (wall * self.jobs), 4) if wall else "",
                    cpu_s=round(self.cpu_s, 3) if self.cpu_s is not None else "",
                    gens=self.gens, fills=self.fills)

    def summary(self):
        """기준을 뺀 자식 수와 기준을 포함한 과금을 한 줄로 낸다."""
        result = dict(set=self.row["set"], sha256=self.row["sha256"], base=self.base or "",
                    accesses=self.access_count, runs=self.made, kept=self.kept,
                    epochs=self.epochs, refills=self.refills,
                    budget_s=self.args.budget_s, spent_s=round(self.spent, 3), end=self.end or "")
        if self.args.wall_s:
            result.update(self.wall_summary())
        if getattr(self.args, "fork", False):
            result.update(self.fork_counts, runs=self.made - self.fork_counts["unrun"])
            result["seed_wall_s"] = round(self.fork_counts["seed_wall_s"], 3)
            if self.wall:
                result["core_use"] = round((self.run_wall + self.fork_counts["seed_wall_s"]) /
                                           (self.wall * self.jobs), 4)
        return result

    # [추측] 도구 규칙 — 514 (D463 덧): 끝난 샘플의 큰 칸 (seen · 노드 접근 · 고르개) 을 놓음
    # — r77 지휘자 VmRSS ≈ 샘플당 30 MB [관찰] r77 ps (514 계획).
    def release(self):
        """요약에 쓰지 않는 큰 자료를 비워 완료 샘플의 메모리를 놓는다."""
        self.queue, self.opened, self.records = [], [], []
        self.exhausted, self.fallback = set(), deque()
        self.seen = {key: set() for key in ef.NOVELTY}
        self.picker, self.released = None, True

    def unrun(self, run):
        """예약만 한 자식을 실행 시간 과금 없이 끝내고 epoch를 닫는다."""
        self.pending -= 1
        self.finish += 1
        self.fork_counts["unrun"] += 1
        epoch = next(e for e in self.opened if e["number"] == run["epoch"])
        epoch["pending"] -= 1
        epoch["remaining"] = 0
        row = dict(self.row, policy=run["id"], parent=run["parent"], epoch=run["epoch"],
                   launch=run["launch"], finish=self.finish, start_utc="", limit_s=run["limit_s"],
                   wall_s=0, result="unrun", rules=len(run["rules"]), ops=";".join(run["ops"]),
                   rejected=0, new_queries="", new_items="", new_blocks="", kept=0,
                   significance="", via="", fork_seq="", slot_s=0)
        self.records.append(row)
        self.end_epochs()
        return row


def physical_cores(root="/sys/devices/system/cpu"):
    """서로 다른 형제 CPU 목록 수로 물리 코어 수를 센다."""
    siblings = set()
    for path in glob.glob(os.path.join(root, "cpu[0-9]*", "topology", "thread_siblings_list")):
        try:
            with open(path, encoding="ascii") as file:
                value = file.read().strip()
            if value:
                siblings.add(value)
        except OSError:
            continue
    return len(siblings) or os.cpu_count() or 1


def read_cpu_ticks(path="/proc/stat"):
    """첫 CPU 줄의 앞 여덟 누적값과 쉰 시간을 읽는다."""
    with open(path, encoding="ascii") as file:
        fields = file.readline().split()
    if fields[0] != "cpu" or len(fields) < 9:
        raise ValueError("invalid cpu stat")
    values = list(map(int, fields[1:9]))
    return sum(values), values[3] + values[4]


def read_meminfo(path="/proc/meminfo"):
    """메모리 총량과 가용량을 바이트로 읽는다."""
    with open(path, encoding="ascii") as file:
        fields = {parts[0].rstrip(":"): int(parts[1]) * 1024 for line in file if (parts := line.split())}
    return fields["MemTotal"], fields["MemAvailable"]


# proc(5) VmRSS: 현재 상주 메모리의 kB 값을 MiB 정수로 표시한다.
def read_rss_mb(path="/proc/self/status"):
    """상주 메모리를 읽고 읽을 수 없거나 값이 없으면 물음표를 낸다."""
    try:
        with open(path, encoding="ascii") as file:
            for line in file:
                if line.startswith("VmRSS:"):
                    fields = line.split()
                    return int(fields[1]) // 1024 if len(fields) > 1 else "?"
    except (OSError, ValueError):
        pass
    return "?"


class ResourceGate:
    """CPU 사용률을 일정 간격으로 재고 실행·읽기의 공통 문을 연다."""

    def __init__(self, ctx):
        """첫 CPU 사용률은 영으로 시작한다."""
        self.ctx, self.ticks, self.at, self.busy = ctx, None, None, 0.0

    def cpu_busy(self):
        """두 초 이상 지났을 때 누적값 차로 바쁨을 갱신한다."""
        now = time.monotonic()
        if self.at is None or now - self.at >= CPU_WINDOW_S:
            ticks = read_cpu_ticks()
            total = ticks[0] - self.ticks[0] if self.ticks else 0
            self.busy = 1 - (ticks[1] - self.ticks[1]) / total if total > 0 else 0.0
            self.at, self.ticks = now, ticks
        return self.busy

    def allows(self, slots):
        """칸·CPU·가용 메모리가 모두 허락하는지 본다."""
        busy = self.cpu_busy()
        total, available = read_meminfo()
        return (slots < self.ctx["jobs"] and (slots == 0 or busy < self.ctx["share"])
                and available >= self.ctx["sizes"]["mem"] + (1 - self.ctx["share"]) * total)


def read_json(path):
    """JSON 파일 하나를 읽는다."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def read_csv(path):
    """없으면 빈 표로 읽고 있으면 문자열 행을 그대로 보존한다."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def settings(args, emulator_sha256):
    """탐색 결과에 영향을 주는 설정만 이어 돌리기 비교에 쓴다."""
    keys = ("pick", "seed", "budget_s", "timeout", "min_run", "cap", "expect_rules", "time_p",
            "weights", "energy", "api", "mem", "log_max")
    result = {key: getattr(args, key) for key in keys}
    if args.pick == "prio":
        result["prio"] = dict(PRIO_WEIGHTS)
    if args.wall_s:
        result.update(wall_s=args.wall_s, base_round=args.base_round)
    if getattr(args, "fork", False):
        result["fork"] = True
    return dict(result, emulator_sha256=emulator_sha256, top_count=ef.TOP_COUNT,
                top_scale=ef.TOP_SCALE, rest_scale=ef.REST_SCALE)


def check_existing(ctx):
    """남의 장부와 판·설정 불일치를 쓰기 전에 거부한다."""
    folder = ctx["round_dir"]
    rr.check_round_mode(folder, rr.MODE_EXPLORE)
    for pattern in ("drive.json", "fuzz-*.json", "deep-*.json", "async-*.json"):
        if any(path != ctx["ledger"] for path in glob.glob(os.path.join(folder, pattern))):
            raise ValueError("round already belongs to another driver or pick")
    runner = os.path.join(folder, "runner.json")
    if os.path.lexists(runner):
        actual = read_json(runner)
        if not isinstance(actual, dict) or any(actual.get(k) != ctx["settings"][k] for k in ef.DRIVE_KEYS):
            raise ValueError("runner settings mismatch")
    ctx["book"] = read_json(ctx["ledger"]) if os.path.lexists(ctx["ledger"]) else dict(settings=ctx["settings"], sessions=[])
    if not isinstance(ctx["book"], dict) or ctx["book"].get("settings") != ctx["settings"]:
        raise ValueError("async settings mismatch")
    if not isinstance(ctx["book"].get("sessions"), list):
        raise ValueError("invalid async sessions")


def preflight(args):
    """입력·기존 기록·호스트 검사를 파일을 쓰지 않고 모두 마친다."""
    rows = ed.drive_rows(args)
    for row in rows:
        if not os.path.isfile(ed.exe_path(args.samples_root, row["set"], row["sha256"])):
            raise ValueError(f"missing executable: {row['sha256']}")
    ctx = dict(vars(args), rows=rows, keep_exe_dir=False, emulator=os.path.abspath(args.emulator))
    ctx["round_dir"] = os.path.join(os.path.abspath(args.runs_root), "round" + args.round)
    ctx["out"] = os.path.join(os.path.abspath(args.out_root), "round" + args.round)
    ctx["prefix"] = PICK_PREFIX[args.pick]
    ctx["ledger"] = os.path.join(ctx["round_dir"], f"async-{ctx['prefix']}.json")
    ctx["settings"] = settings(args, rr.file_sha256(ctx["emulator"]))
    check_existing(ctx)
    check_wall_inputs(ctx, args)
    rr.check_tools()
    ctx["system32"], ctx["nls"] = rr.check_emulator(ctx["emulator"])
    ctx["libs"] = rr.find_libs(ctx["emulator"])
    total, _ = read_meminfo()
    read_cpu_ticks()
    ctx["physical_cores"] = physical_cores()
    ctx["jobs"] = args.workers or max(1, math.floor(ctx["physical_cores"] * args.share))
    ctx["mem_total"] = args.mem_total or str(int(args.share * total))
    ctx["sizes"] = {key: rr.parse_size(ctx[key]) for key in ("mem", "mem_total", "log_max")}
    ctx["old_samples"] = read_csv(os.path.join(ctx["out"], f"async-{ctx['prefix']}-samples.csv"))
    ctx["old_records"] = read_csv(os.path.join(ctx["out"], f"async-{ctx['prefix']}.csv"))
    return ctx


def check_wall_inputs(ctx, args):
    """기준 판과 차례 표를 쓰기 전에 확인한다."""
    if args.base_round:
        path = os.path.join(os.path.abspath(args.runs_root), "round" + args.base_round, "runner.json")
        try:
            actual = read_json(path)
        except (OSError, ValueError) as error:
            raise ValueError("base runner unreadable") from error
        if not isinstance(actual, dict) or any(actual.get(k) != ctx["settings"][k] for k in ef.DRIVE_KEYS):
            raise ValueError("base runner settings mismatch")
    if args.standing:
        order = standing_order(args.standing)
        ctx["rows"].sort(key=lambda row: order.get(row["sha256"], (3, 0, row["sha256"])))


def standing_order(path):
    """비김·짐의 차이부터 이김과 표 밖까지 정렬 열쇠를 읽는다."""
    result = {}
    with open(path, encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        required = {"sha256", "standing_fold", "ours_total_fold", "theirs_total_fold"}
        if not required <= set(reader.fieldnames or ()):
            raise ValueError("standing columns missing")
        for row in reader:
            word, sha = row["standing_fold"], row["sha256"]
            if word not in ("tie", "lose", "both0", "win") or not sha:
                raise ValueError("invalid standing row")
            try:
                difference = int(row["theirs_total_fold"]) - int(row["ours_total_fold"])
            except (TypeError, ValueError) as error:
                raise ValueError("invalid standing totals") from error
            result[sha] = ((0, difference, sha) if word in ("tie", "lose") else
                           (1 if word == "both0" else 2, 0, sha))
    return result


def row_key(row):
    """표의 샘플을 묶음과 전체 해시로 식별한다."""
    return row["set"], row["sha256"]


def cut_sample(ctx, row):
    """실행 폴더와 정책 폴더를 같은 빈 번호로 보존한다."""
    paths = [os.path.join(ctx["round_dir"], row["set"], row["sha256"]),
             os.path.join(ctx["round_dir"], "policies", row["sha256"])]
    index = 1
    while any(os.path.lexists(f"{path}.cut{index}") for path in paths):
        index += 1
    for path in paths:
        if os.path.lexists(path):
            os.rename(path, f"{path}.cut{index}")


def resume(ctx, args):
    """완료 행은 보존하고 선택한 미완료 샘플만 처음부터 시작한다."""
    samples = [row for row in ctx["old_samples"] if row["end"] in COMPLETE]
    completed = {row_key(row) for row in samples}
    records = [row for row in ctx["old_records"] if row_key(row) in completed]
    states = []
    for order, row in enumerate(ctx["rows"], 1):
        if row_key(row) not in completed:
            cut_sample(ctx, row)
            states.append(AsyncSample(row, args, ctx["jobs"], order))
    return states, records, samples


def write_runner(ctx, args):
    """새 회차에만 기존 실행기 형식의 runner 설정을 쓴다."""
    path = os.path.join(ctx["round_dir"], "runner.json")
    if os.path.lexists(path):
        return
    options = dict(vars(args), jobs=ctx["jobs"], mem_total=ctx["mem_total"], targets="",
                   keep_exe_dir=False, command=rr.MODE_EXPLORE, per_sample=None)
    info = rr.runner_info(argparse.Namespace(**options), ctx, os.path.abspath(args.runs_root))
    for key in ("targets_file", "per_sample", "end_utc", "counts", "stop_reason"):
        info.pop(key)
    info["async"] = args.pick
    rr.write_json_atomic(path, info)


def write_outputs(ctx, states, records, samples):
    """옛 완료 행을 앞에 두고 두 CSV를 원자적으로 다시 쓴다."""
    os.makedirs(ctx["out"], exist_ok=True)
    stem = os.path.join(ctx["out"], f"async-{ctx['prefix']}")
    record_columns = ASYNC_COLUMNS + FORK_COLUMNS if ctx.get("fork") else ASYNC_COLUMNS
    rc.write_text_atomic(stem + ".csv", ec.csv_text(record_columns, records))
    columns = ASYNC_SAMPLE_COLUMNS + WALL_SAMPLE_COLUMNS if ctx.get("wall_s") else ASYNC_SAMPLE_COLUMNS
    if ctx.get("fork"):
        columns += FORK_SAMPLE_COLUMNS
    rc.write_text_atomic(stem + "-samples.csv", ec.csv_text(columns,
                                                        samples + [state.summary() for state in states]))


def reuse_base(ctx, state, run):
    """기준의 일반 파일만 새 실행 폴더에 하드 링크한다."""
    folder = os.path.join(ctx["round_dir"], state.row["set"], state.row["sha256"], ed.BASE_ID)
    rr.reset_sample_dir(folder)
    with os.scandir(run["reuse"]) as entries:
        for entry in entries:
            if stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
                os.link(entry.path, os.path.join(folder, entry.name))
    return dict(run, folder=folder, job=None, state=state)


def launch(ctx, state, run, progress):
    """실행을 만드는 유일한 입구에서 폴더·job·한도를 돌려준다."""
    # [추측] 도구 규칙 — 509 (D452): 실행을 만드는 곳은 여기 하나 — 510 fork 가지도 여기서 갈린다.
    if run.get("reuse"):
        return dict(reuse_base(ctx, state, run), slot_s=0) if ctx.get("fork") else reuse_base(ctx, state, run)
    if ctx.get("fork") and run.get("via") != "fallback" and ctx["director"].eligible(state, run):
        director = ctx["director"]
        seed = director.current(state, run)
        if seed is None:
            seed = director.new_root(state, run)
            branch = dict(write=os.path.dirname(seed["folder"]),
                          policies=os.path.dirname(seed["policy"]["path"]), socket_dir=director.socket_dir)
            box = rr.start_job(dict(ctx, timeout=run["limit_s"]), state.row["set"],
                               ed.exe_path(ctx["samples_root"], state.row["set"], state.row["sha256"]),
                               state.row["sha256"], seed["folder"], seed["policy"], branch=branch)
            director.bind_root(seed, box, run["limit_s"])
        director.attach(seed, run)
        return None
    sha, set_name = state.row["sha256"], state.row["set"]
    path = ed.policy_path(ctx["round_dir"], "" if run["id"] == ed.BASE_ID else sha, run["id"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rc.write_text_atomic(path, ed.policy_text(run["id"], run["rules"]))
    folder = os.path.join(ctx["round_dir"], set_name, sha, run["id"])
    rr.reset_sample_dir(folder)
    policy = dict(id=run["id"], path=path, sha256=rr.file_sha256(path))
    job = rr.start_job(dict(ctx, timeout=run["limit_s"]), set_name,
                       ed.exe_path(ctx["samples_root"], set_name, sha), sha, folder, policy)
    progress.total += 1
    progress.counts["targets"] += 1
    return dict(run, folder=folder, job=job, state=state,
                **({"via": run.get("via", "run")} if ctx.get("fork") else {}))


class ForkDirector:
    """씨앗·사슬·가지의 약속과 소켓 전달을 따로 관리한다."""

    # [추측] 도구 규칙 — 510 (D450): 붙임은 예약만, 씨앗·약속·압축은 프로세스 칸이다.

    def __init__(self, loop, open_io=True):
        """시험에서는 소켓 없이 같은 상태 전이를 준비한다."""
        self.loop, self.ctx = loop, loop.ctx
        self.nodes, self.boxes = [], []
        self.serials, self.socket_dir, self.selector = {}, None, None
        if open_io:
            self.open_socket()

    def open_socket(self):
        """세션 하나의 짧은 소켓을 만들고 실패하면 자원을 닫는다."""
        self.selector = selectors.DefaultSelector()
        listener = None
        try:
            self.socket_dir = tempfile.mkdtemp(prefix="explore-fork-")
            path = os.path.join(self.socket_dir, "s")
            if len(os.fsencode(path)) >= 108:
                raise ValueError("branch socket path is at least 108 bytes")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen()
            listener.setblocking(False)
            self.selector.register(listener, selectors.EVENT_READ, ("listen", None))
        except (OSError, ValueError) as error:
            if listener is not None:
                listener.close()
            self.close()
            raise dr.BranchStartError(str(error)) from error

    def serial(self, state):
        """샘플마다 root와 사슬을 같은 씨앗 번호로 센다."""
        self.serials[state] = self.serials.get(state, 0) + 1
        return f"s{self.serials[state]:03d}"

    def prepare(self, state, policy_id, rules, kind):
        """답보다 먼저 정책과 폴더를 만들고 약속을 등록한다."""
        sha = state.row["sha256"]
        path = ed.policy_path(self.ctx["round_dir"], sha, policy_id)
        folder = os.path.join(self.ctx["round_dir"], state.row["set"], sha, policy_id)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        rc.write_text_atomic(path, ed.policy_text(policy_id, rules))
        rr.reset_sample_dir(folder)
        node = dict(id=policy_id, rules=rules, kind=kind, owner=state, folder=folder,
                    policy=dict(id=policy_id, path=path, sha256=rr.file_sha256(path)),
                    status="promised", attached=[], children=[], asked=set(), last_seq=0,
                    pidfd=None, killed=False, cut=None, timed_out=False, rss=None,
                    hello_by=None, born=None, ended=None)
        self.nodes.append(node)
        return node

    def active(self):
        """칸을 차지하는 씨앗과 약속·실행·압축 중인 가지를 낸다."""
        return [n for n in self.nodes if n["status"] in ("promised", "live", "ended", "packing")
                and (n["kind"] == "branch" or n["status"] in ("promised", "live"))]

    def attached_count(self, state):
        """샘플 전체의 아직 가지가 되지 않은 붙은 자식을 센다."""
        return sum(len(n["attached"]) for n in self.nodes if n["owner"] is state and n["kind"] != "branch")

    def eligible(self, state, run):
        """fallback과 붙은 수 상한을 먼저 적용한다."""
        return (run.get("via") != "fallback" and bool(run.get("fork_rules"))
                and self.attached_count(state) < self.ctx["jobs"])

    def current(self, state, run):
        """같은 부모의 가장 늦은 산 root가 아직 질문 앞인지 본다."""
        seed = next((n for n in reversed(self.nodes) if n["kind"] == "root" and n["owner"] is state
                     and n["parent"] == run["parent"] and n["status"] in ("promised", "live")
                     and not n["killed"]), None)
        if seed is None:
            return None
        keys = run["fork_rules"]
        first = min(run["parent_seqs"][key] for key in keys)
        if seed["asked"].intersection(keys) or seed["last_seq"] > first:
            return None
        return seed

    def new_root(self, state, run):
        """부모 규칙 그대로인 새 root를 지금 씨앗으로 등록한다."""
        seed = self.prepare(state, self.serial(state), run["parent_rules"], "root")
        seed["parent"] = run["parent"]
        state.fork_counts["seeds"] += 1
        state.seeding += 1
        return seed

    def bind_root(self, seed, box, limit):
        """root 상자 시작을 T1과 씨앗 시간의 공통 원점으로 둔다."""
        seed.update(box=box, limit_s=limit, born=box.start_mono)
        self.boxes.append(dict(root=seed, job=box, limit_s=limit))

    def attach(self, seed, run):
        """예약은 유지하며 남은 새 규칙만 씨앗에 붙인다."""
        seed["attached"].append(dict(run=run, remaining=dict(run["fork_rules"])))

    def admit(self):
        """CPU 바쁨과 무관하게 빌림 상한과 같은 메모리 문을 적용한다."""
        # [추측] 도구 규칙 — 510 (D450): 물리 코어가 W보다 작아도 기존 문보다 좁히지 않는다.
        workers = self.ctx["jobs"]
        bound = max(workers, min(workers + (workers + 1) // 2, self.ctx["physical_cores"]))
        total, available = read_meminfo()
        return (self.loop.slots() < bound and available >= self.ctx["sizes"]["mem"] +
                (1 - self.ctx["share"]) * total)

    def fallback(self, seed, attached, lost=False):
        """붙은 예약을 한 번만 빼고 FIFO 또는 unrun으로 옮긴다."""
        seed["attached"].remove(attached)
        state, run = seed["owner"], attached["run"]
        if lost:
            state.fork_counts["lost"] += 1
            rr.warn(f"WARN: lost {run['id']}")
        if state.limit() < state.args.min_run:
            self.unrun(state, run)
        else:
            state.fork_counts["fallback"] += 1
            state.fallback.append(dict(run, via="fallback"))

    def unrun(self, state, run):
        """실행 없는 끝 행도 고리의 기록과 출력 변경에 반영한다."""
        self.loop.records.append(state.unrun(run))
        self.loop.dirty = True

    def question(self, seed, message, now=None):
        """전달 계층 없이 현재 물음의 가지와 사슬 답을 만든다."""
        if seed["kind"] == "branch" or seed["status"] != "live":
            return dict(branches=[])
        now = time.monotonic() if now is None else now
        key, seq = (message["name"], message["target"]), message["seq"]
        seed["asked"].add(key)
        seed["last_seq"] = seq
        seed["owner"].fork_counts["asks"] += 1
        if seed["kind"] == "root":
            for attached in list(seed["attached"]):
                if min(attached["run"]["parent_seqs"][k] for k in attached["remaining"]) < seq:
                    self.fallback(seed, attached)
        groups = {}
        for attached in list(seed["attached"]):
            if key not in attached["remaining"]:
                continue
            rule = attached["remaining"][key]
            group = ("branch", attached["run"]["id"]) if len(attached["remaining"]) == 1 else (
                "chain", policy_key([rule]))
            groups.setdefault(group, []).append(attached)
        branches = [self.offer(seed, key, group, now, seq) for group in groups.values()]
        return dict(branches=[branch for branch in branches if branch is not None])

    def offer(self, seed, key, group, now, seq):
        """같은 사슬 규칙은 하나로 합치고 받기 문을 약속마다 지난다."""
        if not self.admit():
            for attached in group:
                self.fallback(seed, attached)
            return None
        state, first = seed["owner"], group[0]
        branch = len(first["remaining"]) == 1
        policy_id = first["run"]["id"] if branch else self.serial(state)
        rules = first["run"]["rules"] if branch else seed["rules"] + [first["remaining"][key]]
        node = self.prepare(state, policy_id, rules, "branch" if branch else "chain")
        node.update(box=seed["box"], hello_by=now + HELLO_SECONDS, parent_seed=seed,
                    branch=dict(seed=seed["id"], seq=seq))
        seed["children"].append(node)
        for attached in group:
            seed["attached"].remove(attached)
            attached["remaining"].pop(key)
            node["attached"].append(attached)
        if branch:
            node["run"] = first["run"]
            self.attach_job(node)
            self.loop.progress.total += 1
            self.loop.progress.counts["targets"] += 1
        state.fork_counts["branched" if branch else "chains"] += 1
        return dict(policy=node["policy"]["path"], events=os.path.join(node["folder"], "events.jsonl"),
                    diag=os.path.join(node["folder"], "diag.log"), blocks=os.path.join(node["folder"], "blocks.txt"))

    def attach_job(self, node):
        """가지 압축 상태는 상자와 별개로 만들되 T1 원점을 공유한다."""
        box = node["box"]
        node["job"] = rr.Job(box.set_name, box.exe, box.sha, node["folder"], box.box_exe,
                             box.proc, box.start_mono, box.start_utc, policy=node["policy"])
        node["tail"] = dr.BranchTail(node["folder"], node["rules"])

    def hello(self, policy_id, pid, now=None):
        """인사 상태만 바꾸고 pidfd 취득과 등록은 전달 계층에 맡긴다."""
        node = next((n for n in reversed(self.nodes) if n["id"] == policy_id
                     and n["status"] == "promised"), None)
        if node is None:
            return None
        now = time.monotonic() if now is None else now
        if node["hello_by"] is not None and now >= node["hello_by"]:
            self.lost(node)
            return None
        node.update(status="live", pid=pid)
        if node["kind"] != "root":
            node["born"] = now
        if node["kind"] == "branch":
            node["attached"].clear()
            self.loop.runs += 1
        return node

    def ended(self, node, now=None):
        """실행 끝을 기록하고 씨앗의 남은 자식은 fallback으로 옮긴다."""
        if node["status"] not in ("live", "promised"):
            return
        node["ended"] = time.monotonic() if now is None else now
        node["status"] = "ended"
        if node["kind"] != "branch":
            state = node["owner"]
            if node["born"] is not None:
                state.fork_counts["seed_wall_s"] += max(0, node["ended"] - node["born"])
            for attached in list(node["attached"]):
                self.fallback(node, attached)

    def lost(self, node):
        """인사 없는 약속은 같은 폴더의 새 실행 전에 무효화한다."""
        node["status"] = "lost"
        for attached in list(node["attached"]):
            self.fallback(node, attached, lost=True)
        if "tail" in node:
            node["tail"].close()
        rr.warn(f"WARN: lost promise {node['id']}")

    def cut(self, node, reason):
        """지정된 pidfd에 한 번만 신호를 보낸다."""
        if node["killed"] or node["pidfd"] is None:
            return
        node.update(killed=True, cut=reason)
        try:
            signal.pidfd_send_signal(node["pidfd"], signal.SIGKILL)
        except ProcessLookupError:
            pass

    def prune(self):
        """붙은 자식과 인사 대기가 모두 없어진 씨앗만 끊는다."""
        for node in self.nodes:
            if node["kind"] == "branch" or node["status"] not in ("promised", "live"):
                continue
            if node["attached"] or any(c["status"] == "promised" for c in node["children"]):
                continue
            if node["kind"] == "root" and node["status"] == "promised" and not node["killed"]:
                node["box"].proc.kill()
                node.update(killed=True, cut="idle")
            else:
                self.cut(node, "idle")

    def expire(self, now):
        """인사 기한과 샘플 창 끝을 예약 상태에 적용한다."""
        for node in self.nodes:
            if node["status"] == "promised" and node["hello_by"] is not None and now >= node["hello_by"]:
                self.lost(node)
            if node["kind"] != "branch" and node["owner"].limit() < node["owner"].args.min_run:
                for attached in list(node["attached"]):
                    self.fallback(node, attached)
        for state in self.loop.states:
            if state.limit() < state.args.min_run:
                while state.fallback:
                    self.unrun(state, state.fallback.popleft())

    def watch(self):
        """산 pid의 RSS 최고와 개별 메모리 한도를 검사한다."""
        for node in self.nodes:
            if node["status"] != "live":
                continue
            rss = dr.branch_rss(node["pid"])
            if rss is not None:
                node["rss"] = max(node["rss"] or 0, rss)
                if rss * 1024 > self.ctx["sizes"]["mem"]:
                    self.cut(node, "mem")

    def poll_boxes(self):
        """상자 끝과 개별 pid 끝을 구분하고 마지막에 씨앗만 치운다."""
        for entry in list(self.boxes):
            box = entry["job"]
            if box.wall_s is None:
                rr.poll_emulator(box, entry["limit_s"])
            if box.timed_out:
                for node in self.nodes:
                    if node["box"] is box and node["status"] in ("live", "promised"):
                        node.update(timed_out=True, killed=True)
            if box.wall_s is not None and rr.box_tree_done(box):
                self.service()
                for node in self.nodes:
                    if node["box"] is not box:
                        continue
                    if node["status"] == "promised" and node["kind"] != "root":
                        self.lost(node)
                    elif node["status"] in ("live", "promised"):
                        self.ended(node)
                    if node["kind"] != "branch":
                        self.clean_seed(node)
                entry["root"]["owner"].seeding -= 1
                self.boxes.remove(entry)

    def clean_seed(self, node):
        """씨앗 stderr 첫 줄을 알리고 씨앗 폴더와 정책을 지운다."""
        text = rr.read_box_text(os.path.join(node["folder"], "stderr.txt"), rr.TIME_LIMIT_BYTES)
        if text and text.strip():
            rr.warn(f"WARN: seed {node['id']}: {text.splitlines()[0]}")
        shutil.rmtree(node["folder"], ignore_errors=True)
        try:
            os.unlink(node["policy"]["path"])
        except FileNotFoundError:
            pass
        node["status"] = "done"

    def start_pack(self, node):
        """가지 끝 시각과 slot 시간을 고정하고 원문을 싸기 시작한다."""
        # [추측] 도구 규칙 — 510 (D450): T1은 상자 시작, 사용한 칸은 가지 인사부터 센다.
        job = node["job"]
        job.wall_s = node["ended"] - job.start_mono
        job.timed_out, job.cut, job.peak_rss_kb = node["timed_out"], node["cut"], node["rss"]
        node["slot_s"] = max(0, node["ended"] - node["born"])
        node["tail"].catch_up()
        node["tail"].drain()
        node["exit_code"] = node["tail"].exit_code
        node["tail"].close()
        job.raw_bytes = {name: rr.box_file_size(os.path.join(node["folder"], name)) for name in rr.PACK_FILES}
        job.pack_start = time.monotonic()
        for name in rr.PACK_FILES + (rr.EXPLORE_BLOCKS_FILE,):
            rr.start_pack(job, name)
        node["status"] = "packing"

    def meta(self, node):
        """상자 시작부터의 T1 시간과 가지 자체의 종료 정보를 남긴다."""
        job = node["job"]
        meta = dict(sha256=job.sha, set=job.set_name, exe=job.exe, box_exe=job.box_exe,
                    start_utc=job.start_utc, wall_s=round(job.wall_s, 3), exit_code=node["exit_code"],
                    signal=9 if node["killed"] else None, timed_out=job.timed_out, max_rss_kb=node["rss"],
                    diag_bytes=rr.raw_log_size(job, "diag.log"), events_bytes=rr.raw_log_size(job, "events.jsonl"),
                    events_zst_bytes=job.zst_bytes.get("events.jsonl"), diag_zst_bytes=job.zst_bytes.get("diag.log"),
                    pack_s=job.pack_s, policy=job.policy)
        if job.cut is not None:
            meta["cut"] = job.cut
        meta["branch"] = node["branch"]
        rr.place_meta(job, meta)
        return meta

    def finish(self, node):
        """싸기 뒤 진행 셈과 509 읽기 작업으로 가지를 넘긴다."""
        job = node["job"]
        job.pack_s = round(time.monotonic() - job.pack_start, 3)
        meta = self.meta(node)
        progress = self.loop.progress
        progress.counts["ran"] += 1
        progress.counts["timed_out"] += int(meta["timed_out"])
        progress.counts["signaled"] += int(meta["signal"] is not None)
        progress.line(job.set_name, job.sha, rr.result_word(meta), policy=job.policy)
        state = node["owner"]
        run = dict(node["run"], folder=node["folder"], job=job, state=state, via="branch",
                   fork_seq=node["branch"]["seq"], slot_s=node["slot_s"])
        task = (state.row["set"], state.row["sha256"], run["folder"], run["id"], run["rules"], state.scan_prefix)
        node["status"] = "done"
        self.loop.reading.append((run, self.loop.pool.submit(ef.scan_task, task)))

    def packs(self):
        """끝난 가지만 싸고 끝난 싸개는 읽기로 넘긴다."""
        for node in self.nodes:
            if node["kind"] != "branch":
                continue
            if node["status"] == "ended":
                self.start_pack(node)
            if node["status"] == "packing" and rr.poll_packers(node["job"]):
                self.finish(node)

    def tick(self):
        """한 틱의 전달·상자·압축·기한·씨앗 정리를 차례로 한다."""
        self.service()
        self.watch()
        self.poll_boxes()
        self.packs()
        self.expire(time.monotonic())
        self.prune()

    def accept_hello(self, connection, state, message):
        """글 속 pid 대신 이음의 자격 정보로 pidfd를 얻는다."""
        if not isinstance(message.get("pid"), int) or message["pid"] <= 0:
            raise ValueError("invalid hello pid")
        pid, _, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        node = self.hello(message.get("hello"), pid)
        if node is None:
            self.reject_hello(pid, message.get("hello"))
            self.close_connection(connection)
            return
        state["node"] = node
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            self.ended(node)
            return self.close_connection(connection)
        node["pidfd"] = pidfd
        self.selector.register(pidfd, selectors.EVENT_READ, ("pid", node))

    def reject_hello(self, pid, policy_id):
        """늦거나 모르는 인사는 peer pidfd 하나에만 신호한다."""
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            pidfd = None
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                os.close(pidfd)
        rr.warn(f"WARN: late or unknown hello {policy_id}")

    def close_connection(self, connection):
        """소켓 EOF는 pid 종료와 구분하여 이음만 닫는다."""
        self.selector.unregister(connection)
        connection.close()

    def read_connection(self, connection, state):
        """완성된 줄만 상태 전이에 넘기고 답은 부분 쓰기로 보낸다."""
        data = connection.recv(65536)
        if not data:
            return self.close_connection(connection)
        state["buffer"] += data
        while b"\n" in state["buffer"]:
            line, state["buffer"] = state["buffer"].split(b"\n", 1)
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("message is not an object")
            if state["node"] is None:
                self.accept_hello(connection, state, message)
                if connection.fileno() < 0:
                    return
            else:
                if not isinstance(message.get("seq"), int) or "hello" in message:
                    raise ValueError("invalid question")
                reply = self.question(state["node"], message)
                state["out"] += (json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8")
        if state["out"]:
            self.selector.modify(connection, selectors.EVENT_READ | selectors.EVENT_WRITE, ("conn", state))

    def service_connection(self, connection, state, mask):
        """비동기 읽기·부분 쓰기 실패는 이음만 닫고 기한 판정을 기다린다."""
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
            rr.warn(f"WARN: explore fork connection: {error}")
            if connection.fileno() >= 0:
                self.close_connection(connection)

    def service_event(self, key, mask):
        """준비된 이음과 pidfd 사건 하나를 상태 전이로 넘긴다."""
        kind, state = key.data
        if kind == "listen":
            connection, _ = key.fileobj.accept()
            connection.setblocking(False)
            self.selector.register(connection, selectors.EVENT_READ,
                                   ("conn", dict(node=None, buffer=b"", out=b"")))
        elif kind == "conn" and key.fileobj.fileno() >= 0:
            self.service_connection(key.fileobj, state, mask)
        elif kind == "pid":
            self.selector.unregister(key.fileobj)
            os.close(key.fileobj)
            state["pidfd"] = None
            self.ended(state)

    def service(self):
        """지금 준비된 사건을 기다림 없이 모두 거둔다."""
        if self.selector is None:
            return
        ready = self.selector.select(0)
        while ready:
            for key, mask in ready:
                self.service_event(key, mask)
            ready = self.selector.select(0)

    def wait(self, deadline):
        """틱 마감까지 소켓과 pidfd를 처리하며 기다린다."""
        remaining = deadline - time.monotonic()
        while remaining > 0:
            for key, mask in self.selector.select(remaining):
                self.service_event(key, mask)
            remaining = deadline - time.monotonic()

    def abort(self):
        """자기 상자와 가지 싸개만 기존 정리기로 끊는다."""
        rr.kill_all([entry["job"] for entry in self.boxes])
        rr.kill_all([n["job"] for n in self.nodes if n["status"] == "packing"])

    def close(self):
        """소켓·pidfd·로그를 닫고 세션 소켓 폴더를 지운다."""
        if self.selector is not None:
            for key in list((self.selector.get_map() or {}).values()):
                if isinstance(key.fileobj, int):
                    os.close(key.fileobj)
                else:
                    key.fileobj.close()
            self.selector.close()
        for node in self.nodes:
            if "tail" in node:
                node["tail"].close()
        if self.socket_dir is not None:
            shutil.rmtree(self.socket_dir, ignore_errors=True)


class AsyncLoop:
    """실행·읽기·자원 문을 하나의 비동기 고리에서 관리한다."""

    def __init__(self, ctx, states, records, samples, pool, progress):
        """공통 칸과 출력의 변경 여부를 초기화한다."""
        self.ctx, self.states, self.records, self.samples = ctx, states, records, samples
        self.pool, self.progress, self.gate = pool, progress, ResourceGate(ctx)
        self.running, self.reading, self.stop = [], [], None
        self.dirty, self.last_flush = True, time.monotonic()
        self.runs, self.run_wall_s = 0, 0.0
        self.slots_area = self.slots_max = 0
        self.slots_at = time.monotonic()
        self.slots_previous = 0
        self.waiting = None
        self.director = ForkDirector(self) if ctx.get("fork") else None
        if self.director is not None:
            ctx["director"] = self.director

    def slots(self):
        """실행과 읽기가 차지한 칸을 합친다."""
        return (len(self.running) + len(self.reading) +
                (len(self.director.active()) if self.director is not None else 0))

    def measure(self):
        """지난 칸 수를 경과 시간으로 가중하여 누적한다."""
        now = time.monotonic()
        self.slots_area += (now - self.slots_at) * self.slots_previous
        self.slots_at, self.slots_previous = now, self.slots()
        self.slots_max = max(self.slots_max, self.slots_previous)

    def poll_running(self):
        """실행마다 자기 한도로 거둔 뒤 읽기를 제출한다."""
        still = []
        for run in self.running:
            if run["job"] is not None and rr.reap([run["job"]], run["limit_s"], self.progress):
                still.append(run)
                continue
            state = run["state"]
            task = (state.row["set"], state.row["sha256"], run["folder"], run["id"],
                    run["rules"], state.scan_prefix)
            self.reading.append((run, self.pool.submit(ef.scan_task, task)))
        self.running = still

    def collect(self):
        """제출 차례로 훑으며 완료된 읽기만 기록한다."""
        still = []
        for run, future in self.reading:
            if not future.done():
                still.append((run, future))
                continue
            try:
                result = future.result()
            except Exception as error:
                rr.warn(f"WARN: scan {run['folder']}: {error}")
                result = empty_scan()
            row = run["state"].record(run, result)
            self.records.append(row)
            if run["job"] is not None:
                self.run_wall_s += row["slot_s"] if self.ctx.get("fork") else row["wall_s"]
            self.dirty = True
        self.reading = still

    def launch_ready(self):
        """과금과 예약이 작은 샘플부터 한 개씩 띄우고 다시 정렬한다."""
        if self.ctx.get("fork"):
            return self.launch_fork_ready()
        if all(state.end for state in self.states):
            return
        while self.stop is None and self.gate.allows(self.slots()):
            if rr.disk_low(self.ctx["round_dir"], self.ctx["min_free_gb"]):
                self.stop = "disk"
                return
            selected = None
            for state in self.candidates():
                run = state.next_run()
                if run is not None:
                    selected = state, run
                    break
            if selected is None:
                return
            launched = launch(self.ctx, *selected, self.progress)
            self.running.append(launched)
            self.runs += int(launched.get("job") is not None)
            self.measure()

    def launch_fork_ready(self):
        """붙이기는 칸을 잡지 않고 새 상자만 기존 자원 문을 지난다."""
        while self.stop is None:
            if rr.disk_low(self.ctx["round_dir"], self.ctx["min_free_gb"]):
                self.stop = "disk"
                return
            if self.waiting is None:
                for state in self.candidates():
                    run = state.next_run()
                    if run is not None:
                        self.waiting = state, run
                        break
            if self.waiting is None:
                return
            state, run = self.waiting
            if run["id"] != ed.BASE_ID and state.limit() < state.args.min_run:
                self.director.unrun(state, run)
                self.waiting = None
                continue
            attach = self.director.eligible(state, run) and self.director.current(state, run) is not None
            if run.get("via") != "fallback" and state.fallback and self.gate.allows(self.slots()):
                if (retry := state.next_run()) is None:
                    return
                self.start_fork_run(state, retry)
                continue
            if run.get("via") != "fallback" and state.fallback and not attach:
                return
            if not run.get("reuse") and not attach and not self.gate.allows(self.slots()):
                return
            self.start_fork_run(state, run)
            self.waiting = None

    # [추측] 도구 규칙 — 510 (D450): waiting을 보관한 채 FIFO fallback을 먼저 띄운다.
    def start_fork_run(self, state, run):
        """fallback도 같은 launch로 시작하고 실행 수와 자원을 기록한다."""
        launched = launch(self.ctx, state, run, self.progress)
        if launched is not None:
            self.running.append(launched)
            self.runs += int(launched.get("job") is not None)
        self.measure()

    def candidates(self):
        """벽시계는 활성 하나만, CPU는 기존 과금 차례로 고른다."""
        if self.ctx.get("wall_s"):
            return [state for state in self.states if state.t0 is not None and state.wall is None]
        return [state for _, state in sorted(enumerate(self.states),
                key=lambda pair: (pair[1].spent + pair[1].reserved, pair[0]))]

    def advance(self):
        """끝난 활성 창을 닫고 다음 샘플의 창을 연다."""
        if not self.ctx.get("wall_s"):
            return
        active = next((s for s in self.states if s.t0 is not None and s.wall is None), None)
        if active is not None and active.end and not self.stop:
            active.wall = time.monotonic() - active.t0
            cpu = dr.slice_cpu_stat(self.ctx["round"])
            if cpu is not None and active.cpu0 is not None:
                active.cpu_s = (cpu["usage_usec"] - active.cpu0["usage_usec"]) / 1e6
            print(f"[sample {active.order}/{len(self.ctx['rows'])}] {active.row['sha256'][:12]} "
                  f"end={active.end} runs={active.made} gens={active.gens} kept={active.kept} "
                  f"wall_s={active.wall:.1f} rss_mb={read_rss_mb()}", flush=True)
            self.dirty, active = True, None
        if not self.stop and active is None:
            active = next((s for s in self.states if not s.end), None)
            if active is not None:
                active.activate(time.monotonic(), dr.slice_cpu_stat(self.ctx["round"]) or
                                dict(usage_usec=0, user_usec=0, system_usec=0))

    def release_done(self):
        """실행과 씨앗 회수 및 벽시계 확정 뒤 완료 자료를 놓는다."""
        for state in self.states:
            if (state.end and not state.released and state.pending == 0 and state.seeding == 0
                    and (not self.ctx["wall_s"] or state.wall is not None)):
                state.release()

    def settle(self):
        """문이 닫혀 있어도 더 실행할 수 없는 샘플은 완료로 표시한다."""
        changed = False
        for state in self.states:
            if state.end or state.pending or state.seeding or state.base is None:
                continue
            reason = (state.limit_reason() if state.limit() < state.args.min_run else
                      "cap" if state.args.cap and state.made >= state.args.cap else None)
            if reason or state.base != "ok":
                state.end = reason or "exhausted"
                changed = True
        return changed

    def flush(self, force=False):
        """바뀐 표를 완료 시점 또는 십 초 간격으로 쓴다."""
        now = time.monotonic()
        if force or (self.dirty and now - self.last_flush >= FLUSH_SECONDS):
            write_outputs(self.ctx, self.states, self.records, self.samples)
            self.dirty, self.last_flush = False, now

    def run(self):
        """실행·읽기를 거두고 빈 칸을 채우며 모두 끝날 때까지 돈다."""
        try:
            while True:
                tick_deadline = time.monotonic() + POLL_SECONDS
                ended = sum(bool(state.end) for state in self.states)
                if self.director is not None:
                    self.director.tick()
                self.poll_running()
                self.collect()
                self.measure()
                self.settle()
                self.launch_ready()
                self.advance()
                self.release_done()
                changed = sum(bool(state.end) for state in self.states) != ended
                self.flush(force=changed)
                if self.done():
                    return self.stop
                self.wait_tick(tick_deadline)
        except KeyboardInterrupt:
            self.abort()
            self.running.clear()
            return "interrupt"
        except BaseException:
            self.abort()
            raise
        finally:
            self.measure()
            if self.director is not None:
                self.director.close()

    def done(self):
        """fork에서는 씨앗 상자를 모두 거둬야 세션을 끝낸다."""
        return (not self.slots() and (self.director is None or not self.director.boxes)
                and (self.stop or all(state.end for state in self.states)))

    def wait_tick(self, deadline):
        """fork는 전달을 계속 처리하고 끔은 기존 간격만큼 쉰다."""
        if self.director is not None:
            self.director.wait(deadline)
        else:
            time.sleep(POLL_SECONDS)

    def abort(self):
        """실행·씨앗 상자·가지 싸개를 모두 자기 작업만 정리한다."""
        rr.kill_all([run["job"] for run in self.running if run["job"] is not None])
        if self.director is not None:
            self.director.abort()


def usage_cpu(who):
    """자기 또는 자식의 누적 CPU 시간을 초로 낸다."""
    usage = resource.getrusage(who)
    return usage.ru_utime + usage.ru_stime


def session_metrics(ctx, loop, start, stop):
    """상자·지휘자·자식의 CPU와 시간 가중 칸 수를 세션에 남긴다."""
    wall = time.monotonic() - start["mono"]
    cpu = dr.slice_cpu_stat(ctx["round"])
    if cpu is None:
        rr.warn(f"WARN: slice cpu.stat unreadable: {rr.slice_name(ctx['round'])}")
    result = dict(start_utc=start["utc"], end_utc=rr.utc_now(), stop=stop, wall_s=round(wall, 3),
                  runs=loop.runs, run_wall_s=round(loop.run_wall_s, 3), workers=ctx["jobs"],
                  share=ctx["share"], mem_total_bytes=ctx["sizes"]["mem_total"],
                  min_free_gb=ctx["min_free_gb"], physical_cores=ctx["physical_cores"],
                  slots_avg=loop.slots_area / wall if wall else 0.0, slots_max=loop.slots_max,
                  runner_cpu_s=round(usage_cpu(resource.RUSAGE_SELF) - start["self"], 6),
                  children_cpu_s=round(usage_cpu(resource.RUSAGE_CHILDREN) - start["children"], 6))
    for name, key in (("cpu", "usage_usec"), ("user", "user_usec"), ("sys", "system_usec")):
        result[f"box_{name}_s"] = (None if cpu is None else
                                   round((cpu[key] - start["box"][key]) / 1e6, 6))
    return result


def drive_loop(ctx, states, records, samples, progress):
    """지휘자 초기화 실패도 읽기 풀의 종료를 거치게 한다."""
    pool = concurrent.futures.ProcessPoolExecutor(max_workers=ctx["jobs"])
    loop = None
    try:
        loop = AsyncLoop(ctx, states, records, samples, pool, progress)
        return loop, loop.run()
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
        if loop is not None:
            loop.measure()


def execute(args, ctx):
    """검사 뒤에만 이어 돌리기를 정리하고 출력과 세션을 남긴다."""
    states, records, samples = resume(ctx, args)
    os.makedirs(ctx["round_dir"], exist_ok=True)
    rr.write_json_atomic(ctx["ledger"], ctx["book"])
    write_runner(ctx, args)
    rr.set_round_slice(args.round, ctx["sizes"]["mem_total"])
    base = ed.policy_path(ctx["round_dir"], "", ed.BASE_ID)
    os.makedirs(os.path.dirname(base), exist_ok=True)
    rc.write_text_atomic(base, ed.policy_text(ed.BASE_ID, []))
    os.nice(10)
    cpu0 = dr.slice_cpu_stat(args.round) or dict(usage_usec=0, user_usec=0, system_usec=0)
    start = dict(mono=time.monotonic(), utc=rr.utc_now(), box=cpu0,
                 self=usage_cpu(resource.RUSAGE_SELF), children=usage_cpu(resource.RUSAGE_CHILDREN))
    progress = rr.Progress(0)
    loop, stop = drive_loop(ctx, states, records, samples, progress)
    if stop:
        for state in states:
            if not state.end:
                state.end = "stop"
    loop.flush(force=True)
    ctx["book"]["sessions"].append(session_metrics(ctx, loop, start, stop))
    rr.write_json_atomic(ctx["ledger"], ctx["book"])
    return rr.end_round(args, progress, stop)


def number_list(text, count, integer=False):
    """쉼표로 나눈 음수 아닌 유한 수를 정해진 개수만 받는다."""
    try:
        values = [(int if integer else float)(part) for part in text.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid numeric list") from error
    if len(values) != count or any(not math.isfinite(value) or value < 0 for value in values):
        raise argparse.ArgumentTypeError(f"expected {count} nonnegative values")
    return values


def add_options(parser):
    """공통 경로와 자원·고르개 옵션을 명령줄에 더한다."""
    for name, default in (("wall-s", 0.0), ("budget-s", 600.0), ("timeout", 180.0), ("min-run", 10.0),
                          ("expect-rules", 2.0), ("time-p", 0.5), ("share", 0.8), ("min-free-gb", 150.0)):
        parser.add_argument("--" + name, type=float, default=default)
    for name, default in (("cap", 0), ("seed", 0), ("workers", None)):
        parser.add_argument("--" + name, type=int, default=default)
    for name, default in (("pilot", "lab/explore/pilot.csv"), ("samples-root", "/mnt/pe_samples/Data"),
                          ("mem", "4G"), ("mem-total", None), ("log-max", "2G"), ("api", rr.DEFAULT_API),
                          ("runs-root", "lab/runs/explore"), ("out-root", "lab/explore")):
        parser.add_argument("--" + name, default=default)
    parser.add_argument("--weights", type=lambda text: number_list(text, 3), default="100,10,1")
    parser.add_argument("--energy", type=lambda text: number_list(text, 4, True), default="8,8,4,4")
    parser.add_argument("--base-round", type=rr.round_arg, default=None)
    parser.add_argument("--standing", default=None)
    parser.add_argument("--fork", action="store_true")


def validate_args(args, parser):
    """무기한 실행과 잘못된 자원·확률·API 설정을 거부한다."""
    finite = ("wall_s", "budget_s", "timeout", "min_run", "share", "expect_rules", "time_p", "min_free_gb")
    if getattr(args, "fork", False) and args.wall_s == 0:
        parser.error("fork requires wall mode")
    if any(not math.isfinite(getattr(args, key)) for key in finite):
        parser.error("numeric options must be finite")
    if args.cap < 0 or args.budget_s < 0 or (args.cap == 0 and args.budget_s == 0 and args.wall_s == 0):
        parser.error("require a positive cap or budget")
    if args.wall_s < 0 or (args.wall_s > 0 and args.budget_s != 0):
        parser.error("wall mode requires zero CPU budget and nonnegative wall time")
    if (args.base_round is not None or args.standing is not None) and not args.wall_s:
        parser.error("base round and standing require wall mode")
    if args.base_round == args.round:
        parser.error("base round must differ from round")
    if not 0 < args.share <= 1 or (args.workers is not None and args.workers < 1):
        parser.error("invalid share or workers")
    if min(args.timeout, args.min_run) <= 0 or args.expect_rules < 0 or not 0 <= args.time_p <= 1:
        parser.error("invalid timeout, minimum run, or probability")
    if args.api != "all" and not {"exe_sys", "anon_sys"} <= set(args.api.split(",")):
        parser.error("--api requires all or both exe_sys and anon_sys")


def parse_args(argv=None):
    """비동기 큐의 옵션을 읽고 시작 전에 값을 검사한다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round", type=rr.round_arg, required=True)
    parser.add_argument("--emulator", required=True)
    parser.add_argument("--set", choices=rr.ALL_SETS)
    parser.add_argument("--sha", action="append")
    parser.add_argument("--pick", choices=tuple(PICK_PREFIX), default="paper")
    add_options(parser)
    args = parser.parse_args(argv)
    validate_args(args, parser)
    return args


def main(argv=None):
    """시작 실패는 종료 2로 알리고 성공하면 비동기 큐를 돌린다."""
    args = parse_args(argv)
    try:
        ctx = preflight(args)
    except (OSError, ValueError, KeyError) as error:
        rr.warn(f"explore_async: {error}")
        return rr.EXIT_START
    try:
        return execute(args, ctx)
    except dr.BranchStartError as error:
        rr.warn(f"explore_async: {error}")
        return rr.EXIT_START


if __name__ == "__main__":
    sys.exit(main())
