#!/usr/bin/env python3
"""회차 결과에서 대표 묶음을 고르고 같은 묶음의 성과를 센다."""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import csv
import os
import re
import statistics
import struct

import round_classify as rc
import round_pick as rp
import round_runner
import explore_drive
import explore_eval

# [추측] 도구 규칙 — D254 ③ · D257 · BX01
C2_WORDS = ("connect_offline_retry", "http_send_offline", "winhttp_send_false")
X64_QUOTA = (("c2", 3), ("env", 2), ("fault", 3), ("full", 2))
FILL_ORDER = ("c2", "full", "fault", "rest", "env")
X86_QUOTA = (("net", 5), ("rest", 5))
NET_DLLS = ("ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll", "dnsapi.dll", "urlmon.dll")
PER_CATEGORY = 10
RUN_STEPS = (1, 2, 4, 8, 16, 32, 64)
SETS = ("malware", "malware_x86")
GROUPS = ("x64", "x86", "all")
REP_COLUMNS = ("set", "category", "rank", "bucket", "sha256", "pilot",
               "r{RR}_bottleneck", "r{RR}_grade", "net_imports", "imports_unreadable")
SCORE_COLUMNS = ("label", "group", "arm", "metric", "value")


def key(row):
    """표 사이에 맞출 set·sha 열쇠를 낸다."""
    return row["set"], row["sha256"]


def check_outputs(paths):
    """기존 출력은 다른 입력보다 먼저 거절한다."""
    for path in paths:
        if os.path.lexists(path):
            raise rc.ApplyInputError(f"output already exists: {path}")


def load_round(folder):
    """회차 표를 읽고 연결 실패 수와 대상 줄 연결을 검사한다."""
    grades = rc.load_grade(os.path.join(folder, "grade.csv"))
    problems = []
    classified = rc.load_classify(os.path.join(folder, "classify.csv"), problems)
    if classified is None or problems:
        raise rc.ApplyInputError("; ".join(problems))
    index = {key(row): row for row in classified}
    for row in classified:
        int(row["connect_fail"] or "0")
    selected = {}
    for row in grades:
        if row["set"] not in SETS:
            continue
        if key(row) not in index:
            raise rc.ApplyInputError(f"classify row missing: {key(row)}")
        selected[key(row)] = dict(index[key(row)], **row)
    return selected


def net_imports(fd, header):
    """구역 표를 거쳐 네트워크 DLL 이름을 정해진 차례로 낸다."""
    _, _, _, _, offset, nsec, optsz, pe, directory, nrva = header
    if nrva <= 1:
        return ""
    rva = struct.unpack_from("<I", pe, directory + 8)[0]
    if not rva:
        return ""
    # MS Learn PE Format 참고 — docs/pe-format.md:45 ~ :50
    data = os.pread(fd, nsec * 40, offset + 24 + optsz)
    if len(data) != nsec * 40:
        raise ValueError("short section table")
    sections = [struct.unpack_from("<IIII", data, i * 40 + 8) for i in range(nsec)]
    names = rp.import_names(fd, rva, sections)
    return ";".join(name for name in NET_DLLS if name in names)


def read_imports(root, row):
    """샘플을 읽기 전용으로 열어 import 또는 읽기 실패를 기록한다."""
    path = os.path.join(root, round_runner.SET_DIRS[row["set"]], "samples", row["sha256"] + ".exe")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            header = rp.pe_header(fd)
            if header is None:
                raise ValueError("bad PE header")
            return net_imports(fd, header), "0"
        finally:
            os.close(fd)
    except (OSError, ValueError, struct.error):
        return "", "1"


def bucket(row):
    """서로 겹치지 않는 x64 칸을 우선순위대로 정한다."""
    if set(row["bottleneck"].split(rc.ARROW)) & set(C2_WORDS) or int(row["connect_fail"] or "0") >= 1:
        return "c2"
    if row["grade"] == "environment":
        return "env"
    if row["grade"] == "fault":
        return "fault"
    if row["bottleneck"] == "done" and row["grade"] == "faithful":
        return "full"
    return "rest"


def fault_order(rows, common):
    """큰 병목 묶음부터 한 줄씩 번갈아 꺼낸다."""
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row["bottleneck"]].append(row)
    ordered = [sorted(groups[name], key=common) for name in sorted(groups, key=lambda n: (-len(groups[n]), n))]
    return [group[i] for i in range(max(map(len, ordered), default=0)) for group in ordered if i < len(group)]


def choose_category(rows, pilot):
    """칸별 몫을 먼저 채우고 남은 칸을 메움 차례로 채운다."""
    pools = collections.defaultdict(list)
    common = lambda row: (key(row) not in pilot, row["sha256"])
    x86 = rows[0]["set"] == "malware_x86"
    for row in rows:
        pools[row["bucket"]].append(row)
    for name, pool in pools.items():
        if x86:
            pools[name] = sorted(pool, key=lambda row: row["sha256"])
        elif name == "fault":
            pools[name] = fault_order(pool, common)
        elif name == "full":
            pools[name] = sorted(pool, key=lambda row: (row["beh_reach"] == "", common(row)))
        else:
            pools[name] = sorted(pool, key=common)
    quota = X86_QUOTA if x86 else X64_QUOTA
    chosen = [row for name, count in quota for row in pools[name][:count]]
    used = {key(row) for row in chosen}
    fill = ("net", "rest") if x86 else FILL_ORDER
    chosen += [row for name in fill for row in pools[name] if key(row) not in used][:PER_CATEGORY - len(chosen)]
    return [dict(row, rank=str(i), pilot=str(int(key(row) in pilot))) for i, row in enumerate(chosen, 1)]


def pick_candidates(args, source):
    """목록을 검사하고 유형 없는 줄과 제외 유형을 세며 후보를 만든다."""
    categories = {name: round_runner.sample_categories(args.samples_root, name) for name in SETS}
    if any(not values for values in categories.values()):
        raise rc.ApplyInputError("sample category list missing or empty")
    groups = collections.defaultdict(list)
    counts = collections.Counter()
    for row in source.values():
        category = categories[row["set"]].get(row["sha256"])
        if not category or category in args.skip_category:
            counts["uncategorized" if not category else "skipped"] += 1
            continue
        row = dict(row, category=category, net_imports="", imports_unreadable="")
        if row["set"] == "malware_x86":
            row["net_imports"], row["imports_unreadable"] = read_imports(args.samples_root, row)
            row["bucket"] = "net" if row["net_imports"] else "rest"
        else:
            row["bucket"] = bucket(row)
        groups[row["set"], category].append(row)
    return groups, counts


def pick_summary(rows, counts, out):
    """고른 칸과 제외 수를 한 줄로 요약한다."""
    parts = []
    for name, names in zip(SETS, (("c2", "env", "fault", "full", "rest"), ("net", "rest"))):
        selected = [row for row in rows if row["set"] == name]
        values = collections.Counter(row["bucket"] for row in selected)
        detail = [f"{kind} {values[kind]}" for kind in names]
        if name == "malware_x86":
            detail.append(f"imports_unreadable {sum(int(row['imports_unreadable']) for row in selected)}")
        parts.append(f"{name} {len(selected)} ({' · '.join(detail)})")
    return (f"explore_rep pick: {' · '.join(parts)} · uncategorized {counts['uncategorized']}"
            f" · skipped {counts['skipped']}{rc.ARROW}{out}")


def cmd_pick(args):
    """입력을 모두 검사한 뒤 대표 CSV 하나를 쓴다."""
    check_outputs([args.out])
    source = load_round(args.round_dir)
    pilot = {key(row) for row in explore_drive.select_rows(args.pilot, [])}
    groups, counts = pick_candidates(args, source)
    rows = [row for group in sorted(groups, key=lambda g: (SETS.index(g[0]), g[1]))
            for row in choose_category(groups[group], pilot)]
    if not rows:
        print("explore_rep: no rows picked, nothing written", file=sys.stderr)
        return 1
    columns = tuple(name.replace("{RR}", args.round) for name in REP_COLUMNS)
    for row in rows:
        row[f"r{args.round}_bottleneck"] = row["bottleneck"]
        row[f"r{args.round}_grade"] = row["grade"]
    text = explore_eval.csv_text(columns, rows)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    rc.write_text_atomic(args.out, text)
    print(pick_summary(rows, counts, args.out))
    return 0


def load_rep(path, source):
    """대표 묶음의 중복과 회차 표 연결을 검사한다."""
    rows = explore_drive.select_rows(path, [])
    keys = [key(row) for row in rows]
    if not rows or len(set(keys)) != len(keys) or any(row["set"] not in SETS for row in rows):
        raise rc.ApplyInputError("invalid or empty rep rows")
    if any(item not in source for item in keys):
        raise rc.ApplyInputError("rep row missing in grade or classify")
    return rows


def arm_rows(path, deep):
    """팔 표의 필수 열과 정수 칸을 먼저 검사한다."""
    with open(path, encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        required = {"order", "policy", "new_items"} if deep else {"set", "sha256", "policy", "new_items"}
        if not required <= set(reader.fieldnames or ()):
            raise rc.ApplyInputError(f"arm columns missing: {path}")
        rows = list(reader)
    for row in rows:
        row["new_items"] = int(row["new_items"] or "0")
        if deep:
            row["order"] = int(row["order"])
    return sorted(rows, key=lambda row: row["order"]) if deep else rows


def load_arms(folder, rep):
    """있는 팔만 읽고 대표 샘플별 실행 차례를 모은다."""
    if not os.path.isdir(folder):
        raise rc.ApplyInputError(f"explore directory missing: {folder}")
    arms, used = {}, []
    keys = {key(row) for row in rep}
    names = [name for name in ("fuzz-c.csv", "fuzz-d.csv") if os.path.lexists(os.path.join(folder, name))]
    names += sorted(name for name in os.listdir(folder) if re.fullmatch(r"deep-[0-9a-f]{12}\.csv", name))
    for name in names:
        deep = name.startswith("deep-")
        matches = [item for item in keys if item[1].startswith(name[5:17])] if deep else []
        if deep and len(matches) > 1:
            raise rc.ApplyInputError(f"ambiguous deep prefix: {name}")
        if deep and not matches:
            continue
        rows = arm_rows(os.path.join(folder, name), deep)
        arm = "q" if deep else name[5]
        runs = arms.setdefault(arm, collections.defaultdict(list))
        used.append(name)
        for row in rows:
            item = matches[0] if deep else key(row)
            if item in keys and row["policy"] not in (explore_drive.BASE_ID, explore_drive.CONTROL_ID):
                runs[item].append(row["new_items"])
    return arms, used


def ratio(value, total):
    """분모가 있는 값만 소수 넷째 자리까지 쓴다."""
    return f"{value / total:.4f}" if total else ""


def base_metrics(rows, group):
    """도달·충실도와 x86 실행 몫을 계산한다."""
    total = len(rows)
    reached = [row for row in rows if row["beh_reach"] != ""]
    fault = sum(row["grade"] == "fault" for row in rows)
    done = sum(row["bottleneck"] == "done" and row["grade"] == "faithful" for row in rows)
    values = [("rows", str(total)), ("reach_n", str(len(reached))), ("reach", ratio(len(reached), total)),
              ("reach_letters", ratio(sum(len(row["beh_reach"]) for row in reached), len(reached))),
              ("fault_n", str(fault)), ("fault", ratio(fault, total)),
              ("done_n", str(done)), ("done", ratio(done, total))]
    if group == "x86":
        ran = sum(row["bottleneck"].split(rc.ARROW)[0] not in ("init", "load") for row in rows)
        values += [("x86_run_n", str(ran)), ("x86_run", ratio(ran, total))]
    return values


def run_metrics(runs):
    """실행별 새 항목에서 누적 평균과 최초 발견 중앙값을 센다."""
    sequences = list(runs)
    first = [next(i for i, value in enumerate(seq, 1) if value >= 1)
             for seq in sequences if any(value >= 1 for value in seq)]
    values = [("targets", str(len(sequences))), ("new_samples", str(sum(sum(seq) >= 1 for seq in sequences))),
              ("new_items", str(sum(map(sum, sequences))))]
    values += [(f"cum_{n}", ratio(sum(sum(seq[:n]) for seq in sequences), len(sequences))) for n in RUN_STEPS]
    values += [("first_new_median", f"{statistics.median(first):.4f}" if first else ""),
               ("first_new_none", str(len(sequences) - len(first)))]
    return values


def score_rows(label, rep, source, arms):
    """묶음·팔·잣대 순서로 긴 점수 표를 만든다."""
    output = []
    for group in GROUPS:
        keys = [key(row) for row in rep if group == "all" or row["set"] == SETS[GROUPS.index(group)]]
        metrics = [("", base_metrics([source[item] for item in keys], group))]
        metrics += [(arm, run_metrics(arms[arm][item] for item in keys if arms[arm].get(item)))
                    for arm in ("c", "d", "q") if arm in arms]
        for arm, values in metrics:
            output += [dict(label=label, group=group, arm=arm, metric=name, value=value) for name, value in values]
    return output


def markdown_table(rows, arm):
    """CSV와 같은 값으로 묶음 세 열짜리 표를 만든다."""
    selected = [row for row in rows if row["arm"] == arm]
    names = list(dict.fromkeys(row["metric"] for row in selected))
    values = {(row["metric"], row["group"]): row["value"] for row in selected}
    lines = ["| metric | x64 | x86 | all |", "|---|---:|---:|---:|"]
    for name in names:
        cells = [values.get((name, group)) or "-" for group in GROUPS]
        lines.append(f"| {name} | {' | '.join(cells)} |")
    return "\n".join(lines)


def cmd_score(args):
    """모든 계산을 마친 뒤 CSV와 Markdown 점수 표를 쓴다."""
    paths = [args.out + suffix for suffix in (".csv", ".md")]
    check_outputs(paths)
    source = load_round(args.round_dir)
    rep = load_rep(args.rep, source)
    arms, used = load_arms(args.explore_dir, rep)
    rows = score_rows(args.label, rep, source, arms)
    ordered = [arm for arm in ("c", "d", "q") if arm in arms]
    md = [f"# 대표 묶음 점수 {args.label}", "", f"- rep: {args.rep}", f"- round-dir: {args.round_dir}",
          f"- explore-dir: {args.explore_dir}", f"- label: {args.label}", f"- out: {args.out}",
          f"- 팔 파일: {', '.join(used) or '-'}", "", markdown_table(rows, "")]
    for arm in ordered:
        md += ["", f"## 팔 {arm}", "", markdown_table(rows, arm)]
    texts = [explore_eval.csv_text(SCORE_COLUMNS, rows), "\n".join(md) + "\n"]
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    for path, text in zip(paths, texts):
        rc.write_text_atomic(path, text)
    counts = collections.Counter(row["set"] for row in rep)
    print(f"explore_rep score: {args.label} · x64 {counts[SETS[0]]} · x86 {counts[SETS[1]]}"
          f" · arms {','.join(ordered)}{rc.ARROW}{paths[0]} · {paths[1]}")
    return 0


def parser():
    """고르기와 점수 하위 명령의 인자를 정의한다."""
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    pick = commands.add_parser("pick")
    pick.add_argument("--round", type=round_runner.round_arg, required=True)
    pick.add_argument("--round-dir", required=True)
    pick.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    pick.add_argument("--pilot", default="lab/explore/pilot.csv")
    pick.add_argument("--skip-category", action="append", default=[])
    pick.add_argument("--out", required=True)
    score = commands.add_parser("score")
    for option in ("rep", "round-dir", "explore-dir", "label", "out"):
        score.add_argument("--" + option, required=True)
    return result


def main(argv=None):
    """입력 오류를 종료 2로 바꾸고 하위 명령을 실행한다."""
    args = parser().parse_args(argv)
    try:
        return cmd_pick(args) if args.command == "pick" else cmd_score(args)
    except (ValueError, rc.ApplyInputError, OSError, struct.error, csv.Error) as error:
        print(f"explore_rep: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
