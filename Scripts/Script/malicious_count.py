#!/usr/bin/env python3
"""정상 프로그램에서 드문 확장 API·syscall을 더해 승패를 다시 센다 (522)."""

import sys

sys.dont_write_bytecode = True

import os

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse
from collections import Counter, defaultdict
import concurrent.futures
import csv
import hashlib
import multiprocessing
import re

import pfuzzer_compare as compare

ITEM_FIELDS = "sha256,kind,name,offset,their,ours,col,via".split(",")
NAME_FIELDS = ("kind,key,spellings,items,samples,normal_samples,normal_total,normal_rate,malicious").split(",")
# [추측] 도구 규칙 D493 (522): D412의 그들 수는 D317과 같다.
RULES = (("", "ours_total", "theirs_total", "standing"),
         ("_copy", "ours_total_copy", "theirs_total", "standing_copy"),
         ("_fold", "ours_total_fold", "theirs_total_fold", "standing_fold"))
LABELS = ("D317", "D412", "D431")
OUT_FIELDS = "sha256,category,group,mal_api_base,mal_api_explore,mal_sys,mal_sys_direct,extra".split(",")
OUT_FIELDS += [field + suffix for suffix, _, _, _ in RULES
               for field in ("ours_same", "ours_total", "theirs_total", "standing")]
STATES = (("win", "이김"), ("tie", "비김"), ("both0", "둘 다 0"), ("lose", "짐"))
RANK = dict(lose=0, tie=1, both0=1, win=2)
NORMAL_CONTEXT = None
# [추측] 도구 규칙 D494 (523): merge_normal의 차례와 전수 이름 수를 보존한다.
COUNT_KEYS = ("folders", "read", "missing", "bad_logs", "broken", "normal_total")
TABLE_FIELDS = ("kind", "key", "value")
VOCAB_FIELDS = ("ext", "sys", "layer", "env")


def name_key(kind, name):
    """API의 A/W 변형만 대칭으로 접고 syscall 이름은 보존한다."""
    # [추측] 도구 규칙 D493 (522): r27 API 이름 284 중 151이 A/W 꼴이다.
    # 후보 29,450항목 중 14,383항목: compare.ext_match는 낱말만 접어 부족하다.
    if kind != "API":
        return name
    if len(name) > 1 and name[-1] in "AW" and (name[-2].islower() or name[-2].isdigit()):
        name = name[:-1]
    return name.casefold()


def is_malicious(samples, total, rare):
    """정상 비율이 경계보다 엄격히 작은 이름만 남긴다."""
    # [추측] 도구 규칙 D493 (522): 기본 경계 0.05, 같은 비율은 남기지 않는다.
    return samples / total < rare


def candidate(row):
    """(나)의 기본·탐색 API와 (다)의 syscall만 고른다."""
    return ((row["col"] == "나" and row["kind"] == "API" and row["ours"] in {"base", "explore"})
            or (row["col"] == "다" and row["kind"] == "SYS"
                and (row["via"] == "direct" or row["via"].startswith("api:"))))


def read_csv(path, fields, exact=True):
    """CSV 머리를 검사한 뒤 줄을 원래 차례로 읽는다."""
    with open(path, encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        if (reader.fieldnames != list(fields) if exact else not set(fields) <= set(reader.fieldnames or [])):
            raise ValueError("invalid header: " + os.path.basename(path))
        rows = list(reader)
    if any(None in row or any(value is None for value in row.values()) for row in rows):
        raise ValueError("invalid CSV row: " + os.path.basename(path))
    return rows


def unique_samples(rows):
    """중복 SHA를 거절하고 SHA별 줄을 만든다."""
    result = {row["sha256"]: row for row in rows}
    if len(result) != len(rows):
        raise ValueError("duplicate sha256")
    return result


def read_inputs(root):
    """무거운 로그 읽기 전에 세 CSV의 관계와 같은 낱말 수를 검증한다."""
    items = read_csv(os.path.join(root, "items.csv"), ITEM_FIELDS)
    standings = unique_samples(read_csv(os.path.join(root, "standing.csv"), compare.STANDING_FIELDS))
    rows = read_csv(os.path.join(root, "compare.csv"), ("sha256", "category", "group"), False)
    samples = unique_samples(rows)
    if samples.keys() != standings.keys() or any(r["sha256"] not in samples for r in items):
        raise ValueError("sha256 sets do not match")
    same = Counter(r["sha256"] for r in items if r["col"] == "가" and r["ours"] in {"base", "explore"})
    for sha, standing in standings.items():
        for field in ("ours_total", "theirs_total", "ours_total_copy", "copy_runs",
                      "ours_total_fold", "theirs_total_fold"):
            standing[field] = int(standing[field])
        if same[sha] != standing["ours_total"]:
            raise ValueError("(가) count differs from ours_total: " + sha)
    return items, rows, standings


def load_vocab(notes_root, path):
    """기존 견줌 도구와 같은 순서로 notes·기록·낱말을 모은다."""
    notes, names, keys = compare.read_notes(notes_root)
    records = compare.read_records(notes_root, notes)
    ioc = set().union(*(r["ioc"] for r in records.values()))
    env = set().union(*(r["names"] for r in records.values()))
    vocab = compare.read_vocab(path, names, keys, ioc, env)
    vocab["env_total"] = len(env)
    return vocab


def vocab_fingerprint(vocab):
    """정상 이름 수와 깨진 줄 수를 바꾸는 낱말만 지문으로 묶는다."""
    # [추측] 도구 규칙 D494 (523): pfuzzer_compare.py 기준.
    # ext: sample_call의 API 항목(:511), syscall_item의 API 아래 거름(:590).
    # sys: 줄 filter(:104-111), syscall_item(:584). layer: os_rule의 sys/sys_os 구분(:571).
    # env: env_open(:519)이 줄 거름(:647)을 넓혀 broken 수를 바꾼다.
    # names는 ext에 접혀 있고(:108), items도 ext에 합쳐진다(:663).
    # keys/restore는 PERS만(여기 scan_normal에서 제외), filter는 sys로 정해진다.
    # pids(:493)는 낱말과 무관: api_call은 LINE_FILTER(:27)로 늘 읽힌다.
    text = "".join(f"{field}\t{name}\n" for field in VOCAB_FIELDS for name in sorted(vocab[field]))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_table(path):
    """표의 중복·칸·수 범위를 검사하고 집계와 지문을 읽는다."""
    # [추측] 도구 규칙 D494 (523): 구조 검사는 낱말을 읽기 전에 끝낸다.
    values = {}
    for row in read_csv(path, TABLE_FIELDS):
        kind, key, value = (row[field] for field in TABLE_FIELDS)
        if kind not in {"COUNT", "META", "API", "SYS"} or (kind, key) in values:
            raise ValueError("invalid or duplicate normal table kind/key")
        if kind == "COUNT" and key not in COUNT_KEYS:
            raise ValueError("unknown normal table count")
        if kind == "META":
            if key != "vocab_sha256" or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise ValueError("invalid normal table fingerprint")
        else:
            if not re.fullmatch(r"0|[1-9][0-9]*", value):
                raise ValueError("invalid normal table integer")
            value = int(value)
        values[kind, key] = value
    if any(("COUNT", key) not in values for key in COUNT_KEYS) or ("META", "vocab_sha256") not in values:
        raise ValueError("missing normal table count or fingerprint")
    counts = {key: values["COUNT", key] for key in COUNT_KEYS}
    names = Counter({pair: value for pair, value in values.items() if pair[0] in {"API", "SYS"}})
    if (not counts["normal_total"] or counts["read"] + counts["missing"] != counts["folders"]
            or any(not 1 <= value <= counts["normal_total"] for value in names.values())):
        raise ValueError("invalid normal table counts")
    return counts, names, values["META", "vocab_sha256"]


def set_normal_context(root, vocab):
    """fork 자식이 쓸 공통 읽기 자료만 지정한다."""
    global NORMAL_CONTEXT
    NORMAL_CONTEXT = root, vocab


def scan_normal(root, folder, vocab):
    """로그 하나에서 작은 이름 집합과 읽기 상태만 돌려준다."""
    counts = compare.empty_counts()
    log = compare.read_log(os.path.join(root, folder), vocab, counts, "base")
    if log is None:
        return True, False, set(), set(), counts["bad_logs"], counts["broken"]
    # scan_log는 2칸 PERS도 ext에 합치므로 kind를 먼저 고른다.
    apis = {name_key("API", item[1]) for item in log["ext"] if item[0] == "API"}
    systems = {name_key("SYS", name) for _, name, _ in log["sys"]}
    return False, bool(log["pids"]), apis, systems, counts["bad_logs"], counts["broken"]


def normal_folder(folder):
    """풀에서는 폴더 이름만 받고 공통 낱말로 읽는다."""
    root, vocab = NORMAL_CONTEXT
    return scan_normal(root, folder, vocab)


def merge_normal(results):
    """폴더 차례로 합치되 자기 코드 실행이 있는 로그만 분모에 넣는다."""
    counts = dict(folders=0, read=0, missing=0, bad_logs=0, broken=0, normal_total=0)
    names = Counter()
    for missing, own, apis, systems, bad, broken in results:
        counts["folders"] += 1
        counts["missing" if missing else "read"] += 1
        counts["bad_logs"] += bad
        counts["broken"] += broken
        # [추측] 도구 규칙 D493 (522): pids가 빈 로그는 이름 셈에서도 뺀다.
        if not missing and own:
            counts["normal_total"] += 1
            names.update(("API", key) for key in apis)
            names.update(("SYS", key) for key in systems)
    return counts, names


def collect_normal(args, vocab):
    """정상 로그를 읽고 jobs와 무관하게 같은 순서로 합친다."""
    folders = [f for f in sorted(compare.directories(args.normal), key=str.lower)
               if compare.SHA.fullmatch(f.lower())]
    if args.jobs == 1:
        return merge_normal(scan_normal(args.normal, f, vocab) for f in folders)
    with concurrent.futures.ProcessPoolExecutor(
            max_workers=args.jobs, mp_context=multiprocessing.get_context("fork"),
            initializer=set_normal_context, initargs=(args.normal, vocab)) as pool:
        return merge_normal(pool.map(normal_folder, folders, chunksize=1))


def name_rows(items, normal, total, rare):
    """후보 이름별 표기·항목·샘플과 정상 비율을 만든다."""
    grouped = defaultdict(list)
    for row in items:
        if candidate(row):
            grouped[row["kind"], name_key(row["kind"], row["name"])].append(row)
    result = []
    for (kind, key), rows in sorted(grouped.items()):
        samples = normal[kind, key]
        result.append(dict(kind=kind, key=key, spellings=";".join(sorted({r["name"] for r in rows})),
                           items=len(rows), samples=len({r["sha256"] for r in rows}),
                           normal_samples=samples, normal_total=total, normal_rate=f"{samples / total:.4f}",
                           malicious="yes" if is_malicious(samples, total, rare) else "no"))
    return result


def malicious_items(items, names):
    """악성 판정된 후보만 원래 항목 차례로 남긴다."""
    kept = {(r["kind"], r["key"]): r["normal_rate"] for r in names if r["malicious"] == "yes"}
    result = []
    for row in items:
        pair = row["kind"], name_key(row["kind"], row["name"])
        if candidate(row) and pair in kept:
            result.append(dict(row, key=pair[1], normal_rate=kept[pair]))
    return result


def sample_extras(items):
    """남은 항목을 샘플별 기본·탐색 API와 syscall로 센다."""
    result = defaultdict(Counter)
    for row in items:
        counts = result[row["sha256"]]
        if row["kind"] == "API":
            counts["mal_api_" + row["ours"]] += 1
        else:
            counts["mal_sys"] += 1
            counts["mal_sys_direct"] += row["via"] == "direct"
        counts["extra"] += 1
    return result


def standing_rows(samples, standings, items):
    """같은 낱말 수에 추가 항목을 더하고 세 규칙의 승패를 다시 센다."""
    extras, result = sample_extras(items), []
    for sample in samples:
        sha = sample["sha256"]
        row = {field: sample[field] for field in OUT_FIELDS[:3]}
        row.update((field, extras[sha][field]) for field in OUT_FIELDS[3:8])
        for suffix, ours, theirs, _ in RULES:
            same, other = standings[sha][ours], standings[sha][theirs]
            total = same + row["extra"]
            row.update({"ours_same" + suffix: same, "ours_total" + suffix: total,
                        "theirs_total" + suffix: other,
                        "standing" + suffix: compare.standing_result(total, other)})
        result.append(row)
    return result


def filter_line(items, kept, kind, label):
    """후보와 남은 열쇠·항목 및 기본·탐색 또는 직접 수를 견준다."""
    before = [r for r in items if candidate(r) and r["kind"] == kind]
    after = [r for r in kept if r["kind"] == kind]
    values = []
    for rows in (before, after):
        keys = len({name_key(kind, r["name"]) for r in rows})
        if kind == "API":
            base = sum(r["ours"] == "base" for r in rows)
            explore = sum(r["ours"] == "explore" for r in rows)
            values.append(f"열쇠 {keys} · 이름 {len({r['name'] for r in rows})} · 항목 {len(rows)} ({base} / {explore})")
        else:
            direct = sum(r["via"] == "direct" for r in rows)
            values.append(f"열쇠 {keys} · 항목 {len(rows)} (직접 {direct})")
    return f"- 거름 {label}: {values[0]} → {values[1]}"


def rule_line(label, rule, rows, original):
    """입력 승패를 그대로 전으로 삼아 변화와 합계를 요약한다."""
    suffix, ours, theirs, state = rule
    before = [original[r["sha256"]][state] for r in rows]
    after = [r["standing" + suffix] for r in rows]
    parts = [f"{text} {before.count(key)} → {after.count(key)}" for key, text in STATES]
    same = sum(original[r["sha256"]][ours] for r in rows)
    total = sum(r["ours_total" + suffix] for r in rows)
    other = sum(original[r["sha256"]][theirs] for r in rows)
    changed = sum(a != b for a, b in zip(before, after))
    worse = sum(RANK[b] < RANK[a] for a, b in zip(before, after))
    return (f"- {label}: " + " · ".join(parts) + f" · 우리 합 {same} → {total} ↔ 그들 {other}"
            f" · 바뀐 샘플 {changed} · 나빠진 샘플 {worse}")


def category_values(category, rows, suffix):
    """범주 표 한 줄을 선택된 샘플의 합계로 만든다."""
    totals = {field: sum(r[field] for r in rows) for field in
              ("mal_api_base", "mal_api_explore", "mal_sys", "mal_sys_direct",
               "ours_same" + suffix, "ours_total" + suffix, "theirs_total" + suffix)}
    base, explore = totals["mal_api_base"], totals["mal_api_explore"]
    values = [category, len(rows), totals["theirs_total" + suffix], totals["ours_same" + suffix],
              f"{base + explore} ({base} + {explore})", f"{totals['mal_sys']} ({totals['mal_sys_direct']})",
              totals["ours_total" + suffix]]
    values += [sum(r["standing" + suffix] == state for r in rows) for state, _ in STATES]
    return "| " + " | ".join(map(str, values)) + " |"


def category_table(label, suffix, rows, columns):
    """legend 차례와 빈 범주를 보존하고 마지막에 합계를 붙인다."""
    headers = ("범주", "샘플", "PFUZZER 전체", "우리 같은 낱말", "더 본 악성 API (기본 + 탐색)",
               "더 본 악성 syscall (그중 직접)", "우리 합계", "이김", "비김", "둘 다 0", "짐")
    lines = ["", "## " + label, "", "| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for category, _ in columns + [(compare.NO_CATEGORY, compare.NO_CATEGORY), ("합계", "")]:
        selected = rows if category == "합계" else [r for r in rows if r["category"] == category]
        lines.append(category_values(category, selected, suffix))
    return lines


def summary_lines(args, vocab, counts, items, kept, rows, original, columns):
    """경로·잣대·거름·세 규칙과 범주 표를 결정적으로 기록한다."""
    lines = ["# 우리가 더 본 악성 API · syscall (D493)"]
    lines += [f"- {field}: {args.normal or args.normal_table if field == 'normal' else getattr(args, field)}"
              for field in ("compare", "normal", "notes", "vocab")]
    lines += [f"- 잣대: 정상 비율 < {args.rare:g} · 분모 = 자기 코드 부름 있는 정상 로그"
              " · API A/W 접기 · (다) = 정상 sys만",
              f"- 정상: 폴더 {counts['folders']} · 읽힘 {counts['read']} · 없음 {counts['missing']}"
              f" · 깨진 로그 {counts['bad_logs']} · 깨진 줄 {counts['broken']} · 분모 {counts['normal_total']}",
              f"- 낱말: 그들 {len(vocab['names'])} · 더한 것 {vocab['added']} · IoC {vocab['ioc'][0]}"]
    lines += [filter_line(items, kept, "API", "(나)"), filter_line(items, kept, "SYS", "(다)")]
    lines += [rule_line(label, rule, rows, original) for label, rule in zip(LABELS, RULES)]
    lines += ["- PFUZZER 칸은 그대로 — 그들 기록은 API 이름 낱말뿐이라 (나) · (다) 를 셀 수 없음 (D493)"]
    for label, (suffix, _, _, _) in zip(LABELS, RULES):
        lines += category_table(label, suffix, rows, columns)
    return lines


def write_csv(path, fields, rows):
    """UTF-8과 LF 줄 끝으로 CSV를 쓴다."""
    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def write_table(path, counts, names, vocab):
    """정상 전수 집계와 낱말 지문을 고정된 차례로 쓴다."""
    # [추측] 도구 규칙 D494 (523): 판정은 저장하지 않아 rare를 다시 적용할 수 있다.
    rows = [dict(kind="COUNT", key=key, value=counts[key]) for key in COUNT_KEYS]
    rows.append(dict(kind="META", key="vocab_sha256", value=vocab_fingerprint(vocab)))
    rows += [dict(kind=kind, key=key, value=value) for (kind, key), value in sorted(names.items())]
    write_csv(path, TABLE_FIELDS, rows)


def write_outputs(args, vocab, counts, normal, items, names, samples, original, columns):
    """모든 검사가 끝난 뒤 새 출력 폴더와 다섯 파일을 만든다."""
    kept = malicious_items(items, names)
    rows = standing_rows(samples, original, kept)
    lines = summary_lines(args, vocab, counts, items, kept, rows, original, columns)
    os.makedirs(args.out)
    write_table(os.path.join(args.out, "normal_table.csv"), counts, normal, vocab)
    write_csv(os.path.join(args.out, "normal_names.csv"), NAME_FIELDS, names)
    write_csv(os.path.join(args.out, "malicious_items.csv"), ITEM_FIELDS + ["key", "normal_rate"], kept)
    write_csv(os.path.join(args.out, "standing.csv"), OUT_FIELDS, rows)
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8", newline="") as file:
        file.write("\n".join(lines) + "\n")
    rare = Counter(r["kind"] for r in names if r["malicious"] == "yes")
    wins = sum(r["standing"] == "win" for r in rows)
    losses = sum(r["standing"] == "lose" for r in rows)
    print(f"normal {counts['normal_total']} · malicious keys API {rare['API']} SYS {rare['SYS']}"
          f" · kept items {len(kept)} · D317 win {wins} lose {losses} → {args.out}")


def parse_args(argv):
    """입력 경로를 절대 경로로 바꾸고 기본값을 정한다."""
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("compare", "out"):
        parser.add_argument("--" + field, required=True)
    # [추측] 도구 규칙 D494 (523): 정상 로그와 표 중 하나만 받는다.
    normal = parser.add_mutually_exclusive_group(required=True)
    normal.add_argument("--normal")
    normal.add_argument("--normal-table", dest="normal_table")
    parser.add_argument("--jobs", type=int, default=1)
    # [추측] 도구 규칙 D493 (522)
    parser.add_argument("--rare", type=float, default=0.05)
    parser.add_argument("--notes", default=os.path.join(os.path.dirname(__file__), "../../pfuzzer/samples"))
    parser.add_argument("--vocab", default=os.path.join(os.path.dirname(__file__), "../event_schema/behavior_vocab.tsv"))
    args = parser.parse_args(argv)
    for field in ("compare", "normal", "normal_table", "out", "notes", "vocab"):
        if getattr(args, field) is not None:
            setattr(args, field, os.path.abspath(getattr(args, field)))
    return args


def validate_paths(args):
    """출력 덮어쓰기와 입력 누락·잘못된 잣대를 먼저 거절한다."""
    if (os.path.lexists(args.out) or args.jobs < 1 or not 0 < args.rare <= 1
            or not os.path.isdir(args.notes)
            or (args.normal is not None and not os.path.isdir(args.normal))
            or (args.normal_table is not None and not os.path.isfile(args.normal_table))
            or any(not os.path.isfile(os.path.join(args.compare, name)) for name in
                   ("items.csv", "standing.csv", "compare.csv"))):
        raise ValueError("missing input, existing --out, or invalid --jobs/--rare")


def main(argv=None):
    """입력을 검증하고 정상 로그나 표로 거름 결과를 쓴다."""
    args = parse_args(argv)
    try:
        validate_paths(args)
        items, samples, original = read_inputs(args.compare)
        table = read_table(args.normal_table) if args.normal_table else None
        vocab = load_vocab(args.notes, args.vocab)
        columns, _ = compare.read_legend(args.notes)
        if table is not None:
            counts, normal, fingerprint = table
            if fingerprint != vocab_fingerprint(vocab):
                raise ValueError("normal table vocabulary fingerprint differs")
        else:
            counts, normal = collect_normal(args, vocab)
        if not counts["normal_total"]:
            raise ValueError("normal denominator is zero")
        names = name_rows(items, normal, counts["normal_total"], args.rare)
        write_outputs(args, vocab, counts, normal, items, names, samples, original, columns)
    except (OSError, ValueError, UnicodeError, KeyError, csv.Error) as error:
        compare.round_runner.warn("malicious_count: " + str(error).replace("\n", " ").replace("\r", " "))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
