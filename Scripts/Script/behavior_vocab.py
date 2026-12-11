#!/usr/bin/env python3
"""행위 API · syscall 낱말표 — D271 · 계획 _workspace/00_planner/428_behavior-vocab.md.

쓰는 법: python3 -I -B Script/behavior_vocab.py --capa-rules CAPA [--petri DIR] [--out TSV]
결과: UTF-8 LF TSV · 표준 출력 한 줄. 종료 0 / 2 (입력 오류 — OUT 안 씀).
재료: PEtri 6e3e08f · MIT · Copyright (c) 2026 Anonymous Authors.
capa-rules v10.0.0 · Apache-2.0 · commit 805f9eaccfb6a4e1ddffc809d71d1e2b5ccc15e5.
tag tarball sha256: 3d14dbdaf5b71731e42395ed5fa4d287418e6a2e5d6b0a348c7fd9fbe1699611.
입력 YAML은 yaml.safe_load로만 읽고 derivations.py는 실행하지 않는다.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import glob
import os
import re

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PETRI = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "..", "Petri"))
DEFAULT_OUT = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "event_schema", "behavior_vocab.tsv"))
OUT_HEAD = ("name", "layer", "sources", "refs", "mbc", "attack")
# [추측] 도구 규칙 — D271 · 428a
MBC_RE = re.compile(r"\[([A-Z]\d{4}(?:\.\d{3})?)\]")
ATTACK_RE = re.compile(r"\[(T\d{4}(?:\.\d{3})?)\]")
REF_RE = re.compile(r"capa v10\.0\.0 (.+\.yml)")
SKIP_DIRS = {"nursery", "lib", "compiler", "linking", "runtime", "internal", "executable"}
DYNAMIC_SCOPES = {"call", "span of calls", "thread", "process"}
CASE_RE = re.compile(
    r'case ((?:"\w+"(?: \| )?)+)(?: if [^:]+)?:\n\s+return ([^\n]+(?:\n\s+\+[^\n]+)*)')


class VocabError(Exception):
    """출력하기 전에 입력 오류로 멈춘다."""


def leaves(value, key):
    """중첩 dict · list에서 문자열 잎을 만난 차례로 내준다."""
    if isinstance(value, dict):
        for name, child in value.items():
            if name == key and isinstance(child, str):
                yield child
            yield from leaves(child, key)
    elif isinstance(value, list):
        for child in value:
            yield from leaves(child, key)


def codes(value, pattern):
    """문자열 또는 목록에 적힌 분류 코드 집합."""
    if isinstance(value, str):
        return set(pattern.findall(value))
    if isinstance(value, list):
        return {code for child in value for code in codes(child, pattern)}
    return set()


def read_text(path):
    """입력 파일을 UTF-8로 읽는다."""
    try:
        with open(path, encoding="utf-8") as file:
            return file.read()
    except (OSError, UnicodeError) as error:
        raise VocabError(f"cannot read {path}: {error}") from None


def read_yaml(path):
    """받은 YAML은 안전한 로더만 쓴다."""
    try:
        value = yaml.safe_load(read_text(path))
    except yaml.YAMLError as error:
        raise VocabError(f"cannot read YAML {path}: {error}") from None
    if not isinstance(value, dict):
        raise VocabError(f"YAML mapping required: {path}")
    return value


def rule_paths(root):
    """숨김 폴더를 제외하고 상대 경로 순서로 읽는다."""
    return sorted(glob.glob("**/*.yml", root_dir=root, recursive=True))


def add(rows, name, layer, source, refs=(), mbc=(), attack=()):
    """대소문자를 무시해 합치되 처음 이름은 보존한다."""
    key = (layer, name.lower())
    row = rows.setdefault(key, [name, layer, set(), set(), set(), set()])
    for target, values in zip(row[2:], ({source}, refs, mbc, attack)):
        target.update(values)


def petri_rules(rows, petri, capa):
    """PEtri 규칙 이름과 ref의 ATT&CK를 모은다."""
    root = os.path.join(petri, "rules", "behavior")
    paths = rule_paths(root)
    excluded, names = set(), set()
    for rel in paths:
        rule = read_yaml(os.path.join(root, rel))
        attack = set()
        ref = REF_RE.fullmatch(rule.get("ref", ""))
        if ref:
            excluded.add(ref[1])
            meta = read_yaml(os.path.join(capa, ref[1]))["rule"]["meta"]
            attack = codes(meta.get("att&ck"), ATTACK_RE)
        for name in leaves(rule.get("match"), "api"):
            names.add(name.lower())
            add(rows, name, "api", "petri-rule", {rule["id"]}, codes(rule.get("mbc"), MBC_RE), attack)
    return len(paths), excluded, names


def derivation_names(text):
    """Python 3.13 파일을 실행하지 않고 지정한 두 블록만 읽는다."""
    api = re.search(r"_API_RULES = \{(.*?)\n}\n", text, re.S)
    syscall = re.search(r"def _syscall_derivations\b(.*?)(?:\n\n\n|\Z)", text, re.S)
    if api is None or syscall is None:
        raise VocabError("missing _API_RULES = { or def _syscall_derivations block")
    # [추측] 도구 규칙 — D271 · 428a: 값의 인자 이름은 API가 아니다.
    keys = re.compile(r'^\s+"([a-z0-9_]+)"\s*:|dict\.fromkeys\(\(([^)]*)\)', re.M)
    api_names = []
    for match in keys.finditer(api[1]):
        api_names.extend([match[1]] if match[1] else re.findall(r'"([^"]+)"', match[2]))
    syscall_names = []
    for case, result in CASE_RE.findall(syscall[1]):
        helpers = set(re.findall(r"(_\w+)\(", result))
        if helpers - {"_handle_acquire", "_handle_close"}:
            syscall_names.extend(re.findall(r'"(\w+)"', case))
    return api_names, syscall_names


def clean_api(name):
    """모듈과 설명을 떼고 .NET · 서수 이름을 버린다."""
    # [추측] 도구 규칙 — D271 · 428a
    name = name.split(" = ", 1)[0].strip()
    if "::" in name or name.count(".") >= 2:
        return None
    name = name.rsplit(".", 1)[-1]
    return name if name and not name.startswith("#") else None


def capa_rules(rows, capa, excluded):
    """동적 Windows 행위 규칙 중 PEtri에 없는 이름을 모은다."""
    used = 0
    # [추측] 도구 규칙 — D271 · 428a
    for rel in rule_paths(capa):
        if rel.split("/")[0] in SKIP_DIRS or rel in excluded:
            continue
        rule = read_yaml(os.path.join(capa, rel)).get("rule", {})
        meta = rule.get("meta", {})
        if meta.get("scopes", {}).get("dynamic") not in DYNAMIC_SCOPES:
            continue
        mbc, attack = codes(meta.get("mbc"), MBC_RE), codes(meta.get("att&ck"), ATTACK_RE)
        if not mbc and not attack:
            continue
        features = rule.get("features")
        if any(value != "windows" for value in leaves(features, "os")):
            continue
        names = [name for value in leaves(features, "api") if (name := clean_api(value))]
        if not names:
            continue
        used += 1
        for name in names:
            old = rows.get(("api", name.lower()))
            if old and old[2] & {"petri-rule", "petri-derive"}:
                continue
            add(rows, name, "api", "capa", {rel}, mbc, attack)
    return used


def build(petri, capa):
    """입력을 모두 확인한 뒤 표와 요약 수를 돌려준다."""
    if not os.path.isdir(os.path.join(petri, "rules", "behavior")):
        raise VocabError(f"missing rules/behavior: {petri}")
    if not os.path.isdir(capa):
        raise VocabError(f"missing capa-rules directory: {capa}")
    text = read_text(os.path.join(petri, "engine", "derivations.py"))
    rows = {}
    petri_count, excluded, names = petri_rules(rows, petri, capa)
    api, syscall = derivation_names(text)
    for layer, derived, ref in (("api", api, "_API_RULES"), ("syscall", syscall, "_syscall_derivations")):
        for name in derived:
            add(rows, name, layer, "petri-derive", {ref})
    capa_count = capa_rules(rows, capa, excluded)
    for label, count in (("petri-rule api", len(names)), ("_API_RULES", len(api)),
                         ("syscall", len(syscall)), ("capa rules", capa_count)):
        if not count:
            raise VocabError(f"empty portion: {label}")
    return rows, petri_count, capa_count


def table_text(rows):
    """완성한 줄을 정렬해 LF TSV로 만든다."""
    lines = ["\t".join(OUT_HEAD)]
    for key in sorted(rows):
        row = rows[key]
        lines.append("\t".join(row[:2] + [";".join(sorted(values)) for values in row[2:]]))
    return "\n".join(lines) + "\n"


def write_table(path, text):
    """표를 다 만든 뒤 한 번에 쓴다."""
    try:
        with open(path, "w", encoding="utf-8", newline="") as file:
            file.write(text)
    except OSError as error:
        raise VocabError(f"cannot write {path}: {error}") from None


def summary(rows, petri_count, capa_count, out):
    """서로 겹치지 않는 출처 몫을 센다."""
    api = [row for row in rows.values() if row[1] == "api"]
    counts = [sum(row[2] == sources for row in api) for sources in
              ({"petri-rule"}, {"petri-derive"}, {"petri-rule", "petri-derive"}, {"capa"})]
    return (f"petri rules {petri_count} · capa rules {capa_count} · api {len(api)} "
            f"(petri-rule {counts[0]} · petri-derive {counts[1]} · both {counts[2]} · capa {counts[3]}) "
            f"· syscall {len(rows) - len(api)} → {out}")


def main(argv=None):
    """명령줄 입력 → TSV. 입력 오류는 stderr 한 줄과 종료 2."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capa-rules", required=True)
    parser.add_argument("--petri", default=DEFAULT_PETRI)
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    try:
        rows, petri_count, capa_count = build(args.petri, args.capa_rules)
        write_table(args.out, table_text(rows))
    except VocabError as error:
        print("behavior_vocab: " + " ".join(str(error).splitlines()), file=sys.stderr)
        return 2
    print(summary(rows, petri_count, capa_count, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
