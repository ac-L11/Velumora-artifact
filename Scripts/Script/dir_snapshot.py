#!/usr/bin/env python3
"""진짜 NTFS 색인 대신 호스트에서 엮음: 폴더 이름만 담는 우리 스냅숏.

[정적] run47: NtCreateFile → IopCreateFile → … → IopParseDevice → 파일 시스템.
little endian, 위치는 파일 처음부터. 머리 80 B = <8sIII32s12sQQ:
DIRSNAP1, version=1, records(뿌리 포함), folders(records-1), full_build ASCII
32 B(NUL 채움), archive_sha256 앞 12 ASCII, 뿌리 기록 위치, 파일 크기.
기록 = u32 하위 수 + 하위마다 [u32 이름 바이트 수 + UTF-16LE(NUL 없음)
+ u64 하위 기록 위치]. denied·skip은 하위 0. 뿌리는 이름 없는 C:\\ 기록.
하위 차례는 ASCII 소문자만 대문자로 접은 (팀원 files.cpp fold 와 같은 방향) 이름의 UTF-16BE 바이트 차례(UTF-16 코드 단위 차례).
기록 차례는 뿌리 먼저 너비 우선, 정렬된 하위 차례. 끝 8 B = DIREND01.
뺀 목록은 UTF-8(BOM 없음), LF CSV, Rule,Path,Folders 머리와 맨 위 폴더별
바꾼 전체 경로·하위 포함 수. 줄은 ASCII 소문자만 대문자로 접은 (팀원 files.cpp fold 와 같은 방향) Path의 UTF-16 코드 단위 차례.
두 결과의 누출 검사 뒤 각 파일을 같은 폴더의 임시 파일에서 원자 교체한다.
474b: layout 2 sha 줄 · kd_bundle · identity_map.csv (code / drop / ignore, 표 밖 Kind identity_kind_unmapped) · identity_drop (제외 CSV <종류> 가림) · C:\\vmcollect 제외.
종료: 0 씀, 1 묶음 꼴·나무·이름·누출 문제, 2 인자·경로·출처 읽기 실패.
"""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import csv
import io
import os
import struct
import tempfile
import time

import reg_snapshot as rs
import ref_reg_users as rr

HEADER = struct.Struct('<8sIII32s12sQQ')
MAGIC, END = b'DIRSNAP1', b'DIREND01'
ASCII_FOLD = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
INCLUDED = ('dir', 'denied', 'skip')

# [수집] reg-users disk/tree.csv. 규칙 표는 이곳 하나에서 차례대로 적용한다.
RULES = (
    ('vmware', None),  # D107: 이름 한 칸에 vmware가 듦.
    ('leftover', (  # D107 덧줄, 계획 A02_dir-snapshot.md 표.
        # 474b: 묶음 3 은 출력 폴더가 C: 위 — [수집] nokd info.txt output_on_system_drive (tree.csv skip 1 줄)
        r'C:\ref', r'C:\windows-pe-internals-main', r'C:\새 폴더', r'C:\vmcollect')),
    ('profile_files', (  # D107 덧줄: 세 폴더 자체는 남긴다.
        r'C:\Users\*\Desktop\*', r'C:\Users\*\Documents\*', r'C:\Users\*\Downloads\*')),
    ('dev', (  # D107 덧줄, 계획 표의 18 경로.
        r'C:\Program Files\Application Verifier',
        r'C:\Program Files (x86)\Application Verifier',
        r'C:\Program Files (x86)\Microsoft SDKs',
        r'C:\Program Files (x86)\Microsoft Visual Studio',
        r'C:\Program Files (x86)\MSBuild',
        r'C:\Program Files (x86)\Windows Kits',
        r'C:\Program Files (x86)\Common Files\Microsoft\ExtensionManager',
        r'C:\Program Files (x86)\Common Files\Microsoft Shared\Phone Tools',
        r'C:\ProgramData\Microsoft DevDiv',
        r'C:\ProgramData\Package Cache',
        r'C:\ProgramData\Windows App Certification Kit',
        r'C:\ProgramData\Microsoft\VisualStudio',
        r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Visual Studio',
        r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Visual Studio 2026',
        r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Windows Kits',
        r'C:\Users\*\AppData\Local\Microsoft\VisualStudio',
        r'C:\Users\*\AppData\Local\Microsoft\VSApplicationInsights',
        r'C:\Users\*\AppData\Roaming\Visual Studio Setup')),
    ('vmware_driver', (  # 사용자 Q1 (A02, 2026-11-16).
        r'C:\Windows\System32\DRVSTORE\vmhgfs_*',
        r'C:\Windows\System32\DRVSTORE\vmmemctl_*',
        r'C:\Windows\System32\DRVSTORE\vmrawdsk_*',
        r'C:\Windows\System32\DriverStore\FileRepository\pvscsi.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\pvscsii.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\vm3d.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\vmci.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\vmmouse.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\vmusbmouse.inf_amd64_*',
        r'C:\Windows\System32\DriverStore\FileRepository\vmxnet3.inf_amd64_*')),
)


def ascii_fold(text):
    """팀원 files.cpp fold 와 같음: ASCII 소문자만 대문자로 접는다."""
    return text.translate(ASCII_FOLD)


def order(text):
    """UTF-16 코드 단위 차례의 비교 열쇠를 만든다."""
    return ascii_fold(text).encode('utf-16-be')


def path_key(path, kind):
    """경로 꼴을 확인하고 뿌리의 끝 구분자만 뺀 열쇠를 만든다."""
    if path == 'C:\\':
        if kind != 'dir':
            raise rs.SnapshotError('tree_path')
        return 'C:'
    if not path.startswith('C:\\') or path.endswith('\\') or '\\\\' in path:
        raise rs.SnapshotError('tree_path')
    return ascii_fold(path)


def read_tree(folder, stats):
    """CSV를 검증하고 같은 열쇠의 첫 줄만 보존한다."""
    rows = {}
    with open(os.path.join(folder, 'disk', 'tree.csv'), encoding='utf-8-sig', newline='') as handle:
        reader = csv.reader(handle)
        if next(reader, None) != rr.TREE_HEADER:
            raise rs.SnapshotError('tree_header')
        for row in reader:
            if rr.tree_row_reason(row):
                raise rs.SnapshotError('tree_row')
            path, kind = row[:2]
            stats['rows_' + kind] += 1
            key = path_key(path, kind)
            if key in rows:
                stats['duplicates'] += 1
            else:
                rows[key] = (path, kind)
    if 'C:' not in rows:
        raise rs.SnapshotError('tree_root')
    return rows


def make_tree(rows, rules, counts):
    """부모가 dir인지 확인하고 이름을 한 칸씩 바꾼다."""
    names, children = {'C:': ''}, collections.defaultdict(list)
    seen = collections.defaultdict(set)
    for key, (path, kind) in rows.items():
        if key == 'C:' or kind not in INCLUDED:
            continue
        parent = key.rsplit('\\', 1)[0]
        if parent not in rows or rows[parent][1] != 'dir':
            raise rs.SnapshotError('orphan_folder')
        name = rs.replace_text(path.rsplit('\\', 1)[-1], rules, counts)
        if not name or '\\' in name:
            raise rs.SnapshotError('invalid_child_name')
        folded = ascii_fold(name)
        if folded in seen[parent]:
            raise rs.SnapshotError('duplicate_child_name')
        seen[parent].add(folded)
        names[key] = name
        children[parent].append(key)
    for group in children.values():
        group.sort(key=lambda key: order(names[key]))
    return names, children


def path_matches(parts, pattern):
    """깊이가 같은 경로의 칸마다 같음·전체 별·끝 별을 비교한다."""
    wanted = ascii_fold(pattern).split('\\')
    if len(parts) != len(wanted):
        return False
    return all(p == '*' or (n.startswith(p[:-1]) if p.endswith('*') else n == p)
               for n, p in zip(parts, wanted))


def match_rule(path, name):
    """표에서 처음 맞는 규칙 이름만 돌려준다."""
    parts = ascii_fold(path).split('\\')
    for rule, patterns in RULES:
        if patterns is None:
            if 'VMWARE' in ascii_fold(name):
                return rule
        elif any(path_matches(parts, pattern) for pattern in patterns):
            return rule
    return None


def subtree_sizes(children):
    """너비 우선 목록을 거꾸로 읽어 아래 통째의 폴더 수를 센다."""
    queue, sizes = ['C:'], {}
    for key in queue:
        queue.extend(children.get(key, ()))
    for key in reversed(queue):
        sizes[key] = 1 + sum(sizes[child] for child in children.get(key, ()))
    return sizes


def filter_tree(names, children, stats, rules):
    """뿌리부터 걸러 맨 위 제외 줄과 남은 너비 우선 목록을 만든다."""
    sizes = subtree_sizes(children)
    queue, kept, excluded = [('C:', 'C:')], {}, []
    for key, path in queue:
        kept[key] = []
        for child in children.get(key, ()):
            child_path = path + '\\' + names[child]
            rule = match_rule(child_path, names[child]) or rs.drop_rule(names[child], rules)
            if rule:
                excluded.append((rule, rs.mask_drops(child_path, rules), sizes[child]))
                stats['dropped_' + rule] += sizes[child]
                stats['dropped'] += sizes[child]
            else:
                kept[key].append(child)
                queue.append((child, child_path))
    stats.update(folders_seen=len(names) - 1, folders=len(queue) - 1,
                 records=len(queue), excluded_rows=len(excluded))
    return [key for key, _ in queue], kept, excluded


def pack_snapshot(info, queue, names, children):
    """너비 우선으로 기록을 놓고 하위 위치 칸을 채운다."""
    build = info.get('full_build', '').encode('ascii')
    sha = info.get('archive_sha256', '')[:12].encode('ascii')
    if not build or len(build) > 32 or len(sha) != 12:
        raise rs.SnapshotError('metadata_shape')
    body, offsets, patches = bytearray(), {}, []
    for key in queue:
        offsets[key] = HEADER.size + len(body)
        group = children[key]
        body += struct.pack('<I', len(group))
        for child in group:
            body += rs.wide(names[child])
            patches.append((len(body), child))
            body += bytes(8)
    for pos, child in patches:
        struct.pack_into('<Q', body, pos, offsets[child])
    return HEADER.pack(MAGIC, 1, len(queue), len(queue) - 1, build, sha,
                       offsets['C:'], HEADER.size + len(body) + len(END)) + body + END


def pack_excluded(excluded):
    """맨 위 제외 폴더만 경로 차례의 UTF-8 CSV로 만든다."""
    handle = io.StringIO(newline='')
    writer = csv.writer(handle, lineterminator='\n')
    writer.writerow(('Rule', 'Path', 'Folders'))
    writer.writerows(sorted(excluded, key=lambda row: order(row[1])))
    return handle.getvalue().encode('utf-8')


def build_blobs(folder, guest_path, token_path, map_path=rs.IDENTITY_MAP):
    """두 결과를 모두 만든 뒤 누출 검사까지 끝낸다."""
    guest, subs = rs.read_sources(guest_path, token_path)
    identity, drops, info = rs.read_bundle_meta(folder, map_path)
    rules = rs.replacements(identity, guest, subs, drops)
    stats = collections.Counter({key: 0 for key in (
        'duplicates', 'dropped', 'dropped_' + rs.DROP_RULE, *('rows_' + k for k in (*INCLUDED, 'file', 'link')),
        *('dropped_' + rule for rule, _ in RULES))})
    counts = collections.Counter()
    rows = read_tree(folder, stats)
    names, children = make_tree(rows, rules, counts)
    queue, kept, excluded = filter_tree(names, children, stats, rules)
    blob = pack_snapshot(info, queue, names, kept)
    excluded_blob = pack_excluded(excluded)
    leaks = rs.leak_counts(blob, identity, rules)
    excluded_leaks = rs.leak_counts(excluded_blob, identity, rules)
    kinds = sorted(k for k in leaks.keys() | excluded_leaks.keys()
                   if leaks.get(k, 0) or excluded_leaks.get(k, 0))
    if kinds:
        raise rs.SnapshotError('identity_remaining: ' + ','.join(kinds))
    return blob, excluded_blob, stats, counts


def atomic_write(destination, blob):
    """같은 폴더의 임시 파일로 쓰고 실패 때 임시 파일을 지운다."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(destination)), delete=False) as handle:
            path = handle.name
            handle.write(blob)
        os.replace(path, destination)
        path = None
    finally:
        if path is not None:
            os.unlink(path)


def cmd_build(args):
    """검사한 두 결과를 쓰고 값 없는 수만 이름 차례로 출력한다."""
    started = time.monotonic()
    blob, excluded, stats, counts = build_blobs(
        rr.bundle_folder(args.folder), args.guest_source, args.token_source, args.identity_map)
    excluded_out = args.excluded_out or os.path.join(os.path.dirname(args.out), 'directories_excluded.csv')
    atomic_write(args.out, blob)
    atomic_write(excluded_out, excluded)
    numbers = dict(stats)
    numbers.update(('replaced_' + kind, number) for kind, number in counts.items())
    for kind, number in sorted(numbers.items()):
        print(f'{kind}={number}')
    print(f'leaks=0 seconds={time.monotonic() - started:.3f}')
    return 0


def main(argv=None):
    """오류의 원문 대신 정해진 종류만 알린다."""
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True).add_parser('build')
    sub.add_argument('folder')
    sub.add_argument('--out', required=True)
    sub.add_argument('--excluded-out')
    sub.add_argument('--guest-source', default=os.path.join(rs.ROOT, 'Src/nt/Process.cpp'))
    sub.add_argument('--token-source', default=os.path.join(rs.ROOT, 'ext/syscall/syscall_layer_cpp/include/syscall_layer/tokens.hpp'))
    sub.add_argument('--identity-map', default=rs.IDENTITY_MAP)
    try:
        return cmd_build(parser.parse_args(argv))
    except (rs.SnapshotError, csv.Error) as error:
        reason = str(error) if isinstance(error, rs.SnapshotError) else 'tree_row'
        print('CHECK: ' + reason, file=sys.stderr)
        return 1
    except (rr.ArgError, OSError, UnicodeError, ValueError, KeyError, struct.error):
        print('ERROR: source_or_path_unreadable', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
