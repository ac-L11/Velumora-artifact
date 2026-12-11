#!/usr/bin/env python3
"""Build a folder-name snapshot of the VM file system from the VM collection."""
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

RULES = (
    ('vmware', None),
    ('leftover', (
        r'C:\ref', r'C:\windows-pe-internals-main', r'C:\새 폴더', r'C:\vmcollect')),
    ('profile_files', (
        r'C:\Users\*\Desktop\*', r'C:\Users\*\Documents\*', r'C:\Users\*\Downloads\*')),
    ('dev', (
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
    ('vmware_driver', (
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
    return text.translate(ASCII_FOLD)


def order(text):
    return ascii_fold(text).encode('utf-16-be')


def path_key(path, kind):
    if path == 'C:\\':
        if kind != 'dir':
            raise rs.SnapshotError('tree_path')
        return 'C:'
    if not path.startswith('C:\\') or path.endswith('\\') or '\\\\' in path:
        raise rs.SnapshotError('tree_path')
    return ascii_fold(path)


def read_tree(folder, stats):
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
    wanted = ascii_fold(pattern).split('\\')
    if len(parts) != len(wanted):
        return False
    return all(p == '*' or (n.startswith(p[:-1]) if p.endswith('*') else n == p)
               for n, p in zip(parts, wanted))


def match_rule(path, name):
    parts = ascii_fold(path).split('\\')
    for rule, patterns in RULES:
        if patterns is None:
            if 'VMWARE' in ascii_fold(name):
                return rule
        elif any(path_matches(parts, pattern) for pattern in patterns):
            return rule
    return None


def subtree_sizes(children):
    queue, sizes = ['C:'], {}
    for key in queue:
        queue.extend(children.get(key, ()))
    for key in reversed(queue):
        sizes[key] = 1 + sum(sizes[child] for child in children.get(key, ()))
    return sizes


def filter_tree(names, children, stats, rules):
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
    handle = io.StringIO(newline='')
    writer = csv.writer(handle, lineterminator='\n')
    writer.writerow(('Rule', 'Path', 'Folders'))
    writer.writerows(sorted(excluded, key=lambda row: order(row[1])))
    return handle.getvalue().encode('utf-8')


def build_blobs(folder, guest_path, token_path, map_path=rs.IDENTITY_MAP):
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
