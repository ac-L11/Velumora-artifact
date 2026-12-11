#!/usr/bin/env python3
"""Build an anonymized registry snapshot from the VM collection."""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import csv
import io
import os
import re
import struct
import tempfile
import time

import ref_reg_users as rr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADER = struct.Struct('<8sIIII32s12sIQ')
MAGIC, END, VERSION = b'REGSNAP2', b'REGEND02', 2
KINDS = ('computer_name', 'dns_host_name', 'user_domain', 'user_name',
         'user_profile', 'interactive_user', 'user_sid', 'machine_guid')
ASCII_FOLD = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
VMWARE_TEXT = ('VMWARE', 'NECVMWAR')
VMWARE_RULES = (
    'vmware_key',
    'vmware_value',
    'vmware_driver', 'vmware_hardware', 'vmware_guid', 'vmware_bios', 'vmware_mac', 'vmware_shell',
)
VMWARE_BYTES = tuple(text.lower().encode(encoding)
                     for text in VMWARE_TEXT for encoding in ('ascii', 'utf-16-le'))
VMWARE_DRIVERS = tuple(('pvscsi pvscsii vgauth vgauthservice vm3d vm3ddevapi vm3ddevapi64 vm3dgl vm3dgl64 '
                        'vm3dglhelper vm3dglhelper64 vm3dmp vm3dservice vm3dum vm3dum64 vmci vmhgfs vmmemctl '
                        'vmmouse vmrawdsk vmtools vmtoolsd vmupgradehelper vmusbmouse vmvss vmwefifw '
                        'vmwvmcihostdev vmxnet3 vmxnet3ndis6 vsock vcbsnapshotprovider').split())
VMWARE_GUIDS = (
    '64171BD0-863E-4DDE-8DF9-4F7E62DA4A3C', '0DB17146E368EDD4D89FF4E726ADA4C3',
    '0A5AE0AB474FF954BA5FB5CC22691599', '095B9B12-8BDE-49D2-984B-BF01B4F8CDAF',
    '46AE633A-032B-41CC-8FC7-E26E246E6CB8', '7517BC11-42BF-4B93-95B3-30F4C2FD6A5E',
    '13390438-AA43-44B5-AEF0-DA857DD05B00', '4CD80666-DC2A-4FAF-A7F4-AB2267897EF9',
    '3A125C5B-3024-4291-A8BA-9B1407ECDF03',
)
VMWARE_TAGS = (
    ('vmware_driver', r'(?<![A-Za-z0-9])(?:' + '|'.join(VMWARE_DRIVERS) + r')(?![A-Za-z0-9])'),
    ('vmware_hardware', r'VEN_15AD|VID_0E0F|VEN_VMW|SUBSYS_[0-9A-F]{4}15AD|(?<![A-Za-z0-9])VMW[0-9]{4}(?![A-Za-z0-9])'),
    ('vmware_guid', '|'.join(VMWARE_GUIDS)),
    ('vmware_bios', r'VMW[0-9]+\.[0-9]+V\.|VMW '),
    ('vmware_mac', r'00[-:]?0C[-:_]?29'),
)
VMWARE_PATTERNS = tuple((name, re.compile(text, re.IGNORECASE),
                         re.compile(text.encode('ascii'), re.IGNORECASE)) for name, text in VMWARE_TAGS)
KD_RULE = 'kd_debug'
KD_OPTIONS = (r'\Registry\Machine\SYSTEM\ControlSet001\Control', 'SystemStartOptions')
KD_TOKENS = ('DEBUG', 'DEBUGPORT', 'HOST_IP', 'HOST_PORT', 'ENCRYPTION_KEY', 'NODEBUG')
KD_KEYS = (r'\Registry\Machine\SYSTEM\ControlSet001\Services\kdnet',
           r'\Registry\Machine\SYSTEM\ControlSet001\Services\kdnet\kdnic')
IDENTITY_MAP = os.path.join(ROOT, 'Script', 'identity_map.csv')
IDENTITY_MAP_HEADER = ['Kind', 'Emulator', 'Why', 'Evidence']
CODE_KINDS = KINDS + ('machine_sid',)
NOTE_KINDS = ('mac', 'adapter_guid', 'disk_serial')
GUID_RE = re.compile(r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
DROP_RULE = 'identity_drop'


class SnapshotError(Exception):
    pass


class Checks:
    def add(self, where, reason):
        raise SnapshotError('invalid_jsonl')


def read_sources(guest_path, token_path):
    with open(guest_path, encoding='utf-8') as handle:
        guest = dict(re.findall(r'^#define (GUEST_\w+) "([^"\n]+)"', handle.read(), re.M))
    with open(token_path, encoding='utf-8') as handle:
        match = re.search(r'\buser\s*=\s*make_sid\(5,\s*\{([^}]+)\}', handle.read())
    if not match or not all(k in guest for k in ('GUEST_USER_NAME', 'GUEST_COMPUTER_NAME', 'GUEST_MACHINE_GUID')):
        raise rr.ArgError('source_definition_missing')
    subs = [int(v.strip().rstrip('uU')) for v in match[1].split(',')]
    if len(subs) != 5 or subs[0] != 21:
        raise rr.ArgError('token_user_shape')
    return guest, subs


def read_identity_map(path):
    result = {}
    with open(path, encoding='utf-8', newline='') as handle:
        rows = csv.reader(handle)
        if next(rows, None) != IDENTITY_MAP_HEADER:
            raise SnapshotError('identity_map_shape')
        for row in rows:
            if (len(row) != 4 or row[0] in result or row[1] not in ('code', 'drop', 'ignore')
                    or (row[1] == 'code') != (row[0] in CODE_KINDS)):
                raise SnapshotError('identity_map_shape')
            result[row[0]] = row[1]
    return result


def read_identity_rows(path, mapping):
    identity, drops = {}, {}
    with open(path, encoding='utf-8-sig', newline='') as handle:
        for row in csv.DictReader(handle):
            kind, value = row.get('Kind'), row.get('Value') or ''
            if not kind:
                continue
            if kind not in mapping:
                raise SnapshotError('identity_kind_unmapped')
            if kind in NOTE_KINDS and value.endswith(')') and ' (' in value:
                value = value.split(' (', 1)[0]
            if not value or mapping[kind] == 'ignore':
                continue
            if mapping[kind] == 'code':
                if kind in identity and rr.fold(identity[kind]) != rr.fold(value):
                    raise SnapshotError('identity_value_shape')
                identity[kind] = value
            else:
                match = GUID_RE.search(value)
                needle = (match[0] if match else value).lower()
                if len(needle) >= 3:
                    drops.setdefault(needle, kind)
    return identity, [(drops[n], n) for n in sorted(drops, key=lambda n: (-len(n), n))]


def read_bundle_meta(folder, map_path):
    info = rr.read_info(folder)
    path = os.path.join(folder, 'identity.csv')
    if not info or not os.path.isfile(path):
        raise rr.ArgError('bundle_metadata_missing')
    if 'kernel_debug' in info and not info['kernel_debug'].startswith('off'):
        raise SnapshotError('kd_bundle')
    if 'archive_sha256' not in info:
        match = re.search(r'\bsha256 ([0-9a-f]{64})\b', info.get('archive registry.tar.gz', ''))
        if match:
            info['archive_sha256'] = match[1]
    identity, drops = read_identity_rows(path, read_identity_map(map_path))
    return identity, drops, info


def replacements(identity, guest, subs, drops=()):
    if any(not identity.get(k) for k in KINDS):
        raise rr.ArgError('identity_kind_missing')
    old_sid = identity['user_sid'].rsplit('-', 1)[0]
    new_sid = 'S-1-5-' + '-'.join(map(str, subs[:-1]))
    computer, user = guest['GUEST_COMPUTER_NAME'], guest['GUEST_USER_NAME']
    targets = dict.fromkeys(KINDS[:3], computer)
    targets.update(user_name=user, user_profile='C:\\Users\\' + user,
                   interactive_user=computer + '\\' + user, user_sid=new_sid,
                   machine_guid=guest['GUEST_MACHINE_GUID'])
    pairs = [(old_sid if k == 'user_sid' else identity[k], targets[k], k) for k in KINDS]
    pairs.sort(key=lambda p: (-len(p[0]), p[2]))
    unique = {}
    for old, new, kind in pairs:
        unique.setdefault(rr.fold(old), (old, new, kind))
    pairs = list(unique.values())
    pattern = re.compile('|'.join(re.escape(p[0]) for p in pairs), re.I)
    by_old = {rr.fold(old): (new, kind) for old, new, kind in pairs}
    old_binary = struct.pack('<III', *map(int, old_sid.split('-')[-3:]))
    return pattern, by_old, old_binary, struct.pack('<III', *subs[1:4]), targets, tuple(drops)


def mask_drops(text, rules):
    for kind, needle in rules[5]:
        text = re.sub(re.escape(needle), lambda _: '<' + kind + '>', text, flags=re.I)
    return text


def drop_rule(text, rules):
    return DROP_RULE if any(needle in text.lower() for _, needle in rules[5]) else None


def drop_data(raw, rules):
    lowered = raw.lower()
    return any(needle.encode(encoding) in lowered for _, needle in rules[5]
               for encoding in ('utf-8', 'utf-16-le'))


def replace_text(text, rules, counts):
    def replace(match):
        new, kind = rules[1][rr.fold(match[0])]
        counts[kind] += 1
        return new
    return rules[0].sub(replace, text)


def replace_data(kind, data, rules, counts):
    if kind in (1, 2, 7) and not len(data) % 2:
        data = replace_text(data.decode('utf-16-le', 'surrogatepass'), rules, counts).encode('utf-16-le', 'surrogatepass')
    for count in (4, 5):
        prefix = bytes((1, count, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0))
        old = prefix + rules[2]
        pattern = re.compile(re.escape(old) + (b'(?=.{4})' if count == 5 else b''), re.S)
        data, number = pattern.subn(lambda _: prefix + rules[3], data)
        counts['binary_sid'] += number
    return data


def collect(folder, roots):
    rows, index, children = {}, {}, collections.defaultdict(list)
    checks = Checks()
    for stem in rr.REG_STEMS:
        rows[stem] = []
        for _, obj in rr.iter_jsonl(os.path.join(folder, 'registry', stem + '.jsonl'), stem, checks):
            if rr.line_reason(obj) or rr.place_reason(obj['key'], roots[stem], not rows[stem], index):
                raise SnapshotError('invalid_registry_record')
            key = rr.fold(obj['key'])
            index[key] = rr.record_of(obj)
            rows[stem].append(obj)
            children[key.rsplit('\\', 1)[0]].append(obj)
    objects = {rr.fold(o['key']): o for group in rows.values() for o in group}
    return rows, index, children, objects


def target_key(obj, index, objects, roots):
    if 'link' not in obj:
        return rr.fold(obj['key'])
    status, _, actual, _ = rr.resolve(lambda path, root: index, obj['key'], roots)
    target = objects.get(rr.fold(actual))
    if status == '링크 고리':
        raise SnapshotError('link_cycle')
    if target is None or 'link' in target or status not in ('있음', '못 읽음 ' + str(target.get('denied')), '건너뜀 ' + str(target.get('skipped'))):
        raise SnapshotError('link_target_missing')
    return rr.fold(actual)


def ascii_fold(text):
    return text.translate(ASCII_FOLD)


def order(text):
    return ascii_fold(text).encode('utf-16-be')


def vmware_text(text):
    return any(needle in ascii_fold(text) for needle in VMWARE_TEXT)


def vmware_data(data):
    lowered = data.lower()
    return any(needle in lowered for needle in VMWARE_BYTES)


def vmware_tag_text(text):
    if vmware_text(text):
        return 'vmware_value'
    return next((name for name, pattern, _ in VMWARE_PATTERNS if pattern.search(text)), None)


def vmware_decoded(data):
    return tuple(data[pos:pos + (len(data) - pos) // 2 * 2].decode('utf-16-le', 'replace')
                 for pos in (0, 1))


def vmware_tag_data(data, tag, raw=True, decoded=None):
    name, pattern, binary = tag
    texts = vmware_decoded(data) if decoded is None else decoded
    return (any(pattern.search(text) for text in texts) or binary.search(data) is not None
            or (raw and name == 'vmware_mac' and b'\x00\x0c\x29' in data))


def vmware_value_data(name, raw):
    if vmware_text(name) or vmware_data(raw):
        return 'vmware_value'
    decoded = vmware_decoded(raw)
    return next((tag[0] for tag in VMWARE_PATTERNS
                 if tag[1].search(name) or vmware_tag_data(raw, tag, decoded=decoded)), None)


def vmware_items(entry):
    if entry['type'] != 1 or len(entry['hex']) % 4 or vmware_tag_text(entry['name']):
        return None
    text = bytes.fromhex(entry['hex']).decode('utf-16-le', 'surrogatepass')
    if not text.endswith('\0') or '\0' in text[:-1] or ',' not in text:
        return None
    items = text[:-1].split(',')
    matches = [vmware_tag_text(item) for item in items]
    if 'vmware_value' in matches or not any(matches) or all(matches):
        return None
    raw = (','.join(item for item, match in zip(items, matches) if not match) + '\0').encode('utf-16-le', 'surrogatepass')
    if vmware_value_data('', raw):
        return None
    return next(match for match in matches if match), raw


def vmware_value(entry):
    if vmware_items(entry):
        return None
    return vmware_value_data(entry['name'], bytes.fromhex(entry['hex']))


def kd_debug(path, entry):
    if rr.fold(path) in tuple(rr.fold(key) for key in KD_KEYS):
        return 'value', None
    if (rr.fold(path), rr.fold(entry['name'])) != tuple(rr.fold(part) for part in KD_OPTIONS):
        return None
    raw = bytes.fromhex(entry['hex'])
    text = raw[:len(raw) // 2 * 2].decode('utf-16-le', 'replace')
    tokens = text.replace('\0', ' ').split()
    matches = [ascii_fold(token.split('=', 1)[0]) in KD_TOKENS for token in tokens]
    if not any(matches):
        return None
    body = text[:-1]
    if (entry['type'] != 1 or len(raw) % 2 or not text.endswith('\0') or '\0' in body
            or body != ' ' + '  '.join(body.split())):
        raise SnapshotError('kd_options_shape')
    kept = [token for token, match in zip(tokens, matches) if not match]
    return 'item', (' ' + '  '.join(kept) + '\0').encode('utf-16-le', 'surrogatepass')


def check_vmware_remaining(blob):
    if any(needle in blob.lower() for needle in VMWARE_BYTES):
        raise SnapshotError('vmware_remaining')
    decoded = vmware_decoded(blob)
    if any(vmware_tag_data(blob, tag, raw=False, decoded=decoded) for tag in VMWARE_PATTERNS):
        raise SnapshotError('vmware_remaining')


def excluded_row(rule, kind, path, name, keys, values, rules):
    counts = collections.Counter()
    return [rule, kind, mask_drops(replace_text(path, rules, counts), rules),
            mask_drops(replace_text(name, rules, counts), rules), keys, values]


def filter_vmware(rows, index, children, objects, roots, rules):
    dropped, excluded = {}, []
    for stem in rr.REG_STEMS:
        kept = []
        for obj in rows[stem]:
            key = rr.fold(obj['key'])
            parent = key.rsplit('\\', 1)[0]
            name = obj['key'].rsplit('\\', 1)[-1]
            rule = vmware_tag_text(name) or drop_rule(name, rules)
            if parent not in dropped and not rule:
                kept.append(obj)
                continue
            if obj is rows[stem][0]:
                raise SnapshotError('vmware_root')
            if 'link' in obj:
                raise SnapshotError('vmware_link')
            if parent not in dropped:
                excluded.append(excluded_row('vmware_key' if rule == 'vmware_value' else rule,
                                             'key', obj['key'], '', 0, 0, rules))
            row = dropped[parent] if parent in dropped else excluded[-1]
            dropped[key] = row
            row[4] += 1
            row[5] += rr.record_of(obj)[2]
        rows[stem] = kept
    filter_vmware_shells(rows, dropped, excluded, rules)
    check_vmware_links(objects, index, roots, dropped, rows, excluded, rules)
    for key in children:
        children[key] = [obj for obj in children[key] if rr.fold(obj['key']) not in dropped]
    return excluded


def filter_vmware_shells(rows, dropped, excluded, rules):
    children = collections.Counter(rr.fold(obj['key']).rsplit('\\', 1)[0]
                                   for group in rows.values() for obj in group)
    for stem in rr.REG_STEMS:
        kept = []
        for obj in rows[stem]:
            key = rr.fold(obj['key'])
            if (obj is rows[stem][0] or rr.record_of(obj)[0] is not None or not obj['values']
                    or children[key] or not all(vmware_value(entry) for entry in obj['values'])):
                kept.append(obj)
                continue
            row = excluded_row('vmware_shell', 'key', obj['key'], '', 1, len(obj['values']), rules)
            excluded.append(row)
            dropped[key] = row
        rows[stem] = kept


def check_vmware_links(objects, index, roots, dropped, rows, excluded, rules):
    for obj in objects.values():
        if 'link' in obj and target_key(obj, index, objects, list(roots.values())) in dropped:
            target = target_key(obj, index, objects, list(roots.values()))
            if dropped[target][0] != DROP_RULE:
                raise SnapshotError('vmware_link')
            row = excluded_row(DROP_RULE, 'key', obj['key'], '', 1, 0, rules)
            dropped[rr.fold(obj['key'])] = row
            excluded.append(row)
    for stem in rows:
        rows[stem] = [obj for obj in rows[stem] if rr.fold(obj['key']) not in dropped]


def child_name(obj, rules, counts):
    name = replace_text(obj['key'].rsplit('\\', 1)[-1], rules, counts)
    if not name or '\\' in name:
        raise SnapshotError('invalid_child_name')
    return name


def filtered_value(entry, path, rules, excluded):
    rule = vmware_value(entry)
    if rule:
        excluded.append(excluded_row(rule, 'value', path, entry['name'], 0, 1, rules))
        return None
    kd = kd_debug(path, entry)
    if kd:
        kind, raw = kd
        excluded.append(excluded_row(KD_RULE, kind, path, entry['name'], 0, int(kind == 'value'), rules))
        return raw
    if drop_rule(entry['name'], rules) or drop_data(bytes.fromhex(entry['hex']), rules):
        excluded.append(excluded_row(DROP_RULE, 'value', path, entry['name'], 0, 1, rules))
        return None
    items = vmware_items(entry)
    if items:
        rule, raw = items
        excluded.append(excluded_row(rule, 'item', path, entry['name'], 0, 0, rules))
        return raw
    return bytes.fromhex(entry['hex'])


def pack_values(entries, stem, rules, identity, stats, counts, path, excluded):
    kept, number = bytearray(), 0
    for entry in entries:
        raw = filtered_value(entry, path, rules, excluded)
        if raw is None:
            continue
        name = replace_text(entry['name'], rules, counts)
        data = replace_data(entry['type'], raw, rules, counts)
        if any(leak_counts(name.encode('utf-16-le', 'surrogatepass'), identity, rules).values()):
            raise SnapshotError('identity_remaining_name')
        leaks = leak_counts(data, identity, rules) if entry['type'] == 3 else {}
        if any(leaks.values()):
            stats['dropped_binary_' + stem] += 1
            for kind, count in leaks.items():
                if count:
                    stats['dropped_binary_kind_' + kind] += 1
            continue
        kept += wide(name) + struct.pack('<II', entry['type'], len(data)) + data
        number += 1
    stats[stem + '_values'] += number
    return struct.pack('<I', number) + kept


def pack_children(subkeys, index, objects, roots, rules, counts, body, patches):
    body += struct.pack('<I', len(subkeys))
    seen = set()
    for child in subkeys:
        name = child_name(child, rules, counts)
        folded = ascii_fold(name)
        if folded in seen:
            raise SnapshotError('duplicate_child_name')
        seen.add(folded)
        body += wide(name)
        patches.append((len(body), target_key(child, index, objects, list(roots.values()))))
        body += bytes(8)


def pack_tree(rows, index, children, objects, roots, rules, identity, stats, counts, excluded):
    root_specs = []
    for stem in rr.REG_STEMS:
        path = replace_text(roots[stem], rules, counts)
        parent, name = path.rsplit('\\', 1)
        root_specs.append((wide(parent) + wide(name), target_key(rows[stem][0], index, objects, list(roots.values()))))
    start = HEADER.size + sum(len(data) + 8 for data, _ in root_specs)
    body, offsets, patches = bytearray(), {}, []
    for stem in rr.REG_STEMS:
        for obj in rows[stem]:
            if 'link' in obj:
                stats['links'] += 1
                continue
            key = rr.fold(obj['key'])
            offsets[key] = start + len(body)
            stats[stem + '_keys'] += 1
            entries = obj['values'] if rr.record_of(obj)[0] is None else []
            body += pack_values(entries, stem, rules, identity, stats, counts, obj['key'], excluded)
            subkeys = children.get(key, ()) if rr.record_of(obj)[0] is None else ()
            pack_children(subkeys, index, objects, roots, rules, counts, body, patches)
    for pos, key in patches:
        struct.pack_into('<Q', body, pos, offsets[key])
    root_blob = b''.join(data + struct.pack('<Q', offsets[key]) for data, key in root_specs)
    stats.update(keys=len(offsets), roots=len(root_specs), values=sum(stats[s + '_values'] for s in rr.REG_STEMS))
    return root_blob + body


def wide(text):
    blob = text.encode('utf-16-le', 'surrogatepass')
    return struct.pack('<I', len(blob)) + blob


def leak_counts(blob, identity, rules):
    lowered = blob.lower()
    for value in sorted(set(rules[4].values()), key=len, reverse=True):
        for encoded in (value.lower().encode('utf-8'), value.lower().encode('utf-16-le')):
            lowered = lowered.replace(encoded, b'')
    needles = dict(identity)
    needles['sid_prefix'] = identity['user_sid'].rsplit('-', 1)[0]
    counts = {}
    for kind, value in needles.items():
        if len(value) >= 3:
            counts[kind] = max(lowered.count(value.lower().encode('utf-8')),
                               lowered.count(value.lower().encode('utf-16-le')))
    counts['binary_sid'] = blob.count(rules[2]) if rules[2] != rules[3] else 0
    for kind, needle in rules[5]:
        counts[kind] = counts.get(kind, 0) + max(lowered.count(needle.encode('utf-8')),
                                                lowered.count(needle.encode('utf-16-le')))
    return counts


def build_blob(folder, guest_path, token_path, map_path=IDENTITY_MAP):
    guest, subs = read_sources(guest_path, token_path)
    identity, drops, info = read_bundle_meta(folder, map_path)
    rules = replacements(identity, guest, subs, drops)
    roots = rr.reg_roots(identity['user_sid'])
    rows, index, children, objects = collect(folder, roots)
    excluded = filter_vmware(rows, index, children, objects, roots, rules)
    stats, counts = collections.Counter(), collections.Counter()
    body = pack_tree(rows, index, children, objects, roots, rules, identity, stats, counts, excluded)
    build = info.get('full_build', '').encode('ascii')
    sha = info.get('archive_sha256', '')[:12].encode('ascii')
    if not build or len(build) > 32 or len(sha) != 12:
        raise SnapshotError('metadata_shape')
    blob = HEADER.pack(MAGIC, VERSION, stats['keys'], stats['values'], 5, build, sha, 0,
                       HEADER.size + len(body) + len(END)) + body + END
    excluded_blob = pack_excluded(excluded, stats)
    check_vmware_remaining(blob)
    check_identity_outputs(blob, excluded_blob, identity, rules)
    return blob, excluded_blob, stats, counts


def pack_excluded(excluded, stats):
    handle = io.StringIO(newline='')
    writer = csv.writer(handle, lineterminator='\n')
    writer.writerow(('Rule', 'Kind', 'Key', 'Value', 'Keys', 'Values'))
    writer.writerows(sorted(excluded, key=lambda row: (order(row[2]), row[1] == 'value', order(row[3]))))
    key_rows = [row for row in excluded if row[0] == 'vmware_key']
    stats.update(excluded_vmware_key=len(key_rows), excluded_vmware_key_keys=sum(row[4] for row in key_rows),
                 excluded_vmware_key_values=sum(row[5] for row in key_rows),
                 excluded_vmware_value=sum(row[0] == 'vmware_value' for row in excluded), excluded_rows=len(excluded))
    pack_tag_stats(excluded, stats)
    for kind in ('value', 'item'):
        stats['excluded_' + KD_RULE + '_' + kind] = sum(row[0] == KD_RULE and row[1] == kind for row in excluded)
    for kind in ('key', 'value'):
        stats['excluded_' + DROP_RULE + '_' + kind] = sum(row[0] == DROP_RULE and row[1] == kind for row in excluded)
    return handle.getvalue().encode('utf-8')


def pack_tag_stats(excluded, stats):
    for rule in VMWARE_RULES[2:]:
        keys = [row for row in excluded if row[0] == rule and row[1] == 'key']
        prefix = 'excluded_' + rule
        stats[prefix + '_key'] = len(keys)
        stats[prefix + '_key_keys'] = sum(row[4] for row in keys)
        stats[prefix + '_key_values'] = sum(row[5] for row in keys)
        if rule != 'vmware_shell':
            for kind in ('value', 'item'):
                stats[prefix + '_' + kind] = sum(row[0] == rule and row[1] == kind for row in excluded)


def check_identity_outputs(blob, excluded, identity, rules):
    leaks = leak_counts(blob, identity, rules)
    excluded_leaks = leak_counts(excluded, identity, rules)
    kinds = sorted(k for k in leaks.keys() | excluded_leaks.keys()
                   if leaks.get(k, 0) or excluded_leaks.get(k, 0))
    if kinds:
        raise SnapshotError('identity_remaining: ' + ','.join(kinds))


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


def same_file(path, blob):
    if not os.path.isfile(path):
        return False
    with open(path, 'rb') as handle:
        return handle.read() == blob


def cmd_build(args):
    started = time.monotonic()
    blob, excluded, stats, counts = build_blob(rr.bundle_folder(args.folder), args.guest_source, args.token_source, args.identity_map)
    excluded_out = args.excluded_out or os.path.join(os.path.dirname(args.out), 'registry_excluded.csv')
    if args.check:
        return 0 if same_file(args.out, blob) and same_file(excluded_out, excluded) else 1
    atomic_write(args.out, blob)
    atomic_write(excluded_out, excluded)
    for kind, number in sorted(stats.items()):
        print(f'{kind}={number}')
    for kind, number in sorted(counts.items()):
        print(f'replaced_{kind}={number}')
    print(f'leaks=0 seconds={time.monotonic() - started:.3f}')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True).add_parser('build')
    sub.add_argument('folder')
    sub.add_argument('--out', required=True)
    sub.add_argument('--excluded-out')
    sub.add_argument('--check', action='store_true')
    sub.add_argument('--guest-source', default=os.path.join(ROOT, 'Src/nt/Process.cpp'))
    sub.add_argument('--token-source', default=os.path.join(ROOT, 'ext/syscall/syscall_layer_cpp/include/syscall_layer/tokens.hpp'))
    sub.add_argument('--identity-map', default=IDENTITY_MAP)
    try:
        return cmd_build(parser.parse_args(argv))
    except SnapshotError as error:
        print('CHECK: ' + str(error), file=sys.stderr)
        return 1
    except (rr.ArgError, OSError, UnicodeError, ValueError, KeyError, struct.error):
        print('ERROR: source_or_path_unreadable', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
