#!/usr/bin/env python3
"""스냅숏 도구 시험: TMPDIR 아래의 가짜 묶음만 쓴다."""
import contextlib
import csv
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
import reg_snapshot as rs
import test_ref_reg_users as tr

IDENTITY = [(k, "fake-machine-id" if k == "machine_guid" else v) for k, v in tr.IDENTITY]


def unpack(blob):
    """도구와 독립적으로 키·값 레코드를 읽는다."""
    pos = rs.HEADER.size

    def number():
        nonlocal pos
        result, = struct.unpack_from('<I', blob, pos)
        pos += 4
        return result

    def data():
        nonlocal pos
        size = number()
        result = blob[pos:pos + size]
        pos += size
        return result

    def offset():
        nonlocal pos
        result, = struct.unpack_from('<Q', blob, pos)
        pos += 8
        return result

    header = rs.HEADER.unpack_from(blob)
    assert header[:2] == (b'REGSNAP2', 2)
    assert header[4] == 5 and header[-1] == len(blob)
    roots = []
    for _ in range(header[4]):
        parent, name = data().decode('utf-16-le'), data().decode('utf-16-le')
        roots.append((parent + '\\' + name, offset()))
    records = {}
    for _ in range(header[2]):
        start = pos
        values = {}
        for _ in range(number()):
            name = data().decode('utf-16-le')
            values[name] = (number(), data())
        children = [(data().decode('utf-16-le'), offset()) for _ in range(number())]
        records[start] = (values, children)
    assert blob[pos:] == rs.END
    assert sum(len(v) for v, _ in records.values()) == header[3]
    rows = {}

    def visit(path, start):
        values, children = records[start]
        rows[path] = values
        for name, child in children:
            visit(path + '\\' + name, child)

    for path, start in roots:
        visit(path, start)
    return rows


class SnapshotTest(unittest.TestCase):
    """출처 정의도 가짜 파일에서만 읽는다."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = os.path.join(self.temp.name, 'bundle')
        self.guest = os.path.join(self.temp.name, 'Process.cpp')
        self.token = os.path.join(self.temp.name, 'tokens.hpp')
        self.out = os.path.join(self.temp.name, 'registry.snap')
        tr.write_bytes(self.guest, b'#define GUEST_USER_NAME "GuestUser"\n#define GUEST_COMPUTER_NAME "EMU-PC"\n#define GUEST_MACHINE_GUID "new-id"\n')
        tr.write_bytes(self.token, b'user = make_sid(5, {21, 11u, 22u, 33u, 1001u});')

    def bundle(self, registry=None):
        tr.make_bundle(self.folder, registry=registry or tr.standard_registry(), archive=False)
        tr.write_csv(os.path.join(self.folder, "identity.csv"), ["Kind", "Value", "Source"], [(k, v, "x") for k, v in IDENTITY])
        with open(os.path.join(self.folder, 'info.txt'), 'a') as handle:
            handle.write('archive_sha256: ' + 'a' * 64 + '\n')

    def run_tool(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rs.main(['build', self.folder, '--out', self.out, '--guest-source', self.guest,
                            '--token-source', self.token, *extra])
        text = out.getvalue() + err.getvalue()
        for _, value in IDENTITY:
            self.assertNotIn(value.lower(), text.lower())
        return code, text

    def blob(self):
        with open(self.out, 'rb') as handle:
            return handle.read()

    def test_shape_unicode_and_types(self):
        registry = tr.standard_registry()
        registry['machine_hardware'].append(tr.line(tr.HW + r'\이름', [('값', 0x20001, 'abcd'), ('', 0, '')]))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        rows = unpack(self.blob())
        self.assertEqual((0x20001, bytes.fromhex('abcd')), rows[tr.HW + r'\이름']['값'])
        self.assertEqual((0, b''), rows[tr.HW + r'\이름'][''])
        self.assertIn(tr.SYS + r'\CurrentControlSet\Control\Nls\CodePage', rows)

    def test_nested_links(self):
        registry = tr.standard_registry()
        registry['machine_system'].insert(-1, tr.line(tr.CS1 + r'\Alias', link=tr.HW))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        self.assertIn(tr.SYS + r'\CurrentControlSet\Alias\DESCRIPTION\System\CentralProcessor\0', unpack(self.blob()))

    def test_link_cycle(self):
        registry = tr.standard_registry()
        registry['machine_hardware'] = [tr.line(tr.HW, link=tr.HW)]
        self.bundle(registry)
        self.assertEqual(1, self.run_tool()[0])

    def test_denied_skipped_keys_only(self):
        self.bundle()
        self.assertEqual(0, self.run_tool()[0])
        rows = unpack(self.blob())
        self.assertEqual({}, rows[tr.SYS + r'\WPA'])
        self.assertEqual({}, rows[tr.EXPLORER.replace(tr.SID, 'S-1-5-21-11-22-33-1001') + r'\RecentDocs'])

    def test_all_identity_replacements(self):
        registry = tr.standard_registry()
        registry['user_classes'].append(tr.line(tr.CLASSES + r'\tester',
            [(kind, 7, tr.sz(value)) for kind, value in IDENTITY]))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        rows = unpack(self.blob())
        values = rows[r'\Registry\User\S-1-5-21-11-22-33-1001_Classes\GuestUser']
        expected = ['GuestUser', 'EMU-PC', 'S-1-5-21-11-22-33-1001', r'C:\Users\GuestUser', 'EMU-PC', 'EMU-PC', 'new-id', r'EMU-PC\GuestUser']
        for (kind, _), value in zip(IDENTITY, expected):
            self.assertEqual((7, (value + '\0').encode('utf-16-le')), values[kind])

    def test_binary_sid_kept(self):
        registry = tr.standard_registry()
        entries = []
        for count, kind in ((4, 3), (5, 0x20001)):
            sid = bytes((1, count, 0, 0, 0, 0, 0, 5)) + struct.pack('<IIII', 21, 1, 2, 3)
            if count == 5:
                sid += struct.pack('<I', 500)
            entries.append((str(count), kind, sid.hex()))
        registry['machine_hardware'].append(tr.line(tr.HW + r'\SID', entries))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        values = unpack(self.blob())[tr.HW + r'\SID']
        self.assertEqual(struct.pack('<III', 11, 22, 33), values['4'][1][12:24])
        self.assertEqual(struct.pack('<I', 500), values['5'][1][24:])

    def test_drop_only_leaking_binary_value(self):
        registry = tr.standard_registry()
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Mixed', [('bad', 3, b'tester'.hex()), ('good', 4, '01000000')]))
        self.bundle(registry)
        code, text = self.run_tool()
        self.assertEqual(0, code)
        self.assertIn('dropped_binary_machine_hardware=1\n', text)
        self.assertEqual({'good': (4, b'\x01\0\0\0')}, unpack(self.blob())[tr.HW + r'\Mixed'])

    def test_leak_other_type_rejected(self):
        for kind in (0, 4, 11, 0x20001):
            with self.subTest(kind=kind):
                registry = tr.standard_registry()
                registry['machine_hardware'].append(tr.line(tr.HW + r'\Bad', [('bad', kind, b'tester'.hex())]))
                self.bundle(registry)
                self.assertEqual(1, self.run_tool()[0])

    def test_drop_link_copies(self):
        registry = tr.standard_registry()
        registry['machine_system'].insert(2, tr.line(tr.CS1 + r'\Mixed', [('bad', 3, b'tester'.hex()), ('good', 4, '01000000')]))
        self.bundle(registry)
        code, text = self.run_tool()
        self.assertEqual(0, code)
        self.assertIn('dropped_binary_machine_system=1\n', text)
        self.assertNotIn('dropped_binary_link_copies', text)  # 248b (사): 링크는 기록 위치만 공유.
        rows = unpack(self.blob())
        self.assertEqual(rows[tr.CS1 + r'\Mixed'], rows[tr.SYS + r'\CurrentControlSet\Mixed'])

    def test_non_string_leak_wide_rejected(self):
        registry = tr.standard_registry()
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Bad', [('bad', 11, 'TESTPC'.encode('utf-16-le').hex())]))
        self.bundle(registry)
        self.assertEqual(1, self.run_tool()[0])

    def test_deterministic_and_check(self):
        self.bundle()
        self.assertEqual(0, self.run_tool()[0])
        first = self.blob()
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual(first, self.blob())
        self.assertEqual(0, self.run_tool('--check')[0])
        tr.write_bytes(self.out, b'bad')
        self.assertEqual(1, self.run_tool('--check')[0])

    def test_source_unreadable(self):
        self.bundle()
        os.unlink(self.token)
        self.assertEqual(2, self.run_tool()[0])

    def test_duplicate_ascii_child(self):
        registry = tr.standard_registry()
        registry['machine_hardware'].extend([tr.line(tr.HW + r'\Dup'), tr.line(tr.HW + r'\dup')])
        self.bundle(registry)
        self.assertEqual(1, self.run_tool()[0])

    def test_link_record_shared(self):
        self.bundle()
        self.assertEqual(0, self.run_tool()[0])
        blob = self.blob()
        # 248b (사): 키 기록 수는 원본 줄 수에서 링크 줄 수를 뺀 수다.
        registry = tr.standard_registry()
        expected = sum('link' not in json.loads(row) for rows in registry.values() for row in rows)
        self.assertEqual(expected, rs.HEADER.unpack_from(blob)[2])
        unpack(blob)


    def excluded_blob(self):
        """가짜 묶음의 제외 파일 바이트를 읽는다."""
        with open(os.path.join(self.temp.name, 'registry_excluded.csv'), 'rb') as handle:
            return handle.read()

    def excluded_rows(self):
        """도구와 별개인 CSV 파서로 제외 행을 읽는다."""
        return list(csv.reader(io.StringIO(self.excluded_blob().decode('utf-8'))))

    def add_vmware_tree(self, registry):
        """제외할 세 키와 값을 가진 가짜 하위를 더한다."""
        paths = [tr.SOFT + r'\VMware, Inc.' + tail for tail in ('', r'\X', r'\X\Y')]
        rows = [tr.line(path, [('one', 4, '01000000')]) for path in paths]
        registry['machine_software'].extend(rows)
        return paths, [json.loads(row) for row in rows]

    def root_child_count(self, blob, root):
        """뿌리 기록의 하위 수를 바이트에서 직접 읽는다."""
        pos = rs.HEADER.size
        for _ in range(5):
            parts = []
            for _ in range(2):
                size, = struct.unpack_from('<I', blob, pos)
                pos += 4
                parts.append(blob[pos:pos + size].decode('utf-16-le'))
                pos += size
            start, = struct.unpack_from('<Q', blob, pos)
            pos += 8
            if '\\'.join(parts) == root:
                values, = struct.unpack_from('<I', blob, start)
                start += 4
                for _ in range(values):
                    size, = struct.unpack_from('<I', blob, start)
                    start += 4 + size
                    _, size = struct.unpack_from('<II', blob, start)
                    start += 8 + size
                return struct.unpack_from('<I', blob, start)[0]
        self.fail('root_missing')

    def test_vmware_keys(self):
        """키 통째 제외와 부모 목록·머리 수를 확인한다."""
        registry = tr.standard_registry()
        registry['machine_software'].append(tr.line(tr.SOFT + r'\Other'))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        baseline = self.blob()
        paths, added = self.add_vmware_tree(registry)
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        rows = unpack(self.blob())
        for path in paths:
            self.assertNotIn(path, rows)
        self.assertIn(tr.SOFT + r'\Other', rows)
        self.assertEqual(self.root_child_count(baseline, tr.SOFT), self.root_child_count(self.blob(), tr.SOFT))
        self.assertEqual(rs.HEADER.unpack_from(baseline)[2:4], rs.HEADER.unpack_from(self.blob())[2:4])
        excluded = self.excluded_rows()[1:]
        self.assertEqual(1, len(excluded))
        self.assertEqual([str(len(added)), str(sum(len(obj['values']) for obj in added))], excluded[0][4:])

    def test_vmware_case_and_tokens(self):
        """ASCII 대소문자와 두 회사 글자만 일치한다."""
        removed = ('vmWARE Tools', 'CdRom&Ven_NECVMWar&Prod_X')
        kept = ('VMwar', 'VM-ware', 'vmw')
        registry = tr.standard_registry()
        registry['machine_software'].extend(tr.line(tr.SOFT + '\\' + name) for name in (*removed, *kept))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        rows = unpack(self.blob())
        for name in removed:
            self.assertNotIn(tr.SOFT + '\\' + name, rows)
        for name in kept:
            self.assertIn(tr.SOFT + '\\' + name, rows)
        self.assertFalse(rs.vmware_text('ＶＭｗａｒｅ'))

    def test_vmware_value_names(self):
        """값 이름이 맞으면 그 값만 제외한다."""
        path = tr.CV + r'\Run'
        registry = tr.standard_registry()
        registry['machine_software'].append(tr.line(path, [('VMware User Process', 4, '01000000'), ('Other', 4, '02000000')]))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual({'Other': (4, b'\x02\0\0\0')}, unpack(self.blob())[path])
        self.assertEqual([['vmware_value', 'value', path, 'VMware User Process', '0', '1']], self.excluded_rows()[1:])

    def test_vmware_string_data(self):
        """문자열 세 종류와 여러 줄 값 전체를 제외한다."""
        entries = [('sz', 1, tr.sz('VMware, Inc.')), ('expand', 2, tr.sz('prefix vmware suffix')),
                   ('multi', 7, tr.sz('first\0VMW-VMware\0last\0')), ('Other', 1, tr.sz('safe'))]
        registry = tr.standard_registry()
        path = tr.HW + r'\Mixed'
        registry['machine_hardware'].append(tr.line(path, entries))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual({'Other': (1, bytes.fromhex(entries[-1][2]))}, unpack(self.blob())[path])
        self.assertEqual(len(entries) - 1, len(self.excluded_rows()) - 1)

    def test_vmware_binary_data(self):
        """ASCII와 홀수 자리 UTF-16 이진 데이터도 제외한다."""
        entries = [('ascii', 3, b'xxVMwarexx'.hex()),
                   ('wide', 3, (b'\x01' + 'VMware'.encode('utf-16-le')).hex()), ('Other', 4, '01000000')]
        registry = tr.standard_registry()
        path = tr.HW + r'\Mixed'
        registry['machine_hardware'].append(tr.line(path, entries))
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual({'Other': (4, b'\x01\0\0\0')}, unpack(self.blob())[path])
        self.assertEqual(len(entries) - 1, len(self.excluded_rows()) - 1)

    def test_vmware_excluded_csv(self):
        """제외 목록의 차례·통계·익명화·인코딩을 확인한다."""
        registry = tr.standard_registry()
        self.add_vmware_tree(registry)
        registry['machine_software'].append(tr.line(tr.CV + r'\Run', [('VMware Z', 4, '01000000'), ('vmware A', 4, '01000000'), ('Other', 4, '02000000')]))
        registry['user'].append(tr.line(tr.USER + r'\Software\VMware, Inc.'))
        self.bundle(registry)
        code, text = self.run_tool()
        self.assertEqual(0, code)
        header, *rows = self.excluded_rows()
        self.assertEqual(['Rule', 'Kind', 'Key', 'Value', 'Keys', 'Values'], header)
        fold = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        key = lambda row: (row[2].translate(fold).encode('utf-16-be'), row[1] == 'value', row[3].translate(fold).encode('utf-16-be'))
        self.assertEqual(sorted(rows, key=key), rows)
        keys = [row for row in rows if row[1] == 'key']
        counts = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        expected = {'excluded_vmware_key': len(keys), 'excluded_vmware_key_keys': sum(int(row[4]) for row in keys),
                    'excluded_vmware_key_values': sum(int(row[5]) for row in keys),
                    'excluded_vmware_value': len(rows) - len(keys), 'excluded_rows': len(rows)}
        for name, count in expected.items():
            self.assertEqual(str(count), counts[name])
        self.assertEqual(len(keys) + sum('vmware' in entry['name'].lower() for entry in json.loads(registry['machine_software'][-1])['values']), len(rows))
        self.assertTrue(any('\\User\\S-1-5-21-11-22-33-1001\\' in row[2] for row in rows))
        blob = self.excluded_blob()
        for _, value in IDENTITY:
            self.assertNotIn(value.lower().encode('utf-8'), blob.lower())
        self.assertTrue(blob.endswith(b'\n'))
        self.assertNotIn(b'\r', blob)
        self.assertFalse(blob.startswith(b'\xef\xbb\xbf'))

    def test_vmware_final_check(self):
        """거르기가 빠져도 끝 검사에서 쓰기 전에 멈춘다."""
        for blob in (b'xxVMwarexx', 'NECVMWar'.encode('utf-16-le')):
            with self.assertRaisesRegex(rs.SnapshotError, '^vmware_remaining$'):
                rs.check_vmware_remaining(blob)
        rs.check_vmware_remaining(b'safe')
        registry = tr.standard_registry()
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Mixed', [('value', 1, tr.sz('VMware'))]))
        self.bundle(registry)
        with mock.patch.object(rs, 'vmware_data', return_value=False):
            code, text = self.run_tool()
        self.assertEqual(1, code)
        self.assertIn('CHECK: vmware_remaining', text)
        self.assertFalse(os.path.exists(self.out))
        self.assertFalse(os.path.exists(os.path.join(self.temp.name, 'registry_excluded.csv')))

    def test_vmware_links(self):
        """빠질 키를 가리키거나 이름이 맞는 링크는 멈춘다."""
        for name, target in (('Alias', tr.SOFT + r'\VMware, Inc.'), ('VMware Alias', tr.HW)):
            with self.subTest(name=name):
                registry = tr.standard_registry()
                registry['machine_software'].append(tr.line(tr.SOFT + r'\VMware, Inc.'))
                registry['machine_system'].insert(-1, tr.line(tr.CS1 + '\\' + name, link=target))
                self.bundle(registry)
                code, text = self.run_tool()
                self.assertEqual(1, code)
                self.assertIn('CHECK: vmware_link', text)

    def test_vmware_check_and_determinism(self):
        """두 파일 비교·재생성·별도 제외 경로를 확인한다."""
        registry = tr.standard_registry()
        self.add_vmware_tree(registry)
        self.bundle(registry)
        self.assertEqual(0, self.run_tool()[0])
        first = self.blob(), self.excluded_blob()
        self.assertEqual(0, self.run_tool('--check')[0])
        path = os.path.join(self.temp.name, 'registry_excluded.csv')
        tr.write_bytes(path, b'bad')
        self.assertEqual(1, self.run_tool('--check')[0])
        os.unlink(path)
        self.assertEqual(1, self.run_tool('--check')[0])
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual(first, (self.blob(), self.excluded_blob()))
        other = os.path.join(self.temp.name, 'other.csv')
        self.assertEqual(0, self.run_tool('--excluded-out', other)[0])
        with open(other, 'rb') as handle:
            self.assertEqual(first[1], handle.read())


    def tag_bundle(self, registry):
        """가짜 묶음을 만들고 결과 키·값과 통계를 읽는다."""
        self.bundle(registry)
        code, text = self.run_tool()
        self.assertEqual(0, code, text)
        return unpack(self.blob()), dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def tag_values(self, entries, rule):
        """안전 값 하나와 섞은 이름표 값들의 제외 단위를 확인한다."""
        registry = tr.standard_registry()
        path = tr.HW + r'\Mixed'
        registry['machine_hardware'].append(tr.line(path, entries + [('Other', 4, '02000000')]))
        rows, _ = self.tag_bundle(registry)
        removed = {entry[0] for entry in entries if entry[0].startswith('bad')}
        self.assertEqual({entry[0] for entry in entries} - removed | {'Other'}, set(rows[path]))
        self.assertEqual([[rule, 'value', path, name, '0', '1'] for name in sorted(removed)], self.excluded_rows()[1:])

    def tag_paths(self, registry, stem, parent, removed, kept):
        """같은 부모 아래의 제외·보존 키를 확인할 줄을 더한다."""
        registry[stem].append(tr.line(parent))
        registry[stem].extend(tr.line(parent + '\\' + name) for name in (*removed, *kept))

    def test_vmware_tag_drivers(self):
        """드라이버 낱말 경계와 확장 문자열 값을 확인한다."""
        registry = tr.standard_registry()
        parent = tr.CS1 + r'\Services'
        removed = ('vmci', '%SystemRoot%/System32/drivers/vm3dmp_loader.sys', 'vmhgfs_10AB')
        kept = ('vmbus', 'vmgid', 'HyperV-HvSocket-Package', 'vmcix', 'vsocklib')
        self.tag_paths(registry, 'machine_system', parent, removed, kept)
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Mixed',
            [('bad', 2, tr.sz(r'system32\DRIVERS\vsock.sys')), ('Other', 4, '02000000')]))
        rows, _ = self.tag_bundle(registry)
        for name in removed:
            self.assertNotIn(parent + '\\' + name, rows)
        for name in kept:
            self.assertIn(parent + '\\' + name, rows)
        self.assertEqual({'Other'}, set(rows[tr.HW + r'\Mixed']))
        excluded = self.excluded_rows()[1:]
        self.assertEqual({'vmware_driver'}, {row[0] for row in excluded})
        self.assertEqual(len(removed), sum(row[1] == 'key' for row in excluded))
        self.assertEqual({'key', 'value'}, {row[1] for row in excluded})

    def test_vmware_tag_hardware(self):
        """회사·하위 시스템·ACPI 번호와 하위 통째 제외를 확인한다."""
        registry = tr.standard_registry()
        parent = tr.CS1 + r'\Enum'
        registry['machine_system'].append(tr.line(parent))
        pci, acpi = parent + r'\PCI', parent + r'\ACPI'
        removed = ('VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00', 'VEN_8086&DEV_10D3&SUBSYS_07D015AD')
        kept = ('VEN_8086&DEV_7191&SUBSYS_00008086', '{5815ADD9-0000-0000-0000-000000000000}', 'VMWRITE', 'vmWorkerProcess')
        self.tag_paths(registry, 'machine_system', pci, removed, kept)
        child = pci + '\\' + removed[0] + r'\Child'
        registry['machine_system'].append(tr.line(child))
        self.tag_paths(registry, 'machine_system', acpi, ('VMW0001', '*VMW0003'), ())
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Mixed',
            [('bad', 7, tr.sz(r'ACPI\VEN_VMW&DEV_0001')), ('Other', 4, '02000000')]))
        rows, _ = self.tag_bundle(registry)
        for name in removed:
            self.assertNotIn(pci + '\\' + name, rows)
        for name in kept:
            self.assertIn(pci + '\\' + name, rows)
        for name in ('VMW0001', '*VMW0003'):
            self.assertNotIn(acpi + '\\' + name, rows)
        self.assertNotIn(child, rows)
        excluded = self.excluded_rows()[1:]
        self.assertEqual({'vmware_hardware'}, {row[0] for row in excluded})
        row = next(row for row in excluded if row[2] == pci + '\\' + removed[0])
        self.assertEqual(str(sum(json.loads(line)['key'] in (row[2], child) for line in registry['machine_system'])), row[4])
        self.assertEqual({'Other'}, set(rows[tr.HW + r'\Mixed']))

    def test_vmware_tag_guids(self):
        """제품 GUID 키와 경로인 값 이름만 제외한다."""
        registry = tr.standard_registry()
        parent = tr.CV + r'\Uninstall'
        guid = '{64171BD0-863E-4DDE-8DF9-4F7E62DA4A3C}'
        other = '{11111111-2222-3333-4444-555555555555}'
        self.tag_paths(registry, 'machine_software', parent, (guid,), (other,))
        child = parent + '\\' + guid + r'\Child'
        registry['machine_software'].append(tr.line(child))
        name = 'C:\\WINDOWS\\Installer\\' + guid + '\\'
        registry['machine_hardware'].append(tr.line(tr.HW + r'\Mixed', [(name, 4, '01000000'), ('Other', 4, '02000000')]))
        rows, _ = self.tag_bundle(registry)
        self.assertNotIn(parent + '\\' + guid, rows)
        self.assertNotIn(child, rows)
        self.assertIn(parent + '\\' + other, rows)
        self.assertEqual({'Other'}, set(rows[tr.HW + r'\Mixed']))
        self.assertEqual({'vmware_guid'}, {row[0] for row in self.excluded_rows()[1:]})
        self.assertEqual({'key', 'value'}, {row[1] for row in self.excluded_rows()[1:]})

    def test_vmware_tag_bios(self):
        """가짜 BIOS 판과 ASCII 만든이만 제외한다."""
        self.tag_values([('bad1', 1, tr.sz('VMW71.00V.12345678.B64.2401010101')),
                         ('bad2', 3, b'xxVMW rB2xx'.hex()),
                         ('safe1', 1, tr.sz('VMW')), ('safe2', 1, tr.sz('VMW201'))], 'vmware_bios')

    def test_vmware_tag_mac(self):
        """가짜 MAC·일련번호·날 바이트와 목록 밖 앞 셋을 확인한다."""
        self.tag_values([('bad1', 1, tr.sz('00-0C-29-AA-BB-CC')),
                         ('bad2', 1, tr.sz('000C29FFFFAABBCC00')),
                         ('bad3', 1, tr.sz('1111_2222_3333_4444_000C_29AA_BBCC_DDEE.')),
                         ('bad4', 3, bytes.fromhex('000c29aabbcc').hex()),
                         ('safe1', 1, tr.sz('00-50-56-C0-00-08')), ('safe2', 1, tr.sz('000C2'))], 'vmware_mac')

    def test_vmware_tag_shells(self):
        """값 있는 말단 껍데기만 한 단계 빼고 부모로 번지지 않는다."""
        registry = tr.standard_registry()
        value = [('bad', 1, tr.sz('VMware'))]
        paths = [tr.HW + '\\' + name for name in ('Shell', 'HasChild', 'Mixed', 'Empty', 'Parent')]
        lines = [tr.line(paths[0], value), tr.line(paths[1], value), tr.line(paths[1] + r'\Child'),
                 tr.line(paths[2], value + [('Other', 4, '02000000')]), tr.line(paths[3]),
                 tr.line(paths[4]), tr.line(paths[4] + r'\VMware')]
        registry['machine_hardware'].extend(lines)
        rows, _ = self.tag_bundle(registry)
        self.assertNotIn(paths[0], rows)
        for path in paths[1:]:
            self.assertIn(path, rows)
        self.assertIn(paths[1] + r'\Child', rows)
        self.assertEqual({}, rows[paths[1]])
        self.assertEqual({'Other'}, set(rows[paths[2]]))
        self.assertEqual({}, rows[paths[4]])
        self.assertNotIn(paths[4] + r'\VMware', rows)
        self.assertIn(['vmware_shell', 'key', paths[0], '', str(len(lines[:1])),
                       str(len(json.loads(lines[0])['values']))], self.excluded_rows())
        self.assertEqual(self.root_child_count(self.blob(), tr.HW), sum(path.rsplit('\\', 1)[0] == tr.HW for path in rows))

    def test_vmware_tag_items(self):
        """혼합 목록의 칸만 빼고 V01 목록과 단독 이름은 통째로 뺀다."""
        registry = tr.standard_registry()
        paths = [tr.HW + '\\' + name for name in ('Order', 'Single', 'Old')]
        values = ('vmhgfs,RDPNP,LanmanWorkstation', 'vmhgfs', 'VMware,RDPNP')
        for path, value in zip(paths, values):
            registry['machine_hardware'].append(tr.line(path,
                [('ProviderOrder', 1, tr.sz(value)), ('Other', 4, '02000000')]))
        rows, _ = self.tag_bundle(registry)
        self.assertEqual((1, bytes.fromhex(tr.sz('RDPNP,LanmanWorkstation'))), rows[paths[0]]['ProviderOrder'])
        self.assertEqual(len(json.loads(registry['machine_hardware'][-3])['values']), len(rows[paths[0]]))
        for path in paths[1:]:
            self.assertEqual({'Other'}, set(rows[path]))
        self.assertIn(['vmware_driver', 'item', paths[0], 'ProviderOrder', '0', '0'], self.excluded_rows())
        self.assertIn(['vmware_driver', 'value', paths[1], 'ProviderOrder', '0', '1'], self.excluded_rows())
        self.assertIn(['vmware_value', 'value', paths[2], 'ProviderOrder', '0', '1'], self.excluded_rows())

    def tag_stats(self, rows, counts):
        """CSV에서 독립적으로 모든 제외 통계를 센다."""
        expected = {'excluded_rows': len(rows)}
        for rule in rs.VMWARE_RULES:
            matching = [row for row in rows if row[0] == rule]
            prefix = 'excluded_' + rule
            if rule in ('vmware_key', 'vmware_value'):
                expected[prefix] = len(matching)
            keys = [row for row in matching if row[1] == 'key']
            if rule == 'vmware_value':
                continue
            if rule != 'vmware_key':
                expected[prefix + '_key'] = len(keys)
                prefix += '_key'
            expected[prefix + '_keys'] = sum(int(row[4]) for row in keys)
            expected[prefix + '_values'] = sum(int(row[5]) for row in keys)
            if rule not in ('vmware_key', 'vmware_shell'):
                for kind in ('value', 'item'):
                    expected['excluded_' + rule + '_' + kind] = sum(row[1] == kind for row in matching)
        actual = {key: int(value) for key, value in counts.items() if key.startswith('excluded_')}
        for kind in ('value', 'item'):
            expected['excluded_kd_debug_' + kind] = sum(row[:2] == ['kd_debug', kind] for row in rows)
        for kind in ('key', 'value'):
            expected['excluded_identity_drop_' + kind] = sum(row[:2] == ['identity_drop', kind] for row in rows)
        self.assertEqual(37, len(actual))
        self.assertEqual(expected, actual)

    def test_vmware_tag_priority_stats(self):
        """V01 우선과 무리 차례·33개 통계를 CSV와 비교한다."""
        registry = tr.standard_registry()
        path = tr.HW + r'\Mixed'
        registry['machine_hardware'].extend([tr.line(path, [('bad', 1, tr.sz('VMware vmci')), ('Other', 4, '02000000')]),
                                             tr.line(tr.HW + r'\vmci VEN_15AD')])
        rows, counts = self.tag_bundle(registry)
        self.assertNotIn(tr.HW + r'\vmci VEN_15AD', rows)
        self.assertEqual({'Other'}, set(rows[path]))
        excluded = self.excluded_rows()[1:]
        self.assertIn(['vmware_value', 'value', path, 'bad', '0', '1'], excluded)
        self.assertTrue(any(row[:2] == ['vmware_driver', 'key'] for row in excluded))
        self.tag_stats(excluded, counts)

    def test_vmware_tag_final_check(self):
        """두 UTF-16 자리와 ASCII는 막고 날 MAC 바이트는 허용한다."""
        for blob in ('VEN_15AD'.encode('utf-16-le'), b'\x01' + 'vmci'.encode('utf-16-le'), b'vmci.sys'):
            with self.assertRaises(rs.SnapshotError) as caught:
                rs.check_vmware_remaining(blob)
            self.assertEqual('vmware_remaining', str(caught.exception))
        for blob in (b'\x00\x0c\x29', b'safe'):
            rs.check_vmware_remaining(blob)

    def test_vmware_tag_link_shell(self):
        """껍데기로 빠진 끝 대상을 가리키는 링크도 멈춘다."""
        registry = tr.standard_registry()
        path = tr.HW + r'\Shell'
        registry['machine_hardware'].append(tr.line(path, [('bad', 1, tr.sz('VMware'))]))
        registry['machine_system'].insert(-1, tr.line(tr.CS1 + r'\Alias', link=path))
        self.bundle(registry)
        code, text = self.run_tool()
        self.assertEqual(1, code)
        self.assertIn('CHECK: vmware_link', text)


    def test_kd_debug_options(self):
        """KD 토큰만 빼고 이미 정리된 부팅 옵션은 그대로 둔다."""
        kept = ' NOEXECUTE=OPTIN  FVEBOOT=2666496'
        collected = (' NOEXECUTE=OPTIN  DEBUG  ENCRYPTION_KEY=*******  DEBUGPORT=NET'
                     '  HOST_IP=192.168.100.130  HOST_PORT=50000  FVEBOOT=2666496')
        path = tr.CS1 + r'\Control'
        for text in (collected, kept):
            with self.subTest(text=text):
                registry = tr.standard_registry()
                registry['machine_system'][2] = tr.line(path, [('SystemStartOptions', 1, tr.sz(text))])
                rows, counts = self.tag_bundle(registry)
                self.assertEqual((1, (kept + '\0').encode('utf-16-le')), rows[path]['SystemStartOptions'])
                excluded = [row for row in self.excluded_rows()[1:] if row[0] == 'kd_debug']
                expected = [['kd_debug', 'item', path, 'SystemStartOptions', '0', '0']] if text == collected else []
                self.assertEqual(expected, excluded)
                self.assertEqual(str(len(expected)), counts['excluded_kd_debug_item'])
                self.assertEqual('0', counts['excluded_kd_debug_value'])

    def test_kd_debug_options_shape(self):
        """KD 옵션 꼴이 다르면 두 출력 모두 쓰지 않는다."""
        valid = ' NOEXECUTE=OPTIN  DEBUG'
        cases = ((1, tr.sz(' NOEXECUTE=OPTIN DEBUG')),
                 (1, valid.encode('utf-16-le').hex()), (2, tr.sz(valid)))
        for kind, raw in cases:
            with self.subTest(kind=kind, raw=raw):
                registry = tr.standard_registry()
                registry['machine_system'][2] = tr.line(tr.CS1 + r'\Control', [('SystemStartOptions', kind, raw)])
                self.bundle(registry)
                code, text = self.run_tool()
                self.assertEqual(1, code)
                self.assertIn('CHECK: kd_options_shape', text)
                self.assertFalse(os.path.exists(self.out))
                self.assertFalse(os.path.exists(os.path.join(self.temp.name, 'registry_excluded.csv')))

    def test_kd_debug_kdnet(self):
        """KD 두 키는 남기고 값만 빼며 VMware MAC 규칙을 우선한다."""
        registry = tr.standard_registry()
        services = tr.CS1 + r'\Services'
        kdnet, kdnic = services + r'\kdnet', services + r'\kdnet\kdnic'
        registry['machine_system'].extend([
            tr.line(services), tr.line(kdnet, [('KdNetIPAddress', 1, tr.sz('192.168.100.130')),
                ('KdNetMacAddress', 1, tr.sz('00-0C-29-51-3C-59')), ('KdInitStatus', 4, '00000000')]),
            tr.line(kdnic, [('KdNic', 11, struct.pack('<Q', 1).hex())])])
        rows, counts = self.tag_bundle(registry)
        for path in (kdnet, kdnic):
            self.assertEqual({}, rows[path])
        excluded = self.excluded_rows()[1:]
        kd_values = [row for row in excluded if row[:2] == ['kd_debug', 'value']]
        self.assertEqual([
            ['kd_debug', 'value', kdnet, 'KdInitStatus', '0', '1'],
            ['kd_debug', 'value', kdnet, 'KdNetIPAddress', '0', '1'],
            ['kd_debug', 'value', kdnic, 'KdNic', '0', '1']], kd_values)
        self.assertIn(['vmware_mac', 'value', kdnet, 'KdNetMacAddress', '0', '1'], excluded)
        self.assertEqual(str(len(kd_values)), counts['excluded_kd_debug_value'])
        self.assertEqual('0', counts['excluded_kd_debug_item'])


    def bundle3_identity(self, extra):
        """Where 칸도 가진 identity를 만들고 여러 줄을 보존한다."""
        tr.write_csv(os.path.join(self.folder, 'identity.csv'), ['Kind', 'Value', 'Source', 'Where'],
                     [(k, v, 'fake', 'fake') for k, v in IDENTITY + extra])

    def bundle3_built(self, registry, extra):
        """새 식별표로 만든 출력과 독립적으로 푼 통계를 읽는다."""
        self.bundle(registry)
        self.bundle3_identity(extra)
        code, text = self.run_tool()
        self.assertEqual(0, code, text)
        for kind, value in extra:
            if kind not in ('baseboard_serial', 'logon_sid'):
                match = rs.GUID_RE.search(value)
                needle = match[0] if match else value
                for blob in (self.blob(), self.excluded_blob()):
                    for encoding in ('utf-8', 'utf-16-le'):
                        self.assertNotIn(needle.lower().encode(encoding), blob.lower())
        return unpack(self.blob()), dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def test_bundle3_identity_rows(self):
        """여러 GUID와 덧말·빈 값·ignore의 제외 단위를 확인한다."""
        first, second = 'AAAAAAAA-1111-2222-3333-444444444444', 'BBBBBBBB-1111-2222-3333-444444444444'
        path = tr.HW + '\\{' + first.lower() + '}'
        registry = tr.standard_registry()
        registry['machine_hardware'].extend([
            tr.line(path, [('x', 4, '01000000')]), tr.line(path + r'\Child'),
            tr.line(tr.HW + r'\Safe', [('Bad', 7, tr.sz(second + '\0tail')),
                                     ('NoneName', 1, tr.sz('None'))])])
        rows, counts = self.bundle3_built(registry, [
            ('adapter_guid', first + ' (Fake Adapter(R) One)'),
            ('adapter_guid', second + ' (Two)'), ('logon_sid', ''), ('baseboard_serial', 'None')])
        self.assertNotIn(path, rows)
        self.assertEqual({'NoneName': (1, bytes.fromhex(tr.sz('None')))}, rows[tr.HW + r'\Safe'])
        self.assertIn(['identity_drop', 'key', tr.HW + r'\{<adapter_guid>}', '', '2', '1'], self.excluded_rows())
        self.assertIn(['identity_drop', 'value', tr.HW + r'\Safe', 'Bad', '0', '1'], self.excluded_rows())
        self.assertEqual(('1', '1'), (counts['excluded_identity_drop_key'], counts['excluded_identity_drop_value']))

    def test_bundle3_drop_name_and_data(self):
        """GUID 장식과 종류를 가리지 않고 이름·원본 데이터를 뺀다."""
        guid = 'CCCCCCCC-1111-2222-3333-444444444444'
        path = tr.HW + r'\Safe'
        registry = tr.standard_registry()
        registry['machine_hardware'].append(tr.line(path, [
            (r'\??\Volume{' + guid + '}', 4, '01000000'), ('Text', 1, tr.sz(guid)),
            ('Binary', 3, guid.encode('utf-16-le').hex()), ('Other', 1, tr.sz('safe'))]))
        rows, counts = self.bundle3_built(registry, [('volume_guid', '\\\\?\\Volume{' + guid + '}\\')])
        self.assertEqual({'Other'}, set(rows[path]))
        self.assertEqual('3', counts['excluded_identity_drop_value'])
        self.assertIn(['identity_drop', 'value', path, r'\??\Volume{<volume_guid>}', '0', '1'], self.excluded_rows())

    def test_bundle3_identity_stops(self):
        """표 밖 종류와 서로 다른 code 값은 출력 전에 멈춘다."""
        for extra, reason in [([('new_kind', 'fake')], 'identity_kind_unmapped'),
                              ([('user_name', 'different')], 'identity_value_shape')]:
            with self.subTest(reason=reason):
                self.bundle()
                self.bundle3_identity(extra)
                code, text = self.run_tool()
                self.assertEqual(1, code)
                self.assertIn('CHECK: ' + reason, text)
                self.assertFalse(os.path.exists(self.out))
                self.assertFalse(os.path.exists(os.path.join(self.temp.name, 'registry_excluded.csv')))

    def test_bundle3_identity_map_shape(self):
        """표의 머리·종류·중복·code 계약과 없는 경로를 검사한다."""
        self.bundle()
        path = os.path.join(self.temp.name, 'map.csv')
        cases = [(['Bad'], []), (rs.IDENTITY_MAP_HEADER, [('x', 'keep', '', '')]),
                 (rs.IDENTITY_MAP_HEADER, [('x', 'drop', '', '')] * 2),
                 (rs.IDENTITY_MAP_HEADER, [('user_name', 'drop', '', '')]),
                 (rs.IDENTITY_MAP_HEADER, [('volume_guid', 'code', '', '')]),
                 (rs.IDENTITY_MAP_HEADER, [('x', 'drop', '')])]
        for header, rows in cases:
            with self.subTest(header=header, rows=rows):
                tr.write_csv(path, header, rows)
                code, text = self.run_tool('--identity-map', path)
                self.assertEqual(1, code)
                self.assertIn('CHECK: identity_map_shape', text)
                self.assertFalse(os.path.exists(self.out))
        self.assertEqual(2, self.run_tool('--identity-map', path + '.missing')[0])

    def test_bundle3_info_layout2(self):
        """새 sha 줄을 읽고 켜진 KD와 빠진 sha는 거부한다."""
        for debug, archive, reason in [('off  (fake)', True, ''), ('on fake', True, 'kd_bundle'),
                                       ('off', False, 'metadata_shape')]:
            with self.subTest(debug=debug, archive=archive):
                self.bundle()
                text = 'full_build: 26100.9457\nkernel_debug: ' + debug + '\n'
                if archive:
                    text += 'archive registry.tar.gz: exit 0  bytes 1  sha256 ' + 'b' * 64 + '\n'
                tr.write_bytes(os.path.join(self.folder, 'info.txt'), text.encode())
                code, output = self.run_tool()
                self.assertEqual(int(bool(reason)), code, output)
                if reason:
                    self.assertIn('CHECK: ' + reason, output)
                else:
                    self.assertEqual(b'b' * 12, rs.HEADER.unpack_from(self.blob())[6])

    def test_bundle3_drop_link(self):
        """제외한 UUID 키로 가는 Current 별칭도 함께 뺀다."""
        guid = 'DDDDDDDD-1111-2222-3333-444444444444'
        parent = tr.SYS + r'\HardwareConfig'
        target, alias = parent + '\\{' + guid + '}', parent + r'\Current'
        registry = tr.standard_registry()
        registry['machine_system'].extend([tr.line(parent),
            tr.line(target, [('x', 4, '01000000')]), tr.line(alias, link=target)])
        rows, counts = self.bundle3_built(registry, [('smbios_uuid', guid)])
        self.assertNotIn(target, rows)
        self.assertNotIn(alias, rows)
        self.assertIn(['identity_drop', 'key', alias, '', '1', '0'], self.excluded_rows())
        self.assertIn(['identity_drop', 'key', parent + r'\{<smbios_uuid>}', '', '1', '1'], self.excluded_rows())
        self.assertEqual('2', counts['excluded_identity_drop_key'])

    def test_bundle3_kd_nodebug(self):
        """D373 U-b에 따라 NODEBUG도 빼 D351 값을 유지한다."""
        path = tr.CS1 + r'\Control'
        registry = tr.standard_registry()
        registry['machine_system'][2] = tr.line(path, [
            ('SystemStartOptions', 1, tr.sz(' NOEXECUTE=OPTIN  NODEBUG  FVEBOOT=2666496'))])
        rows, counts = self.tag_bundle(registry)
        self.assertEqual((1, bytes.fromhex(tr.sz(' NOEXECUTE=OPTIN  FVEBOOT=2666496'))), rows[path]['SystemStartOptions'])
        self.assertIn(['kd_debug', 'item', path, 'SystemStartOptions', '0', '0'], self.excluded_rows())
        self.assertEqual('1', counts['excluded_kd_debug_item'])


if __name__ == '__main__':
    unittest.main()
