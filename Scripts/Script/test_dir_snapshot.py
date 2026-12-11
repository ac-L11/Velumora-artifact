#!/usr/bin/env python3
"""폴더 스냅숏 시험: TMPDIR 아래 가짜 묶음만 쓴다."""
import sys

sys.dont_write_bytecode = True

import collections
import contextlib
import csv
import io
import os
import re
import struct
import tempfile
import unittest
from unittest import mock

import dir_snapshot
import test_ref_reg_users as tr

IDENTITY = [(k, 'fake-machine-id' if k == 'machine_guid' else v) for k, v in tr.IDENTITY]
HEADER = struct.Struct('<8sIII32s12sQQ')


def unpack_record(blob, pos):
    """도구 함수를 쓰지 않고 기록 하나와 다음 위치를 읽는다."""
    number, = struct.unpack_from('<I', blob, pos)
    pos += 4
    children = []
    for _ in range(number):
        size, = struct.unpack_from('<I', blob, pos)
        pos += 4
        name = blob[pos:pos + size].decode('utf-16-le')
        pos += size
        child, = struct.unpack_from('<Q', blob, pos)
        pos += 8
        children.append((name, child))
    return children, pos


def unpack(blob):
    """머리·너비 우선 배치·끝을 독립적으로 검사하고 경로 나무를 푼다."""
    header = HEADER.unpack_from(blob)
    assert header[:2] == (b'DIRSNAP1', 1)
    assert header[3] == header[2] - 1 and header[-1] == len(blob)
    assert header[-2] == HEADER.size
    records, pos = {}, HEADER.size
    for _ in range(header[2]):
        start = pos
        records[start], pos = unpack_record(blob, pos)
    assert blob[pos:] == b'DIREND01'
    queue, rows = [('C:', header[-2])], {}
    for path, offset in queue:
        assert path not in rows
        children = records[offset]
        names = [name for name, _ in children]
        fold = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        assert names == sorted(names, key=lambda n: n.translate(fold).encode('utf-16-be'))
        rows[path + ('\\' if path == 'C:' else '')] = names
        queue.extend((path + '\\' + name, child) for name, child in children)
    assert [offset for _, offset in queue] == list(records)
    return header, rows


def tree(paths):
    """시험 경로에 필요한 부모 dir 줄을 앞에서부터 덧붙인다."""
    rows = {'C:\\': 'dir'}
    for path, kind in paths:
        parts = path.split('\\')
        for depth in range(2, len(parts)):
            rows.setdefault('\\'.join(parts[:depth]), 'dir')
        rows[path] = kind
    return list(rows.items())


def file_inventory(folder):
    """묶음의 상대 파일 이름과 크기만 모은다."""
    return sorted((os.path.relpath(os.path.join(root, name), folder),
                   os.path.getsize(os.path.join(root, name)))
                  for root, _, files in os.walk(folder) for name in files)


class DirectorySnapshotTest(unittest.TestCase):
    """가짜 출처와 독립 풀기로 열 가지 계약을 검사한다."""

    def setUp(self):
        """TMPDIR의 임시 폴더와 가짜 우리 정의를 준비한다."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = os.path.join(self.temp.name, 'bundle')
        self.guest = os.path.join(self.temp.name, 'Process.cpp')
        self.token = os.path.join(self.temp.name, 'tokens.hpp')
        self.output = os.path.join(self.temp.name, 'output')
        os.mkdir(self.output)
        self.out = os.path.join(self.output, 'directories.snap')
        self.excluded = os.path.join(self.output, 'directories_excluded.csv')
        tr.write_bytes(self.guest, b'#define GUEST_USER_NAME "GuestUser"\n#define GUEST_COMPUTER_NAME "EMU-PC"\n#define GUEST_MACHINE_GUID "new-id"\n')
        tr.write_bytes(self.token, b'user = make_sid(5, {21, 11u, 22u, 33u, 1001u});')

    def bundle(self, rows):
        """명시한 나무만 가진 가짜 묶음을 만든다."""
        tr.make_bundle(self.folder, tree=rows, archive=False)
        tr.write_csv(os.path.join(self.folder, 'identity.csv'), ['Kind', 'Value', 'Source'],
                     [(k, v, 'x') for k, v in IDENTITY])
        with open(os.path.join(self.folder, 'info.txt'), 'a', encoding='utf-8') as handle:
            handle.write('archive_sha256: ' + 'a' * 64 + '\n')

    def run_tool(self, *extra):
        """main 출력을 잡고 오류에도 원래 식별 글이 없는지 확인한다."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = dir_snapshot.main(['build', self.folder, '--out', self.out,
                '--guest-source', self.guest, '--token-source', self.token, *extra])
        text = out.getvalue() + err.getvalue()
        for _, value in IDENTITY:
            self.assertNotIn(value.lower(), text.lower())
        stats = dict(line.split('=', 1) for line in out.getvalue().splitlines())
        return code, stats, err.getvalue()

    def read(self, path):
        """결과 파일의 바이트를 읽는다."""
        with open(path, 'rb') as handle:
            return handle.read()

    def built(self, rows):
        """나무를 만들고 성공 결과를 독립적으로 푼다."""
        self.bundle(rows)
        code, stats, error = self.run_tool()
        self.assertEqual((0, ''), (code, error))
        header, result = unpack(self.read(self.out))
        self.assertEqual(len(result), header[2])
        self.assertEqual(len(result) - 1, int(stats['folders']))
        return result, stats

    def excluded_rows(self, path=None):
        """제외 CSV의 머리와 BOM 없는 꼴도 검사한다."""
        blob = self.read(path or self.excluded)
        self.assertTrue(blob.startswith(b'Rule,Path,Folders\n'))
        self.assertNotIn(b'\r\n', blob)
        return list(csv.DictReader(io.StringIO(blob.decode('utf-8'))))

    def assert_no_identity(self, blob):
        """두 문자 인코딩에서 원래 가짜 식별 글이 사라졌는지 본다."""
        values = [v for _, v in IDENTITY] + [tr.SID.rsplit('-', 1)[0]]
        for value in values:
            for encoding in ('utf-8', 'utf-16-le'):
                self.assertNotIn(value.lower().encode(encoding), blob.lower())

    def test_record_bytes(self):
        """깊이·첫 철자·종류와 손으로 만든 작은 스냅숏을 확인한다."""
        rows = tree([(r'C:\Windows\System32\Leaf', 'dir'), (r'C:\Denied', 'denied'),
                     (r'C:\Skipped', 'skip'), (r'C:\Alias', 'link'), (r'C:\data', 'file')])
        rows.append((r'C:\WINDOWS', 'dir'))
        result, stats = self.built(rows)
        expected = {'C:\\': ['Denied', 'Skipped', 'Windows'], r'C:\Denied': [],
                    r'C:\Skipped': [], r'C:\Windows': ['System32'],
                    r'C:\Windows\System32': ['Leaf'], r'C:\Windows\System32\Leaf': []}
        self.assertEqual(expected, result)
        self.assertEqual(len(expected), int(stats['records']))
        self.bundle([('C:\\', 'dir'), (r'C:\A', 'dir')])
        self.assertEqual(0, self.run_tool()[0])
        body = struct.pack('<II', 1, 2) + b'A\0' + struct.pack('<QI', 98, 0)
        expected_blob = struct.pack('<8sIII32s12sQQ', b'DIRSNAP1', 1, 2, 1,
                                    b'26100.9457', b'a' * 12, 80, 80 + len(body) + 8)
        self.assertEqual(expected_blob + body + b'DIREND01', self.read(self.out))

    def test_duplicates_and_spelling(self):
        """겹친 뿌리와 ASCII 대소문자는 합치고 비ASCII는 구별한다."""
        rows = [('C:\\', 'dir'), ('C:\\', 'dir'), (r'C:\Windows', 'dir'),
                (r'C:\WINDOWS', 'denied'), (r'C:\Windows\First', 'dir'),
                (r'C:\WINDOWS\Second', 'dir'), (r'C:\Ä', 'dir'), (r'C:\ä', 'dir'),
                (r'C:\ab', 'dir'), (r'C:\a_b', 'dir')]
        result, stats = self.built(rows)
        self.assertEqual(['ab', 'a_b', 'Windows', 'Ä', 'ä'], result['C:\\'])
        self.assertLess(result['C:\\'].index('ab'), result['C:\\'].index('a_b'))
        self.assertEqual(['First', 'Second'], result[r'C:\Windows'])
        keys = [p.translate(str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'))
                for p, _ in rows]
        self.assertEqual(len(keys) - len(set(keys)), int(stats['duplicates']))
        self.assertNotIn(r'C:\WINDOWS', result)

    def test_kinds(self):
        """파일·링크는 빼고 denied·skip은 빈 기록으로 남긴다."""
        rows = tree([(r'C:\Folder\Child', 'dir'), (r'C:\Denied', 'denied'),
                     (r'C:\Skipped', 'skip'), (r'C:\Alias', 'link'), (r'C:\data', 'file')])
        result, stats = self.built(rows)
        for kind, count in collections.Counter(kind for _, kind in rows).items():
            self.assertEqual(count, int(stats['rows_' + kind]))
        for name in ('Denied', 'Skipped'):
            self.assertEqual([], result['C:\\' + name])
        for name in ('Alias', 'data'):
            self.assertNotIn(name, result['C:\\'])

    def test_replacements(self):
        """남는 이름과 제외 경로 모두 우리 이름·SID로 바꾼다."""
        prefix = tr.SID.rsplit('-', 1)[0]
        rows = tree([(tr.PROFILE + r'\Desktop\private', 'dir'),
                     ('C:\\' + prefix, 'dir'), (tr.PROFILE + r'\Kept', 'dir')])
        result, stats = self.built(rows)
        self.assertIn(r'C:\Users\GuestUser\Kept', result)
        self.assertIn(r'C:\S-1-5-21-11-22-33', result)
        self.assertTrue(any(k.startswith('replaced_') for k in stats))
        self.assert_no_identity(self.read(self.out))
        self.assert_no_identity(self.read(self.excluded))
        self.assertEqual(r'C:\Users\GuestUser\Desktop\private', self.excluded_rows()[0]['Path'])

    def test_leak_rejected(self):
        """어느 결과에든 원문이 남으면 두 파일을 쓰지 않는다."""
        original = dir_snapshot.rs.replacements
        def no_match(*args):
            """진짜 튜플의 패턴만 아무것도 안 맞게 바꾼다."""
            rules = original(*args)
            return (re.compile('(?!)'), *rules[1:])
        for path in (tr.PROFILE, r'C:\vmware-tester'):
            with self.subTest(path=path):
                self.bundle(tree([(path, 'dir')]))
                with mock.patch.object(dir_snapshot.rs, 'replacements', side_effect=no_match):
                    code, _, error = self.run_tool()
                self.assertEqual(1, code)
                self.assertTrue(error.startswith('CHECK: identity_remaining'))
                self.assertFalse(os.path.exists(self.out))
                self.assertFalse(os.path.exists(self.excluded))

    def filter_fixture(self):
        """각 규칙의 맨 위 경로와 자식이 있는 나무를 만든다."""
        tops = [(r'C:\WINDOWS\Temp\vmware-X', 'vmware'), (r'C:\ref', 'leftover'),
                (r'C:\windows-pe-internals-main', 'leftover'), (r'C:\새 폴더', 'leftover'),
                (tr.PROFILE + r'\Desktop\private', 'profile_files'),
                (tr.PROFILE + r'\AppData\Local\Microsoft\VisualStudio', 'dev'),
                (r'C:\Windows\System32\DRVSTORE\vmhgfs_X', 'vmware_driver')]
        paths = [(path + r'\sub', 'dir') for path, _ in tops]
        # Windows의 첫 철자도 한 가지로 맞춰 부모 보조 줄이 겹치지 않게 한다.
        paths = [(p.replace('C:\\Windows', 'C:\\WINDOWS'), k) for p, k in paths]
        tops = [(p.replace('C:\\Windows', 'C:\\WINDOWS'), k) for p, k in tops]
        return tree(paths), tops

    def test_filters(self):
        """다섯 규칙의 통째 제외 수와 맨 위 CSV 줄을 확인한다."""
        rows, tops = self.filter_fixture()
        result, stats = self.built(rows)
        expected, per_rule = [], collections.Counter()
        for path, rule in tops:
            count = sum(p == path or p.startswith(path + '\\') for p, _ in rows)
            changed = path.replace('tester', 'GuestUser')
            expected.append({'Rule': rule, 'Path': changed, 'Folders': str(count)})
            per_rule[rule] += count
            self.assertNotIn(changed, result)
            self.assertNotIn(changed + r'\sub', result)
            parent = changed.rsplit('\\', 1)[0]
            self.assertIn(parent + ('\\' if parent == 'C:' else ''), result)
        for rule, count in per_rule.items():
            self.assertEqual(count, int(stats['dropped_' + rule]))
        self.assertEqual(sum(per_rule.values()), int(stats['dropped']))
        fold = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
        expected.sort(key=lambda row: row['Path'].translate(fold).encode('utf-16-be'))
        self.assertEqual(expected, self.excluded_rows())
        self.assertEqual(sum(int(row['Folders']) for row in expected), int(stats['dropped']))
        self.assertEqual([], result[r'C:\Users\GuestUser\Desktop'])

    def test_retained_paths(self):
        """규칙과 닮은 시스템 폴더와 Desktop 자체는 남긴다."""
        paths = [r'C:\Program Files (x86)\Microsoft\Edge',
                 r'C:\Program Files (x86)\Reference Assemblies',
                 r'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\VMDirectStorage',
                 tr.PROFILE + r'\Desktop']
        result, stats = self.built(tree([(path, 'dir') for path in paths]))
        for path in paths:
            self.assertIn(path.replace('tester', 'GuestUser'), result)
        self.assertEqual(0, int(stats['dropped']))
        for rule in ('vmware', 'leftover', 'profile_files', 'dev', 'vmware_driver'):
            self.assertEqual(0, int(stats['dropped_' + rule]))

    def test_deterministic(self):
        """같은 묶음을 두 번 만들면 두 결과의 바이트가 같다."""
        rows, _ = self.filter_fixture()
        self.built(rows)
        first = self.read(self.out), self.read(self.excluded)
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual(first, (self.read(self.out), self.read(self.excluded)))

    def test_invalid_inputs(self):
        """머리·줄·종류·부모·경로 오류와 없는 묶음의 종료를 본다."""
        header = tr.ref_reg_users.TREE_HEADER
        root = tr.tree_rows([('C:\\', 'dir')])
        cases = [(['Bad'], root), (header, [['short']]),
                 (header, root + tr.tree_rows([(r'C:\Bad', 'unknown')])),
                 (header, root + tr.tree_rows([(r'C:\Missing\Child', 'dir')])),
                 (header, tr.tree_rows([('C:\\', 'dir'), (r'C:\Denied', 'denied'),
                                       (r'C:\Denied\Child', 'dir')])),
                 (header, tr.tree_rows([(r'C:\NoRoot', 'dir')])),
                 (header, root + tr.tree_rows([('C:\\Bad\\', 'dir')]))]
        for head, rows in cases:
            with self.subTest(header=head, rows=rows):
                self.bundle([('C:\\', 'dir')])
                tr.write_csv(os.path.join(self.folder, 'disk', 'tree.csv'), head, rows)
                self.assertEqual(1, self.run_tool()[0])
        previous = self.folder
        self.folder = os.path.join(self.temp.name, 'missing')
        self.assertEqual(2, self.run_tool()[0])
        self.folder = previous

    def test_output_locations(self):
        """임시 파일을 남기지 않고 묶음을 그대로 두며 다른 출력도 받는다."""
        self.bundle(tree([(r'C:\A', 'dir')]))
        before = file_inventory(self.folder)
        self.assertEqual(0, self.run_tool()[0])
        self.assertEqual(['directories.snap', 'directories_excluded.csv'], sorted(os.listdir(self.output)))
        other = os.path.join(self.temp.name, 'other')
        os.mkdir(other)
        excluded = os.path.join(other, 'excluded.csv')
        self.assertEqual(0, self.run_tool('--excluded-out', excluded)[0])
        self.assertEqual(['excluded.csv'], os.listdir(other))
        self.assertEqual([], self.excluded_rows(excluded))
        self.assertEqual(before, file_inventory(self.folder))


    def test_bundle3_vmcollect(self):
        """시스템 드라이브의 수집 출력 폴더는 제외한다."""
        result, stats = self.built(tree([(r'C:\vmcollect', 'skip')]))
        self.assertNotIn(r'C:\vmcollect', result)
        self.assertEqual([{'Rule': 'leftover', 'Path': r'C:\vmcollect', 'Folders': '1'}], self.excluded_rows())
        self.assertEqual('1', stats['dropped_leftover'])

    def test_bundle3_identity_drop_folder(self):
        """GUID가 든 폴더 하위를 빼고 표 밖 종류는 멈춘다."""
        guid = 'CCCCCCCC-1111-2222-3333-444444444444'
        path = 'C:\\ProgramData\\X\\' + guid + '-0'
        for kind in ('volume_guid', 'new_kind'):
            with self.subTest(kind=kind):
                self.bundle(tree([(path + r'\Child', 'dir')]))
                tr.write_csv(os.path.join(self.folder, 'identity.csv'), ['Kind', 'Value', 'Source', 'Where'],
                    [(k, v, 'fake', '') for k, v in IDENTITY + [(kind, '\\\\?\\Volume{' + guid + '}\\')]])
                code, stats, error = self.run_tool()
                self.assertEqual(int(kind == 'new_kind'), code, error)
                if kind == 'new_kind':
                    self.assertIn('CHECK: identity_kind_unmapped', error)
                    continue
                _, rows = unpack(self.read(self.out))
                self.assertNotIn(path, rows)
                self.assertEqual('2', stats['dropped_identity_drop'])
                self.assertEqual([{'Rule': 'identity_drop', 'Path': r'C:\ProgramData\X\<volume_guid>-0',
                                   'Folders': '2'}], self.excluded_rows())
                for blob in (self.read(self.out), self.read(self.excluded)):
                    for encoding in ('utf-8', 'utf-16-le'):
                        self.assertNotIn(guid.lower().encode(encoding), blob.lower())

    def test_bundle3_layout2_sha(self):
        """새 sha 줄과 KD 꺼짐 조건을 두 도구가 공유한다."""
        for debug in ('off  (fake)', 'on'):
            with self.subTest(debug=debug):
                self.bundle(tree([(r'C:\Safe', 'dir')]))
                text = ('full_build: 26100.9457\nkernel_debug: ' + debug + '\n'
                        'archive registry.tar.gz: exit 0  bytes 1  sha256 ' + 'c' * 64 + '\n')
                tr.write_bytes(os.path.join(self.folder, 'info.txt'), text.encode())
                code, _, error = self.run_tool()
                self.assertEqual(int(debug == 'on'), code, error)
                if debug == 'on':
                    self.assertIn('CHECK: kd_bundle', error)
                else:
                    self.assertEqual(b'c' * 12, HEADER.unpack_from(self.read(self.out))[5])


if __name__ == '__main__':
    unittest.main()
