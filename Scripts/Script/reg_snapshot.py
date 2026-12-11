#!/usr/bin/env python3
"""수집 묶음 전체를 익명화한 레지스트리 스냅숏으로 만든다.

꼴 (우리 것 248b, little endian): 머리 80 B = magic 8 B 'REGSNAP2',
u32 version=2, u32 key_records, u32 values, u32 roots=5,
full_build ASCII 32 B, archive_sha256 앞 12 ASCII 12 B, u32 0, u64 file_size.
뿌리: u32 부모 바이트 수 + UTF-16LE 부모 + u32 이름 바이트 수 + UTF-16LE 이름 + u64 기록 위치.
기록: u32 값 수; 값마다 u32 이름 바이트 수 + UTF-16LE 이름 + u32 종류 + u32 데이터 바이트 수 + 데이터;
u32 하위 수; 하위마다 u32 이름 바이트 수 + UTF-16LE 이름 + u64 기록 위치.
끝: 'REGEND02' 8 B. 위치는 파일 처음부터. 문자열은 NUL을 덧붙이지 않는다.
VM 식별 글이 바꾼 뒤에도 남는 REG_BINARY 값은 그 값만 뺀다 (키는 남김) — 사용자 결정 (248, D99 덧줄).
D120: VMware·NECVMWar를 ASCII·UTF-16LE 대소문자 무시로 검사해 키 이름 한 칸은 하위 통째, 값 이름/데이터는 값 하나를 뺀다.
제외 CSV: Rule,Kind,Key,Value,Keys,Values; UTF-8 BOM 없음, LF, ASCII 접은 UTF-16 키·종류·값 이름 차례.
D126 (나): 이름표 다섯 무리 (드라이버 낱말·하드웨어 번호·GUID·BIOS 판·MAC 앞 셋) 도 같은 단위로 뺀다.
값이 다 빠지고 하위 없는 키는 한 단계 (vmware_shell), REG_SZ 쉼표 목록은 VMware 칸만 뺀다 (Kind item).
끝 검사는 글자 꼴만 본다 (날 바이트 00 0C 29 는 뺌). 결과에 VMware 글자가 남으면 쓰기 전에 멈춘다.
455 (D351): 커널 디버그 흔적 (kd_debug) — SystemStartOptions 의 KD 토큰과 NODEBUG (D373 U-b)를 뺌 (Kind item, 꼴이 다르면 kd_options_shape 멈춤) · Services\\kdnet · kdnet\\kdnic 값 (키는 남김).
474b: layout 2 sha 줄 · kd_bundle · identity_map.csv (code / drop / ignore, 표 밖 Kind identity_kind_unmapped) · identity_drop (제외 CSV <종류> 가림, 그 키로 가는 링크도 제외).
종료: 0 씀/같음, 1 묶음 문제/누출/다름, 2 인자/경로/출처 읽기 실패.
"""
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
# D120: 레지스트리 스냅숏의 VMware 흔적은 모두 뺌 — 바닥 (글자 그대로). [수집] reg-users
# VMware = 회사·제품 이름, NECVMWar = VMware 가상 CD 장치 회사 칸.
VMWARE_TEXT = ('VMWARE', 'NECVMWAR')
VMWARE_RULES = (
    'vmware_key',
    'vmware_value',
    'vmware_driver', 'vmware_hardware', 'vmware_guid', 'vmware_bios', 'vmware_mac', 'vmware_shell',
)
VMWARE_BYTES = tuple(text.lower().encode(encoding)
                     for text in VMWARE_TEXT for encoding in ('ascii', 'utf-16-le'))
# D126 (나): 이름에 VMware 가 없는 VMware 이름표도 뺌 — 폴더 D107 덧줄과 같은 잣대. [수집] reg-users
# SOFTWARE\VMware, Inc.\VMware Drivers 값 이름 · 서비스 ImagePath · 화면 드라이버 사용자 모드 이름 · VMware COM. [수집] reg-users
# V02 C: vsockets·vsocklib (WinSock 번호 목록) 과 Hyper-V vmbus·vmgid·vmic*·hvsocket 은 넣지 않음.
# V02 E: inbox pvscsii·vmxnet3 자리도 뺌 (D107 덧줄 같은 잣대).
VMWARE_DRIVERS = tuple(('pvscsi pvscsii vgauth vgauthservice vm3d vm3ddevapi vm3ddevapi64 vm3dgl vm3dgl64 '
                        'vm3dglhelper vm3dglhelper64 vm3dmp vm3dservice vm3dum vm3dum64 vmci vmhgfs vmmemctl '
                        'vmmouse vmrawdsk vmtools vmtoolsd vmupgradehelper vmusbmouse vmvss vmwefifw '
                        'vmwvmcihostdev vmxnet3 vmxnet3ndis6 vsock vcbsnapshotprovider').split())
# VMware Tools 제품·Installer·업그레이드 번호 · VMware 스냅숏 COM (vmvss). [수집] reg-users
VMWARE_GUIDS = (
    '64171BD0-863E-4DDE-8DF9-4F7E62DA4A3C', '0DB17146E368EDD4D89FF4E726ADA4C3',
    '0A5AE0AB474FF954BA5FB5CC22691599', '095B9B12-8BDE-49D2-984B-BF01B4F8CDAF',
    '46AE633A-032B-41CC-8FC7-E26E246E6CB8', '7517BC11-42BF-4B93-95B3-30F4C2FD6A5E',
    '13390438-AA43-44B5-AEF0-DA857DD05B00', '4CD80666-DC2A-4FAF-A7F4-AB2267897EF9',
    '3A125C5B-3024-4291-A8BA-9B1407ECDF03',
)
# V02 G: 규칙 이름은 무리 이름이며 이 표 차례로 처음 맞은 무리를 고른다.
VMWARE_TAGS = (
    ('vmware_driver', r'(?<![A-Za-z0-9])(?:' + '|'.join(VMWARE_DRIVERS) + r')(?![A-Za-z0-9])'),
    # PCI 회사 15AD · USB VID_0E0F · ACPI VMW000x · SUBSYS_xxxx15AD. 15AD 낱으로는 안 찾음.
    ('vmware_hardware', r'VEN_15AD|VID_0E0F|VEN_VMW|SUBSYS_[0-9A-F]{4}15AD|(?<![A-Za-z0-9])VMW[0-9]{4}(?![A-Za-z0-9])'),
    ('vmware_guid', '|'.join(VMWARE_GUIDS)),
    # BIOS 판 VMW…V. · ACPI 표 만든이 칸 'VMW '.
    ('vmware_bios', r'VMW[0-9]+\.[0-9]+V\.|VMW '),
    # VMware 몫 MAC 앞 셋 (MAC·NIC 인스턴스·NVMe 일련번호), 값은 날 바이트도 검사한다.
    ('vmware_mac', r'00[-:]?0C[-:_]?29'),
)
# 계획의 ASCII 설명과 달리 수집 묶음 흉내와 같이 Unicode 대소문자 접힘도 허용한다.
VMWARE_PATTERNS = tuple((name, re.compile(text, re.IGNORECASE),
                         re.compile(text.encode('ascii'), re.IGNORECASE)) for name, text in VMWARE_TAGS)
# 455 (D351): 수집 VM 은 커널 디버그 (KDNET) 를 켠 채 떠 왔다. [수집] reg-users HKLM\SYSTEM\ControlSet001\Control SystemStartOptions · Services\kdnet · Services\kdnet\kdnic
# 남는 부팅 옵션 = 수집 값에서 KD 토큰만 뺀 " NOEXECUTE=OPTIN  FVEBOOT=2666496" — identity 정책 (D169). NOEXECUTE=OPTIN 은 엔진 KUSD MitigationPolicies NX 2 (Src/nt/AddressSpace.h KUSD_MITIGATION_POLICIES — [정적] ms/disassemble/ntoskrnl/KiInitializeNxSupportDiscard.asm +0x11e) 와 맞음.
# 474b (D373 U-b): 디버그 끈 묶음 3 의 값은 " NOEXECUTE=OPTIN  NODEBUG  FVEBOOT=2666496" — [수집] nokd registry/machine_system.jsonl:18. 사용자 결정으로 NODEBUG 도 빼 위 D351 값 그대로 둔다. Services\kdnet 값 7 은 남음 (kdnic 키는 없음) — [수집] nokd registry/machine_system.jsonl:14919.
# TODO(VM): 디버그를 켠 적 없는 26100.9457 의 진짜 SystemStartOptions · Services\kdnet 키 유무 — 묶음 3 은 켰다 끈 VM 이라 못 닫음 (474 · D373).
KD_RULE = 'kd_debug'
KD_OPTIONS = (r'\Registry\Machine\SYSTEM\ControlSet001\Control', 'SystemStartOptions')
KD_TOKENS = ('DEBUG', 'DEBUGPORT', 'HOST_IP', 'HOST_PORT', 'ENCRYPTION_KEY', 'NODEBUG')
KD_KEYS = (r'\Registry\Machine\SYSTEM\ControlSet001\Services\kdnet',
           r'\Registry\Machine\SYSTEM\ControlSet001\Services\kdnet\kdnic')
IDENTITY_MAP = os.path.join(ROOT, 'Script', 'identity_map.csv')
IDENTITY_MAP_HEADER = ['Kind', 'Emulator', 'Why', 'Evidence']
CODE_KINDS = KINDS + ('machine_sid',)
# 474b: 수집 스크립트가 값 뒤에 " (" + 이름 + ")" 를 붙인 종류. [수집] nokd identity.csv Source 칸 (23 · 24 · 28 줄)
NOTE_KINDS = ('mac', 'adapter_guid', 'disk_serial')
# 474b: GUID 가 든 drop 값은 GUID 36 자만 찾는다 — 묶음 3 은 중괄호 · \\?\Volume 없는 꼴이 더 많다 (sqm_machine_id 22 대 5 · volume_guid 키 이름 8). [수집] nokd registry/*.jsonl
GUID_RE = re.compile(r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
DROP_RULE = 'identity_drop'


class SnapshotError(Exception):
    """값을 담지 않는 묶음 오류."""


class Checks:
    """JSONL 파서 오류도 원문 없이 처리한다."""

    def add(self, where, reason):
        raise SnapshotError('invalid_jsonl')


def read_sources(guest_path, token_path):
    """우리 이름과 SID는 코드의 정의에서만 읽는다."""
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
    """종류별 처리 표의 중복과 code 계약을 검사한다."""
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
    """여러 줄 식별값을 code 사전과 긴 drop 글 목록으로 나눈다."""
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
    """layout 1·2 메타데이터와 디버그 꺼짐을 확인한다."""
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
    """긴 원문부터 한 번만 바꾸는 규칙을 만든다."""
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
    """제외 목록에서는 VM 고유 글을 종류 이름으로 가린다."""
    for kind, needle in rules[5]:
        text = re.sub(re.escape(needle), lambda _: '<' + kind + '>', text, flags=re.I)
    return text


def drop_rule(text, rules):
    """이름에 drop 글이 있으면 제외 규칙을 돌려준다."""
    return DROP_RULE if any(needle in text.lower() for _, needle in rules[5]) else None


def drop_data(raw, rules):
    """종류와 정렬을 가리지 않고 두 글 인코딩을 검사한다."""
    lowered = raw.lower()
    return any(needle.encode(encoding) in lowered for _, needle in rules[5]
               for encoding in ('utf-8', 'utf-16-le'))


def replace_text(text, rules, counts):
    """경로·이름·문자열을 대소문자 무시로 바꾼다."""
    def replace(match):
        new, kind = rules[1][rr.fold(match[0])]
        counts[kind] += 1
        return new
    return rules[0].sub(replace, text)


def replace_data(kind, data, rules, counts):
    """문자열과 count 4/5 SID의 컴퓨터 식별 세 칸만 바꾼다."""
    if kind in (1, 2, 7) and not len(data) % 2:
        data = replace_text(data.decode('utf-16-le', 'surrogatepass'), rules, counts).encode('utf-16-le', 'surrogatepass')
    for count in (4, 5):
        prefix = bytes((1, count, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0))
        old = prefix + rules[2]
        # count 5는 RID 네 바이트까지 있어야 SID이다.
        pattern = re.compile(re.escape(old) + (b'(?=.{4})' if count == 5 else b''), re.S)
        data, number = pattern.subn(lambda _: prefix + rules[3], data)
        counts['binary_sid'] += number
    return data


def collect(folder, roots):
    """다섯 파일을 검증하며 원래 차례와 자식 주소록을 보존한다."""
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
    """링크는 끝 대상의 기록 주소만 공유한다."""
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
    """팀원 files.cpp fold 와 같은 방향으로 ASCII만 접는다."""
    return text.translate(ASCII_FOLD)


def order(text):
    """접은 UTF-16 코드 단위 차례의 열쇠를 만든다."""
    return ascii_fold(text).encode('utf-16-be')


def vmware_text(text):
    """원본 이름 한 칸에 회사 글자가 있는지 검사한다."""
    return any(needle in ascii_fold(text) for needle in VMWARE_TEXT)


def vmware_data(data):
    """종류와 바이트 정렬을 가리지 않고 원본 데이터를 검사한다."""
    lowered = data.lower()
    return any(needle in lowered for needle in VMWARE_BYTES)


def vmware_tag_text(text):
    """회사 글자 다음 이름표 차례로 글을 판정한다."""
    if vmware_text(text):
        return 'vmware_value'
    return next((name for name, pattern, _ in VMWARE_PATTERNS if pattern.search(text)), None)


def vmware_decoded(data):
    """짝수·홀수 자리의 UTF-16LE 글을 한 번씩 푼다."""
    return tuple(data[pos:pos + (len(data) - pos) // 2 * 2].decode('utf-16-le', 'replace')
                 for pos in (0, 1))


def vmware_tag_data(data, tag, raw=True, decoded=None):
    """한 무리의 글·바이트와 선택한 날 MAC 앞 셋을 검사한다."""
    name, pattern, binary = tag
    texts = vmware_decoded(data) if decoded is None else decoded
    return (any(pattern.search(text) for text in texts) or binary.search(data) is not None
            or (raw and name == 'vmware_mac' and b'\x00\x0c\x29' in data))


def vmware_value_data(name, raw):
    """무리마다 값 이름 또는 원본 데이터를 판정한다."""
    if vmware_text(name) or vmware_data(raw):
        return 'vmware_value'
    decoded = vmware_decoded(raw)
    return next((tag[0] for tag in VMWARE_PATTERNS
                 if tag[1].search(name) or vmware_tag_data(raw, tag, decoded=decoded)), None)


def vmware_items(entry):
    """V02 B: 혼합 REG_SZ 쉼표 목록의 맞는 칸만 뺀다."""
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
    """칸만 뺄 값은 남기고 나머지는 원본 값으로 판정한다."""
    if vmware_items(entry):
        return None
    return vmware_value_data(entry['name'], bytes.fromhex(entry['hex']))


def kd_debug(path, entry):
    """KD 서비스 값은 통째로, 부팅 옵션은 검증한 KD 토큰만 뺀다."""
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
    """결과 전체의 회사 글자와 다섯 이름표를 검사한다."""
    if any(needle in blob.lower() for needle in VMWARE_BYTES):
        raise SnapshotError('vmware_remaining')
    decoded = vmware_decoded(blob)
    # 구조 숫자에도 우연히 나타나는 날 바이트 00 0C 29 는 끝 검사에서 뺀다.
    if any(vmware_tag_data(blob, tag, raw=False, decoded=decoded) for tag in VMWARE_PATTERNS):
        raise SnapshotError('vmware_remaining')


def excluded_row(rule, kind, path, name, keys, values, rules):
    """제외 목록의 식별값 치환은 스냅숏 통계와 따로 센다."""
    counts = collections.Counter()
    return [rule, kind, mask_drops(replace_text(path, rules, counts), rules),
            mask_drops(replace_text(name, rules, counts), rules), keys, values]


def filter_vmware(rows, index, children, objects, roots, rules):
    """D120: 부모 먼저인 원본 차례를 보존하며 키 하위를 통째로 뺀다."""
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
    """V02 A: 남은 하위를 먼저 세고 말단 껍데기를 한 번만 뺀다."""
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
    """drop 대상으로 가는 별칭도 빼고 VMware 링크는 멈춘다."""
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
    """팀원과 같은 ASCII 접기로 겹침을 검사할 이름을 만든다."""
    name = replace_text(obj['key'].rsplit('\\', 1)[-1], rules, counts)
    if not name or '\\' in name:
        raise SnapshotError('invalid_child_name')
    return name


def filtered_value(entry, path, rules, excluded):
    """VMware 값, KD, identity drop, VMware 목록 칸 순서로 적용한다."""
    # D120, V01 B·D: 원본 검사, 여러 줄도 값 통째로 제외한다.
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
    """원본 흔적과 바꾼 뒤 남는 이진 식별값을 빼고 기록한다."""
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
    """자식 이름과 나중에 채울 기록 위치를 붙인다."""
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
    """기록을 한 번만 만들고 하위 위치 칸을 나중에 채운다."""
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
    """길이 앞붙임 UTF-16LE."""
    blob = text.encode('utf-16-le', 'surrogatepass')
    return struct.pack('<I', len(blob)) + blob


def leak_counts(blob, identity, rules):
    """전체 결과에서 원문 종류별 누출만 센다. 우리 값과 같은 자리는 제외한다."""
    # 짧은 VM 이름이 우리 이름 일부인 경우, 우리 값 전체를 지운 사본에서 센다.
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
    """묶음 → 결정적 바이트와 값 없는 통계."""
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
    """제외 목록과 늘 출력할 제외 통계를 만든다."""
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
    """다섯 무리와 껍데기의 통계를 0이어도 만든다."""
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
    """두 출력의 식별값 누출을 쓰기 전에 검사한다."""
    leaks = leak_counts(blob, identity, rules)
    excluded_leaks = leak_counts(excluded, identity, rules)
    kinds = sorted(k for k in leaks.keys() | excluded_leaks.keys()
                   if leaks.get(k, 0) or excluded_leaks.get(k, 0))
    if kinds:
        raise SnapshotError('identity_remaining: ' + ','.join(kinds))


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


def same_file(path, blob):
    """출력 파일이 있고 바이트가 같은지 읽기만 한다."""
    if not os.path.isfile(path):
        return False
    with open(path, 'rb') as handle:
        return handle.read() == blob


def cmd_build(args):
    """검사한 두 파일을 쓰거나 비교하고 값 없는 통계만 출력한다."""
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
    """오류 원문은 내보내지 않고 종류만 알린다."""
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
