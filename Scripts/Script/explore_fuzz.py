#!/usr/bin/env python3
"""기준 로그의 접근에 연산자를 무작위로 걸고 대기열·에너지로 탐색 정책을 키운다 (팔 C · D).

python3 -B Script/explore_fuzz.py --arm pfuzzer|ours --round 90 --emulator E [--cap 64 --wave 4 --seed 0]
계획 = _workspace/00_planner/BR06_explore-fuzz.md "b" · 지시서 _workspace/01_coder/BR06_explore-fuzz.md "b 드라이버".
고리 (대기열 · 중요도 · 에너지 · 되돌아가기) 는 PFUZZER 논문 글로만 다시 세웠다 (D197 — 그쪽 코드 · API 목록 안 씀).
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
계획 = _workspace/00_planner/CD01_sample-asked.md (X10e).
계획 = _workspace/00_planner/CD03_mutant-policy.md (X7c).
계획 = _workspace/00_planner/CK01_image-dir-driver.md (X6c).
계획 = _workspace/00_planner/CK02_clock-rate.md (X9b).
계획 = _workspace/00_planner/CK03_image-path.md (D365).
계획 = _workspace/00_planner/CK04_cpuid-hypervisor.md (X9c).
"""
import sys

sys.dont_write_bytecode = True

import argparse
import collections
import concurrent.futures
import json
import os
import random
import re
import string

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import explore_drive as ed
import explore_eval
import round_classify as rc
import round_runner

# [추측] 도구 규칙 — BR06 (R-6 A): 팔 C = pfuzzer, 팔 D = ours, 정책 id 앞 글자.
ARM_PREFIX = {"pfuzzer": "c", "ours": "d"}
# 바꾸는 대답 표 — Src/nt/ExplorePolicy.cpp 그대로 옮김 (새 값 0, 상태 값 Src/nt/NtStatus.h:26 · :29 · :30).
FAIL_STATUSES = {
    "NtOpenKey": (0xC0000034,),                             # Src/nt/ExplorePolicy.cpp:58 ~ :60 · :88
    "NtOpenKeyEx": (0xC0000034,),                           # Src/nt/ExplorePolicy.cpp:58 ~ :60 · :89
    "NtQueryAttributesFile": (0xC0000034, 0xC000003A),      # Src/nt/ExplorePolicy.cpp:61 ~ :64 · :90
    "NtOpenFile": (0xC0000034, 0xC000003A, 0xC0000022),     # Src/nt/ExplorePolicy.cpp:65 ~ :69 · :91
    "NtCreateFile": (0xC0000034, 0xC000003A, 0xC0000022),   # Src/nt/ExplorePolicy.cpp:70 ~ :74 · :92
}
# Src/nt/ExplorePolicy.cpp:18 ~ :31 열둘에서 지금 대답 0x412 (Src/nt/TeamSyscall.cpp _SetTeamSystemInfo, D49) 를 뺀 열하나.
LOCALES = (0x0401, 0x0407, 0x0409, 0x040C, 0x0411, 0x0416, 0x0419, 0x041F, 0x0422, 0x0804, 0x0C0A)
SUB_SYSCALLS = ("NtQueryDefaultLocale", "NtQueryInstallUILanguage")  # Src/nt/ExplorePolicy.cpp:34 ~ :37
SUCCEED_FILE = ("NtOpenFile", "NtCreateFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile")  # :97 ~ :102
SUCCEED_KEY = ("NtOpenKey", "NtOpenKeyEx")                  # Src/nt/ExplorePolicy.cpp:112 ~ :115
SUCCEED_VALUE = ("NtQueryValueKey",)                        # Src/nt/ExplorePolicy.cpp:116 ~ :118
SUCCEED_MUTANT = ("NtCreateMutant", "NtOpenMutant")  # Src/nt/ExplorePolicy.cpp arrExploreSucceedMutant
TARGET_SYSCALLS = frozenset((*FAIL_STATUSES, *SUB_SYSCALLS, *SUCCEED_FILE, *SUCCEED_KEY, *SUCCEED_VALUE, *SUCCEED_MUTANT))
# [추측] 도구 규칙 — X7c (CD03): 계획 부모 조건과 세션 1 뿌리.
MUTANT_ROOT = "\\Sessions\\1\\BaseNamedObjects\\"
# [정적] objdump KernelBase (sha becad014…) CreateMutexExW +0x9a
# [정적] ms/disassemble/ntoskrnl/ObpInsertOrLocateNamedObject.asm +0x36e ~ +0x374, +0x54f
OBJ_OPENIF = 0x80
VALUE_TYPES = ("0x1", "0x4")  # Src/nt/ExplorePolicy.cpp:346 ~ :366 REG_SZ · REG_DWORD
MISSING = (0xC0000034, 0xC000003A)  # 계획 표 succeed 열 (부모에서 없음 두 상태)
# [정적] semantics NtCreateFile:53 args[7] CreateDisposition · :54 args[8] CreateOptions · :86 FILE_DIRECTORY_FILE 0x1.
# [정적] semantics NtOpenFile:46 args[5] OpenOptions (CreateOptions와 같은 비트).
DIRECTORY_ARGS = {"NtOpenFile": 5, "NtCreateFile": 8}
FILE_DIRECTORY_FILE = 0x1
CONDITION = ("NtCreateFile", 7, 1)  # Src/nt/ExplorePolicy.cpp:92 (true, 7, 1) · Src/nt/Syscall.cpp:1134 ~ :1141
# Src/nt/Syscall.cpp:826 ~ :831 out 칸 이름 (FileHandle · KeyHandle).
OPEN_HANDLES = {"NtCreateFile": "FileHandle", "NtOpenFile": "FileHandle", "NtOpenKey": "KeyHandle",
                "NtOpenKeyEx": "KeyHandle", "NtCreateKey": "KeyHandle"}
OPPOSITE = {"fail": "succeed", "succeed": "fail"}
# [추측] 도구 규칙 — BR06 (R-6 B): 논문에 수가 없는 값은 우리 값, C · D 같음.
START_ENERGY, TOP_ENERGY, REST_ENERGY, REFILL_ENERGY = 8, 8, 4, 4
TOP_COUNT, TOP_SCALE, REST_SCALE = 2, 2, 0.5
SIGNIFICANCE = (100, 10, 1)  # 항목 · 질문 · 블록 (w1 > w2 > w3)
EXPECTED_RULES = 2           # 접근마다 확률 min(1, 2·w/Σw)
DRIVE_KEYS = ("emulator_sha256", "api", "timeout", "mem", "log_max")
FUZZ_COLUMNS = ("set", "sha256", "policy", "parent", "epoch", "wave", "rules", "ops", "rejected",
                "new_queries", "new_items", "new_blocks", "kept", "significance")
FUZZ_SAMPLE_COLUMNS = ("set", "sha256", "base", "accesses", "runs", "kept", "epochs", "refills", "near")
NOVELTY = ("queries", "items", "blocks")
FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# [추측] 도구 규칙 — X10e (CD01): 샘플 호출자·가까움·fan 무게·다 뒤집기·중복 다시 뽑기.
SAMPLE_CALLERS = ("exe", "anon")
NEAR_FAN = 3
FAN_SINGLE_SCALE, FAN_NEAR_SCALE, FAN_OTHER_SCALE = 4, 2, 1
FLIP_LIMIT, PICK_RETRIES = 16, 8
# Src/nt/ExplorePolicy.cpp:449 ~ :453 철자 그대로 — identity 정책 (D169) · [수집] reg-users disk/tree.csv (엔진 줄 태그)
IMAGE_DIRS = ("C:\\Users\\acl11\\AppData\\Roaming", "C:\\Users\\acl11\\AppData\\Local\\Temp", "C:\\ProgramData")
# Src/nt/Process.cpp:787 PROCESS_IMAGE_GUEST_DIRECTORY (정책 없을 때 exe 폴더)
IMAGE_DIR_BASE = "C:\\Users\\acl11\\Desktop"
# [추측] 도구 규칙 — X6c (CK01): 자기 exe 경로 묻기 (FullDllName = ImagePathName [정적] run19 · [관찰] run44 — CD04 꼴)
IMAGE_DIR_APIS = ("GetModuleFileNameA", "GetModuleFileNameW")
# [추측] 도구 규칙 — X6c (CK01): 팔 D 무게 = .exe 와 같음
IMAGE_DIR_WEIGHT = 5
# [추측] 도구 규칙 — X6c (CK01): exe 폴더 접근은 빈 syscall·대상 하나로 센다.
IMAGE_DIR_KEY = ("", "")
OPERATORS = ("fail", "sub", "succeed", "image_dir", "clock", "image_path", "cpuid")  # Src/nt/ExplorePolicy.h EXPLORE_OP_FAIL · SUB · SUCCEED · IMAGE_DIR · CLOCK · IMAGE_PATH · CPUID
# Src/nt/ApiTrace.cpp:97 ~ :104 · :251 ~ :258
IMAGE_PATH_APIS = ("CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW", "MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW")
# [추측] 도구 규칙 — D365 (CK03): 후보는 앞 셋, 독립 추첨으로 절반, 길이는 엔진과 같은 상한.
IMAGE_PATH_LIMIT = 3
IMAGE_PATH_SHARE = 0.5
IMAGE_PATH_MAX = 259
PATH_TABLE_ROOT = "C:\\WINDOWS"  # AddressSpace.h KUSD_NT_SYSTEM_ROOT
PATH_TABLE_SYSTEM32 = PATH_TABLE_ROOT + "\\System32"  # SystemDll.cpp _FillSystemDirectoryRow
# Io.h SYSTEM_LANGUAGE_DIRECTORY_NAMES · SYSTEM_ROOT_SUBDIRECTORY_NAMES · SYSTEM32_SUBDIRECTORY_NAMES · SYSTEM_ROOT_SUBTREE_NAMES (철자·차례 그대로)
PATH_TABLE_LANGUAGES = ("ko-KR", "en-US")
PATH_TABLE_ROOT_DIRS = ("Globalization\\Sorting", "SystemResources", "Microsoft.NET\\Framework64\\v4.0.30319",
                        "Microsoft.NET\\Framework\\v4.0.30319", "SysWOW64", "Globalization\\ICU", "apppatch", "Fonts", "Registration")
PATH_TABLE_SYSTEM32_DIRS = ("wbem", "WindowsPowerShell\\v1.0")
PATH_TABLE_SUBTREES = ("Microsoft.NET\\assembly", "Microsoft.NET\\Framework64\\v4.0.30319",
                       "System32\\wbem", "System32\\WindowsPowerShell\\v1.0", "WinSxS")
CLOCK_RATES = ("0xa", "0x64", "0x3e8")  # Src/nt/ExplorePolicy.cpp arrExploreClockRates 철자 그대로 — identity 정책 (D169) · main D368
# [추측] 도구 규칙 — X9b (CK02): 은퇴한 샘플이 직접 시간을 묻거나 잠드는 API.
TIME_APIS = ("GetTickCount", "GetTickCount64", "QueryPerformanceCounter", "GetSystemTimeAsFileTime",
             "GetSystemTimePreciseAsFileTime", "GetSystemTime", "GetLocalTime", "timeGetTime", "Sleep", "SleepEx")
# [추측] 도구 규칙 — X9b (CK02): 시간 질문이 있는 부모의 자식 절반에 독립 추첨으로 clock을 붙인다.
CLOCK_SHARE = 0.5
CPUID_VALUES = ("0x0",)  # Src/nt/ExplorePolicy.cpp arrExploreCpuidHypervisorBits 철자 그대로 — identity 정책 (D169) · main D378
# [추측] 도구 규칙 — X9c (CK04): 잎 1 을 물은 부모의 자식 절반에 독립 추첨으로 cpuid 를 붙인다.
CPUID_SHARE = 0.5
# Src/nt/SetupMeasure.cpp _NoteCpuidExe 줄 꼴 (exe · anon 만 씀)
CPUID_EXE_RE = re.compile(rb"\bCpuidExe pid=0x[0-9a-f]+ rip=(0x[0-9a-f]+) leaf=0x1\b")


def fold(text):
    """ASCII 대문자만 소문자로 바꾼다 (Src/nt/ExplorePolicy.cpp:140 ~ :146)."""
    return text.translate(FOLD)


# [추측] 도구 규칙 — X6c (CK01): 폴더 자체와 바로 아래 이름만 기준 폴더로 접는다.
def fold_image_dir(text, world):
    """선택한 exe 폴더와 한 단계 경로를 Desktop으로 접고 나머지 철자는 보존한다."""
    for prefix in ("\\??\\", ""):
        head = prefix + world
        if fold(text).startswith(fold(head)):
            rest = text[len(head):]
            if not rest or (rest[:1] == "\\" and "\\" not in rest[1:]):
                return prefix + IMAGE_DIR_BASE + rest
    return text


# [추측] 도구 규칙 — D365 (CK03): 엔진과 같은 경로 꼴과 경로 표 충돌 검사.
def image_path_ok(path):
    """첫 exe 경로로 쓸 수 있는 ASCII 절대 경로인지 검사한다."""
    if not isinstance(path, str) or len(path) > IMAGE_PATH_MAX or not path.startswith("C:\\"):
        return False
    if any(not 0x20 <= ord(char) <= 0x7e or char in '/:*?"<>|' for char in path[2:]):
        return False
    parts = path[3:].split("\\")
    if len(parts) < 2 or any(part in ("", ".", "..") for part in parts):
        return False
    parent = fold(path[:path.rfind("\\")])
    rows = [PATH_TABLE_SYSTEM32]
    rows += [PATH_TABLE_SYSTEM32 + "\\" + name for name in PATH_TABLE_LANGUAGES + PATH_TABLE_SYSTEM32_DIRS]
    rows += [PATH_TABLE_ROOT + "\\" + name for name in PATH_TABLE_ROOT_DIRS]
    if parent in map(fold, rows):
        return False
    trees = [fold(PATH_TABLE_ROOT + "\\" + name) for name in PATH_TABLE_SUBTREES]
    return not any(parent == tree or parent.startswith(tree + "\\") for tree in trees)


# [추측] 도구 규칙 — D365 (CK03): exe 전체 이름은 기준 이름으로, 부모와 바로 아래 경로는 옛 접기로 맞춘다.
def fold_image_path(text, world, exe_name):
    """바뀐 exe 경로와 부모를 기준 실행의 이름과 폴더로 접는다."""
    for prefix in ("\\??\\", ""):
        if fold(text) == fold(prefix + world):
            return prefix + IMAGE_DIR_BASE + "\\" + exe_name
    return fold_image_dir(text, world[:world.rfind("\\")])


# [추측] 도구 규칙 — D365 (CK03): image_path면 이름까지 접고, 옛 부름은 폴더만 접는다.
def fold_image_event(event, world, exe_name=None):
    """집계용 경로 칸만 접으며 바뀐 칸이 없으면 원래 사건을 낸다."""
    changed = {}
    for field in ("obj_name", "value_name", "path"):
        value = event.get(field)
        if isinstance(value, str):
            folded = fold_image_path(value, world, exe_name) if exe_name else fold_image_dir(value, world)
            if folded != value:
                changed[field] = folded
    texts = event.get("texts")
    if isinstance(texts, dict):
        folded = {key: (fold_image_path(value, world, exe_name) if exe_name else fold_image_dir(value, world)) if isinstance(value, str) else value
                  for key, value in texts.items()}
        if folded != texts:
            changed["texts"] = folded
    return dict(event, **changed) if changed else event


# [추측] 도구 규칙 — D365 (CK03): exe 블록 줄 끝의 정확한 파일 이름만 기준 이름으로 맞춘다.
def fold_image_blocks(blocks, world, exe_name):
    """exe 블록의 파일 이름을 기준 실행 이름으로 접는다."""
    if blocks is None:
        return None
    name, replacement = world.rsplit("\\", 1)[-1].encode("ascii"), exe_name.encode("ascii")
    result = set()
    for line in blocks:
        parts = line.split(b" ", 2)
        if len(parts) == 3 and parts[0] == b"exe" and parts[1].startswith(b"+0x") and parts[2] == name:
            line = b" ".join(parts[:2] + [replacement])
        result.add(line)
    return result


def tail_matches(target, world):
    """절대 대상은 같아야 하고 상대 대상은 역슬래시 경계 뒤 꼬리여야 한다."""
    folded, target = fold(world), fold(target)
    return folded == target if target.startswith("\\") else folded.endswith("\\" + target)


def is_file_world(target, world):
    """Src/nt/ExplorePolicy.cpp:151 ~ :161 _IsExploreWorld를 그대로 옮긴다."""
    return fold(world).startswith("\\??\\c:\\") and bool(target) and tail_matches(target, world)


def is_registry_world(world):
    """Src/nt/ExplorePolicy.cpp:167 ~ :180 _IsExploreRegistryWorld를 그대로 옮긴다."""
    folded = fold(world)
    if not folded.startswith(("\\registry\\machine\\", "\\registry\\user\\")):
        return False
    return not folded.endswith("\\") and "\\\\" not in folded and folded.count("\\") >= 4


def is_key_world(target, world):
    """Src/nt/ExplorePolicy.cpp:185 ~ :197 _IsExploreKeyWorld를 그대로 옮긴다."""
    target = target.rstrip("\\")
    return bool(target) and is_registry_world(world) and tail_matches(target, world)


def nt_success(event):
    """[문서] MS-ERREF 2.3 — 성공·알림 상태 (0x80000000 아래) 인지 본다."""
    status = rc.parse_hex(event.get("status"))
    return status is not None and status < 0x80000000


def is_mutant_world(target, world):
    """엔진과 같은 세션 1 뿌리·이름·대상 끝 조건을 검사한다 (CD03, X7c)."""
    return (bool(target) and fold(world).startswith(fold(MUTANT_ROOT))
            and len(world) > len(MUTANT_ROOT) and tail_matches(target, world))


def argument(event, index):
    """인자 하나를 정수로 읽고 없으면 None을 낸다."""
    args = event.get("args")
    return rc.parse_hex(args[index]) if isinstance(args, list) and len(args) > index else None


def access_target(event, name):
    """Src/nt/Syscall.cpp:1179 ~ :1191 차례 (sub 빈 글 · OA 이름 · 값 이름) 로 대상 글을 낸다."""
    if name in SUB_SYSCALLS:
        return ""
    return rc.text_field(event, "value_name" if name in SUCCEED_VALUE else "obj_name")


def counted(event, name):
    """조건 줄 syscall은 인자 아래 32 비트가 맞는 부름만 센다."""
    if name != CONDITION[0]:
        return True
    value = argument(event, CONDITION[1])
    return value is not None and value & 0xFFFFFFFF == CONDITION[2]


# [추측] 도구 규칙 — BR06: 상대 이름은 obj_root 핸들 경로 (끝 역슬래시 뗌) 뒤에 붙인다. 못 풀면 None.
def resolve(event, text, table):
    """절대 이름은 그대로, 상대 이름은 부모 핸들 경로에 이어 낸다."""
    if text.startswith("\\"):
        return text
    root = rc.parse_hex(event.get("obj_root"))
    parent = table.get(root) if root not in (None, 0) else None
    return None if parent is None else parent.rstrip("\\") + "\\" + text


def target_path(event, name, target, table):
    """파일·키는 풀린 경로, 값은 키 핸들 경로를 낸다 (키 경로 끝 역슬래시 뗌)."""
    if name in SUCCEED_VALUE:
        return table.get(argument(event, 0))  # [정적] semantics NtQueryValueKey:37 KeyHandle = args[0]
    if name in SUB_SYSCALLS:
        return None
    if name in SUCCEED_MUTANT:
        return target if target.startswith("\\") else MUTANT_ROOT + target
    path = resolve(event, target, table)
    return path.rstrip("\\") if path is not None and name in SUCCEED_KEY else path


def is_directory(event, name):
    """열기 옵션에 FILE_DIRECTORY_FILE이 켜졌는지 본다."""
    value = argument(event, DIRECTORY_ARGS[name]) if name in DIRECTORY_ARGS else None
    return value is not None and bool(value & FILE_DIRECTORY_FILE)


def succeed_choice(event, name, target, path):
    """세계 검사를 지나는 억지 성공 후보 하나를 내거나 None을 낸다."""
    if path is None:
        return None
    if name in SUCCEED_FILE and is_file_world(target, path) and not is_directory(event, name):
        return ("succeed", (), "world", (path,))
    if name in SUCCEED_KEY and is_key_world(target, path):
        return ("succeed", (), "world", (path,))
    if name in SUCCEED_MUTANT and is_mutant_world(target, path):
        return ("succeed", (), "world", (path,))
    if name in SUCCEED_VALUE and is_registry_world(path):
        return ("succeed", (("world", path),), "type", VALUE_TYPES)
    return None


def succeed_parent(event, name, status):
    """[추측] 도구 규칙 — X7c (CD03): 만들기는 새로 만든 부모와 OPENIF, 나머지는 없음 상태."""
    if name == "NtCreateMutant":
        attributes = rc.parse_hex(event.get("obj_attr"))
        return status == 0 and attributes is not None and bool(attributes & OBJ_OPENIF)
    return status in MISSING


# [추측] 도구 규칙 — BR06: 후보 = (연산자, 고정 칸, 고를 칸, 값 목록). fail · sub = 부모 성공, succeed = 부모 없음.
def operator_choices(event, name, target, path):
    """부모 대답에서 OS가 낼 수 있는 연산자 후보를 표대로 낸다."""
    status, success, choices = rc.parse_hex(event.get("status")), nt_success(event), []
    if name in FAIL_STATUSES and success:
        choices.append(("fail", (), "status", tuple(f"0x{value:08x}" for value in FAIL_STATUSES[name])))
    if name in SUB_SYSCALLS and success:
        choices.append(("sub", (), "value", tuple(f"0x{value:04x}" for value in LOCALES)))
    succeed = succeed_choice(event, name, target, path) if succeed_parent(event, name, status) else None
    if succeed is not None:
        choices.append(succeed)
    return choices


# [추측] 도구 규칙 — BR06 (05 394 ① 새 항목률 차례): 팔 D 파일 넷만, 그 밖 1.
def target_weight(name, target, path):
    """대상 경로의 끝·자리로 무게를 낸다."""
    if name not in SUCCEED_FILE:
        return 1
    text = (path or target).lower()
    if text.endswith((".dll", ".mui", ".nls")):
        return 0
    if text.endswith(".exe"):
        return 5
    return 3 if text.startswith("\\??\\c:\\") and not text.startswith("\\??\\c:\\windows\\") else 1


def conflicts(choice, target, taken):
    """같은 소문자 대상에 반대 연산자 (fail ↔ succeed) 가 이미 걸렸는지 본다."""
    other = OPPOSITE.get(choice[0])
    return other is not None and (other, target.lower()) in taken


def make_access(event, name, target, nth, table, prefix, taken):
    """첫 적격 줄 하나를 연산자 후보·무게가 있는 접근으로 만들거나 None을 낸다."""
    path = target_path(event, name, target, table)
    choices = [choice for choice in operator_choices(event, name, target, path)
               if prefix == "c" or not conflicts(choice, target, taken)]
    weight = 1 if prefix == "c" else target_weight(name, target, path)
    if not choices or weight == 0:
        return None
    return dict(syscall=name, target=target, nth=nth, weight=weight, choices=choices,
                seq=event.get("seq"), pid=event.get("pid"))


class FuzzScan:
    """정책 실행 로그를 한 번 읽어 접근·질문·항목·핸들 표를 모은다."""

    def __init__(self, rules, prefix, asked=False, exe_name=None):
        """부모 규칙의 (syscall, 대상) 과 연산자 표지를 준비한다."""
        self.prefix, self.items = prefix, explore_eval.ItemScan()
        self.queries, self.accesses, self.handles = set(), [], {}
        self.counts, self.done, self.retired = collections.Counter(), set(), set()
        self.ruled = {(rule["syscall"], rule["target"]) for rule in rules}
        self.taken = {(rule["op"], rule["target"].lower()) for rule in rules}
        self.asked, self.stacks, self.sites = asked, {}, collections.defaultdict(set)
        self.site_api = {}
        self.image_dir = next((rule.get("world") for rule in rules if rule.get("op") == "image_dir"), None)
        self.image_path = next((rule.get("world") for rule in rules if rule.get("op") == "image_path"), None)
        self.exe_name, self.root_path, self.self_copy = exe_name, None, []
        self.root, self.root_base = None, None
        self.image_dir_done, self.root_map_seen = False, False
        self.time = None

    # [추측] 도구 규칙 — X9b (CK02): 자식도 같은 시계를 쓰므로 은퇴한 모든 pid를 본다.
    def note_time(self, event):
        """샘플이 직접 시간을 물은 첫 API 호출 번호를 기억한다."""
        if (self.time is None and "chain" not in event
                and (event.get("fn") or "").endswith(tuple("!" + name for name in TIME_APIS))
                and event.get("caller") in SAMPLE_CALLERS and event.get("pid") in self.retired):
            self.time = event.get("seq")

    def note_root(self, event):
        """처음 나온 pid와 첫 이미지 매핑의 exe 기준 주소를 기억한다."""
        if self.root is None and event.get("pid") is not None:
            self.root = event["pid"]
        if event.get("ev") == "image_map" and not self.root_map_seen:
            self.root_map_seen = True
            self.root_base = rc.parse_hex(event.get("base"))
            self.root_path = event.get("path")

    # [추측] 도구 규칙 — X6c (CK01): 은퇴한 뿌리 샘플의 자기 exe 경로 질문을 한 번만 후보로 낸다.
    def note_image_dir(self, event):
        """뿌리 exe의 경로를 직접 묻는 API 호출이면 폴더 변경 접근을 더한다."""
        pid, seq, handle = event.get("pid"), event.get("seq"), argument(event, 0)
        if (self.image_path is not None or self.image_dir is not None or self.image_dir_done or "chain" in event
                or not (event.get("fn") or "").endswith(tuple("!" + name for name in IMAGE_DIR_APIS))
                or event.get("caller") not in SAMPLE_CALLERS or pid != self.root or pid not in self.retired
                or handle is None or not (handle == 0 or handle == self.root_base)):
            return
        self.image_dir_done = True
        access = dict(syscall="", target="", nth=0, weight=1 if self.prefix == "c" else IMAGE_DIR_WEIGHT,
                      choices=[("image_dir", (), "world", IMAGE_DIRS)], seq=seq, pid=pid)
        self.sites[seq].add(IMAGE_DIR_KEY)
        self.site_api[seq] = event.get("caller"), event.get("fn")
        self.append_access(access, seq)

    # [추측] 도구 규칙 — D365 (CK03): 값 출처 = 그 샘플 기본 실행 로그 (D365).
    def note_self_copy(self, event):
        """은퇴한 샘플이 자기 exe를 복사하거나 옮기려 한 대상을 모은다."""
        if (len(self.self_copy) >= IMAGE_PATH_LIMIT or "chain" in event
                or not (event.get("fn") or "").endswith(tuple("!" + name for name in IMAGE_PATH_APIS))
                or event.get("caller") not in SAMPLE_CALLERS or event.get("pid") not in self.retired):
            return
        texts = event.get("texts")
        if not isinstance(texts, dict):
            return
        source, target = texts.get("lpExistingFileName"), texts.get("lpNewFileName")
        if (isinstance(source, str) and isinstance(target, str) and isinstance(self.root_path, str)
                and fold(source) == fold(self.root_path) and image_path_ok(target)
                and fold(target) != fold(source) and target not in self.self_copy):
            self.self_copy.append(target)

    # Src/EventLog.cpp:489-556 seq·caller·chain·call, pid·tid :36-47.
    # Src/EventLog.cpp:676-687 api_call fn · caller
    # [추측] 도구 규칙 — 514 (D463): 질문 자리의 바깥 API와 호출자를 보존한다.
    def note_api(self, event):
        """스레드별 API 머리를 쌓고 바깥 반환이면 그 위 호출까지 꺼낸다."""
        stack = self.stacks.setdefault((event.get("pid"), event.get("tid")), [])
        if event.get("ev") == "api_call" and "chain" not in event:
            stack.append((event.get("seq"), event.get("caller"), event.get("fn")))
        elif event.get("ev") == "api_ret":
            for index in range(len(stack) - 1, -1, -1):
                if stack[index][0] == event.get("call"):
                    del stack[index:]
                    break

    def asked_site(self, event, key):
        """샘플이 부른 질문을 호출 자리 집합에 넣고 자리를 낸다."""
        stack = self.stacks.get((event.get("pid"), event.get("tid")), [])
        if not stack or stack[-1][1] not in SAMPLE_CALLERS:
            return None
        site = stack[-1][0]
        self.site_api[site] = stack[-1][1:]
        self.sites[site].add(key)
        return site

    def finish(self):
        """샘플 호출 자리마다 본 질문 수와 팔 D 무게를 마무리한다."""
        if not self.asked:
            return
        for access in self.accesses:
            access["caller"], access["api_fn"] = self.site_api.get(access["site"], (None, None))
            fan = access["fan"] = len(self.sites[access["site"]])
            if self.prefix == "d":
                access["weight"] *= (FAN_SINGLE_SCALE if fan == 1 else
                                     FAN_NEAR_SCALE if fan <= NEAR_FAN else FAN_OTHER_SCALE)

    # Script/explore_drive.py:75 ~ :103 scan_candidates와 같은 은퇴 판정.
    def feed(self, event):
        """은퇴 표지, 항목, 질문, 접근, 핸들 표 차례로 먹인다."""
        self.note_root(event)
        pid, kind, name = event.get("pid"), event.get("ev"), event.get("name")
        if self.asked and kind in ("api_call", "api_ret"):
            self.note_api(event)
            if kind == "api_call":
                self.note_image_dir(event)
                self.note_time(event)
                self.note_self_copy(event)
        if kind == "phase" and event.get("fn") == ed.RETIRE_FN and pid is not None:
            self.retired.add(pid)
        view = (fold_image_event(event, self.image_path, self.exe_name) if self.image_path and self.exe_name
                else fold_image_event(event, self.image_dir) if self.image_dir else event)
        self.items.feed(view)
        if kind != "syscall":
            return
        explore = event.get("by") == "explore"
        text = rc.text_field(view, "obj_name") or rc.text_field(view, "value_name")
        if text and not explore:
            self.queries.add((name, text, nt_success(event)))
        if name in TARGET_SYSCALLS:
            self.note_access(event, name, explore)
        self.note_handle(event, name)

    # Src/nt/ExplorePolicy.cpp:524 ~ :545 본 수 (은퇴 앞 · 32 비트 포함) · Src/nt/Syscall.cpp:1198 ~ :1202 적격.
    def note_access(self, event, name, explore):
        """(syscall, 대상) 본 수를 세고 첫 적격 줄만 접근으로 만든다."""
        target = access_target(event, name)
        if target is None or not counted(event, name):
            return
        key, pid = (name, target), event.get("pid")
        self.counts[key] += 1
        if pid not in self.retired:
            return
        site = self.asked_site(event, key) if self.asked else None
        if (self.asked and site is None) or key in self.done:
            return
        self.done.add(key)
        if explore or key in self.ruled or not (name in SUB_SYSCALLS or ed.usable_target(target)):
            return
        access = make_access(event, name, target, self.counts[key], self.handles.get(pid, {}), self.prefix, self.taken)
        if access is not None:
            self.append_access(access, site)

    def append_access(self, access, site):
        """샘플 호출 접근에 자리와 .local 성공 제외를 적용한다."""
        if self.asked:
            access["site"] = site
            if fold(access["target"]).rstrip("\\").endswith(".local"):
                access["choices"] = [choice for choice in access["choices"] if choice[0] != "succeed"]
            if not access["choices"]:
                return
        self.accesses.append(access)

    def note_handle(self, event, name):
        """성공한 열기의 out 핸들에 풀린 경로를 덮어쓴다 (탐색 줄도 진짜로 열린 핸들)."""
        field, out = OPEN_HANDLES.get(name), event.get("out")
        if field is None or not isinstance(out, dict) or not nt_success(event):
            return
        handle, text = rc.parse_hex(out.get(field)), rc.text_field(event, "obj_name")
        if handle is None or text is None:
            return
        table = self.handles.setdefault(event.get("pid"), {})
        path = resolve(event, text, table)
        table[handle] = path.rstrip("\\") if path is not None and field == "KeyHandle" else path


def events_missing(folder):
    """원문·싼 이벤트 로그가 모두 없는지 본다."""
    path = os.path.join(folder, "events.jsonl")
    return round_runner.box_file_size(path) is None and round_runner.box_file_size(path + ".zst") is None


def read_events(folder, rules, prefix, exe_name=None):
    """이벤트 로그를 한 번 읽어 스캐너를 내고 없거나 비거나 못 풀면 None을 낸다."""
    file = round_runner.open_box_log(os.path.join(folder, "events.jsonl"))
    if file is None:
        return None
    scan, count = FuzzScan(rules, prefix, asked=True, exe_name=exe_name), 0
    try:
        with file:
            for line in file:
                count += 1
                event = explore_eval.parse_event(line)
                if event is not None:
                    scan.feed(event)
    except (OSError, round_runner.LogUnpackError):
        return None
    scan.finish()
    return scan if count else None


def read_cpuid(folder):
    """진단 로그에서 exe·anon이 잎 1을 처음 물은 자리를 읽는다."""
    try:
        file = round_runner.open_box_log(os.path.join(folder, "diag.log"))
        if file is None:
            return None
        with file:
            for line in file:
                match = CPUID_EXE_RE.search(line)
                if match:
                    return match.group(1).decode("ascii")
    except (OSError, round_runner.LogUnpackError):
        return None
    return None


def scan_task(task):
    """정책 실행 하나의 meta·로그·블록을 읽어 접근과 새로움 재료를 낸다."""
    set_name, sha, folder, policy_id, rules, prefix = task
    result = dict(status="meta", rejected=0, accesses=[], queries=set(), items=set(), blocks=set(), time=None, self_copy=[], cpuid=None)
    meta, error = rc.load_meta(folder, sha, set_name)
    if error is not None:
        return result
    if not isinstance(meta.get("policy"), dict) or meta["policy"].get("id") != policy_id:
        return dict(result, status="policy")
    scan = read_events(folder, rules, prefix, exe_name=sha + ".exe")
    if scan is None:
        # Src/main.cpp:434 — 정책을 못 읽으면 로그를 열기 전에 이 줄을 쓰고 끝난다.
        text = round_runner.read_box_text(os.path.join(folder, "stderr.txt"), round_runner.STDERR_LIMIT)
        failed = events_missing(folder) and text is not None and "policy load failed" in text
        return dict(result, status="events", rejected=int(failed))
    blocks = explore_eval.read_blocks(folder)
    if scan.image_path:
        blocks = fold_image_blocks(blocks, scan.image_path, sha + ".exe")
    return dict(result, status="ok", accesses=scan.accesses, queries=scan.queries, items=scan.items.items(),
                blocks=blocks if blocks is not None else set(), time=scan.time, self_copy=scan.self_copy, cpuid=read_cpuid(folder))


def scan_many(tasks, jobs):
    """실행 읽기를 일꾼 수대로 돌려 작업 차례로 낸다."""
    if jobs == 1:
        return list(map(scan_task, tasks))
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(scan_task, tasks))


def significance(result):
    """그 실행의 고유 항목·질문·블록 수에 무게를 곱해 더한다."""
    return sum(weight * len(result[key]) for weight, key in zip(SIGNIFICANCE, ("items", "queries", "blocks")))


# [추측] 도구 규칙 — BR06 (R-6 B): 동전은 모두 먼저 · 뽑힌 것마다 연산자 · 값 (난수 부름 차례 고정).
def pick_rules(rng, accesses, prefix):
    """부모 접근마다 동전을 던져 새 규칙을 고르고, 하나도 안 뽑히면 무게대로 하나 고른다."""
    weights = [access["weight"] for access in accesses]
    total = sum(weights)
    coins = [rng.random() < min(1.0, EXPECTED_RULES * weight / total) for weight in weights]
    picked = [access for access, coin in zip(accesses, coins) if coin] or rng.choices(accesses, weights=weights)
    return rules_for_accesses(rng, picked, prefix)


def rules_for_accesses(rng, picked, prefix):
    """선택된 접근마다 충돌 검사 뒤 연산자와 값을 차례대로 뽑는다."""
    rules, taken = [], set()
    for access in picked:
        choices = [c for c in access["choices"] if prefix == "c" or not conflicts(c, access["target"], taken)]
        if not choices:
            continue
        op, fixed, field, values = rng.choice(choices)
        rule = dict(syscall=access["syscall"], target=access["target"], nth=access["nth"] if prefix == "c" else 0, op=op)
        rule.update(fixed)
        rule[field] = rng.choice(values)
        rules.append(rule)
        taken.add((op, access["target"].lower()))
    return rules


def rules_key(rules):
    """clock·image_path·cpuid를 빼고 규칙 순서에 관계없이 같은 정책을 나타낸다."""
    return tuple(sorted(json.dumps(rule, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                        for rule in rules if rule.get("op") not in ("clock", "image_path", "cpuid")))


def near_accesses(accesses):
    """가까운 호출 자리의 접근만 원래 차례로 고른다."""
    return [access for access in accesses if "fan" in access and access["fan"] <= NEAR_FAN]


class SampleFuzz:
    """샘플 하나의 대기열·에너지·본 집합과 자식 기록을 들고 있다."""

    def __init__(self, row, args, prefix, base):
        """기준 실행을 처음 정책으로 대기열에 넣고 본 집합을 기준으로 채운다."""
        self.row, self.prefix, self.cap, self.wave = row, prefix, args.cap, args.wave
        self.rng = random.Random(f"{args.seed}:{prefix}:{row['sha256']}")
        self.clock_rng = (None if "clock" in (getattr(args, "skip_op", None) or ())
                          else random.Random(f"{args.seed}:{prefix}:{row['sha256']}:clock"))
        self.image_path_rng = (None if "image_path" in (getattr(args, "skip_op", None) or ())
                               else random.Random(f"{args.seed}:{prefix}:{row['sha256']}:image_path"))
        self.cpuid_rng = (None if "cpuid" in (getattr(args, "skip_op", None) or ())
                          else random.Random(f"{args.seed}:{prefix}:{row['sha256']}:cpuid"))
        self.base, self.active = base["status"], base["status"] == "ok"
        self.access_count = len(base["accesses"]) if self.active else ""
        self.near_count = len(near_accesses(base["accesses"])) if self.active else ""
        self.policies, self.exhausted = {rules_key([])}, set()
        self.seen = {key: set(base[key]) for key in NOVELTY}
        self.queue, self.fresh, self.records = [], [], []
        self.made = self.kept = self.epochs = self.refills = self.budget = 0
        self.backtrack, self.current = False, None
        if self.active:
            sig = significance(base)
            self.queue.append(dict(id=ed.BASE_ID, rules=[], score=sig, energy=START_ENERGY, order=0,
                                   accesses=base["accesses"], sig=sig, time=base.get("time"), self_copy=base.get("self_copy", []),
                                   cpuid=base.get("cpuid")))

    def refill(self):
        """접근 있는 정책 모두에 에너지를 다시 주고, 없으면 샘플을 끝낸다."""
        usable = [policy for policy in self.queue if policy["accesses"] and policy["id"] not in self.exhausted]
        if not usable:
            self.active = False
            return
        for policy in usable:
            policy["energy"] = REFILL_ENERGY
        self.refills += 1
        self.backtrack = True

    def start_epoch(self):
        """예산이 남지 않았으면 다음 정책을 골라 epoch를 연다."""
        while self.active and self.budget == 0:
            live = [policy for policy in self.queue if policy["energy"] > 0]
            if not live:
                self.refill()
                continue
            pick = (min(live, key=lambda p: p["order"]) if self.backtrack
                    else max(live, key=lambda p: (p["score"], -p["order"])))
            if not pick["accesses"]:
                pick["energy"] = 0
                continue
            self.current, self.budget, self.fresh = pick, min(pick["energy"], self.cap - self.made), []
            self.epochs += 1

    def plan_wave(self, wave_no):
        """epoch 안에서 이번 물결의 자식 정책을 만든다 (물결은 epoch를 넘지 않음)."""
        while self.active and self.made < self.cap:
            self.start_epoch()
            if not self.active:
                break
            children = self.make_children(wave_no)
            if children:
                return children
            self.end_epoch()
        self.active = False
        return []

    def first_flip(self):
        """팔 D 기준의 첫 자식은 가까운 접근을 무게 차례로 함께 뒤집는다."""
        if self.prefix != "d" or self.current["id"] != ed.BASE_ID or self.made != 0:
            return None
        near = [access for access in near_accesses(self.current["accesses"]) if access["weight"] > 0]
        picked = sorted(near, key=lambda access: -access["weight"])[:FLIP_LIMIT]
        if not picked:
            return None
        new = rules_for_accesses(self.rng, picked, self.prefix)
        return new if rules_key(self.current["rules"] + new) not in self.policies else None

    def new_rules(self):
        """처음 보는 정책을 다시 뽑기 한도 안에서 찾거나 부모를 다 씀으로 표시한다."""
        for attempt in range(PICK_RETRIES + 1):
            new = self.first_flip() if attempt == 0 else None
            if new is None:
                new = pick_rules(self.rng, self.current["accesses"], self.prefix)
            key = rules_key(self.current["rules"] + new)
            if key not in self.policies:
                self.policies.add(key)
                return new
        self.exhausted.add(self.current["id"])
        self.current["energy"] = self.budget = 0
        return None

    # [추측] 도구 규칙 — X9b (CK02): 일반 규칙과 독립된 난수열에서 동전 뒤 값을 늘 함께 뽑는다.
    def pick_clock(self):
        """시간을 물은 부모에 clock이 없으면 자식용 배율 규칙을 따로 뽑는다."""
        if (self.clock_rng is None or self.current.get("time") is None
                or any(rule.get("op") == "clock" for rule in self.current["rules"])):
            return []
        coin = self.clock_rng.random() < CLOCK_SHARE
        value = self.clock_rng.choice(CLOCK_RATES)
        return [dict(syscall="", target="", nth=0, op="clock", value=value)] if coin else []

    # [추측] 도구 규칙 — D365 (CK03): 일반 규칙과 독립된 난수열에서 동전 뒤 대상을 늘 함께 뽑는다.
    def pick_image_path(self, rules):
        """자기 복사 대상을 따로 뽑고 부모의 exe 자리 규칙과 섞지 않는다."""
        if (self.image_path_rng is None or not self.current.get("self_copy")
                or any(rule.get("op") == "image_path" for rule in self.current["rules"])):
            return []
        coin = self.image_path_rng.random() < IMAGE_PATH_SHARE
        world = self.image_path_rng.choice(self.current["self_copy"])
        if coin and not any(rule.get("op") == "image_dir" for rule in rules):
            return [dict(syscall="", target="", nth=0, op="image_path", world=world)]
        return []

    # [추측] 도구 규칙 — X9c (CK04): 일반 규칙과 독립된 난수열에서 동전 하나 (값이 하나라 값은 안 뽑음).
    def pick_cpuid(self):
        """잎 1을 물은 부모에 cpuid가 없으면 자식 규칙을 따로 뽑는다."""
        if (self.cpuid_rng is None or self.current.get("cpuid") is None
                or any(rule.get("op") == "cpuid" for rule in self.current["rules"])):
            return []
        return ([dict(syscall="", target="", nth=0, op="cpuid", value=CPUID_VALUES[0])]
                if self.cpuid_rng.random() < CPUID_SHARE else [])

    def make_children(self, wave_no):
        """한 epoch의 예산 안에서 중복 없는 자식들을 만든다."""
        children = []
        for _ in range(min(self.wave, self.budget)):
            new = self.new_rules()
            if new is None:
                break
            new = new + self.pick_clock()
            new = new + self.pick_image_path(self.current["rules"] + new)
            new = new + self.pick_cpuid()
            self.made += 1
            children.append(dict(id=f"{self.prefix}{self.made:0{len(str(self.cap))}d}", order=self.made,
                                 rules=self.current["rules"] + new, new=new, parent=self.current["id"],
                                 epoch=self.epochs, wave=wave_no))
        self.budget = max(0, self.budget - len(children))
        return children

    def record(self, child, result):
        """자식 하나의 새로움을 정책 id 차례로 판정하고 기록한다."""
        row = dict(set=self.row["set"], sha256=self.row["sha256"], policy=child["id"], parent=child["parent"],
                   epoch=child["epoch"], wave=child["wave"], rules=len(child["rules"]),
                   ops=";".join(rule["op"] for rule in child["new"]), rejected=result["rejected"],
                   new_queries="", new_items="", new_blocks="", kept=0, significance="")
        if result["status"] == "ok":
            counts = [len(result[key] - self.seen[key]) for key in NOVELTY]
            for key in NOVELTY:
                self.seen[key] |= result[key]
            # [추측] 도구 규칙 — BR06 (R-6 D): 팔 D 새로움 = 항목 ∪ 블록만.
            kept = any(counts) if self.prefix == "c" else bool(counts[1] or counts[2])
            sig = significance(result)
            row.update(new_queries=counts[0], new_items=counts[1], new_blocks=counts[2], kept=int(kept), significance=sig)
            if kept:
                self.kept += 1
                self.fresh.append(dict(id=child["id"], rules=child["rules"], score=sig, energy=0,
                                       order=child["order"], accesses=result["accesses"], sig=sig, time=result.get("time"),
                                       self_copy=result.get("self_copy", []), cpuid=result.get("cpuid")))
        self.records.append(row)

    def end_epoch(self):
        """새 정책을 중요도로 줄 세워 위 둘은 올리고 나머지는 내린 뒤 대기열 끝에 붙인다."""
        for rank, policy in enumerate(sorted(self.fresh, key=lambda p: (-p["sig"], p["id"]))):
            top = rank < TOP_COUNT
            policy["score"] = policy["sig"] * (TOP_SCALE if top else REST_SCALE)
            policy["energy"] = TOP_ENERGY if top else REST_ENERGY
        self.queue.extend(sorted(self.fresh, key=lambda p: p["id"]))
        self.current["energy"], self.fresh = 0, []

    def take(self, children, results):
        """물결 결과를 받고 epoch 끝 · 상한을 처리한다."""
        for child, result in zip(children, results):
            self.record(child, result)
        if self.budget == 0:
            self.end_epoch()
        if self.made >= self.cap:
            self.active = False

    def summary(self):
        """샘플 요약 한 줄을 낸다."""
        return dict(set=self.row["set"], sha256=self.row["sha256"], base=self.base, accesses=self.access_count,
                    runs=self.made, kept=self.kept, epochs=self.epochs, refills=self.refills, near=self.near_count)


def sample_folder(round_dir, row, policy_id):
    """실행기가 쓰는 정책 실행 폴더를 낸다."""
    return os.path.join(round_dir, row["set"], row["sha256"], policy_id)


def write_outputs(states, args, prefix):
    """자식 표와 샘플 표를 원자적으로 다시 쓴다."""
    out = os.path.join(args.out_root, "round" + args.round)
    os.makedirs(out, exist_ok=True)
    children = [record for state in states for record in state.records]
    rc.write_text_atomic(os.path.join(out, f"fuzz-{prefix}.csv"), explore_eval.csv_text(FUZZ_COLUMNS, children))
    rc.write_text_atomic(os.path.join(out, f"fuzz-{prefix}-samples.csv"),
                         explore_eval.csv_text(FUZZ_SAMPLE_COLUMNS, [state.summary() for state in states]))
    return out


def run_wave(planned, args, round_dir, prefix):
    """물결의 자식 정책 파일과 샘플을 섞은 작업 목록을 쓰고 실행기를 한 번 부른다."""
    for state, children in planned:
        for child in children:
            path = ed.policy_path(round_dir, state.row["sha256"], child["id"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            rc.write_text_atomic(path, ed.policy_text(child["id"], child["rules"]))
    width = max(len(children) for _, children in planned)
    jobs = "".join(ed.job_line(state.row, round_dir, args.samples_root, children[index]["id"])
                   for index in range(width) for state, children in planned if index < len(children))
    jobs_path = os.path.join(round_dir, f"jobs-fuzz-{prefix}.txt")
    rc.write_text_atomic(jobs_path, jobs)
    return round_runner.main(ed.runner_argv(args, jobs_path))


# [추측] 도구 규칙 — X6c (CK01): 대조 실행에서 지정한 연산자 후보만 뺀다.
def drop_ops(results, skip):
    """결과 사본에서 제외 연산자와 후보가 사라진 접근을 뺀다."""
    if not skip:
        return results
    filtered = []
    for result in results:
        accesses = []
        for access in result["accesses"]:
            choices = [choice for choice in access["choices"] if choice[0] not in skip]
            if choices:
                accesses.append(dict(access, choices=choices))
        filtered.append(dict(result, accesses=accesses))
    return filtered


def drive_waves(states, args, round_dir, prefix):
    """모든 샘플이 끝날 때까지 물결을 돌리고 물결마다 두 표를 다시 쓴다."""
    wave = 0
    write_outputs(states, args, prefix)
    while True:
        planned = [(state, state.plan_wave(wave + 1)) for state in states]
        planned = [(state, children) for state, children in planned if children]
        if not planned:
            return 0, wave
        wave += 1
        code = run_wave(planned, args, round_dir, prefix)
        if code != 0:
            return code, wave
        tasks = [(state.row["set"], state.row["sha256"], sample_folder(round_dir, state.row, child["id"]),
                  child["id"], child["rules"], prefix) for state, children in planned for child in children]
        results = iter(drop_ops(scan_many(tasks, args.scan_jobs), frozenset(args.skip_op or ())))
        for state, children in planned:
            state.take(children, [next(results) for _ in children])
        write_outputs(states, args, prefix)


def fuzz_settings(args):
    """드라이버 여섯 설정에 팔·씨앗·물결을 더한다."""
    return dict(ed.settings(args), pick="asked", skip_op=sorted(set(args.skip_op or ())),
                arm=args.arm, seed=args.seed, wave=args.wave)


def guard_drive(round_dir, expected):
    """drive.json이 있으면 판·api·시간·메모리·로그 한도가 같아야 한다 (cap 뺌)."""
    path = os.path.join(round_dir, "drive.json")
    if not os.path.lexists(path):
        return
    try:
        with open(path, encoding="utf-8") as file:
            actual = json.load(file)
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read drive settings: {path}") from error
    if not isinstance(actual, dict) or any(actual.get(key) != expected[key] for key in DRIVE_KEYS):
        raise ValueError(f"drive settings mismatch: {path}")


def run(args):
    """설정 검사·기준 실행 뒤 물결을 돌리고 끝 줄을 쓴다."""
    # Src/nt/ApiTrace.cpp:657-659 all은 단독, Script/round_runner.py:46-47 기본은 두 syscall 경계 포함.
    if args.api is not None and args.api != "all" and not {"exe_sys", "anon_sys"} <= set(args.api.split(",")):
        raise ValueError("--api requires all or both exe_sys and anon_sys")
    prefix = ARM_PREFIX[args.arm]
    rows = ed.drive_rows(args)
    round_dir = os.path.join(os.path.abspath(args.runs_root), "round" + args.round)
    round_runner.check_round_mode(round_dir, round_runner.MODE_EXPLORE)
    expected = fuzz_settings(args)
    guard_drive(round_dir, expected)
    settings_path = os.path.join(round_dir, f"fuzz-{prefix}.json")
    existed = ed.guard_settings(settings_path, expected)
    code = round_runner.main(ed.runner_argv(args, ed.write_base(rows, args, round_dir)))
    if not existed and code != round_runner.EXIT_START:
        round_runner.write_json_atomic(settings_path, expected)
    if code != 0:
        return code
    tasks = [(row["set"], row["sha256"], sample_folder(round_dir, row, ed.BASE_ID), ed.BASE_ID, [], prefix)
             for row in rows]
    bases = drop_ops(scan_many(tasks, args.scan_jobs), frozenset(args.skip_op or ()))
    states = [SampleFuzz(row, args, prefix, base) for row, base in zip(rows, bases)]
    code, waves = drive_waves(states, args, round_dir, prefix)
    if code != 0:
        return code
    print(f"explore_fuzz r{args.round} {args.arm}: samples {len(rows)} waves {waves} "
          f"runs {sum(s.made for s in states)} kept {sum(s.kept for s in states)} → {write_outputs(states, args, prefix)}")
    return 0


def parse_args(argv):
    """Script/explore_drive.py parse_args 꼴 옵션에 팔·물결·씨앗을 더해 읽는다."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm", choices=tuple(ARM_PREFIX), required=True)
    parser.add_argument("--round", type=round_runner.round_arg, required=True)
    parser.add_argument("--emulator", required=True)
    parser.add_argument("--set", choices=sorted(round_runner.FOLDER_SETS), default=None)
    parser.add_argument("--pilot", default="lab/explore/pilot.csv")
    parser.add_argument("--samples-root", default="/mnt/pe_samples/Data")
    parser.add_argument("--sha", action="append")
    parser.add_argument("--cap", type=ed.positive_int, default=64)
    parser.add_argument("--wave", type=ed.positive_int, default=4)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--skip-op", action="append", choices=OPERATORS, default=None)
    parser.add_argument("--scan-jobs", type=ed.positive_int, default=4)
    parser.add_argument("--per-sample", type=round_runner.per_sample_arg, default=1)
    parser.add_argument("--runs-root", default="lab/runs/explore")
    parser.add_argument("--out-root", default="lab/explore")
    for option, key in ed.LIMITS:
        value_type = int if key == "jobs" else float if key in ("timeout", "min_free_gb") else str
        parser.add_argument(option, type=value_type, default=None)
    return parser.parse_args(argv)


def main(argv=None):
    """입력·파일 오류는 종료 2로 알린다."""
    args = parse_args(argv)
    try:
        return run(args)
    except (ValueError, OSError) as error:
        print(f"explore_fuzz: {error}", file=sys.stderr)
        return round_runner.EXIT_START


if __name__ == "__main__":
    sys.exit(main())
