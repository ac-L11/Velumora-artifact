#!/usr/bin/env python3
"""실험 회차 분류 도구 — 회차 폴더를 읽기만 하고 샘플마다 병목 후보 한 줄 + 표만 있는 요약을 쓴다.

쓰는 법:
  python3 Script/round_classify.py classify --round RR [--runs-root lab/runs] [--out-dir DIR] [--jobs 8]
  python3 Script/round_classify.py apply --round RR [--dir DIR] [--csv lab/result_of_emulating_sample.csv]
      [--types lab/bottleneck_types.csv] [--dry-run] [--longrun [DIR]]
  python3 Script/round_classify.py open --round RR [--csv lab/result_of_emulating_sample.csv] [--first PATH]…
  python3 Script/round_classify.py open --round RR --reduced [--grade PATH] [--watch PATH] [--first PATH]…
  python3 Script/round_classify.py watch --round WW [--csv PATH] [--grade PATH] --out PATH
  python3 Script/round_classify.py grade --round RR [--dir DIR] [--csv lab/result_of_emulating_sample.csv] [--prev PP [--prev-dir DIR2]]
      [--runs-root lab/runs]
결과: <out-dir>/classify.csv · <out-dir>/summary.md (기본 out-dir = 회차 폴더).
결과 (apply): 결과 CSV rRR_bottleneck·rRR_note 빈칸 줄만 채움 · <dir>/apply.md (기본 dir = lab/runs/roundRR).
결과 (open): 결과 CSV 오른쪽에 rRR_bottleneck·rRR_note 두 열 (전 회차 skip 은 note 와 함께 베낌 · 나머지 빈칸, RR ≥ 02).
줄임 open 은 다시 돌릴 줄만 빈칸으로 열고 나머지는 carry 로 이어 본다.
목록 줄의 전 회차 skip 은 빈칸으로 연다 (--first).
결과 (watch): sha256,set 머리의 고정 감시조 목록 (LF).
결과 (grade): <dir>/grade.csv · <dir>/grade.md (결과 CSV 는 안 씀 · 기본 dir = lab/runs/roundRR).
처음 든 줄이 있으면 처음 든 것 뺀 값 절을 더한다.
계획 = _workspace/00_planner/211_round-classify.md (갈래 A ~ R · 분류 규칙 · 원인 말) ·
       _workspace/00_planner/212_round-apply.md (갈래 A ~ Q · 결정 파일 꼴) ·
       _workspace/00_planner/216_classify-rules.md (판정 규칙 고침 — 가짜 done 사슬·로더 status·한도 세부·진입점 0·멈춘 자리) ·
       _workspace/00_planner/Q01_classify-rules2.md (분류 도구 2 차 — 사슬 셈·실패값 표·부름 밖 사슬·220 새 칸) ·
       _workspace/00_planner/Q02_round-open.md (r02 열 열기 — open · apply rRR · 나빠짐) ·
       _workspace/00_planner/Q03_tool-fixes.md (남길 것 — hard_text 빈 글 · 6b′ 가장 늦은 하나) ·
       _workspace/00_planner/237_done-split.md (done 꼴 넷 — 종료 0 일 많음·적음 / 글 찍고·글 없이 종료≠0) ·
       _workspace/00_planner/W02_classify-root.md (프로세스 가르기 — 루트 판정은 루트 줄로 · 자식 장부 칸 다섯) ·
       _workspace/00_planner/W03_d113-grade.md (D113 잣대 — classify 칸 여섯 · grade) ·
       _workspace/00_planner/W04_done-chain3.md (가짜 done 꼴 셋 — CLR 이미지 섹션 · MountPointManager · 실패 종료값) ·
       _workspace/00_planner/W05_limit-detail.md (시간 한도 note 에 진행 줄 insn 셈) ·
       _workspace/00_planner/X04a_exc-end-shapes.md (끝 꼴 — 안 받힌 예외 · 자식 CPU 끝 · E1d 되풀이 · avx256 · IL 전용 정직한 멈춤) ·
       _workspace/00_planner/X04b_grade-loops.md (끝 3000 줄 고리 · connect_fail ConnectEx · 자식 0xffff0000 · 소켓 기다림 · 이유 꼬리 무리) ·
       _workspace/00_planner/299_hand-rules.md (r10 손 판정 · 05 정정 — OOM 창 클래스 · 앱 어셈블리 없음 · 처리기 끝 · MessageBox · 락 굶음 · 늦은 import) ·
       _workspace/00_planner/304_stuck-copy.md (r11 손 판정 · 05 정정 — winnsi 막힌 스레드 · CopyFile 가짜 성공 · 포트 말 · 진입 전 나빠짐) ·
       _workspace/00_planner/307_second-chance-classify.md (합친 판 둘째 기회 줄 · R2 차례 · AF01 뒤 epmapper) ·
       _workspace/00_planner/310_epmapper-window.md (r12 손 판정 — epmapper 다시 연결 고리 · 창 만들기 기본 대답 · 고리 뺀 폴백률) ·
       _workspace/00_planner/311_beh-reach.md (행동 시도 · 도달 칸 넷 · grade.md 행동 도달 표) ·
       _workspace/00_planner/312_limit-loops.md (로그 한도 끝 3000 줄 고리 꼴 세부 말 여섯 · 한도 잣대 InternetOpen NULL · WinHttpSendRequest FALSE) ·
       _workspace/00_planner/318_dump-missing.md (덤프에 있는데 없다 함 칸 · CLR 하드 에러 ①′ machine.config · ①″ 창 스테이션 · WPF DllNotFound) ·
       _workspace/00_planner/319_apply-rules.md (r06 규칙 done · --longrun 긴 실행 바꿈) ·
       _workspace/00_planner/320_end-shapes.md (끝 꼴 다섯 — 파이프 듣기 · CLR FailFast · InternetOpen NULL 널 읽기 · MessageBox 0 · WinHttpSendRequest epmapper) ·
       _workspace/00_planner/328_round-targets.md (줄인 회차 — open --reduced · watch · carry 풀기 · grade 풀 표) ·
       _workspace/00_planner/331_first-targets.md (처음 한 번 — open --first · grade 처음 든 것 뺀 값) ·
       _workspace/00_planner/369c_x86-tables.md (x86 set 따로 셈 — summary · apply · grade) ·
       _workspace/00_planner/369d_ept-map.md (WinHTTP send 안 ept_map "등록 없음" · ept_map 고리 · limit_ept_map) ·
       _workspace/00_planner/369e_end-roots.md (끝 뿌리 셋 — 자리표시 예약 실패 · runas 실패 · RPCSS bind 거절) ·
       _workspace/00_planner/375a_limit-yardstick.md (한도 잣대 하나 — 시간 한도도 끝 3000 줄 고리 말 · 이름 없는 꼬리 limit_other) ·
       _workspace/00_planner/375b_rsrc-vfs.md (자원 표 파싱 거절 rsrc_parse · 가상 파일 한도 뒤 가짜 쓰기 vfs_fake_write) ·
       _workspace/00_planner/375c_runas-dump.md (ShellExecuteW · A runas 실패 · 덤프에 있는 exe 를 없다 한 CreateProcess 뒤 끝) ·
       _workspace/00_planner/388a_net-walls.md (망 · RPC 끝 — send 거짓 SSPI 꾸러미 없음 · nsi 막힌 일꾼 ·
       runas ept_map 답 · 이름 풀기 고리) ·
       _workspace/00_planner/388b_gui-child.md (창 · 자식 · 끝 글 · WoW64 초기화 끝 — WaitMessage 기다림 · 대화상자 컨트롤 ·
       자식 창 못 찾음 · 자식 CPU 예외 종료값 · SD 묻기 널 읽기 · NtQueryObject 겹침 · 0xC0000145) ·
       _workspace/00_planner/396a_end-clues.md (끝 · 자식 · 망 — 가상 파일 디스크 가득 · 자식 승격 실패 ·
       창 글 잃음 · 망 없는 send) ·
       _workspace/00_planner/403a_send-offline-loop.md (망 없는 PC 의 send 다시 고리 — 시간 · 로그 한도) ·
       _workspace/00_planner/403b_x86-wall-words.md (x86 벽 말 · 장부만 자식 · 자식 끝 뒤 send · 긴 실행 sha 결정 경고).
계획 = _workspace/00_planner/431_pfuzzer-explore-tools.md.
"""

import sys

sys.dont_write_bytecode = True  # QA 가 돌려도 Script/__pycache__ 안 생김 (계획 C)

import os  # noqa: E402

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import argparse  # noqa: E402
import collections  # noqa: E402
import concurrent.futures  # noqa: E402
import csv  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import signal  # noqa: E402
import stat  # noqa: E402
import statistics  # noqa: E402
import unicodedata  # noqa: E402

import round_runner  # noqa: E402

CSV_COLUMNS = ("sha256", "set", "candidate", "note", "stage", "cause", "detail", "end_seq",
               "bad_lines", "default_lines", "default_top", "anon_calls", "dll_modules", "dll_inner",
               "exit_code", "signal", "timed_out", "wall_s", "max_rss_kb", "events_bytes", "diag_bytes",
               "done_kind", "child_made", "child_ran", "child_exited", "child_end", "child_note",
               "syscall_lines", "exit_status", "tail_defaults", "afd_defaults", "connect_fail", "wf_threads",  # W02·W03
               "beh_try", "beh_reach", "inet_open_null", "winhttp_send_false",  # 311
               "dump_missing", "child_limit")  # 318·336 — 39 칸, child_limit 맨 끝
# 계획 W03 A 3 — r07 122789db14d0 seq 238166 ~
GRADE_TAIL_LINES = 80
# 계획 W03 B ① — r07 348ca98abc14 seq 619 (0xc0000374) · r06 1045f5137b6f seq 655 (0x80131700)
# r09 0e9b7cf7b38e seq 4313 · 15425 ~ 15427 · 16041 ~ 16042 — PowerShell 시작 실패 [추측]
GRADE_FAULT_EXITS = (0xC0000374, 0x80131700, 0xFFFF0000)
# COM 실패 HRESULT · Win32 값 — E_OUTOFMEMORY · ERROR_OUTOFMEMORY · RPC_S_SERVER_UNAVAILABLE 두 꼴 [문서] MS-ERREF 2.1.1 · 2.2
# 잣대만 (GRADE_FAULT_EXITS 에는 안 넣음 — 창 만들기 0x8007000e 규칙 rule_exit_window 를 뺏음) [추측] 도구 규칙 — r14 85cb4c96670f · 2a74a5be5cc7 (324 ⑧)
GRADE_COM_FAIL_EXITS = (0x8007000E, 0xE, 0x800706BA, 0x6BA)
# 계획 W03 B ④ STD
GRADE_STD = ("GetStdHandle", "WriteFile", "NtWriteFile", "WriteConsoleA", "WriteConsoleW")
GRADE_COLUMNS = ("sha256", "set", "bottleneck", "grade", "grade_rule", "root_grade", "root_rule",
                 "syscall_lines", "default_lines")
GRADE_WORDS = {"fault": "결함", "faithful": "충실", "undecided": "못 가름", "environment": "환경"}
# [추측] 도구 규칙 — D147 감시조 30 (328)
WATCH_PER_SET = 15
WATCH_STABLE_ROUNDS = 3
# [추측] 도구 규칙 — D170 · D171 x86 set 은 악성 · 정상 표와 따로 셈 (369c)
MAIN_SETS = ("malware", "normal")
X86_SET = round_runner.ALL_SETS[2]
# [추측] 도구 규칙 — D170 · D268: pfuzzer 587 모두 PE32 (D267) → x86 표에 셈
X86_SETS = (X86_SET, "pfuzzer")
ARROW = " → "
CELL_LIMIT = 80
NOTE_LIMIT = 200
TAIL_LINES = 1000
DLL_LIST_MAX = 10
STAGES = ("load", "init", "entry", "exit")
SELF_PROCESS = (0x0, 0xFFFFFFFFFFFFFFFF)  # NtTerminateProcess 첫 인자 = 자기 프로세스 (계획 :105 관찰)

# stop reason — Unicorn 오류 이름 표 Src/nt/UserRun.cpp UnicornErrorName :114-142 중 CPU 잘못 11 개
# AI03 뒤 stop UC_ERR_EXCEPTION 은 표 밖 번호·엔진 실패·덫·진입점 앞만 (_HandleFaultStop :838-867), 둘째 기회 끝은 exception (first_chance:false).
# 옛 회차의 stop 로그도 다시 분류하므로 CPU_FAULTS 표와 rule_stop 은 그대로 둔다.
CPU_FAULTS = frozenset(f"UC_ERR_{kind}_{what}" for kind in ("READ", "WRITE", "FETCH")
                       for what in ("UNMAPPED", "PROT", "UNALIGNED")) | {"UC_ERR_INSN_INVALID", "UC_ERR_EXCEPTION"}
# 우리 stop 이름: NO_READY_THREAD Src/nt/UserRun.cpp:115 · CALL_PROMISE Src/nt/Syscall.cpp:306 ·
# TEAM_HOOK_FAILURE Src/nt/Syscall.cpp:394 · INSTRUCTION_LIMIT Src/ntdll/LdrInit.cpp:2148
STOP_CAUSES = {"NO_READY_THREAD": "deadlock", "INSTRUCTION_LIMIT": "insn_limit",
               "CALL_PROMISE": "call_promise", "TEAM_HOOK_FAILURE": "team_hook_failure"}

# 표준 오류 부팅 실패 앞글자 (샘플 무관) — Src/main.cpp:61·:66·:85-86·:93·:99·:115-116·:128·:140·:176-177·:188·:198
# (`…file missing:` 셋은 뒤에 여러 줄 안내 글 — 줄 앞글자로만 맞춤)
BOOT_PREFIXES = ("log open failed:", "event log open failed:", "ntoskrnl file missing:",
                 "syscall argument table failed:", "syscall table failed:", "syscall services failed:",
                 "apisetschema file missing:", "apiset schema failed:", "leap second data failed:",
                 "cpu feature detect failed:", "ntdll file missing:", "system dll locate failed:",
                 "image view extension failed:", "system dll exports failed:",
                 # ../PE_emulator-BM/Src/main.cpp:412 · BM02 — 로그 열기 전 종료 1
                 "policy load failed:")
# 표준 오류 단계 줄 `<앞글자>: <exe> status=0x%08x` — Src/main.cpp:214·:221·:228·:251·:258
# (`usage:` 줄 Src/main.cpp:277-281 은 로그를 안 열어 이벤트 파일이 없음 → 0d 로 잡힘)
STAGE_LINES = {"thread start failed": "load", "ntdll init failed": "init",
               "user thread run failed": "entry", "process create failed": "load",
               "team syscall layer attach failed": "load"}
STATUS_RE = re.compile(r"status=(0x[0-9a-fA-F]+)")

# NTSTATUS — MS-ERREF 2.3.1 (docs/ms-sysinfo.md). 하드 에러 첫 인자 = 로더 실패 status (계획 :72 관찰)
HARD_ERRORS = {0xC0000135: ("dll_not_found", None), 0xC0000138: ("proc_not_found", "ordinal"),
               0xC0000139: ("proc_not_found", "name"), 0xC0000142: ("dll_init_failed", None)}
FAIL_STATUS = 0xC0000000                 # NTSTATUS 오류 꼴 (MS-ERREF 2.3 Sev 11) — 216 낱말 "잘못"·"실패값"

# 216 가짜 done 사슬 (계획 216 :55-62 낱말 · :64-86 후보 표)
EXIT_CHAIN_CALLS = 1                     # 곧 = 거리 ≤ 1 (계획 216 :61 — 창 0 이면 33, 2 면 64 · 헛걸림 큼)
DONE_NOTE_SEQ = 200                      # done note 의 끝 앞 잘못 창 (계획 216 :75)
LOAD_LIBRARY = frozenset(("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"))  # 계획 216 :62
STACK_DEPTH = 64                         # 스레드 더미 깊이 — 넘으면 맨 아래 버림 (계획 216 :120)
CALL_ERRORS = 4                          # 부름마다 잘못 마지막 4
CALL_MAPS = 8                            # 부름마다 올린 DLL 처음 8
CALL_UNMAPS = 64                         # 부름마다 내린 base 64
# 6b 후보 = 잘못 든 돌아온 맨 위 부름만 마지막 16 (계획 Q01 :119) — 셈 부름이 아닌 부름은 안 쌓음
# (r01 01022a39de48 GetLastError 수백 개에 anchor 가 밀려나지 않게). ERROR_TEXT·6c 꼴·잘못 0 은 넣지도 않음
RETURNED_KEEP = 16
OUTSIDE_KEEP = 16                        # 규칙 6b′ 부름 밖 잘못 마지막 16 (계획 Q01 :119)
HANDLE_ZERO_STATUS = 0xC0000008          # STATUS_INVALID_HANDLE (MS-ERREF 2.3.1) — 6b′ 핸들 0 실패 (계획 Q01 :58)
# r01 3fd1b43c2c06 seq 3665 NtClose(0x0) by service · 842cd640dae0 seq 4349 NtAllocateVirtualMemory(0x0, …) by team
# 계획 W04 B ① — docs/ms-memory.md:86 · r07 1045f5137b6f seq 3704 args[5] 0x101000000
SEC_IMAGE = 0x01000000
# 계획 W04 B ① — r07 1045f5137b6f seq 3697 · 3700 · 3704
FILE_NAMES_KEEP = 64
# 계획 W04 B ② — r07 571488e25392 seq 1865 · 21e21eeb6df3 seq 610 ([추측] QA r07 — 진짜 Windows 는 장치가 열림)
MOUNT_POINT_MANAGER = "\\??\\mountpointmanager"
NOTE_DLL_SHOW = 4                        # 멈춤 note "그 안 올린 DLL" 넷까지 (계획 216 :109)
ERROR_WORDS = {"syscall_default": "기본 대답", "syscall_fail": "팀원 실패"}
# 알려진 꼴 (0xc0000142 의 DLL — 계획 216 :88-98): (syscall, 맞출 칸, 값, 먼저 올라와 있어야 할 DLL = 세부)
KNOWN_INIT_FAILURES = (
    ("NtOpenSection", "status", 0xC000003A, "user32.dll"),       # r01 1009a7aebccf seq 264 ~ 423 (seq 416)
    ("NtOpenFile", "team_reason", "path_prefix_unsupported", "bcryptPrimitives.dll"),  # r01 313eae524412 seq 173 ~ 199
)
KNOWN_DLLS = frozenset(row[3].casefold() for row in KNOWN_INIT_FAILURES)

# 237 done 꼴 (계획 237 규칙 6′ :44-62 — 도구 규칙, Windows 사실 아님)
DONE_BUSY_SYSCALLS = 100                 # 226 사용자 물음 때 고른 선 [추측] (계획 237 :57)
# 글 내기 부름 — 공개 API·CRT 이름 (계획 237 :48 그대로 · 안 넣는 것 :50 — sprintf·fflush·__iob_func 등)
TEXT_CALLS = frozenset((
    "WriteFile", "NtWriteFile", "WriteConsoleA", "WriteConsoleW", "printf", "wprintf", "fprintf", "fwprintf",
    "vprintf", "vwprintf", "vfprintf", "vfwprintf", "__stdio_common_vfprintf", "__stdio_common_vfwprintf",
    "__stdio_common_vfprintf_s", "__stdio_common_vfwprintf_s", "puts", "_putws", "putchar", "putwchar",
    "_fputchar", "putc", "fputc", "fputwc", "fputs", "fputws", "fwrite", "_write", "perror", "_wperror",
    "MessageBoxA", "MessageBoxW"))
# C++ 꼴 앞글 (계획 237 :49 차례) — r02 eb037c65e603 seq 420 ?sputn@?$basic_streambuf@DU…
TEXT_CALL_PREFIXES = ("??6?$basic_ostream", "?put@?$basic_ostream", "?write@?$basic_ostream",
                      "?sputn@?$basic_streambuf", "?sputc@?$basic_streambuf")
# (꼴, 뜻) — 차례 = 판정·표 차례 · 뜻 = lab/bottleneck_types.csv done 줄 meaning 글자 그대로 (계획 237 :55-60)
DONE_KINDS = (
    ("zero_busy", "종료 0 · 진입 뒤 syscall 100 넘음 — 일을 꽤 하고 스스로 끝 (선 100 은 226 사용자 물음 때 고른 선 [추측])"),
    ("zero_light", "종료 0 · 진입 뒤 syscall 100 이하 — 일 적게 하고 끝"),
    ("nonzero_text", "종료 0 아님 · exe 가 글 내기 부름 뒤 끝 — 사용법·오류 글 찍고 끝 (실행기가 명령줄 인자를 안 줌 · D93) [추측]"),
    ("nonzero_silent", "종료 0 아님 · 글 내기 부름 없이 끝 — 에뮬레이터 탓이 섞였나는 다음 05 (D93 ②)"),
)

# Q01 함수 이름 표 (계획 Q01 :62-78 그대로 — 표 찾기는 short_name: `!` 뒤에서 앞 `_o_` 뗌,
# r01 691d8d494b4e seq 1487 ucrtbase.dll!_o_exit). 표 밖 함수는 fail_rax 5 번째 갈래.
# 오류 글 도우미 — 6b anchor 안 됨 · 셈 안 함 (r01 5247114ccf0d seq 318 ~ 352 · e4224d18c3c9 seq 336 ~ 371)
ERROR_TEXT = frozenset(("FormatMessageA", "FormatMessageW", "GetIpErrorString", "LoadStringA", "LoadStringW"))
# 셈 안 하는 부름 — syscall 을 할 수 있는 것만 (순수 계산은 "부름 안 syscall" 로 이미 빠짐, 계획 Q01 :78)
NOISE = ERROR_TEXT | frozenset((
    # 할당·보호 — r01 525533521be9 seq 3295 ~ 9126 (RtlAllocateHeap·VirtualProtect 안 syscall)
    "RtlAllocateHeap", "RtlReAllocateHeap", "RtlFreeHeap", "HeapAlloc", "HeapReAlloc", "HeapFree",
    "malloc", "calloc", "realloc", "free", "LocalAlloc", "LocalFree", "VirtualProtect", "VirtualFree",
    # CRT 시작·끝 — r01 7fa2fc01e7d5 seq 135249 ~ 135278
    "_initterm", "_initterm_e", "AppPolicyGetProcessTerminationMethod", "FlsAlloc", "FlsSetValue", "FlsFree",
    "TlsAlloc", "TlsFree",
    # 출력 (printf 류) — r01 03d9828fb159 · 65fd9b670f68 seq 369 ~ 460
    "printf", "wprintf", "fprintf", "fwprintf", "vprintf", "vfprintf", "puts", "putchar", "putc", "fputc",
    "fputs", "fputws", "fwrite", "fflush", "__stdio_common_vfprintf", "__stdio_common_vfwprintf",
    # DLL 올리기 (셈에서만 — 6c 판정은 그대로) — r01 4376f6c5bd63 seq 2134 ~ 2186
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "FreeLibrary", "GetProcAddress",
    "GetModuleHandleW", "GetModuleHandleExW",
    # 닫기·정리 — r01 76606f2540e9 seq 436 ~ 450 (EtwEventUnregister 안 NtClose)
    "CloseHandle", "NtClose", "RegCloseKey", "closesocket", "WSACleanup", "EtwEventUnregister",
    "EtwUnregisterTraceGuids"))
# MS Learn WSAStartup·UuidCreate·UuidCreateSequential·AppPolicyGetProcessTerminationMethod·RegOpenKeyExW …
# "Return value" — 성공 0, 실패는 오류 코드. r01 2879f277aa73 seq 370 ~ 412 (0x277b) · 16b60e42b715 seq 264 ~ 308 (0xe)
RAX_ERROR_CODE = frozenset(("WSAStartup", "UuidCreate", "UuidCreateSequential", "AppPolicyGetProcessTerminationMethod")
                           + tuple(f"{name}{kind}" for name in ("RegOpenKey", "RegOpenKeyEx", "RegCreateKeyEx",
                                                                "RegQueryValueEx", "RegSetValueEx", "RegGetValue",
                                                                "RegEnumKeyEx", "RegEnumValue") for kind in "AW"))
# MS Learn RtlGetVersion "Return value" — NTSTATUS. r01 b944a394eb09 seq 495
NTSTATUS_APIS = frozenset(("RtlGetVersion", "RtlRegisterFeatureConfigurationChangeNotification"))
# MS Learn SetUnhandledExceptionFilter "Return value" — 앞 필터 (0 = 없음) · GetSystemInfo·Sleep 등은 값 없음.
# r01 e1a85ec01a3b seq 237 ~ 293
RAX_NO_FAIL = frozenset(("SetUnhandledExceptionFilter", "RtlSetUnhandledExceptionFilter", "_initterm", "GetSystemInfo",
                         "GetNativeSystemInfo", "GetSystemTimeAsFileTime", "GetStartupInfoA", "GetStartupInfoW",
                         "InitializeSListHead", "Sleep"))
# MS Learn WaitForSingleObject "Return value" — 0 = WAIT_OBJECT_0 (성공). r01 41704dfabff0 seq 413 ~ 436
RAX_ZERO_OK = frozenset(("WaitForSingleObject", "WaitForSingleObjectEx", "WaitForMultipleObjects",
                         "WaitForMultipleObjectsEx", "SleepEx"))
# MS Learn CoUninitialize · rand_s · mciSendString · getsockname … "Return value" —
# 0 = 성공 (S_OK · errno 0 · ERROR_SUCCESS) 또는 값 없음 (void).
# r16 38b2907ac252 seq 406 → 475 · 0402afd1e323 seq 867 → 919 · 057a3b2227fe seq 2229 → 2349 (05 343 ⑩)
RAX_ZERO_SUCCESS = frozenset(("CoUninitialize", "CoInitializeEx", "CoInitialize", "rand_s", "CorExitProcess",
                              "CLRCreateInstance", "RoUninitialize", "WSACleanup", "DebugCreate", "OleInitialize",
                              "OleUninitialize", "RoInitialize", "mciSendStringW", "mciSendStringA", "SHGetKnownFolderPath",
                              "RoGetActivationFactory", "getsockname", "EtwTraceMessage", "CreateDXGIFactory1",
                              "AppPolicyGetProcessTerminationMethod"))
# MS Learn ShellExecuteExW · InternetOpenUrlA · InternetOpenA "Return value" — 실패 FALSE · NULL (rax 0 = 실패).
# ShellExecuteEx = ShellExecuteExA (export 같은 RVA — docs/ms-api-arguments.md:125).
# r17 15e8c703e4f1 seq 984 → 4807 · 7b2b66166e8f seq 3297 (357 ⑨ · QA 356) [추측] 도구 규칙
# MS Learn WinHttpSendRequest "Return value" — 실패 FALSE · r18 4872aaaf95cb seq 30283 → 30288 → 30670 (QA ④) [추측] 도구 규칙
# MS Learn GetMappedFileNameW · VirtualAllocExNuma "Return value" — 실패 0 · NULL. p03 08565f345878 seq 54104 · 6c8946a725a8 seq 902 [추측] 도구 규칙
RAX_ZERO_FAIL = frozenset(("ShellExecuteEx", "ShellExecuteExA", "ShellExecuteExW", "InternetOpenUrlA",
                           "InternetOpenUrlW", "InternetOpenA", "InternetOpenW", "WinHttpSendRequest",
                           "GetMappedFileNameA", "GetMappedFileNameW", "VirtualAllocExNuma"))
# MS Learn CreateFileA · CreateFileW "Return value" — 실패는 INVALID_HANDLE_VALUE. rax 0 = 기본 대답이 못 채운 핸들 0 (성공 아님) · p03 081a04c3abb6 seq 4896 [추측] 도구 규칙
RAX_ZERO_HANDLE = frozenset(("CreateFileA", "CreateFileW"))
ALL_ONES = 0xFFFFFFFFFFFFFFFF
# 이름 (note) 글 칸 — Src/EventLog.cpp:642-662 (_FillSyscallNames) 셋 중 하나
NAME_TEXT_FIELDS = ("port_name", "value_name", "file_name")

# 한도 세부 (계획 216 :100-104)
# [추측] 도구 규칙 (506 · D449) — 펼친 마지막 논리 seq: 502 접기 뒤 원문 크기는 실행 길이를 못 말함 (계획 506 "새 문턱 근거").
# r25 254 B/줄 → 옛 1 MiB ≈ 4128 줄 → 둥근 4096 · 아홉 회차 시간 한도 673 줄 갈림 (3729, 4567] 엇갈림 0 · 502 접기 상수 4096 과 무관.
QUIET_EVENT_LINES = 4096
DEFAULT_LOOP_MIN = 10                    # 끝 1000 줄 기본 대답 이름 최다가 이만큼이면 그 이름이 세부
# [추측] 도구 규칙 — QA r09 손 보정 extra9.py:11-31, 포트 고리를 먼저 본다.
NET_TAIL_LINES = 3000
CONNECT_EX_MIN, NSI_OPEN_MIN, NSI_FAIL_MIN = 3, 2, 1
NSI_IOCTL_CODES = frozenset((0x12000F, 0x12001B, 0x120007))
CONNECT_EX_CODE = 0x120C7
NSI_FAIL_STATUS, CONNECT_EX_STATUS = 0xC0000024, 0xC000023C
NET_LOOP_WORDS = frozenset(("nsi_unsupported", "iocp_bind_default"))
SOCKET_WAIT_CALLS = frozenset(("bind", "connect"))
# [추측] 도구 규칙 — QA r12 extra12.py 1 절 (ep < 20 이면 안 씀) · r12 009d7da84784 끝 3000 줄 ×442.
EPMAPPER_RETRY_MIN = 20
# EPM 인터페이스 e1af8308-… v3.0 [정적] run129 4절 · 프로시저 8 (비동기 ept_map) [정적] run137 3-1
# · 답 종류 3 = 응답 [정적] run133 2-3 — 로그 svc 칸 Src/nt/Syscall.cpp:1054 ~ :1056
EPM_IFACE, EPT_MAP_PROC, RPC_REPLY_RESPONSE = 0xE1AF8308, 0x8, 0x3
# [추측] 도구 규칙 — EPM1 전 팀원 ept_map 답은 늘 등록 없음 (ext/syscall/syscall_layer_cpp/src/rpc/epm.cpp:21 · :26)
# · r18 고리 최소 8 (06185d74edbd · f3414f6a3bd7) ↔ 고리 아닌 줄 최대 2
EPT_MAP_LOOP_MIN = 5
# [정적] run135 연결 · run167 2-c 호출 · 1-b WinHttpSendRequest +0x140 SetLastError
SSPI_IFACE, SSPI_CONNECT_PROC, SSPI_CALL_PROC = 0x4F32ADC8, 0x0, 0x3
SECPKG_NOT_FOUND = 0x80090305
# 05 385 ① · r20 QA 고리 138 최소 921 · 바깥 10 최소 262 ↔ 6bff023daceb 25 [추측] 도구 규칙
SEND_LOOP_MIN = 100
# 답 종류 2 = fault · fault +0x30 RPC 오류 [정적] run133 2-3 — 로그 svc 칸 Src/nt/Syscall.cpp:1056 · :1057
RPC_REPLY_FAULT = 0x2
# ILocalObjectExporter e60c73e6-… v2.0 [정적] run149 1 절 표 1 줄 · bind 단계 fault 0x6b5 → 0x800706b5 [정적] run149 3 절
LOCAL_EXPORTER_IFACE, RPCSS_BIND_FAULT = 0xE60C73E6, 0x6B5
# [추측] 도구 규칙 — 회차 실행기가 상자에 붙인 덤프 (r13 runner.json system32_dir 의 부모)
DUMP_ROOT = "ms/bin/win11-24H2-26100.9457-full/WINDOWS"
DUMP_INDEX = frozenset()
# [추측] 도구 규칙 — r13 12ff78d8473f seq 944 · 00d6741be24a seq 16648
GUEST_WINDOWS = "\\??\\c:\\windows\\"
DUMP_QUERY_CALLS = ("NtCreateFile", "NtOpenFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile")
CONFIG_FILE = "machine.config"
# [추측] 도구 규칙 — Src/nt/Io.h:46 .NET 한 폴더 줄 둘 · :53 Framework64\v4.0.30319 아래 통째 (AN01).
# Framework (32 비트) 하위는 아직 표 밖. 덤프엔 있는데 팀원이 없다 하면 어느 쪽이든 잡는다.
FRAMEWORK_PREFIXES = ("microsoft.net\\framework64\\", "microsoft.net\\framework\\")
# [추측] 도구 규칙 — r13 12ff78d8473f seq 23742 · 20971
CLR_HARD_ERROR = 0xD0000144
CONFIG_RESOURCES = "system.configuration.resources.dll"
# [추측] 도구 규칙 — r13 1b35cec5442d seq 15596 · 15409 ~ 15412
FORMS_RESOURCES = "system.windows.forms.resources.dll"
STATION_CALL = "GetProcessWindowStation"
# [정적] run86 A13 — user32 GetAppCompatFlags2 → NtUserGetThreadState(0xe) (TEB +0x78 이 0 일 때) "아무 값 → 통과"
# r13 06e4802a9a71 seq 440 · 02bd4dea03c4 seq 849
HARMLESS_THREAD_STATE = 0xE
# [추측] 도구 규칙 — D362 q4 · 기본 대답 셈은 그대로 · r03 default_top 554 / 587 · p03 027bf17a7ad0 seq 56435 → 57763 → 57766
HOT_PATCH_CALL = "NtManageHotPatch"
# [추측] 도구 규칙 — r13 06e4802a9a71 seq 439 ~ 441 (W) · 379a2944024f (A)
MESSAGE_BOX_CALLS = frozenset(("MessageBoxA", "MessageBoxW", "MessageBoxExA", "MessageBoxExW"))
# [추측] 도구 규칙 — 05 343 ⑨ :170 "3 줄 안" · r16 0005921df448 seq 3853 → 3855.
SHELL_WAIT_GAP = 3
# [추측] 도구 규칙 — 05 343 ⑬ :174 "한두 번" · r16 11509896d431 seq 1950 → 1952.
GET_MESSAGE_MAX = 2
GET_MESSAGE_CALLS = frozenset(("GetMessageA", "GetMessageW"))
# [추측] 도구 규칙 — r13 1cac7cd058bc seq 13802 → 13804 (CLR FailFast — COR_E_FAILFAST, MS Learn 참고)
CLR_FAILFAST_EXIT, CLR_FAILFAST_HARD = 0x80131623, 0x90131623
# [추측] 도구 규칙 — r13 05b829ad2c0a seq 323 → 346
PIPE_LISTEN_CALL = "ConnectNamedPipe"
# AV03 99f4cb721b81 seq 526 → 533 · 05 343 ⑮ [추측] 도구 규칙
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-settimer
# 같은 URL 꼴: setcoalescabletimer · postmessagea · postmessagew · postthreadmessagea · postthreadmessagew · postquitmessage.
GUI_WAKE_CALLS = frozenset(("SetTimer", "SetCoalescableTimer", "PostMessageA", "PostMessageW",
                            "PostThreadMessageA", "PostThreadMessageW", "PostQuitMessage"))
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getmessage
# https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-msgwaitformultipleobjectsex — 첫 인자 nCount.
# 05 385 ② · r20 06f39b7745fc seq 1800 [추측] 도구 규칙
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-waitmessage
GUI_WAIT_NAMES = frozenset(("NtUserGetMessage", "NtUserMsgWaitForMultipleObjectsEx", "NtUserWaitMessage"))
# [추측] 도구 규칙 — r13 4872aaaf95cb seq 32894 → 32925 → 33117
SEND_REQUEST_CALL = "WinHttpSendRequest"
# 05 394 ④ · r21 1adb3b5ba962 seq 43171 → 43512 → 43517 · 045e0dc95dbf seq 1614 → 2766 → 2785
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/wininet/nf-wininet-httpsendrequesta
# Return value: 실패 FALSE.
SEND_OFFLINE_CALLS = (SEND_REQUEST_CALL, "HttpSendRequestA", "HttpSendRequestW",
                     "HttpSendRequestExA", "HttpSendRequestExW")
# [추측] 팀원 ext/syscall/syscall_layer_cpp/src/file/nt_create_file.cpp:173-174,194 (O05).
RAS_ACD_DEVICE = "\\device\\rasacd"
# 05 400 ⑥ "3 번 이상" · r22 후보 최소 4 [추측] 도구 규칙
SEND_OFFLINE_LOOP_MIN = 3
# 05 400 ⑥ · r22 마지막 실패 → 끝 최대 9386 · wininet 한 바퀴 ≈ 8600 줄 (3bb5bf520eb2 seq 347079 → 355710) [추측] 도구 규칙
SEND_OFFLINE_END_LINES = 10000
# [추측] 도구 규칙 — 05 loop12.py cls 차례 (창만 끝 3000 줄) · r12 대표는 아래 주석.
LOOP_PIPE_MIN = 20                     # B3 333 ~ 334 · 그 밖 0 (122789db14d0)
LOOP_DEFAULT_SHARE = 0.05              # 2.9 % ↔ 12.5 % 사이 (184cca474e61)
LOOP_CONNECT_MIN = 1                   # 05 10 → 끝 3000 줄 1 (22106b08485b)
LOOP_WRITE_MIN, LOOP_WRITE_SHARE = 50, 0.2  # 05 100 → 50 · 98 / 98 (caefc10667a3 · 0143eaccaacd)
LOOP_SYSCALL_MAX = 50                  # 21 ↔ 50 (1cf56da38e5f)
LOOP_QPC_SHARE = 0.8                   # 0.79 ↔ 0.82 (7c04168c29f6)
# 05 385 ⑧ · r20 14 끝 3000 줄 25 ~ 31 [추측] 도구 규칙
LOOP_DNS_MIN = 10
DNS_CALLS = frozenset(("getaddrinfo", "GetAddrInfoW", "GetAddrInfoExW"))
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfo
WSAHOST_NOT_FOUND = 0x2AF9
# 유저 공간 끝 MmHighestUserAddress [관찰] run44 P1a (Src/nt/SystemInfo.h:15 SYSTEM_MAXIMUM_USER_MODE_ADDRESS 와 같은 값)
USER_SPACE_LAST = 0x7FFFFFFEFFFF
# [추측] 도구 규칙 — 05 335 핵심 1 · r15 0005921df448 seq 1844 → 2928 → 26932 (146 / 146 이 1661 번 이상, 나머지 49 는 0 — 00 셈)
IMAGE_TOP_SCAN_MIN = 100
# [추측] 도구 규칙 — r15 05b9f915afb9 끝 3000 줄 48 / 148 · 53e38c963cea 328 / 768 · 반례 ee6febf6f1a0 143 / 2400 · 753f9b5d1014 21 / 198
LOOP_DIR_MIN, LOOP_DIR_SHARE = 40, 0.25
# Src/nt/TeamSyscall.cpp:1351 진단 줄 · :1408 reason "limit" (ACTIVE_PROCESS_LIMIT :180) — r15 01b6ef6c4ab7 diag 3216
PROCESS_LIMIT_RE = re.compile(r"prepare_process status=0x[0-9a-fA-F]{8} reason=limit\b")
INET_OPEN_NULL_MIN = 5                 # 05 (마) B2 InternetOpen* 0 ≥ 5 (70eb836ff3d3)
HONEST_LOOP_RULES = {"std_output_loop": "limit_std_output", "connect_offline_retry": "limit_connect_retry",
                     "api_only_loop": "limit_api_loop", "qpc_busy_loop": "limit_qpc_loop",  # 작은 물음 D
                     "file_walk": "limit_file_walk"}  # 336 ⑥ · 375a B — 폴더 훑기 고리는 충실 [추측] 도구 규칙
PIPE_PREFIX = "\\??\\pipe\\"           # 122789db14d0 seq 229669 obj_name
# combase 창 만들기 실패 HRESULT (GetLastError 0 → E_OUTOFMEMORY) [정적] run131 RegisterOleWndClass +0x13980b · +0x139810
WINDOW_FAIL_EXIT = 0x8007000E
# [추측] 도구 규칙 — QA r12 ⑤ 고리 샘플 (팀원 대답 줄이 syscall 분모만 부풀림).
FALLBACK_LOOP_WORDS = ("epmapper_retry", "ept_map_not_registered")
# [추측] 도구 규칙 — r12 00d6741be24a seq 10006 → 10107 (거리 101) · 문턱 120 은 r10 클래스 재시도 문턱 (05) 을 이어 씀.
WINDOW_FAIL_LINES = 120
# [추측] 도구 규칙 — r10 0769bc260670 등 23 모두 거리 12 · 05 문턱 20.
MESSAGE_BOX_LINES = 20
# [추측] 도구 규칙 — QA r10 ⑤ · 05 정정 3 (7f08eef5197f 2639 / 3000 은 제외).
LOCK_PAIRS, LOCK_SHARE = 50, 0.9
# [추측] 도구 규칙 — r10 22bcb0eb5a8c 등 4 샘플의 늦은 import 실패 예외 값.
LATE_IMPORT_EXIT = 0xC06D007E
# STATUS_OBJECT_NAME_NOT_FOUND · STATUS_OBJECT_PATH_NOT_FOUND (MS-ERREF 2.3.1).
DLL_MISSING_STATUSES = frozenset((0xC0000034, 0xC000003A))
# [추측] 도구 규칙 — r10 0c59a605a918 diag 1715 (영어, ko\mscorrc.dll 못 찾을 때)
#   · r322 64cbf09cbb18 diag 1817 (v0.13.1 — AN01 뒤 ko\mscorrc.dll 찾음, EUC-KR 바이트를 진단 줄이 \xNN 글로 적은 그대로 "파일이나 어셈블리 '")
ASSEMBLY_HEADS = ("FileNotFoundException: Could not load file or assembly '",
                  r"FileNotFoundException: \xc6\xc4\xc0\xcf\xc0\xcc\xb3\xaa \xbe\xee\xbc\xc0\xba\xed\xb8\xae '")
ASSEMBLY_RE = re.compile("(?:" + "|".join(map(re.escape, ASSEMBLY_HEADS)) + r")([\w.]+)")
NATIVE_DLL_RE = re.compile(r"Unable to load DLL '([\w.]+)'")
# [추측] 도구 규칙 — r14 068577c2d351 diag 1759 · 1b35cec5442d diag 1786 (AN01 뒤 ko\mscorrc.dll 글 — 진단 줄 \xNN 글 그대로, raw 글)
TOSTRING_TEXT = r"Exception.ToString()\xc0\xcc \xbd\xc7\xc6\xd0"  # "…이 실패"
OOM_LINE_TEXT = r"\xbf\xb9\xbf\xdc: OutOfMemoryException.\x0a"  # "예외: OutOfMemoryException." 한 줄
# [추측] 도구 규칙 — 05 324 q1.py 창 (r14 120 모두 114 ~ 209 줄)
STATION_NAME_LINES = 250
STATION_NAME_KIND = 0x2                # NtUserGetObjectInformation 둘째 인자 — 이름 [추측] (AO 계획 · 05 T1)
CLR_CORE_IMAGE = "mscorlib.dll"        # image_map name (소문자 비교)
CLR_CORE_MAPS = 2
# [추측] 도구 규칙 — r14 068577c2d351 seq 11004 ~ 11007 (CLR 앱 폴더 찾기 차례 X.dll · X\X.dll · X.exe · X\X.exe)
ASSEMBLY_PROBE_SPAN = 6
GDIP_TEXT = "'Gdip'"                   # r14 12ff78d8473f diag 1951 "'Gdip'\xc0\xc7 …" (형식 이름은 글 언어와 상관없이 그대로)
DC_TEXTS = ("Win32Exception", "GetFontAutoScaleDimensions")  # r14 0dd86dcb86cc diag (Win32Exception 글 + 스택 맨 위)
# [추측] 도구 규칙 — r11 038cc0421ef5 · 009d7da84784 (05 정정 1 · QA r11 ①) · 문턱 = 05 stuck_an2.py gap.
STUCK_QUIET_LINES = 1500
NSI_NOTIFY_CODE = 0x12000F               # NSI_IOCTL_CODES 의 하나 (X04b) — 성공 대답만 셈
WORKER_CALLS = frozenset(("NtWorkerFactoryWorkerReady", "NtWaitForWorkViaWorkerFactory"))
# 05 385 ③ · r20 05dadebaac31 seq 3506 첫 인자 = 공장 핸들 [추측] 도구 규칙
WORKER_READY_KEEP = 64
NET_CALL_PREFIXES = ("WinHttp", "Notify")
NET_CALL_NAMES = frozenset(("CertGetCertificateChain",))
NET_OPEN_KEEP = 16
# [추측] 도구 규칙 — r11 01d56e9f4bfc seq 2969 → 3181 (05 정정 2).
EXTENDED_CREATE = 0x10000000             # [정적] semantics NtCreateFile — 옵션 확장 만들기 정보
OBJECT_NAME_NOT_FOUND = 0xC0000034       # STATUS_OBJECT_NAME_NOT_FOUND (MS-ERREF 2.3.1)
COPY_NAMES_KEEP = 64

# r16 01e4ff14c8bd seq 838 → 1206 · QA 342 ① [추측] 도구 규칙
APPHOST_PATH_TEXT = "Failed to resolve full path of the current executable"
APPHOST_PATH_SHOW = "Failed to resolve full path"
HOST_BIG_RE = re.compile(r"TeamHostFileReader too_large host=(.*?) size=(\d{1,20})(?!\d) limit=(\d{1,20})(?!\d)")
# r16 17f99c347607 seq 55858 · QA 342 ② [추측] 도구 규칙 · Src/nt/Process.cpp:1880 (실패 줄만).
TEB_FULL_RE = re.compile(r"MmCreateTeb status=0xc000009a(?![0-9a-fA-F])")
# r16 20c254004f8a seq 4 → 6 · QA 342 ⑧ [추측] 도구 규칙 · Src/nt/Section.cpp:314 (ecode=%d).
MAP_WHOLE_RE = re.compile(r"_MapWholeImageFile ecode=(-?\d{1,11}) status=0x[0-9a-fA-F]{8}")
# 05 374 ⑧ · r19 05eaed679b9f [추측] 도구 규칙 · cppcore 글 셋 ext/cppcore/Src/200_Common/PEParser.cpp:338 · :351 · :364
RSRC_PARSE_RE = re.compile(r"ParseResourceSection - Resource (Type|Name|Language) entry parsing failure")
RSRC_PARSE_NOTE = " · 앞 줄 ParseResourceSection 실패 — PE 전체 거절은 cppcore 버릇 (Src/nt/Section.cpp:314) [추측]"
# 05 374 ⑪ · r19 36ab5766b676 seq 7292864 → 7378927 [추측] 도구 규칙 · 팀원 멈춤 글 앞부분만 (Src/nt/Syscall.cpp:654 꼴)
# 팀원 ext/syscall/syscall_layer_cpp/src/file/nt_write_file.cpp:102 · nt_legacy_file_frontends.cpp:84 ·
# _scatter_gather.cpp:109 · nt_set_information_file.cpp:91
VFS_LIMIT_REASON = "virtual_fs_total_limit"
# STATUS_DISK_FULL [문서] MS-ERREF 2.3.1
# 팀원 ext/syscall/syscall_layer_cpp/src/file/_file_common.hpp:62 kDiskFull (BO01)
DISK_FULL = 0xC000007F
# 팀원 ext/syscall/syscall_layer_cpp/src/file/nt_write_file.cpp:101,103 · _scatter_gather.cpp:106,110
# nt_set_information_file.cpp:88,92 · nt_legacy_file_frontends.cpp:83,85 · src/layer.cpp:358,365,369,534
VFS_FULL_NAMES = frozenset(("NtWriteFile", "NtWriteFileGather", "NtSetInformationFile", "NtCopyFileChunk"))
# 05 394 ① · r21 90 / 90 · SEND_END_LINES 와 같은 값 [추측] 도구 규칙
VFS_FULL_END_LINES = 300
# r16 224306c3bafc seq 1407 등 · QA 342 ⑤·⑥ [추측] 도구 규칙
END_TEXT_RULES = (
    (r"Failed to load Python DLL", "dll_not_found", "python_dll"),
    (r"Unable to load '[^']+', error code 126", "dll_not_found", "app_dll"),
    (r"Failed to install global OS keyboard hook", "std_error", "keyboard_hook"),
    (r"LoadString failed, Error 15100|MUI 파일을 찾지 못했습니다", "std_error", "format_message"),
    (r"핸들이 잘못되었습니다|The handle is invalid", "std_error", "handle_invalid"),
    (r"\(os error 0\)|작업을 완료했습니다\.? *\(0\)|: 작업을 완료했습니다", "std_error", "error_success_text"),
    (r"Can't open nul", "std_error", "nul_device"),
    # 05 385 ⑦c · r20 20c254004f8a seq 13878 · diag 1493 [추측] 도구 규칙
    (r"Failed to connect to the service control manager", "std_error", "scm_connect"),
    # 05 385 ⑦c · r20 149a736ef944 seq 2473 · diag 400 [추측] 도구 규칙
    (r"decompression resulted in return code", "std_error", "pyi_decompress"),
)
# 05 385 ⑦c · r20 ac384387b729 seq 152171 · diag 619 [추측] 도구 규칙 — 종료 0 도 봄
END_TEXT_ANY_EXIT_RULES = ((r"Explorer\.exe not found", "env_value", "explorer_process_missing"),)

# Src/nt/Section.cpp:192 (AN02) — 진짜 이유 번호 전역 (0x140e2d838) 대신 진단 줄. 꼴 "reason=0x%02x status=0x%08x".
IMAGE_REJECT_RE = re.compile(r"MiParseImageSectionHeaders reason=0x([0-9a-f]{2}) status=0x([0-9a-f]{8})(?![0-9a-f])")
# [정적] ms/disassemble/ntoskrnl/MiParseImageSectionHeaders.asm +0x3aa (0x18 — +0x301 CMP R13D,[RAX+0x38] · +0x305 JA 뒤)
#   · +0x370 (0x13) — 둘 다 +0x37a MOV EAX,0xc000007b. 진짜도 섹션을 안 만듦 (run103 · 313 — 잘린 파일).
# 세부 말은 우리 시험 이름 (Test/SectionTest.cpp LastSectionPastFile · LastSectionRawOverflow) 을 따름.
IMAGE_REJECT_WORDS = {0x18: "last_section_past_file", 0x13: "section_raw_overflow"}

# 진단 줄 (diag.log). 덫 실패 줄만 `trap=… reason=` (Src/ntdll/LdrInit.cpp:2152-2153 — 성공 INFO 줄엔 reason= 없음)
TRAP_FAIL_RE = re.compile(r"\btrap=(\S+) reason=(\S+)")
PROMISE_RE = re.compile(r"call promise broken trap=(\S+) num=\S+ name=(\S+)")  # Src/nt/Syscall.cpp:307-309
TEAM_RE = re.compile(r"team hook failure num=\S+ name=(\S+) reason=(\S+)")  # Src/nt/Syscall.cpp:395
MODULE_RE = re.compile(r"InsertApiTraceModule name=(.*?) party=dll base=")  # Src/nt/ApiTrace.cpp:351
# Src/nt/ApiTrace.cpp:842 `dll_inner=%llu` — 64 비트 부호 없는 정수는 최대 20 자리 (더 길면 안 맞음, int() 상한 막기)
SUMMARY_RE = re.compile(r"ApiTraceSummary .*\bdll_inner=(\d{1,20})(?!\d)")
# Src/ntdll/LdrInit.cpp:7131 — 성공 때도 INFO 로 찍힘 → status ≠ 0 인 줄의 rcx 만 씀 (계획 216 :109)
THUNK_RE = re.compile(r"LdrInitializeThunk status=(0x[0-9a-fA-F]{1,16}) rip=0x[0-9a-fA-F]{1,16} "
                      r"rcx=(0x[0-9a-fA-F]{1,16})(?![0-9a-fA-F])")
# Src/nt/UserRun.cpp:168 (H07) — 끝 insn= 없는 266b 옛 꼴은 안 맞음 · 숫자 최대 20 자리 (SUMMARY_RE 꼴)
PROGRESS_RE = re.compile(r"RunUserThread progress tid=0x[0-9a-fA-F]{1,16} rip=0x[0-9a-fA-F]{1,16} "
                         r"rsp=0x[0-9a-fA-F]{1,16} seq=(\d{1,20}) insn=(\d{1,20})(?!\d)")
# 갈래 Y03 LdrInit.cpp — ilonly= 는 게스트 글의 이스케이프된 = 와 구별됨 (266a).
ILONLY_RE = re.compile(r"LdrpInitializeProcess cor header=0x[0-9a-fA-F]{1,16} .*\bilonly=1\b")
PENDING_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} "
                        r"\[p[^\]|]+\|t[^\]|]+\|e[^\]]+\] ERROR pe_emulator - (\w+) .*\bpending\s*$")
STD_TEXT_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} \[p[^\]|]+\|t[^\]|]+\|e[^\]]+\] INFO  pe_emulator - ParentStandardText stream=(?:output|error) offset=\d{1,20} size=\d{1,20} text=(.*)$")
# Src/nt/TeamSyscall.cpp:1762-1764 · Src/DiagLog.cpp:12-29 — 266a 4096 바이트 × 이스케이프 4 배 × 2 스트림.
STD_TEXT_LIMIT = 32768
# 정규식에 넣는 진단 줄 앞 바이트 — 상자가 쓴 긴 한 줄의 되짚기 (줄 길이 제곱) 막기 (계획 M).
# r210 진단 줄 최대 498 B (build/r210_c1/runs diag.log 18 개) 라 진짜 줄은 안 잘림
DIAG_LINE_LIMIT = 1024
# meta 숫자 칸 상한 — 상자가 위조한 큰 수로 셈 (float 나눗셈) 이 터지지 않게 (계획 M).
# 정상 값: Script/round_runner.py:200-207 exit_code 0~128·signal 양수 · :451 wall_s ≥ 0 · max_rss_kb ≥ 0
META_NUMBER_LIMIT = 2 ** 63

# 원인 말 (계획 G 표 :139-157 — 차례·뜻 그대로)
CAUSE_WORDS = (
    ("time_limit", "실행기 시간 한도 (벽시계) 에 걸려 죽음"),
    ("log_limit", "이벤트·진단 로그 크기 한도 (`RLIMIT_FSIZE`) 에 걸려 죽음"),
    ("memory_limit", "신호 9, 시간 초과 아님 — cgroup 메모리 한도 `[추측]`"),
    ("emulator_crash", "에뮬레이터가 신호로 죽음 (abort·segfault 등)"),
    # 아래 다섯 줄 (cpu_exception · dll_not_found · dll_init_failed · hard_error · syscall_fail) 은
    # lab/bottleneck_types.csv:8·:2·:4·:5·:7 (217) 뜻과 같게 (계획 Q01 :111-114)
    ("cpu_exception", "게스트 CPU 잘못으로 그 프로세스가 끝남 (멈춤 · 첫 기회 뒤 안 받힘 · NtRaiseException 되풀이 E1d) — "
                      "세부 = UC_ERR 이름 → 멈춘 자리 (시스템 모듈+오프셋) → rcx 자리 · INSN_INVALID 의 AVX 256 비트 명령은 avx256"),
    ("deadlock", "모든 스레드가 잠들어 멈춤 (`NO_READY_THREAD`, D65)"),
    ("insn_limit", "ntdll 엔진 덫 명령 상한"),
    ("call_promise", "덫 호출 약속을 어긴 syscall"),
    ("team_hook_failure", "팀원 syscall 훅 실패"),
    ("dll_not_found", "로더가 DLL 을 못 찾음 (`0xC0000135`) — 세부 = DLL 이름 (로그에 있을 때만) · exit 단계 = 늦은 import 종료 `0xC06D007E` 앞에 못 찾은 .dll [추측] (G1)"),
    ("proc_not_found", "로더가 export 를 못 찾음 — 서수 (`0xC0000138`) / 이름 (`0xC0000139`)"),
    ("dll_init_failed", "DLL 초기화 실패 — 로더 `0xC0000142` (init) 또는 LoadLibrary* 가 올렸다 내리고 0 "
                        "(entry·exit — 종료 코드 상관없이 D77 ①)"),
    ("hard_error", "그 밖 하드 에러 (첫 인자 status) — 끝 바로 앞 오류 꼴 (0xC·0xD) 하드 에러 뒤 끝나면 exit (D77 ②)"),
    ("syscall_default", "기본 대답 (몸 없음·team_reason) 을 받은 뒤 멈추거나 곧 끝남 — 세부 = syscall 이름"),
    ("syscall_fail", "팀원·우리 몸 (`by service`) syscall 실패 status 를 받은 뒤 멈추거나 곧 끝남 (exit · D79) — 세부 = syscall 이름"),
    ("std_error", "끝까지 갔으나 끝 앞 표준 출력·오류 글 (266a ParentStandardText) 이 Windows API 실패를 말함 → 에뮬레이터 탓 [추측] (D79) — 세부 = 글 꼴"),
    ("fail_exit", "done 꼴이지만 종료값이 실패 꼴 — 힙 깨짐 `0xC0000374` · CLR `0x80131700` (D113) · PowerShell 시작 실패 `0xFFFF0000` [추측] — 세부 = 종료값"),
    ("env_value", "에뮬레이터가 내보이는 값 (KUSER_SHARED_DATA 칸 · 임시 stub 창 · identity) 이 진짜 PC 와 달라 "
                  "exe 가 그 값을 보고 곧 스스로 끝 — syscall 실패 · 기본 대답이 아님 (세부 = 값 이름) [추측]"),
    ("engine_failed", "nt·ntdll 엔진이 실패를 돌려줌 (표준 오류 줄 status)"),
    ("no_native_entry", "IL 전용 .NET — 옛 판은 exe 시작 주소로 감 (entry) · Y03 뒤는 ntdll 초기화 공사 중 멈춤 (init, 세부 = 공사 중 함수)"),
    ("unknown", "위에 안 맞음"),
)
RUNNER_KEYS = ("timeout", "mem", "mem_total", "log_max", "jobs", "repo_head", "repo_dirty", "emulator_sha256")

# apply (계획 212) — 결과 CSV 채우기 · 회차 열 이름은 round_names 가 만든다 (계획 Q02 C)
APPLY_NOTE_LIMIT = 300                   # 계획 I
# r06 규칙 — QA extra13.py 5 절 정규식 그대로 (rule_exit_default 의 note 꼴).
# r13 00fff202b71c (normal) · 22d12b8f0a3d (malware) [추측] 도구 규칙
R06_NOTE_RE = re.compile(r"^(\S+) 안 기본 대답 (\S+) \((\w+)\) seq (\d+) → rax 0x0 → 끝")
R06_PREFIX = f"exit{ARROW}syscall_default"
LONGRUN_ROOT = os.path.join("lab", "runs", "longrun")  # D139 Q4 [추측] 도구 규칙
DECISION_HEADER = ("match", "bottleneck", "note")
PROBLEM_SHOW = 20                        # 계획 E — 멈춤 목록 앞 20
WORSE_SHOW = 50                          # 계획 Q02 C — 나빠짐 표 앞 50
SHA_RE = re.compile(r"[0-9a-f]{64}")
MATCH_SHA_RE = re.compile(r"[0-9a-fA-F]{64}")   # 결정 match 는 대소문자 무시 (계획 결정 파일 꼴)
UTF8_BOM = b"\xef\xbb\xbf"


# ---------------------------------------------------------------- 글 다듬기 (계획 M)

def clean_text(text, limit=CELL_LIMIT):
    """limit 글자에서 먼저 자르고 제어·보이지 않는 서식 글자를 `?` 로 바꾼다 (계획 212 P)."""
    # Cc = C0·DEL·C1 · Cf = 방향 바꿈·폭 0 · Cs = 짝 없는 대리 글자 (UTF-8 로 못 씀) · Zl·Zp = 줄 나눔
    # 한 글자 → 한 글자라 자르는 차례를 바꿔도 결과 같음 — 큰 글에서 목록만 작아짐
    out = ["?" if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp") else ch for ch in str(text)[:limit]]
    return "".join(out)


def clean_token(text, limit=CELL_LIMIT):
    """clean_text 뒤 `|`·`,`·`→`·공백을 `_` 로 (세부·후보·모듈 이름 칸)."""
    return "".join("_" if ch in "|,→" or ch.isspace() else ch for ch in clean_text(text, limit))


def md_cell(text):
    """표 칸 글: clean_text 뒤 `\\` → `\\\\` 다음 `|` → `\\|` (계획 212 P)."""
    return clean_text(text, NOTE_LIMIT).replace("\\", "\\\\").replace("|", "\\|")


def parse_hex(value):
    """`0x…` 16 진 글 → 정수. 글이 아니거나 못 풀면 None."""
    if not isinstance(value, str):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def first_line(text):
    """표준 오류 첫 줄 (없으면 `-`)."""
    line = text.splitlines()[0] if text else ""
    return clean_text(line) if line.strip() else "-"


def plain_int(value):
    """bool 이 아닌 정수만 (아니면 None)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


# ---------------------------------------------------------------- 이벤트 흘려 읽기 (Src/EventLog.cpp:41-327 칸 이름)

def build_dump_index(root):
    """덤프의 파일·폴더 상대 길을 대소문자 없이 찾을 색인으로 만든다."""
    index = set()
    for folder, dirs, files in os.walk(root, followlinks=True):
        rel = os.path.relpath(folder, root)
        prefix = "" if rel == "." else rel.replace("/", "\\") + "\\"
        index.update((prefix + name).casefold() for name in files + dirs)
    return frozenset(index)


def set_dump_index(index):
    """차례 실행과 풀 자식이 쓸 덤프 색인을 지정한다."""
    global DUMP_INDEX
    DUMP_INDEX = index


def dump_rel(raw):
    """게스트 Windows 절대 길이 덤프에 있으면 상대 길을 돌려준다."""
    if not isinstance(raw, str) or not raw.casefold().startswith(GUEST_WINDOWS):
        return None
    rel = raw.casefold()[len(GUEST_WINDOWS):].rstrip("\\")
    return rel if rel in DUMP_INDEX else None


class CallFrame:
    """스레드 더미의 열린 맨 위 부름 하나 — 그 안 올린·내린 image (계획 216 :57·:62)."""

    __slots__ = ("seq", "fn", "maps", "map_count", "unmaps", "base", "dump_dll", "epmapper", "ept_map")

    def __init__(self, seq, fn, base=0):
        self.seq, self.fn = seq, fn
        self.dump_dll = None
        self.epmapper = None               # (첫 실패 seq, 셈) — 그 부름 안 epmapper 연결 실패, 320 ⑩
        self.ept_map = None  # (첫 seq, 셈) — 그 부름 안 팀원 ept_map "등록 없음" (369d)
        self.base = base                    # 열 때 그 스레드 syscall 셈 — 부름 안 syscall = 돌아올 때 셈 − base (Q01)
        self.maps = []                      # (이름, base) 처음 CALL_MAPS 개
        self.map_count = 0
        self.unmaps = set()                 # 내린 base (CALL_UNMAPS 까지) — 들었나만 봄, 차례 안 씀


# 끝 시작 전 돌아온 맨 위 부름 — 시작·돌아온 seq · fn · rax 글 · 그 안 잘못 (seq, 이름, team_reason, 원인, 객체 이름)
# · LoadLibrary 실패 DLL · 돌아온 뒤 셈 부름 수 (거리 = 지금 셈 − mark, Q01)
Returned = collections.namedtuple("Returned", "start ret fn rax errors dll mark")
# 규칙 6b′ 부름 밖 잘못 — seq · syscall 이름 · team_reason · 원인 · tid · 객체 이름 · 그때 셈 부름 수
Outside = collections.namedtuple("Outside", "seq name reason cause tid obj mark")


def syscall_error(event, status):
    """잘못 (에뮬레이터 탓 syscall) 이면 원인 말, 아니면 None (계획 216 :58)."""
    # by·team_reason Src/EventLog.cpp:242-262 · 쓰는 자리 Src/nt/Syscall.cpp:515-531
    if event.get("by") == "default":
        return "syscall_default"
    if text_field(event, "team_reason") and status is not None and status >= FAIL_STATUS:
        return "syscall_fail"
    return None


# [정적] ext/syscall/syscall_layer_cpp/src/process/nt_query_information_process.cpp:112 case 0x1e
# 겹침 :151 stop("overlapping_outputs")
# 이름 ProcessDebugObjectHandle 은 [추측] — PROCESSINFOCLASS 는 PDB 에 없음
# (internals runs/03_sprint/run51-eprocess-later-해설.md:166)
DEBUG_OBJECT_CLASS = 0x1E
# QA 356 ② "100 줄 안" · r17 20e8ac132992 seq 868 → 869 → 871 · 28ccde0f292a seq 755 → 757 → 821 [추측] 도구 규칙
DEBUG_OVERLAP_LINES = 100
# STATUS_INVALID_IMAGE_FORMAT [문서] MS-ERREF 2.3.1
INVALID_IMAGE_FORMAT = 0xC000007B
# 팀원 PE32+ 만 읽음 (ext/syscall/syscall_layer_cpp/src/process/_pe_image.hpp:27) → x86 자식 은 [추측]
# 도구는 로그 줄 (by team · 0xc000007b) 로만 가름
# QA 356 ③ "300 줄 안" · r17 4cf1a43a0610 seq 5172 → 5182 → 5359 [추측] 도구 규칙
PE32_CHILD_LINES = 300

# [정적] run143 kernelbase GetVolumeNameForRoot +0x162 MOV EDX,0x4d0008 — 볼륨 이름 묻기
MOUNTDEV_NAME_CODE = 0x4D0008
# QA 356 ① 창 · r17 ioctl → 예외 그 스레드 syscall 2 줄 169 · 3 줄 17
# 0005921df448 seq 14848 → 14850 [추측] 도구 규칙
MOUNTDEV_SYSCALLS = 6
# [정적] ms/disassemble/ntdll/RtlCopyMemory.asm entry rva 0x166500
# +0x2a9 RET (1 바이트) → 끝 0x1667aa 안 듦
RTL_COPY_MEMORY = (0x166500, 0x1667AA)
# QA 398 ① · 멈춤 바로 앞 같은 스레드 기본 대답 → 말 (작은 물음 A 표 두 줄만) [추측] 도구 규칙
STOP_DEFAULT_WORDS = {
    # 팀원 ext/syscall/syscall_layer_cpp/src/alpc/legacy_lpc_service_message.cpp:19 · r22 00095f51eb3f seq 1394 → 1395
    ("NtAlpcSendWaitReceivePort", "legacy_lpc_message_service_unconfigured"): "csr_message_default",
    # 팀원 ext/syscall/syscall_layer_cpp/src/object/nt_query_object.cpp:58 · r22 00065e5ed7cf seq 1168 → 1169
    ("NtQueryObject", "object_name_information_unavailable"): "key_name_default",
}
# 05 357 ⑩ · r17 send 돌아옴 → #DE 23 줄 ×10 · 50 ~ 63 줄 ×7
# 1adb3b5ba962 seq 42582 → 42605 [추측] 도구 규칙
SEND_FAULT_LINES = 100
# [추측] 도구 규칙 — r18 QA ⑤ 60 ~ 121 · PE32_CHILD_LINES 와 같은 값
# r18 8ea41018e473 seq 2198 → 2258 · b37413c71521 seq 291623 → 291696
SEND_END_LINES = 300
# [추측] 도구 규칙 — 05 366 ⑧ · r18 runas 돌아옴 → 끝 121 ~ 290 줄 (00 셈) · SEND_END_LINES 와 같은 값
# r18 30c8e1a601a7 seq 63311 → 63505 · 15e8c703e4f1 seq 4687 → 4808
RUNAS_END_LINES = 300
RUNAS_VERB = "runas"
# 05 374 ⑩ · r19 b3a62167e174 seq 2103 → 10159 → 10254 → 10440 [추측] 도구 규칙
# texts.lpOperation Src/nt/ApiTrace.cpp API_TEXT_ARGS ShellExecuteA·W 2 lpOperation · MS Learn ShellExecuteW "Return value" — 32 보다 크면 성공
RUNAS_OPERATION_CALLS = ("ShellExecuteW", "ShellExecuteA")
SHELL_EXECUTE_FAIL_MAX = 32
# 05 374 ⑫ · r19 7b9778ed8559 seq 639 → 640 → 642 → 648 [추측] 도구 규칙 — r19 6 줄 · PE32_CHILD_LINES 와 같은 값
CREATE_MISSING_END_LINES = 300
CREATE_PROCESS_CALLS = ("CreateProcessA", "CreateProcessW")
# STATUS_INTEGER_DIVIDE_BY_ZERO [문서] MS-ERREF 2.3.1
INTEGER_DIVIDE_BY_ZERO = 0xC0000094
# [정적] ext/syscall/syscall_layer_cpp/src/memory/nt_create_section.cpp:72 a[6] (파일 핸들) 이면 stop
FILE_SECTION_REASON = "named_or_file_backed_section_unsupported"
# QA 356 ④ · r17 f2d2faad3200 seq 159881 · diag 518 [추측] 도구 규칙
CORELIB_TEXT = "Failed to load System.Private.CoreLib.dll"
# MEM_RESERVE_PLACEHOLDER — MS Learn VirtualAlloc2 참고 · [정적] semantics NtAllocateVirtualMemoryEx 넷째 인자 AllocationType
# · QA r18 ⑥ · r18 f2d2faad3200 seq 160064 args[3] 0x42000 [추측] 도구 규칙
MEM_RESERVE_PLACEHOLDER = 0x40000
# STATUS_INVALID_PARAMETER [문서] MS-ERREF 2.3.1
INVALID_PARAMETER = 0xC000000D
# [정적] run169 (가) 0x1d ThreadWow64Context — 대상 기계가 x86 (0x14c) 아니면 0xc000000d
THREAD_WOW64_CONTEXT = 0x1D
# QA 398 ③ · r22 70ed41327068 seq 54860 → 54988 (128 줄) · PE32_CHILD_LINES 와 같은 값 [추측] 도구 규칙
CHILD_CONTEXT_LINES = 300
# STATUS_PENDING [문서] MS-ERREF 2.3.1 — GetExitCodeProcess 의 STILL_ACTIVE (259)
STATUS_PENDING = 0x103
# 05 385 ④ · r20 001ed28bb197 seq 5556 → 5693 → 5699 [추측] 도구 규칙
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getdlgitem
DIALOG_ITEM_CALL = "GetDlgItem"
# 05 385 ④ · r20 MessageBox 돌아옴 → 끝 시작 191 ~ 870 줄 [추측] 도구 규칙
DIALOG_ITEM_END_LINES = 1000
# 05 394 ② · r21 0005921df448 seq 21289 → 22411 → 22465 · 143 / 143 [추측] 도구 규칙
ELEVATION_CALLS = ("_GetCoCreateInstanceAsAdminHandle",)
# 05 394 ③ · r21 001ed28bb197 seq 4282 → 7424 → 7569 [추측] 도구 규칙
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowtextw
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setdlgitemtextw
WINDOW_TEXT_SET_CALLS = frozenset(("SetWindowTextA", "SetWindowTextW", "SetDlgItemTextA", "SetDlgItemTextW"))
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getwindowtextw
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getwindowtextlengthw
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getdlgitemtextw
WINDOW_TEXT_GET_CALLS = frozenset(("GetWindowTextA", "GetWindowTextW", "GetWindowTextLengthA",
                                  "GetWindowTextLengthW", "GetDlgItemTextA", "GetDlgItemTextW"))
# 05 385 ⑫ · r20 30438ad34a3f seq 2619 → 2620 · 10 / 10 바로 뒤 [추측] 도구 규칙
SD_QUERY_SYSCALLS = 1
# 05 385 ⑨ · r20 56768dc2486a seq 30896 → 31059 · 거리 159 ~ 220 [추측] 도구 규칙
# MS Learn 참고: https://learn.microsoft.com/en-us/windows/win32/api/gdiplustypes/ne-gdiplustypes-status
GDIP_HDC_LINES = 300
# [정적] run152 ntdll32 _LdrpInitializationFailure@4 +0x5a PUSH
APP_INIT_FAILURE = 0xC0000145
# [정적] run152 CsrpConnectToServer +0x1b6 NtOpenSection · SharedSection 이름 (101 · 300 줄)
WOW64_INIT_WALLS = (("NtOpenSection", re.compile(r"\\Sessions\\\d+\\Windows\\SharedSection", re.IGNORECASE),
                     "csr_shared_section"),)
# 05 357 ⑫ · r17 0769bc260670 diag 3977 ~ 3982 · 2375a6489fc3 diag 7577 ~ 7578
# 맨 위 틀 = 기다림 (위치: / at) [추측] 도구 규칙
CLR_WAIT_RE = re.compile(
    r"COMException\b[^\n]*?(?:0x80004005|E_FAIL)[^\n]*\n\s*\S+ System\.Threading\."
    r"(Monitor\.ObjWait|WaitHandle\.WaitOneNative)\(")
# 443a · D313 [정적] ms/disassemble/kernelbase/CreateProcessInternalW.asm +0xeb1
# [추측] 도구 규칙 — r17 0769bc260670 seq 26691 WerFault.exe 다음 줄과 연결
WER_PROCESS_FLAG = 0x400
# 443a · D313 [정적] ms/disassemble/ntoskrnl/PspAllocateProcess.asm +0x1166, +0x1189
# [문서] MS-ERREF 2.3.1 STATUS_PRIVILEGE_NOT_HELD
PRIVILEGE_NOT_HELD = 0xC0000061


def wer_launch(event):
    """예외 뒤 WerFault 를 띄우는 NtCreateUserProcess 인지 확인한다 (옛 기본 대답·새 팀원 0xc0000061)."""
    # 05 357 ⑪ · 311 — 예외 뒤 WerFault 띄우기는 잘못 · 자식 만들기 아님
    # r17 0769bc260670 seq 26691 → 26693 [추측] 도구 규칙
    if text_field(event, "name") != "NtCreateUserProcess":
        return False
    if event.get("by") == "default" and event.get("team_reason") == BEH_WER_REASON:
        return True
    # 443a · r442a 011c24bce46c seq 16391 — 443b 뒤 팀원이 SeTcb 없음으로 거절 [추측] 도구 규칙
    args = event.get("args")
    flags = parse_hex(args[6]) if isinstance(args, list) and len(args) > 6 else None
    return (event.get("by") == "team" and parse_hex(event.get("status")) == PRIVILEGE_NOT_HELD
            and flags is not None and flags & WER_PROCESS_FLAG != 0)


WER_LAUNCH, WER_RETRY, WER_LINE = "launch", "retry", "wer"
# [정적] ms/disassemble/kernel32/StartCrashVertical.asm +0x15b CMP EDI,0x3 · +0x2f1 INC EDI — 시도 셋, 재시도 둘
WER_RETRIES = 2
# [추측] 도구 규칙 — 485b · r485_rv1 92c2785dee34 seq 1108 · 1114
WER_IMAGE = "werfault.exe"
# [추측] 도구 규칙 — 485b · D392 · r485_rv1 92c2785dee34 seq 4258
WER_RUN_EVENTS = ("run_end", "stop")


class WerWatch:
    """실패한 WER 띄우기의 같은 스레드 재시도와 확인된 자식을 추적한다."""

    def __init__(self):
        """스레드별 재시도와 WER 프로세스 집합을 준비한다."""
        self.armed, self.pids = {}, set()
        self.first = self.first_exit = self.kind = None

    @staticmethod
    def image_name(path):
        """경로 구분자 둘과 대소문자를 정규화한 끝 이름."""
        return re.split(r"[\\/]", path or "")[-1].casefold()

    def add_pid(self, pid):
        """읽을 수 있는 pid만 넣고 첫 WER pid를 보관한다."""
        if pid is not None:
            self.pids.add(pid)
            if self.first is None:
                self.first = pid

    def feed(self, event):
        """현재 줄의 구분을 저장하고 돌려준다."""
        self.kind = self.classify(event)
        return self.kind

    def classify(self, event):
        """확인된 WER 줄, 무장된 이미지, 띄우기와 재시도 순으로 본다."""
        pid, tid = parse_hex(event.get("pid")), text_field(event, "tid")
        target = event.get("target")
        mapped = (parse_hex(target.get("pid")) if event.get("ev") == "image_map"
                  and isinstance(target, dict) else None)
        child = event.get("child")
        child = child if isinstance(child, dict) else {}
        status = parse_hex(event.get("status"))
        create = event.get("ev") == "syscall" and event.get("name") == "NtCreateUserProcess"
        # [문서] MS-ERREF 2.3 — Sev 10·11 은 NT_SUCCESS 아님.
        success = status is not None and status < 0x80000000
        if pid in self.pids or mapped in self.pids:
            if create and success:
                self.add_pid(parse_hex(child.get("pid")))
            if event.get("ev") == "process_exit" and pid == self.first:
                self.first_exit = text_field(event, "status")
            return WER_LINE
        if ((pid, tid) in self.armed and mapped is not None
                and self.image_name(text_field(event, "name")) == WER_IMAGE):
            self.add_pid(mapped)
            return WER_LINE
        if create:
            return self.create_kind(event, (pid, tid), status, child)
        return None

    def create_kind(self, event, key, status, child):
        """실패 띄우기만 무장하고, 두 번까지 재시도한 뒤 무장을 푼다."""
        failed = status is not None and status >= 0x80000000
        if wer_launch(event):
            if failed:
                self.armed[key] = WER_RETRIES
            return WER_LAUNCH
        if key not in self.armed:
            return None
        if failed:
            self.armed[key] -= 1
            if not self.armed[key]:
                del self.armed[key]
            return WER_RETRY
        if status is not None:
            del self.armed[key]
            pid = parse_hex(child.get("pid"))
            if pid in self.pids or self.image_name(text_field(child, "image_path")) == WER_IMAGE:
                self.add_pid(pid)
                return WER_RETRY
        return None


def is_top_call(event):
    """맨 위 부름 — chain 없음 · callee sys · caller 가 sys 아님 (계획 216 :57, Src/EventLog.cpp:283-299)."""
    return "chain" not in event and event.get("callee") == "sys" and event.get("caller") != "sys"


def api_name(fn):
    """`모듈!함수` → 함수 (`!` 없으면 통째)."""
    return fn.rsplit("!", 1)[-1] or fn


def short_name(fn):
    """함수 이름 — api_name 에서 앞 `_o_` 를 뗌 (표 찾기에만, 계획 Q01 :44 · r01 691d8d494b4e seq 1487 `_o_exit`)."""
    name = api_name(fn)
    return name[3:] if name.startswith("_o_") and len(name) > 3 else name


def text_call_name(fn):
    """글 내기 부름이면 보일 이름 (TEXT_CALLS 이름 또는 맞은 C++ 앞글), 아니면 None (계획 237 :47-49)."""
    name = short_name(fn)                   # `_o_fputc` → `fputc` (ucrt 꼴)
    if name in TEXT_CALLS:
        return name
    return next((prefix for prefix in TEXT_CALL_PREFIXES if name.startswith(prefix)), None)


def object_name(event):
    """잘못 syscall 줄의 이름 (note `이름 …`) — obj_name (root 0 아니면 덧붙임) → 글 칸 셋, 없으면 None."""
    # 칸 Src/EventLog.cpp:236-283 · 값 꼴 :642-662 — r220_rv1 313eae524412 seq 193 ~ 197 `\Device\CNG`
    name = text_field(event, "obj_name")
    if name:
        root = parse_hex(event.get("obj_root"))
        return clean_text(f"{name} (root {event['obj_root']})" if root else name)
    for field in NAME_TEXT_FIELDS:
        text = text_field(event, field)
        if text:
            return clean_text(text)
    return None


def hard_text(event):
    """NtRaiseHardError `param_strs` 의 빈 아닌 글들 → (이은 글, 첫 글), 없거나 글 목록이 아니면 None (계획 Q01 :60·Q03 3)."""
    # r220_rv1 000226b0dd37 seq 216 `["libcrypto-3-x64.dll"]` · 0d05e81c571a seq 732 (Src/EventLog.cpp:236-283)
    strs = event.get("param_strs")
    if not isinstance(strs, list) or not all(isinstance(text, str) for text in strs):
        return None
    strs = [text for text in strs if text.strip()]  # 빈 글·공백만인 글은 없는 것 (계획 Q03 3 ③)
    if not strs:
        return None
    return clean_text("; ".join(strs)), strs[0]


def name_piece(obj):
    """note 조각 ` · 이름 <이름>` (없으면 빈 글)."""
    return f" · 이름 {obj}" if obj else ""


def ioctl_code(event):
    """IOCTL 인자 여섯째의 아래 32 비트만 읽는다."""
    # r09 009ee3f5c336 seq 263204 · 263208 — 위 비트 쓰레기는 버린다.
    args = event.get("args")
    code = parse_hex(args[5]) if isinstance(args, list) and len(args) > 5 else None
    return code & 0xFFFFFFFF if code is not None else None


def ept_map_reply(event):
    """팀원이 ept_map 응답을 기록한 syscall 줄인지 본다."""
    # r18 045e0dc95dbf seq 1841 · 답 종류 2 (fault) 는 안 셈 — 369e [추측] 도구 규칙
    if not isinstance(event, dict) or event.get("ev") != "syscall":
        return False
    svc = event.get("svc")
    return (event.get("name") == "NtAlpcSendWaitReceivePort" and event.get("by") == "team"
            and isinstance(svc, dict) and parse_hex(svc.get("iface")) == EPM_IFACE
            and parse_hex(svc.get("proc")) == EPT_MAP_PROC
            and parse_hex(svc.get("reply")) == RPC_REPLY_RESPONSE)


def sspi_reply(event):
    """팀원 lsasspirpc 응답의 프로시저 번호를 읽는다."""
    # [정적] run135 연결 · run167 2-c 호출, 답 종류는 EPM_IFACE 로그 계약과 같다.
    if not isinstance(event, dict) or event.get("ev") != "syscall":
        return None
    svc = event.get("svc")
    if (event.get("name") == "NtAlpcSendWaitReceivePort" and event.get("by") == "team"
            and isinstance(svc, dict) and parse_hex(svc.get("iface")) == SSPI_IFACE
            and parse_hex(svc.get("reply")) == RPC_REPLY_RESPONSE):
        return parse_hex(svc.get("proc"))
    return None


def rpc_fault(event):
    """팀원이 기록한 RPC fault 의 인터페이스·프로시저·상태를 읽는다."""
    # r18 30c8e1a601a7 seq 62445 · f3c20762993d seq 25266 [추측] 도구 규칙
    if not isinstance(event, dict) or event.get("ev") != "syscall":
        return None
    svc = event.get("svc")
    if (event.get("name") == "NtAlpcSendWaitReceivePort" and event.get("by") == "team"
            and isinstance(svc, dict) and parse_hex(svc.get("reply")) == RPC_REPLY_FAULT):
        return (parse_hex(svc.get("iface")), parse_hex(svc.get("proc")),
                clean_text(text_field(svc, "rpc_status") or "?"), parse_hex(svc.get("rpc_status")))
    return None


def net_line(event):
    """끝 구간 고리에 쓰는 syscall 줄 표시, 나머지는 빈 자리다."""
    # r09 009ee3f5c336 seq 263202 ~ 263208 · 00f799dc6756 seq 17378 ~ 17388
    if not isinstance(event, dict):
        return None
    if (event.get("ev") == "api_ret" and short_name(text_field(event, "fn") or "") == SEND_REQUEST_CALL
            and parse_hex(event.get("rax")) == 0):
        return "send_false"
    if event.get("ev") != "syscall":
        return None
    if ept_map_reply(event):
        return "ept_map"
    name, default = event.get("name"), event.get("by") == "default"
    if name == "NtCreateFile" and default and (text_field(event, "obj_name") or "").casefold() == "\\??\\nsi":
        return "nsi"
    if name == "NtDeviceIoControlFile":
        code, status = ioctl_code(event), parse_hex(event.get("status"))
        if code in NSI_IOCTL_CODES and status == NSI_FAIL_STATUS:
            return "nsi_fail"
        if code == CONNECT_EX_CODE and status == CONNECT_EX_STATUS:
            return "connect_ex"
    if name == "NtSetInformationFile" and default and event.get("team_reason") == "unsupported_file_information_class":
        return "port"
    # r12 009d7da84784 seq 111160 — AF 뒤 epmapper 정직한 실패 [추측] 도구 규칙
    if ((name or "").startswith("NtAlpcConnectPort") and event.get("by") == "team"
            and parse_hex(event.get("status")) == OBJECT_NAME_NOT_FOUND
            and (text_field(event, "port_name") or "").casefold().endswith("epmapper")):
        return "epmapper"
    return None


def net_loop(scan):
    """끝 창의 포트·Nsi 고리를 세부 튜플과 note 조각으로 바꾼다."""
    # [추측] 도구 규칙 — QA r09 손 보정 extra9.py:26-31 차례·문턱
    counts = collections.Counter(scan.net_tail)
    if counts["connect_ex"] >= CONNECT_EX_MIN:
        # r11 6b8870a3bd01 seq 10687 · 10724 — 포트 ×0 (갈래 AA01 뒤 · QA r11 extra11.py:35-43) [추측] 도구 규칙
        pieces = (("NtDeviceIoControlFile", "connect_offline_retry") if counts["port"] == 0
                  else ("NtSetInformationFile", "iocp_bind_default"))
        return (pieces,
                f" · 끝 {NET_TAIL_LINES} 줄 ConnectEx 0xc000023c ×{counts['connect_ex']}"
                f" · 포트 묶기 기본 대답 ×{counts['port']}")
    if counts["nsi"] >= NSI_OPEN_MIN and counts["nsi_fail"] >= NSI_FAIL_MIN:
        return (("NtCreateFile", "nsi_unsupported"),
                f" · 끝 {NET_TAIL_LINES} 줄 \\??\\Nsi 열기 기본 대답 ×{counts['nsi']}"
                f" · 어댑터 묻기 0xc0000024 ×{counts['nsi_fail']}")
    return None


def nsi_stuck(scan, detail, deadlock, waiters=()):
    """알림 등록 뒤 멈춘 스레드를 세부와 설명 조각으로 바꾼다."""
    # r11 038cc0421ef5 seq 82214 · 82388 ~ 82428 (한도) · 009d7da84784 seq 2063 ~ 2233 (교착) · 반례 009ee3f5c336 (epmapper 0) [추측] 도구 규칙
    if scan.nsi_ok is None or scan.epmapper is None:
        return nsi_worker_stuck(scan, detail, deadlock, waiters)
    candidates = [(scan.thread_last[key], key) for key, names in scan.thread_sys.items()
                  if "NtCreateEvent" in names and (deadlock or
                      (scan.last_seq - scan.thread_last[key] > STUCK_QUIET_LINES and scan.net_open.get(key)))]
    if not candidates:
        return nsi_worker_stuck(scan, detail, deadlock, waiters)
    _, key = min(candidates)
    opened = scan.net_open.get(key)
    seq = next(reversed(opened)) if opened else None
    call = f" {clean_text(opened[seq])} seq {seq}" if opened else ""
    pieces = (detail, "nsi_notify_rpc") if detail is not None else ("nsi_notify_rpc",)
    piece = (f" · 막힌 스레드 {key[1]}{call} 마지막 NtCreateEvent 뒤 조용"
             f" · Nsi 0x12000f 성공 ×{scan.nsi_ok[1]} · epmapper 기본 대답 ×{scan.epmapper[1]} [추측]")
    return pieces, piece


def nsi_worker_stuck(scan, detail, deadlock, waiters):
    """알림 뒤 연결만 하고 멈춘 스레드를 찾는다."""
    # 05 385 ③ ⑬ · r20 05dadebaac31 seq 3806 → 3815 → 4484 [추측] 도구 규칙
    # Src/nt/Process.cpp _CreateCidHandle: pid · tid 번호가 겹치지 않아 waiters 는 tid 만 비교한다.
    tids = {item.get("tid") for item in waiters if isinstance(item, dict)}
    candidates = [(connect, key, nsi) for key, (nsi, connect) in scan.nsi_threads.items()
                  if connect is not None and (key[1] in tids if deadlock else
                      scan.last_seq - scan.thread_last[key] > STUCK_QUIET_LINES)]
    if not candidates:
        return None
    connect, key, nsi = min(candidates)
    factory = scan.worker_factory.get(key)
    worker, fresh = "풀 일꾼 아님", ""
    if factory:
        worker = f"공장 {clean_text(factory[0])} 일꾼"
        count = sum(seq > connect and tid != key[1]
                    for seq, tid in scan.worker_ready.get((key[0], factory[0]), ()))
        fresh = f" · 같은 공장 새 일꾼 {count}"
    pieces = (detail, "nsi_notify_rpc") if detail is not None else ("nsi_notify_rpc",)
    piece = (f" · 막힌 스레드 {key[1]} ({worker}) · Nsi 0x12000f seq {nsi}"
             f" → epmapper 연결 seq {connect} → 그 스레드 ALPC 0{fresh} [추측]")
    return pieces, piece


def copy_limit(scan, detail):
    """한도 끝에 사본을 다시 못 연 근거를 붙인다."""
    # r11 1045f5137b6f seq 11983 · 11993 → 12020 [추측] 도구 규칙
    if scan.copy_fake is None:
        return None
    created, _, reopened, name, status, _ = scan.copy_fake
    return ((detail, "copyfile_fake_success") if detail is not None else ("copyfile_fake_success",),
            f" · CopyFile 가짜 성공 [추측] NtCreateFile seq {created} → {name} {status} seq {reopened}")


def send_loop(scan):
    """SSPI 연결 뒤 거짓 send 가 반복된 한도를 표시한다."""
    # 05 385 ① · r20 038cc0421ef5 seq 82295 → 82814 → 82928 [추측] 도구 규칙
    count, last = scan.send_false
    if count < SEND_LOOP_MIN or not sspi_wall(scan):
        return None
    return (("NtAlpcSendWaitReceivePort", "winhttp_send_false", "secpkg_not_found"),
            f" · WinHttpSendRequest FALSE ×{count} (마지막 seq {last})"
            f" ← lsasspirpc 프로시저 0 답 seq {scan.sspi_connect} [추측]")


def send_offline_loop(scan):
    """망 없음으로 실패한 send 가 끝까지 되풀이된 한도를 고른다."""
    # 05 400 ⑥ · r22 009d7da84784 seq 380212 → 381322 · 3bb5bf520eb2 seq 337719 → 365076 [추측] 도구 규칙
    if not scan.send_offline:
        return None
    count, ret, fn, clue = scan.send_offline
    if (count < SEND_OFFLINE_LOOP_MIN or scan.send_last_ret != ret
            or scan.last_seq - ret > SEND_OFFLINE_END_LINES):
        return None
    name = short_name(fn)
    note = (f" · {name} 0 ×{count} (마지막 돌아옴 seq {ret}) ← 망 없음 {clue[2]} seq {clue[0]}"
            f" · 끝까지 {scan.last_seq - ret} 줄 [추측]")
    return ((name, "connect_offline_retry"), note)


def epmapper_loop(scan):
    """끝 창의 팀원 epmapper 연결 실패 고리를 고른다."""
    # r12 009d7da84784 seq 111155 ~ 111207 · 090df03cf728 (끝 3000 줄 ×442 · ×388) [추측] 도구 규칙
    n = collections.Counter(scan.net_tail)["epmapper"]
    if n < EPMAPPER_RETRY_MIN:
        return None
    return (("NtAlpcConnectPort", "epmapper_retry"),
            f" · 끝 {NET_TAIL_LINES} 줄 epmapper 연결 팀원 0xc0000034 ×{n} [추측]")


def ept_map_loop(scan):
    """끝 창에서 ept_map 응답과 send FALSE가 함께 되풀이되는지 본다."""
    # QA r18 ① · D171 A · r18 038cc0421ef5 seq 288107 → 288143 → 288183 [추측] 도구 규칙
    counts = collections.Counter(scan.net_tail)
    n, m = counts["ept_map"], counts["send_false"]
    if n < EPT_MAP_LOOP_MIN or m < 1:
        return None
    return (("NtAlpcSendWaitReceivePort", "ept_map_not_registered"),
            f' · 끝 {NET_TAIL_LINES} 줄 ept_map "등록 없음" ×{n} · WinHttpSendRequest FALSE ×{m} [추측]')


def log_loop(scan, detail):
    """가득 찬 끝 창의 syscall 꼴로 로그 한도 세부 말 하나를 고른다."""
    # [추측] 도구 규칙 — 312 계획, 05 loop12.py cls 차례.
    if len(scan.loop_tail) < NET_TAIL_LINES:
        return None
    c = collections.Counter(scan.loop_tail)
    sys, defaults = sum(n for mark, n in c.items() if mark not in (None, "dns")), c["pipe"] + c["default"]
    if c["pipe"] >= LOOP_PIPE_MIN:
        word = "pipe_default_loop"
    elif defaults > 0 and defaults >= LOOP_DEFAULT_SHARE * sys:
        word = "default_share_loop"
    elif c["connect"] >= LOOP_CONNECT_MIN:
        detail, word = "NtDeviceIoControlFile", "connect_offline_retry"
    elif c["dns"] >= LOOP_DNS_MIN:
        detail, word = scan.dns_call, "connect_offline_retry"
    elif c["write"] >= LOOP_WRITE_MIN and c["write"] >= LOOP_WRITE_SHARE * sys:
        word = "std_output_loop"
    elif c["dir"] >= LOOP_DIR_MIN and c["dir"] >= LOOP_DIR_SHARE * sys:
        detail, word = "NtQueryDirectoryFileEx", "file_walk"
    elif sys < LOOP_SYSCALL_MAX:
        word = "api_only_loop"
    elif sys > 0 and c["qpc"] >= LOOP_QPC_SHARE * sys:
        word = "qpc_busy_loop"
    else:
        return None
    pieces = (detail, word) if detail is not None else (word,)
    directory = f" · 폴더 묻기 {c['dir']}" if word == "file_walk" else ""
    dns = f" · 이름 풀기 0x2af9 {c['dns']}" if word == "connect_offline_retry" and c["connect"] < LOOP_CONNECT_MIN else ""
    return (pieces, f" · 끝 {NET_TAIL_LINES} 줄 syscall {sys} · 기본 대답 {defaults}"
            f" (파이프 열기 {c['pipe']}) · 접속 실패 {c['connect']} · 쓰기 {c['write']} · QPC {c['qpc']}"
            f"{directory}{dns} [추측]")


def loop_mark(event):
    """로그 한도 창의 각 줄을 겹치지 않는 syscall 표시로 바꾼다."""
    # [추측] 도구 규칙 — 312 계획, r12 대표 고리.
    # 05 385 ⑧ · r20 ae6e815981ca seq 4905715 [추측] 도구 규칙
    if (isinstance(event, dict) and event.get("ev") == "api_ret"
            and short_name(text_field(event, "fn") or "") in DNS_CALLS
            and parse_hex(event.get("rax")) == WSAHOST_NOT_FOUND):
        return "dns"
    if not isinstance(event, dict) or event.get("ev") != "syscall":
        return None
    name, status = event.get("name"), parse_hex(event.get("status"))
    if event.get("by") == "default":
        if name == "NtCreateFile" and (text_field(event, "obj_name") or "").casefold().startswith(PIPE_PREFIX):
            return "pipe"
        return "default"
    if name == "NtQueryDirectoryFileEx":
        return "dir"
    if (name == "NtDeviceIoControlFile" and ioctl_code(event) in (AFD_CONNECT_CODE, CONNECT_EX_CODE)
            and status == CONNECT_EX_STATUS):
        return "connect"
    # [문서] MS-ERREF 2.3 — 311 BehaviorScan.on_syscall 과 같은 성공 규칙.
    if name == "NtWriteFile" and status is not None and status < 0x80000000:
        return "write"
    if name == "NtQueryPerformanceCounter":
        return "qpc"
    return "sys"


def lock_mark(event):
    """락 고리를 셀 스레드와 맨 위 API 표시를 뽑는다."""
    # r10 26b01ec22df2 seq 235004 → 235006 [추측] 도구 규칙
    if not isinstance(event, dict):
        return None, None
    mark = None
    if event.get("ev") == "api_call" and "chain" not in event:
        mark = {"RtlReleaseSRWLockExclusive": "release", "RtlAcquireSRWLockExclusive": "acquire"}.get(
            api_name(text_field(event, "fn") or "?"), "call")
    return text_field(event, "tid"), mark


def lock_loop(scan, detail):
    """끝 창의 락 되잡기와 한 스레드 쏠림을 확인한다."""
    # r10 26b01ec22df2 seq 234988 ~ 235007 · 끝 3000 줄 pairs 150 · 2998 / 3000 [추측] 도구 규칙
    prev, counts, pairs = {}, collections.Counter(), 0
    for tid, mark in scan.lock_tail:
        if tid is not None:
            counts[tid] += 1
        if mark is not None:
            pairs += mark == "acquire" and prev.get(tid) == "release"
            prev[tid] = mark
    top, n = max(counts.values(), default=0), len(scan.lock_tail)
    if pairs > LOCK_PAIRS and top > LOCK_SHARE * n:
        return ((detail, "lock_starve") if detail is not None else ("lock_starve",),
                f" · 끝 {NET_TAIL_LINES} 줄 락 놓기 → 곧 잡기 ×{pairs} · 한 스레드 {top} / {n} 줄")
    return None


def reason_head(reason):
    """표 열쇠에서만 이유 글의 첫 콜론 뒤 꼬리를 뺀다."""
    # [추측] 도구 규칙 — 갈래 Z Z05b process_attribute_unsupported:0x60001
    return reason.split(":", 1)[0]


class EventScan:
    """events.jsonl 을 줄마다 보며 분류에 필요한 것만 들고 있는다."""

    def __init__(self, child=False):
        self.child = child                 # W02 표 3 — 자식 exe 이름은 첫 image_map
        self.has_run_start = False
        self.stage = 0                      # STAGES 번호 (처음 load)
        self.last_seq = None
        self.bad_lines, self.wer_kind = 0, None
        self.pending_bad = False            # 깨진 줄 보류 1 — 다음 줄이 오면 가운데 줄로 확정
        self.tail = collections.deque(maxlen=TAIL_LINES)
        self.grade_tail = collections.deque(maxlen=GRADE_TAIL_LINES)
        # QA r09 손 보정 · r10 락 고리 [추측] 도구 규칙 — 서로 독립된 창.
        self.net_tail, self.lock_tail = collections.deque(maxlen=NET_TAIL_LINES), collections.deque(maxlen=NET_TAIL_LINES)
        self.loop_tail = collections.deque(maxlen=NET_TAIL_LINES)
        self.image_top_count, self.image_top_seq = 0, None  # r15 0005921df448 seq 2928, 맨 위 VirtualAlloc 만 셈.
        self.init_run_counts()
        self.maps = []                      # (name, base, size) 나온 차례
        self.stop = None                    # 마지막 stop
        self.process_exit = None            # (status, seq)
        self.run_end_exit = None
        self.hard_error = None              # (status 정수 또는 None, seq, 그때 마지막 image_map 이름, hard_text)
        self.failed_phase = None            # (fn, status)
        self.retired = False                # phase LdrpInitializeProcess 0x00000000 (Src/ntdll/LdrInit.cpp:6840-6841)
        self.entry_seen = False
        self.default_lines = 0
        self.defaults = collections.Counter()      # (이름, team_reason 또는 "-") → 줄 수
        self.default_names = collections.Counter()
        self.anon_calls = 0
        self.last_api = None                # (fn, seq) 마지막 api_call — 한도 세부 no_events note
        self.exe_name = None                # run_start exe 끝 조각 (casefold) — 216 ⑩
        self.exe_base = None                # 그 이름의 첫 image_map base
        self.init_exit_state()

    def init_exit_state(self):
        """가짜 done·알려진 꼴·멈춤 note 상태 (계획 216 :173)."""
        self.ended = False                  # 끝 시작 (자기 NtTerminateProcess 첫 줄, 없으면 process_exit) 을 지남
        self.end_start = None
        self.stacks = {}                    # tid → [CallFrame] (깊이 STACK_DEPTH)
        self.thread_errors = {}             # tid → 최근 잘못 CALL_ERRORS 개 (seq, 이름, team_reason, 원인, 객체 이름)
        self.returned = collections.deque(maxlen=RETURNED_KEEP)   # 6b 후보 Returned (잘못 든 것만)
        self.load_fail = None               # 마지막 LoadLibrary 실패 Returned
        self.exit_hard = None               # (첫 인자 아래 32 비트, seq, 그때 셈, hard_text) — 끝 시작 전 마지막 오류 꼴
        self.late_hard = None               # 규칙 6a″ — 끝 시작 뒤 · process_exit 앞 마지막 오류 꼴 하드 에러 (exit_hard 와 같은 꼴)
        self.last_error = None              # 끝 시작 전 마지막 잘못 (seq, 이름, team_reason, 원인, 객체 이름)
        self.known_seen = set()             # 올라온 KNOWN_DLLS (casefold)
        self.known = None                   # (DLL, syscall, 값 글, seq, 객체 이름) 마지막 알려진 꼴
        self.last_failed = None             # (이름, team_reason 또는 status 글, seq, 객체 이름) 로그 전체 마지막 실패
        self.sys_count = {}                 # tid → 끝 시작 전 syscall 줄 수 (Q01 ② — 부름 안 syscall 셈)
        self.counted = 0                    # 셈 부름 수 (Q01 ③ — 거리 = counted − anchor 때 값)
        self.outside = collections.deque(maxlen=OUTSIDE_KEEP)     # 규칙 6b′ 부름 밖 잘못 Outside (핸들 0 실패 전)
        self.chained = collections.deque(maxlen=OUTSIDE_KEEP)     # 그 스레드 핸들 0 실패가 뒤에 온 부름 밖 잘못
        self.handle_zero = {}               # tid → (seq, syscall 이름) 마지막 부름 밖 핸들 0 실패 (6b′)
        self.entry_syscalls = 0             # 진입 뒤 · 끝 시작 전 syscall 줄 수 (모든 스레드 — 계획 237 :46 · A (가))
        self.text_call = None               # 첫 글 내기 부름 (보일 이름, seq) (계획 237 :47)
        self.image_fail = None             # W04 ① — 마지막 우리 몸 SEC_IMAGE 실패 (seq, 파일 이름 또는 None)
        self.file_names = collections.OrderedDict()  # 파일 핸들 → 이름 끝 조각 (마지막 FILE_NAMES_KEEP 개)
        self.exceptions = collections.deque(maxlen=16)  # 끝 시작 전 예외만 — X04a
        self.raise_defaults = 0
        self.raise_exception = None        # 첫 NtRaiseException 기본 대답 바로 앞 예외
        self.init_hard_state()
        self.init_stuck_state()
        self.init_fake_done_state()

    def init_run_counts(self):
        """종료 뒤 자식 줄까지 셀 실행 전체 장부를 준비한다."""
        self.syscall_lines = 0
        self.afd_defaults = 0
        self.connect_fail = 0
        self.connect_ex_seq = None         # 첫 ConnectEx 오프라인 실패 seq (354 ⑫)
        self.wf_last = {}
        self.dump_missing = {}
        # r16 0005921df448 seq 3855 뒤 자식 만들기 유무 (05 343 ⑨) [추측] 도구 규칙
        self.last_create_process = None     # 끝 시작 뒤에도 기록하는 마지막 NtCreateUserProcess seq
        self.vfs_limit = None  # (seq, 이름) 처음 가상 파일 한도 기본 대답 — 05 374 ⑪
        self.vfs_full = None  # (seq, 이름) 첫 팀원 디스크 가득
        self.offline_clue = None  # (seq, 이름, 글) 프로세스 전체 마지막 망 없음 실마리
        self.send_false = (0, None)
        self.send_offline = None  # (수, 마지막 돌아옴 seq, fn, 실마리) 망 없음 send 실패 — 05 400 ⑥
        self.send_last_ret = None  # SEND_OFFLINE_CALLS 마지막 돌아옴 seq (결과 무관)
        self.sspi_connect = self.sspi_call = None
        self.secpkg_error = None
        self.dns_call = None
        self.last_default = None  # (seq, tid, 이름, team_reason) 마지막 기본 대답 줄 — QA 398 ①
        self.send_open = {}  # (pid, tid) → (부름 seq, fn) 열린 맨 위 send — 끝 시작과 무관

    def init_fake_done_state(self):
        """가짜 done 셋의 스레드별 기본 대답과 마지막 반환을 준비한다."""
        # r16 0005921df448 seq 3335 → 3855 (05 343 ⑨) [추측] 도구 규칙
        self.message_waits = {}             # tid → 마지막 메시지 기다림 기본 대답 seq
        self.get_messages = {}              # tid → 마지막 NtUserGetMessage 기본 대답 seq
        self.shell_cut = None               # (부름, 반환, 기다림, fn) 마지막 끊긴 띄우기
        # r16 06f39b7745fc seq 1451 → 1454 (05 343 ⑭) [추측] 도구 규칙
        self.dialog_return = None           # (부름, 반환, rax 정수, fn) 마지막 DialogBox*
        # r16 11509896d431 seq 1950 → 1952 (05 343 ⑬) [추측] 도구 규칙
        self.get_message_count = 0
        self.get_message_return = None      # (부름, 반환, rax 정수, fn, 안 기본 대답 seq 또는 None)
        # r16 01e4ff14c8bd seq 838 · QA 342 ① [추측] 도구 규칙
        self.full_attributes_missing = None  # 끝 시작 전 마지막 이름 없음 seq (by 무관)
        self.debug_overlap = None          # (seq, 이름, 클래스) 끝 시작 전 마지막 디버그 출력 겹침
        self.create_process_text = None    # 마지막 맨 위 CreateProcess* 자식 글
        self.pe32_child_count = 0
        self.pe32_child = None             # 마지막 팀원 이미지 형식 거절 (seq, 그때 자식 글)
        self.dialog_item_zero = None      # (첫 돌아옴 seq, 수) GetDlgItem rax 0
        self.box_return = None            # (부름, 돌아옴, fn) 마지막 MessageBox*, rax 무관
        self.window_made = None           # 첫 팀원 창 만들기 seq
        self.find_window_default = None   # 끝 시작 전 마지막 NtUserFindWindowEx 기본 대답 seq
        self.debug_object = None
        self.window_text_set = None  # (첫 반환 seq, fn, rax 글, 수)
        self.window_text_zero = None  # (반환 seq, fn) 설정 뒤 첫 읽기 0
        self.elevation_alpc = None  # (seq, 이름, 객체 이름, status 글)
        self.elevation_fail = None  # (부름, 반환, fn, rax 글, 안 연결 실패)

    def init_hard_state(self):
        """하드 에러 앞 창·DLL·CLR 자원 기록을 준비한다."""
        self.init_clr_text_state()
        self.message_box = None
        self.dll_missing = None
        self.window_fail = None            # 마지막 NtUserCreateWindowEx 기본 대답 seq — 끝 시작 전
        self.resource_maps = {}
        self.station_calls = collections.deque(maxlen=16)
        self.station_zero = None
        self.load_dump_fail = None
        self.inet_null = None              # (seq, fn) 첫 InternetOpen* rax 0 — 끝 시작 전 (320 ⑤)
        self.top_returns = {}              # tid → (부름, 반환, fn, rax 정수, 안 SPI 기본 대답)
        self.box_zero = None               # (부름 seq, 돌아옴 seq, fn, counted) 마지막 MessageBox* rax 0 (320 ⑧)
        self.mountdev_calls = {}           # tid → (seq, ioctl 전 syscall 셈, 핸들)
        self.sd_query_calls = {}          # tid → (seq, 그때 sys_count, team_reason)
        self.wow64_map = self.fail_syscall = self.wow64_hard = None
        self.std_zero_write = None  # (첫 seq, 수) 끝 시작 전 NtWriteFile(핸들 0) 0xc0000008
        self.context_query = None  # (seq, status 정수) 끝 시작 전 마지막 NtQueryInformationThread(_, 0x1d)
        self.file_section_default = None   # 끝 시작 전 마지막 파일 섹션 기본 대답 seq
        self.placeholder_fail = None       # (seq, args[3] 정수) (369e ⑥)
        self.runas_open = {}               # 열린 runas 부름 seq → 첫 ept_map fault (seq, tid, 글) 또는 None (369e ⑧)
        self.runas_maps = {}
        # (부름, 돌아옴, rax 정수, fn, fault, 안 마지막 기본 대답, 실패, ept_map 답) · 388a ⑥
        self.runas_return = None
        self.create_missing = None         # (부름, 돌아옴, fn, 자식 글, 줄 seq, 이름, status, 경로) (375c ⑫)
        self.rpcss_bind_fault = None       # 첫 bind fault seq (369e ⑨)
        self.send_fail = None              # (부름 seq, 돌아옴 seq, fn, 첫 근거 seq, 셈, tid, 종류) (320 ⑩ · 369d)

    def init_clr_text_state(self):
        """CLR 끝 글과 묶을 끝 시작 전 기록을 준비한다."""
        self.station_names = collections.deque(maxlen=8)  # 종류 2 기본 대답 seq
        self.clr_core_maps = collections.deque(maxlen=8)  # mscorlib 매핑 seq
        self.assembly_queries = collections.deque(maxlen=4)  # 최근 not-found (seq, 경로)
        self.assembly_probe = None         # 마지막 네 줄 꼴 (첫 seq, 원래 이름)
        self.clr_returns = {}              # API 이름 → (부름, 반환, rax, 마지막 기본 대답)

    def init_stuck_state(self):
        """막힌 스레드와 가짜 사본의 실행 전체 기록을 준비한다."""
        # r11 038cc0421ef5 seq 82214 ~ 82428 · 01d56e9f4bfc seq 2969 → 3181 [추측] 도구 규칙
        # 실행 전체 scan 은 자식 process_exit 로도 끝 시작이 켜져 막힌 부름을 놓치므로 ended 와 무관하게 센다.
        self.thread_last = {}
        self.thread_sys = {}
        self.net_open = {}
        self.nsi_ok = None
        self.epmapper = None
        self.copy_names = collections.OrderedDict()
        self.copy_fake = None
        self.gui_wake = None              # 실행 전체 첫 깨움 부름 (이름, seq), ended·사슬 무관.
        self.nsi_threads = {}
        self.worker_factory = {}
        self.worker_ready = {}

    def feed_line(self, raw, wer=None):
        """한 줄 (bytes) 을 푼다. 깨진 줄은 보류해 두었다가 다음 줄이 오면 셈."""
        if not raw.strip():
            return
        try:
            event = json.loads(raw)
        except (ValueError, RecursionError):  # UnicodeDecodeError 포함 · 너무 깊은 중첩
            event = None
        kind = wer.feed(event) if isinstance(event, dict) and wer is not None else None
        if kind == WER_LINE and event.get("ev") not in WER_RUN_EVENTS:
            self.bad_lines += bool(self.pending_bad)
            self.pending_bad = False
            return event
        self.grade_tail.append(isinstance(event, dict) and event.get("ev") == "syscall"
                               and event.get("by") == "default")
        self.net_tail.append(net_line(event))
        self.lock_tail.append(lock_mark(event))
        mark = loop_mark(event)
        self.loop_tail.append(mark)
        if mark == "dns":
            self.dns_call = short_name(event["fn"])
        if self.pending_bad:
            self.bad_lines += 1
        self.pending_bad = not isinstance(event, dict)
        if not self.pending_bad:
            self.feed(event, kind)
            return event                   # W02 — 실행 전체·프로세스 scan 에 같은 사전, 풀기는 한 번
        return None

    def feed(self, event, wer_kind=None):
        """풀린 이벤트 하나."""
        self.wer_kind = wer_kind
        kind = event.get("ev") if isinstance(event.get("ev"), str) else None
        seq = plain_int(event.get("seq"))
        if seq is not None:
            self.last_seq = seq
            if text_field(event, "tid"):
                self.thread_last[(text_field(event, "pid"), text_field(event, "tid"))] = seq
        key = self.tail_key(kind, event)
        if key is not None:
            self.tail.append((key, kind == "syscall" and event.get("by") == "default"))
        handler = self.HANDLERS.get(kind)
        if handler is not None:
            handler(self, event, seq)

    @staticmethod
    def tail_key(kind, event):
        """끝 1000 줄 열쇠 (계획 216 :102) — api_ret·chain 줄은 None (안 셈)."""
        if kind == "api_ret" or (kind == "api_call" and "chain" in event):
            return None                     # 한 부름이 두세 줄로 세지지 않게 (r01 log_limit 세부 api_ret)
        if kind == "syscall":
            return text_field(event, "name") or text_field(event, "num") or "?"
        if kind == "api_call":
            callee = event.get("callee")
            if callee in ("exe", "dll"):    # 샘플마다 다른 `<sha>.exe+0x…` 가 세부로 안 나오게
                return f"{callee}_calls"
            fn = text_field(event, "fn")
            return api_name(fn) if fn else "?"
        return kind or "?"

    def raise_stage(self, name):
        """단계를 뒤쪽으로만 옮긴다 (load < init < entry < exit)."""
        self.stage = max(self.stage, STAGES.index(name))

    def on_run_start(self, event, seq):
        """run_start — 로그가 열림 · exe 이름 (`exe` 끝 조각, Src/EventLog.cpp:41-60)."""
        self.has_run_start = True
        path = text_field(event, "exe")
        name = path.replace("\\", "/").rsplit("/", 1)[-1] if path else ""
        self.exe_name = name.casefold() if name else None  # r01 1153b99ea7a2 seq 0 · 5

    def on_run_end(self, event, seq):
        """run_end — 에뮬레이터 종료 코드."""
        self.run_end_exit = plain_int(event.get("exit"))

    def on_image_map(self, event, seq):
        """image_map — (이름, base, size) 를 나온 차례로 · exe base · 알려진 DLL · 열린 부름 안 올림."""
        base, size = parse_hex(event.get("base")), parse_hex(event.get("size"))
        if base is None or size is None:
            return
        name = text_field(event, "name") or "?"
        self.maps.append((name, base, size))
        folded = name.casefold()
        if not self.ended and "\\syswow64\\" in (text_field(event, "path") or "").casefold():
            self.wow64_map = (name, seq)
        if not self.ended and folded == CLR_CORE_IMAGE:
            self.clr_core_maps.append(seq)
        if folded in (CONFIG_RESOURCES, FORMS_RESOURCES):
            self.resource_maps.setdefault(folded, seq)
        if self.child and self.exe_name is None:
            self.exe_name = folded         # W02 표 3 — N08b 는 exe → ntdll 차례
        if self.exe_base is None and folded == self.exe_name:
            self.exe_base = base
        if folded in KNOWN_DLLS:
            self.known_seen.add(folded)
        for frame in self.open_frames(event):
            frame.map_count += 1
            if len(frame.maps) < CALL_MAPS:
                frame.maps.append((name, base))

    def open_frames(self, event):
        """그 줄 tid 더미에 열린 맨 위 부름 모두 (끝 시작 뒤면 없음 — 216 ⑨)."""
        return [] if self.ended else self.stacks.get(thread_of(event), [])

    def on_phase(self, event, seq):
        """phase — 은퇴 표시 (LdrpInitializeProcess 0) 와 마지막 실패 phase."""
        fn, status = text_field(event, "fn") or "?", parse_hex(event.get("status"))
        if status is None:
            return
        if status == 0 and fn == "LdrpInitializeProcess":
            self.retired = True
        elif status != 0:
            self.failed_phase = (fn, event["status"])

    def on_entry(self, event, seq):
        """entry — 단계 entry."""
        # 첫 스레드: 진입점 (Src/nt/UserRun.cpp _RunFromEntry) 또는 IL 전용이면 넘겨받은 시작 대상
        #   (_RunFromStartTarget — AD02 · D136 Q6 (Q7) (나)) 에서 WriteEntry — 첫 entry 줄이 단계를 올림.
        # 추가 스레드 (그리고 IL 전용이 뒤에 진입점에 닿을 때): Win32StartAddress 첫 도착 Src/nt/Scheduler.cpp _ReachWin32Start (H04).
        self.entry_seen = True
        self.raise_stage("entry")

    def on_stop(self, event, seq):
        """stop — 마지막 것만 (reason·rip·rcx·seq·waiters)."""
        # rcx 칸 (받았을 때만, rsp 뒤) Src/EventLog.cpp:194-205 · 쓰는 자리 Src/nt/UserRun.cpp:66
        # — r220_rv1 013e39a52193 seq 436 rcx 0x7fffffa052f0 (계획 Q01 :102)
        waiters = event.get("waiters") if isinstance(event.get("waiters"), list) else []
        self.stop = {"reason": text_field(event, "reason") or "?", "rip": parse_hex(event.get("rip")),
                     "rcx": parse_hex(event.get("rcx")), "seq": seq, "waiters": waiters, "tid": thread_of(event),
                     "insn_bytes": text_field(event, "insn_bytes"), "stage": self.stage,
                     "vector": parse_hex(event.get("vector"))}

    def on_exception(self, event, seq):
        """끝 시작 전 유효한 예외 마지막 16 개와 당시 단계를 보관한다."""
        # Src/EventLog.cpp ST_EXCEPTION :286-319 · WriteException :765-793
        # 쓰는 곳 Src/nt/UserRun.cpp :608 (첫 기회 true) · :654 _RecordSecondChance (둘째 기회 false)
        reason = text_field(event, "reason")
        rip, code = parse_hex(event.get("rip")), parse_hex(event.get("code"))
        if self.ended or seq is None or reason is None or rip is None or code is None:
            return
        # [추측] 도구 규칙 — 둘째 기회 NtRaiseException 줄 (Src/nt/UserRun.cpp:818) 은 게스트 레코드 사본: 원인은 앞 첫 기회 줄
        #   (r306 rv1 1cde41cfffd3 seq 184 → 187 · 594d8f794628 seq 20096 → 20138) — 빼야 r11 과 같은 줄을 봄.
        #   fastfail · 쌓기 실패 둘째 기회 줄 (reason UC_ERR_*) 은 넣음 (r306 rv1 0e8c5884bb51 seq 703).
        if event.get("first_chance") is False and reason == "NtRaiseException":
            return
        mem = event.get("mem")              # r13 2db23dbabf20 seq 1365 mem addr
        self.exceptions.append({"seq": seq, "reason": reason, "rip": rip, "code": code,
                                "addr": parse_hex(mem.get("addr")) if isinstance(mem, dict) else None,
                                "insn_bytes": text_field(event, "insn_bytes"), "stage": self.stage})
        returned = self.top_returns.get(thread_of(event))
        if returned is not None:
            self.exceptions[-1]["top_return"] = returned
        tid = thread_of(event)
        mountdev = self.mountdev_calls.get(tid)
        if mountdev is not None and self.sys_count.get(tid, 0) - mountdev[1] <= MOUNTDEV_SYSCALLS:
            self.exceptions[-1]["mountdev"] = mountdev
        if self.send_fail is not None and self.send_fail[5] == tid:
            self.exceptions[-1]["send_fail"] = self.send_fail
        # 05 385 ⑫ · r20 30438ad34a3f seq 2619 → 2620 [추측] 도구 규칙
        sd = self.sd_query_calls.get(tid)
        if (sd and reason == "UC_ERR_READ_UNMAPPED" and self.exceptions[-1]["addr"] == 0
                and self.sys_count.get(tid, 0) - sd[1] <= SD_QUERY_SYSCALLS):
            self.exceptions[-1]["sd_query"] = sd

    def on_process_exit(self, event, seq):
        """process_exit — (status, seq) · 자기 NtTerminateProcess 가 없었으면 여기가 끝 시작."""
        # process_exit 줄 Src/nt/Process.cpp:2181 — 마지막 스레드 끝
        self.process_exit = (text_field(event, "status") or "?", seq)
        self.mark_end(seq)

    def mark_end(self, seq):
        """끝 시작 (처음 한 번) — 그 줄과 뒤 줄은 가짜 done 상태를 안 바꿈 (계획 216 :60, 216 ⑨)."""
        if not self.ended:
            self.ended, self.end_start = True, seq

    def on_syscall(self, event, seq):
        """syscall — 단계 init/exit · 끝 시작 · 하드 에러 · 기본 대답 셈 · 잘못·알려진 꼴·실패."""
        self.raise_stage("init")            # 은퇴 전 syscall 은 진짜 코드에서만 (계획 :103)
        name = text_field(event, "name")
        self.note_fake_done_syscall(event, name, seq)
        if not self.ended and name == "NtRaiseException" and event.get("by") == "default":
            if self.raise_defaults == 0:
                self.raise_exception = self.exceptions[-1] if self.exceptions else None
            self.raise_defaults += 1
        self.count_grade_signals(event, name, seq)
        self.note_dump_missing(event, name, seq)
        self.note_stuck_syscall(event, name, seq)
        self.note_sspi_reply(event, seq)
        args = event.get("args") if isinstance(event.get("args"), list) else []
        first = parse_hex(args[0]) if args else None
        if name == "NtTerminateProcess" and first in SELF_PROCESS:
            self.raise_stage("exit")
            self.mark_end(seq)
        if self.entry_seen and not self.ended:  # 끝 시작 줄 자신은 안 셈 (계획 237 :46 — r02 d8f771ca3bf9 seq 182)
            self.entry_syscalls += 1
        if name == "NtRaiseHardError":
            last_map = self.maps[-1][0] if self.maps else "-"
            text = hard_text(event)
            self.hard_error = (first, seq, last_map, text)
            self.note_exit_hard(first, seq, text)
        if event.get("by") == "default":    # by·team_reason Src/EventLog.cpp:242-262
            self.count_default(name or text_field(event, "num") or "?", text_field(event, "team_reason"))
            self.last_default = (seq, thread_of(event), name, text_field(event, "team_reason"))
        self.track_syscall(event, name or text_field(event, "num") or "?", seq, args)

    def wer_start(self, event):
        """WER 재시도와 기존 띄우기 판정을 같은 대접으로 거른다."""
        return self.wer_kind == WER_RETRY or wer_launch(event)

    def note_fake_done_syscall(self, event, name, seq):
        """자식 만들기는 끝 뒤까지, 메시지 기본 대답은 끝 시작 전만 기록한다."""
        # r16 0005921df448 seq 3853 · 11509896d431 seq 1951 (05 343 ⑨·⑬) [추측] 도구 규칙
        if name == "NtCreateUserProcess" and not self.wer_start(event):
            self.last_create_process = seq
        self.note_fake_child_syscall(event, name, seq)
        if not self.ended and name == "NtQueryFullAttributesFile" and parse_hex(event.get("status")) == OBJECT_NAME_NOT_FOUND:
            self.full_attributes_missing = seq
        # 05 385 ⑤ · r20 b87a3e0f5fa8 seq 20187 → 20444 [추측] 도구 규칙
        if (self.window_made is None and name == "NtUserCreateWindowEx" and event.get("by") == "team"
                and parse_hex(event.get("status")) not in (None, 0)):
            self.window_made = seq
        if self.ended or event.get("by") != "default" or seq is None:
            return
        if name == "NtUserMsgWaitForMultipleObjectsEx":
            self.message_waits[thread_of(event)] = seq
        elif name == "NtUserGetMessage":
            self.get_messages[thread_of(event)] = seq
        elif name == "NtUserFindWindowEx":
            self.find_window_default = seq

    def note_fake_child_syscall(self, event, name, seq):
        """끝 시작 전 출력 겹침과 팀원 자식 이미지 거절을 기록한다."""
        if self.ended or seq is None:
            return
        args = event.get("args")
        info = parse_hex(args[1]) if isinstance(args, list) and len(args) > 1 else None
        # 05 385 ⑦b · r20 28ccde0f292a seq 760 → 765 → 838 [추측] 도구 규칙
        if name == "NtCreateDebugObject" and event.get("by") == "team" and parse_hex(event.get("status")) == 0:
            self.debug_object = seq
        if (info is not None and event.get("by") == "default" and event.get("team_reason") == "overlapping_outputs"
                and ((name == "NtQueryInformationProcess" and info & 0xFFFFFFFF == DEBUG_OBJECT_CLASS)
                     or (name == "NtQueryObject" and self.debug_object is not None))):
            self.debug_overlap = (seq, name, info & 0xFFFFFFFF)
        # 05 374 ⑪ — 가상 파일 한도 뒤 거절은 빈 exe (x86 아님) [추측] 도구 규칙
        if (name == "NtCreateUserProcess" and event.get("by") == "team"
                and parse_hex(event.get("status")) == INVALID_IMAGE_FORMAT and self.vfs_limit is None):
            self.pe32_child_count += 1
            self.pe32_child = (seq, self.create_process_text)

    def note_dump_missing(self, event, name, seq):
        """끝 시작과 무관하게 덤프에 있는 누락 경로의 첫 줄을 기록한다."""
        if name not in DUMP_QUERY_CALLS or parse_hex(event.get("status")) not in DLL_MISSING_STATUSES:
            return
        raw = text_field(event, "obj_name")
        rel = dump_rel(raw)
        if rel is not None:
            self.dump_missing.setdefault(rel, (seq, name, text_field(event, "status"), raw))

    def note_sspi_reply(self, event, seq):
        """연결과 꾸러미 호출의 첫 응답을 기록한다."""
        proc = sspi_reply(event)
        if proc == SSPI_CONNECT_PROC and self.sspi_connect is None:
            self.sspi_connect = seq
        if proc == SSPI_CALL_PROC and self.sspi_call is None:
            self.sspi_call = seq

    def note_nsi_worker(self, event, name, seq, key):
        """알림 스레드의 연결과 공장별 새 일꾼을 기록한다."""
        # 05 385 ③ · r20 05dadebaac31 seq 3506 → 3806 → 3815 [추측] 도구 규칙
        status = parse_hex(event.get("status"))
        if name == "NtDeviceIoControlFile" and ioctl_code(event) == NSI_NOTIFY_CODE and status == 0:
            self.nsi_threads[key] = [seq, None]
        if name == "NtAlpcSendWaitReceivePort":
            self.nsi_threads.pop(key, None)
        if (key in self.nsi_threads and (name or "").startswith("NtAlpcConnectPort") and status == 0
                and (text_field(event, "port_name") or "").casefold().endswith("epmapper")):
            self.nsi_threads[key][1] = seq
        args = event.get("args")
        if name in WORKER_CALLS and isinstance(args, list) and args and isinstance(args[0], str):
            self.worker_factory.setdefault(key, (args[0], seq))
            if name == "NtWorkerFactoryWorkerReady":
                ready = self.worker_ready.setdefault((key[0], args[0]), collections.deque(maxlen=WORKER_READY_KEEP))
                ready.append((seq, key[1]))

    def note_stuck_syscall(self, event, name, seq):
        """최근 syscall 과 성공한 알림·기본 포트 연결을 센다."""
        # r11 038cc0421ef5 seq 82390 · 82399 · 82425 ~ 82428 [추측] 도구 규칙
        tid = text_field(event, "tid")
        if not tid or seq is None:
            return
        key = (text_field(event, "pid"), tid)
        self.thread_sys.setdefault(key, collections.deque(maxlen=3)).append(name or "?")
        self.note_nsi_worker(event, name, seq, key)
        if name == "NtDeviceIoControlFile" and ioctl_code(event) == NSI_NOTIFY_CODE and parse_hex(event.get("status")) == 0:
            self.nsi_ok = [self.nsi_ok[0], self.nsi_ok[1] + 1] if self.nsi_ok else [seq, 1]
        # AF01 뒤 epmapper 는 by team 0xc0000034 (r306 rv1 009d7da84784 seq 2191) — 셈 안 함이 맞음 (막힘 자체가 없음) [추측] 도구 규칙
        if ((name or "").startswith("NtAlpcConnectPort") and event.get("by") == "default"
                and (text_field(event, "port_name") or "").casefold().endswith("epmapper")):
            self.epmapper = [self.epmapper[0], self.epmapper[1] + 1] if self.epmapper else [seq, 1]
        self.note_copy_file(event, name, seq)

    def note_copy_file(self, event, name, seq):
        """확장 만들기 기본 대답과 같은 이름의 뒤늦은 실패를 잇는다."""
        # r11 01d56e9f4bfc seq 2969 → 3181 · 1045f5137b6f seq 11993 args[8] 아래 32 비트 [추측] 도구 규칙
        raw = text_field(event, "obj_name")
        if seq is None or not raw:
            return
        folded = raw.casefold()
        args = event.get("args")
        options = parse_hex(args[8]) if isinstance(args, list) and len(args) > 8 else None
        options = options & 0xFFFFFFFF if options is not None else 0
        if (name == "NtCreateFile" and event.get("by") == "default"
                and event.get("team_reason") == "create_options_unsupported" and options & EXTENDED_CREATE):
            self.copy_names.pop(folded, None)
            self.copy_names[folded] = (seq, options, raw)
            if len(self.copy_names) > COPY_NAMES_KEEP:
                self.copy_names.popitem(last=False)
        created = self.copy_names.get(folded)
        if (self.copy_fake is None and created and seq > created[0]
                and parse_hex(event.get("status")) == OBJECT_NAME_NOT_FOUND):
            self.copy_fake = (created[0], created[1], seq, name, text_field(event, "status"), created[2])

    def note_net_call(self, event, fn, seq):
        """돌아오지 않은 맨 위 망 부름을 스레드마다 제한해 보관한다."""
        # r11 038cc0421ef5 seq 82214 · 009d7da84784 seq 2063 [추측] 도구 규칙
        tid, name = text_field(event, "tid"), short_name(fn)
        if (not tid or seq is None or not is_top_call(event)
                or not (name.startswith(NET_CALL_PREFIXES) or name in NET_CALL_NAMES)):
            return
        opened = self.net_open.setdefault((text_field(event, "pid"), tid), collections.OrderedDict())
        opened[seq] = fn
        if len(opened) > NET_OPEN_KEEP:
            opened.popitem(last=False)

    def count_grade_signals(self, event, name, seq):
        """계획 W03 A 1·4·6 — 실행 전체 syscall·AFD·tid 마지막 기본 대답."""
        self.syscall_lines += 1
        # r09 00f799dc6756 seq 17388 — ConnectEx 0x120c7 0xc000023c (팀원 O04) [추측] 도구 규칙
        status = parse_hex(event.get("status"))
        if name == "NtDeviceIoControlFile" and ioctl_code(event) == CONNECT_EX_CODE and status is not None and status >= FAIL_STATUS:
            self.connect_fail += 1
            if status == CONNECT_EX_STATUS and self.connect_ex_seq is None:
                self.connect_ex_seq = seq
        self.note_offline_clue(event, name, seq, status)
        if (event.get("by") == "team" and self.vfs_full is None
                and name in VFS_FULL_NAMES and status == DISK_FULL):
            self.vfs_full = (seq, name)
        default = event.get("by") == "default"
        # 05 374 ⑪ · r19 36ab5766b676 seq 7292864 [추측] 도구 규칙 — 끝 뒤 줄도 셈
        if default and self.vfs_limit is None and (text_field(event, "team_reason") or "").startswith(VFS_LIMIT_REASON):
            self.vfs_limit = (seq, name)
        obj = text_field(event, "obj_name")
        # 계획 W03 A 4 — r07 0caa6f5d1fe6 seq 715
        if default and name in ("NtCreateFile", "NtOpenFile") and obj and "\\device\\afd" in obj.casefold():
            self.afd_defaults += 1
        # 계획 W03 A 6 — r07 156992597bdf seq 3177
        tid = text_field(event, "tid")
        if tid:
            self.wf_last[tid] = name == "NtReleaseWorkerFactoryWorker" and default

    def note_offline_clue(self, event, name, seq, status):
        """프로세스 전체에서 마지막 망 없음 실마리를 기록한다."""
        # 팀원 ext/syscall/syscall_layer_cpp/src/file/nt_device_io_control_file.cpp:28-29,36-37,556,699 (O04 · K02).
        code = ioctl_code(event) if name == "NtDeviceIoControlFile" else None
        if code in (AFD_CONNECT_CODE, CONNECT_EX_CODE) and status == CONNECT_EX_STATUS:
            label = "ConnectEx" if code == CONNECT_EX_CODE else "connect"
            self.offline_clue = (seq, name, f"{label} 0x{CONNECT_EX_STATUS:08x}")
        obj = text_field(event, "obj_name") or ""
        if (name in ("NtCreateFile", "NtOpenFile") and obj.casefold() == RAS_ACD_DEVICE
                and status == OBJECT_NAME_NOT_FOUND):
            self.offline_clue = (seq, name, "\\Device\\RasAcd 0xc0000034")

    def note_exit_hard(self, first, seq, text):
        """규칙 6a′ · 6a″ — 첫 인자 아래 32 비트 위 4 비트가 0xC·0xD 인 하드 에러: 끝 시작 전은 exit_hard + 그때 셈 (216 ⑦, Q01 ③) · 끝 시작 뒤 process_exit 앞은 late_hard (467b)."""
        if first is None or seq is None:
            return
        status = first & 0xFFFFFFFF
        if status >> 28 in (0xC, 0xD):      # 0x5… (알림 창) 은 안 셈 (계획 216 :83)
            if self.ended:
                if self.process_exit is None:
                    self.late_hard = (status, seq, self.counted, text)
                return
            # 감싼 ntdll.dll!NtRaiseHardError 부름은 이 뒤에 돌아와 1 로 셈 — r01 0d05e81c571a seq 731 ~ 733
            self.exit_hard = (status, seq, self.counted, text)
            self.wow64_hard = (self.wow64_map, self.fail_syscall)

    def track_syscall(self, event, name, seq, args):
        """잘못 (열린 부름에 붙임) · 내림 · 알려진 꼴 · 마지막 실패 · 부름 안 syscall 셈 · 핸들 0 실패."""
        status, reason, obj = parse_hex(event.get("status")), text_field(event, "team_reason"), object_name(event)
        if not self.wer_start(event) and (event.get("by") == "default" or (
                status is not None and status >= FAIL_STATUS)):
            self.last_failed = (name, reason or text_field(event, "status") or "?", seq, obj)  # 216 ⑫
        self.match_known(name, status, reason, event, seq, obj)
        cause = None if self.wer_start(event) else syscall_error(event, status)
        if self.ended or seq is None:
            return
        self.note_hand_syscall(event, name, seq, status)
        self.note_epmapper_frames(event, name, seq, status)
        self.note_rpc_fault(event, seq)
        self.note_runas_map(event, seq)
        self.note_file_section(event, name, seq, status, args)
        self.note_exc_text_syscall(event, name, seq, args)
        tid = thread_of(event)
        self.sys_count[tid] = self.sys_count.get(tid, 0) + 1   # Q01 ② (계획 Q01 :45)
        # [정적] run86 A13 — NtUserGetThreadState(0xe) 는 아무 값이어도 통과.
        if cause == "syscall_default" and (name == HOT_PATCH_CALL or self.socket_wait(event, name, tid) or (
                name == "NtUserGetThreadState" and args and parse_hex(args[0]) == HARMLESS_THREAD_STATE)):
            cause = None
        if cause is not None:
            self.note_error((seq, name, reason, cause, obj), tid)
        elif status == HANDLE_ZERO_STATUS and args and parse_hex(args[0]) == 0 and not self.stacks.get(tid):
            self.note_handle_zero(tid, seq, name)
        if name == "NtUnmapViewOfSection" and len(args) > 1 and parse_hex(args[1]) is not None:
            for frame in self.open_frames(event):
                if len(frame.unmaps) < CALL_UNMAPS:
                    frame.unmaps.add(parse_hex(args[1]))

    def note_exc_text_syscall(self, event, name, seq, args):
        """예외 앞 이름 ioctl·SD 묻기, 끝 글 앞 파일 섹션·자리표시·마지막 실패 syscall 을 기록한다."""
        status = parse_hex(event.get("status"))
        if event.get("by") != "default" and status is not None and status >= FAIL_STATUS:
            self.fail_syscall = (name, text_field(event, "status") or "?", seq, object_name(event))
        kind = parse_hex(args[3]) if len(args) > 3 else None
        if (name == "NtAllocateVirtualMemoryEx" and event.get("by") == "team"
                and parse_hex(event.get("status")) == INVALID_PARAMETER
                and kind is not None and kind & MEM_RESERVE_PLACEHOLDER):
            self.placeholder_fail = (seq, kind)
        if event.get("by") != "default":
            return
        tid = thread_of(event)
        if name == "NtQuerySecurityObject":
            self.sd_query_calls[tid] = (seq, self.sys_count.get(tid, 0), event.get("team_reason"))
        if name == "NtDeviceIoControlFile" and ioctl_code(event) == MOUNTDEV_NAME_CODE:
            handle = parse_hex(args[0]) if args else None
            self.mountdev_calls[tid] = (seq, self.sys_count.get(tid, 0), handle)
        if name == "NtCreateSection" and event.get("team_reason") == FILE_SECTION_REASON:
            self.file_section_default = seq

    def note_epmapper_frames(self, event, name, seq, status):
        """320 ⑩ · 369d — 같은 스레드의 열린 부름에 epmapper 연결 실패·ept_map 응답을 센다."""
        # [추측] 도구 규칙 — r13 4872aaaf95cb seq 32925 · 33020
        if ((name or "").startswith("NtAlpcConnectPort") and status is not None and status >= FAIL_STATUS
                and (text_field(event, "port_name") or "").casefold().endswith("epmapper")):
            for frame in self.open_frames(event):
                frame.epmapper = (frame.epmapper[0], frame.epmapper[1] + 1) if frame.epmapper else (seq, 1)
        if ept_map_reply(event):
            for frame in self.open_frames(event):
                frame.ept_map = (frame.ept_map[0], frame.ept_map[1] + 1) if frame.ept_map else (seq, 1)
        self.note_elevation_alpc(event, name, seq, status)

    def note_elevation_alpc(self, event, name, seq, status):
        """열린 승격 부름 안 첫 팀원 연결 실패를 남긴다."""
        if (not name.startswith("NtAlpcConnectPort") or event.get("by") != "team"
                or status is None or status < FAIL_STATUS):
            return
        for frame in self.open_frames(event):
            if (short_name(frame.fn) in ELEVATION_CALLS
                    and (self.elevation_alpc is None or self.elevation_alpc[0] < frame.seq)):
                self.elevation_alpc = (seq, name, object_name(event), text_field(event, "status") or "?")

    def note_rpc_fault(self, event, seq):
        """열린 runas 부름의 첫 fault 와 첫 RPCSS bind 거절을 기록한다."""
        # 05 366 ⑧ — r18 fault 37 / 37 이 runas 부름과 다른 스레드 (00 셈) · ⑨ r18 f3c20762993d seq 19692 [추측] 도구 규칙
        fault = rpc_fault(event)
        if fault is None:
            return
        if fault[:2] == (EPM_IFACE, EPT_MAP_PROC):
            for call in self.runas_open:
                if self.runas_open[call] is None:
                    self.runas_open[call] = (seq, thread_of(event), fault[2])
        if fault[0] == LOCAL_EXPORTER_IFACE and fault[3] == RPCSS_BIND_FAULT and self.rpcss_bind_fault is None:
            self.rpcss_bind_fault = seq

    def socket_wait(self, event, name, tid):
        """bind·connect 안의 같은 결과를 주는 기본 기다림인지 본다."""
        # QA r09 ⑥ · 팀원 O03 — bind 0x12003 이 0x103 을 돌려주며 이벤트를 미리 세움
        # → 기다림 기본 대답 status 0 = 진짜와 같음 [추측]
        # r09 113293ec6a77 seq 45836 ~ 45840 · 2879f277aa73 seq 630 ~ 692
        stack = self.stacks.get(tid)
        return (name == "NtWaitForSingleObject" and event.get("team_reason") == "alertable_wait_unsupported"
                and bool(stack) and short_name(stack[-1].fn) in SOCKET_WAIT_CALLS)

    def note_file_section(self, event, name, seq, status, args):
        """W04 ① — 성공한 파일 핸들 이름과 우리 몸 SEC_IMAGE 실패를 기록한다."""
        # r07 1045f5137b6f seq 3697 · 3700 · 3704 — 이름은 마지막 열기가 아닌 핸들로 찾음
        if name in ("NtCreateFile", "NtOpenFile") and status == 0:
            out = event.get("out")
            handle = parse_hex(out.get("FileHandle")) if isinstance(out, dict) else None
            obj = text_field(event, "obj_name")
            if handle is not None and obj:
                self.file_names.pop(handle, None)
                self.file_names[handle] = clean_text(obj.rsplit("\\", 1)[-1])
                if len(self.file_names) > FILE_NAMES_KEEP:
                    self.file_names.popitem(last=False)
        # STATUS_INVALID_HANDLE 값은 HANDLE_ZERO_STATUS 한 곳 — 계획 W04 B ①
        if name != "NtCreateSection" or event.get("by") != "service" or status != HANDLE_ZERO_STATUS:
            return
        attributes = parse_hex(args[5]) if len(args) > 5 else None
        # r07 009ee3f5c336 seq 1796 ~ 1800 — NO_EXECUTE 실패 뒤 데이터 섹션 성공은 안 잡음
        if attributes is not None and attributes & 0xFFFFFFFF == SEC_IMAGE:
            handle = parse_hex(args[6]) if len(args) > 6 else None
            self.image_fail = (seq, self.file_names.get(handle))

    def note_error(self, error, tid):
        """끝 시작 전 잘못 하나 — 마지막 잘못 · 그 스레드 잘못 · 부름 밖 잘못 (규칙 6b′, 계획 Q01 :58)."""
        self.last_error = error
        if tid in self.stacks:
            self.thread_errors.setdefault(tid, collections.deque(maxlen=CALL_ERRORS)).append(error)
        seq, name, reason, cause, obj = error
        if self.entry_seen and not self.stacks.get(tid) and name != "NtRaiseHardError":
            # r01 3fd1b43c2c06 seq 3563 NtCreateUserProcess (entry seq 213 뒤 · 열린 부름 없음)
            self.outside.append(Outside(seq, name, reason, cause, tid, obj, self.counted))

    def note_handle_zero(self, tid, seq, name):
        """규칙 6b′ 핸들 0 실패 — 그 스레드 부름 밖 잘못을 chained 로 옮김 (r01 3fd1b43c2c06 seq 3665 NtClose(0x0))."""
        # 옮겨 두는 까닭: r01 6b5e25566255 seq 619 NtCreateSection → 620 핸들 0 뒤 부름 밖 잘못이 16 넘게 와
        # 마지막 16 만 들면 anchor 가 밀려남 (계획 Q01 :144 흉내는 상한 없는 목록)
        self.handle_zero[tid] = (seq, name)
        self.chained.extend(error for error in self.outside if error.tid == tid)
        kept = [error for error in self.outside if error.tid != tid]
        self.outside = collections.deque(kept, maxlen=OUTSIDE_KEEP)

    def match_known(self, name, status, reason, event, seq, obj):
        """알려진 꼴 — 그 DLL image_map 뒤에 나온 맞는 syscall, 모든 꼴 통틀어 마지막 (216 ⑬)."""
        for syscall, field, value, dll in KNOWN_INIT_FAILURES:
            if name != syscall or dll.casefold() not in self.known_seen:
                continue
            if (status if field == "status" else reason) == value:
                self.known = (dll, syscall, text_field(event, field) or "?", seq, obj)

    def note_hand_syscall(self, event, name, seq, status):
        """창 만들기 기본 대답·못 찾은 DLL의 마지막 줄을 기억한다."""
        self.note_exit_clue_syscall(event, name, seq, status)
        # 22bcb0eb5a8c seq 2756 ~ 2765 [추측] 도구 규칙
        # r12 00d6741be24a seq 10006 · 31e28286a08f seq 907 [추측] 도구 규칙
        if event.get("by") == "default" and name == "NtUserCreateWindowEx":
            self.window_fail = seq
        raw = text_field(event, "obj_name")
        self.note_clr_text_syscall(event, name, seq, status, raw)
        if status in DLL_MISSING_STATUSES and raw and raw.casefold().endswith(".dll"):
            self.dll_missing = (seq, raw.rsplit("\\", 1)[-1], name, text_field(event, "status"))
        if name in DUMP_QUERY_CALLS and status in DLL_MISSING_STATUSES:
            rel = dump_rel(raw)
            if rel and rel.endswith(".dll"):
                for frame in self.open_frames(event):
                    if short_name(frame.fn) in LOAD_LIBRARY:
                        frame.dump_dll = (seq, name, text_field(event, "status"), raw, rel)

    def note_exit_clue_syscall(self, event, name, seq, status):
        """끝 시작 전 표준 핸들 0 쓰기와 WoW64 문맥 질문을 기억한다."""
        args = event.get("args") if isinstance(event.get("args"), list) else []
        # QA 398 ① · r22 009b2025c432 seq 986 · 987 → 1393 [추측] 도구 규칙
        if name == "NtWriteFile" and status == HANDLE_ZERO_STATUS and args and parse_hex(args[0]) == 0:
            first, count = self.std_zero_write or (seq, 0)
            self.std_zero_write = (first, count + 1)
        # QA 398 ③ · r22 70ed41327068 seq 54860 [추측] 도구 규칙
        if name == "NtQueryInformationThread" and len(args) > 1 and parse_hex(args[1]) == THREAD_WOW64_CONTEXT:
            self.context_query = (seq, status)

    def note_clr_text_syscall(self, event, name, seq, status, raw):
        """종류 2 기본 대답과 앱 어셈블리 네 줄 꼴을 기억한다."""
        # r14 068577c2d351 seq 11004 ~ 11007 · 14991 [추측] 도구 규칙
        args = event.get("args", [])
        if (name == "NtUserGetObjectInformation" and event.get("by") == "default"
                and len(args) > 1 and parse_hex(args[1]) == STATION_NAME_KIND):
            self.station_names.append(seq)
        if name == "NtQueryAttributesFile" and status in DLL_MISSING_STATUSES and raw:
            self.assembly_queries.append((seq, raw))
            probe = assembly_probe(self.assembly_queries)
            if probe:
                self.assembly_probe = probe

    def count_default(self, name, reason):
        """기본 대답 줄 하나를 센다 (D67)."""
        self.default_lines += 1
        self.defaults[(clean_token(name), clean_token(reason_head(reason)) if reason else "-")] += 1
        self.default_names[clean_token(name)] += 1

    def on_api_call(self, event, seq):
        """api_call — caller anon 줄 셈 · 마지막 API · 맨 위 부름을 스레드 더미에 쌓음."""
        if event.get("caller") == "anon":  # 이름 없는 메모리에서 부름 (D68 Q11)
            self.anon_calls += 1
        fn = text_field(event, "fn") or "?"
        self.last_api = (fn, seq)
        self.note_net_call(event, fn, seq)
        self.note_send_open(event, fn, seq)
        self.note_image_top_call(event, fn, seq)
        if self.gui_wake is None and short_name(fn) in GUI_WAKE_CALLS:
            self.gui_wake = (short_name(fn), seq)
        if self.ended or seq is None or not is_top_call(event):
            return
        self.note_create_process_text(event, fn)
        self.note_runas_call(event, fn, seq)
        if short_name(fn) == STATION_CALL and event.get("caller") in ("exe", "anon"):
            self.station_calls.append(seq)
        # r10 0769bc260670 seq 1553 → 1565 (05 정정 4) [추측] 도구 규칙
        if (self.message_box is None and short_name(fn).startswith("MessageBox") and self.exceptions
                and 0 < seq - self.exceptions[-1]["seq"] <= MESSAGE_BOX_LINES):
            self.message_box = (self.exceptions[-1], seq, fn)
        self.note_text_call(event, fn, seq)
        tid = thread_of(event)
        self.top_returns.pop(tid, None)
        stack = self.stacks.setdefault(tid, [])
        if len(stack) >= STACK_DEPTH:
            del stack[0]                    # 맨 아래 버림 (계획 216 :120)
        stack.append(CallFrame(seq, fn, self.sys_count.get(tid, 0)))

    def note_runas_call(self, event, fn, seq):
        """맨 위 ShellExecuteEx (lpVerb) · ShellExecuteW · A (lpOperation) 의 runas 부름을 연다."""
        # texts.lpVerb Src/nt/ApiTrace.cpp API_TEXT_FIELDS · r18 30c8e1a601a7 seq 54482 (chain 줄 54633 은 texts 없음) [추측] 도구 규칙
        # 05 374 ⑩ · r19 b3a62167e174 seq 2103 (chain 줄 2104 는 texts 없음) [추측] 도구 규칙
        name, texts = short_name(fn), event.get("texts")
        key = ("lpOperation" if name in RUNAS_OPERATION_CALLS
               else "lpVerb" if name.startswith("ShellExecuteEx") else None)
        if key and isinstance(texts, dict) and (text_field(texts, key) or "").casefold() == RUNAS_VERB:
            self.runas_open[seq] = None

    def note_create_process_text(self, event, fn):
        """맨 위 CreateProcess* 부름의 자식 글을 보관한다."""
        # [정적] Src/nt/ApiTrace.cpp API_TEXT_ARGS CreateProcessA·W texts 의 lpApplicationName · lpCommandLine
        if short_name(fn).startswith("CreateProcess"):
            texts = event.get("texts")
            self.create_process_text = (texts.get("lpApplicationName") or texts.get("lpCommandLine")) if (
                isinstance(texts, dict)) else None

    def note_image_top_call(self, event, fn, seq):
        """유저 공간 끝을 넘는 맨 바깥 VirtualAlloc 의 수와 첫 seq 를 남긴다."""
        # [추측] 도구 규칙 — r15 0005921df448 seq 2928 · 26932 ~ 26935, chain 은 겹쳐 세지 않음.
        if "chain" in event or api_name(fn) != "VirtualAlloc":
            return
        args = event.get("args")
        address = parse_hex(args[0]) if isinstance(args, list) and args else None
        if address is not None and address > USER_SPACE_LAST:
            if self.image_top_count == 0:
                self.image_top_seq = seq
            self.image_top_count += 1

    def note_text_call(self, event, fn, seq):
        """진입 뒤 · 끝 시작 전 샘플 자기 코드 (caller exe·anon) 의 첫 글 내기 부름 (계획 237 :47)."""
        # api_call caller 값 Src/EventLog.cpp:323-361 · anon = 이름 없는 메모리 Src/nt/ApiTrace.cpp:586
        # — r02 89f5252b5f15 seq 242 MSVCRT.dll!fprintf caller exe
        if self.text_call is not None or not self.entry_seen or event.get("caller") not in ("exe", "anon"):
            return
        name = text_call_name(fn)
        if name is not None:
            self.text_call = (name, seq)

    def note_runas_map(self, event, seq):
        """열린 runas 부름에 첫 ept_map 답을 붙인다."""
        # 05 385 ⑥ · r20 24ebacb015c1 seq 48757 → 56894 [추측] 도구 규칙
        if ept_map_reply(event):
            for call in self.runas_open:
                self.runas_maps.setdefault(call, (seq, thread_of(event)))

    def note_send_wall_ret(self, event, fn, seq):
        """실행 전체의 거짓 send 수와 첫 꾸러미 오류를 기록한다."""
        if not fn:
            return
        value = parse_hex(event.get("rax"))
        if short_name(fn) == SEND_REQUEST_CALL and value == 0:
            self.send_false = (self.send_false[0] + 1, seq)
        if value == SECPKG_NOT_FOUND and self.secpkg_error is None:
            self.secpkg_error = (short_name(fn), seq)

    def on_api_ret(self, event, seq):
        """api_ret — `call` 칸과 같은 seq 칸을 위에서 찾아 그 칸과 위를 내림 (계획 216 :57, 216 ④)."""
        # 계획 W03 A 5 — r07 0caa6f5d1fe6 seq 1159 (끝 시작 뒤에도 셈)
        fn = text_field(event, "fn")
        self.note_send_wall_ret(event, fn, seq)
        self.note_send_offline_ret(event, fn, seq)
        if (fn and not self.ended and self.inet_null is None and short_name(fn).startswith("InternetOpen")
                and parse_hex(event.get("rax")) == 0):
            self.inet_null = (seq, fn)
        if fn and api_name(fn) == "connect" and parse_hex(event.get("rax")) in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            self.connect_fail += 1
        # api_ret 칸 call (부름 줄 seq, JSON 숫자)·rax Src/EventLog.cpp:303-327
        call = plain_int(event.get("call"))
        self.net_open.get((text_field(event, "pid"), text_field(event, "tid")), {}).pop(call, None)
        stack = self.stacks.get(thread_of(event))
        if self.ended or seq is None or call is None or not stack:
            return
        for index in range(len(stack) - 1, -1, -1):
            if stack[index].seq == call:
                frame = stack[index]
                del stack[index:]
                self.on_return(frame, event, seq)
                return                      # 못 찾으면 (exe→exe·dll 부름) 아무것도 안 함

    def on_return(self, frame, event, seq):
        """돌아온 맨 위 부름 — 셈 부름 셈 · LoadLibrary 실패 · 잘못 든 부름 (6b 후보, Q01 ④)."""
        self.note_fake_done_return(frame, event, seq)
        tid, rax, name = thread_of(event), text_field(event, "rax"), short_name(frame.fn)
        if self.sys_count.get(tid, 0) > frame.base and name not in NOISE:
            self.counted += 1               # 셈 부름 — 실패한 부름도 셈 (계획 Q01 :46)
        # NtRaiseHardError 는 6a′ 몫이라 뺌 (계획 Q01 :85)
        errors = tuple(error for error in self.thread_errors.get(tid, ())
                       if error[0] > frame.seq and error[1] != "NtRaiseHardError")
        default = next((error[0] for error in errors
                        if error[1] == "NtUserSystemParametersInfo" and error[3] == "syscall_default"), None)
        self.top_returns[tid] = (frame.seq, seq, frame.fn, parse_hex(rax), default)
        self.note_dump_return(frame, seq, rax, errors, tid)
        call = Returned(frame.seq, seq, frame.fn, rax, errors, load_library_dll(frame, rax), self.counted)
        if call.dll is not None:
            self.load_fail = call           # 6c 꼴 — 6b 후보 아님 (r01 16885037343c 는 올린 것 없어 6b)
        elif errors and name not in ERROR_TEXT:   # 오류 글 도우미 — r01 5247114ccf0d seq 318 ~ 352
            self.returned.append(call)

    def note_fake_done_return(self, frame, event, seq):
        """맨 위 ShellExecute·DialogBox·GetMessage 반환과 그 안 기본 대답을 잇는다."""
        # r16 0005921df448 seq 3335 → 3855 (05 343 ⑨) [추측] 도구 규칙
        name, tid = short_name(frame.fn), thread_of(event)
        wait = self.message_waits.get(tid)
        if name.startswith("ShellExecute") and wait is not None and frame.seq < wait < seq and seq - wait <= SHELL_WAIT_GAP:
            self.shell_cut = (frame.seq, seq, wait, frame.fn)
        result = (frame.seq, seq, parse_hex(event.get("rax")), frame.fn)
        # r16 06f39b7745fc seq 1451 → 1454 (05 343 ⑭) [추측] 도구 규칙
        if name.startswith("DialogBox"):
            self.dialog_return = result
        # r16 11509896d431 seq 1950 → 1952 (05 343 ⑬) [추측] 도구 규칙
        if name in GET_MESSAGE_CALLS:
            self.get_message_count += 1
            default = self.get_messages.get(tid)
            inside = default if default is not None and frame.seq < default < seq else None
            self.get_message_return = result + (inside,)

    def note_dump_return(self, frame, seq, rax, errors, tid):
        """실패한 창 스테이션·덤프 DLL·MessageBox·WinHTTP·runas 부름의 반환을 기록한다."""
        self.note_clr_text_return(frame, seq, rax, errors)
        self.note_dialog_item_return(frame, seq, rax)
        if short_name(frame.fn) in MESSAGE_BOX_CALLS and parse_hex(rax) == 0:
            self.box_zero = (frame.seq, seq, frame.fn, self.counted)
        self.note_send_return(frame, seq, rax, tid)
        self.note_elevation_return(frame, seq, rax)
        if frame.seq in self.runas_open:
            default = next((item for item in reversed(errors) if item[3] == "syscall_default"), None)
            value = parse_hex(rax)
            # 05 374 ⑩ — ShellExecuteW · A 는 32 이하 · Ex 는 0 이 실패
            limit = SHELL_EXECUTE_FAIL_MAX if short_name(frame.fn) in RUNAS_OPERATION_CALLS else 0
            self.runas_return = (frame.seq, seq, value, frame.fn, self.runas_open.pop(frame.seq), default,
                                 value is not None and value <= limit, self.runas_maps.pop(frame.seq, None))
        self.note_create_missing(frame, seq, rax)
        if frame.seq in self.station_calls:
            self.station_calls.remove(frame.seq)
            error = next((item for item in errors if item[1] == "NtUserGetProcessWindowStation"
                          and item[3] == "syscall_default"), None)
            if self.station_zero is None and parse_hex(rax) == 0 and error:
                self.station_zero = (frame.seq, seq, error[0])
        if short_name(frame.fn) in LOAD_LIBRARY and parse_hex(rax) == 0 and frame.dump_dll:
            self.load_dump_fail = (frame.seq, seq, frame.fn) + frame.dump_dll

    def note_send_open(self, event, fn, seq):
        """끝 시작 뒤에도 맨 위 send 부름을 프로세스·스레드마다 기억한다."""
        # 05 400 ⑥ · 403a 놓친 8 · 자식 끝 11207 → 572064 → 572472 → 572499 [추측] 도구 규칙
        # r22 89de93e69e89 · 자식 process_exit 로 켜진 ended 와 무관 (:1212 선례)
        if seq is not None and is_top_call(event) and short_name(fn) in SEND_OFFLINE_CALLS:
            self.send_open[(text_field(event, "pid"), thread_of(event))] = (seq, fn)

    def note_send_offline_ret(self, event, fn, seq):
        """열린 send 와 맞는 반환에 부름 안 망 없음 실마리를 잇는다."""
        # 05 400 ⑥ · r22 89de93e69e89 seq 572064 → 572472 → 572499 [추측] 도구 규칙
        key = (text_field(event, "pid"), thread_of(event))
        opened = self.send_open.get(key)
        if seq is None or opened is None or opened[0] != plain_int(event.get("call")):
            return
        del self.send_open[key]
        self.send_last_ret = seq
        clue = self.offline_clue
        if parse_hex(event.get("rax")) == 0 and clue and opened[0] < clue[0] < seq:
            count = self.send_offline[0] + 1 if self.send_offline else 1
            self.send_offline = (count, seq, opened[1], clue)

    def note_send_return(self, frame, seq, rax, tid):
        """send 실패에 기존 서비스 벽 또는 부름 안 망 없음 실마리를 잇는다."""
        # 수 0 이면 끝까지 거짓 — sspicli 굳음 run167 3 절. SSP1 (갈래 BL) 수 ≥ 1 + 프로시저 3 이면 꺼짐.
        # epmapper · ept_map 보다 먼저: BG 뒤 ept_map 답은 "등록 없음"이 아니다.
        if short_name(frame.fn) == SEND_REQUEST_CALL and parse_hex(rax) == 0 and sspi_wall(self):
            self.send_fail = (frame.seq, seq, frame.fn, self.sspi_connect, self.send_false[0], tid, "sspi")
        elif short_name(frame.fn) == SEND_REQUEST_CALL and parse_hex(rax) == 0 and (frame.epmapper or frame.ept_map):
            kind = "epmapper" if frame.epmapper else "ept_map"
            self.send_fail = (frame.seq, seq, frame.fn) + (frame.epmapper or frame.ept_map) + (tid, kind)
        # 같은 부름의 RPC 근거는 위 두 갈래가 먼저 · 앞 부름 것은 덮음 (둘째 갈래와 같음)
        # — r21 1adb3b5ba962 seq 41976 → 43037 ept_map 뒤 43171 → 43517 [추측] 도구 규칙
        elif (short_name(frame.fn) in SEND_OFFLINE_CALLS and parse_hex(rax) == 0
              and self.offline_clue and frame.seq < self.offline_clue[0] < seq):
            clue = self.offline_clue
            self.send_fail = (frame.seq, seq, frame.fn, clue[0], 1, tid, "offline", clue[1], clue[2])

    def note_elevation_return(self, frame, seq, rax):
        """첫 승격 실패 반환과 그 부름 안 연결 실패를 묶는다."""
        # HRESULT 실패 = 비트 31 [문서] MS-ERREF 2.1.
        value = parse_hex(rax)
        if (short_name(frame.fn) not in ELEVATION_CALLS or self.elevation_fail is not None
                or value is None or not value & 0x80000000):
            return
        alpc = self.elevation_alpc
        inside = alpc if alpc and frame.seq < alpc[0] < seq else None
        self.elevation_fail = (frame.seq, seq, frame.fn, rax, inside)

    def note_window_text_return(self, frame, seq, rax):
        """성공한 창 글 설정과 그 뒤 첫 빈 읽기를 기록한다."""
        name, value = short_name(frame.fn), parse_hex(rax)
        if name in WINDOW_TEXT_SET_CALLS and value is not None and value != 0:
            first, fn, text, count = self.window_text_set or (seq, frame.fn, rax, 0)
            self.window_text_set = (first, fn, text, count + 1)
        if (name in WINDOW_TEXT_GET_CALLS and value == 0
                and self.window_text_set is not None and self.window_text_zero is None):
            self.window_text_zero = (seq, frame.fn)

    def note_dialog_item_return(self, frame, seq, rax):
        """맨 위 컨트롤 찾기 실패와 마지막 메시지 상자 반환을 기록한다."""
        # 05 385 ④ · r20 001ed28bb197 seq 5556 → 5693 → 5699 [추측] 도구 규칙
        name = short_name(frame.fn)
        if name == DIALOG_ITEM_CALL and parse_hex(rax) == 0:
            first, count = self.dialog_item_zero or (seq, 0)
            self.dialog_item_zero = (first, count + 1)
        if name in MESSAGE_BOX_CALLS:
            self.box_return = (frame.seq, seq, frame.fn)
        self.note_window_text_return(frame, seq, rax)

    def note_create_missing(self, frame, seq, rax):
        """맨 위 CreateProcessA · W 가 0 이면 부름 안 덤프에 있는 누락 줄을 기록한다."""
        # 05 374 ⑫ · r19 7b9778ed8559 seq 639 → 640 → 642 [추측] 도구 규칙
        if short_name(frame.fn) not in CREATE_PROCESS_CALLS or parse_hex(rax) != 0:
            return
        miss = min((value for value in self.dump_missing.values()
                    if value[0] is not None and frame.seq < value[0] < seq), default=None)
        if miss is not None:
            self.create_missing = (frame.seq, seq, frame.fn, self.create_process_text) + miss

    def note_clr_text_return(self, frame, seq, rax, errors):
        """CLR 끝 글과 묶을 API 반환과 마지막 기본 대답을 기억한다."""
        # r14 12ff78d8473f seq 19094 ~ 19107 · 0dd86dcb86cc seq 18679 ~ 18683 [추측] 도구 규칙
        name = short_name(frame.fn)
        if name in ("GdiplusStartup", "CreateCompatibleDC", "GdipCreateFromHDC"):
            default = next(((item[0], item[1]) for item in reversed(errors)
                            if item[3] == "syscall_default"), None)
            self.clr_returns[name] = (frame.seq, seq, parse_hex(rax), default)

    def distance(self, mark):
        """anchor 뒤에 돌아온 셈 부름 수 = 지금 셈 − anchor 때 셈 (계획 Q01 :49, Q01 ③)."""
        return self.counted - mark

    def top_tail(self):
        """끝 1000 줄 최다 (열쇠, 수). 같은 수면 이름 차례. 없으면 None."""
        if not self.tail:
            return None
        counts = collections.Counter(key for key, _ in self.tail)
        return min(counts.items(), key=lambda item: (-item[1], item[0]))

    def default_loop(self):
        """끝 1000 줄 기본 대답 이름 최다 (이름, 수) — DEFAULT_LOOP_MIN 아래면 None (계획 216 :103 ②)."""
        counts = collections.Counter(key for key, is_default in self.tail if is_default)
        if not counts:
            return None
        top = min(counts.items(), key=lambda item: (-item[1], item[0]))
        return top if top[1] >= DEFAULT_LOOP_MIN else None

    def done_error(self):
        """끝 시작 앞 DONE_NOTE_SEQ 안 마지막 잘못 (규칙 6 note) 또는 None."""
        error = self.last_error
        if error is None or self.end_start is None or error[0] < self.end_start - DONE_NOTE_SEQ:
            return None
        return error


EventScan.HANDLERS = {
    "run_start": EventScan.on_run_start, "run_end": EventScan.on_run_end,
    "image_map": EventScan.on_image_map, "phase": EventScan.on_phase, "entry": EventScan.on_entry,
    "stop": EventScan.on_stop, "process_exit": EventScan.on_process_exit, "exception": EventScan.on_exception,
    "syscall": EventScan.on_syscall, "api_call": EventScan.on_api_call, "api_ret": EventScan.on_api_ret,
}


def text_field(event, key):
    """칸 값이 글일 때만 (아니면 None)."""
    value = event.get(key)
    return value if isinstance(value, str) else None


def thread_of(event):
    """그 줄 tid 글 (없으면 `-`)."""
    return text_field(event, "tid") or "-"


def load_library_dll(frame, rax):
    """LoadLibrary 넷 · rax 0 · 그 안 올렸다 내린 것 중 처음 올린 이름 — 아니면 None (계획 216 :62)."""
    if api_name(frame.fn) not in LOAD_LIBRARY or parse_hex(rax) != 0:
        return None
    for name, base in frame.maps:           # r01 8724f2b346f9 seq 520 ~ 658: user32 → win32u → … 차례
        if base in frame.unmaps:
            return name
    return None


# [추측] 도구 규칙 — D142 (다), 글자 차례.
BEH_LETTERS = "rfpins"
# [추측] 도구 규칙 — 05 beh12.py:7 HTTP.
BEH_HTTP_CALLS = frozenset(("WinHttpSendRequest", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA",
    "InternetOpenUrlW", "URLDownloadToFileA", "URLDownloadToFileW", "HttpSendRequestA", "HttpSendRequestW",
    "InternetConnectA", "InternetConnectW", "WinHttpConnect", "URLDownloadToCacheFileA",
    "URLDownloadToCacheFileW", "HttpSendRequestExA", "HttpSendRequestExW"))
# [추측] 도구 규칙 — 05 beh12.py:8 DNS.
BEH_DNS_CALLS = frozenset(("getaddrinfo", "GetAddrInfoW", "GetAddrInfoExW", "gethostbyname",
                           "DnsQuery_A", "DnsQuery_W", "DnsQuery_UTF8"))
# [추측] 도구 규칙 — 05 beh12.py:9 SOCK.
BEH_SOCKET_CALLS = frozenset(("connect", "WSAConnect"))
# [추측] 도구 규칙 — 05 beh12.py:10 INJ.
BEH_INJECT_CALLS = frozenset(("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory",
    "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "VirtualAllocEx", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtCreateThreadEx", "RtlCreateUserThread", "NtMapViewOfSection", "ZwMapViewOfSection", "QueueUserAPC", "NtQueueApcThread"))
# [추측] 도구 규칙 — 05 beh12.py:23, 도달 ②의 부름.
BEH_INJECT_WRITE_CALLS = frozenset(("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"))
# MS Learn WriteProcessMemory · VirtualAllocEx · CreateRemoteThread(Ex): 첫 인자 hProcess.
BEH_INJECT_HANDLE_ARGS = {
    "WriteProcessMemory": 0, "VirtualAllocEx": 0, "CreateRemoteThread": 0, "CreateRemoteThreadEx": 0,
    # [정적] semantics NtWriteVirtualMemory:32 · NtUnmapViewOfSection:33 · NtQueueApcThread:32.
    "NtWriteVirtualMemory": 0, "ZwWriteVirtualMemory": 0,
    "NtUnmapViewOfSection": 0, "ZwUnmapViewOfSection": 0, "NtQueueApcThread": 0,
    # [추측] 도구 규칙 r16 b74ab01d4cec seq 1847 첫 인자 0xffffffffffffffff.
    "RtlCreateUserThread": 0,
    # [정적] semantics NtMapViewOfSection:42 · MS Learn QueueUserAPC: 둘째 인자 hThread.
    "NtMapViewOfSection": 1, "ZwMapViewOfSection": 1, "QueueUserAPC": 1,
    # [정적] semantics NtCreateThreadEx:41.
    "NtCreateThreadEx": 3,
}
# [정적] semantics NtQueueApcThread:111 R7 (NtCurrentProcess −1 · NtCurrentThread −2).
# [추측] 도구 규칙 — 425 · p01 4420d56e7d96 seq 3255 · 3258: 32 비트 api_call 은 0xffffffff · 0xfffffffe (Q1 가 — 늘 자기로 셈)
BEH_SELF_HANDLES = frozenset((0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFE))
# [추측] 도구 규칙 — 05 beh12.py:11 COPY.
BEH_COPY_CALLS = frozenset(("CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW",
                            "MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW"))
# [추측] 도구 규칙 — 05 beh12.py:12 SCM.
BEH_SCM_CALLS = frozenset(("OpenSCManagerA", "OpenSCManagerW"))
# [추측] 도구 규칙 — 05 scanA.py:11-13 XPROC · beh12.py:20-23.
BEH_REMOTE_ARGS = {"NtProtectVirtualMemory": 0, "NtUnmapViewOfSection": 0,
                   "NtCreateThreadEx": 3, "NtMapViewOfSection": 1}
# [추측] 도구 규칙 — 05 scanA.py:11 · beh12.py:23.
BEH_REMOTE_WRITE = ("NtWriteVirtualMemory", 0)
# [추측] 도구 규칙 — 05 scanA.py:10 SELF (0은 제외하지 않음).
CURRENT_PROCESS_HANDLE = 0xFFFFFFFFFFFFFFFF
# [정적] ext/syscall/syscall_layer_cpp/src/file/nt_device_io_control_file.cpp:23
# ms/disassemble/mswsock/SockDoConnectReal.asm +0x43f.
AFD_CONNECT_CODE = 0x12007
# [추측] 도구 규칙 — beh12.py:19 · r12 33376f74c2f0 seq 247.
BEH_WER_REASON = "process_flags_unsupported:0x400"
# [추측] 도구 규칙 — scanA.py:81: FILE_WRITE_DATA · FILE_APPEND_DATA · GENERIC_WRITE · GENERIC_ALL.
BEH_WRITE_ACCESS = 0x40000006 | 0x10000000
# [정적] semantics NtCreateFile:86, FILE_DIRECTORY_FILE.
FILE_DIRECTORY_FILE = 0x1
# [정적] semantics NtCreateFile:84, FILE_OPEN (1)만 제외.
BEH_CREATE_DISPOSITIONS = frozenset((0, 2, 3, 4, 5))
# [추측] 도구 규칙 — 계획 311 셈 범위: 돌아온 값만 볼 이름.
BEH_RAX_CALLS = frozenset(("InternetOpenA", "InternetOpenW", "WinHttpSendRequest", "OpenSCManagerA", "OpenSCManagerW"))
# [추측] 도구 규칙 — 계획 311 셈 범위: 오래된 부름부터 버림.
BEH_PENDING_KEEP = 64
# [추측] 도구 규칙 — scanA.py:14-18 rb의 x 아닌 값; MS Learn OpenSCManagerW Return value: 실패 NULL.
BEH_SCM_FAIL_RAX = frozenset((0, 1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF))


class BehaviorScan:
    """[추측] 도구 규칙 — D142 (다), 실행 전체 한 번.

    r12 536a20ad2c2d seq 989 · 5df31bb43910 seq 209 · b9f239f6670f seq 311/399/409/410 ·
    21e51ee7ba87 seq 1009/1013/1493/1499 · 14c2fb861560 seq 560/565 ·
    009d7da84784 seq 2047/2418 · 70eb836ff3d3 seq 6081/6823.
    """

    def __init__(self):
        """시도·도달 집합과 반환 대기표만 보관한다."""
        self.tried, self.reached = set(), set()
        self.pending = collections.OrderedDict()
        self.write_call = self.remote_write = False
        self.inet_open_null = self.winhttp_send_false = 0
        self.wer = WerWatch()

    def feed(self, event):
        """부름·반환·syscall만 셈한다."""
        if self.wer.feed(event) in (WER_RETRY, WER_LINE):
            return
        kind = event.get("ev")
        if kind == "syscall":
            self.on_syscall(event)
        elif kind == "api_call":
            self.on_call(event)
        elif kind == "api_ret":
            self.on_ret(event)

    def remote_handle(self, event, index):
        """풀 수 있는 다른 프로세스 손잡이만 인정한다."""
        args = event.get("args")
        handle = parse_hex(args[index]) if isinstance(args, list) and len(args) > index else None
        return handle is not None and handle != CURRENT_PROCESS_HANDLE

    def file_drop(self, event):
        """드라이브 경로·파일 옵션·만들기·쓰기 접근의 교집합."""
        name, args = text_field(event, "obj_name") or "", event.get("args")
        if not (len(name) > 7 and name.startswith("\\??\\") and name[5] == ":"
                and isinstance(args, list) and len(args) > 8):
            return False
        access, disposition, options = (parse_hex(args[i]) for i in (1, 7, 8))
        return (None not in (access, disposition, options) and bool(access & BEH_WRITE_ACCESS)
                and disposition & 0xFFFFFFFF in BEH_CREATE_DISPOSITIONS and not options & FILE_DIRECTORY_FILE)

    def mark(self, letter, success):
        """시도를 남기고 조건에 맞으면 도달도 남긴다."""
        self.tried.add(letter)
        if success:
            self.reached.add(letter)

    def on_syscall(self, event):
        """상태와 별개인 시도, 기본 대답을 뺀 성공을 구별한다."""
        name, by, status = event.get("name"), event.get("by"), parse_hex(event.get("status"))
        # [문서] MS-ERREF 2.3 — Sev 00 성공 · 01 알림.
        success = by != "default" and status is not None and status < 0x80000000
        if name == "NtSetValueKey":
            self.mark("r", success)
        elif name == "NtCreateFile" and self.file_drop(event):
            self.mark("f", success)
        elif name == "NtCreateUserProcess":
            if not wer_launch(event):
                self.mark("p", success)
        elif name == "NtDeviceIoControlFile" and ioctl_code(event) in (AFD_CONNECT_CODE, CONNECT_EX_CODE):
            self.mark("n", by == "team")
        if name in BEH_REMOTE_ARGS and self.remote_handle(event, BEH_REMOTE_ARGS[name]):
            self.mark("i", success)
        if name == BEH_REMOTE_WRITE[0] and self.remote_handle(event, BEH_REMOTE_WRITE[1]) and success:
            self.remote_write = True

    def on_call(self, event):
        """exe·anon의 사슬 밖 부름만 기록한다 (callee는 보지 않음)."""
        fn = text_field(event, "fn") or ""
        if "chain" in event or event.get("caller") not in ("exe", "anon") or "!" not in fn:
            return
        name = fn.split("!", 1)[1]
        # 05 343 ⑪ · r16 0005921df448 seq 2932 · 3308965802e9 seq 594 · 306ef92a9e86 seq 3585 [추측] 도구 규칙
        args, index = event.get("args"), BEH_INJECT_HANDLE_ARGS.get(name)
        handle = parse_hex(args[index]) if isinstance(args, list) and index is not None and len(args) > index else None
        if name in BEH_INJECT_CALLS and handle not in BEH_SELF_HANDLES:
            self.tried.add("i")
            if name in BEH_INJECT_WRITE_CALLS:
                self.write_call = True
        if name in BEH_COPY_CALLS:
            self.tried.add("f")
        if name in BEH_HTTP_CALLS or name in BEH_DNS_CALLS or name in BEH_SOCKET_CALLS:
            self.tried.add("n")
        if name in BEH_SCM_CALLS:
            self.tried.add("s")
        seq = plain_int(event.get("seq"))
        if name in BEH_RAX_CALLS and seq is not None:
            self.pending[seq] = name
            if len(self.pending) > BEH_PENDING_KEEP:
                self.pending.popitem(last=False)

    def on_ret(self, event):
        """이름표에서 뺀 뒤 풀 수 있는 반환값만 센다."""
        call_seq = plain_int(event.get("call"))
        name = self.pending.pop(call_seq, None) if call_seq is not None else None
        rax = parse_hex(event.get("rax"))
        if name is None or rax is None:
            return
        # MS Learn InternetOpenA/W Return value: 실패 NULL.
        if name in ("InternetOpenA", "InternetOpenW") and rax == 0:
            self.inet_open_null += 1
        # MS Learn WinHttpSendRequest Return value: 실패 FALSE.
        if name == "WinHttpSendRequest" and rax == 0:
            self.winhttp_send_false += 1
        if name in BEH_SCM_CALLS and rax not in BEH_SCM_FAIL_RAX:
            self.reached.add("s")

    def letters(self, tried):
        """줄 차례와 무관한 쓰기 부름·syscall 짝까지 합쳐 글자 차례로 낸다."""
        marks = self.tried if tried else self.reached.copy()
        if not tried and self.write_call and self.remote_write:
            marks.add("i")
        return "".join(letter for letter in BEH_LETTERS if letter in marks) or None


class ProcessScans:
    """W02 — 실행 전체와 루트·자식 상태를 같은 이벤트로 따로 모은다."""

    def __init__(self):
        self.run = EventScan()
        self.root = EventScan()
        self.children = {}
        self.root_pid = None
        self.own = set()
        self.last_own_pid = None
        self.stop_pid = None
        self.made = []
        self.made_handles = {}  # (만든 pid, out.ProcessHandle) → 자식 pid — QA 398 ① · r22 4cf1a43a0610 seq 5196
        self.beh = BehaviorScan()
        self.wer = WerWatch()

    def scan_for(self, pid):
        """pid 없음·루트는 루트 scan, 나머지는 자식 scan."""
        if pid is None or pid == self.root_pid:
            return self.root
        if pid not in self.children:
            self.children[pid] = EventScan(child=True)
        return self.children[pid]

    def feed_line(self, raw):
        """JSON 풀기·깨진 줄 셈은 실행 전체에서 한 번만 한다."""
        event = self.run.feed_line(raw, self.wer)
        if event is None:
            return
        self.beh.feed(event)
        if self.wer.kind == WER_LINE:
            return
        pid = parse_hex(event.get("pid"))
        if self.root_pid is None and pid is not None:
            self.root_pid = pid             # W02 표 1 — W01 Scan.root_pid 와 같은 규칙
        target = event.get("target")
        mapped = (parse_hex(target.get("pid")) if event.get("ev") == "image_map"
                  and isinstance(target, dict) else None)
        # W02 · N08b e51ca99 Src/EventLog.cpp:634·:653-655 — target 맵은 그 프로세스로
        self.scan_for(mapped if mapped is not None else pid).feed(event, self.wer.kind)
        if pid is not None:
            self.own.add(pid)
            if mapped is None:
                self.last_own_pid = pid     # W02 표 6 — target 으로 옮긴 맵은 끝 주인이 아님
        if event.get("ev") == "stop":
            self.stop_pid = pid
        self.note_made(event)

    def note_made(self, event):
        """W02 표 14 — 팀원 성공 줄의 child.pid 를 줄 차례대로 센다 (손자 포함)."""
        if self.wer.kind == WER_RETRY:
            return
        child = event.get("child")
        if (event.get("ev") == "syscall" and event.get("name") == "NtCreateUserProcess"
                and event.get("by") == "team" and parse_hex(event.get("status")) == 0
                and isinstance(child, dict)):
            pid = parse_hex(child.get("pid"))
            if pid is not None:
                self.made.append(pid)
                out = event.get("out")
                handle = parse_hex(out.get("ProcessHandle")) if isinstance(out, dict) else None
                if handle is not None:
                    self.made_handles[(parse_hex(event.get("pid")), handle)] = pid

    def owner_pid(self):
        """W02 표 6 — 마지막 stop, 없으면 마지막 자기 pid 줄, 없으면 루트."""
        return self.stop_pid if self.run.stop is not None else self.last_own_pid

    def owner(self):
        """끝 주인 scan (pid 가 없거나 scan 이 없으면 루트)."""
        return self.children.get(self.owner_pid(), self.root)


def scan_events(path):
    """events.jsonl 을 흘려 읽는다. 못 열면 (링크·FIFO·없음) None."""
    file = round_runner.open_box_log(path)
    if file is None:
        return None
    scan = ProcessScans()
    with file:
        for raw in file:
            scan.feed_line(raw)
    return scan          # 마지막 줄이 깨졌으면 보류 그대로 버림 (SIGKILL·FSIZE 잘림, Src/EventLog.cpp _WriteEvent)


# ---------------------------------------------------------------- 진단 줄 (diag.log)

def scan_diag(path):
    """diag.log 의 마지막 진단 값과 진행 줄 수·seq 같음·insn 합·마지막 insn 을 뽑는다."""
    found = {"trap": None, "insn_trap": None, "promise": None, "team": None, "dlls": [], "dll_inner": None,
             "rcx": None, "progress": None, "ilonly": False, "pending": None, "std_text": "", "image_reject": None,
             "child_limit": 0}
    prev_seq = None
    file = round_runner.open_box_log(path)
    if file is None:
        return found
    with file:
        for raw in file:
            head = raw[:DIAG_LINE_LIMIT]
            match = STD_TEXT_RE.match(head.decode("utf-8", "replace").rstrip("\n"))
            if match:
                found["std_text"] = (found["std_text"] + match[1])[:STD_TEXT_LIMIT]
                continue
            if (b"trap=" in head or b"team hook" in head or b"ApiTrace" in head or b"LdrInitializeThunk" in head
                    or b"RunUserThread progress" in head or b"ilonly=" in head or b"pending" in head
                    or b"MiParseImageSectionHeaders reason=" in head or b"prepare_process" in head
                    or b"TeamHostFileReader too_large" in head or b"MmCreateTeb status=0xc000009a" in head
                    or b"_MapWholeImageFile ecode=" in head or b"ParseResourceSection" in head):
                read_diag_line(head.decode("utf-8", "replace"), found)
                prev_seq = read_diag_progress(head.decode("utf-8", "replace"), found, prev_seq)
    return found


def read_diag_progress(line, found, prev_seq):
    """진행 줄의 명령 수와 같은 seq 횟수를 누적한다."""
    match = PROGRESS_RE.search(line)
    if not match:
        return prev_seq
    seq, insn = map(int, match.groups())
    if found["progress"] is None:
        found["progress"] = {"lines": 0, "same_seq": 0, "total": 0, "last": 0}
    progress = found["progress"]
    progress["lines"] += 1
    progress["same_seq"] += seq == prev_seq
    progress["total"] += insn
    progress["last"] = insn
    return seq


def read_diag_line(line, found):
    """진단 한 줄을 정규식에 넣어 found 를 고친다."""
    match = TRAP_FAIL_RE.search(line)
    if match:
        found["trap"] = match.group(1)
        if match.group(2) == "INSTRUCTION_LIMIT":
            found["insn_trap"] = match.group(1)
    match = PROMISE_RE.search(line)
    if match:
        found["promise"] = (match.group(1), match.group(2))
    match = TEAM_RE.search(line)
    if match:
        found["team"] = (match.group(1), match.group(2))
    match = MODULE_RE.search(line)
    if match and clean_token(match.group(1)) not in found["dlls"]:
        found["dlls"].append(clean_token(match.group(1)))
    match = SUMMARY_RE.search(line)
    if match:
        found["dll_inner"] = int(match.group(1))
    match = THUNK_RE.search(line)
    if match and int(match.group(1), 16) != 0:  # 216 ③ — r01 9a2dd63089ac status=0xc0000001 rcx=0x7fffffebf3e0
        found["rcx"] = int(match.group(2), 16)
    read_diag_process(line, found)


def read_diag_process(line, found):
    """프로세스 준비와 이미지 진단 값을 읽는다."""
    if ILONLY_RE.search(line):
        found["ilonly"] = True
    match = PENDING_RE.match(line)
    if match:
        found["pending"] = clean_token(match.group(1))
    match = IMAGE_REJECT_RE.search(line)
    if match:
        found["image_reject"] = int(match.group(1), 16)
    if PROCESS_LIMIT_RE.search(line):
        found["child_limit"] += 1
    match = HOST_BIG_RE.search(line)
    if match:
        # test_round_classify.py:452 사전 전체 비교를 지키려고 처음값에는 넣지 않는다.
        found["host_big"] = match.groups()
    # test_round_classify.py:452 사전 전체 비교를 지키려고 맞은 칸만 넣는다. '=' 는 진단 원문 그대로.
    if TEB_FULL_RE.search(line):
        found["teb_full"] = found.get("teb_full", 0) + 1
    match = MAP_WHOLE_RE.search(line)
    if match:
        found["map_whole"] = int(match[1])
        found["map_whole_rsrc"] = found.pop("rsrc_wait", False)
    # 05 374 ⑧ — 자원 표 실패 줄은 기다림 표시 · 다음 전체 매핑 실패 줄이 받음 (맞은 칸만 넣음)
    if RSRC_PARSE_RE.search(line):
        found["rsrc_wait"] = True


# ---------------------------------------------------------------- meta·runner·stderr

def load_meta(sample_dir, sha, set_name):
    """meta.json → (사전, None) 또는 (None, rerun note) (규칙 0a·0b)."""
    path = os.path.join(sample_dir, "meta.json")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, "meta 없음 — 실행기 끊김, 같은 run 명령으로 다시"
    except OSError:
        return None, "meta 이상 — lstat 실패"
    if not stat.S_ISREG(info.st_mode):
        return None, "meta 이상 — 일반 파일 아님"
    if info.st_size > round_runner.META_LIMIT:
        return None, "meta 이상 — 너무 큼"
    text = round_runner.read_box_text(path, round_runner.META_LIMIT)
    try:
        meta = json.loads(text) if text is not None else None
    except ValueError:
        meta = None
    if not isinstance(meta, dict):
        return None, "meta 이상 — JSON 사전 아님"
    if meta.get("sha256") != sha or meta.get("set") != set_name:
        return None, "meta 이상 — sha256·set 이 폴더와 다름"
    return meta, None


def load_runner(round_dir):
    """회차 runner.json 의 설정 칸만 (없거나 깨지면 None, 셈 칸은 안 씀 — 계획 K)."""
    text = round_runner.read_box_text(os.path.join(round_dir, "runner.json"), round_runner.META_LIMIT)
    try:
        data = json.loads(text) if text is not None else None
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    runner = {key: data.get(key) for key in RUNNER_KEYS}
    for key, width in (("repo_head", 7), ("emulator_sha256", 12)):
        if isinstance(runner[key], str):
            runner[key] = runner[key][:width]
    return runner


def boot_failure(stderr):
    """표준 오류에서 부팅 실패 줄 (샘플 무관) 을 찾는다. 없으면 None."""
    for line in stderr.splitlines():
        if line.startswith(BOOT_PREFIXES):
            return line
    return None


def stderr_stage_line(stderr):
    """표준 오류 단계 줄 중 마지막 → (앞글자, status 글 또는 None). 없으면 None."""
    found = None
    for line in stderr.splitlines():
        for prefix in STAGE_LINES:
            if line.startswith(prefix + ":"):
                match = STATUS_RE.search(line)
                found = (prefix, match.group(1) if match else None)
    return found


def meta_int(value):
    """bool 아닌 정수이고 0 ≤ 값 < META_NUMBER_LIMIT 일 때만 (아니면 None)."""
    value = plain_int(value)
    return value if value is not None and 0 <= value < META_NUMBER_LIMIT else None


def meta_columns(meta):
    """meta 값 (타입·범위가 맞을 때만) → CSV 칸."""
    wall = meta.get("wall_s")
    # 범위 비교만으로 inf·nan 도 걸러짐 (비교가 거짓)
    wall_ok = isinstance(wall, (int, float)) and not isinstance(wall, bool) and 0 <= wall < META_NUMBER_LIMIT
    timed = meta.get("timed_out")
    return {"exit_code": meta_int(meta.get("exit_code")), "signal": meta_int(meta.get("signal")),
            "timed_out": timed if isinstance(timed, bool) else None,
            "wall_s": str(wall) if wall_ok else None, "max_rss_kb": meta_int(meta.get("max_rss_kb"))}


# ---------------------------------------------------------------- 후보 규칙 (계획 "분류 규칙" — 위에서부터 처음 맞는 줄)

def map_at(maps, rip):
    """rip 를 담는 image (가장 늦게 나온 image_map, 각주 ²) → (이름, base) 또는 None."""
    if rip is None:
        return None
    for name, base, size in reversed(maps):
        if base <= rip < base + size:
            return name, base
    return None


def module_at(maps, rip):
    """rip → `모듈+0x오프셋` 또는 `모듈 밖 0x…` (rip 없으면 `?`)."""
    if rip is None:
        return "?"
    found = map_at(maps, rip)
    if found is None:
        return f"모듈 밖 0x{rip:x}"
    return f"{clean_token(found[0])}+0x{rip - found[1]:x}"


def tail_text(scan):
    """끝 1000 줄 → (세부, 최다 글, 기본 대답 되풀이 note 조각) — 되풀이 먼저, 아니면 최다 (계획 216 :103 ② ③)."""
    top = scan.top_tail()
    if top is None:
        return None, "-", ""
    loop = scan.default_loop()               # r01 122789db14d0 seq 328 ~ 353 되풀이 (NtCreateFile 기본 대답)
    text = f"{clean_text(top[0])}×{top[1]}"
    if loop is not None:
        return clean_token(loop[0]), text, f" · 기본 대답 {clean_text(loop[0])}×{loop[1]}"
    return clean_token(top[0]), text, ""


def progress_piece(diag):
    """진행 줄 셈을 시간 한도 note 조각으로 바꾼다 (없으면 빈 글)."""
    # Src/nt/UserRun.cpp:158 — insn 은 지난 진행 줄 뒤 모든 스레드의 명령 수, 합은 실행 전체 셈.
    # 마지막 insn 작고 seq 늚 = 호스트 쪽 느림 · seq 같음 크고 insn 큼 = 게스트 안 고리.
    progress = diag["progress"]
    if progress is None:
        return ""
    return (f" · insn 합 {progress['total']} · 마지막 {progress['last']}"
            f" · 진행 줄 {progress['lines']} · seq 같음 {progress['same_seq']}")


def quiet_time(ctx):
    """규칙 1 ① — 시간 한도인데 마지막 논리 seq < QUIET_EVENT_LINES 면 (원인, 세부, note), 아니면 None."""
    size, scan = plain_int(ctx["row"]["events_bytes"]), ctx["scan"]
    if size is None or (scan.last_seq is not None and scan.last_seq >= QUIET_EVENT_LINES):
        return None                         # r01 0170c6a860c5 seq 180 ~ 209 (43905 B)
    fn, seq = scan.last_api if scan.last_api is not None else ("-", "-")
    timeout = (ctx["runner"] or {}).get("timeout", "?")
    return "time_limit", "no_events", (f"시간 한도 {timeout} 초{progress_piece(ctx['diag'])}"
                                       f" — 이벤트 {size} B 뿐 · 마지막 API "
                                       f"{clean_text(fn)} seq {seq}, 마지막 seq {scan.last_seq}")


def signal_name(number):
    """신호 번호 → 이름 (모르면 signal_N)."""
    try:
        return signal.Signals(number).name
    except ValueError:
        return f"signal_{number}"


def limit_pieces(ctx, detail):
    """전체 실행 판정에서만 막힘·사본 실패·send·epmapper·ept_map 고리를 한도에 붙인다."""
    # r11 038cc0421ef5 seq 82428 · 1045f5137b6f seq 12020 · r12 009d7da84784 (epmapper 고리 — copy 가 이김: 092664e3e946) [추측] 도구 규칙
    scan, hand = ctx["scan"], ctx.get("run") is not None
    return ((hand and nsi_stuck(scan, detail, False)) or net_loop(scan) or lock_loop(scan, detail)
            or (hand and copy_limit(scan, detail)) or (hand and send_loop(scan)) or (hand and epmapper_loop(scan))
            or (hand and ept_map_loop(scan)) or (detail, ""))


def limit_loop_piece(ctx, detail, piece):
    """앞 조각이 없으면 끝 창 고리, 그래도 없으면 전체 실행의 망 없는 send 고리를 붙인다."""
    # 05 374 ① · r19 0caa6f5d1fe6 · 009ee3f5c336 [추측] 도구 규칙 — 같은 고리는 한도 종류와 상관없이 같은 판정
    if not piece:
        detail, piece = log_loop(ctx["scan"], detail) or (detail, piece)
    # 05 400 ⑥ · hand = limit_pieces 와 같은 뜻 (자식 판정엔 안 씀) · 이미 이름 붙은 한도는 그대로 [추측] 도구 규칙
    if not piece and ctx.get("run") is not None:
        detail, piece = send_offline_loop(ctx["scan"]) or (detail, piece)
    return detail, piece


def rule_limits(ctx):
    """규칙 1 ~ 4 — 시간·로그·메모리 한도, 그 밖 신호. → (원인, 세부, note) 또는 None."""
    sig, scan, runner = ctx["row"]["signal"], ctx["scan"], ctx["runner"] or {}
    detail, top, loop = tail_text(scan)
    if ctx["row"]["timed_out"] is True or sig == 24:
        quiet = quiet_time(ctx)
        if quiet is not None:
            return quiet
        detail, piece = limit_pieces(ctx, detail)
        if not piece:
            detail, piece = image_top_limit(scan, detail)
        detail, piece = limit_loop_piece(ctx, detail, piece)
        detail, piece = vfs_write_piece(scan, detail, piece)
        return ("time_limit", detail, (f"시간 한도 {runner.get('timeout', '?')} 초{piece}"
                                                          f"{progress_piece(ctx['diag'])} — "
                                                          f"끝 1000 줄 최다 {top}, 마지막 seq {scan.last_seq}{loop}"))
    if sig == 25:
        detail, piece = limit_pieces(ctx, detail)
        detail, piece = limit_loop_piece(ctx, detail, piece)
        detail, piece = vfs_write_piece(scan, detail, piece)
        return "log_limit", detail, f"로그 한도{piece} — 이벤트 {ctx['row']['events_bytes']} B, 끝 1000 줄 최다 {top}{loop}"
    if sig == 9:
        return "memory_limit", detail, (f"메모리 한도 [추측] — SIGKILL·시간 초과 아님, "
                                        f"max_rss {ctx['row']['max_rss_kb']} / 한도 {runner.get('mem', '?')}{loop}")
    if sig is not None:
        return "emulator_crash", signal_name(sig), f"에뮬레이터가 신호로 죽음 — stderr: {first_line(ctx['stderr'])}"
    return None


def vfs_write_piece(scan, detail, piece):
    """가상 파일 한도 뒤 기본 대답 쓰기를 본 실행이면 한도 세부 끝에 말을 붙인다."""
    # 05 374 ⑪ · r19 36ab5766b676 seq 7292864 → 7378927 [추측] 도구 규칙 — 없는 쓰기를 있다고 함 (D120 과 같은 뜻)
    if detail == "no_events" or (scan.vfs_full is None and scan.vfs_limit is None):
        return detail, piece
    pieces = detail if isinstance(detail, tuple) else ((detail,) if detail else ())
    if scan.vfs_full is not None:
        return pieces + ("vfs_disk_full",), piece + (
            f" · 가상 파일 한도 뒤 쓰기 0x{DISK_FULL:08x} (STATUS_DISK_FULL) 첫 seq {scan.vfs_full[0]} [추측]")
    return pieces + ("vfs_fake_write",), piece + (f' · 가상 파일 1 GiB 한도 뒤 쓰기 기본 대답 "성공"'
                                                  f" 첫 seq {scan.vfs_limit[0]} [추측]")


def image_top_limit(scan, detail):
    """앞선 시간 한도 세부가 없을 때만 주소 꼭대기 훑기를 붙인다."""
    # [추측] 도구 규칙 — r15 0005921df448 seq 2928 → 26932.
    if scan.image_top_count >= IMAGE_TOP_SCAN_MIN:
        return (("NtAllocateVirtualMemory", "image_top_scan"),
                f" · VirtualAlloc 주소 > 0x7ffffffeffff ×{scan.image_top_count} (첫 seq {scan.image_top_seq}) [추측]")
    return detail, ""


def rule_stop(ctx):
    """규칙 5 — 마지막 stop, 되풀이면 예외 seq·단계까지 돌려준다."""
    stop, diag = ctx["scan"].stop, ctx["diag"]
    if stop is None:
        return None
    reason, head = clean_token(stop["reason"]), f"stop {clean_text(stop['reason'])} seq {stop['seq']}"
    scan = ctx["scan"]
    if stop["reason"] in CPU_FAULTS:
        found = fault_end(scan, loop_only=True)
        if found is not None:
            return found
        where = module_at(scan.maps, stop["rip"])
        trap = f" 덫 {clean_text(diag['trap'])}" if diag["trap"] else ""
        return "cpu_exception", cpu_pieces(ctx, reason), f"{head} rip {where}{trap}{stop_extra(ctx)}"
    if stop["reason"] == "UC_ERR_OK" and stop["rip"] is not None and stop["rip"] == scan.exe_base:
        # 규칙 5′ — r01 1153b99ea7a2 seq 5 (exe base 0x400000) · 177 ~ 178
        return "no_native_entry", None, f"{head} rip {module_at(scan.maps, stop['rip'])} — 진입점 = exe 시작"
    cause = STOP_CAUSES.get(stop["reason"])
    if cause is None:
        return "unknown", reason, head
    found = STOP_DETAILS[cause](stop, diag, head, cause)
    return deadlock_rules(ctx, found, head) if cause == "deadlock" else found


def deadlock_rules(ctx, found, head):
    """TEB 자리 부족·창 메시지 기다림을 먼저 가르고 기존 교착 규칙을 잇는다."""
    scan, stop = ctx["scan"], ctx["scan"].stop
    count = ctx["diag"].get("teb_full", 0)
    if count:
        pieces = (found[1], "teb_region_full") if found[1] else ("teb_region_full",)
        return "deadlock", pieces, found[2] + f" · 진단 MmCreateTeb 0xc000009a ×{count} (TEB 자리 바닥 — 새 스레드 못 지음) [추측]"
    gui = gui_waiters(stop["waiters"])
    run = ctx.get("run") if ctx.get("run") is not None else scan
    if gui and run.gui_wake is None:
        stack = scan.stacks.get(text_field(stop["waiters"][0], "tid") or "-")
        opened = f" (열린 API {clean_text(stack[-1].fn)} seq {stack[-1].seq})" if stack else ""
        return "deadlock", (found[1], "gui_idle"), found[2] + f" · 모두 창 메시지 기다림{opened} [추측]"
    result = pipe_listen_stop(scan, stop, head)
    if result is None:
        result = deadlock_stuck(ctx, found, head)
    if gui and run.gui_wake is not None:
        name, seq = run.gui_wake
        return result[0], result[1], result[2] + f" · 앞서 {name} seq {seq} — 그 메시지가 안 옴 [추측]"
    return result


def gui_waiters(waiters):
    """모든 waiter 가 메시지나 핸들 없는 메시지 묶음을 기다리는지 본다."""
    # AV03 99f4cb721b81 seq 526 → 533 · 05 343 ⑮ [추측] 도구 규칙 (위 MS Learn nCount 참고).
    if not waiters:
        return False
    for waiter in waiters:
        if not isinstance(waiter, dict) or waiter.get("name") not in GUI_WAIT_NAMES:
            return False
        if waiter["name"] == "NtUserMsgWaitForMultipleObjectsEx":
            args = waiter.get("args")
            count = parse_hex(args[0]) if isinstance(args, list) and args else None
            if count is None or count & 0xFFFFFFFF:
                return False
    return True


def pipe_listen_stop(scan, stop, head):
    """320 ③ — ConnectNamedPipe 안에서 스레드 하나만 손님을 기다리는 꼴."""
    # [추측] 도구 규칙 — r13 05b829ad2c0a seq 323 → 346
    waiters = stop["waiters"]
    if len(waiters) != 1 or not isinstance(waiters[0], dict) or waiters[0].get("name") != "NtFsControlFile":
        return None
    stack = scan.stacks.get(text_field(waiters[0], "tid") or "-")
    if stack and short_name(stack[-1].fn) == PIPE_LISTEN_CALL:
        return ("deadlock", ("NtFsControlFile", "pipe_listen"),
                f"{head} — 잠든 스레드 1 · {clean_text(stack[-1].fn)} seq {stack[-1].seq} 안 NtFsControlFile (손님 기다림 — 진짜도 같은 꼴) [추측]")
    return None


def deadlock_stuck(ctx, found, head):
    """교착 설명의 머리 뒤에 실행 전체의 막힌 스레드를 붙인다."""
    # r11 009d7da84784 seq 2063 ~ 2233 · 12bd04e583ef seq 21983 ~ 22017 [추측] 도구 규칙
    cause, detail, note = found
    stuck = (nsi_stuck(ctx["run"], detail, True, ctx["scan"].stop["waiters"])
             if ctx.get("run") is not None else None)
    if stuck is None:
        return found
    pieces, piece = stuck
    return cause, pieces, head + piece + note[len(head):]


def stop_piece(scan, rip):
    """규칙 5 넷째 조각 — rip 가 exe 아닌 image 안이면 `모듈+0x오프셋` (조각 통째 80 자, 216 ①)."""
    found = map_at(scan.maps, rip)
    if found is None or (scan.exe_name is not None and found[0].casefold() == scan.exe_name):
        return None                         # exe 안·모듈 밖은 샘플마다 다른 글이라 묶음을 안 쪼갬 (계획 216 :108)
    return clean_token(f"{found[0].casefold()}+0x{rip - found[1]:x}")


def stop_rcx(ctx):
    """멈춤 rcx — stop 줄 rcx 먼저, 없으면 진단 rcx (216 — init 만, 계획 Q01 :102)."""
    rcx = ctx["scan"].stop["rcx"]
    return rcx if rcx is not None else ctx["diag"]["rcx"]


def stop_default_pieces(scan, piece):
    """멈춤 바로 앞 같은 스레드의 표에 있는 기본 대답만 조각으로 붙인다."""
    # QA 398 ① · r22 00095f51eb3f · 00065e5ed7cf [추측] 도구 규칙
    last, stop = scan.last_default, scan.stop
    if last is None or stop["seq"] is None or last[:2] != (stop["seq"] - 1, stop["tid"]):
        return None
    word = STOP_DEFAULT_WORDS.get(last[2:])
    if word is None:
        return None
    found = map_at(scan.maps, stop["rip"])
    if (word == "key_name_default" and found and found[0].casefold() == "ntdll.dll"
            and RTL_COPY_MEMORY[0] <= stop["rip"] - found[1] < RTL_COPY_MEMORY[1]):
        piece = "RtlCopyMemory"
    return piece, word


def cpu_pieces(ctx, reason):
    """CPU 잘못 세부 조각 — UC_ERR · 멈춘 자리 (넷째) · rcx 자리 (다섯째, 넷째가 있고 exe 아닌 image 안일 때)."""
    scan = ctx["scan"]
    if reason == "UC_ERR_INSN_INVALID" and is_avx256(scan.stop.get("insn_bytes")):
        return reason, "avx256"
    # r16 251037ceebfb seq 956 · QA 342 ⑦ [추측] 도구 규칙 — Src/EventLog.cpp:272-273 vector,
    # Src/nt/UserRun.cpp:72 표 밖 번호 공사 중.
    if reason == "UC_ERR_EXCEPTION" and scan.stop.get("vector") == 0x2D:
        return reason, "vector_0x2d"
    piece = stop_piece(scan, scan.stop["rip"])
    if piece is None:
        return reason
    pieces = stop_default_pieces(scan, piece)
    if pieces:
        return (reason,) + pieces
    # 다섯째 — r220_rv1 013e39a52193 seq 436 combase.dll+0x3352f0 · r01 9a2dd63089ac 진단 rcx kernelbase
    # (exe 안 0780aef80d43 seq 674 · 모듈 밖 rcx 는 조각 없음 — 계획 Q01 :103)
    fifth = stop_piece(scan, stop_rcx(ctx))
    return (reason, piece, fifth) if fifth else (reason, piece)


def stop_extra(ctx):
    """멈춤 note 덧붙임 — 열린 API · 그 안 올린 DLL · rcx · 앞선 LoadLibrary 실패 (계획 216 :109)."""
    scan, rcx = ctx["scan"], stop_rcx(ctx)
    stack = scan.stacks.get(scan.stop["tid"])
    parts = []
    if stack:                               # r01 05d10ebd719b seq 263 ~ 328 · 00e273861687 seq 188 ~ 190
        frame = stack[-1]
        parts.append(f" · 열린 API {clean_text(frame.fn)} seq {frame.seq}")
        if frame.maps:
            parts.append(f" · 그 안 올린 DLL {dll_list(frame)}")
    if rcx is not None:                     # r01 9a2dd63089ac diag rcx + seq 108 kernelbase image_map
        parts.append(f" · rcx {module_at(scan.maps, rcx)}")
    if scan.load_fail is not None:
        parts.append(f" · 앞서 LoadLibrary 실패 {clean_text(scan.load_fail.dll)} seq {scan.load_fail.start}")
    return "".join(parts)


def dll_list(frame):
    """부름 안 올린 이름 처음 NOTE_DLL_SHOW 개를 `;` 로 + 넘으면 `;+k` (216 ⑮)."""
    names = ";".join(clean_text(name) for name, _ in frame.maps[:NOTE_DLL_SHOW])
    more = frame.map_count - NOTE_DLL_SHOW
    return names + (f";+{more}" if more > 0 else "")


def stop_deadlock(stop, diag, head, cause):
    """NO_READY_THREAD — 첫 waiter 이름 (없으면 번호)."""
    first = stop["waiters"][0] if stop["waiters"] and isinstance(stop["waiters"][0], dict) else {}
    name = text_field(first, "name") or text_field(first, "num")
    return cause, clean_token(name) if name else None, f"{head} — 잠든 스레드 {len(stop['waiters'])}"


def stop_insn(stop, diag, head, cause):
    """INSTRUCTION_LIMIT — 진단 덫 이름."""
    trap = diag["insn_trap"]
    return cause, clean_token(trap) if trap else None, f"{head} 덫 {clean_text(trap) if trap else '?'}"


def stop_promise(stop, diag, head, cause):
    """CALL_PROMISE — 진단 `call promise broken … name=`."""
    if diag["promise"] is None:
        return cause, None, head
    trap, name = diag["promise"]
    return cause, clean_token(name), f"{head} — 덫 {clean_text(trap)} 에서 {clean_text(name)}"


def stop_team(stop, diag, head, cause):
    """TEAM_HOOK_FAILURE — 진단 `team hook failure … name= reason=`."""
    if diag["team"] is None:
        return cause, None, head
    name, why = diag["team"]
    return cause, clean_token(name), f"{head} — {clean_text(name)} reason {clean_text(why)}"


STOP_DETAILS = {"deadlock": stop_deadlock, "insn_limit": stop_insn,
                "call_promise": stop_promise, "team_hook_failure": stop_team}


def rule_hard_error(scan):
    """규칙 7 — 마지막 NtRaiseHardError 첫 인자 status. → (원인, 세부, note)."""
    status, seq, last_map, text = scan.hard_error
    code = f"0x{status:08x}" if status is not None else "?"
    head = f"NtRaiseHardError {code} seq {seq}"
    cause, detail = HARD_ERRORS.get(status, ("hard_error", code))
    if cause == "dll_not_found":            # 세부 = param_strs 첫 글 — r220_rv1 000226b0dd37 seq 216 (계획 Q01 :99)
        dll = clean_token(text[1]) if text else ""
        return (cause, dll, f"{head} — DLL {text[0]}") if dll else (cause, None, f"{head} — DLL 이름은 로그에 없음")
    if cause == "hard_error":               # r220_rv1 0d05e81c571a seq 732 `Session Manager Initialization`
        return cause, clean_token(detail), head + text_piece(text)
    if cause == "dll_init_failed":          # 0xc0000142 만 알려진 꼴 / 마지막 실패 syscall (계획 216 :76)
        dll, extra = init_failure(scan)
        return cause, dll, head + extra + text_piece(text)
    if text:                                # 글이 짐작을 갈음 — r220_rv1 1c895c506438 seq 699 FVEWIZ.dll (계획 Q01 :100)
        return cause, detail, f"{head} — 글 {text[0]}"
    return cause, detail, f"{head} — 마지막 image_map {clean_text(last_map)} [추측]"


def text_piece(text):
    """note 조각 ` · 글 <글>` (hard_text 없으면 빈 글)."""
    return f" · 글 {text[0]}" if text else ""


def init_failure(scan):
    """0xc0000142 세부·note — 알려진 꼴이면 (DLL, ` · 알려진 꼴 …`), 아니면 (None, ` · 마지막 실패 syscall …`)."""
    if scan.known is not None:              # r01 1009a7aebccf seq 416 · 313eae524412 seq 197
        dll, name, value, seq, obj = scan.known
        return clean_token(dll), (f" · 알려진 꼴 {clean_text(name)} {clean_text(value)} seq {seq} [추측]"
                                  + name_piece(obj))   # r220_rv1 313eae524412 seq 193 ~ 197 `\Device\CNG`
    if scan.last_failed is not None:        # r01 005eff830845 seq 308
        name, value, seq, obj = scan.last_failed
        return None, f" · 마지막 실패 syscall {clean_text(name)} {clean_text(value)} seq {seq}{name_piece(obj)}"
    return None, ""


def rule_engine(ctx):
    """규칙 8 — 표준 오류 단계 줄의 status (NTSTATUS 넷이면 규칙 7 과 같은 원인·세부). → (원인, 세부, note) 또는 None."""
    line = stderr_stage_line(ctx["stderr"])
    if line is None or line[1] is None:
        return None
    note = f"{line[0]} status={line[1]}"
    if ctx["scan"].failed_phase is not None:
        fn, status = ctx["scan"].failed_phase
        note += f" — phase {clean_text(fn)} {clean_text(status)}"
    status = parse_hex(line[1])
    if status not in HARD_ERRORS:
        reason = ctx["diag"]["image_reject"]
        if line[0] == "process create failed" and status == 0xC000007B and reason in IMAGE_REJECT_WORDS:
            return ("engine_failed", (clean_token(line[1]), IMAGE_REJECT_WORDS[reason]),
                    note + f" · MiParseImageSectionHeaders 이유 0x{reason:02x} — 진짜도 거절")
        if line[0] == "process create failed" and status == 0xC000007B and ctx["diag"].get("map_whole") is not None:
            rsrc = ("rsrc_parse",) if ctx["diag"].get("map_whole_rsrc") else ()   # 05 374 ⑧ · B
            return ("engine_failed", (clean_token(line[1]), "MapWholeImageFile") + rsrc,
                    note + f" · _MapWholeImageFile ecode {ctx['diag'].get('map_whole')}"
                    + (RSRC_PARSE_NOTE if rsrc else ""))
        if ctx["diag"]["ilonly"]:
            return "no_native_entry", ctx["diag"]["pending"], note + " · IL 전용 .NET"
        return "engine_failed", clean_token(line[1]), note
    cause, detail = HARD_ERRORS[status]     # r01 1009a7aebccf stderr `ntdll init failed … status=0xc0000142`
    if cause == "dll_init_failed":
        detail, extra = init_failure(ctx["scan"])
        note += extra
    return cause, detail, note


def exit_text(scan):
    """`process_exit <status> seq M` (6 무리 note 끝)."""
    status, seq = scan.process_exit
    return f"process_exit {clean_text(status)} seq {seq}"


def done_note(scan):
    """규칙 6 note — 종료 status 가 0 아니면 덧붙임 · 끝 앞 잘못 (사슬 아님) 덧붙임."""
    status, seq = scan.process_exit
    note = f"정상 종료 process_exit {clean_text(status)} seq {seq}"
    note += " — 종료 코드 0 아님" if parse_hex(status) != 0 else ""
    error = scan.done_error()
    if error is not None:                   # r01 3fd1b43c2c06 seq 3563 NtCreateUserProcess
        seq, name, reason, cause, obj = error
        note += (f" · 끝 앞 {ERROR_WORDS[cause]} {clean_text(name)} ({clean_text(reason or '-')}) seq {seq}"
                 + name_piece(obj))
    return note


def done_kind(scan):
    """규칙 6′ — done 꼴 넷 중 처음 맞는 것과 note 조각 (계획 237 :51-62)."""
    # process_exit status Src/nt/Process.cpp:2181 — 아래 32 비트 0 이면 "0", 아니면 (못 읽으면도) "0 아님"
    code = parse_hex(scan.process_exit[0])
    piece = f"진입 뒤 syscall {scan.entry_syscalls}"
    if code is not None and code & 0xFFFFFFFF == 0:
        # r02 9a5d0a5d689e seq 206 ~ 485 (zero_busy) · d8f771ca3bf9 seq 179 ~ 184 (zero_light)
        return ("zero_busy" if scan.entry_syscalls > DONE_BUSY_SYSCALLS else "zero_light"), piece
    if scan.text_call is not None:          # r02 89f5252b5f15 seq 242 · eb037c65e603 seq 420
        name, seq = scan.text_call
        return "nonzero_text", f"{piece} · 글 {clean_text(name)} seq {seq}"
    return "nonzero_silent", f"{piece} · 글 0"   # r02 0a7e0062cd19 seq 211 ~ 283


def is_syscall_bridge(fn):
    """`ntdll.dll!Nt*`·`Zw*` (syscall 다리) 인가."""
    module, _, name = fn.rpartition("!")
    return module.casefold() == "ntdll.dll" and name.startswith(("Nt", "Zw"))


def fail_rax(fn, rax):
    """실패값 — 함수 이름 표 차례, 처음 맞는 것 (도구 규칙 — Windows 사실 아님, 계획 Q01 :50-55)."""
    value = parse_hex(rax)
    if value is None:
        return False
    name, low, high = short_name(fn), value & 0xFFFFFFFF, value >> 32
    if is_syscall_bridge(fn) or name in NTSTATUS_APIS:
        return low >= FAIL_STATUS and high in (0, 0xFFFFFFFF)
    if name in RAX_NO_FAIL:                 # r01 e1a85ec01a3b seq 237 ~ 293 SetUnhandledExceptionFilter rax 0
        return False
    if name in RAX_ERROR_CODE:              # r01 2879f277aa73 seq 370 ~ 412 WSAStartup 0x277b
        return low != 0
    if name in RAX_ZERO_OK and value == 0:  # r01 41704dfabff0 seq 413 ~ 436 WAIT_OBJECT_0
        return False
    # 위 32 비트 0 일 때만 아래 32 비트를 봄 — r01 9a5d0a5d689e ResolveDelayLoadedAPI rax 0x7fffff9e3a00 (주소)
    return value in (0, ALL_ONES) or (high == 0 and (low == 0xFFFFFFFF or low >= FAIL_STATUS))


def bad_exit(scan):
    """나쁜 종료 — 종료 status 아래 32 비트 위 4 비트가 0xC (계획 Q01 :56 — exit(-1) 0xFFFFFFFF 는 아님)."""
    status = parse_hex(scan.process_exit[0])
    return status is not None and (status & 0xFFFFFFFF) >> 28 == 0xC   # r01 481f11e9df0e seq 311 ~ 321 (rax 0)


def framework_dll(scan, status, seq):
    """WPF DLL 로딩 실패가 덤프 경로 누락과 이어졌는지 본다."""
    # [추측] 도구 규칙 — r13 00d6741be24a seq 16643 ~ 16651 → 21805
    fail = scan.load_dump_fail
    if fail is None or fail[1] >= seq or not fail[-1].startswith(FRAMEWORK_PREFIXES):
        return None
    start, returned, fn, query, syscall, result, raw, rel = fail
    tail = "\\".join(raw.split("\\")[-2:])
    note = (f"{short_name(fn)} seq {start} rax 0 seq {returned} ← 팀원 {syscall} {tail} {result} seq {query} (덤프엔 있음)"
            f" → 글 DllNotFoundException → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]")
    return "syscall_fail", ("framework_path_table", clean_token(rel.rsplit("\\", 1)[-1])), note, query


def clr_hard(scan, status, seq):
    """CLR 하드 에러 앞 machine.config 누락 또는 창 스테이션 실패를 고른다."""
    # [추측] 도구 규칙 — r13 12ff78d8473f seq 944 → 20971 → 23742 · 1b35cec5442d seq 15409 ~ 15836
    if status != CLR_HARD_ERROR:
        return None
    config = scan.resource_maps.get(CONFIG_RESOURCES)
    miss = next((value for rel, value in scan.dump_missing.items()
                 if rel.rsplit("\\", 1)[-1] == CONFIG_FILE and rel.startswith(FRAMEWORK_PREFIXES)
                 and value[0] < seq), None)
    if config is not None and config < seq and miss:
        query, syscall, result, raw = miss
        tail = "\\".join(raw.split("\\")[-2:])
        note = (f"팀원 {syscall} {tail} {result} seq {query} (덤프엔 있음) → System.Configuration.resources.dll seq {config}"
                f" → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]")
        return "syscall_fail", ("framework_path_table", CONFIG_FILE), note, query
    forms, zero = scan.resource_maps.get(FORMS_RESOURCES), scan.station_zero
    if forms is not None and forms < seq and zero and zero[0] < seq:
        note = (f"GetProcessWindowStation seq {zero[0]} → 기본 대답 seq {zero[2]} → rax 0 → System.Windows.Forms.resources.dll seq {forms}"
                f" → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]")
        return "syscall_default", "NtUserGetProcessWindowStation", note, zero[2]
    return None


def assembly_probe(queries):
    """최근 not-found 넷이 같은 앱 어셈블리를 찾는 경로인지 본다."""
    if len(queries) != 4 or queries[-1][0] - queries[0][0] > ASSEMBLY_PROBE_SPAN:
        return None
    first = queries[0][1]
    if "\\" not in first or not first.casefold().endswith(".dll"):
        return None
    folder, filename = first.rsplit("\\", 1)
    name = filename[:-4]
    if not name or name.casefold().endswith(".resources"):
        return None
    expected = (first, f"{folder}\\{name}\\{name}.dll", f"{folder}\\{name}.exe",
                f"{folder}\\{name}\\{name}.exe")
    if all(raw.casefold() == path.casefold() for (_, raw), path in zip(queries, expected)):
        return queries[0][0], name
    return None


def gdip_hdc_piece(scan, seq):
    """하드 에러 가까이 HDC 로 GDI+ 만들기가 실패했으면 부름 근거를 잇는다."""
    # [정적] run147 HDC 0x21000 종류 비트 2 — GDI 표 앞에서 실패
    # 05 385 ⑨ · r20 56768dc2486a seq 30895 → 30896 → 31059 [추측] 도구 규칙
    returned = scan.clr_returns.get("GdipCreateFromHDC")
    if returned is None:
        return ""
    called, ended, rax, _ = returned
    if rax in (None, 0) or not 0 < seq - ended <= GDIP_HDC_LINES:
        return ""
    return f" · GdipCreateFromHDC seq {called} → {rax} seq {ended}"


def station_text_rule(scan, std_text, status, seq, note):
    """관찰한 CLR 한국어 끝 글을 이름 묻기·매핑 기록과 묶는다."""
    # r14 068577c2d351 seq 14991 → 15022 · 15036 → 15106 · diag 1759 [추측] 도구 규칙
    word = ("exception_tostring_failed" if TOSTRING_TEXT in std_text else
            "exception_text_oom" if OOM_LINE_TEXT in std_text else None)
    if word is None:
        return None
    text = "Exception.ToString() 실패" if word == "exception_tostring_failed" else "OutOfMemoryException 한 줄"
    station = next((s for s in reversed(scan.station_names) if 0 < seq - s <= STATION_NAME_LINES), None)
    maps = sum(station < m < seq for m in scan.clr_core_maps) if station is not None else 0
    if station is None or maps < CLR_CORE_MAPS:
        gdip = gdip_hdc_piece(scan, seq) if word == "exception_text_oom" else ""
        detail = (f"0x{status:08x}", word) + (("gdip_create_from_hdc",) if gdip else ())
        return "hard_error", detail, note + f" · 글 {text}{gdip} [추측]", seq
    probe = scan.assembly_probe
    probe = probe if probe and probe[0] < seq else None
    detail = ("NtUserGetObjectInformation", word) + (("assembly_not_found",) if probe else ())
    note = f"NtUserGetObjectInformation 종류 2 기본 대답 seq {station} → mscorlib.dll 매핑 {maps} 번"
    if probe:
        note += f" · 앱 어셈블리 '{probe[1]}' 못 찾음 seq {probe[0]} (네 줄 꼴) — 진짜 끝은 환경 [추측]"
    note += f" → 글 {text} → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]"
    return "syscall_default", detail, note, station


def clr_api_text_rule(scan, std_text, status, seq):
    """GDI+ 시작·화면 DC 실패 반환을 끝 글과 묶는다."""
    # r14 12ff78d8473f seq 19094 → 19103 → 19107 → 19943 · diag 1951 [추측] 도구 규칙
    # r14 0dd86dcb86cc seq 18679 → 18682 → 18683 → 19234 · diag 1879 · 1880 [추측] 도구 규칙
    rules = (("GdiplusStartup", GDIP_TEXT in std_text, False, "'Gdip' 형식 이니셜라이저"),
             ("CreateCompatibleDC", all(t in std_text for t in DC_TEXTS), True,
              "Win32Exception (GetFontAutoScaleDimensions)"))
    for name, matches, zero, text in rules:
        returned = scan.clr_returns.get(name)
        if not matches or not returned:
            continue
        called, ended, rax, default = returned
        if ended >= seq or rax is None or (rax == 0) != zero or default is None:
            continue
        d, syscall = default
        detail = (syscall, "gdiplus_startup") if name == "GdiplusStartup" else syscall
        note = (f"{name} seq {called} → 안 기본 대답 {syscall} seq {d} → rax {rax} seq {ended}"
                f" → 글 {text} → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]")
        return "syscall_default", detail, note, d
    return None


def clr_wait_text_rule(scan, std_text, status, seq, note):
    """CLR E_FAIL 맨 위 틀이 기다림일 때만 세부 말을 붙인다."""
    match = CLR_WAIT_RE.search(decode_end_text(std_text))
    if match:
        bind = scan.rpcss_bind_fault
        if bind is not None and bind < seq:
            extra = (f" · 글 E_FAIL 맨 위 {match[1]} ← ILocalObjectExporter bind fault 0x{RPCSS_BIND_FAULT:x} seq {bind}"
                     " (진짜는 rpcss 가 받음 run149) [추측]")
            return "hard_error", (f"0x{status:08x}", "clr_wait_e_fail", "rpcss_bind_rejected"), note + extra, seq
        extra = f" · 글 COMException E_FAIL 맨 위 {match[1]} — 실패한 기다림 syscall 은 로그에 없음 [추측]"
        return "hard_error", (f"0x{status:08x}", "clr_wait_e_fail"), note + extra, seq
    return None


def clr_text_rule(scan, std_text, status, seq, note):
    """CLR 하드 에러에만 끝 글 셋의 규칙을 적용한다."""
    if status != CLR_HARD_ERROR:
        return None
    return (station_text_rule(scan, std_text, status, seq, note)
            or clr_api_text_rule(scan, std_text, status, seq)
            or clr_wait_text_rule(scan, std_text, status, seq, note))


def standard_text_rule(scan, std_text, status, seq, note):
    """하드 에러 앞 창 만들기 기본 대답·앱 어셈블리 글을 고른다."""
    # r12 00d6741be24a seq 10006 → 10107 → 10110 · 462971f3f033 seq 65522 → 65621 (0xd0000409) [추측] 도구 규칙
    window = scan.window_fail
    if "OutOfMemoryException" in std_text and window is not None and 0 < seq - window <= WINDOW_FAIL_LINES:
        text = (f"NtUserCreateWindowEx 기본 대답 seq {window} (COM STA 창 [추측]) → 글 OutOfMemoryException"
                f" → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)})")
        return "syscall_default", "NtUserCreateWindowEx", text, window
    found = clr_text_rule(scan, std_text, status, seq, note)
    if found:
        return found
    # r10 0c59a605a918 seq 15557 ~ 15560 · 201e0d8fffa6 seq 15083 ~ 15086 (QA ① · 05 정정 2) [추측] 도구 규칙
    if any(head in std_text for head in ASSEMBLY_HEADS):
        exception, match = "FileNotFoundException", ASSEMBLY_RE.search(std_text)
    elif "DllNotFoundException" in std_text:
        found = framework_dll(scan, status, seq)
        if found:
            return found
        exception, match = "DllNotFoundException", NATIVE_DLL_RE.search(std_text)
    else:
        return None
    name = clean_text(match[1]) if match else "?"
    return ("hard_error", (f"0x{status:08x}", "assembly_not_found"),
            note + f" · 글 {exception} '{name}' — 앱 어셈블리 없음 [추측]", seq)


def wow64_init_failure(scan):
    """진입 전 WoW64 초기화 실패를 그때 마지막 매핑과 실패 syscall 로 가른다."""
    # [정적] run152 ntdll32 _LdrpInitializationFailure@4 +0x5a · CsrpConnectToServer +0x1b6
    status, seq, _, _ = scan.exit_hard
    if status != APP_INIT_FAILURE or scan.entry_seen or not scan.wow64_hard or scan.wow64_hard[0] is None:
        return None
    (dll, map_seq), fail = scan.wow64_hard
    if fail:
        name, value, fseq, obj = fail
        for wall, pattern, word in WOW64_INIT_WALLS:
            if name == wall and pattern.fullmatch(obj or ""):
                note = (f"{name} {obj} {value} seq {fseq} → SysWOW64 {clean_text(dll)} seq {map_seq}"
                        f" → NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)}) [추측]")
                return "dll_init_failed", (clean_token(dll), word), note, fseq, "init"
    note = (f"NtRaiseHardError 0x{status:08x} seq {seq} → 끝 ({exit_text(scan)})"
            f" · SysWOW64 {dll} seq {map_seq}")
    if fail:
        note += f" · 마지막 실패 syscall {name} {value} seq {fseq}{name_piece(obj)}"
    return "dll_init_failed", clean_token(dll), note + " [추측]", seq, "init"


def rule_exit_hard(scan, std_text=""):
    """규칙 6a′ — 끝 시작 전 마지막 오류 꼴 하드 에러가 거리 ≤ 1 (앞에 LoadLibrary 실패면 6c 결과)."""
    if scan.exit_hard is None or scan.distance(scan.exit_hard[2]) > EXIT_CHAIN_CALLS:
        return None
    found = wow64_init_failure(scan)
    if found is not None:
        return found
    status, seq, _, text = scan.exit_hard   # r01 c8d1e8264119 seq 291 ~ 306 · 0d05e81c571a seq 731 ~ 736
    code = f"0x{status:08x}"
    if scan.load_fail is not None and scan.load_fail.ret < seq:
        # D77 ① — r01 85cad4100179 seq 344 ~ 542 (ole32 올렸다 내림 → NtRaiseHardError 0xd0000144 seq 539)
        cause, detail, note, end_seq = rule_exit_dll(scan)
        return cause, detail, f"{note} · 뒤 하드 에러 {code} seq {seq}", end_seq
    return hard_exit_result(scan, std_text, status, seq, text)


def hard_exit_result(scan, std_text, status, seq, text):
    """하드 에러 note 와 표준 글·CLR 세부 판정을 함께 만든다."""
    code = f"0x{status:08x}"
    note = f"NtRaiseHardError {code} seq {seq} → 끝 ({exit_text(scan)}){text_piece(text)}"
    return standard_text_rule(scan, std_text, status, seq, note) or clr_hard(scan, status, seq) or ("hard_error", code, note, seq)


def rule_exit_late_hard(scan, std_text=""):
    """규칙 6a″ — 루트 · 종료값 0 아님 · 끝 시작 뒤 (없으면 끝 시작 앞, 거리 안 봄) 마지막 오류 꼴 하드 에러."""
    # p03 521fbefb2477 seq 935031 → 935058 → 936156 · 027bf17a7ad0 seq 57736 → 57763 → 57766 [추측] 도구 규칙 — D362 q3 (종료 0 은 done)
    hard = scan.late_hard or scan.exit_hard
    if scan.child or hard is None or not exit_nonzero(scan):
        return None
    status, seq, _, text = hard
    return hard_exit_result(scan, std_text, status, seq, text)


def exit_candidates(scan):
    """규칙 6b 후보 — 창 안 잘못 든 돌아온 맨 위 부름 (6c 꼴·오류 글 도우미는 안 쌓임) · 실패값 또는 나쁜 종료."""
    bad = bad_exit(scan)
    return [call for call in scan.returned
            if not (short_name(call.fn) in RAX_ZERO_SUCCESS and parse_hex(call.rax) == 0)
            if scan.distance(call.mark) <= EXIT_CHAIN_CALLS and (bad or fail_rax(call.fn, call.rax))]


def sspi_wall(scan):
    """연결 답은 있지만 꾸러미 호출 답은 없는지 본다."""
    # [정적] run167 3 절 수 0 고정 · 3-a 진짜 lsass 꾸러미 ≥ 1
    return scan.sspi_connect is not None and scan.sspi_call is None


def secpkg_piece(scan):
    """첫 꾸러미 오류의 API 이름과 줄을 설명에 붙인다."""
    if scan.secpkg_error is None:
        return ""
    name, seq = scan.secpkg_error
    return f" · {clean_text(name)} 0x80090305 seq {seq}"


def send_fail_result(scan, fail, gap=None):
    """send 실패 근거와 끝까지의 거리를 같은 종료 결과로 묶는다."""
    end = "끝" if gap is None else f"{gap} 줄 뒤 끝"
    if fail[6] == "offline":
        note = (f"{short_name(fail[2])} seq {fail[0]} rax 0 seq {fail[1]}"
                f" ← 망 없음 {fail[8]} seq {fail[3]} → {end} ({exit_text(scan)}) [추측]")
        return "syscall_fail", (clean_token(fail[7]), "winhttp_send_false", "http_send_offline"), note, fail[3]
    if fail[6] == "sspi":
        note = (f"{short_name(fail[2])} seq {fail[0]} rax 0 seq {fail[1]} (×{fail[4]})"
                f" ← 팀원 lsasspirpc 프로시저 0 답 seq {fail[3]} (꾸러미 0 — run167)"
                f"{secpkg_piece(scan)} → {end} ({exit_text(scan)}) [추측]")
        return "syscall_fail", ("NtAlpcSendWaitReceivePort", "winhttp_send_false", "secpkg_not_found"), note, fail[3]
    if fail[6] == "epmapper":
        note = (f"{clean_text(fail[2])} seq {fail[0]} rax 0 seq {fail[1]} ← 팀원 NtAlpcConnectPort "
                f"\\RPC Control\\epmapper 실패 seq {fail[3]}"
                f" (×{fail[4]} — RPC 서버 없음, S1) → {end} ({exit_text(scan)}) [추측]")
        return "syscall_fail", ("NtAlpcConnectPort", "winhttp_send_false"), note, fail[3]
    note = (f'{clean_text(fail[2])} seq {fail[0]} rax 0 seq {fail[1]} ← 팀원 ept_map "등록 없음" '
            f'seq {fail[3]} (×{fail[4]}) → {end} ({exit_text(scan)}) [추측]')
    return "syscall_fail", ("NtAlpcSendWaitReceivePort", "winhttp_send_false"), note, fail[3]


def rule_exit_runas(scan):
    """루트 runas 가 실패하고 곧 끝나면 부름 안의 원인을 고른다."""
    # 05 366 ⑧ · r18 30c8e1a601a7 seq 54482 → 62445 → 63311 → 63505
    # · 15e8c703e4f1 seq 588 → 985 → 4687 → 4808 [추측] 도구 규칙
    # 05 374 ⑩ · r19 b3a62167e174 seq 2103 → 10159 → 10254 → 10440 [추측] 도구 규칙 — 실패는 돌아올 때 가름
    runas = scan.runas_return
    if scan.child or runas is None or not runas[6]:
        return None
    call, ret, value, fn, fault, error, _, reply = runas
    gap = scan.process_exit[1] - ret
    if not 0 < gap <= RUNAS_END_LINES:
        return None
    head = f"{short_name(fn)} runas seq {call}"
    shown = f"{value:#x}" if value else "0"    # Ex 0 은 옛 note 그대로
    tail = f"rax {shown} seq {ret} → {gap} 줄 뒤 끝 ({exit_text(scan)}) [추측]"
    if fault is not None:
        seq, tid, status = fault
        cause, name = "syscall_fail", "NtAlpcSendWaitReceivePort"
        note = f"{head} → ept_map fault rpc_status {status} seq {seq} (스레드 {clean_text(tid)}) → {tail}"
    elif error is not None:
        seq, name, reason, cause, obj = error
        note = f"{head} → 안 {ERROR_WORDS[cause]} {clean_text(name)} ({clean_text(reason or '-')}) seq {seq} → {tail}"
    elif reply is not None:
        # 05 385 ⑥ · r20 24ebacb015c1 seq 48757 → 56894 → 58078 → 58295 · 작은 물음 A [추측] 도구 규칙
        seq, tid = reply
        cause, name = "syscall_fail", "NtAlpcSendWaitReceivePort"
        note = f"{head} → ept_map 답 seq {seq} (스레드 {clean_text(tid)} — 등록 없음인지는 로그에 없음) → {tail}"
    else:
        return None
    return cause, (clean_token(name), "runas_fail"), note, seq


def rule_exit_dump_missing(scan):
    """루트 CreateProcess 가 덤프에 있는 exe 를 없다 듣고 0 을 돌려준 뒤 곧 끝나면 그 줄을 원인으로 고른다."""
    # 05 374 ⑫ · r19 7b9778ed8559 seq 639 → 640 → 642 → 648 [추측] 도구 규칙
    found = scan.create_missing
    if scan.child or found is None:
        return None
    call, ret, fn, text, seq, name, status, raw = found
    gap = scan.process_exit[1] - ret
    if not 0 < gap <= CREATE_MISSING_END_LINES:
        return None
    child = "\\".join(text.split("\\")[-2:]) if text else ""
    tail = "\\".join(raw.split("\\")[-2:])
    piece = f' "{clean_text(child)}"' if child else ""
    note = (f"{short_name(fn)}{piece} seq {call} ← 팀원 {clean_text(name)} {clean_text(tail)} {clean_text(status)}"
            f" seq {seq} (덤프엔 있음) → rax 0 seq {ret} → {gap} 줄 뒤 끝 ({exit_text(scan)}) [추측]")
    return "syscall_fail", (clean_token(name), "dump_missing"), note, seq


def rule_exit_disk_full(scan):
    """가상 파일 디스크 가득 직후 루트의 실패 종료를 고른다."""
    # 05 394 ① · r21 1d3193d3f480 seq 149036 [추측] 도구 규칙
    if scan.child or scan.vfs_full is None or not exit_nonzero(scan) or scan.vfs_full[0] >= scan.end_start:
        return None
    seq, name = scan.vfs_full
    gap = scan.end_start - seq
    if gap > VFS_FULL_END_LINES:
        return None
    note = (f"팀원 {clean_text(name)} 0x{DISK_FULL:08x} (가상 파일 한도 — D187) seq {seq}"
            f" → {gap} 줄 뒤 끝 ({exit_text(scan)}) [추측]")
    return "syscall_fail", (clean_token(name), "vfs_disk_full"), note, seq


def rule_exit_default(scan):
    """규칙 6b — rax = 종료 status 인 것 먼저, 없으면 가장 늦게 돌아온 것 (216 ⑥)."""
    calls = exit_candidates(scan)
    if not calls:
        return None
    status = parse_hex(scan.process_exit[0])
    same = [call for call in calls if status and parse_hex(call.rax) is not None
            and parse_hex(call.rax) & 0xFFFFFFFF == status]     # r01 a958083fd498 seq 435 ~ 446
    call = max(same or calls, key=lambda item: item.ret)
    fail = scan.send_fail
    if fail and fail[6] == "sspi" and short_name(call.fn) == SEND_REQUEST_CALL and parse_hex(call.rax) == 0:
        fail = (call.start, call.ret, call.fn) + fail[3:]
    if fail and fail[0] == call.start:
        return send_fail_result(scan, fail)
    seq, name, reason, cause, obj = call.errors[-1]
    note = (f"{clean_text(call.fn)} 안 {ERROR_WORDS[cause]} {clean_text(name)} ({clean_text(reason or '-')}) "
            f"seq {seq} → rax {clean_text(call.rax or '?')} → 끝 ({exit_text(scan)})")
    if scan.load_fail is not None:          # r01 8724f2b346f9 seq 520 · 822 ~ 835
        note += f" · 앞서 LoadLibrary 실패 {clean_text(scan.load_fail.dll)} seq {scan.load_fail.start}"
    return cause, clean_token(name), note + name_piece(obj), seq   # r220_rv1 2547138e7138 seq 299 obj_name


def rule_exit_box_zero(scan):
    """규칙 6b″ (320 ⑧) — 마지막 MessageBox* 가 0 을 돌려준 뒤 곧 끝 (그 안 잘못이 있으면 6b 가 먼저)."""
    box = scan.box_zero
    if box is None or scan.distance(box[3]) > EXIT_CHAIN_CALLS:
        return None
    note = f"{clean_text(box[2])} seq {box[0]} rax 0 seq {box[1]} → 끝 ({exit_text(scan)}) [추측]"
    return "syscall_default", "message_box_zero", note, box[0]


def rule_exit_outside(scan):
    """규칙 6b′ — 부름 밖 잘못 중 가장 늦은 것이 거리 ≤ 1 이고 그 스레드에 뒤 핸들 0 실패가 있으면 그것 (계획 Q01 :86)."""
    # chained = 뒤 핸들 0 실패가 온 것만 (note_handle_zero). 스레드끼리 섞일 수 있어 seq 로 (16 개)
    if not scan.chained:
        return None
    # 거리 = counted − mark 이고 counted 는 줄 차례로만 늘어 seq 가장 큰 잘못의 거리가 가장 작음
    # → 예전 내림 차례 고리의 첫 맞음과 같음 (계획 Q03 3 ④)
    error = max(scan.chained, key=lambda item: item.seq)
    # r01 3fd1b43c2c06 seq 3563 ~ 3665 · 842cd640dae0 seq 4264 ~ 4349
    zero = scan.handle_zero[error.tid]  # 그 스레드 마지막 핸들 0 실패 (note)
    if scan.distance(error.mark) > EXIT_CHAIN_CALLS:
        return None
    note = (f"부름 밖 {ERROR_WORDS[error.cause]} {clean_text(error.name)} ({clean_text(error.reason or '-')}) "
            f"seq {error.seq} → 핸들 0 {clean_text(zero[1])} 0x{HANDLE_ZERO_STATUS:08x} seq {zero[0]} "
            f"→ 끝 ({exit_text(scan)})")
    return error.cause, clean_token(error.name), note + name_piece(error.obj), error.seq


def rule_exit_dll(scan):
    """규칙 6c — 끝 시작 전 마지막 LoadLibrary 실패 (거리 상관없음, D77 ①)."""
    call = scan.load_fail
    if call is None:
        return None                         # r01 0087f228aca9 seq 205 ~ 237 · 6004 ~ 6008
    note = f"{clean_text(call.fn)} seq {call.start} rax 0 ({clean_text(call.dll)} 올렸다 내림) → 끝 ({exit_text(scan)})"
    return "dll_init_failed", clean_token(call.dll), note, call.start


def exit_nonzero(scan):
    """W04 — 종료값 아래 32 비트가 0 아닌지 (못 읽으면 참)."""
    # r07 1045f5137b6f seq 4513 · 01d56e9f4bfc seq 352 (종료 0 제외)
    code = parse_hex(scan.process_exit[0])
    return code is None or code & 0xFFFFFFFF != 0


def rule_exit_image(scan):
    """W04 ① — 우리 몸 SEC_IMAGE 실패 뒤 0 아닌 종료."""
    # r07 1045f5137b6f seq 3704 ~ 4513 · 325f14d807ec seq 3620 ~ 3881
    if scan.image_fail is None or not exit_nonzero(scan):
        return None
    seq, filename = scan.image_fail
    note = f"우리 몸 NtCreateSection (SEC_IMAGE) 0x{HANDLE_ZERO_STATUS:08x} seq {seq}"
    if filename is not None:
        note += f" · 파일 {filename}"
    return "syscall_fail", "NtCreateSection", f"{note} → 끝 ({exit_text(scan)})", seq


def rule_exit_mount(scan):
    """W04 ② — 끝 앞 MountPointManager 기본 대답 뒤 0 아닌 종료."""
    # r07 571488e25392 seq 1865 ~ 2019 · 21e21eeb6df3 seq 610 ~ 666
    error = scan.done_error()
    if error is None or not exit_nonzero(scan):
        return None
    seq, name, reason, cause, obj = error
    if cause != "syscall_default" or (obj or "").casefold() != MOUNT_POINT_MANAGER:
        return None
    note = (f"끝 앞 {ERROR_WORDS[cause]} {clean_text(name)} ({clean_text(reason or '-')}) seq {seq} "
            f"→ 끝 ({exit_text(scan)})" + name_piece(obj))
    return "syscall_default", (clean_token(name), "mount_point_manager"), note, seq


def rule_exit_status(scan):
    """W04 ③·X04b — 힙 깨짐·CLR·PowerShell 시작 실패 종료값 · CLR FailFast (320 ④)."""
    # r07 348ca98abc14 seq 618 ~ 619 · r06 1045f5137b6f seq 655
    code = parse_hex(scan.process_exit[0])
    hard = scan.hard_error
    if (code is not None and code & 0xFFFFFFFF == CLR_FAILFAST_EXIT and hard and hard[0] is not None
            and hard[0] & 0xFFFFFFFF == CLR_FAILFAST_HARD):
        note = f"CLR FailFast — NtRaiseHardError 0x{CLR_FAILFAST_HARD:08x} seq {hard[1]} → 끝 ({exit_text(scan)}) [추측]"
        return "fail_exit", clean_token(scan.process_exit[0]), note, hard[1]
    if code is None or code & 0xFFFFFFFF not in GRADE_FAULT_EXITS:
        return None
    note = f"실패 꼴 종료값 (D113 — 힙 깨짐 · CLR) → 끝 ({exit_text(scan)})"
    # r09 0e9b7cf7b38e seq 16041 ~ 16042 — PowerShell 시작 실패 [추측]
    if code & 0xFFFFFFFF == 0xFFFF0000:
        note = f"실패 꼴 종료값 (PowerShell 시작 실패 0xFFFF0000 [추측]) → 끝 ({exit_text(scan)})"
    return "fail_exit", clean_token(scan.process_exit[0]), note, scan.process_exit[1]


def is_avx256(insn_bytes):
    """VEX L=1·맵 0F·vvvv 미사용에 맞는 바이트 글인지 확인한다."""
    # QA r09 289_round09.md 고칠 거리 (도구) ③ — 도구 규칙 [추측]
    if not isinstance(insn_bytes, str):
        return False
    try:
        data = bytes.fromhex(insn_bytes)
    except ValueError:
        return False
    if len(data) >= 3 and data[0] == 0xC5:
        return data[1] & 0x7C == 0x7C
    if len(data) >= 3 and data[0] == 0xC4:
        return data[1] & 0x1F == 1 and data[2] & 0x7C == 0x7C
    return False


def null_read_piece(scan, event):
    """널 주소 읽기 직전 API 실패와 그 앞 원인을 조각·설명으로 잇는다."""
    returned = event.get("top_return")
    if event["reason"] != "UC_ERR_READ_UNMAPPED" or event.get("addr") != 0 or returned is None:
        return None
    _, ret, fn, rax, default = returned
    name = short_name(fn)
    if rax != 0:
        return None
    # MS Learn HttpSendRequestA Return value: 실패 FALSE.
    # r16 05dadebaac31 seq 6325 · 6555 · 6560 → 6561 · 05 343 ⑫ · QA ③ [추측] 도구 규칙
    if (name in SEND_OFFLINE_CALLS
            and scan.connect_ex_seq is not None and scan.connect_ex_seq < ret):
        return "http_send_offline", (f" · {name} rax 0 seq {ret} · 앞 ConnectEx 0xc000023c "
                                     f"seq {scan.connect_ex_seq} → 널 주소 읽기 [추측]")
    # MS Learn SystemParametersInfoW Return value: 실패 0.
    # r16 d274af0fcf51 seq 21387 → 21390 · 324 ⑥ [추측] 도구 규칙
    if name in ("SystemParametersInfoA", "SystemParametersInfoW") and default is not None:
        return "NtUserSystemParametersInfo", (f" · {name} rax 0 seq {ret} "
                                             f"(안 기본 대답 seq {default}) → 널 주소 읽기 [추측]")
    return None


def send_exc_piece(scan, send, gap):
    """send 실패 뒤 나눗셈 예외의 실마리를 표시한다."""
    if send[6] == "offline":
        extra = (f" · {short_name(send[2])} rax 0 seq {send[1]} ← 망 없음 {send[8]} seq {send[3]}"
                 f" → {gap} 줄 뒤 #DE [추측]")
        return ("winhttp_send_false", "http_send_offline"), extra
    source = "epmapper 실패" if send[6] == "epmapper" else 'ept_map "등록 없음"'
    source = "lsasspirpc 프로시저 0 답" if send[6] == "sspi" else source
    secpkg = secpkg_piece(scan) if send[6] == "sspi" else ""
    extra = (f" · {short_name(send[2])} rax 0 seq {send[1]} ← {source} seq {send[3]} ×{send[4]}"
             f"{secpkg} → {gap} 줄 뒤 #DE [추측]")
    pieces = ("winhttp_send_false", "secpkg_not_found") if send[6] == "sspi" else ("winhttp_send_false",)
    return pieces, extra


def exc_text_piece(scan, event, piece):
    """예외에 붙여 둔 같은 스레드 기록으로만 경로 핸들·send 실패를 잇는다."""
    mountdev, send = event.get("mountdev"), event.get("send_fail")
    found = map_at(scan.maps, event["rip"])
    if (event["reason"] == "UC_ERR_READ_UNMAPPED" and mountdev and found
            and found[0].casefold() == "ntdll.dll"
            and RTL_COPY_MEMORY[0] <= event["rip"] - found[1] < RTL_COPY_MEMORY[1]):
        name = scan.file_names.get(mountdev[2])
        extra = f" · 0x4d0008 기본 대답 seq {mountdev[0]}"
        extra += f" · 핸들 {name}" if name is not None else ""
        return ("RtlCopyMemory", "mountdev_path_handle"), extra + " [추측]"
    if (piece is None and event["reason"] == "UC_ERR_EXCEPTION"
            and event.get("code") == INTEGER_DIVIDE_BY_ZERO and send
            and 0 < event["seq"] - send[1] <= SEND_FAULT_LINES):
        return send_exc_piece(scan, send, event["seq"] - send[1])
    # 참고: ../windows-pe-internals/ms/decomp/ntdll/_index.tsv RtlGetOwnerSecurityDescriptor 0xebec0
    sd = event.get("sd_query")
    if sd:
        extra = (f" · NtQuerySecurityObject 기본 대답 ({clean_text(sd[2] or '-')}) seq {sd[0]}"
                 " → 널 주소 읽기 [추측]")
        return ((piece,) if piece else ()) + ("sd_query_default",), extra
    return ((piece,) if piece else ()), ""


def fault_result(scan, event, note):
    """예외 원인·자리·발생 순서·단계를 하나의 결과로 묶는다."""
    # X04a — stop_piece 를 그대로 써 exe·이름 없는 메모리 조각을 제외함.
    reason = clean_token(event["reason"])
    piece = stop_piece(scan, event["rip"])
    if reason == "UC_ERR_INSN_INVALID" and is_avx256(event.get("insn_bytes")):
        piece = "avx256"
    # r16 251037ceebfb seq 956 · QA 342 ⑦ [추측] 도구 규칙 — Src/EventLog.cpp:272-273 vector,
    # Src/nt/UserRun.cpp:72 표 밖 번호 공사 중 (vector 는 stop 사전에만 있음).
    if reason == "UC_ERR_EXCEPTION" and event.get("vector") == 0x2D:
        piece = "vector_0x2d"
    inet = scan.inet_null
    if (piece is None and reason == "UC_ERR_READ_UNMAPPED" and event.get("addr") == 0
            and inet and inet[0] < event["seq"]):
        piece = "inet_open_null"
        note += f" · {short_name(inet[1])} rax 0 seq {inet[0]} → 널 주소 읽기 [추측]"
    null_piece = null_read_piece(scan, event) if piece is None else None
    if null_piece is not None:
        piece, extra = null_piece
        note += extra
    pieces, extra = exc_text_piece(scan, event, piece)
    note += extra
    detail = (reason,) + pieces if pieces else reason
    if (scan.hard_error is not None and scan.hard_error[0] is not None
            and scan.hard_error[1] > event["seq"]):
        note += f" · NtRaiseHardError 0x{scan.hard_error[0]:08x} seq {scan.hard_error[1]}"
    return "cpu_exception", detail, note, event["seq"], STAGES[event["stage"]]


def fault_end(scan, loop_only=False):
    """되풀이·CPU 멈춤 끝·종료값과 같은 예외를 차례로 고른다."""
    # [정적] run82 KiUserExceptionDispatcher +0x4e — 못 받으면 NtRaiseException(…, FALSE).
    # [정적] run81 규칙 7 · 8 — 둘째 기회면 ZwTerminateProcess(-1, 예외 코드).
    # 둘째 기회 UC_ERR_* (fastfail · 쌓기 실패) 도 종료값 규칙이 받음 · NtRaiseException 둘째 기회는 on_exception 에서 뺌 (M1) [추측] 도구 규칙.
    if scan.raise_defaults >= DEFAULT_LOOP_MIN and scan.raise_exception is not None:
        event = scan.raise_exception
        note = f"exception {event['reason']} seq {event['seq']} · NtRaiseException 기본 대답 되풀이 {scan.raise_defaults}"
        if scan.stop is not None:
            note += f" → 끝 (stop {scan.stop['reason']} seq {scan.stop['seq']})"
        elif scan.process_exit is not None:
            note += f" → 끝 ({exit_text(scan)})"
        return fault_result(scan, event, note)
    if loop_only or scan.process_exit is None:
        return None
    if scan.stop is not None and scan.stop["reason"] in CPU_FAULTS:
        event = scan.stop
        note = f"stop {event['reason']} seq {event['seq']} rip {module_at(scan.maps, event['rip'])} → {exit_text(scan)}"
        return fault_result(scan, event, note)
    status = parse_hex(scan.process_exit[0])
    # [추측] 종료값 = 예외 코드면 안 받힘 — 받힌 뒤 같은 코드로 스스로 끝내는 꼴은 못 가름.
    if status is not None:
        for event in reversed(scan.exceptions):
            if status & 0xFFFFFFFF == event["code"]:
                note = f"exception {event['reason']} seq {event['seq']} → {exit_text(scan)}"
                return fault_result(scan, event, note)
    return None


def rule_exit_message_box(scan):
    """루트 예외 뒤 가까운 메시지 창을 처리기 끝으로 분류한다."""
    # r10 0769bc260670 seq 1553 → 1565 → 1566 → 1567 → 2099 · 2100 (05 정정 4) [추측] 도구 규칙
    if scan.child or scan.message_box is None:
        return None
    event, seq, fn = scan.message_box
    note = (f"exception {event['reason']} 0x{event['code']:08x} seq {event['seq']} → {clean_text(fn)} seq {seq}"
            f" → 끝 ({exit_text(scan)}) [추측]")
    return "cpu_exception", (clean_token(event["reason"]), "handled_exit"), note, event["seq"], STAGES[event["stage"]]


def rule_exit_late_import(scan):
    """루트 늦은 import 종료 앞에 못 찾은 DLL 이름을 붙인다."""
    # r10 22bcb0eb5a8c seq 2752 · 2756 ~ 2765 · 2768 · 2771 · 2784 · 2785 (05 정정 6) [추측] 도구 규칙
    code = parse_hex(scan.process_exit[0])
    if scan.child or code is None or code & 0xFFFFFFFF != LATE_IMPORT_EXIT or scan.dll_missing is None:
        return None
    seq, name, syscall, status = scan.dll_missing
    note = f"늦은 import — {name} 못 찾음 ({syscall} {status} seq {seq}) → 끝 ({exit_text(scan)}) [추측]"
    return "dll_not_found", clean_token(name), note, seq


def rule_exit_handled(scan):
    """루트 첫 기회 예외 뒤 실패 종료를 처리기 끝으로 분류한다."""
    # r10 04f8d7fc2b31 seq 22045 → 22977 · 22978 (QA ③) · 지킴 e3207cc6ae22 종료 0 [추측] 도구 규칙
    if scan.child or not scan.exceptions or not exit_nonzero(scan):
        return None
    event = scan.exceptions[0]
    note = (f"exception {event['reason']} 0x{event['code']:08x} seq {event['seq']} rip {module_at(scan.maps, event['rip'])}"
            f" → 처리기가 스스로 끝 ({exit_text(scan)}) [추측]")
    return "cpu_exception", (clean_token(event["reason"]), "handled_exit"), note, event["seq"], STAGES[event["stage"]]


def rule_exit_copy(scan, run=None):
    """루트 종료에서 실행 전체 (모든 pid) 의 확장 만들기 뒤 사본 없음 첫 근거를 고른다."""
    # r11 01d56e9f4bfc seq 2955 · 2959 · 2969 → 3181 → 3460 · 지킴 77193b76e714 (다시 안 씀) [추측] 도구 규칙
    # r11 9bf329ab9bea seq 2730 (자식 0x1018 만들기) → 3247 (루트 0x1004 다시 엶) — 실행 전체로 셈 (02 r304 멈춤 (가)) [추측] 도구 규칙
    if scan.child:
        return None
    fake = (run or scan).copy_fake
    if fake is None:
        return None
    # r11 1c3512436ae6 seq 11712 (루트 끝) → 15736 (자식 0x1018 만들기) → 15763
    # 루트 끝 뒤 사본은 근거 아님 (304 02 (나)) [추측] 도구 규칙
    if scan.process_exit is not None and fake[0] > scan.process_exit[1]:
        return None
    created, options, reopened, name, status, raw = fake
    note = (f"NtCreateFile 기본 대답 옵션 0x{options:08x} seq {created} → {name} {status} seq {reopened}"
            f" — CopyFile 가짜 성공 [추측] → 끝 ({exit_text(scan)}){name_piece(clean_text(raw))}")
    return "syscall_default", ("NtCreateFile", "copyfile_fake_success"), note, created


def rule_exit_window(scan):
    """루트 E_OUTOFMEMORY 종료 앞 창 만들기 기본 대답을 고른다."""
    # r12 31e28286a08f seq 907 → 3086 · 3087 · 반례 d7d34a398511 (창 만들기 0) [추측] 도구 규칙
    if scan.child or scan.window_fail is None:
        return None
    code = parse_hex(scan.process_exit[0])
    if code is None or code & 0xFFFFFFFF != WINDOW_FAIL_EXIT:
        return None
    note = (f"NtUserCreateWindowEx 기본 대답 seq {scan.window_fail} → 종료 0x8007000e"
            f" (E_OUTOFMEMORY — combase 창 만들기 실패 [정적] run131) → 끝 ({exit_text(scan)})")
    return "syscall_default", "NtUserCreateWindowEx", note, scan.window_fail


def rule_exit_shell_cut(scan, run=None):
    """⑨ — 기다림 기본 대답 직후 돌아온 띄우기 뒤 자식 만들기가 없으면 끊김이다."""
    # r16 0005921df448 seq 3335 → 3853 → 3855 (05 343 ⑨) [추측] 도구 규칙
    cut, created = scan.shell_cut, (run or scan).last_create_process
    if cut is None or (created is not None and created >= cut[1]):
        return None
    start, ret, wait, fn = cut
    note = (f"{clean_text(fn)} seq {start} 안 NtUserMsgWaitForMultipleObjectsEx 기본 대답 seq {wait}"
            f" → 돌아옴 seq {ret} · 뒤 자식 만들기 없음 → 끝 ({exit_text(scan)}) [추측]")
    return "syscall_default", ("NtUserMsgWaitForMultipleObjectsEx", "shell_execute_cut"), note, wait


def rule_exit_dialog_fail(scan):
    """⑭ — 마지막 대화 상자 반환이 -1 이면 창을 못 띄운 끝이다."""
    # r16 06f39b7745fc seq 1451 → 1454 · 015b699c3604 seq 3775 → 3778 (05 343 ⑭) [추측] 도구 규칙
    result = scan.dialog_return
    if result is None or result[2] not in (ALL_ONES, 0xFFFFFFFF):
        return None
    start, ret, _, fn = result
    note = (f"{clean_text(fn)} seq {start} rax -1 seq {ret} (대화 상자 못 띄움)"
            f" → 끝 ({exit_text(scan)}) [추측]")
    return "syscall_default", "dialog_box_fail", note, start


def rule_exit_dialog_item(scan):
    """컨트롤을 못 찾고 메시지 상자 뒤 가까이 실패로 끝난 루트를 가른다."""
    # 05 385 ④ · r20 001ed28bb197 seq 5556 → 5693 → 5699 → 5890 [추측] 도구 규칙
    zero, box = scan.dialog_item_zero, scan.box_return
    if scan.child or zero is None or box is None or not exit_nonzero(scan) or box[0] < zero[0]:
        return None
    gap = scan.end_start - box[1]
    if gap > DIALOG_ITEM_END_LINES:
        return None
    first, n = zero
    note = (f"GetDlgItem rax 0 ×{n} (첫 돌아옴 seq {first}) → {clean_text(box[2])} seq {box[0]}"
            f" 돌아옴 seq {box[1]} → {gap} 줄 뒤 끝 ({exit_text(scan)}) [추측]")
    return "env_value", "dialog_item_missing", note, first


def rule_exit_window_text(scan):
    """창 글을 설정했지만 빈 글을 읽고 메시지 상자 뒤 실패한 끝을 고른다."""
    # 05 394 ③ · r21 001ed28bb197 seq 4282 → 7424 → 7569 [추측] 도구 규칙
    zero, box = scan.window_text_zero, scan.box_return
    if scan.child or zero is None or box is None or not exit_nonzero(scan) or box[0] < zero[0]:
        return None
    gap = scan.end_start - box[1]
    if gap > DIALOG_ITEM_END_LINES:
        return None
    first, set_fn, set_rax, n = scan.window_text_set
    zero_seq, zero_fn = zero
    note = (f"{clean_text(short_name(set_fn))} rax {clean_text(set_rax)} ×{n} (첫 돌아옴 seq {first})"
            f" → {clean_text(short_name(zero_fn))} rax 0 seq {zero_seq}"
            f" → {clean_text(short_name(box[2]))} seq {box[0]} 돌아옴 seq {box[1]}"
            f" → {gap} 줄 뒤 끝 ({exit_text(scan)}) [추측]")
    return "env_value", "window_text_lost", note, zero_seq


def rule_exit_message_quit(scan):
    """⑬ — 한두 번 메시지 읽기의 마지막 기본 대답이 0 으로 끝난 경우다."""
    # r16 11509896d431 seq 1950 → 1951 → 1952 (05 343 ⑬) [추측] 도구 규칙
    result = scan.get_message_return
    if result is None or scan.get_message_count > GET_MESSAGE_MAX or result[2] != 0 or result[4] is None:
        return None
    start, ret, _, fn, default = result
    note = (f"{clean_text(fn)} seq {start} → NtUserGetMessage 기본 대답 seq {default} → rax 0 seq {ret}"
            f" (부름 {scan.get_message_count} 번) → 끝 ({exit_text(scan)}) [추측]")
    return "syscall_default", "NtUserGetMessage", note, default


def decode_end_text(text):
    """EscapeDiagText 의 완전한 바이트 조각만 풀어 UTF-8 또는 cp949 로 읽는다."""
    # r16 25b58392dfc3 seq 1002 · 2191ea346f34 seq 3033 · QA 342 ⑤ [추측] 도구 규칙
    parts = re.split(r"(\\x[0-9a-fA-F]{2})", text)
    raw = b"".join(bytes((int(part[2:], 16),)) if re.fullmatch(r"\\x[0-9a-fA-F]{2}", part)
                   else part.encode("utf-8") for part in parts)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp949", errors="replace")


def end_text_result(scan, text, match, cause, detail):
    """맞은 자리 앞뒤 40 글자를 짧게 접고 첫 글 부름 seq 를 붙인다."""
    excerpt = " ".join(text[max(0, match.start() - 40):match.end() + 40].split())
    excerpt = clean_text(excerpt.replace('"', "'"), 120)
    note = f'글 "{excerpt}" → 끝 ({exit_text(scan)}) [추측]'
    seq = scan.text_call[1] if scan.text_call is not None else scan.process_exit[1]
    return cause, detail, note, seq


def rule_exit_apphost(scan, std_text, host_big):
    """루트 apphost 의 끝 글과 큰 호스트 파일 진단을 묶는다."""
    # r16 01e4ff14c8bd seq 838 → 1206 · 01638eac0098 seq 710 · QA 342 ① [추측] 도구 규칙
    if not std_text or not exit_nonzero(scan):
        return None
    text = decode_end_text(std_text)
    if APPHOST_PATH_TEXT in text and host_big and host_big[0].startswith("/sample/") and scan.full_attributes_missing is not None:
        seq = scan.full_attributes_missing
        note = (f"NtQueryFullAttributesFile 0xc0000034 seq {seq} ← 진단 too_large "
                f"size={host_big[1]} limit={host_big[2]} → 글 \"{APPHOST_PATH_SHOW}\" "
                f"→ 끝 ({exit_text(scan)}) [추측]")
        return "syscall_fail", ("NtQueryFullAttributesFile", "host_file_too_large"), note, seq
    if CORELIB_TEXT in text and scan.file_section_default is not None:
        seq = scan.file_section_default
        note = (f'NtCreateSection 파일 섹션 기본 대답 {FILE_SECTION_REASON} seq {seq}'
                f' → 글 "{CORELIB_TEXT}" → 끝 ({exit_text(scan)}) [추측]')
        return "syscall_default", ("NtCreateSection", FILE_SECTION_REASON), note, seq
    # QA r18 ⑥ · r18 f2d2faad3200 seq 160064 → 169021 · diag 525 · 536 [추측] 도구 규칙
    if CORELIB_TEXT in text and scan.placeholder_fail is not None:
        seq, kind = scan.placeholder_fail
        note = (f"NtAllocateVirtualMemoryEx 0x{kind:x} (자리표시 예약) 팀원 0x{INVALID_PARAMETER:08x} seq {seq}"
                f' → 글 "{CORELIB_TEXT}" → 끝 ({exit_text(scan)}) [추측]')
        return "syscall_fail", ("NtAllocateVirtualMemoryEx", "placeholder_reserve"), note, seq
    match = re.search(r"The application to execute does not exist|not bound to a managed DLL", text)
    if match:
        return end_text_result(scan, text, match, "dll_not_found", "apphost_app_missing")
    if "You must install" in text and ".NET" in text:
        return end_text_result(scan, text, re.search(r"You must install", text), "dll_not_found", "dotnet_runtime_missing")
    return None


def rule_exit_end_text(scan, std_text):
    """앞선 원인이 없는 끝을 종료 0 도 보는 표와 실패 종료 표로 가른다 (388b)."""
    # r16 224306c3bafc seq 1407 · r15 97786c4b5bb7 seq 1833 · QA 342 ⑤·⑥ [추측] 도구 규칙
    if not std_text:
        return None
    text = decode_end_text(std_text)
    rules = END_TEXT_ANY_EXIT_RULES + (END_TEXT_RULES if exit_nonzero(scan) else ())
    for pattern, cause, detail in rules:
        match = re.search(pattern, text)
        if match:
            return end_text_result(scan, text, match, cause, detail)
    return None


def rule_exit_debug_overlap(scan):
    """루트 끝 가까이 디버그 출력 칸이 겹친 기본 대답을 후보로 삼는다."""
    overlap = scan.debug_overlap
    if scan.child or overlap is None or scan.process_exit[1] - overlap[0] > DEBUG_OVERLAP_LINES:
        return None
    seq, name, info = overlap
    note = f"{name} 클래스 0x{info:x} 출력 · 길이 칸 겹침 기본 대답 overlapping_outputs seq {seq}"
    if scan.hard_error is not None:
        first, hard_seq, _, text = scan.hard_error
        if hard_seq > seq and first is not None:
            note += f" → NtRaiseHardError 0x{first & 0xFFFFFFFF:08x} seq {hard_seq}{text_piece(text)}"
    note += f" → 끝 ({exit_text(scan)}) [추측]"
    return "syscall_default", (name, "debug_object_overlap"), note, seq


def rule_exit_pe32_child(scan):
    """루트 끝 가까이 팀원이 자식 이미지 형식을 거절했는지 본다."""
    if scan.child or not scan.pe32_child_count:
        return None
    seq, text = scan.pe32_child
    distance = scan.process_exit[1] - seq
    if distance > PE32_CHILD_LINES:
        return None
    note = f"NtCreateUserProcess 팀원 0xc000007b ×{scan.pe32_child_count} 마지막 seq {seq}"
    if text:
        note += f" · 자식 {clean_text(text)}"
    note += f" → {distance} 줄 뒤 끝 ({exit_text(scan)}) — x86 자식 [추측]"
    return "syscall_fail", ("NtCreateUserProcess", "pe32_child_rejected"), note, seq


def rule_exit_send_false(scan):
    """루트 send 실패 뒤 가까운 끝을 실패 근거와 잇는다."""
    # QA r18 ⑤ · r18 8ea41018e473 seq 1956 → 2198 → 2258 [추측] 도구 규칙
    fail = scan.send_fail
    # 망 없는 PC 에서 send 실패 뒤 스스로 끝 = 진짜도 같음 · QA done 29 그대로.
    if scan.child or fail is None or fail[6] == "offline":
        return None
    gap = scan.process_exit[1] - fail[1]
    return send_fail_result(scan, fail, gap) if 0 < gap <= SEND_END_LINES else None


def rule_exit_std_zero(scan):
    """루트 실패 종료 전 표준 핸들 0 쓰기를 고른다."""
    # QA 398 ① · r22 009b2025c432 seq 986 · 987 → 1393 [추측] 도구 규칙
    if scan.child or scan.std_zero_write is None or not exit_nonzero(scan):
        return None
    first, count = scan.std_zero_write
    note = (f"NtWriteFile 핸들 0 → 0x{HANDLE_ZERO_STATUS:08x} ×{count} 첫 seq {first}"
            f" → 끝 ({exit_text(scan)}) — 표준 핸들 0 [추측]")
    return "syscall_fail", ("NtWriteFile", "std_handle_zero"), note, first


def rule_exit(scan, std_text="", run=None, *, host_big=None):
    """예외 끝 → ④ → WoW64 (388b) · 6a′ (①②) → apphost ① → ⑧ runas (369e) → ⑫ 덤프 누락 자식 (375c)
    → ① 가상 파일 디스크 가득 (396a) → 6b → 6b″ MessageBox 0 → 6b′ → 6c → W04 ①·②·③ → ⑥ → ③ → R2 CopyFile → 창 만들기 E_OUTOFMEMORY
    → ⑨ → ⑭ → ④′ 대화상자 컨트롤 → ③′ 창 글 잃음 (396a) → ⑬ → 끝 글 ⑤·⑥ (종료 0 표 포함, 388b)
    → ② 디버그 겹침 (NtQueryObject 포함, 388b) → ③ x86 자식 → ⑤ send FALSE (369d · 망 없음은 거름 396a)
    → 표준 핸들 0 쓰기 (403b) → 6a″ 늦은 하드 에러 (467b) → 6 (process_exit 있음).
    """
    found = fault_end(scan)
    if found is not None:
        return found
    for rule in (rule_exit_message_box, lambda scan: rule_exit_hard(scan, std_text),
                 lambda scan: rule_exit_apphost(scan, std_text, host_big), rule_exit_runas, rule_exit_dump_missing,
                 rule_exit_disk_full,
                 rule_exit_default, rule_exit_box_zero,
                 rule_exit_outside, rule_exit_dll, rule_exit_image, rule_exit_mount, rule_exit_status,
                 rule_exit_late_import, rule_exit_handled, lambda scan: rule_exit_copy(scan, run), rule_exit_window,
                 lambda scan: rule_exit_shell_cut(scan, run), rule_exit_dialog_fail,
                 rule_exit_dialog_item, rule_exit_window_text, rule_exit_message_quit,
                 lambda scan: rule_exit_end_text(scan, std_text), rule_exit_debug_overlap, rule_exit_pe32_child,
                 rule_exit_send_false, rule_exit_std_zero, lambda scan: rule_exit_late_hard(scan, std_text)):
        found = rule(scan)
        if found is not None:
            return found
    return "done", None, done_note(scan), scan.process_exit[1]


def owner_rules(ctx, run, root_exit=False):
    """W02 — 한도는 실행 전체, stop·실패는 끝 주인, 루트일 때만 정상 끝 규칙."""
    scan, row = ctx["scan"], ctx["row"]
    found = rule_limits(dict(ctx, scan=run))
    if found is not None:
        fault = fault_end(scan) if root_exit and scan.process_exit is not None else None
        if fault is not None:
            return fault
        return found + (run.last_seq,)
    found = rule_stop(ctx)
    if found is not None:
        return found if len(found) == 5 else found + (scan.stop["seq"],)
    if root_exit and row["exit_code"] == 0 and scan.process_exit is not None:
        return rule_exit(scan, ctx["diag"]["std_text"], ctx.get("run"), host_big=ctx["diag"].get("host_big"))
    if row["exit_code"] != 0 and scan.hard_error is not None:
        return rule_hard_error(scan) + (scan.hard_error[1],)
    found = rule_engine(ctx) if row["exit_code"] != 0 else None
    if found is not None:
        return found + (run.last_seq,)
    end = run.run_end_exit if run.run_end_exit is not None else "-"
    return ("unknown", None, f"run_end exit {end}, stop·process_exit·하드 에러 없음 — stderr: "
            f"{first_line(ctx['stderr'])}", run.last_seq)


def child_cpu_exit(scans):
    """루트 오류 종료값과 같은 값으로 끝난 자식 CPU 예외를 찾는다."""
    # 05 385 ⑦a · r20 124851e0082f seq 194512 → 194659 → 200027 [추측] 도구 규칙
    status = parse_hex(scans.root.process_exit[0])
    if status is None or (status & 0xFFFFFFFF) >> 28 != 0xC:
        return None
    for pid, child in scans.children.items():
        ended = parse_hex(child.process_exit[0]) if child.process_exit else None
        if ended is None or ended & 0xFFFFFFFF != status & 0xFFFFFFFF:
            continue
        found = fault_end(child)
        if found is not None and found[0] == "cpu_exception":
            note = f"{exit_text(scans.root)} = 자식 0x{pid:x} 종료값 ← {found[2]} [추측]"
            return "fail_exit", (clean_token(scans.root.process_exit[0]), "child_cpu_exception"), note, found[3]
    return None


def child_window(scans):
    """루트 창 찾기 기본 대답보다 먼저 창을 만들고 끝나지 않은 자식을 찾는다."""
    # 05 385 ⑤ · r20 b87a3e0f5fa8 seq 20187 → 20444 [추측] 도구 규칙
    default = scans.root.find_window_default
    if default is None:
        return None
    made = min(((child.window_made, pid) for pid, child in scans.children.items()
                if child.process_exit is None and child.window_made is not None and child.window_made < default),
               default=None)
    return (default,) + made if made is not None else None


def child_elevation(scans):
    """실패 종료한 자식 승격 부름 안 연결 실패를 찾는다."""
    # 05 394 ② · r21 0005921df448 seq 21289 → 22411 → 22465 [추측] 도구 규칙
    for pid, child in sorted(scans.children.items()):
        fail = child.elevation_fail
        if child.process_exit is None or not exit_nonzero(child) or fail is None or fail[4] is None:
            continue
        call, ret, fn, rax, (seq, name, obj, status) = fail
        port = obj.rsplit("\\", 1)[-1] if obj else "-"
        note = (f"자식 0x{pid:x} {clean_text(short_name(fn))} seq {call} rax {clean_text(rax)} seq {ret}"
                f" ← {clean_text(name)} {clean_text(port)} {clean_text(status)} seq {seq}"
                f" → 종료 {clean_text(child.process_exit[0])} seq {child.process_exit[1]}"
                f" · 루트 종료 {clean_text(scans.root.process_exit[0])} seq {scans.root.process_exit[1]} [추측]")
        return "syscall_fail", (clean_token(name), "child_elevation_fail"), note, seq
    return None


def child_not_running(scans):
    """장부에만 있는 자식을 가까운 문맥 질문 실패 또는 STILL_ACTIVE 종료와 잇는다."""
    # QA 398 ③ · r22 70ed41327068 · 37df2119a4cd [추측] 도구 규칙
    kids = ";".join(f"0x{pid:x}" for pid in scans.made if pid not in scans.own)
    if not kids:
        return None
    root = scans.root
    if root.context_query is not None and root.context_query[1] == INVALID_PARAMETER:
        seq = root.context_query[0]
        gap = root.end_start - seq
        if gap <= CHILD_CONTEXT_LINES:
            note = (f"NtQueryInformationThread 0x1d → 0x{INVALID_PARAMETER:08x} seq {seq}"
                    f" · 안 돈 자식 {kids} → {gap} 줄 뒤 끝 ({exit_text(root)}) [추측]")
            return "syscall_fail", ("NtQueryInformationThread", "child_not_running"), note, seq
    status = parse_hex(root.process_exit[0])
    if status is not None and status & 0xFFFFFFFF == STATUS_PENDING:
        note = f"{exit_text(root)} = STILL_ACTIVE · 안 돈 자식 {kids} [추측]"
        return "fail_exit", (clean_token(root.process_exit[0]), "child_not_running"), note, root.process_exit[1]
    return None


def unrun_wait(scans, found):
    """루트의 모든 기다림이 장부 자식 프로세스 핸들일 때만 말을 덧붙인다."""
    # QA 398 ① · r22 4cf1a43a0610 seq 5196 → 5254 [추측] 도구 규칙
    if found[:2] != ("deadlock", "NtWaitForSingleObject") or scans.root.stop is None:
        return found
    waiters = scans.root.stop["waiters"]
    if not waiters:
        return found
    pieces = []
    for waiter in waiters:
        if not isinstance(waiter, dict) or waiter.get("name") != "NtWaitForSingleObject":
            return found
        args = waiter.get("args")
        handle = parse_hex(args[0]) if isinstance(args, list) and args else None
        pid = scans.made_handles.get((scans.root_pid, handle))
        if pid is None or pid in scans.own:
            return found
        pieces.append(f" · 기다림 핸들 0x{handle:x} = 안 돈 자식 0x{pid:x}")
    return (found[0], (found[1], "child_not_running"), found[2] + "".join(pieces) + " [추측]") + tuple(found[3:])


def root_child_result(scans, found):
    """끝난 루트 결과에 자식 예외·승격 실패·안 돈 자식 (403b)·창 찾기 실패 근거를 더한다."""
    found = unrun_wait(scans, found)
    if scans.root.process_exit is None:
        return found
    if found[0] == "done":
        cpu = child_cpu_exit(scans)
        if cpu is not None:
            return cpu
        elevation = child_elevation(scans)
        if elevation is not None:
            return elevation
        unrun = child_not_running(scans)
        if unrun is not None:
            return unrun
    window = child_window(scans)
    if window is None:
        return found
    default, made, pid = window
    detail = ("NtUserFindWindowEx", "child_window_not_found")
    if found[0] == "done":
        note = (f"자식 0x{pid:x} 창 seq {made} (끝까지 안 끝남)"
                f" → 루트 NtUserFindWindowEx 기본 대답 seq {default} → 끝 ({exit_text(scans.root)}) [추측]")
        return "syscall_default", detail, note, default
    if found[:2] == ("syscall_default", "NtUserFindWindowEx"):
        note = found[2] + f" · 자식 0x{pid:x} 창 seq {made} (끝까지 안 끝남) [추측]"
        return ("syscall_default", detail, note) + found[3:]
    return found


def decide(ctx, scans):
    """W02 표 7~11 — 루트가 끝났으면 자식 기록으로 가름 (388b ⑤ ⑦a), 그 밖은 끝 주인 규칙."""
    root, owner = scans.root, scans.owner()
    if owner is not root and root.process_exit is not None:
        # meta exit_code 는 자식 실패일 수 있음
        found = rule_exit(root, ctx["diag"]["std_text"], scans.run, host_big=ctx["diag"].get("host_big"))
        return root_child_result(scans, found)
    found = owner_rules(dict(ctx, scan=owner, run=scans.run), scans.run, root_exit=owner is root)
    if owner is not root:
        cause, detail, note, seq = found[:4]
        note = f"자식 0x{scans.owner_pid():x} ({owner.exe_name or '?'}) · {note}"
        return (cause, detail, note, seq) + found[4:]
    return root_child_result(scans, found)


def child_results(scans, ctx):
    """W02 표 12·17 — 자기 줄이 있고 끝난 자식의 done 아닌 판정을 끝 차례로 모은다."""
    results = []
    for pid, child in scans.children.items():
        if pid not in scans.own:
            continue
        if child.process_exit is not None:
            found, order = rule_exit(child), child.process_exit[1]
        elif child is scans.owner():
            found = owner_rules(dict(ctx, scan=child), scans.run)
            order = scans.run.last_seq
        else:
            continue
        cause, detail, note, seq = found[:4]
        if cause != "done":
            pieces = detail if isinstance(detail, tuple) else ((detail,) if detail else ())
            stage = found[4] if len(found) == 5 else STAGES[child.stage]
            candidate = ARROW.join((stage, cause) + pieces)
            results.append((order, pid, candidate, note, seq, child.exe_name))
    return sorted(results, key=lambda item: (item[0] is None, item[0], item[1]))


def fill_children(row, scans, ctx):
    """W02 표 14~19 — 만든 줄 수·자기 줄·종료를 세고 첫 done 아닌 자식만 쓴다."""
    row.update({"child_made": len(scans.made), "child_ran": sum(pid in scans.own for pid in scans.made),
                "child_exited": sum(pid in scans.children and scans.children[pid].process_exit is not None
                                    for pid in scans.made)})
    results = child_results(scans, ctx)
    if not results:
        return
    _, pid, candidate, note, seq, exe = results[0]
    text = f"0x{pid:x} ({exe or '?'}) seq {seq} — {note}"
    if len(results) > 1:
        text += f" · done 아닌 자식 더 {len(results) - 1}"
    row.update({"child_end": candidate, "child_note": clean_text(text, NOTE_LIMIT), "_child_seq": seq})


# ---------------------------------------------------------------- 샘플 하나

def empty_row(sha, set_name):
    """빈 한 줄 사전 (CSV 칸 전부 + 요약용 숨은 칸 `_defaults`·`_done_default`)."""
    row = {column: None for column in CSV_COLUMNS}
    row.update({"sha256": clean_token(sha), "set": clean_token(set_name), "_defaults": {}, "_done_default": None,
                "_child_seq": None})
    return row


def rerun(row, note):
    """rerun 줄 (단계·원인·세부 빈칸)."""
    row.update({"candidate": "rerun", "note": clean_text(note, NOTE_LIMIT)})
    return row


def final_stage(scan, stderr):
    """이벤트 단계와 표준 오류 단계 중 뒤의 것."""
    stage = scan.stage
    line = stderr_stage_line(stderr)
    if line is not None:
        stage = max(stage, STAGES.index(STAGE_LINES[line[0]]))
    return STAGES[stage]


def fill_counts(row, scan, diag):
    """셈 칸 — 깨진 줄·기본 대답 (D67)·알림 (D68 Q11)."""
    top = sorted(scan.default_names.items(), key=lambda item: (-item[1], item[0]))[:3]
    dlls = diag["dlls"]
    listed = ";".join(dlls[:DLL_LIST_MAX]) + (f";+{len(dlls) - DLL_LIST_MAX}" if len(dlls) > DLL_LIST_MAX else "")
    row.update({"bad_lines": scan.bad_lines, "default_lines": scan.default_lines,
                "default_top": ";".join(f"{name}×{n}" for name, n in top),
                "anon_calls": scan.anon_calls, "dll_modules": listed, "dll_inner": diag["dll_inner"],
                "_defaults": dict(scan.defaults)})


def set_candidate(row, stage, found, scan):
    """후보 글·단계·원인·세부·note·end_seq 를 채운다."""
    cause, detail, note, end_seq = found[:4]
    stage = found[4] if len(found) == 5 else stage
    if stage == "init" and cause != "done" and scan.retired and not scan.entry_seen:
        note += " · 은퇴 뒤 진입점 전"  # 은퇴 (phase LdrpInitializeProcess 0) 와 entry 사이 (계획 :104)
    if cause == "done":
        error = scan.done_error()           # summary ⑧ 숨은 칸 (계획 216 :114)
        row.update({"candidate": "done", "stage": stage, "cause": None, "detail": None,
                    "_done_default": (clean_token(error[1]), clean_token(reason_head(error[2])) if error[2] else "-")
                    if error is not None else None})
        kind, piece = done_kind(scan)       # 계획 237 나오는 곳 1·2 — 칸 + note 맨 앞
        row["done_kind"] = kind
        note = f"done 꼴 {kind} ({piece}) · {note}"
    else:
        pieces = detail if isinstance(detail, tuple) else ((detail,) if detail else ())
        row.update({"candidate": ARROW.join((stage, cause) + pieces), "stage": stage, "cause": cause,
                    "detail": ARROW.join(pieces) or None})  # 216 ② — 조각들을 ARROW 로
    row.update({"note": clean_text(note, NOTE_LIMIT), "end_seq": end_seq})


def log_bytes(sample_dir, name, meta):
    """원문 크기를 읽고 압축 파일만 있으면 meta의 원문 크기를 쓴다."""
    path = os.path.join(sample_dir, name)
    if os.path.lexists(path):
        return round_runner.box_file_size(path)
    if round_runner.box_file_size(path + ".zst") is not None and isinstance(meta, dict):
        return meta_int(meta.get("events_bytes" if name == "events.jsonl" else "diag_bytes"))
    return None


def classify_sample(sample_dir):
    """샘플 폴더 하나 → 한 줄 사전. 폴더를 읽기만 한다 (풀 안팎 같은 함수)."""
    sha, set_name = os.path.basename(sample_dir), os.path.basename(os.path.dirname(sample_dir))
    row = empty_row(sha, set_name)
    meta, why = load_meta(sample_dir, sha, set_name)
    row["events_bytes"] = log_bytes(sample_dir, "events.jsonl", meta)
    row["diag_bytes"] = log_bytes(sample_dir, "diag.log", meta)
    if meta is None:
        return rerun(row, why)
    row.update(meta_columns(meta))
    stderr = round_runner.read_box_text(os.path.join(sample_dir, "stderr.txt"), round_runner.STDERR_LIMIT) or ""
    boot = boot_failure(stderr)
    if boot is not None:
        return rerun(row, f"에뮬레이터 부팅 실패 (샘플 무관): {clean_text(boot)}")
    try:
        scans = scan_events(os.path.join(sample_dir, "events.jsonl"))
        # run_start 는 로그를 연 바로 뒤 (Src/main.cpp:282-292) — 부팅 실패도 있으므로 0c 가 먼저
        if scans is None or not scans.run.has_run_start:
            return rerun(row, f"상자·실행 실패: {first_line(stderr)}")
        diag = scan_diag(os.path.join(sample_dir, "diag.log"))
    except round_runner.LogUnpackError as error:
        return rerun(row, f"로그 풀기 실패 — {os.path.basename(error.args[0])} ({error.args[1]})")
    return classify_scans(sample_dir, row, scans, diag, stderr)


def classify_scans(sample_dir, row, scans, diag, stderr):
    """읽은 이벤트와 진단으로 나머지 분류 칸을 채운다."""
    fill_counts(row, scans.run, diag)
    runner = load_runner(os.path.dirname(os.path.dirname(sample_dir)))
    ctx = {"row": row, "scan": scans.run, "diag": diag, "stderr": stderr, "runner": runner}
    stage = (final_stage(scans.root, stderr) if scans.owner() is scans.root else STAGES[scans.root.stage])
    set_candidate(row, stage, decide(ctx, scans), scans.root)
    if scans.wer.first is not None:
        end = clean_token(scans.wer.first_exit) if scans.wer.first_exit is not None else "없음"
        piece = f" · WER 자식 0x{scans.wer.first:x} 끝 {end}"
        row["note"] = clean_text(row["note"] + piece, NOTE_LIMIT)
    fill_children(row, scans, ctx)
    row.update({"syscall_lines": scans.run.syscall_lines,
                "exit_status": (clean_token(scans.root.process_exit[0])
                                if scans.root.process_exit and scans.root.process_exit[0] != "?" else None),
                "tail_defaults": sum(scans.run.grade_tail), "afd_defaults": scans.run.afd_defaults,
                "connect_fail": scans.run.connect_fail, "wf_threads": sum(scans.run.wf_last.values()),
                "beh_try": scans.beh.letters(True), "beh_reach": scans.beh.letters(False), "inet_open_null": scans.beh.inet_open_null, "winhttp_send_false": scans.beh.winhttp_send_false,
                "dump_missing": len(scans.run.dump_missing), "child_limit": diag["child_limit"]})
    return row


# ---------------------------------------------------------------- summary.md (표만, 계획 K·J·L·I·G)

def table(header, rows):
    """마크다운 표 줄들 (칸은 md_cell)."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(md_cell(cell) for cell in row) + " |" for row in rows]
    return lines


def set_split(rows):
    """(악성 수, 정상 수)."""
    return tuple(sum(row["set"] == name for row in rows) for name in MAIN_SETS)


def zero_sets():
    """set마다 빈 셈을 만든다."""
    return dict.fromkeys(round_runner.ALL_SETS, 0)


def sets_label(names):
    """set 이름 목록을 악성·정상·x86 수로 표시한다."""
    return split_label(*(names.count(name) for name in MAIN_SETS), sum(names.count(name) for name in X86_SETS))


def number_stats(values):
    """(합, 평균, 최대) — 값 없으면 None 셋."""
    if not values:
        return None, None, None
    return sum(values), sum(values) / len(values), max(values)


def fmt(value, spec=""):
    """None → `-`, 아니면 format."""
    return "-" if value is None else format(value, spec)


def items_table(rows, runner):
    """① 항목 — 시험 돌리기 어림 재료 (계획 K)."""
    malware, normal = set_split(rows)
    walls = [float(row["wall_s"]) for row in rows if row["wall_s"] is not None]
    logs = [(row["events_bytes"] or 0) + (row["diag_bytes"] or 0) for row in rows
            if row["events_bytes"] is not None or row["diag_bytes"] is not None]
    rss = [row["max_rss_kb"] for row in rows if row["max_rss_kb"] is not None]
    wall_sum, wall_avg, wall_max = number_stats(walls)
    rss_avg, rss_max = number_stats(rss)[1:]
    causes = collections.Counter(row["cause"] for row in rows)
    missing = [row for row in rows if (row["dump_missing"] or 0) >= 1]
    miss_malware, miss_normal = set_split(missing)
    body = [("샘플 수", f"{len(rows)} (악성 {malware} / 정상 {normal})"),
            ("done", sum(1 for row in rows if row["candidate"] == "done")),
            ("rerun", sum(1 for row in rows if row["candidate"] == "rerun")),
            ("걸린 시간 합 · 평균 · 최대 (초)", f"{fmt(wall_sum, '.2f')} · {fmt(wall_avg, '.2f')} · {fmt(wall_max, '.2f')}"),
            ("로그 (이벤트+진단) 합 · 최대 (B)", f"{fmt(sum(logs) if logs else None)} · {fmt(max(logs) if logs else None)}"),
            ("최대 메모리 평균 · 최대 (kB)", f"{fmt(round(rss_avg) if rss_avg is not None else None)} · {fmt(rss_max)}"),
            ("한도에 닿은 수 (time_limit / log_limit / memory_limit)",
             f"{causes['time_limit']} / {causes['log_limit']} / {causes['memory_limit']}"),
            ("덤프에 있는데 없다 함 (dump_missing ≥ 1) 샘플", f"{len(missing)} (악성 {miss_malware} / 정상 {miss_normal})")]
    return ["## 항목"] + table(("항목", "값"), body + runner_items(runner))


def runner_items(runner):
    """runner.json 설정 칸 줄 (없으면 `-` 한 줄)."""
    if runner is None:
        return [("runner.json", "-")]
    return [(f"runner {key}", "-" if runner[key] is None else json.dumps(runner[key])) for key in RUNNER_KEYS]


def alert_table(rows):
    """② D68 Q11 알림 — anon_calls·dll_inner 가 0 아님 또는 dll_modules 있음 (계획 J)."""
    hits = [row for row in rows if row["anon_calls"] or row["dll_inner"] or row["dll_modules"]]
    malware, normal = set_split(hits)
    body = [(row["sha256"][:12], row["set"], row["candidate"], fmt(row["anon_calls"]),
             row["dll_modules"] or "-", fmt(row["dll_inner"])) for row in hits[:30]]
    return (["## D68 Q11 알림", f"알림 샘플 {len(hits)} (악성 {malware} / 정상 {normal})", ""]
            + table(("sha256 앞 12", "set", "후보", "anon_calls", "dll_modules", "dll_inner"), body))


def bottleneck_key(row):
    """③ 열쇠 — 후보 앞 두 조각, done·rerun 은 그대로."""
    if row["candidate"] in ("done", "rerun"):
        return row["candidate"]
    return f"{row['stage']}{ARROW}{row['cause']}"


def representatives(group, seq_column="end_seq"):
    """대표 셋 — 이벤트 크기 작은 것부터 (None 맨 뒤, 같으면 sha256 차례, 계획 L)."""
    ordered = sorted(group, key=lambda row: (row["events_bytes"] is None, row["events_bytes"] or 0, row["sha256"]))
    return "; ".join(f"{row['sha256'][:12]} · seq {fmt(row[seq_column])}" for row in ordered[:3])


def group_table(title, rows, key_of, limit):
    """③·④ 묶음 표 — 합 큰 차례, 같으면 열쇠 차례."""
    groups = collections.defaultdict(list)
    for row in rows:
        groups[key_of(row)].append(row)
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))[:limit]
    body = [(key,) + set_split(group) + (len(group), representatives(group)) for key, group in ordered]
    return [f"## {title}"] + table((title.split(" (")[0], "악성", "정상", "합", "대표"), body)


def defaults_table(rows):
    """⑤ 기본 대답 syscall — (이름, team_reason) 마다 샘플 수 (악성/정상)·줄 수 (계획 I)."""
    seen = collections.defaultdict(lambda: [0, 0, 0])
    for row in rows:
        for key, count in row["_defaults"].items():
            seen[key][MAIN_SETS.index(row["set"])] += 1
            seen[key][2] += count
    ordered = sorted(seen.items(), key=lambda item: (-(item[1][0] + item[1][1]), -item[1][2], item[0]))[:40]
    body = [(name, reason, mal, nor, lines) for (name, reason), (mal, nor, lines) in ordered]
    return ["## 기본 대답 syscall"] + table(("syscall", "team_reason", "샘플 (악성)", "샘플 (정상)", "줄"), body)


def rerun_table(rows):
    """⑥ 다시 돌릴 것."""
    hits = [row for row in rows if row["candidate"] == "rerun"]
    body = [(row["sha256"][:12], row["set"], row["note"]) for row in hits[:50]]
    return ["## 다시 돌릴 것", f"다시 돌릴 것 {len(hits)}", ""] + table(("sha256 앞 12", "set", "까닭 (note)"), body)


def cause_table(rows):
    """⑦ 이번에 쓴 원인 말 — G 표 중 나온 것만, G 표 차례."""
    counts = collections.Counter(row["cause"] for row in rows)
    body = [(word, meaning, counts[word]) for word, meaning in CAUSE_WORDS if counts[word]]
    return ["## 이번에 쓴 원인 말"] + table(("말", "뜻", "샘플 수"), body)


def done_default_table(rows):
    """⑧ done 끝 앞 잘못 — (이름, team_reason) 마다 악성·정상·합·대표 (계획 216 :114)."""
    groups = collections.defaultdict(list)
    for row in rows:
        if row["candidate"] == "done" and row["_done_default"]:
            groups[tuple(row["_done_default"])].append(row)
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))[:40]
    body = [key + set_split(group) + (len(group), representatives(group)) for key, group in ordered]
    return (["## done 끝 앞 기본 대답 (사슬 아님)"]
            + table(("syscall", "team_reason", "악성", "정상", "합", "대표"), body))


def done_kind_table(rows):
    """⑨ done 꼴 — DONE_KINDS 차례 넷 늘 다 (0 이어도) · 악성·정상·합·대표 (계획 237 나오는 곳 3)."""
    body = []
    for kind, meaning in DONE_KINDS:
        group = [row for row in rows if row["candidate"] == "done" and row["done_kind"] == kind]
        body.append((kind, meaning) + set_split(group) + (len(group), representatives(group)))
    return ["## done 꼴"] + table(("꼴", "뜻", "악성", "정상", "합", "대표"), body)


def children_table(rows):
    """W02 표 20 — 자식 장부 합과 자식 끝 앞 두 조각별 대표."""
    made_rows = [row for row in rows if isinstance(row["child_made"], int) and row["child_made"] > 0]
    malware, normal = set_split(made_rows)
    made, ran, exited = (sum(row[column] or 0 for row in rows)
                         for column in ("child_made", "child_ran", "child_exited"))
    groups = collections.defaultdict(list)
    for row in rows:
        if row["child_end"]:
            groups[ARROW.join(row["child_end"].split(ARROW)[:2])].append(row)
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))
    body = [(key,) + set_split(group) + (len(group), representatives(group, "_child_seq"))
            for key, group in ordered]
    return (["## 자식 프로세스",
             f"자식 만든 샘플 {len(made_rows)} (악성 {malware} / 정상 {normal}) · 만듦 {made} · 돎 {ran} · 끝남 {exited} · 장부만 {made - ran}", ""]
            + table(("자식 끝 (단계 → 원인)", "악성", "정상", "합", "대표"), body))


def build_summary(round_id, rows, runner):
    """summary.md 글 (시각·절대 경로 없음 → 두 번 돌리면 바이트 같음)."""
    main = [row for row in rows if row["set"] in MAIN_SETS]
    parts = [[f"# round{round_id} 분류 요약"], items_table(main, runner), alert_table(main),
             group_table("병목 (단계 → 원인)", main, bottleneck_key, None),
             group_table("후보 (단계 → 원인 → 세부)", main, lambda row: row["candidate"], 50),
             defaults_table(main), rerun_table(main), cause_table(main), done_default_table(main),
             done_kind_table(main), children_table(main)]
    x86 = [row for row in rows if row["set"] in X86_SETS]
    if x86:
        parts.append(x86_summary(x86))
    return "\n\n".join("\n".join(part) for part in parts) + "\n"


def x86_summary(rows):
    """x86의 후보·병목·기본 대답을 별도로 표시한다."""
    groups = collections.defaultdict(list)
    for row in rows:
        groups[bottleneck_key(row)].append(row)
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))
    counts = collections.Counter(row["candidate"] for row in rows)
    names = " · ".join(name for name in X86_SETS if any(row["set"] == name for row in rows)) or X86_SET
    return ([f"## x86 set ({names} — 악성 · 정상 표와 따로)",
             f"샘플 {len(rows)} · done {counts['done']} · rerun {counts['rerun']}", ""]
            + table(("병목 (단계 → 원인)", "수", "대표"),
                    [(key, len(group), representatives(group)) for key, group in ordered])
            + [""] + x86_defaults_table(rows))


def x86_defaults_table(rows):
    """x86 기본 대답의 샘플 수·줄 합을 앞 스무 열쇠까지 표시한다."""
    seen = collections.defaultdict(lambda: [0, 0])
    for row in rows:
        for key, count in row["_defaults"].items():
            seen[key][0] += 1
            seen[key][1] += count
    ordered = sorted(seen.items(), key=lambda item: (-item[1][0], -item[1][1], item[0]))[:20]
    return table(("syscall", "team_reason", "샘플", "줄"),
                 [(name, reason, samples, lines) for (name, reason), (samples, lines) in ordered])


# ---------------------------------------------------------------- 회차 하나

def list_samples(round_dir):
    """`normal` 먼저·이름 차례로 샘플 폴더 (lstat 폴더만) 경로."""
    found = []
    for set_name in round_runner.ALL_SETS:
        set_dir = os.path.join(round_dir, set_name)
        try:
            if not stat.S_ISDIR(os.lstat(set_dir).st_mode):
                continue
        except OSError:
            continue                        # set 폴더 없음 → 0 개
        with os.scandir(set_dir) as entries:
            names = sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))
        found += [os.path.join(set_dir, name) for name in names]
    return found


def csv_value(value):
    """CSV 칸 값 — None 빈칸 · bool true/false · 그 밖 글."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def csv_text(rows):
    """classify.csv 글."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow([csv_value(row[column]) for column in CSV_COLUMNS])
    return buffer.getvalue()


def write_text_atomic(path, text):
    """같은 폴더 임시 파일 (O_EXCL·O_NOFOLLOW) 에 쓰고 os.replace 로 놓는다."""
    write_bytes_atomic(path, text.encode("utf-8"))


def write_bytes_atomic(path, data, mode=None):
    """write_text_atomic 의 바이트 꼴 — mode 가 있으면 umask 와 상관없이 그 권한 (계획 212 H)."""
    temp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.tmp")
    try:
        os.unlink(temp)
    except FileNotFoundError:
        pass
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, "wb") as file:
        if mode is not None:
            os.fchmod(file.fileno(), mode)
        file.write(data)
    os.replace(temp, path)


def classify_rows(sample_dirs, jobs, index):
    """샘플마다 classify_sample — jobs 1 이면 차례로, 2 이상이면 프로세스 풀 (차례 보존)."""
    if jobs <= 1 or len(sample_dirs) <= 1:
        previous = DUMP_INDEX
        try:
            set_dump_index(index)
            return [classify_sample(path) for path in sample_dirs]
        finally:
            set_dump_index(previous)
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs, initializer=set_dump_index, initargs=(index,)) as pool:
        return list(pool.map(classify_sample, sample_dirs, chunksize=2))


def classify_round(runs_root, round_id, out_dir, jobs, dump_root):
    """회차 하나를 분류해 두 파일을 쓴다. → (샘플 수, csv 경로, md 경로)."""
    round_dir = os.path.join(runs_root, f"round{round_id}")
    if not os.path.isdir(round_dir):
        raise FileNotFoundError(f"no round folder: {round_dir}")
    index = build_dump_index(dump_root)
    rows = classify_rows(list_samples(round_dir), jobs, index)
    out_dir = out_dir or round_dir
    os.makedirs(out_dir, exist_ok=True)
    csv_path, md_path = os.path.join(out_dir, "classify.csv"), os.path.join(out_dir, "summary.md")
    write_text_atomic(csv_path, csv_text(rows))
    write_text_atomic(md_path, build_summary(round_id, rows, load_runner(round_dir)))
    return len(rows), csv_path, md_path


# ---------------------------------------------------------------- 결과 CSV 채우기 (apply, 계획 212)

class ApplyInputError(Exception):
    """인자·파일 꼴 잘못 — 종료 2 (계획 F)."""


def read_csv_rows(path):
    """utf-8-sig CSV → [(줄 번호, 칸 목록)]. 디코드·CSV 꼴 실패 → 종료 2."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as file:
            text = file.read()
        reader = csv.reader(io.StringIO(text, newline=""))
        return [(reader.line_num, fields) for fields in reader]
    except (UnicodeDecodeError, csv.Error) as error:
        raise ApplyInputError(f"cannot read {path}: {error}") from None


def load_types(path):
    """원인 말 표 `cause` 열의 빈칸 아닌 값 (원래 글) 모음 — 세부는 안 봄 · done 줄 (꼴 설명) 은 뺌 (계획 J · 237 C)."""
    rows = read_csv_rows(path)
    if not rows or "cause" not in rows[0][1]:
        raise ApplyInputError(f"no column cause: {path}")
    column = rows[0][1].index("cause")
    return {fields[column] for _, fields in rows[1:]
            if len(fields) > column and fields[column].strip() and fields[column] != "done"}


def split_crlf(path, data):
    """결과 CSV 바이트 → CRLF 뺀 줄 목록. BOM·CRLF 아닌 줄 끝·빈 파일 → 종료 2 (계획 F·H)."""
    if data.startswith(UTF8_BOM):
        raise ApplyInputError(f"{path}: starts with BOM")
    chunks = data.split(b"\r\n")
    if chunks[-1] != b"":
        raise ApplyInputError(f"{path}: line {len(chunks)} does not end with CRLF")
    lines = chunks[:-1]
    for number, line in enumerate(lines, 1):
        if b"\r" in line or b"\n" in line:
            raise ApplyInputError(f"{path}: line {number} does not end with CRLF")
    if not lines:
        raise ApplyInputError(f"{path}: no header")
    return lines


def result_fields(path, number, line):
    """결과 CSV 한 줄 바이트 → 칸 목록 (UTF-8 아니면 종료 2)."""
    try:
        return next(csv.reader([line.decode("utf-8")]), [])
    except (UnicodeDecodeError, csv.Error) as error:
        raise ApplyInputError(f"{path}: line {number} cannot be read: {error}") from None


def result_index(path, rows, col):
    """(sha256, set) → 줄 번호. 같은 열쇠 둘 → 종료 2 (열쇠가 하나여야 채울 줄이 정해짐 — 01 이 더함)."""
    index = {}
    for number, fields in enumerate(rows[1:], 1):
        key = (fields[col["sha256"]], fields[col["set"]])
        if key in index:
            raise ApplyInputError(f"{path}: line {number + 1} repeats sha256,set of line {index[key] + 1}")
        index[key] = number
    return index


def round_names(round_id):
    """회차 열 이름 {round, value, note, prev_round, prev, prev_note} — 전 회차 PP = RR − 1, RR = 01 이면 None."""
    names = {"round": round_id, "value": f"r{round_id}_bottleneck", "note": f"r{round_id}_note",
             "prev_round": None, "prev": None, "prev_note": None}
    if int(round_id) > 1:
        prev = f"{int(round_id) - 1:02d}"
        names.update({"prev_round": prev, "prev": f"r{prev}_bottleneck", "prev_note": f"r{prev}_note"})
    return names


def load_result(path, needed):
    """결과 CSV 를 바이트 줄로 읽는다 → {lines, rows, col, index} — needed = 있어야 할 열 이름 (계획 F·H · Q02 C)."""
    with open(path, "rb") as file:
        lines = split_crlf(path, file.read())
    rows = [result_fields(path, number, line) for number, line in enumerate(lines, 1)]
    for number, fields in enumerate(rows[1:], 2):
        if len(fields) != len(rows[0]):
            raise ApplyInputError(f"{path}: line {number} has {len(fields)} fields, header has {len(rows[0])}")
    for name in needed:
        if name not in rows[0]:
            raise ApplyInputError(f"{path}: no column {name}")
    col = {name: rows[0].index(name) for name in needed}
    return {"lines": lines, "rows": rows, "col": col, "index": result_index(path, rows, col)}


def check_bottleneck(value, types):
    """병목 꼴 (계획 K · 후보 꼴 set_candidate :621-631) → None 옳음 · 'shape' ② · 'cause' ① (types None = 원인 말 안 봄)."""
    if value == "done":
        return None
    parts = value.split(ARROW)
    if len(parts) < 2 or parts[0] not in STAGES or any(not part or clean_token(part) != part for part in parts):
        return "shape"
    if types is not None and parts[1] not in types:
        return "cause"
    return None


def classify_row_problem(fields, seen):
    """classify.csv 한 줄 문제 (계획 E⑥) → 글 또는 None."""
    if len(fields) != len(CSV_COLUMNS):
        return f"has {len(fields)} fields, expected {len(CSV_COLUMNS)}"
    sha, set_name, candidate = fields[0], fields[1], fields[2]
    if not SHA_RE.fullmatch(sha):
        return f"bad sha256 {clean_text(sha, NOTE_LIMIT)}"
    if set_name not in round_runner.ALL_SETS:
        return f"bad set {clean_text(set_name, NOTE_LIMIT)}"
    if (sha, set_name) in seen:
        return f"duplicate {sha} {set_name}"
    if candidate != "rerun" and check_bottleneck(candidate, None) is not None:  # rerun 꼴 :597
        return f"bad candidate {clean_text(candidate, NOTE_LIMIT)}"
    return None


def load_classify(path, problems, label="classify.csv"):
    """classify.csv → 옳은 줄 사전 목록 (문제는 모으고 틀린 줄은 뺌). 머리가 틀리면 None (계획 E⑥)."""
    rows = read_csv_rows(path)
    if not rows or tuple(rows[0][1]) != CSV_COLUMNS:
        problems.append(f"{label} header differs from round_classify.py CSV_COLUMNS")
        return None
    good, seen = [], set()
    for number, fields in rows[1:]:
        why = classify_row_problem(fields, seen)
        if why is not None:
            problems.append(f"{label} line {number}: {why}")
            continue
        seen.add((fields[0], fields[1]))
        good.append(dict(zip(CSV_COLUMNS, fields)))
    return good


def make_decision(number, fields):
    """결정 줄 칸 셋 → 사전 (열쇠: sha256 은 소문자, 후보 글은 그대로 — 계획 결정 파일 꼴)."""
    match, bottleneck, note = fields
    key = ("sha", match.lower()) if MATCH_SHA_RE.fullmatch(match) else ("candidate", match)
    return {"line": number, "match": match, "key": key, "bottleneck": bottleneck if bottleneck.strip() else "",
            "note": note.strip(), "hits": zero_sets(), "filled": 0}


def decision_problem(decision, keys, types):
    """결정 줄 문제 (계획 E ④ → ③ → ② · ①) → 글 또는 None."""
    if not decision["match"].strip():
        return "empty match"
    if decision["key"] in keys:
        return f"duplicate match {clean_text(decision['match'], NOTE_LIMIT)}"
    value = decision["bottleneck"]
    if not value:
        return None
    shown = clean_text(value, NOTE_LIMIT)
    if value in ("skip", "rerun"):
        return f"bottleneck cannot be skip/rerun: {shown}"
    kind = check_bottleneck(value, types)
    if kind == "shape":
        return f"bad bottleneck: {shown}"
    return f"cause not in types: {shown}" if kind == "cause" else None


def load_decisions(path, types, problems):
    """decisions.csv → 결정 목록 (파일 차례, 빈 줄 건너뜀). 머리가 틀리면 None (계획 E④)."""
    rows = [(number, fields) for number, fields in read_csv_rows(path) if fields]
    if not rows or tuple(rows[0][1]) != DECISION_HEADER:
        problems.append("decisions.csv header is not match,bottleneck,note")
        return None
    decisions, keys = [], set()
    for number, fields in rows[1:]:
        if len(fields) != len(DECISION_HEADER):
            problems.append(f"decisions.csv line {number} has {len(fields)} fields, expected 3")
            continue
        decision = make_decision(number, fields)
        why = decision_problem(decision, keys, types)
        if why is not None:
            problems.append(f"decisions.csv line {number}: {why}")
        if decision["match"].strip() and decision["key"] not in keys:
            keys.add(decision["key"])
            decisions.append(decision)
    return decisions


def resolved_fields(fields, result, round_id):
    """목록형 결과 줄을 공통 carry 풀기 도우미에 넘긴다."""
    return round_runner.resolve_round(dict(zip(result["rows"][0], fields)), round_id)


def prepare_carry(result, rounds):
    """쓰기 전에 읽을 회차의 carry 를 모두 검사하고 보고서용 수를 남긴다."""
    # [추측] 도구 규칙 — D147 (328)
    counts = {}
    for round_id in rounds:
        if round_id is None:
            continue
        column = f"r{round_id}_bottleneck"
        if column not in result["rows"][0]:
            continue
        index = result["rows"][0].index(column)
        sets = []
        for fields in result["rows"][1:]:
            resolved_fields(fields, result, round_id)
            if fields[index] == round_runner.CARRY:
                sets.append(fields[result["col"]["set"]])
        counts[round_id] = sets
    result["carried_sets"] = counts
    return counts


def done_rule(row, fields, result):
    """지난 회차 done 이고 QA r06 꼴이면 도구 규칙 결정 하나."""
    # r13 00fff202b71c (normal) · 22d12b8f0a3d (malware) [추측] 도구 규칙
    names = result["names"]
    if names["prev"] is None or resolved_fields(fields, result, names["prev_round"])[0].strip() != "done":
        return None
    if not row["candidate"].startswith(R06_PREFIX):
        return None
    m = R06_NOTE_RE.match(row["note"])
    if m is None:
        return None
    if m[1].split('!')[-1] in RAX_ZERO_FAIL or m[1].split('!')[-1] in RAX_ZERO_HANDLE:
        return None
    note = (f"[추측] {m[1].split('!')[-1]} rax 0 = 성공 — 그 안 {m[2]} ({m[3]}) 기본 대답 seq {m[4]} "
            "은 결과에 안 닿음 · 끝은 앱 몫 (r06 규칙)")
    return {"line": None, "match": "", "key": ("rule", "r06"), "bottleneck": "done", "note": note,
            "hits": zero_sets(), "filled": 0}


def longrun_rows(rows, longrun, problems):
    """긴 실행 줄로 바꾸고 본 실행 후보·끝 seq 를 note 앞에 남긴다."""
    if longrun is None:
        return rows, {}
    by = {(row["sha256"], row["set"]): row for row in longrun}
    keys = {(row["sha256"], row["set"]) for row in rows}
    for sha, set_name in by:
        if (sha, set_name) not in keys:
            problems.append(f"longrun classify.csv: {sha} {set_name} not in classify.csv")
    changed, replaced = [], {}
    for row in rows:
        key = (row["sha256"], row["set"])
        if key not in by:
            changed.append(row)
            continue
        new = dict(by[key])
        # r13 0170c6a860c5 (malware) · c3c023856522 (normal) [추측] 도구 규칙
        head = f"[긴 실행 (D139 Q4) — 본 실행은 {row['candidate']} (끝 seq {row['end_seq'] or '-'})]"
        new["note"] = f"{head} {new['note']}" if new["note"] else head
        changed.append(new)
        replaced[key] = row["candidate"]
    return changed, replaced


def match_decision(row, by_key, rule=None):
    """sha256 → r06 규칙 → 후보 통째 → 긴 앞부분 먼저 (계획 319)."""
    found = by_key.get(("sha", row["sha256"]))
    if found is not None:
        return found
    if rule is not None:
        return rule
    parts = row["candidate"].split(ARROW)
    for end in range(len(parts), 0, -1):
        found = by_key.get(("candidate", ARROW.join(parts[:end])))
        if found is not None:
            return found
    return None


def apply_note(decision, row, worse_round=None):
    """`<QA 글> · <도구 note>` (빈 조각은 뺌) → 다듬고 300 자 (계획 I — classify.csv 도 안 믿음)."""
    # worse_round 가 있으면 맨 앞에 `나빠짐 (rPP 까지 done)` (계획 Q02 C — 맨 앞이라 안 잘림).
    worse = f"나빠짐 (r{worse_round} 까지 done)" if worse_round is not None else ""
    parts = (worse, decision["note"], row["note"].strip())
    return clean_text(" · ".join(part for part in parts if part), APPLY_NOTE_LIMIT)


def worse_round_of(fields, result, final):
    """이번에 채울 줄이 나빠졌으면 (전 회차 done → 이번 병목) 전 회차 번호, 아니면 None (계획 Q02 C)."""
    names = result["names"]
    if names["prev"] is None or final == "done":
        return None
    value, source = resolved_fields(fields, result, names["prev_round"])
    return source if value.strip() == "done" else None


def plan_row(row, decision, line, result, types, problems, plan):
    """결과 CSV 줄 하나의 갈래 — 안 건드림 · 채움 · 빈칸 남김 (계획 G·C·D, 문제 ①·⑧)."""
    fields, col, names = result["rows"][line], result["col"], result["names"]
    if fields[col[names["value"]]].strip():
        plan_count(plan, row, "untouched")  # skip·지난 apply 값 — 안 덮음 (계획 G)
        return
    final = decision["bottleneck"] if decision is not None and decision["bottleneck"] else row["candidate"]
    if decision is None or final == "rerun":
        plan_count(plan, row, "rerun" if row["candidate"] == "rerun" else "none")
        plan["left"][row["candidate"]][row["set"]] += 1
        return
    where = f"{row['sha256']} {row['set']}"
    if not decision["bottleneck"] and check_bottleneck(final, types) == "cause":
        problems.append(f"{where}: cause not in types: {clean_text(final, NOTE_LIMIT)}")
    if fields[col[names["note"]]].strip():
        problems.append(f"{where}: {names['value']} is blank but {names['note']} has text")
    plan["fills"].append((line, final, apply_note(decision, row, worse_round_of(fields, result, final))))
    plan_count(plan, row, "done" if final == "done" else "bottleneck")
    decision["filled"] += 1
    if decision["key"] == ("rule", "r06"):
        plan["r06"][row["set"]] += 1
    note_longrun(plan, row, decision, final)


def note_longrun(plan, row, decision, final):
    """긴 실행 채움을 세고 sha 결정의 본 실행·긴 실행 후보를 남긴다."""
    # QA 398 ④ · r22 42afece193b0 · 덮음 그대로, apply.md 경고만 (작은 물음 C) [추측] 도구 규칙
    key = (row["sha256"], row["set"])
    if key in plan["replaced"]:
        plan["longrun"][row["set"]] += 1
        if decision["key"] == ("sha", row["sha256"]):
            plan["longrun_sha"].append((*key, plan["replaced"][key], row["candidate"], final))


def plan_count(plan, row, name):
    """전체 갈래 셈과 x86 갈래 셈을 함께 올린다."""
    plan[name] += 1
    if row["set"] in X86_SETS:
        plan["x86"][name] += 1


def plan_apply(rows, decisions, result, types, problems, replaced=None, longrun=False):
    """classify 줄마다 맞추기 → 갈래 셈 + 채울 줄 [(줄 번호, 병목, note)] (문제 ⑦ 은 모음)."""
    by_key = {decision["key"]: decision for decision in decisions}
    plan = {"fills": [], "done": 0, "bottleneck": 0, "untouched": 0, "rerun": 0, "none": 0,
            "left": collections.defaultdict(zero_sets),
            "r06": zero_sets(), "longrun": zero_sets(),
            "x86": dict.fromkeys(("untouched", "done", "bottleneck", "rerun", "none"), 0),
            "replaced": replaced or {}, "longrun_enabled": longrun, "longrun_sha": []}
    for row in rows:
        line = result["index"].get((row["sha256"], row["set"]))
        rule = None
        if ("sha", row["sha256"]) not in by_key and line is not None:
            rule = done_rule(row, result["rows"][line], result)
        decision = match_decision(row, by_key, rule)
        if decision is not None and decision["key"] != ("rule", "r06"):
            decision["hits"][row["set"]] += 1
        if line is None:
            problems.append(f"{row['sha256']} {row['set']}: not in result CSV")
            continue
        plan_row(row, decision, line, result, types, problems, plan)
    return plan


def unmatched_problems(decisions, problems):
    """어느 classify 줄에도 골라지지 않은 결정 (계획 E⑤ — 오타·더 긴 결정에 다 가려짐)."""
    for decision in decisions:
        if not sum(decision["hits"].values()):
            problems.append(f"decisions.csv line {decision['line']}: matches no classify.csv row: "
                            f"{clean_text(decision['match'], NOTE_LIMIT)}")


def result_bytes(result, fills):
    """채울 줄만 csv.writer (CRLF) 로 다시 만들고 나머지 줄은 읽은 바이트 그대로 (계획 H)."""
    lines, col, names = list(result["lines"]), result["col"], result["names"]
    for line, value, note in fills:
        fields = list(result["rows"][line])
        fields[col[names["value"]]], fields[col[names["note"]]] = value, note
        buffer = io.StringIO()
        csv.writer(buffer, lineterminator="\r\n").writerow(fields)
        lines[line] = buffer.getvalue()[:-2].encode("utf-8")
    return b"".join(line + b"\r\n" for line in lines)


def final_values(result, fills):
    """채운 뒤 (dry-run 이면 채웠을 때) 결과 CSV 줄마다 (sha256, set, 이번 값, 지난 값 — RR = 01 이면 None)."""
    col, names, filled = result["col"], result["names"], {line: value for line, value, _ in fills}
    finals = []
    for number, fields in enumerate(result["rows"][1:], 1):
        last, source = resolved_fields(fields, result, names["prev_round"]) if names["prev"] is not None else (None, None)
        finals.append((fields[col["sha256"]], fields[col["set"]],
                       filled.get(number, resolved_fields(fields, result, names["round"])[0]), last, source))
    return finals


def worse_rows(finals):
    """나빠진 줄 [(sha256, set, 이번 값)] — 지난 값 done 이고 이번 값이 빈칸·done 아님, (sha256, set) 차례 (계획 Q02 C)."""
    return sorted((sha, set_name, value) for sha, set_name, value, last, _ in finals
                  if set_name in round_runner.ALL_SETS and last is not None and last.strip() == "done"
                  and value.strip() not in ("", "done"))


def stage_back_rows(finals):
    """진입 뒤 단계에서 진입 전 단계로 물러난 줄만 고른다."""
    # r10 → r11 4cd313662dab (exit → syscall_default → init → cpu_exception) — 05 "QA·도구 정정" 3 · 좁게 (작은 물음 C) [추측] 도구 규칙
    return sorted((sha, set_name, last, value) for sha, set_name, value, last, _ in finals
                  if set_name in round_runner.ALL_SETS and last is not None
                  and last.split(ARROW)[0].strip() in STAGES[2:]
                  and value.split(ARROW)[0].strip() in STAGES[:2])


def worse_label(hits):
    """나빠진 줄 수 `N (악성 a / 정상 b)`."""
    sets = [set_name for _, set_name, _ in hits]
    return sets_label(sets)


def round_key(value):
    """④ 열쇠 — (빈칸) · 화살표가 있으면 앞 두 조각 · 그 밖 값 그대로 (계획 N)."""
    if not value.strip():
        return "(빈칸)"
    parts = value.split(ARROW)
    return ARROW.join(parts[:2]) if len(parts) > 1 else value


def split_label(malware, normal, x86=0):
    """`N (악성 a / 정상 b)`."""
    return f"{malware + normal} (악성 {malware} / 정상 {normal})" + (f" · x86 {x86}" if x86 > 0 else "")


def apply_items(dry_run, inputs, plan, finals, names):
    """① 항목 (계획 N) — RR ≥ 02 면 맨 끝에 나빠짐 줄 (계획 Q02 C)."""
    rows, decisions = inputs[0], inputs[1]
    blank = [set_name for _, set_name, value, _, _ in finals if not value.strip()]
    main = {key: plan[key] - value for key, value in plan["x86"].items()}
    left = main["rerun"] + main["none"]
    body = [("dry-run", "예" if dry_run else "아니오"),
            ("classify 줄", split_label(*set_split(rows))),
            ("결정 줄", len(decisions)),
            ("이번에 채움", f"{main['done'] + main['bottleneck']} (done {main['done']} / 병목 {main['bottleneck']})"),
            ("안 건드림", main["untouched"]),
            ("빈칸 남김", f"{left} (rerun {main['rerun']} / 결정 없음 {main['none']})"),
            (f"결과 CSV r{names['round']} 빈칸", split_label(*(blank.count(name) for name in MAIN_SETS)))]
    if names["prev_round"] is not None:
        label = ("나빠짐 (지난 값 done → 이번 병목)" if any(plan.get("carried_sets", {}).values())
                 else f"나빠짐 (r{names['prev_round']} done → 이번 병목)")
        body.append((label, worse_label(worse_rows(finals))))
    carried = plan.get("carried_sets", {}).get(names["round"], [])
    if carried:
        body.append(("이어 봄 (carry → rSS 값으로 셈)", sets_label(carried)))
    extra = []
    if names["prev_round"] is not None:
        extra.append(("r06 규칙 done", split_label(*(plan["r06"][name] for name in MAIN_SETS),
                                                      sum(plan["r06"][name] for name in X86_SETS))))
    extra += longrun_items(plan)
    body[3:3] = extra
    body += x86_apply_item(rows, plan, finals, blank)
    return ["## 항목"] + table(("항목", "값"), body)


def longrun_items(plan):
    """긴 실행 바꿈 수와 sha 결정 경고 수를 항목에 보인다."""
    # QA 398 ④ · r22 42afece193b0 [추측] 도구 규칙
    items = []
    if plan["longrun_enabled"]:
        items.append(("긴 실행 바꿈", split_label(*(plan["longrun"][name] for name in MAIN_SETS),
                                                      sum(plan["longrun"][name] for name in X86_SETS))))
    if plan["longrun_sha"]:
        items.append(("긴 실행 줄 sha 결정", sets_label([row[1] for row in plan["longrun_sha"]])))
    return items


def x86_apply_item(rows, plan, finals, blank):
    """classify 또는 결과 CSV에 x86이 있으면 전용 항목을 덧붙인다."""
    count = sum(row["set"] in X86_SETS for row in rows)
    if not count and not any(name in X86_SETS for _, name, _, _, _ in finals):
        return []
    x86 = plan["x86"]
    present = {row["set"] for row in rows} | {name for _, name, _, _, _ in finals}
    names = " · ".join(name for name in X86_SETS if name in present) or X86_SET
    return [(f"x86 set ({names})", f"classify {count} · 채움 {x86['done'] + x86['bottleneck']} "
             f"(done {x86['done']}) · 결과 CSV 빈칸 {sum(blank.count(name) for name in X86_SETS)}")]


def decision_table(decisions):
    """② 결정마다 (파일 차례) — 바꾼 병목 `-` = 도구 후보."""
    x86 = any(sum(d["hits"][name] for name in X86_SETS) > 0 for d in decisions)
    body = [(d["match"], d["bottleneck"] or "-", "있음" if d["note"] else "-",
             *(d["hits"][name] for name in MAIN_SETS),
             *((sum(d["hits"][name] for name in X86_SETS),) if x86 else ()), d["filled"]) for d in decisions]
    header = ("match", "바꾼 병목", "QA note", "맞은 악성", "맞은 정상")
    return ["## 결정"] + table(header + (("맞은 x86",) if x86 else ()) + ("이번에 채움",), body)


def count_table(title, label, counts, last=None):
    """③·④ 꼴 — 열쇠 | 악성 | 정상, 합 큰 차례 · 같으면 열쇠 차례."""
    # last (지난 회차 셈) 가 있으면 넷째 칸 `지난 회차` (악성 + 정상) — 지난 회차에만 있는 열쇠도 줄로
    # (계획 Q02 C).
    zero = zero_sets()
    def total(value):
        return sum(value[name] for name in MAIN_SETS)
    keys = [key for key in set(counts) | set(last or ())
            if total(counts.get(key, zero)) > 0 or total((last or {}).get(key, zero)) > 0]
    ordered = sorted(keys, key=lambda key: (-total(counts.get(key, zero)), key))
    body = [(key, *(counts.get(key, zero)[name] for name in MAIN_SETS)) for key in ordered]
    if last is not None:
        body = [row + (total(last.get(row[0], zero)),) for row in body]
    header = (label, "악성", "정상") + (("지난 회차",) if last is not None else ())
    lines = [f"## {title}"] + table(header, body)
    x86 = sorted(((key, sum(value[name] for name in X86_SETS)) for key, value in counts.items()
                  if sum(value[name] for name in X86_SETS) > 0),
                 key=lambda item: (-item[1], item[0]))
    if x86:
        lines += ["", f"## {title} — x86"] + table((label, "수"), x86)
    return lines


def round_counts(pairs):
    """④ 결과 CSV 전체 회차 값 [(set, 값)] → 열쇠마다 set별 셈."""
    counts = collections.defaultdict(zero_sets)
    for set_name, value in pairs:
        if set_name in round_runner.ALL_SETS:
            counts[round_key(value)][set_name] += 1
    return counts


def worse_table(finals, prev_round):
    """⑤ 나빠짐 — 수 한 줄 + 빈 줄 + 표 (alert_table 꼴), sha 차례 앞 50 (계획 Q02 C)."""
    hits = worse_rows(finals)
    body = [(sha[:12], set_name, value) for sha, set_name, value in hits[:WORSE_SHOW]]
    header = ("sha256 앞 12", "set", "이번 병목")
    label = f"나빠짐 {worse_label(hits)}"
    # 357 ⑥ (QA 356) — r16 carry r14 done → r17 병목 (r14 0273f8fb4c83) [추측] 도구 규칙
    sources = {(sha, name): source for sha, name, _, _, source in finals}
    if any(sources[sha, name] != prev_round for sha, name, _ in hits):
        counts = collections.Counter(sources[sha, name] for sha, name, _ in hits)
        label += " · 지난 done 잰 회차 " + " · ".join(f"r{rr} {counts[rr]}" for rr in sorted(counts, key=int))
        header = ("sha256 앞 12", "set", "지난 done 잰 회차", "이번 병목")
        body = [(sha[:12], name, f"r{sources[sha, name]}", value) for sha, name, value in hits[:WORSE_SHOW]]
    return ["## 나빠짐", label, ""] + table(header, body)


def stage_back_table(rows):
    """진입 전으로 물러난 수와 지난 병목·이번 병목을 표시한다."""
    # r11 4cd313662dab — 05 QA·도구 정정 3 [추측] 도구 규칙
    sets = [set_name for _, set_name, _, _ in rows]
    body = [(sha[:12], set_name, last, value) for sha, set_name, last, value in rows[:WORSE_SHOW]]
    return ["## 진입 전으로 물러남", f"진입 전으로 물러남 {sets_label(sets)}", ""] + table(
        ("sha256 앞 12", "set", "지난 병목", "이번 병목"), body)


def build_apply_md(dry_run, inputs, plan, finals, names):
    """apply.md 글 — 표만, 시각·절대 경로 없음 (계획 N, 절 잇는 꼴 build_summary :774-781)."""
    # RR ≥ 02 면 ④ 에 지난 회차 칸 · 끝에 ⑤ 나빠짐 (계획 Q02 C). RR = 01 은 예전 글 그대로.
    last = None
    if names["prev_round"] is not None:
        last = round_counts((set_name, value) for _, set_name, _, value, _ in finals)
    parts = [[f"# round{names['round']} 채우기"], apply_items(dry_run, inputs, plan, finals, names),
             decision_table(inputs[1]), count_table("결정 없이 남은 후보", "후보", plan["left"]),
             count_table(f"r{names['round']} 병목 (단계 → 원인)", "병목",
                         round_counts((set_name, value) for _, set_name, value, _, _ in finals), last)]
    if names["prev_round"] is not None:
        parts.append(worse_table(finals, names["prev_round"]))
        rows = stage_back_rows(finals)
        if rows:
            parts.append(stage_back_table(rows))
    if plan["longrun_sha"]:
        parts.append(["## 긴 실행 줄 sha 결정"]
                     + table(("sha256", "set", "본 실행 후보", "긴 실행 후보", "결정"), plan["longrun_sha"]))
    return "\n\n".join("\n".join(part) for part in parts) + "\n"


def apply_paths(args):
    """읽고 쓸 경로 — 폴더·파일이 없으면 종료 2 (계획 F)."""
    folder = args.dir if args.dir is not None else os.path.join("lab", "runs", f"round{args.round}")
    paths = {"dir": folder, "classify": os.path.join(folder, "classify.csv"),
             "decisions": os.path.join(folder, "decisions.csv"), "csv": args.csv, "types": args.types,
             "md": os.path.join(folder, "apply.md")}
    if not os.path.isdir(folder):
        raise ApplyInputError(f"no round folder: {folder}")
    for name, label in (("classify", "classify.csv"), ("decisions", "decisions.csv"),
                        ("csv", "result CSV"), ("types", "types CSV")):
        if not os.path.isfile(paths[name]):
            raise ApplyInputError(f"no {label}: {paths[name]}")
    paths["longrun"] = None
    if args.longrun is not None:
        folder = args.longrun or os.path.join(LONGRUN_ROOT, f"round{args.round}")
        if not os.path.isdir(folder):
            raise ApplyInputError(f"no longrun folder: {folder}")
        paths["longrun"] = os.path.join(folder, "classify.csv")
        if not os.path.isfile(paths["longrun"]):
            raise ApplyInputError(f"no longrun classify.csv: {paths['longrun']}")
    return paths


def report_problems(problems, command="apply"):
    """멈춤 목록을 표준 오류로 — 앞 20 + `… N more` (계획 E)."""
    print(f"round_classify: {command} stopped — {len(problems)} problem(s), nothing written", file=sys.stderr)
    for text in problems[:PROBLEM_SHOW]:
        print(f"round_classify:   {text}", file=sys.stderr)
    if len(problems) > PROBLEM_SHOW:
        print(f"round_classify:   … {len(problems) - PROBLEM_SHOW} more", file=sys.stderr)


def finish_apply(dry_run, paths, inputs, plan):
    """결과 CSV (dry-run 아니고 채울 줄 ≥ 1) → apply.md → 표준 출력 한 줄 (계획 H·L·M)."""
    result = inputs[2]
    if not dry_run and plan["fills"]:
        mode = stat.S_IMODE(os.stat(paths["csv"]).st_mode)
        write_bytes_atomic(paths["csv"], result_bytes(result, plan["fills"]), mode)
    finals = final_values(result, plan["fills"])
    write_text_atomic(paths["md"], build_apply_md(dry_run, inputs, plan, finals, result["names"]))
    print(f"{'dry-run ' if dry_run else ''}filled {len(plan['fills'])} (done {plan['done']} / bottleneck "
          f"{plan['bottleneck']}) · untouched {plan['untouched']} · left blank {plan['rerun'] + plan['none']} "
          f"(rerun {plan['rerun']} / no decision {plan['none']}) → {paths['csv']} {paths['md']}", flush=True)
    return 0


# ---------------------------------------------------------------- 회차 열 열기 (open, 계획 Q02 B)

# [추측] 도구 규칙 — D151 · D149 같은 꼴 (331)
FIRST_COLUMNS = ("sha256", "set", "subsystem", "dotnet", "gui_dll_imports")
# 감시조는 x64 두 set — x86 은 세 회차 done 이 없어 watch 가 멈춤 · [추측] 도구 규칙 D147 (328) · 369b
WATCH_SETS = ("normal", "malware")


def load_add(result, paths):
    """새 목록의 속성과 sha 중복을 쓰기 전에 검사한다."""
    if paths is None:
        return
    header, col = result["rows"][0], result["col"]
    for name in FIRST_COLUMNS:
        if name not in header:
            raise ApplyInputError(f"result CSV: no column {name}")
    existing = {fields[col["sha256"]] for fields in result["rows"][1:]}
    seen, added = set(), []
    for path in paths:
        for fields in first_rows(path):
            sha, name = fields[:2]
            if name not in round_runner.ALL_SETS:
                raise ApplyInputError(f"{path}: bad set")
            if not SHA_RE.fullmatch(sha):
                raise ApplyInputError(f"{path}: bad sha256")
            if sha in existing:
                raise ApplyInputError(f"{path}: already in result CSV")
            if sha in seen:
                raise ApplyInputError(f"{path}: repeats in add lists")
            seen.add(sha)
            row = [""] * len(header)
            for key, value in zip(FIRST_COLUMNS, fields):
                row[header.index(key)] = value
            added.append(row)
    if not added:
        raise ApplyInputError("no add rows")
    result["added"] = sorted(added, key=lambda row: (row[col["set"]], row[col["sha256"]]))


def added_line(fields):
    """새 줄 전체와 이번 회차 빈칸 둘을 CSV 바이트로 만든다."""
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="").writerow(fields + ["", ""])
    return buffer.getvalue().encode("utf-8")


def added_label(result):
    """추가한 set 수를 실행기 set 차례로 표시한다."""
    counts = collections.Counter(row[result["col"]["set"]] for row in result.get("added", ()))
    parts = [f"{name} {counts[name]}" for name in round_runner.ALL_SETS if counts[name]]
    return "(added " + " · ".join(parts) + ") " if parts else ""


def first_rows(path):
    """목록의 첫 다섯 칸과 모든 줄의 칸 수를 검사한다."""
    rows = read_csv_rows(path)
    if not rows or rows[0][1][:5] != list(FIRST_COLUMNS):
        raise ApplyInputError(f"{path}: first header must start with {','.join(FIRST_COLUMNS)}")
    if any(len(fields) != len(rows[0][1]) for _, fields in rows[1:]):
        raise ApplyInputError(f"{path}: first row field count differs from header")
    return [fields[:5] for _, fields in rows[1:]]


def load_first(result, paths):
    """목록과 결과를 대조해 중복·전 회차 값·속성 문제를 모은다."""
    # [추측] 도구 규칙 — D151 (331)
    result["first"] = set()
    problems = []
    if paths is None:
        return problems
    header = result["rows"][0]
    for name in FIRST_COLUMNS:
        if name not in header:
            raise ApplyInputError(f"result CSV: no column {name}")
    columns = [header.index(name) for name in FIRST_COLUMNS]
    for path in paths:
        for fields in first_rows(path):
            key = tuple(fields[:2])
            if key in result["first"]:
                problems.append(f"{key}: duplicate first row")
            result["first"].add(key)
            number = result["index"].get(key)
            if number is None:
                problems.append(f"{key}: first not in result CSV")
                continue
            actual = result["rows"][number]
            if actual[result["col"][result["names"]["prev"]]] != "skip":
                problems.append(f"{key}: first previous value is not skip")
            if [actual[col] for col in columns][2:] != fields[2:]:
                problems.append(f"{key}: first attributes differ")
    return problems


def is_first(fields, result):
    """결과 줄이 검사한 처음 한 번 목록에 있는지 본다."""
    return tuple(fields[result["col"][name]] for name in ("sha256", "set")) in result.get("first", ())


def open_cells(fields, result):
    """새 두 칸 — 전 회차 skip 이면 (skip, 전 회차 note 그대로), 그 밖은 빈칸 둘 (D81-4)."""
    col, names = result["col"], result["names"]
    if fields[col[names["prev"]]].strip() == "skip":
        if is_first(fields, result):
            return ["", ""]
        return ["skip", fields[col[names["prev_note"]]]]
    return ["", ""]


def open_bytes(result):
    """읽은 줄 바이트 그대로 + `,` + 새 두 칸 (csv.writer 꼴) — 앞 칸은 다시 쓰지 않는다 (계획 Q02 B)."""
    names = result["names"]
    lines = [result["lines"][0] + f",{names['value']},{names['note']}".encode("utf-8")]
    added, index, col = result.get("added", []), 0, result["col"]
    for line, fields in zip(result["lines"][1:], result["rows"][1:]):
        key = (fields[col["set"]], fields[col["sha256"]])
        while index < len(added) and (added[index][col["set"]], added[index][col["sha256"]]) < key:
            lines.append(added_line(added[index]))
            index += 1
        buffer = io.StringIO()
        csv.writer(buffer, lineterminator="").writerow(open_cells(fields, result))
        lines.append(line + b"," + buffer.getvalue().encode("utf-8"))
    lines.extend(added_line(fields) for fields in added[index:])
    return b"".join(line + b"\r\n" for line in lines)


def set_counts(rows, col):
    """줄 목록 → `(malware a / normal b)` — set 값으로 셈."""
    sets = [fields[col["set"]] for fields in rows]
    extra = "".join(f" / {name} {sets.count(name)}" for name in X86_SETS if name in sets)
    return f"(malware {sets.count('malware')} / normal {sets.count('normal')}{extra})"


def prev_unrun_label(result):
    """지정한 set 의 전 회차 빈칸 수를 set 순서대로 표시한다."""
    col, names = result["col"], result["names"]
    counts = collections.Counter(fields[col["set"]] for fields in result["rows"][1:]
                                 if not fields[col[names["prev"]]].strip())
    parts = [f"{name} {counts[name]}" for name in round_runner.ALL_SETS if name in result.get("prev_unrun", ())]
    return "(prev unrun " + " · ".join(parts) + ") " if parts else ""


def finish_open(path, result):
    """전 회차 빈칸이 있으면 멈춤 (종료 1, 아무것도 안 씀) · 없으면 두 열을 더해 쓴다 (계획 Q02 B)."""
    col, names, body = result["col"], result["names"], result["rows"][1:]
    blank = [fields for fields in body if not fields[col[names["prev"]]].strip()
             and fields[col["set"]] not in result.get("prev_unrun", ())]
    if blank:                                # 전 회차가 안 끝남 — 그 줄은 대상인지 알 수 없다
        print(f"round_classify: open stopped — {names['prev']} is blank in {len(blank)} row(s) "
              f"{set_counts(blank, col)}, nothing written", file=sys.stderr)
        return 1
    skipped = [fields for fields in body if open_cells(fields, result)[0] == "skip"]
    targets = [fields for fields in body if open_cells(fields, result)[0] != "skip"]
    targets += result.get("added", [])
    mode = stat.S_IMODE(os.stat(path).st_mode)
    write_bytes_atomic(path, open_bytes(result), mode)
    first = f"(first {len(result['first'])}) " if result.get("first_given") else ""
    first += prev_unrun_label(result)
    first += added_label(result)
    print(f"opened r{names['round']}: blank {len(targets)} {first}{set_counts(targets, col)} · "
          f"skip {len(skipped)} {set_counts(skipped, col)} → {path}", flush=True)
    return 0


def load_open(path, round_id):
    """open 이 읽는 결과 CSV — 전 회차 두 열이 있어야 하고 이번 회차 열은 없어야 한다 (종료 2 갈래)."""
    if int(round_id) < 2:                    # r01 열은 세팅 때 열림 (커밋 27c2148)
        raise ApplyInputError("open needs round 02 or later")
    if not os.path.isfile(path):
        raise ApplyInputError(f"no result CSV: {path}")
    names = round_names(round_id)
    result = load_result(path, ("sha256", "set", names["prev"], names["prev_note"]))
    for name in (names["value"], names["note"]):
        if name in result["rows"][0]:        # 두 번 열기 막음
            raise ApplyInputError(f"{path}: column {name} already exists")
    result["names"] = names
    return result


def reduced_cells(fields, result, grades, watch, problems, reasons):
    """줄임 열기의 우선순위: skip → 감시조 → carry → 지난 채점."""
    # [추측] 도구 규칙 — D147 (328)
    row = dict(zip(result["rows"][0], fields))
    names = result["names"]
    key = (row["sha256"], row["set"])
    value = row[names["prev"]]
    if value == "skip":
        if key in watch:
            problems.append(f"{key}: watch previous value is skip")
        if is_first(fields, result):
            reasons["first"] += 1
            return ["", ""]
        return ["skip", row[names["prev_note"]]]
    if not value and row["set"] in result.get("prev_unrun", ()):
        reasons["unrun"] += 1
        return ["", ""]
    if not value:
        problems.append(f"{key}: previous value is blank")
    if key in watch:
        reasons["watch"] += 1
        return ["", ""]
    if value == round_runner.CARRY:
        resolved_fields(fields, result, names["prev_round"])
        return [round_runner.CARRY, row[names["prev_note"]]]
    return reduced_measured(key, value, names["prev_round"], grades, problems, reasons)


def reduced_measured(key, value, previous, grades, problems, reasons):
    """잰 줄은 지난 grade 칸으로 다시 돌릴지 정한다."""
    grade = grades.get(key)
    if grade is None or grade["bottleneck"] != value:
        problems.append(f"{key}: previous grade missing or bottleneck differs")
        return ["", ""]
    if grade["grade"] in ("fault", "undecided"):
        reasons[grade["grade"]] += 1
        return ["", ""]
    if grade["grade"] not in ("faithful", "environment"):
        raise ValueError(f"{key}: bad grade: {grade['grade']}")
    return [round_runner.CARRY, f"r{previous}"]


def load_watch(path):
    """감시조 목록은 정확히 sha256,set 두 칸이다."""
    rows = read_csv_rows(path)
    if not rows or rows[0][1] != ["sha256", "set"]:
        raise ValueError(f"{path}: watch header must be sha256,set")
    if any(len(fields) != 2 for _, fields in rows[1:]):
        raise ValueError(f"{path}: watch row must have two fields")
    return {tuple(fields) for _, fields in rows[1:]}


def reduced_bytes(result, cells):
    """앞 칸 바이트는 그대로 두고 줄임 회차 두 칸만 붙인다."""
    names = result["names"]
    lines = [result["lines"][0] + f",{names['value']},{names['note']}".encode()]
    for line, pair in zip(result["lines"][1:], cells):
        buffer = io.StringIO()
        csv.writer(buffer, lineterminator="").writerow(pair)
        lines.append(line + b"," + buffer.getvalue().encode("utf-8"))
    return b"".join(line + b"\r\n" for line in lines)


def finish_reduced(path, result, grade_path, watch_path):
    """모든 입력과 멈춤 조건을 검사한 뒤 줄임 열을 한 번에 쓴다."""
    grades = {(r["sha256"], r["set"]): r for r in load_grade(grade_path)}
    watch = load_watch(watch_path)
    problems = [f"{key}: watch not in result CSV" for key in sorted(watch - result["index"].keys())]
    reasons = collections.Counter()
    body = result["rows"][1:]
    cells = [reduced_cells(f, result, grades, watch, problems, reasons) for f in body]
    if problems:
        report_problems(problems, "open")
        return 1
    groups = {value: [f for f, pair in zip(body, cells) if pair[0] == value]
              for value in ("", round_runner.CARRY, "skip")}
    write_bytes_atomic(path, reduced_bytes(result, cells), stat.S_IMODE(os.stat(path).st_mode))
    blank, carry, skip = (groups[v] for v in ("", round_runner.CARRY, "skip"))
    first = f" · first {reasons['first']}" if result.get("first_given") else ""
    if result.get("prev_unrun"):
        first += f" · prev unrun {reasons['unrun']}"
    print(f"opened r{result['names']['round']} (reduced): blank {len(blank)} "
          f"(watch {reasons['watch']} · fault {reasons['fault']} · undecided {reasons['undecided']}{first}) "
          f"{set_counts(blank, result['col'])} · carry {len(carry)} {set_counts(carry, result['col'])} · "
          f"skip {len(skip)} {set_counts(skip, result['col'])} → {path}", flush=True)
    return 0


def watch_candidates(result, grades, rounds):
    """세 회차 done 이고 이번 충실 done 인 후보를 syscall 수로 정렬한다."""
    candidates = {name: [] for name in WATCH_SETS}
    for fields in result["rows"][1:]:
        key = tuple(fields[result["col"][name]] for name in ("sha256", "set"))
        values = [resolved_fields(fields, result, rr)[0] for rr in rounds]
        grade = grades.get(key)
        if key[1] not in candidates or any(value != "done" for value in values) or grade is None:
            continue
        if grade["grade"] == "faithful" and grade["grade_rule"] == "done":
            candidates[key[1]].append((int(grade["syscall_lines"]), key[0]))
    return {name: sorted(rows) for name, rows in candidates.items()}


def finish_watch(candidates, path):
    """set 마다 syscall 분위의 가운데를 골라 LF 파일로 남긴다."""
    # [추측] 도구 규칙 — D147 감시조 30 (328)
    picked, labels = [], []
    for name, rows in candidates.items():
        n = len(rows)
        if n < WATCH_PER_SET:
            print(f"round_classify: watch stopped — {name}: {n} candidates", file=sys.stderr)
            return 1
        selected = [rows[(2 * k + 1) * n // (2 * WATCH_PER_SET)] for k in range(WATCH_PER_SET)]
        picked.extend((sha, name) for _, sha in selected)
        labels.append(f"{name} {len(selected)} (syscall_lines {selected[0][0]}–{selected[-1][0]})")
    text = "sha256,set\n" + "".join(f"{sha},{name}\n" for sha, name in sorted(picked, key=lambda p: (p[1], p[0])))
    write_text_atomic(path, text)
    print(f"watch: {' · '.join(labels)} → {path}", flush=True)
    return 0


def cmd_watch(args):
    """감시조 입력 오류는 2, 후보 부족은 1, 성공은 0."""
    try:
        if int(args.round) < WATCH_STABLE_ROUNDS:
            raise ValueError(f"watch needs round {WATCH_STABLE_ROUNDS:02d} or later")
        if os.path.exists(args.out):
            raise ValueError(f"watch output already exists: {args.out}")
        rounds = [f"{int(args.round) - i:02d}" for i in range(WATCH_STABLE_ROUNDS)]
        needed = ("sha256", "set") + tuple(f"r{rr}_bottleneck" for rr in rounds)
        result = load_result(args.csv, needed)
        path = args.grade or os.path.join("lab/runs", f"round{args.round}", "grade.csv")
        grades = {(r["sha256"], r["set"]): r for r in load_grade(path)}
        return finish_watch(watch_candidates(result, grades, rounds), args.out)
    except (ValueError, ApplyInputError, OSError) as error:
        print(f"round_classify: {error}", file=sys.stderr)
        return 2

# ---- grade (W03)

def grade_int(row, key):
    """빈 신호 칸은 0 (계획 W03 D)."""
    return int(row.get(key) or 0)


def grade_limit(b, row):
    """계획 W03 B ④ — 처음 맞는 한도 규칙."""
    tail, afd = grade_int(row, "tail_defaults"), grade_int(row, "afd_defaults")
    if grade_int(row, "wf_threads") > 0:
        return "fault", "limit_worker_factory"
    if "extended_attributes_unsupported" in b or afd >= 3 or (afd >= 1 and grade_int(row, "connect_fail") >= 100):
        return "fault", "limit_afd"
    if "no_events" in b:
        return "undecided", "limit_no_events"
    if "NtCreateNamedPipeFile" in b:
        return "fault", "limit_named_pipe"
    parts = b.split(ARROW)
    last = parts[-1]
    if last == "nsi_notify_rpc":
        return "fault", "limit_nsi_notify_rpc"
    if last == "copyfile_fake_success":
        return "fault", "limit_copyfile_fake_success"
    if last == "epmapper_retry":
        return "fault", "limit_epmapper_retry"
    # 05 366 ⑩ · QA r18 ③ — 진짜는 그 끝점이 등록됨 [정적] run133 4-1 nsisvc +0x337 RpcEpRegisterW
    if last == "ept_map_not_registered":
        return "fault", "limit_ept_map"
    if last == "image_top_scan":
        return "fault", "limit_image_top_scan"
    if any(part.startswith("InternetOpen") for part in parts[2:]) or grade_int(row, "inet_open_null") >= INET_OPEN_NULL_MIN:
        return "fault", "limit_internet_open"
    if last == "pipe_default_loop":
        return "fault", "limit_pipe_default_loop"
    if last == "default_share_loop":
        return "fault", "limit_default_share"
    return grade_limit_tail(last, tail, row)


def grade_limit_tail(last, tail, row):
    """기존 끝 기본 대답 규칙 뒤에 정직한 고리와 서비스 벽을 가른다."""
    # [정적] run167 3-a 진짜 lsass 꾸러미 ≥ 1
    if last == "secpkg_not_found":
        return "fault", "limit_secpkg_not_found"
    # [추측] 도구 규칙 — 312 계획 (마) · ⑥, 앞선 결함 규칙이 우선.
    # 278 D113 [추측] — 표준 출력 고리를 충실로 셈 (VM 대조 아님) · 이름 없는 꼬리는 못 가름 (375a).
    # 05 374 ⑪ · A — copyfile_fake_success 와 같은 꼴 (없는 쓰기를 있다고 함) [추측] 도구 규칙
    if last == "vfs_fake_write":
        return "fault", "limit_vfs_fake_write"
    # 05 394 ① · D187 · D213 — 1 GiB 는 우리 한도, 진짜 VM 은 디스크 남음 [추측] 도구 규칙
    if last == "vfs_disk_full":
        return "fault", "limit_vfs_disk_full"
    if last in GRADE_STD and tail < 3:
        return "faithful", "limit_std_output"
    # 05 400 ⑥ · r22 3bb5bf520eb2 seq 365076 · 370680 — 끝 80 줄 기본 대답은 고리 밖 일 [추측] 도구 규칙
    if last == "connect_offline_retry":
        return "faithful", "limit_connect_retry"
    if tail >= 3:
        return "fault", "limit_tail_defaults"
    if last in NET_LOOP_WORDS:
        return "fault", "limit_net_loop"
    if last == "lock_starve":
        return "undecided", "limit_lock_starve"
    # 05 374 ① · r19 0caa6f5d1fe6 · 009ee3f5c336 [추측] 도구 규칙 — 같은 고리는 한도 종류와 상관없이 같은 판정
    if last in HONEST_LOOP_RULES:
        return "faithful", HONEST_LOOP_RULES[last]
    if grade_int(row, "winhttp_send_false") > 0 or grade_int(row, "inet_open_null") > 0:
        return "undecided", "limit_service_wall"
    return "undecided", "limit_other"


def grade_done(row):
    """루트 완료에서 한도 자식과 실패 종료값을 차례로 가른다."""
    # [추측] 도구 규칙 — r15 246dca0b1a61 · r14 85cb4c96670f · 2a74a5be5cc7 (324 ⑧).
    unrun = grade_int(row, "child_made") - grade_int(row, "child_ran")
    if unrun > grade_int(row, "child_limit"):
        return "fault", "done_child_not_run"
    status = parse_hex(row.get("exit_status"))
    if status in GRADE_FAULT_EXITS:
        return "fault", "done_exit_status"
    if status in GRADE_COM_FAIL_EXITS:
        return "fault", "done_com_fail"
    if unrun > 0:
        return "faithful", "limit_process"
    return "faithful", "done"


def grade_bottleneck(b, row):
    """계획 W03 B — r07 루트 잣대, 처음 맞는 규칙."""
    if b == "done":
        return grade_done(row)
    if (b.startswith(("init → dll_not_found", "exit → dll_not_found")) or "icu_data_missing" in b
            or b.endswith(ARROW + "assembly_not_found")):
        return "environment", "environment"
    # 320 ③ — 손님 없는 파이프 듣기 = 진짜도 영원히 기다림 [추측] 도구 규칙 (r13 05b829ad2c0a)
    if b.endswith(ARROW + "pipe_listen"):
        return "faithful", "pipe_listen"
    # 353a ⑮ — 창 메시지만 기다림 = 진짜도 메시지 올 때까지 잠 [추측] 도구 규칙 (AV03 99f4cb721b81)
    if b.endswith(ARROW + "gui_idle"):
        return "faithful", "gui_idle"
    # 354 ⑫ — 망 없는 HttpSendRequest 실패 뒤 널 읽기 = 진짜도 오프라인이면 같음 [추측] 도구 규칙 (r16 05dadebaac31)
    if b.endswith(ARROW + "http_send_offline"):
        return "faithful", "http_send_offline"
    if any(word in b for word in ("deadlock", "child_not_running", "mount_point_manager")):
        return "fault", "bottleneck"
    if b.startswith(("entry → time_limit", "entry → log_limit", "exit → time_limit")):
        return grade_limit(b, row)
    if b.startswith("exit → hard_error"):
        return grade_hard_error(b)
    parts = b.split(ARROW)
    if (len(parts) == 4 and parts[:3] == ["load", "engine_failed", "0xc000007b"]
            and parts[3] in IMAGE_REJECT_WORDS.values()):
        return "faithful", "image_reject"
    if len(parts) > 2 and parts[1] == "engine_failed":
        return grade_engine_failed(parts)
    return "fault", "bottleneck"


def grade_engine_failed(parts):
    """엔진 실패 — 자원 표 파싱 거절은 결함, 섹션 · 전체 매핑 실패는 진짜와 견줄 거리."""
    # 05 374 ⑧ · r19 05eaed679b9f [추측] 도구 규칙 — PE 전체 거절은 우리 파서 버릇 (Src/nt/Section.cpp:314)
    if parts[-1] == "rsrc_parse":
        return "fault", "image_rsrc_parse"
    if any(word in parts[2:] for word in ("section_exceeds_file", "MapWholeImageFile")):
        return "undecided", "engine_compare"
    return "fault", "bottleneck"


def grade_hard_error(b):
    """세부 없는 0xd0000144 (처리 안 된 예외) 와 RPCSS bind 거절이 확인된 하드 에러만 에뮬레이터 탓으로 고른다."""
    # [정적] run82 · ms/disassemble/kernelbase/UnhandledExceptionFilter.asm +0x4e7 · +0x4ec — 처리 안 된 예외 길 NtRaiseHardError(0xD0000144, 4, …) · cpu_exception 끝과 같은 잣대 (D362 q2) · p03 03ef9b1df282
    if b == ARROW.join(("exit", "hard_error", "0xd0000144")):
        return "fault", "unhandled_exception"
    # 05 366 ⑨ — 진짜는 rpcss 가 ILocalObjectExporter bind 를 받음 [정적] run149 → 에뮬레이터 탓 [추측] 도구 규칙
    if b.endswith(ARROW + "rpcss_bind_rejected"):
        return "fault", "rpcss_bind_rejected"
    # [정적] run147 종류 비트 틀림 · ext/syscall/syscall_layer_cpp/src/gui/nt_user_get_dc.cpp:20
    if b.endswith(ARROW + "gdip_create_from_hdc"):
        return "fault", "gdip_create_from_hdc"
    return "undecided", "hard_error"


def grade_sample(sha, set_name, b, signals):
    """계획 W03 C · W02 S10 — 루트 잣대와 자식 포함 잣대 두 벌."""
    root, root_rule = grade_bottleneck(b, signals)
    grade, rule = root, root_rule
    if root != "fault":
        unrun = grade_int(signals, "child_made") - grade_int(signals, "child_ran")
        if unrun > grade_int(signals, "child_limit"):
            grade, rule = "fault", "child_not_run"
        elif signals.get("child_end") and grade_bottleneck(signals["child_end"], signals)[0] == "fault":
            grade, rule = "fault", "child_end"
        elif unrun > 0 and root == "faithful":
            grade, rule = "faithful", "limit_process"
    return dict(zip(GRADE_COLUMNS, (sha, set_name, b, grade, rule, root, root_rule,
                                   grade_int(signals, "syscall_lines"), grade_int(signals, "default_lines"))))


def load_grade(path):
    """지난 grade.csv — 머리·칸 수가 다르면 종료 2."""
    rows = read_csv_rows(path)
    if not rows or tuple(rows[0][1]) != GRADE_COLUMNS:
        raise ApplyInputError(f"{path}: grade.csv header differs from GRADE_COLUMNS")
    good = []
    for number, fields in rows[1:]:
        if len(fields) != len(GRADE_COLUMNS):
            raise ApplyInputError(f"{path}: line {number} has {len(fields)} fields, expected {len(GRADE_COLUMNS)}")
        good.append(dict(zip(GRADE_COLUMNS, fields)))
    return good


def grade_csv_text(rows):
    """grade.csv 글 — 결과 CSV 차례, LF 줄 끝."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(GRADE_COLUMNS)
    writer.writerows([row[key] for key in GRADE_COLUMNS] for row in rows)
    return out.getvalue()


def grade_rate(rows, key, value):
    """수 (전체 % · 환경 제외 %), 분모 0 은 -."""
    count = sum(row[key] == value for row in rows)
    total = len(rows)
    env = sum(row["grade"] == "environment" for row in rows)
    ratios = [f"{100 * count / size:.1f} %" if size else "-" for size in (total, total - env)]
    return f"{count} ({ratios[0]} · {ratios[1]})"


def grade_fallback(rows):
    """줄 합의 폴백률과 syscall 이 있는 샘플의 폴백률 중앙값."""
    defaults = sum(grade_int(row, "default_lines") for row in rows)
    calls = sum(grade_int(row, "syscall_lines") for row in rows)
    ratios = [100 * grade_int(row, "default_lines") / grade_int(row, "syscall_lines")
              for row in rows if grade_int(row, "syscall_lines") > 0]
    rate = f"{100 * defaults / calls:.2f} %" if calls else "-"
    median = f"{statistics.median(ratios):.2f} %" if ratios else "-"
    return f"{rate} ({defaults:,} / {calls:,}) · 샘플별 중앙 {median}"


def grade_fallback_loops(rows):
    """고리 샘플을 뺀 폴백률과 뺀 샘플 수를 낸다."""
    rest = [row for row in rows if row["bottleneck"].split(ARROW)[-1] not in FALLBACK_LOOP_WORDS]
    return grade_fallback(rest) + f" · 뺀 샘플 {len(rows) - len(rest)}"


def grade_unknown(rows):
    """못 가름·환경 수."""
    counts = collections.Counter(row["grade"] for row in rows)
    return f"못 가름 {counts['undecided']} · 환경 {counts['environment']}"


def grade_moves(rows, previous):
    """두 회차에 다 있는 열쇠의 갈래 변화 (큰 수·글 차례)."""
    old = {(row["sha256"], row["set"]): row["grade"] for row in previous}
    moves = collections.Counter()
    for row in rows:
        before = old.get((row["sha256"], row["set"]))
        if before is not None and before != row["grade"]:
            moves[f"{before} → {row['grade']}"] += 1
    return " · ".join(f"{word} {n}" for word, n in sorted(moves.items(), key=lambda item: (-item[1], item[0]))) or "없음"


def grade_groups(rows, x86=None):
    """악성·정상·합계 순서 — 합계 = 악성 + 정상 (D171 A), 필요하면 x86 추가."""
    groups = [[row for row in rows if row["set"] == name] for name in MAIN_SETS]
    groups.append([row for row in rows if row["set"] in MAIN_SETS])
    extra = [row for row in rows if row["set"] in X86_SETS]
    if x86 or (x86 is None and extra):
        groups.append(extra)
    return groups


def grade_metrics():
    """보고서 첫 표의 고정 순서와 셈 함수."""
    return [
        ("에뮬레이션 결함 종료율 (emulation-fault termination rate — 전체 · 환경 제외)", "grade", "fault"),
        ("↳ 루트만 (r07 잣대 — `child_end` · done 밖 장부 자식 안 셈)", "root_grade", "fault"),
        ("에뮬레이션 충실도 (emulation fidelity rate — 전체 · 환경 제외)", "grade", "faithful"),
        ("↳ 루트만", "root_grade", "faithful"),
        ("syscall 폴백 응답률 (unimplemented-syscall fallback rate — `by default` 줄 ÷ syscall 줄)", None, grade_fallback),
        (f"↳ 고리 샘플 뺀 값 (병목 끝 말 {' · '.join(FALLBACK_LOOP_WORDS)})", None, grade_fallback_loops),
        ("정상 종료율 (clean-exit rate, 참고 — 전체 · 환경 제외)", "bottleneck", "done"),
        ("못 가름 · 환경 (분모 ② 에서 뺌)", None, grade_unknown)]


def grade_rule_table(rows):
    """규칙 표 — 합 큰 차례·규칙 이름, 대표는 채점 차례 앞 둘."""
    rules = collections.defaultdict(list)
    for row in rows:
        rules[row["grade_rule"]].append(row)
    lines = ["| 잣대 · 규칙 (`grade_rule`) | 악성 | 정상 | 합 | 대표 (sha256 앞 12) |", "|---|---|---|---|---|"]
    for rule, group in sorted(rules.items(), key=lambda item: (-len(item[1]), item[0])):
        counts = [len(part) for part in grade_groups(group)]
        reps = " · ".join(row["sha256"][:12] for row in group[:2])
        word = GRADE_WORDS[group[0]["grade"]]
        lines.append(f"| {word} · {rule} | {counts[0]} | {counts[1]} | {counts[2]} | {reps} |")
    return lines


def grade_behavior_marks(row):
    """[추측] 도구 규칙 — D142 (다): 서비스 관리자를 뺀 시도·도달·막힌 의도."""
    tried = set(row.get("beh_try") or "") & set(BEH_LETTERS[:-1])
    reached = set(row.get("beh_reach") or "") & set(BEH_LETTERS[:-1])
    return tried, reached, tried - reached


def grade_behavior_network(rows):
    """망 미도달은 WinHTTP FALSE, InternetOpen NULL, 그 밖 순으로 나눈다."""
    blocked = [row for row in rows if "n" in (row.get("beh_try") or "")
               and "n" not in (row.get("beh_reach") or "")]
    winhttp = sum(grade_int(row, "winhttp_send_false") > 0 for row in blocked)
    inet = sum(grade_int(row, "winhttp_send_false") <= 0 and grade_int(row, "inet_open_null") > 0
               for row in blocked)
    return (f"{len(blocked)} = WinHttpSendRequest FALSE {winhttp} · InternetOpen NULL {inet}"
            f" · 그 밖 {len(blocked) - winhttp - inet}")


def grade_behavior_totals(rows):
    """행동 도달률·시도·done 교차 셈의 칸 셋을 낸다."""
    marks = [grade_behavior_marks(row) for row in rows]
    reached = sum(bool(reach) for _, reach, _ in marks)
    rate = f"{100 * reached / len(rows):.1f} %" if rows else "-"
    multiple = sum(len(reach) >= 2 for _, reach, _ in marks)
    tried, blocked = (sum(bool(mark[index]) for mark in marks) for index in (0, 2))
    done = [mark for row, mark in zip(rows, marks) if row["bottleneck"] == "done"]
    done_reach = sum(bool(mark[1]) for mark in done)
    done_no_try = sum(not mark[0] for mark in done)
    done_blocked = sum(bool(mark[2]) for mark in done)
    return (f"{reached} ({rate}) · 둘 이상 {multiple}", f"시도 {tried} · 막힌 의도 {blocked}",
            f"done {len(done)} 중 도달 {done_reach} · 시도 없음 {done_no_try} · 막힌 의도 {done_blocked}"
            f" · done 아님 {len(rows) - len(done)} 중 도달 {reached - done_reach}")


def grade_behavior_table(rows):
    """[추측] 도구 규칙 — D142 (다): 실행 전체 행동 표, 이전 회차 칸 없음."""
    groups = grade_groups(rows)
    lines = ["## 행동 도달 (D142 (다) — 실행 전체 · `classify.csv` `beh_try` · `beh_reach`)", "",
             "| 묶음 (글자) | 악성 시도 → 도달 | 정상 시도 → 도달 (참고) | 합계 |", "|---|---|---|---|"]
    labels = ("레지스트리 쓰기 (r)", "파일 떨구기 (f)", "프로세스 만들기 (p)", "주입 (i)", "망 (n)",
              "서비스 관리자 (s — 참고, 아래 합에 안 셈)")
    for letter, label in zip(BEH_LETTERS, labels):
        cells = [f"{sum(letter in (row.get('beh_try') or '') for row in group)} → "
                 f"{sum(letter in (row.get('beh_reach') or '') for row in group)}" for group in groups]
        lines.append("| " + " | ".join([label] + cells) + " |")
        if letter == "n":
            lines.append("| ↳ 망 막힌 까닭 (시도 − 도달) | "
                         + " | ".join(grade_behavior_network(group) for group in groups) + " |")
    totals = [grade_behavior_totals(group) for group in groups]
    for index, label in enumerate(("행동 도달 (r f p i n 하나 이상)", "행동 시도 · 막힌 의도", "↳ done 과 견줌")):
        lines.append("| " + " | ".join([label] + [cells[index] for cells in totals]) + " |")
    return lines


def metric_rows(rows, previous, prev_id, pool=False):
    """이번 채점과 풀 표가 같은 지표·같은 셈 함수를 쓴다."""
    groups = grade_groups(rows)
    old_groups = grade_groups(previous or [], len(groups) > 3)
    lines = []
    for label, key, value in grade_metrics():
        cells = []
        for group, old in zip(groups, old_groups):
            cell = grade_rate(group, key, value) if key else value(group)
            if prev_id:
                cell += f" · r{prev_id}{' 풀' if pool else ''} " + (grade_rate(old, key, value) if key else value(old))
            cells.append(cell)
        lines.append("| " + " | ".join([label] + cells) + " |")
    return lines


def pool_table(rows, previous, prev_id):
    """풀 표에는 실행 지표만 넣는다."""
    return (["## 풀 전체 (이번 채점 + 이어 봄)", ""] + grade_head("실행 지표 (D113)", grade_groups(rows))
            + metric_rows(rows, previous, prev_id, pool=True))


def grade_head(title, groups):
    """지표 표의 묶음 수에 맞춰 머리를 만든다."""
    return table((title, "악성", "정상", "합계") + (("x86",) if len(groups) > 3 else ()), [])


def x86_grade_rules(rows):
    """x86 규칙을 수·대표 두 칸으로 표시한다."""
    rules = collections.defaultdict(list)
    for row in rows:
        rules[row["grade_rule"]].append(row)
    body = [(f"{GRADE_WORDS[group[0]['grade']]} · {rule}", len(group),
             " · ".join(row["sha256"][:12] for row in group[:2]))
            for rule, group in sorted(rules.items(), key=lambda item: (-len(item[1]), item[0]))]
    return ["", "## x86 규칙", ""] + table(("잣대 · 규칙 (`grade_rule`)", "수", "대표 (sha256 앞 12)"), body)


def build_grade_md(round_id, rows, skipped, blank, missing, prev_id=None, previous=None,
                   carried=0, pool=None, previous_pool=None, first=None, unrun=None):
    """계획 W03 D — 자르지 않는 D113 표·지난 회차 꼬리·규칙 표."""
    groups = grade_groups(rows)
    old_groups = grade_groups(previous or [], len(groups) > 3)
    suffix = f" · r{prev_id}" if prev_id else ""
    if carried:
        suffix += " (이번에 돌린 것만)"
    label = split_label(len(groups[0]), len(groups[1]), len(groups[3]) if len(groups) > 3 else 0)
    lines = [f"# r{round_id} D113 잣대 (grade)", "",
             f"채점 {label} · skip {skipped} · 빈칸 {blank} · classify 없음 {missing}", ""]
    lines += grade_head(f"실행 지표 (D113) — r{round_id}{suffix}", groups)
    lines += metric_rows(rows, previous, prev_id)
    if prev_id:
        cells = [grade_moves(group, old) for group, old in zip(groups, old_groups)]
        lines.append(f"| 잣대 옮김 r{prev_id} → r{round_id} (`grade`, 둘 다 있는 샘플) | " + " | ".join(cells) + " |")
    if carried:
        lines[2] += f" · 이어 봄 (carry) {carried}"
    if pool is not None:
        lines += [""] + pool_table(pool, previous_pool, prev_id)
    if first:
        pp = round_names(round_id)["prev_round"]
        lines[2] += f" · 처음 듦 (r{pp} skip) {len(first)}"
        lines += [""] + first_grade_table(pp, first, rows, previous, prev_id, pool, previous_pool)
    lines[2] += "".join(f" · 안 돈 set {name} {unrun[name]}" for name in round_runner.ALL_SETS if name in (unrun or {}))
    lines += [""] + grade_rule_table(groups[2]) + [""] + grade_behavior_table(groups[2])
    if len(groups) > 3:
        lines += x86_grade_rules(groups[3])
    return "\n".join(lines) + "\n"


def first_grade_keys(result, round_id, rows):
    """이번에 채점한 줄 중 바로 전 회차 skip 인 열쇠만 모은다."""
    # [추측] 도구 규칙 — D151 (331)
    column = round_names(round_id)["prev"]
    header = result["rows"][0]
    if column not in header:
        return set()
    measured = {(row["sha256"], row["set"]) for row in rows}
    return {key for key, number in result["index"].items()
            if key in measured and result["rows"][number][header.index(column)] == "skip"}


def first_grade_table(pp, first, rows, previous, prev_id, pool, previous_pool):
    """처음 든 줄을 뺀 같은 지표를 지난 채점 또는 지난 풀과 견준다."""
    # [추측] 도구 규칙 — D151 (331)
    source = pool if pool is not None else rows
    remaining = [row for row in source if (row["sha256"], row["set"]) not in first]
    old = previous_pool if pool is not None else previous
    return ([f"## 처음 든 것 뺀 값 (r{pp} skip 이던 {len(first)} 줄 뺌 — 지난 회차와 견줌)", ""]
            + grade_head("실행 지표 (D113)", grade_groups(remaining))
            + metric_rows(remaining, old, prev_id, pool=pool is not None))


def grade_result_rows(result, classified, value, unrun=None):
    """결과 CSV 차례로 채점하고 skip·빈칸·classify 없음 수를 센다."""
    lookup = {(row["sha256"], row["set"]): row for row in classified}
    rows, skipped, blank, missing = [], 0, 0, 0
    col = result["col"]
    carried = result.setdefault("grade_carry", {})[value] = []
    counts = dict.fromkeys(unrun or (), 0)
    for fields in result["rows"][1:]:
        b = fields[col[value]]
        if b == "" and fields[col["set"]] in counts:
            counts[fields[col["set"]]] += 1
            continue
        if b == round_runner.CARRY:
            resolved, source = resolved_fields(fields, result, value[1:3])
            carried.append(((fields[col["sha256"]], fields[col["set"]]), source, resolved))
            continue
        if b in ("", "skip"):
            skipped += b == "skip"
            blank += b == ""
            continue
        key = (fields[col["sha256"]], fields[col["set"]])
        missing += key not in lookup
        classified_row = lookup.get(key, {})
        graded = grade_sample(*key, b, classified_row)
        graded.update({name: classified_row.get(name) or "" for name in
                       ("beh_try", "beh_reach",
                        "inet_open_null", "winhttp_send_false")})
        rows.append(graded)
    return rows, skipped, blank, missing, counts


def carry_entries(result, round_id):
    """이번 채점 때 모은 출처를 재사용하고 지난 회차는 여기서 모은다."""
    column = f"r{round_id}_bottleneck"
    if column not in result["rows"][0]:
        return []
    stored = result.setdefault("grade_carry", {})
    if column in stored:
        return stored[column]
    entries = []
    for fields in result["rows"][1:]:
        row = dict(zip(result["rows"][0], fields))
        if row[column] != round_runner.CARRY:
            continue
        value, source = round_runner.resolve_round(row, round_id)
        entries.append(((row["sha256"], row["set"]), source, value))
    stored[column] = entries
    return entries


def carry_grades(result, round_id, runs_root, cache, problems):
    """carry 열쇠의 출처 채점을 회차별로 한 번 읽고 병목을 대조한다."""
    # [추측] 도구 규칙 — D147 (328)
    carried = []
    for key, source, value in carry_entries(result, round_id):
        if source not in cache:
            path = os.path.join(runs_root, f"round{source}", "grade.csv")
            cache[source] = {(r["sha256"], r["set"]): r for r in load_grade(path)}
        grade = cache[source].get(key)
        if grade is None or grade["bottleneck"] != value:
            problems.append(f"{key}: r{source} source grade missing or bottleneck differs")
        else:
            carried.append(grade)
    return carried


def write_grade_outputs(args, directory, result, classified, previous, problems):
    """풀 검사를 마친 뒤에만 grade 두 파일을 쓴다."""
    value = round_names(args.round)["value"]
    rows, skipped, blank, missing, unrun = grade_result_rows(result, classified, value, args.unrun)
    if blank > 0:
        problems.append(f"{value} is blank in {blank} row(s) — run apply first")
    carried, pool, previous_pool = grade_pools(args, result, rows, previous, problems)
    if problems:
        report_problems(problems, "grade")
        return 1
    md = build_grade_md(args.round, rows, skipped, blank, missing, args.prev, previous,
                        carried, pool, previous_pool, first_grade_keys(result, args.round, rows), unrun)
    csv_path, md_path = (os.path.join(directory, name) for name in ("grade.csv", "grade.md"))
    write_text_atomic(csv_path, grade_csv_text(rows))
    write_text_atomic(md_path, md)
    print(f"{len(rows)} samples → {csv_path} {md_path}", flush=True)
    return 0


def grade_pools(args, result, rows, previous, problems):
    """이번·지난 풀을 만들되 carry 가 없으면 기존 보고서 모양을 유지한다."""
    cache = {}
    carried = carry_grades(result, args.round, args.runs_root, cache, problems)
    old = carry_grades(result, args.prev, args.runs_root, cache, problems) if args.prev else []
    if not carried and not old:
        return 0, None, None
    return len(carried), rows + carried, (previous or []) + old


def cmd_grade(args):
    """grade — 모든 입력을 읽고 검사한 뒤 출력 두 파일만 쓴다."""
    problems = []
    try:
        if args.prev_dir is not None and args.prev is None:
            raise ApplyInputError("--prev-dir needs --prev")
        directory = args.dir if args.dir is not None else os.path.join("lab/runs", f"round{args.round}")
        value = round_names(args.round)["value"]
        result = load_result(args.csv, ("sha256", "set", value))
        classified = load_classify(os.path.join(directory, "classify.csv"), problems)
        previous = None
        if args.prev:
            prev_dir = args.prev_dir if args.prev_dir is not None else os.path.join("lab/runs", f"round{args.prev}")
            previous = load_grade(os.path.join(prev_dir, "grade.csv"))
        if problems:
            report_problems(problems, "grade")
            return 1
        return write_grade_outputs(args, directory, result, classified, previous, problems)
    except (ValueError, ApplyInputError, OSError) as error:
        print(f"round_classify: {error}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------- 명령줄

def positive_int(text):
    """1 이상 정수."""
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def cmd_classify(args):
    """`classify` 하위 명령."""
    round_dir = os.path.join(args.runs_root, f"round{args.round}")
    if not os.path.isdir(round_dir):
        print(f"round_classify: no round folder: {round_dir}", file=sys.stderr)
        return 2
    if not os.path.isdir(args.dump_root):
        print(f"round_classify: no dump folder: {args.dump_root}", file=sys.stderr)
        return 2
    os.nice(10)  # 공용 서버 배려 (계획 O) — 풀 자식이 물려받음
    count, csv_path, md_path = classify_round(args.runs_root, args.round, args.out_dir, args.jobs, args.dump_root)
    print(f"{count} samples → {csv_path} {md_path}", flush=True)
    return 0


def cmd_apply(args):
    """`apply` 하위 명령 — 종료 0 끝 · 1 멈춤 (아무것도 안 씀) · 2 인자·파일 (계획 B·E·F)."""
    problems = []
    try:
        if int(args.round) < 1:
            raise ApplyInputError("apply needs round 01 or later")
        names = round_names(args.round)
        paths = apply_paths(args)
        types = load_types(paths["types"])
        needed = ("sha256", "set", names["value"], names["note"]) + ((names["prev"],) if names["prev"] else ())
        result = load_result(paths["csv"], needed)
        result["names"] = names
        prepare_carry(result, (args.round, names["prev_round"]))
        rows = load_classify(paths["classify"], problems)
        decisions = load_decisions(paths["decisions"], types, problems)
        longrun = load_classify(paths["longrun"], problems, label="longrun classify.csv") if paths["longrun"] else None
        merged, replaced = longrun_rows(rows or [], longrun, problems)
    except (ValueError, ApplyInputError, OSError) as error:
        print(f"round_classify: {error}", file=sys.stderr)
        return 2
    plan = plan_apply(merged, decisions or [], result, types, problems, replaced, paths["longrun"] is not None)
    plan["carried_sets"] = result["carried_sets"]
    if rows is not None and decisions is not None:
        unmatched_problems(decisions, problems)  # 머리가 틀린 파일이 있으면 ⑤ 는 건너뜀
    if problems:
        report_problems(problems)
        return 1
    return finish_apply(args.dry_run, paths, (merged, decisions, result), plan)


def cmd_open(args):
    """`open` 하위 명령 — 종료 0 엶 · 1 전 회차 안 끝남 · 2 인자·파일 (어느 실패든 아무것도 안 씀, 계획 Q02 B)."""
    try:
        if args.reduced and args.add:
            raise ValueError("--add cannot be used with --reduced")
        if not args.reduced and (args.grade is not None or args.watch is not None):
            raise ValueError("--grade and --watch need --reduced")
        result = load_open(args.csv, args.round)
        load_add(result, args.add)
        result["prev_unrun"] = set(args.prev_unrun or ())
        result["first_given"] = args.first is not None
        problems = load_first(result, args.first)
        if problems:
            report_problems(problems, "open")
            return 1
        if args.reduced:
            grade = args.grade or os.path.join("lab/runs", f"round{result['names']['prev_round']}", "grade.csv")
            return finish_reduced(args.csv, result, grade, args.watch or "lab/watch_samples.csv")
    except (ValueError, ApplyInputError, OSError) as error:
        print(f"round_classify: {error}", file=sys.stderr)
        return 2
    return finish_open(args.csv, result)


def add_open_parser(subparsers):
    """`open` 인자 — 기본 전체 열기와 명시적인 --reduced 줄임 열기."""
    opener = subparsers.add_parser("open", help="결과 CSV 에 rRR 두 열을 연다 (전 회차 skip 베낌 · 나머지 빈칸)")
    opener.add_argument("--round", type=round_runner.round_arg, required=True)
    opener.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    opener.add_argument("--reduced", action="store_true")
    opener.add_argument("--grade", default=None)
    opener.add_argument("--watch", default=None)
    opener.add_argument("--first", action="append", default=None)
    opener.add_argument("--add", action="append", default=None)
    # 357 ⑤ (QA 356) — r17 정상 빈칸 9056 이 r18 open 을 막음 [추측] 도구 규칙
    opener.add_argument("--prev-unrun", action="append", choices=round_runner.SET_ORDER, default=None)
    opener.set_defaults(func=cmd_open)


def add_grade_parser(subparsers):
    """계획 W03 D — grade·지난 회차 인자."""
    grader = subparsers.add_parser("grade", help="D113 잣대 → grade.csv · grade.md (결과 CSV 는 안 씀)")
    grader.add_argument("--round", type=round_runner.round_arg, required=True)
    grader.add_argument("--dir", default=None)
    grader.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    grader.add_argument("--prev", type=round_runner.round_arg, default=None)
    grader.add_argument("--prev-dir", default=None)
    grader.add_argument("--runs-root", default="lab/runs")
    # 357 ⑤ (QA 356) — r17 정상 빈칸 9056 이 r18 open 을 막음 [추측] 도구 규칙
    grader.add_argument("--unrun", action="append", choices=round_runner.SET_ORDER, default=None)
    grader.set_defaults(func=cmd_grade)


def add_watch_parser(subparsers):
    """고정 감시조 파일 생성 인자."""
    watcher = subparsers.add_parser("watch", help="안정된 done 샘플에서 감시조를 고른다")
    watcher.add_argument("--round", type=round_runner.round_arg, required=True)
    watcher.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    watcher.add_argument("--grade", default=None)
    watcher.add_argument("--out", required=True)
    watcher.set_defaults(func=cmd_watch)


def main(argv=None):
    """명령줄 입구."""
    parser = argparse.ArgumentParser(prog="round_classify", description="PE_emulator 회차 분류 도구")
    subparsers = parser.add_subparsers(dest="command", required=True)
    classify = subparsers.add_parser("classify", help="회차 폴더 → classify.csv · summary.md")
    classify.add_argument("--round", type=round_runner.round_arg, required=True)
    classify.add_argument("--runs-root", default="lab/runs")
    classify.add_argument("--out-dir", default=None)
    classify.add_argument("--jobs", type=positive_int, default=8)
    classify.add_argument("--dump-root", default=DUMP_ROOT)
    classify.set_defaults(func=cmd_classify)
    apply = subparsers.add_parser("apply", help="classify.csv + decisions.csv → 결과 CSV rRR 빈칸 줄 · apply.md")
    apply.add_argument("--round", type=round_runner.round_arg, required=True)
    apply.add_argument("--dir", default=None)
    apply.add_argument("--csv", default="lab/result_of_emulating_sample.csv")
    apply.add_argument("--types", default="lab/bottleneck_types.csv")
    apply.add_argument("--dry-run", action="store_true")
    apply.add_argument("--longrun", nargs="?", const="", default=None)
    apply.set_defaults(func=cmd_apply)
    add_open_parser(subparsers)
    add_grade_parser(subparsers)
    add_watch_parser(subparsers)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
