#!/usr/bin/env python3
"""회차 판정 사례 — 정정 표 대표마다 하나 (D79), 새 꼴은 여기에 쌓음.

python3 -B -m unittest discover -s Script -p 'test_round_cases.py' -v

사례 = r01 로그 (lab/runs/round01/<set>/<sha256>/) 의 그 구간에서 판정에 닿는 줄만 줄인 것 (seq·칸·값은 로그 그대로).
r220_rv1 사례 = main 폴더 build/r220_rv1/runs/round01/<set>/<sha256>/ (220 새 칸이 든 로그).
r02 사례 = lab/runs/round02/<set>/<sha256>/ (237 done 꼴 — DoneKindTest).
rN09b_rv1·rN10b_rv1 사례 = 갈래 N build/<판>/new2/round07/<set>/<sha256>/ · r07 = main lab/runs/round07/.
WER 자식 사례 계획 = _workspace/00_planner/485b_wer-classify.md (WerChildTest) · r485_rv1 = main build/r485_rv1/{n60a,n30a}/round86/pfuzzer/ (줄은 시험 안).
프로세스 사례 계획 = _workspace/00_planner/W02_classify-root.md (ChildProcessTest).
가짜 done 셋 · 0 이 성공인 함수 사례 계획 = _workspace/00_planner/351_fake-done.md (FakeDoneCutTest) · r16 = main lab/runs/round16/.
끝 글 규칙 사례 계획 = _workspace/00_planner/352_end-text.md (EndTextTest) · r16 = main lab/runs/round16/ · r15 = lab/runs/round15/ · AW02c = 갈래 AW build/rAW02c_rv1/runs/round88/ (줄은 시험 안).
멈춤 · 엔진 끝 꼴 사례 계획 = _workspace/00_planner/353a_stop-rules.md (StopRuleTest) · r16 = main lab/runs/round16/ · AV03 = 갈래 AV build/rAV03_rv1/runs/t30/round98/ (줄은 시험 안).
널 읽기 앞 API · 주입 자기 핸들 · 큰 파일 note 사례 계획 = _workspace/00_planner/354_classify-rest.md (NullReadTest · BehaviorReachTest · EndTextTest) · r16 = main lab/runs/round16/ (줄은 시험 안).
가짜 done 둘 · WerFault 띄우기 사례 계획 = _workspace/00_planner/360b_fake-child.md (FakeChildTest) · r17 = main lab/runs/round17/ (줄은 시험 안).
예외 · 끝 글 조각 넷 사례 계획 = _workspace/00_planner/360c_exc-text.md (ExcTextTest) · r17 = main lab/runs/round17/ (줄은 시험 안).
ept_map 사례 계획 = _workspace/00_planner/369d_ept-map.md (EptMapTest) · r18 = main lab/runs/round18/ (줄은 시험 안).
끝 뿌리 셋 사례 계획 = _workspace/00_planner/369e_end-roots.md (EndRootTest) · r18 = main lab/runs/round18/ (줄은 시험 안).
한도 잣대 사례 계획 = _workspace/00_planner/375a_limit-yardstick.md (LogLoopTest test_time_limit_loop) · r19 = main lab/runs/round19/ (줄은 시험 안).
자원 표 · 가상 파일 한도 사례 계획 = _workspace/00_planner/375b_rsrc-vfs.md (RsrcVfsTest) · r19 = main lab/runs/round19/ (줄은 시험 안).
runas · 덤프 누락 사례 계획 = _workspace/00_planner/375c_runas-dump.md (RunasDumpTest) · r19 = main lab/runs/round19/ (줄은 시험 안).
망 · RPC 끝 사례 계획 = _workspace/00_planner/388a_net-walls.md (NetWallTest) · r20 = main lab/runs/round20/ (줄은 시험 안).
창 · 자식 · 끝 글 · WoW64 사례 계획 = _workspace/00_planner/388b_gui-child.md (GuiChildTest) ·
r20 = main lab/runs/round20/ (줄은 시험 안).
끝 · 자식 · 망 사례 계획 = _workspace/00_planner/396a_end-clues.md (EndClueTest) ·
r21 = main lab/runs/round21/ (줄은 시험 안).
망 없는 send 고리 사례 계획 = _workspace/00_planner/403a_send-offline-loop.md (SendOfflineLoopTest) ·
r22 = main lab/runs/round22/ (줄은 시험 안).
x86 벽 말 · 장부만 자식 사례 계획 = _workspace/00_planner/403b_x86-wall-words.md (X86WallWordTest) ·
r22 = main lab/runs/round22/ (줄은 시험 안).
D113 신호 칸 사례 계획 = _workspace/00_planner/W03_d113-grade.md (GradeSignalTest).
가짜 done 꼴 셋 사례 계획 = _workspace/00_planner/W04_done-chain3.md (DoneChainTest).
시간 한도 진행 줄 사례 계획 = _workspace/00_planner/W05_limit-detail.md (LimitDetailTest P1 ~ P4).
예외 끝 꼴 사례 계획 = _workspace/00_planner/X04a_exc-end-shapes.md (ExceptionEndTest X1 ~ X16).
끝 구간 고리 · 자식 시작 실패 · 소켓 기다림 사례 계획 = _workspace/00_planner/X04b_grade-loops.md (GradeLoopTest L1 ~ L12).
r10 손 판정 · 05 정정 사례 계획 = _workspace/00_planner/299_hand-rules.md (HandRuleTest H1 ~ H16) · r10 = main lab/runs/round10/.
r11 손 판정 · 05 정정 사례 계획 = _workspace/00_planner/304_stuck-copy.md (StuckRuleTest S1 ~ S10 · CopyRuleTest C1 ~ C7 · GradeLoopTest P1) · r11 = main lab/runs/round11/.
r12 손 판정 · 05 정정 사례 계획 = _workspace/00_planner/310_epmapper-window.md (WindowEpmapperTest T1 ~ T8 · grade T9 · T10) · r12 = main lab/runs/round12/. 행동 도달 계획 = _workspace/00_planner/311_beh-reach.md (B1 ~ B11).
합친 판 둘째 기회 줄 · AF01 뒤 epmapper · R2 차례 사례 계획 = _workspace/00_planner/307_second-chance-classify.md (SecondChanceTest E1 ~ E4 · StuckRuleTest S11 · CopyRuleTest C8) · r306 rv1 = main build/r306_rv1/runs/round61/.
rX03_rv1 = build/rX03_rv1/runs/round09/ · rY03_rv1·rZ01_rv1 = ../PE_emulator-Y·Z/build/<판>/runs/round09/ · r09 = main lab/runs/round09/.
조용함 논리 줄 사례 계획 = _workspace/00_planner/506_classify-lines.md (QuietLinesTest) · 502 n1 = main build/r502_rv1/n1/round25/pfuzzer/ (줄은 시험 안).
계획 = _workspace/00_planner/216_classify-rules.md "시험 사례 표" ·
       _workspace/00_planner/Q01_classify-rules2.md "시험 사례 표" (셈 부름 안 syscall 줄은 하나 이상 남김) ·
       _workspace/00_planner/237_done-split.md "시험 사례 표" ·
       _workspace/00_planner/312_limit-loops.md (로그 한도 고리 꼴 사례 1 ~ 9) ·
       _workspace/00_planner/318_dump-missing.md (덤프 누락 · CLR · WPF 사례 1 ~ 5) ·
       _workspace/00_planner/320_end-shapes.md (끝 꼴 다섯).
"""

import csv
import json
import os
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_classify  # noqa: E402
from test_round_classify import DIAG_HEAD, RoundCase  # noqa: E402

TID = "0x1008"
SELF = "0xffffffffffffffff"
NTDLL_BASE, NTDLL_SIZE = "0x180000000", "0x267000"

SHA_C1A = "8724f2b346f97cdba0d1aaaea8cc4d10ac5cf58a0b2fdbaf413db48b1ac8243e"
SHA_C1B = "c8d1e82641199aa45358b769c1d8abdf70601bbb0a60cc3aa718b760f28a990b"
SHA_C1C = "481f11e9df0e3b2ad0e86f1aae31f2b900c1dd4241fbe3db89dceadebec6367e"
SHA_C1D = "a958083fd4982697973d1f4a05a8f51b1f5d551a558cfa0097cfb6867fdce3ba"
SHA_C1E = "0d05e81c571aa03f1dde5e8fa40cef98b77e8eca64821ae4efab121983d81de6"
SHA_C2A = "2547138e7138b87794fa01aa287fff646cedc5b486ec855de526a36d0222f846"
SHA_C2B = "3fd1b43c2c06c569cebd4865e4c29aac2088df774aaa00fbd96e34503495eab6"
SHA_C2C = "0087f228aca9f308dcc9e97ba3c8ffd0ea343cfc9451364840479a5bf41164be"
SHA_C3A = "1009a7aebccf69d873c633fc77b3bd280aaffb85b39c834af039b49530acc453"
SHA_C3B = "06b2ed5402bde152e6a296736af6c01380435f1524fca71ec62e13ddd089d488"
SHA_C3C = "313eae524412985a595c5b59041f4d8685df0a0f66739acfc4269e96a3182d71"
SHA_C3D = "005eff830845789c7efb2831a0b41950ee6954e9bcd93baf50de67ad537728b2"
SHA_C4A = "05d10ebd719bf8b9c3a5c125bfe6814b56d113f0891863795f4201a0e9c82b92"
SHA_C4B = "00e2738616878afdd6f4148c9844905bcfadf8397aa767f8554288258b21e450"
SHA_C4C = "9a2dd63089acefcf7fea0501b8dfa25e85536c6b4fbe44681c792abf865d00bc"
SHA_C6 = "122789db14d04b78b14c224259ab48f0489e98aa5255fd5bd6dff5c0be241b2f"
SHA_Q1 = "0170c6a860c530c4bb9ee260c66bcf29d0fdf32c4297255f60c1785cdd1f2309"
SHA_Q2 = "01a08d8ba1a43dd9cc653b4cf05412a85c4a19f8d9ca5b9acc4edbc27c26d67e"
SHA_Q3 = "1153b99ea7a217692d63ef2c95b61f9b781862793ed5cdff3f53f0b43d9c8ccc"
SHA_D1A = "01022a39de48878b50c4f29f34b6321695bf96514f74f00c79d4e8fcd59c2ab8"
SHA_D1B = "4376f6c5bd63c9472dc1575b26f70cc2320682a47881e1a9283904bcdec43fd8"
SHA_D2 = "9a5d0a5d689ed35b6bf495e8a4b1ed56d3e006adf2efa9163dbcf6620207bed2"
SHA_D3A = "e1a85ec01a3bab88862e2ca85865f5e44feb2ac38f091bfe779a80a3bdc2f288"
SHA_D3B = "7fa2fc01e7d5cdef204fc0472857aee6bef14ca623b7c940b1402a08d7c49ef7"
SHA_D4A = "2879f277aa73231e30176a90fd56aaedc547fb4a6dfb8a7476034b8dba4ad867"
SHA_D4B = "16b60e42b715e1d25e7ba63fa854d33f4b6654bdf542fd778d696c5a92a676d9"
SHA_D5A = "5247114ccf0d0218696ec6d9d7730296ce10707f6fc0d1db610d56890edef42e"
SHA_D5B = "e4224d18c3c96826e6f4240893fac02c8a1ff335ce92614fc8744369594dd468"
SHA_D6 = "85cad4100179509f0ba98ce216277f22b92fea02699361e65224f1b6d1369c56"
SHA_D7 = "842cd640dae0c4eae792cfa2057774bbef7ccfe94cc8bcf3b189dbc03370e2d2"
SHA_D8 = "14c2fb8615605b1cf4477250007701c7ec47da6e898540fe719d09c28525031c"
SHA_D10 = "41704dfabff024f09a49ed5289365d380340885e58648f0bd894acf9baac421c"
SHA_D11 = "16885037343ccdf6f1f2061fc769c27ec3333918a2d95c7d7b7d176818c056a0"
SHA_N1 = "000226b0dd37c7b7b1fdefd368d876eae982123cbdb7c93511a34c8be140d6d3"
SHA_N2 = "1c895c5064386ac71d185a3c251ee8f864debbd315670a9c3927eb5631fa1991"
SHA_N4A = "013e39a52193c8f22a468745c50f20b5fa5cd23c4b51fd7d6c045f91fdce383e"
SHA_N4B = "0780aef80d438099e6a76a2d027f2a5246b6ce9649b8f2946ee9f13fe13402de"
SHA_K1 = "89f5252b5f15566a079ae6c94659bd7012620a423ad01dcf1ec2d5555b09f4c4"
SHA_K2 = "0a7e0062cd193029446d8a58d68f130af70fb064c64304e36a61d4b724420627"
SHA_K3 = "d8f771ca3bf96dadb24767603acf01255c2b3bc509c9d7faf463edc388dbcd99"
SHA_K4 = SHA_D2                          # r02 9a5d0a5d689e (r01 사례와 같은 샘플)
SHA_K5 = "eb037c65e6030c6fc8b9d3250caadacf01b1f4c7212ebfe248c77eae22688d30"
SPUTN = "MSVCP140.dll!?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z"

META_EXIT0 = {"exit_code": 0, "signal": None, "timed_out": False}
META_EXIT1 = {"exit_code": 1, "signal": None, "timed_out": False}
META_LOG = {"exit_code": None, "signal": 25, "timed_out": False}
META_TIME = {"exit_code": None, "signal": 9, "timed_out": True}
# r442a 011c24bce46c seq 16391 NtCreateUserProcess args (args[6] 0x604 — WER 띄우기, 443a · D79)
R442A_WER_ARGS = ("0x7fbfcb78", "0x7fbfcba8", "0x2000000", "0x2000000", "0x0", "0x0", "0x604",
                  "0x7ffa00000001", "0x197eb0", "0x7fbfccf0", "0x7fbfd480")


def jsonl(events):
    """seq 를 담은 사전 → JSON 줄 (bytes) — numbered 와 달리 seq 를 로그 그대로 둔다."""
    return "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events).encode("utf-8")


def ids(tid):
    """pid·tid 칸 (tid 없으면 빈 사전 — 커널 쪽 줄)."""
    return {"pid": "0x1004", "tid": tid} if tid else {}


def start(sha, seq=0):
    """run_start — 상자 안 exe 경로."""
    return {"seq": seq, "ev": "run_start", "exe": f"/sample/{sha}.exe"}


def imap(seq, name, base, size, tid=TID):
    """image_map 한 줄."""
    return dict({"seq": seq, "ev": "image_map"}, **ids(tid), fn="NtMapViewOfSection", name=name, base=base, size=size)


def ntdll(seq=6):
    """ntdll image_map (커널 쪽 줄)."""
    return dict(imap(seq, "ntdll.dll", NTDLL_BASE, NTDLL_SIZE, tid=None), fn="MmMapViewOfSectionEx")


def sc(seq, name, args, status="0x00000000", by="team", reason=None, tid=TID):
    """syscall 한 줄 (team_reason 은 있을 때만)."""
    event = dict({"seq": seq, "ev": "syscall"}, **ids(tid), num="0x1", name=name, args=list(args), status=status, by=by)
    if reason is not None:
        event["team_reason"] = reason
    return event


def call(seq, fn, caller="exe", callee="sys", chain=None, tid=TID):
    """api_call 한 줄 (chain 은 있을 때만)."""
    event = dict({"seq": seq, "ev": "api_call"}, **ids(tid), fn=fn, to="0x1")
    if chain is not None:
        event["chain"] = chain
    event.update(caller=caller, callee=callee, args=["0x0"])
    return event


def ret(seq, of, fn, rax, tid=TID):
    """api_ret 한 줄."""
    return dict({"seq": seq, "ev": "api_ret"}, **ids(tid), call=of, fn=fn, rax=rax)


def entry(seq, addr, tid=TID):
    """entry 한 줄."""
    return dict({"seq": seq, "ev": "entry"}, **ids(tid), addr=addr)


def halt(seq, reason, rip, tid=TID, rsp="0x7fbff020", rcx=None):
    """stop 한 줄 (rcx 는 있을 때만 rsp 뒤 — Src/EventLog.cpp:194-205)."""
    event = dict({"seq": seq, "ev": "stop"}, **ids(tid), reason=reason, rip=rip, rsp=rsp)
    if rcx is not None:
        event["rcx"] = rcx
    return event


def named(event, **fields):
    """syscall 줄에 220 새 칸을 args 뒤·status 앞에 넣는다 (로그 칸 차례 — Src/EventLog.cpp:236-283)."""
    out = {}
    for key, value in event.items():
        out[key] = value
        if key == "args":
            out.update(fields)
    return out


def finish(seq, status=None, code=0, tid=TID):
    """process_exit (status 있을 때) + run_end."""
    tail = [dict({"seq": seq, "ev": "process_exit"}, **ids(tid), status=status)] if status is not None else []
    return tail + [dict({"seq": seq + len(tail), "ev": "run_end"}, **ids(tid), exit=code)]


def stderr_init(sha, status):
    """표준 오류 단계 줄 `ntdll init failed: <exe> status=…` (Src/main.cpp:221)."""
    return f"ntdll init failed: /sample/{sha}.exe status={status}\n"


def c2a_events():
    """r01 2547138e7138 seq 297 ~ 324 — CreateFileA → 기본 대답 → rax -1 → exit(0x65)."""
    exe = f"{SHA_C2A}.exe"
    return ([start(SHA_C2A), call(297, "kernel32.dll!CreateFileA"),
             call(298, "kernelbase.dll!CreateFileA", chain=297),
             sc(299, "NtCreateFile", ["0x7fbff9d0", "0x80100080"], by="default", reason="create_options_unsupported"),
             ret(300, 297, "kernel32.dll!CreateFileA", SELF), ret(301, 270, f"{exe}+0x96a0", "0x65"),
             call(302, "MSVCRT.dll!exit"), call(303, f"{exe}+0x1f00", caller="sys", callee="exe"),
             ret(304, 303, f"{exe}+0x1f00", "0x0"), call(307, f"{exe}+0x1010", caller="sys", callee="exe"),
             call(308, "MSVCRT.dll!fflush", caller="sys", chain=307), ret(309, 307, f"{exe}+0x1010", "0x0"),
             sc(310, "NtTerminateProcess", ["0x0", "0x65"]), sc(322, "NtTerminateProcess", [SELF, "0x65"])]
            + finish(323, "0x00000065"))


def c2b_events():
    """r01 3fd1b43c2c06 seq 213 · 3563 ~ 3698 — 자식 프로세스 기본 대답 (부름 밖) → NtClose(0) 0xc0000008 → exit(0)."""
    return ([start(SHA_C2B), entry(213, "0x140001140"),
             sc(3563, "NtCreateUserProcess", ["0x7fbee868"], by="default", reason="process_attribute_unsupported"),
             sc(3665, "NtClose", ["0x0"], status="0xc0000008", by="service"), call(3666, "MSVCRT.dll!exit"),
             sc(3683, "NtTerminateProcess", ["0x0", "0x0"]), call(3688, "ntdll.dll!RtlEnterCriticalSection"),
             ret(3689, 3688, "ntdll.dll!RtlEnterCriticalSection", "0x0"),
             sc(3696, "NtTerminateProcess", [SELF, "0x0"])] + finish(3697, "0x00000000"))


def c1b_events():
    """r01 c8d1e8264119 seq 288 ~ 307 — 하드 에러 0xd0000144 뒤 끝 (종료 3)."""
    return [start(SHA_C1B),
            sc(288, "NtQueryInformationProcess", [SELF, "0x0"], by="default",
               reason="process_extended_basic_information_unsupported"),
            sc(291, "NtRaiseHardError", ["0xd0000144", "0x4"], by="default", reason="hard_error_dialog_unsupported"),
            sc(293, "NtTerminateProcess", ["0x0", "0x3"]),
            sc(305, "NtTerminateProcess", [SELF, "0x3"])] + finish(306, "0x00000003")


def d6_events():
    """r01 85cad4100179 seq 207 · 344 ~ 543 — LoadLibraryExA 가 ole32 를 올렸다 내림 → 하드 에러 0xd0000144 → 끝."""
    return [start(SHA_D6), entry(207, "0x140001300"), call(344, "kernel32.dll!LoadLibraryExA"),
            imap(349, "ole32.dll", "0x7fffff820000", "0x19a000"),
            sc(498, "NtUnmapViewOfSection", [SELF, "0x7fffff820000", "0x7fbff898", "0x0"], by="service"),
            ret(500, 344, "kernel32.dll!LoadLibraryExA", "0x0"), call(513, "kernel32.dll!RaiseException"),
            sc(539, "NtRaiseHardError", ["0xd0000144", "0x4", "0x0", "0x7fbfedf0", "0x1", "0x7fbfed80"], by="default",
               reason="hard_error_dialog_unsupported"),
            sc(541, "NtTerminateProcess", [SELF, "0xc06d007e", "0x0", "0x0"])] + finish(542, "0xc06d007e")


def sleep_rounds(sha, first, rounds, sleeps):
    """r01 122789db14d0 seq 328 ~ 338 한 바퀴 (exe 부름 · CreateFileA 기본 대답 · Sleep×sleeps) 를 되풀이."""
    exe, events, seq = f"{sha}.exe+0x1704", [], first
    for _ in range(rounds):
        events += [call(seq, exe, callee="exe"), call(seq + 1, "kernel32.dll!CreateFileA"),
                   call(seq + 2, "kernelbase.dll!CreateFileA", chain=seq + 1),
                   sc(seq + 3, "NtCreateFile", ["0x7fbffbe0"], by="default", reason="create_options_unsupported"),
                   ret(seq + 4, seq + 1, "kernel32.dll!CreateFileA", SELF), ret(seq + 5, seq, exe, "0x0")]
        seq += 6
        for _ in range(sleeps):
            events += [call(seq, "kernel32.dll!Sleep"), call(seq + 1, "kernelbase.dll!Sleep", chain=seq),
                       call(seq + 2, "kernelbase.dll!SleepEx", chain=seq),
                       sc(seq + 3, "NtDelayExecution", ["0x0", "0x7fbffe00"]), ret(seq + 4, seq, "kernel32.dll!Sleep", "0x0")]
            seq += 5
    return events


class CaseTest(RoundCase):
    """사례 도우미 — 가짜 회차 폴더에 줄인 로그를 쓰고 한 줄을 분류한다."""

    def run_case(self, sha, set_name, events, meta, stderr="", diag=""):
        path = self.sample([], meta=meta, raw=jsonl(events), set_name=set_name, sha=sha, stderr=stderr, diag=diag)
        return round_classify.classify_sample(path)


class ImageRejectTest(CaseTest):
    """이미지 거절 이유 줄의 세부 말과 없는 이유 경계를 확인한다."""

    def test_image_reject(self):
        # r322 e413a5ae148e seq 0 ~ 6 — test.exe 끝 1 바이트 자름 [추측] 도구 규칙
        for reason, detail in (("18", "last_section_past_file"), ("13", "section_raw_overflow"),
                               (None, None), ("14", None)):
            with self.subTest(reason=reason):
                sha = ("e413a5ae148e" + (reason or "00")).ljust(64, "0")
                events = [start(sha),
                          {"seq": 1, "ev": "phase", "fn": "MmCreateSpecialImageSection", "status": "0x00000000"},
                          {"seq": 2, "ev": "phase", "fn": "PsLocateSystemDlls", "status": "0x00000000"},
                          {"seq": 3, "ev": "phase", "fn": "PspInitializeSystemDlls", "status": "0x00000000"},
                          {"seq": 4, "ev": "phase", "fn": "MmCreateSpecialImageSection", "status": "0xc000007b"},
                          {"seq": 5, "ev": "phase", "fn": "NtCreateUserProcess", "status": "0xc000007b"},
                          {"seq": 6, "ev": "run_end", "exit": 1}]
                diag = (DIAG_HEAD + "ERROR pe_emulator - MiParseImageSectionHeaders "
                        + f"reason=0x{reason} status=0xc000007b\n") if reason else ""
                row = self.run_case(sha, "normal", events, META_EXIT1,
                                    stderr="process create failed: /sample/trunc.exe status=0xc000007b\n", diag=diag)
                expected = "load → engine_failed → 0xc000007b"
                self.assertEqual(row["candidate"], expected + (" → " + detail if detail else ""))
                if reason == "18":
                    self.assertIn("0x18", row["note"])


class LogLoopTest(CaseTest):
    """계획 = _workspace/00_planner/312_limit-loops.md — 사례 1 ~ 9, [추측] 도구 규칙."""

    words = {"pipe_default_loop", "default_share_loop", "connect_offline_retry",
             "std_output_loop", "api_only_loop", "qpc_busy_loop"}

    def repeated(self, prefix, cycle, count=None):
        """대표 한 바퀴의 호출 연결과 seq 간격을 보존해 창을 채운다."""
        events = [start(prefix.ljust(64, "0")), ntdll(), entry(178, "0x140001000")]
        count = count if count is not None else round_classify.NET_TAIL_LINES // len(cycle) + 1
        step = cycle[-1]["seq"] - cycle[0]["seq"] + 1
        for i in range(count):
            for event in cycle:
                copy = dict(event)
                for key in ("seq", "call", "chain"):
                    if key in copy:
                        copy[key] += i * step
                events.append(copy)
        return events

    def limit_case(self, prefix, events, meta=META_LOG, set_name="malware"):
        """분류기 입구에서 로그·시간 한도 후보를 얻는다."""
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):
            return self.run_case(prefix.ljust(64, "0"), set_name, events, meta)

    def check_note(self, row, events):
        """시험에 넣은 마지막 창에서 각 수를 직접 세어 note 를 확인한다."""
        tail = events[-round_classify.NET_TAIL_LINES:]
        syscalls = [e for e in tail if e.get("ev") == "syscall"]
        defaults = [e for e in syscalls if e.get("by") == "default"]
        pipes = [e for e in defaults if e.get("name") == "NtCreateFile"
                 and e.get("obj_name", "").casefold().startswith("\\??\\pipe\\")]
        connects = [e for e in syscalls if e.get("by") != "default"
                    and e.get("name") == "NtDeviceIoControlFile" and int(e["args"][5], 16) & 0xffffffff
                    in (round_classify.AFD_CONNECT_CODE, round_classify.CONNECT_EX_CODE)
                    and int(e["status"], 16) == round_classify.CONNECT_EX_STATUS]
        writes = [e for e in syscalls if e.get("by") != "default" and e.get("name") == "NtWriteFile"
                  and int(e["status"], 16) < 0x80000000]
        qpc = [e for e in syscalls if e.get("by") != "default" and e.get("name") == "NtQueryPerformanceCounter"]
        note = (f"끝 {round_classify.NET_TAIL_LINES} 줄 syscall {len(syscalls)} · 기본 대답 {len(defaults)}"
                f" (파이프 열기 {len(pipes)}) · 접속 실패 {len(connects)} · 쓰기 {len(writes)} · QPC {len(qpc)} [추측]")
        self.assertIn(note, row["note"])

    def tick_cycle(self):
        """r12 1cf56da38e5f seq 293994 ~ 293995 [추측] 도구 규칙."""
        return [call(293994, "kernel32.dll!GetTickCount"),
                ret(293995, 293994, "kernel32.dll!GetTickCount", "0x989680")]

    def pipe_cycle(self):
        """r12 122789db14d0 seq 229669 ~ 229675 [추측] 도구 규칙."""
        return [named(sc(229669, "NtCreateFile", ["0x7fbffbe0", "0x80100080", "0x7fbffc68", "0x7fbffc10",
                        "0x0", "0x80", "0x3", "0x1", "0x25900020060", "0x0", "0x7fff00000000"],
                        by="default", reason="path_prefix_unsupported"),
                      obj_root="0x0", obj_name="\\??\\pipe\\MSSE-3020-server", obj_attr="0x40"),
                call(229670, "kernel32.dll!Sleep"), call(229671, "kernelbase.dll!Sleep", chain=229670),
                call(229672, "kernelbase.dll!SleepEx", chain=229670),
                sc(229673, "NtDelayExecution", ["0x0", "0x7fbffe00", "0x25996d00d20", "0x0"]),
                ret(229675, 229670, "kernel32.dll!Sleep", "0x0")]

    def test_pipe_default_loop(self):
        """파이프 기본 대답이 먼저이며 문턱 바로 아래는 붙지 않는다."""
        events = self.repeated("122789db14d0", self.pipe_cycle())
        row = self.limit_case("122789db14d0", events)
        self.assertEqual("entry → log_limit → NtCreateFile → pipe_default_loop", row["candidate"])
        self.check_note(row, events)
        with self.subTest(pipe="below"):
            cycle = [self.pipe_cycle()[-2]]
            events = self.repeated("122789db14d01", cycle)
            for i in range(round_classify.LOOP_PIPE_MIN - 1):
                events[-i - 1] = dict(self.pipe_cycle()[0], seq=events[-i - 1]["seq"])
            row = self.limit_case("122789db14d01", events)
            self.assertNotIn("pipe_default_loop", row["candidate"])
            self.assertNotIn("default_share_loop", row["candidate"])

    def share_cycle(self):
        """r12 184cca474e61 seq 240294 ~ 240307 [추측] 도구 규칙."""
        cycle = [sc(240294, "NtQueryInformationProcess", [SELF, "0x3", "0x7ecff4a0", "0x70", "0x0"],
                    by="default", reason="unsupported_process_info_class")]
        for i in range(3):
            s = 240295 + 4 * i
            cycle += [call(s, "kernel32.dll!QueryPerformanceCounter", tid="0x102c"),
                      call(s + 1, "ntdll.dll!RtlQueryPerformanceCounter", chain=s, tid="0x102c"),
                      sc(s + 2, "NtQueryPerformanceCounter", ["0x7ecff3a0", "0x0", "0x0", "0xfffffffffffffffe"]),
                      ret(s + 3, s, "kernel32.dll!QueryPerformanceCounter", "0x1", tid="0x102c")]
        for i in range(2):
            s = 240307 + 4 * i
            cycle += [call(s, "kernel32.dll!SwitchToThread"),
                      call(s + 1, "kernelbase.dll!SwitchToThread", chain=s),
                      sc(s + 2, "NtDelayExecution", ["0x0", "0x7ecff3c0", "0x7ecff8b0", "0x1546"]),
                      ret(s + 3, s, "kernel32.dll!SwitchToThread", "0x1")]
        return [on("0x1004", e, "0x102c") for e in cycle]

    def test_default_share_loop(self):
        """기본 대답 비율의 위·아래를 확인한다."""
        events = self.repeated("184cca474e61", self.share_cycle())
        row = self.limit_case("184cca474e61", events, set_name="normal")
        self.assertEqual("entry → log_limit → NtQueryInformationProcess → default_share_loop", row["candidate"])
        self.check_note(row, events)
        with self.subTest(share="below"):
            events = self.repeated("184cca474e611", [self.share_cycle()[-2]])
            n = int(round_classify.LOOP_DEFAULT_SHARE * round_classify.NET_TAIL_LINES) - 1
            for i in range(n):
                events[-i - 1] = dict(self.share_cycle()[0], seq=events[-i - 1]["seq"])
            tail = events[-round_classify.NET_TAIL_LINES:]
            share = sum(e.get("by") == "default" for e in tail) / len(tail)
            self.assertLess(share, round_classify.LOOP_DEFAULT_SHARE)
            row = self.limit_case("184cca474e611", events, set_name="normal")
            self.assertNotIn("default_share_loop", row["candidate"])

    def test_connect_offline_retry(self):
        """r12 22106b08485b seq 275962 ~ 278960 [추측] 도구 규칙."""
        cycle = [call(275962, "kernel32.dll!SetWaitableTimer", tid="0x1010"),
                 call(275963, "kernelbase.dll!SetWaitableTimer", chain=275962, tid="0x1010"),
                 sc(275964, "NtSetTimerEx", ["0xdc", "0x0", "0x7f7ffcc0", "0x30"], tid="0x1010"),
                 ret(275965, 275962, "kernel32.dll!SetWaitableTimer", "0x1", tid="0x1010"),
                 call(275966, "ntdll.dll!NtWaitForSingleObject", tid="0x1010"),
                 sc(275967, "NtWaitForSingleObject", ["0xdc", "0x0", "0x0", "0x0"], tid="0x1010"),
                 ret(275968, 275966, "ntdll.dll!NtWaitForSingleObject", "0x0", tid="0x1010")]
        events = self.repeated("22106b08485b", cycle)
        events.append(sc(events[-1]["seq"] + 1, "NtDeviceIoControlFile",
                         ["0x180", "0x0", "0x0", "0xc00007e868", "0xc00007e868", "0x259000120c7",
                          "0x7fbffc78", "0x2590000001a", "0x0", "0x0"], "0xc000023c"))
        row = self.limit_case("22106b08485b", events)
        self.assertEqual("entry → log_limit → NtDeviceIoControlFile → connect_offline_retry", row["candidate"])
        self.check_note(row, events)
        self.assertIn("접속 실패 1", row["note"])

    def write_cycle(self):
        """r12 0143eaccaacd seq 252506 ~ 252512 [추측] 도구 규칙."""
        return [call(252506, "kernel32.dll!GetStdHandle"),
                call(252507, "kernelbase.dll!GetStdHandle", chain=252506),
                ret(252508, 252506, "kernel32.dll!GetStdHandle", "0xc"),
                call(252509, "kernel32.dll!WriteFile"), call(252510, "kernelbase.dll!WriteFile", chain=252509),
                sc(252511, "NtWriteFile", ["0xc", "0x0", "0x0", "0x0", "0x7fbffd40", "0xc000126bcc", "0x4", "0x0", "0x0"]),
                ret(252512, 252509, "kernel32.dll!WriteFile", "0x1")]

    def test_std_output_loop(self):
        """쓰기 문턱 위와 바로 아래를 확인한다."""
        # 로그 한도로 마지막 바퀴는 GetStdHandle 반환에서 잘린다 (끝 1000 줄 최다 이름 지킴).
        events = self.repeated("0143eaccaacd", self.write_cycle())[:-4]
        row = self.limit_case("0143eaccaacd", events)
        self.assertEqual("entry → log_limit → GetStdHandle → std_output_loop", row["candidate"])
        self.check_note(row, events)
        with self.subTest(write="below"):
            events = self.repeated("0143eaccaacd1", [sc(252506, "NtClose", ["0x180", "0x10", "0x0", "0x2"])])
            for i in range(round_classify.LOOP_WRITE_MIN - 1):
                events[-i - 1] = dict(self.write_cycle()[-2], seq=events[-i - 1]["seq"])
            row = self.limit_case("0143eaccaacd1", events)
            self.assertNotIn(row["candidate"].split(round_classify.ARROW)[-1], self.words)

    def test_api_only_loop(self):
        """r12 1cf56da38e5f seq 293994 · 0638be794bcc seq 252547 ~ 252551 [추측] 도구 규칙."""
        internet = [call(252547, "SHLWAPI.dll!StrCmpCA"),
                    call(252548, "kernelbase.dll!StrCmpCA", chain=252547),
                    ret(252549, 252547, "SHLWAPI.dll!StrCmpCA", "0x0"),
                    call(252550, "wininet.dll!InternetOpenW"),
                    ret(252551, 252550, "wininet.dll!InternetOpenW", "0x0")]
        for prefix, cycle, detail in (("1cf56da38e5f", self.tick_cycle(), "GetTickCount"),
                                      ("0638be794bcc", internet, "InternetOpenW")):
            with self.subTest(prefix=prefix):
                events = self.repeated(prefix, cycle)
                row = self.limit_case(prefix, events)
                self.assertEqual(f"entry → log_limit → {detail} → api_only_loop", row["candidate"])
                self.check_note(row, events)

    def test_qpc_busy_loop(self):
        """r12 7c04168c29f6 seq 235069 ~ 235072 [추측] 도구 규칙."""
        cycle = [call(235069, "kernel32.dll!QueryPerformanceCounter"),
                 call(235070, "ntdll.dll!RtlQueryPerformanceCounter", chain=235069),
                 sc(235071, "NtQueryPerformanceCounter", ["0x7fbff5e0", "0x0", "0x0", "0xfce5fd70"]),
                 ret(235072, 235069, "kernel32.dll!QueryPerformanceCounter", "0x1")]
        events = self.repeated("7c04168c29f6", cycle)
        row = self.limit_case("7c04168c29f6", events)
        self.assertEqual("entry → log_limit → NtQueryPerformanceCounter → qpc_busy_loop", row["candidate"])
        self.check_note(row, events)

    def test_no_loop_word(self):
        """r12 009ee3f5c336 seq 263489 ~ 266487 [추측] 도구 규칙."""
        cycle = [call(263489, "kernel32.dll!WaitForSingleObject", tid="0x1010"),
                 sc(263490, "NtWaitForSingleObject", ["0xb4", "0x0", "0x0", "0x0"], tid="0x1010"),
                 sc(263491, "NtSetTimerEx", ["0xb4", "0x0", "0x7f7ffaa0", "0x30"]),
                 sc(263492, "NtClose", ["0x28c", "0x10", "0x0", "0x2"], tid="0x1020")]
        events = self.repeated("009ee3f5c336", cycle)
        for i in range(0, len(events) - 3, 100):
            e = events[i + 3]
            events[i + 3] = sc(e["seq"], "NtNotifyChangeKey", ["0x250", "0x248", "0x0", "0x0", "0x7fffffc4f3c0",
                              "0x10000004", "0x1", "0x0", "0x0", "0x1"], by="default",
                              reason="registry_notification_engine_unsupported", tid="0x1024")
            events[i + 4] = sc(events[i + 4]["seq"], "NtQueryPerformanceCounter", ["0x7fbff5e0", "0x0"])
        row = self.limit_case("009ee3f5c336", events)
        self.assertNotIn(row["candidate"].split(round_classify.ARROW)[-1], self.words)
        self.assertNotIn(f"끝 {round_classify.NET_TAIL_LINES} 줄 syscall", row["note"])

    def test_loop_guards(self):
        """짧은 창·기존 한도 조각은 새 고리 말보다 우선이고 시간 한도도 같은 고리 말을 붙인다."""
        # r12 1cf56da38e5f seq 293994 · 090df03cf728 epmapper [추측] 도구 규칙
        events = self.repeated("1cf56da38e5f", self.tick_cycle())[:round_classify.NET_TAIL_LINES - 1]
        self.assertEqual(round_classify.NET_TAIL_LINES - 1, len(events))
        with self.subTest(guard="short"):
            row = self.limit_case("1cf56da38e5f", events)
            self.assertNotIn("api_only_loop", row["candidate"])
            self.assertNotIn(f"끝 {round_classify.NET_TAIL_LINES} 줄 syscall", row["note"])
        with self.subTest(guard="time"):
            events = self.repeated("1cf56da38e5f1", self.tick_cycle())
            row = self.limit_case("1cf56da38e5f1", events, META_TIME)
            # 375a — 시간 한도도 같은 고리 잣대 (05 374 ①)
            self.assertEqual("entry → time_limit → GetTickCount → api_only_loop", row["candidate"])
            self.check_note(row, events)
        with self.subTest(guard="epmapper"):
            events = WindowEpmapperTest.loop_events(self, "090df03cf728", round_classify.EPMAPPER_RETRY_MIN)
            filler = self.repeated("090df03cf728", self.tick_cycle())[3:]
            events += filler[:round_classify.NET_TAIL_LINES - len(events)]
            row = self.limit_case("090df03cf728", events)
            self.assertEqual("entry → log_limit → NtAlpcConnectPort → epmapper_retry", row["candidate"])
            self.assertNotIn(f"끝 {round_classify.NET_TAIL_LINES} 줄 syscall", row["note"])

    def test_time_limit_loop(self):
        """시간 한도도 충분한 끝 창에서 접속 재시도 고리를 붙인다."""
        # r19 0caa6f5d1fe6 seq 4050653 ~ 4050686 · 05 374 ① [추측] 도구 규칙
        cycle = [call(4050653, "WS2_32.dll!connect"),
                 sc(4050654, "NtDeviceIoControlFile",
                    ["0xc4", "0xc0", "0x0", "0x0", "0x7fbfee28", "0x12007", "0x7fbfee40", "0x28", "0x0", "0x0"],
                    "0xc000023c"),
                 named(sc(4050655, "NtCreateFile",
                          ["0x7fbfe560", "0x3", "0x7fbfe588", "0x7fbfe568", "0x0", "0x80", "0x3", "0x3",
                           "0x0", "0x0", "0x0"], "0xc0000034"),
                       obj_root="0x0", obj_name="\\Device\\RasAcd", obj_attr="0x40"),
                 ret(4050656, 4050653, "WS2_32.dll!connect", "0xffffffff"),
                 call(4050657, "kernel32.dll!Sleep"),
                 call(4050658, "kernelbase.dll!Sleep", chain=4050657),
                 call(4050659, "kernelbase.dll!SleepEx", chain=4050657),
                 sc(4050660, "NtDelayExecution", ["0x0", "0x7fbff110", "0x7fbfe4f8", "0x0"]),
                 ret(4050661, 4050657, "kernel32.dll!Sleep", "0x0")]
        events = self.repeated("0caa6f5d1fe6", cycle)
        row = self.limit_case("0caa6f5d1fe6", events, META_TIME)
        self.assertEqual("entry → time_limit → NtDeviceIoControlFile → connect_offline_retry", row["candidate"])
        self.check_note(row, events)
        with self.subTest(window="short"):
            events = self.repeated("0caa6f5d1fe61", cycle)[:round_classify.NET_TAIL_LINES - 1]
            self.assertEqual(round_classify.NET_TAIL_LINES - 1, len(events))
            row = self.limit_case("0caa6f5d1fe61", events, META_TIME)
            self.assertEqual("entry → time_limit → NtCreateFile", row["candidate"])
            self.assertNotIn(f"끝 {round_classify.NET_TAIL_LINES} 줄 syscall", row["note"])

    def child_cycle(self):
        """r12 56501cd9abec seq 253673 ~ [추측] 도구 규칙."""
        return [named(sc(253673, "NtQueryAttributesFile", ["0x7fbfef18", "0x7fbfef48", "0x0", "0x0"], "0xc000003a"),
                      obj_root="0x0", obj_name="\\??\\C:\\Users\\acl11\\Desktop\\%SystemRoot%\\system32\\mswsock.dll",
                      obj_attr="0x840"),
                sc(253674, "NtQueryVirtualMemory", [SELF, "0x259dcab0000", "0x3", "0x7fbff648", "0x30", "0x0"],
                   by="default", reason="region_commit_charge_unavailable"),
                sc(253675, "NtClose", ["0x2b4", "0x1", "0x25996cb07e0", "0x4"]),
                sc(253676, "NtOpenThreadToken", ["0xfffffffffffffffe", "0x2001c", "0x0", "0x7fbff3e0"], "0xc000007c")]

    def test_child_loop(self):
        """루트가 정상 종료한 뒤 자식의 한도에도 실행 전체 창을 쓴다."""
        # r12 56501cd9abec seq 178 ~ 4412 · 253673 ~ [추측] 도구 규칙
        prefix = "56501cd9abec"
        sha = prefix.ljust(64, "0")
        events = [start(sha), entry(178, "0x7ff61a3eedc0"),
                  child_map(3991, sha + ".exe", "0x2d24000", "0x1020"),
                  child_map(3992, "ntdll.dll", NTDLL_SIZE, "0x1020"), child_made(3996, "0x1020", "0x1024"),
                  on("0x1020", entry(4215, "0x7ff61a3eedc0"), "0x1024"),
                  sc(4411, "NtTerminateProcess", [SELF, "0x0"]),
                  {"seq": 4412, "ev": "process_exit", "pid": "0x1004", "tid": TID, "status": "0x00000000"}]
        events += [on("0x1020", e, "0x1024") for e in self.repeated(prefix, self.child_cycle())[3:]]
        row = self.limit_case(prefix, events)
        self.assertEqual("done", row["candidate"])
        self.assertEqual("entry → log_limit → NtQueryVirtualMemory → default_share_loop", row["child_end"])


class FakeDoneTest(CaseTest):
    """정정 1 · 정정 2 · D77 ① — 가짜 done 사슬 (규칙 6a · 6b · 6c · 6)."""

    def test_c1a_user32_then_mutex(self):
        # r01 8724f2b346f9 seq 520 ~ 836 — 정정 1 (user32 실패 뒤 다른 스레드 CreateMutexW 기본 대답 → 0 으로 끝)
        events = [start(SHA_C1A), call(520, "kernel32.dll!LoadLibraryA"),
                  call(521, "kernelbase.dll!LoadLibraryA", chain=520),
                  imap(525, "user32.dll", "0x7fffff890000", "0x1cf000"),
                  imap(535, "win32u.dll", "0x7fffff860000", "0x27000"),
                  sc(599, "NtQueryLicenseValue", ["0x7fbff0a0"], by="default", reason="license_store_unconfigured"),
                  sc(641, "NtUnmapViewOfSection", [SELF, "0x7fffff860000"], by="service"),
                  sc(656, "NtUnmapViewOfSection", [SELF, "0x7fffff890000"], by="service"),
                  ret(658, 520, "kernel32.dll!LoadLibraryA", "0x0"),
                  sc(814, "NtSetInformationThread", ["0xfffffffffffffffe", "0x39"], by="default",
                     reason="unsupported_thread_info_class", tid="0x100c"),
                  call(822, "kernel32.dll!CreateMutexW", caller="anon", tid="0x100c"),
                  sc(831, "NtCreateMutant", ["0x7f9ffd70", "0x1f0001"], by="default",
                     reason="object_name_syntax_unverified", tid="0x100c"),
                  ret(832, 822, "kernel32.dll!CreateMutexW", "0x0", tid="0x100c"),
                  call(833, "ntdll.dll!NtTerminateProcess", caller="anon", tid="0x100c"),
                  sc(834, "NtTerminateProcess", [SELF, "0x0"], tid="0x100c")] + finish(835, "0x00000000", tid="0x100c")
        row = self.run_case(SHA_C1A, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateMutant")
        self.assertEqual(row["end_seq"], 831)
        self.assertIn("CreateMutexW", row["note"])
        self.assertIn("앞서 LoadLibrary 실패 user32.dll seq 520", row["note"])

    def test_c1b_hard_error_exit_3(self):
        # r01 c8d1e8264119 seq 288 ~ 307 — 정정 1 (하드 에러 0xd0000144 뒤 끝, 종료 3)
        row = self.run_case(SHA_C1B, "normal", c1b_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144")
        self.assertEqual(row["end_seq"], 291)
        self.assertIn("seq 291", row["note"])

    def test_c1c_open_event_exit_status(self):
        # r01 481f11e9df0e seq 311 ~ 322 — 정정 1 (NtOpenEvent 기본 대답 rax 0 → 스스로 ExitProcess(0xc0000008))
        exe = f"{SHA_C1C}.exe"
        events = [start(SHA_C1C), call(311, "ntdll.dll!NtOpenEvent"),
                  sc(312, "NtOpenEvent", ["0x7fbffea0", "0x1f0003"], by="default", reason="object_name_syntax_unverified"),
                  ret(313, 311, "ntdll.dll!NtOpenEvent", "0x0"), ret(315, 307, f"{exe}+0x4a70", "0xc0000008"),
                  call(317, "kernel32.dll!ExitProcess"), sc(318, "NtTerminateProcess", ["0x0", "0xc0000008"]),
                  sc(320, "NtTerminateProcess", [SELF, "0xc0000008"])] + finish(321, "0xc0000008")
        row = self.run_case(SHA_C1C, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenEvent")
        self.assertIn("0xc0000008", row["note"])

    def test_c1d_rax_matches_exit_status(self):
        # r01 a958083fd498 seq 432 ~ 447 — 정정 1 (rax = 종료 status 인 CsrServerInitialization 이 더 가까운 부름을 이김)
        events = [start(SHA_C1D), call(432, "ntdll.dll!NtSetInformationProcess"),
                  sc(433, "NtSetInformationProcess", [SELF, "0x34"], by="default", reason="unsupported_process_info_class"),
                  ret(434, 432, "ntdll.dll!NtSetInformationProcess", "0x0"),
                  call(435, "CSRSRV.dll!CsrServerInitialization"),
                  sc(437, "NtOpenProcessToken", [SELF, "0x2000000"], by="default", reason="unsupported_token_access_mask"),
                  sc(438, "NtAdjustPrivilegesToken", ["0x0", "0x0"], status="0xc0000008"),
                  sc(439, "NtClose", ["0x0"], status="0xc0000008", by="service"),
                  ret(440, 435, "CSRSRV.dll!CsrServerInitialization", "0xc0000008"),
                  call(441, "CSRSRV.dll!CsrFlushToBlackBoxRecorder"),
                  sc(442, "NtPowerInformation", ["0x5e"], by="default", reason="power_information_level_unsupported"),
                  ret(443, 441, "CSRSRV.dll!CsrFlushToBlackBoxRecorder", "0x0"),
                  call(444, "ntdll.dll!NtTerminateProcess"),
                  sc(445, "NtTerminateProcess", [SELF, "0xc0000008"])] + finish(446, "0xc0000008")
        row = self.run_case(SHA_C1D, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenProcessToken")
        self.assertIn("CsrServerInitialization", row["note"])
        self.assertNotIn("NtPowerInformation", row["note"])

    def test_c1e_exe_raises_hard_error(self):
        # r01 0d05e81c571a seq 726 ~ 737 — 정정 1 (exe 가 ntdll!NtRaiseHardError(0xc000021a) 직접 — 6b 보다 6a)
        events = [start(SHA_C1E), call(726, "ntdll.dll!RtlAdjustPrivilege"),
                  sc(727, "NtOpenProcessToken", [SELF, "0x28"]), ret(730, 726, "ntdll.dll!RtlAdjustPrivilege", "0x0"),
                  call(731, "ntdll.dll!NtRaiseHardError"),
                  sc(732, "NtRaiseHardError", ["0xc000021a", "0x4", "0x1"], by="default",
                     reason="hard_error_dialog_unsupported"),
                  ret(733, 731, "ntdll.dll!NtRaiseHardError", "0x0"), call(734, "ntdll.dll!NtTerminateProcess"),
                  sc(735, "NtTerminateProcess", [SELF, "0x0"])] + finish(736, "0x00000000")
        row = self.run_case(SHA_C1E, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → hard_error → 0xc000021a")

    def test_c2a_create_file_then_exit(self):
        # r01 2547138e7138 seq 297 ~ 324 — 정정 2 · D79 (CreateFileA → 기본 대답 → rax -1 → exit)
        row = self.run_case(SHA_C2A, "malware", c2a_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")
        self.assertEqual(row["end_seq"], 299)
        self.assertIn("CreateFileA", row["note"])
        self.assertIn("0xffffffffffffffff", row["note"])

    def test_c2b_child_process_outside_chain(self):
        # r01 3fd1b43c2c06 seq 3563 ~ 3697 — QA 일곱째 줄 (기대 바뀜: 216 done → Q01 6b′ 부름 밖 사슬)
        # entry seq 213 뒤 부름 밖 NtCreateUserProcess 기본 대답 → seq 3665 NtClose(0x0) 0xc0000008 → exit(0)
        row = self.run_case(SHA_C2B, "malware", c2b_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateUserProcess")
        self.assertEqual(row["end_seq"], 3563)
        self.assertIn("부름 밖", row["note"])
        self.assertIn("0xc0000008", row["note"])

    def test_c2c_load_library_then_exit(self):
        # r01 0087f228aca9 seq 205 ~ 238 · 5885 ~ 6008 — D77 ① (LoadLibraryExW 실패 → 한참 뒤 ExitProcess(2))
        events = [start(SHA_C2C), entry(179, "0x471360"), call(205, "kernel32.dll!LoadLibraryExW"),
                  imap(210, "bcryptPrimitives.dll", "0x7fffffa60000", "0xac000"),
                  sc(220, "NtQueryInformationProcess", [SELF, "0x56"], by="default", reason="unsupported_process_info_class"),
                  sc(225, "NtOpenFile", ["0x7fbff260"], by="default", reason="path_prefix_unsupported"),
                  sc(235, "NtUnmapViewOfSection", [SELF, "0x7fffffa60000"], by="service"),
                  ret(237, 205, "kernel32.dll!LoadLibraryExW", "0x0"), ret(238, 204, f"{SHA_C2C}.exe+0x714e0", "0x45a")]
        for first in (5885, 5937, 5956):    # WriteFile (stderr 핸들 0) — NtWriteFile 0xc0000008 by team (잘못 아님)
            events += [call(first, "kernel32.dll!WriteFile"),
                       sc(first + 2, "NtWriteFile", ["0x0"], status="0xc0000008"),
                       ret(first + 3, first, "kernel32.dll!WriteFile", "0x0")]
        events += [call(6004, "kernel32.dll!ExitProcess"), sc(6005, "NtTerminateProcess", ["0x0", "0x2"]),
                   sc(6006, "NtTerminateProcess", [SELF, "0x2"])] + finish(6007, "0x00000002")
        row = self.run_case(SHA_C2C, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → dll_init_failed → bcryptPrimitives.dll")
        self.assertEqual(row["end_seq"], 205)
        self.assertIn("LoadLibraryExW seq 205", row["note"])


class LoaderStatusTest(CaseTest):
    """정정 3 · QA 둘째 줄 — 표준 오류로만 받은 0xc0000142 (규칙 8 · 알려진 꼴)."""

    def test_c3a_user32_known(self):
        # r01 1009a7aebccf seq 264 ~ 423 — 정정 3 · QA 둘째 줄 (표준 오류만 0xc0000142, user32 꼴)
        events = [start(SHA_C3A), imap(264, "user32.dll", "0x7ffffee80000", "0x1cf000"),
                  sc(416, "NtOpenSection", ["0x7fbfd6f0", "0x4"], status="0xc000003a"),
                  sc(417, "NtQueryKey", ["0x6c", "0x7"], by="default", reason="key_information_class_unsupported"),
                  sc(421, "NtOpenKey", ["0x7fbff020"], by="default", reason="wow64_view_unsupported"),
                  sc(422, "NtSetEvent", ["0x44"])] + finish(423, code=1)
        row = self.run_case(SHA_C3A, "normal", events, META_EXIT1, stderr=stderr_init(SHA_C3A, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed → user32.dll")
        self.assertIn("알려진 꼴 NtOpenSection 0xc000003a", row["note"])
        self.assertIn("[추측]", row["note"])

    def test_c3b_user32_then_other_default(self):
        # r01 06b2ed5402bd seq 264 · 449 ~ 456 — 정정 3 (user32 꼴 뒤 NtOpenKey 기본 대답 — 마지막 실패로는 틀림)
        events = [start(SHA_C3B), imap(264, "user32.dll", "0x7ffffee80000", "0x1cf000"),
                  sc(449, "NtOpenSection", ["0x7fbfd6f0", "0x4"], status="0xc000003a"),
                  sc(450, "NtQueryKey", ["0x6c", "0x7"], by="default", reason="key_information_class_unsupported"),
                  sc(454, "NtOpenKey", ["0x7fbff020"], by="default", reason="wow64_view_unsupported"),
                  sc(455, "NtSetEvent", ["0x44"])] + finish(456, code=1)
        row = self.run_case(SHA_C3B, "normal", events, META_EXIT1, stderr=stderr_init(SHA_C3B, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed → user32.dll")

    def test_c3c_bcrypt_known(self):
        # r01 313eae524412 seq 173 · 193 ~ 199 — 정정 3 (bcryptPrimitives 꼴)
        events = [start(SHA_C3C), imap(173, "bcryptPrimitives.dll", "0x7fffffa60000", "0xac000")]
        events += [sc(seq, "NtOpenFile", ["0x7fbfef10"], by="default", reason="path_prefix_unsupported")
                   for seq in range(193, 198)]
        events += [sc(198, "NtSetEvent", ["0x44"])] + finish(199, code=1)
        row = self.run_case(SHA_C3C, "normal", events, META_EXIT1, stderr=stderr_init(SHA_C3C, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed → bcryptPrimitives.dll")

    def test_c3d_no_known_shape(self):
        # r01 005eff830845 seq 304 ~ 312 — 정정 3 (꼴 없음 — D3DCOMPILER 묶음 NtMapViewOfSection 0xc0000008)
        events = [start(SHA_C3D),
                  sc(304, "NtQueryInformationProcess", [SELF, "0x25"], by="default", reason="unsupported_process_info_class"),
                  sc(305, "NtSetInformationProcess", [SELF, "0x3f"], by="default", reason="unsupported_process_info_class"),
                  sc(307, "NtCreateSection", ["0x7fbfe2e8"], by="default", reason="named_or_file_backed_section_unsupported"),
                  sc(308, "NtMapViewOfSection", ["0x0", SELF], status="0xc0000008"),
                  sc(309, "NtClose", ["0x78"]), sc(311, "NtSetEvent", ["0x44"])] + finish(312, code=1)
        row = self.run_case(SHA_C3D, "normal", events, META_EXIT1, stderr=stderr_init(SHA_C3D, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed")
        self.assertIn("마지막 실패 syscall NtMapViewOfSection 0xc0000008", row["note"])


class StopPlaceTest(CaseTest):
    """정정 4 · QA 넷째 줄 — 멈춘 자리 조각 · 멈춤 note · 진입점 0 (규칙 5 · 5′)."""

    def test_c4a_entry_sechost(self):
        # r01 05d10ebd719b seq 263 ~ 329 — 정정 4 (entry · LoadLibraryExA 안 sechost 올린 뒤 멈춤)
        events = [start(SHA_C4A), ntdll(), entry(179, "0x4719c0"), call(263, "kernel32.dll!LoadLibraryExA"),
                  imap(268, "advapi32.dll", "0x7fffffa50000", "0xbc000"),
                  imap(278, "MSVCRT.dll", "0x7fffff9a0000", "0xa9000"),
                  imap(288, "sechost.dll", "0x7fffff8f0000", "0xa9000"),
                  imap(298, "rpcrt4.dll", "0x7fffff7d0000", "0x118000"),
                  halt(328, "UC_ERR_READ_UNMAPPED", "0x18000fa7d")] + finish(329)
        diag = (DIAG_HEAD + "INFO  pe_emulator - LdrInitializeThunk status=0x00000000 rip=0x1800acac0 "
                "rcx=0x4719c0 rdx=0x7fc00000 rsp=0x7fbfffd8 rax=0x0\n")   # 성공 줄 rcx 는 안 씀 (216 ③)
        row = self.run_case(SHA_C4A, "normal", events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertIn("열린 API kernel32.dll!LoadLibraryExA seq 263", row["note"])
        self.assertIn("sechost.dll", row["note"])
        self.assertNotIn("rcx", row["note"])

    def test_c4b_entry_console(self):
        # r01 00e273861687 seq 185 ~ 191 — 정정 4 (entry · SetConsoleCtrlHandler 안 멈춤)
        events = [start(SHA_C4B), ntdll(), entry(179, "0x1400011c9"), call(185, "kernel32.dll!GetCommandLineW"),
                  call(186, "kernelbase.dll!GetCommandLineW", chain=185),
                  ret(187, 185, "kernel32.dll!GetCommandLineW", "0x25996d65b70"),
                  call(188, "kernel32.dll!SetConsoleCtrlHandler"),
                  call(189, "kernelbase.dll!SetConsoleCtrlHandler", chain=188),
                  halt(190, "UC_ERR_READ_UNMAPPED", "0x18000fa7d")] + finish(191)
        row = self.run_case(SHA_C4B, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertIn("열린 API kernel32.dll!SetConsoleCtrlHandler seq 188", row["note"])

    def test_c4c_init_rcx(self):
        # r01 9a2dd63089ac seq 108 · 205 ~ 206 — 정정 4 (init · 진단 rcx 를 kernelbase 자리로)
        # Q01 기대 바뀜: 진단 rcx 가 exe 아닌 image 안이면 다섯째 조각 (계획 Q01 :103)
        events = [start(SHA_C4C), ntdll(), imap(108, "kernelbase.dll", "0x7fffffb10000", "0x402000"),
                  halt(205, "UC_ERR_READ_UNMAPPED", "0x18000fa7d")] + finish(206, code=1)
        diag = (DIAG_HEAD + "ERROR pe_emulator - LdrpInitializeProcess trap=LdrpInitializeGraphRecurse "
                "reason=UC_ERR_READ_UNMAPPED rip=0x18000fa7d\n"
                + DIAG_HEAD + "ERROR pe_emulator - LdrInitializeThunk status=0xc0000001 rip=0x18000fa7d "
                "rcx=0x7fffffebf3e0 rdx=0xfffffffa rsp=0x7fbfedf0 rax=0x0\n")
        row = self.run_case(SHA_C4C, "normal", events, META_EXIT1, diag=diag,
                            stderr=stderr_init(SHA_C4C, "0xc0000001"))
        self.assertEqual(row["candidate"],
                         "init → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d → kernelbase.dll+0x3af3e0")
        self.assertIn("rcx kernelbase.dll+0x3af3e0", row["note"])

    def test_q3_entry_is_exe_start(self):
        # r01 1153b99ea7a2 seq 0 · 5 · 176 ~ 179 — QA 넷째 줄 (stop UC_ERR_OK rip = exe 시작)
        events = [start(SHA_Q3), dict(imap(5, f"{SHA_Q3}.exe", "0x400000", "0xa000", tid=None),
                                      fn="MmMapViewOfSectionEx"),
                  ntdll(), sc(176, "NtContinue", ["0x7fbffad0"], by="service"), entry(177, "0x400000"),
                  halt(178, "UC_ERR_OK", "0x400000")] + finish(179)
        row = self.run_case(SHA_Q3, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → no_native_entry")
        self.assertIn(".exe+0x0", row["note"])


SHA_P1 = "81cacc4723600629ea9d7498d381249def26020541bf5d2e5433ef2fd109bfbd"
SHA_P2 = "07e625d9acc7803be901c9b5cfbad7265c9ba0f5d617109584a77a32d8d153f2"
P1_LINES = (("0x45b6a4", "0x7fbffe50", 12915, 1245184),
            ("0x467e86", "0x7fbffec0", 13419, 1245184),
            ("0x4cd4e0", "0xc000611d80", 13883, 1048576))
P2_LINES = (("0x1400081ad", "0x7fbffef0", 179, 257490944),
            ("0x1400081fb", "0x7fbffef0", 179, 307298304),
            ("0x140008214", "0x7fbffef0", 179, 259194880))


def progress_diag(lines, insn=True, guest=None):
    """진행 줄 재료를 진단 로그로 만든다 (insn=False 는 266b 옛 꼴, guest 는 줄마다 게스트 경과)."""
    return "".join(DIAG_HEAD + "INFO  pe_emulator - RunUserThread progress tid=0x1008 "
                   f"rip={rip} rsp={rsp} seq={seq}" + (f" insn={count}" if insn else "")
                   + (f" guest_100ns={guest[i]}" if guest is not None else "") + "\n"
                   for i, (rip, rsp, seq, count) in enumerate(lines))


def expected_progress_piece(lines):
    """시험에 넣은 진행 줄 값에서 기대 조각을 계산한다."""
    same = sum(before[2] == after[2] for before, after in zip(lines, lines[1:]))
    return (f" · insn 합 {sum(line[3] for line in lines)} · 마지막 {lines[-1][3]}"
            f" · 진행 줄 {len(lines)} · seq 같음 {same}")


class LimitDetailTest(CaseTest):
    """정정 6 · QA 셋째 줄 — 한도 세부 (규칙 1 ~ 3)."""

    def test_c6a_default_loop(self):
        # r01 122789db14d0 seq 213 · 328 ~ 338 되풀이 — 정정 6 (CreateFileA → 기본 대답 → Sleep, 로그 한도)
        events = [start(SHA_C6), ntdll(), entry(213, "0x4014c0")] + sleep_rounds(SHA_C6, 328, 100, 1)
        row = self.run_case(SHA_C6, "malware", events, META_LOG)
        self.assertEqual(row["candidate"], "entry → log_limit → NtCreateFile")
        self.assertIn("기본 대답 NtCreateFile×", row["note"])

    def test_c6b_more_sleep_lines(self):
        # r01 122789db14d0 seq 328 ~ 338 — 정정 6 (같은 꼴, Sleep·NtDelayExecution 줄이 더 많음 — 기본 대답 먼저)
        events = [start(SHA_C6), ntdll(), entry(213, "0x4014c0")] + sleep_rounds(SHA_C6, 328, 100, 3)
        row = self.run_case(SHA_C6, "malware", events, META_LOG)
        self.assertEqual(row["candidate"], "entry → log_limit → NtCreateFile")

    def test_q1_quiet_time_limit(self):
        # r01 0170c6a860c5 seq 180 ~ 209 — QA 셋째 줄 (조용한 시간 한도 — exe 안 계산만)
        exe = f"{SHA_Q1}.exe"
        events = [start(SHA_Q1), ntdll(), entry(180, "0x140004750"),
                  call(181, f"{exe}+0x4750", caller="sys", callee="exe"), call(182, f"{exe}+0x2220", callee="exe"),
                  call(185, f"{exe}+0x19440", callee="exe"), ret(186, 185, f"{exe}+0x19440", "0xeea"),
                  call(208, f"{exe}+0x2eb0", callee="exe"), call(209, f"{exe}+0x183d0", callee="exe")]
        row = self.run_case(SHA_Q1, "malware", events, META_TIME)
        self.assertEqual(row["candidate"], "entry → time_limit → no_events")
        self.assertIn("마지막 API", row["note"])
        self.assertIn("seq 209", row["note"])

    def test_q2_exe_calls(self):
        # r01 01a08d8ba1a4 seq 262 · 245453 ~ 245455 — QA 셋째 줄 (exe 안 부름 + api_ret 이 로그를 채움)
        fn = f"{SHA_Q2}.exe+0x3da070"
        events = [start(SHA_Q2), ntdll(), entry(262, "0x7da050")]
        for seq in range(244855, 245455, 2):
            events += [call(seq, fn, callee="exe"), ret(seq + 1, seq, fn, "0x7")]
        events.append(call(245455, fn, callee="exe"))
        row = self.run_case(SHA_Q2, "normal", events, META_LOG)
        self.assertEqual(row["candidate"], "entry → log_limit → exe_calls")

    def test_p1_progress_host_slow(self):
        # r07 81cacc472360 seq 12915 ~ 13883 · 14170 — seq 가 늘고 마지막 insn 이 작음.
        args = [SELF, "0x7fbff9c0", "0x0", "0x7fbff9c8", "0x1000", "0x8000000000004"]
        events = [start(SHA_P1), ntdll(), entry(178, "0x46fc20")]
        events += [sc(seq, "NtAllocateVirtualMemory", args, by="service") for seq in range(14170, 14174)]
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):
            row = self.run_case(SHA_P1, "malware", events, META_TIME, diag=progress_diag(P1_LINES))
            old = self.run_case(SHA_P1, "normal", events, META_TIME)
        piece = expected_progress_piece(P1_LINES)
        self.assertEqual(row["candidate"], "entry → time_limit → NtAllocateVirtualMemory")
        self.assertIn("insn 합 3538944", row["note"])
        self.assertTrue(row["note"].startswith(f"시간 한도 ? 초{piece} — 끝 1000 줄 최다 NtAllocateVirtualMemory×"))
        for key in ("candidate", "cause", "detail", "end_seq"):
            self.assertEqual(row[key], old[key], key)
        self.assertEqual(old["note"], row["note"].replace(piece, "", 1))

    def test_p2_progress_guest_loop(self):
        # r07 07e625d9acc7 seq 176 ~ 179 — 진행 줄 셋 모두 seq 179, 게스트 안 고리.
        events = [start(SHA_P2), ntdll(),
                  sc(176, "NtSetInformationWorkerFactory", ["0x64", "0x3", "0x7fbff920", "0x4"]),
                  sc(177, "NtContinue", ["0x7fbffad0", "0x180000001", "0x7fbff8d8", "0x0"], by="service"),
                  entry(178, "0x140008010"), call(179, f"{SHA_P2}.exe+0x8010", caller="sys", callee="exe")]
        row = self.run_case(SHA_P2, "malware", events, META_TIME, diag=progress_diag(P2_LINES))
        self.assertEqual(row["candidate"], "entry → time_limit → no_events")
        self.assertEqual(row["end_seq"], 179)
        self.assertIn("insn 합 823984128", row["note"])
        self.assertTrue(row["note"].startswith(f"시간 한도 ? 초{expected_progress_piece(P2_LINES)} — 이벤트 "))

    def test_s1_progress_guest_clock(self):
        # r09 0170c6a860c5 seq 180 — 같은 seq · 큰 insn 꼴에 291 guest_100ns 칸. 재료는 P2 (r07 07e625d9acc7).
        events = [start(SHA_P2), ntdll(),
                  sc(176, "NtSetInformationWorkerFactory", ["0x64", "0x3", "0x7fbff920", "0x4"]),
                  sc(177, "NtContinue", ["0x7fbffad0", "0x180000001", "0x7fbff8d8", "0x0"], by="service"),
                  entry(178, "0x140008010"), call(179, f"{SHA_P2}.exe+0x8010", caller="sys", callee="exe")]
        # Scheduler.h KI_CYCLES_PER_100NS: 잠 없는 고리의 누적 명령 수를 100 ns 단위로 바꾼다.
        guest = tuple(sum(line[3] for line in P2_LINES[:i + 1]) // 480 for i in range(len(P2_LINES)))
        row = self.run_case(SHA_P2, "malware", events, META_TIME, diag=progress_diag(P2_LINES, guest=guest))
        old = self.run_case(SHA_P2, "normal", events, META_TIME, diag=progress_diag(P2_LINES))
        self.assertEqual(row["candidate"], "entry → time_limit → no_events")
        self.assertEqual(row["end_seq"], 179)
        self.assertTrue(row["note"].startswith(f"시간 한도 ? 초{expected_progress_piece(P2_LINES)} — 이벤트 "))
        for key in ("candidate", "cause", "detail", "end_seq", "note"):
            self.assertEqual(row[key], old[key], key)
        self.assertNotIn("guest_100ns", row["note"])

    def test_p3_old_progress_form(self):
        # r07 81cacc472360 seq 12915 ~ 13883 · 14170 — insn 없는 옛 진행 줄은 안 셈.
        args = [SELF, "0x7fbff9c0", "0x0", "0x7fbff9c8", "0x1000", "0x8000000000004"]
        events = [start(SHA_P1), ntdll(), entry(178, "0x46fc20")]
        events += [sc(seq, "NtAllocateVirtualMemory", args, by="service") for seq in range(14170, 14174)]
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):
            row = self.run_case(SHA_P1, "malware", events, META_TIME, diag=progress_diag(P1_LINES, insn=False))
            old = self.run_case(SHA_P1, "normal", events, META_TIME)
        self.assertNotIn("insn 합", row["note"])
        self.assertEqual(row["note"], old["note"])

    def test_p4_log_limit_no_piece(self):
        # r07 81cacc472360 seq 12915 ~ 13883 · 14170 — 로그 한도라면 진행 줄이 있어도 note 그대로.
        args = [SELF, "0x7fbff9c0", "0x0", "0x7fbff9c8", "0x1000", "0x8000000000004"]
        events = [start(SHA_P1), ntdll(), entry(178, "0x46fc20")]
        events += [sc(seq, "NtAllocateVirtualMemory", args, by="service") for seq in range(14170, 14174)]
        row = self.run_case(SHA_P1, "malware", events, META_LOG, diag=progress_diag(P1_LINES))
        old = self.run_case(SHA_P1, "normal", events, META_LOG)
        self.assertEqual(row["cause"], "log_limit")
        self.assertNotIn("insn 합", row["note"])
        self.assertEqual(row["note"], old["note"])


def exit_tail(seq_zero, seq_self, status, code, exit_seq=None, exit_fn=None):
    """끝 줄 — (exit 부름) · NtTerminateProcess(0, code) · NtTerminateProcess(SELF, code) · process_exit · run_end."""
    head = [call(exit_seq, exit_fn)] if exit_fn else []
    return head + [sc(seq_zero, "NtTerminateProcess", ["0x0", code, "0x0", "0x7fc01000"]),
                   sc(seq_self, "NtTerminateProcess", [SELF, code])] + finish(seq_self + 1, status)


def pairs(*items):
    """(seq, fn, rax[, 돌아온 seq]) 마다 맨 위 부름·돌아옴 두 줄 (부름 안 syscall 없음 — 셈 안 하는 부름)."""
    events = []
    for seq, fn, rax, *back in items:
        events += [call(seq, fn), ret(back[0] if back else seq + 1, seq, fn, rax)]
    return events


class ChainCountTest(CaseTest):
    """Q01 QA 고칠 거리 아홉 줄 — 셈 부름 · 실패값 표 · 오류 글 도우미 · 6a′ · 6b′ (계획 Q01 :153-174)."""

    def test_d1a_crt_calls_not_counted(self):
        # r01 01022a39de48 seq 3179 ~ 3744 — QA 1 (GetLastError·FlsGetValue·SetLastError·RtlAllocateHeap 은 안 셈)
        events = [start(SHA_D1A), entry(224, "0x14000427c"), call(3179, "kernel32.dll!CreateFileW"),
                  sc(3181, "NtCreateFile", ["0x7fbff310", "0x80100080", "0x7fbff398", "0x7fbff340", "0x0", "0x80"],
                     by="default", reason="create_options_unsupported"),
                  ret(3182, 3179, "kernel32.dll!CreateFileW", SELF)]
        events += pairs((3183, "kernel32.dll!GetLastError", "0x0"), (3189, "kernel32.dll!FlsGetValue", "0x25997050860"))
        events += [call(3191, "kernel32.dll!SetLastError"), ret(3193, 3191, "kernel32.dll!SetLastError", "0x7fc01000")]
        events += pairs((3209, "kernel32.dll!GetLastError", "0x0"), (3521, "ntdll.dll!RtlAllocateHeap", "0x25997053280"))
        events += exit_tail(3744, 3773, "0x00000001", "0x1", 3743, "kernel32.dll!ExitProcess")
        row = self.run_case(SHA_D1A, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")
        self.assertIn("CreateFileW", row["note"])

    def test_d1b_cleanup_path_not_counted(self):
        # r01 4376f6c5bd63 seq 2025 ~ 2191 — QA 1 (CloseHandle·HeapFree·LoadLibraryExW·GetProcAddress 는 안 셈)
        events = [start(SHA_D1B), entry(180, "0x140001ab4"), call(2025, "kernel32.dll!CreateSemaphoreA"),
                  sc(2026, "NtOpenProcessToken", [SELF, "0x8", "0x7fbffcf0", "0x0"]),
                  sc(2033, "NtCreateSemaphore", ["0x7fbffd18", "0x1f0003", "0x7fbffd30", "0x1", "0x1"], by="default",
                     reason="object_attribute_flags_unsupported"),
                  ret(2034, 2025, "kernel32.dll!CreateSemaphoreA", "0x0"), call(2035, "kernel32.dll!WaitForSingleObject"),
                  sc(2038, "NtWaitForSingleObject", ["0x0", "0x0", "0x7fbffd58", "0x25996d6b220"], status="0xc0000008"),
                  ret(2039, 2035, "kernel32.dll!WaitForSingleObject", "0xffffffff"), call(2040, "kernel32.dll!CloseHandle"),
                  sc(2042, "NtClose", ["0x0", "0x10", "0x0", "0x2"], status="0xc0000008", by="service"),
                  ret(2043, 2040, "kernel32.dll!CloseHandle", "0x0"), call(2062, "kernel32.dll!HeapFree"),
                  ret(2064, 2062, "kernel32.dll!HeapFree", "0x1"), call(2134, "kernel32.dll!LoadLibraryExW"),
                  sc(2136, "NtOpenThreadToken", ["0xfffffffffffffffe", "0x2001c", "0x0", "0x7fbff8d0"], status="0xc000007c"),
                  imap(2142, "kernel.appcore.dll", "0x7fffffaf0000", "0x1b000"),
                  ret(2175, 2134, "kernel32.dll!LoadLibraryExW", "0x7fffffaf0000"), call(2176, "kernel32.dll!GetProcAddress"),
                  ret(2178, 2176, "kernel32.dll!GetProcAddress", "0x7fffffaf6510"),
                  call(2186, "kernel32.dll!GetModuleHandleExW"), ret(2188, 2186, "kernel32.dll!GetModuleHandleExW", "0x0")]
        events += exit_tail(2191, 2243, "0x00000000", "0x0", 2190, "kernel32.dll!ExitProcess")
        row = self.run_case(SHA_D1B, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateSemaphore")
        self.assertIn("CreateSemaphoreA", row["note"])

    def test_d2_address_rax_not_fail(self):
        # r01 9a5d0a5d689e seq 239 ~ 448 — QA 2 (ResolveDelayLoadedAPI rax 0x7fffff9e3a00 = 주소, 실패값 아님)
        events = [start(SHA_D2), entry(206, "0x140001300"), call(239, "kernelbase.dll!ResolveDelayLoadedAPI"),
                  sc(373, "NtCreateMutant", ["0x7fbfecd0", "0x1f0001", "0x7fbfece8", "0x0"], by="default",
                     reason="object_name_syntax_unverified"),
                  ret(379, 239, "kernelbase.dll!ResolveDelayLoadedAPI", "0x7fffff9e3a00")]
        events += exit_tail(434, 447, "0x00000000", "0x0", 433, "MSVCRT.dll!exit")
        self.assertEqual(self.run_case(SHA_D2, "normal", events, META_EXIT0)["candidate"], "done")

    def test_d3a_set_filter_rax_zero(self):
        # r01 e1a85ec01a3b seq 237 ~ 293 — QA 3 (SetUnhandledExceptionFilter rax 0 = 앞 필터 없음)
        events = [start(SHA_D3A), entry(211, "0x140001460"), call(251, "kernel32.dll!SetUnhandledExceptionFilter"),
                  sc(254, "NtQueryVirtualMemory", [SELF, "0x140001010", "0x3", "0x7fbffc00", "0x30", "0x0"],
                     by="default", reason="region_commit_charge_unavailable"),
                  sc(255, "NtQueryVirtualMemory", [SELF, "0x140001010", "0x2", "0x7fbffc88", "0x21a", "0x0"],
                     by="default", reason="mapped_filename_unavailable"),
                  ret(256, 251, "kernel32.dll!SetUnhandledExceptionFilter", "0x0")]
        events += pairs((257, "MSVCRT.dll!_initterm", "0x0"))
        events += exit_tail(280, 292, "0x00000001", "0x1", 272, "MSVCRT.dll!exit")
        self.assertEqual(self.run_case(SHA_D3A, "normal", events, META_EXIT0)["candidate"], "done")

    def test_d3b_app_policy_rax_zero(self):
        # r01 7fa2fc01e7d5 seq 135249 ~ 135280 — QA 3 (AppPolicyGetProcessTerminationMethod rax 0 = 성공)
        fn = "kernel.appcore.dll!AppPolicyGetProcessTerminationMethod"
        events = [start(SHA_D3B), call(135249, fn),
                  sc(135251, "NtQuerySecurityAttributesToken", ["0xfffffffffffffffa", "0x180173d80", "0x2"],
                     by="default", reason="security_attribute_name_lookup_unsupported"),
                  ret(135252, 135249, fn, "0x0")]
        events += pairs((135267, "kernel32.dll!GetModuleHandleExW", "0x0", 135269))
        events += exit_tail(135278, 135279, "0x00000001", "0x1", 135277, "kernel32.dll!ExitProcess")
        self.assertEqual(self.run_case(SHA_D3B, "normal", events, META_EXIT0)["candidate"], "done")

    def test_d4a_wsastartup_error_code(self):
        # r01 2879f277aa73 seq 370 ~ 466 — QA 4 (WSAStartup 0x277b = 오류 코드 · 종료 0xffffffff 는 나쁜 종료 아님)
        events = [start(SHA_D4A), entry(258, "0x140002360"), call(370, "WS2_32.dll!WSAStartup"),
                  sc(375, "NtQueryKey", ["0x80", "0x7", "0x7fbff4d8", "0x4", "0x7fbff4e8"], by="default",
                     reason="key_information_class_unsupported"),
                  sc(382, "NtOpenKey", ["0x7fbff958", "0x80000100", "0x7fbff5f8", "0x0"], by="default",
                     reason="wow64_view_unsupported"),
                  ret(383, 370, "WS2_32.dll!WSAStartup", "0x277b")]
        events += pairs((384, "kernel32.dll!GetLastError", "0x0"), (391, "ucrtbase.dll!__stdio_common_vfprintf", "0x18"),
                        (401, "ucrtbase.dll!free", "0x1", 403), (408, "kernel32.dll!GetModuleHandleW", "0x140000000", 410))
        events += exit_tail(457, 465, "0xffffffff", "0xffffffff", 412, "ucrtbase.dll!exit")
        row = self.run_case(SHA_D4A, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenKey")
        self.assertIn("WSAStartup", row["note"])

    def test_d4b_uuid_create_error_code(self):
        # r01 16b60e42b715 seq 264 ~ 308 — QA 4 (UuidCreate 0xe = 오류 코드 · fprintf 안 syscall 은 NOISE)
        events = [start(SHA_D4B), entry(219, "0x140001300"), call(264, "rpcrt4.dll!UuidCreate"),
                  sc(280, "NtQueryInformationProcess", [SELF, "0x56", "0x7fbfec70", "0xb0", "0x0"], by="default",
                     reason="unsupported_process_info_class"),
                  sc(288, "NtOpenFile", ["0x7fbfebe0", "0x100001", "0x7fbfeba0", "0x7fbfeb90", "0x7", "0x20"],
                     by="default", reason="path_prefix_unsupported"),
                  ret(296, 264, "rpcrt4.dll!UuidCreate", "0xe")]
        events += pairs((298, "MSVCRT.dll!__iob_func", "0x7fffffafda00"))
        events += [call(301, "MSVCRT.dll!fprintf"),
                   sc(302, "NtAllocateVirtualMemory", [SELF, "0x7fbff550", "0x0", "0x7fbff590", "0x1000", "0x4"],
                      by="service"),
                   ret(303, 301, "MSVCRT.dll!fprintf", "0x34")]
        events += exit_tail(305, 307, "0x00000001", "0x1", 304, "MSVCRT.dll!exit")
        row = self.run_case(SHA_D4B, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenFile")
        self.assertIn("UuidCreate", row["note"])

    def test_d5a_format_message_not_root(self):
        # r01 5247114ccf0d seq 318 ~ 352 — QA 5 (오류 글 도우미 FormatMessageW 는 뿌리 아님 → 앞 WSAStartup)
        events = [start(SHA_D5A), entry(260, "0x140001300"), call(318, "WS2_32.dll!WSAStartup"),
                  sc(323, "NtQueryKey", ["0x80", "0x7", "0x7fbff4c8", "0x4", "0x7fbff4d8"], by="default",
                     reason="key_information_class_unsupported"),
                  sc(330, "NtOpenKey", ["0x7fbff948", "0x80000100", "0x7fbff5e8", "0x0"], by="default",
                     reason="wow64_view_unsupported"),
                  ret(331, 318, "WS2_32.dll!WSAStartup", "0x277b")]
        events += pairs((333, "MSVCRT.dll!__iob_func", "0x7fffffafda00"))
        events += [call(337, "kernelbase.dll!FormatMessageW"),
                   sc(338, "NtGetMUIRegistryInfo", ["0x0", "0x7fbff580", "0x0", "0x7fc01000"], by="default",
                      reason="mui_registry_cache_unsupported"),
                   sc(339, "NtOpenFile", ["0x7fbfebd0", "0x100001", "0x7fbfeb48", "0x7fbfeb10", "0x5", "0x60"],
                      status="0xc000003a"),
                   ret(341, 337, "kernelbase.dll!FormatMessageW", "0x0")]
        events += exit_tail(344, 351, "0x00000001", "0x1", 343, "MSVCRT.dll!exit")
        row = self.run_case(SHA_D5A, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenKey")
        self.assertNotIn("FormatMessage", row["note"])

    def test_d5b_ip_error_string_not_root(self):
        # r01 e4224d18c3c9 seq 336 ~ 381 — QA 5 (GetIpErrorString·FormatMessageW 둘 다 도우미)
        events = [start(SHA_D5B), entry(279, "0x140001300"), call(336, "WS2_32.dll!WSAStartup"),
                  sc(341, "NtQueryKey", ["0x84", "0x7", "0x7fbfec68", "0x4", "0x7fbfec78"], by="default",
                     reason="key_information_class_unsupported"),
                  sc(348, "NtOpenKey", ["0x7fbff0e8", "0x80000100", "0x7fbfed88", "0x0"], by="default",
                     reason="wow64_view_unsupported"),
                  ret(349, 336, "WS2_32.dll!WSAStartup", "0x277b"), call(351, "IPHLPAPI.DLL!GetIpErrorString"),
                  sc(353, "NtGetMUIRegistryInfo", ["0x0", "0x7fbfed00", "0x0", "0x7fc01000"], by="default",
                     reason="mui_registry_cache_unsupported"),
                  ret(358, 351, "IPHLPAPI.DLL!GetIpErrorString", "0x0")]
        events += pairs((361, "MSVCRT.dll!__iob_func", "0x7fffffafda00"))
        events += [call(365, "kernelbase.dll!FormatMessageW"),
                   sc(366, "NtGetMUIRegistryInfo", ["0x0", "0x7fbfed20", "0x0", "0x7fc01000"], by="default",
                      reason="mui_registry_cache_unsupported"),
                   ret(369, 365, "kernelbase.dll!FormatMessageW", "0x0")]
        events += exit_tail(372, 380, "0x00000001", "0x1", 371, "MSVCRT.dll!exit")
        row = self.run_case(SHA_D5B, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtOpenKey")

    def test_d6_load_library_before_hard_error(self):
        # r01 85cad4100179 seq 344 ~ 542 — QA 6 (ole32 올렸다 내림 → NtRaiseHardError 0xd0000144 seq 539 — 6a′)
        row = self.run_case(SHA_D6, "normal", d6_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → dll_init_failed → ole32.dll")
        self.assertEqual(row["end_seq"], 344)
        self.assertIn("뒤 하드 에러 0xd0000144 seq 539", row["note"])

    def test_d7_outside_then_handle_zero(self):
        # r01 842cd640dae0 seq 213 · 4264 ~ 4455 — QA 7 (부름 밖 NtCreateUserProcess → NtAllocateVirtualMemory(0) 0xc0000008)
        events = [start(SHA_D7), entry(213, "0x140001140"),
                  sc(4264, "NtCreateUserProcess", ["0x7fbfe450", "0x7fbfe458", "0x1fffff", "0x1fffff"], by="default",
                     reason="process_attribute_unsupported"),
                  sc(4349, "NtAllocateVirtualMemory", ["0x0", "0x7fbfe4d8", "0x0", "0x7fbfe440", "0x3000", "0x4"],
                     status="0xc0000008")]
        # 끝 줄은 로그 차례 그대로 (exit 부름이 첫 NtTerminateProcess 뒤 — exit_tail 꼴 아님, 계획 Q03 3 ①)
        events += [sc(4366, "NtTerminateProcess", ["0x0", "0x0", "0x7fbfe3d8", "0x0"]),
                   call(4401, "MSVCRT.dll!exit"),
                   sc(4454, "NtTerminateProcess", [SELF, "0x0", "0x7fbffd80", "0x7fc01000"])]
        events += finish(4455, "0x00000000")
        row = self.run_case(SHA_D7, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateUserProcess")
        self.assertIn("NtAllocateVirtualMemory", row["note"])

    def test_d8_connect_retries_not_counted(self):
        # r01 14c2fb861560 seq 251 ~ 310 — QA 8 (connect×10 -1 — 그 구간 syscall 0 이라 안 셈)
        events = [start(SHA_D8), entry(179, "0x140005000"), call(251, "WS2_32.dll!WSAStartup"),
                  sc(256, "NtQueryKey", ["0x80", "0x7", "0x7fbff528", "0x4", "0x7fbff538"], by="default",
                     reason="key_information_class_unsupported"),
                  sc(263, "NtOpenKey", ["0x7fbff9a8", "0x80000100", "0x7fbff648", "0x0"], by="default",
                     reason="wow64_view_unsupported"),
                  ret(264, 251, "WS2_32.dll!WSAStartup", "0x277b")]
        events += pairs((266, "WS2_32.dll!WSASocketA", SELF),
                        *((seq, "WS2_32.dll!connect", "0xffffffff") for seq in range(269, 297, 3)))
        events += exit_tail(301, 308, "0x00000000", "0x0", 300, "kernel32.dll!ExitProcess")
        self.assertEqual(self.run_case(SHA_D8, "malware", events, META_EXIT0)["candidate"],
                         "exit → syscall_default → NtOpenKey")

    def test_d10_wait_zero_is_success(self):
        # r01 41704dfabff0 seq 354 ~ 460 — bcrypt LoadLibrary 실패 · WaitForSingleObject rax 0 = WAIT_OBJECT_0 → 6c
        events = [start(SHA_D10), entry(179, "0x140da5530"), call(354, "kernel32.dll!LoadLibraryExW"),
                  imap(359, "bcryptPrimitives.dll", "0x7fffffa60000", "0xac000"),
                  sc(374, "NtOpenFile", ["0x7fbff260", "0x100001", "0x7fbff220", "0x7fbff210", "0x7", "0x20"],
                     by="default", reason="path_prefix_unsupported"),
                  sc(384, "NtUnmapViewOfSection", [SELF, "0x7fffffa60000", "0x7fbff788", "0x0"], by="service"),
                  ret(386, 354, "kernel32.dll!LoadLibraryExW", "0x0")]
        # NtWaitForSingleObject(pseudo handle) 기본 대답 · rax 0 — args[3] 은 로그 그대로 (계획 Q03 3 ②)
        for first, last_arg in ((413, "0x2f8"), (432, "0x0")):
            events += [call(first, "kernel32.dll!WaitForSingleObject"),
                       sc(first + 3, "NtWaitForSingleObject", [SELF, "0x0", "0x7fbffa98", last_arg], by="default",
                          reason="pseudo_handle_unsupported"),
                       ret(first + 4, first, "kernel32.dll!WaitForSingleObject", "0x0")]
        events += exit_tail(458, 459, "0x00000002", "0x2", 457, "kernel32.dll!ExitProcess")
        self.assertEqual(self.run_case(SHA_D10, "malware", events, META_EXIT0)["candidate"],
                         "exit → dll_init_failed → bcryptPrimitives.dll")

    def test_d11_load_library_nothing_mapped(self):
        # r01 16885037343c seq 336 ~ 354 — LoadLibraryExW 안 NtCreateFile 기본 대답 · 올린 것 없음 (6c 꼴 아님) → 6b
        events = [start(SHA_D11), entry(274, "0x140001300"), call(336, "kernelbase.dll!LoadLibraryExW"),
                  sc(338, "NtCreateFile", ["0x7fbff840", "0x80100080", "0x7fbff8c8", "0x7fbff870", "0x0", "0x0"],
                     by="default", reason="create_options_unsupported"),
                  ret(339, 336, "kernelbase.dll!LoadLibraryExW", "0x0")]
        events += pairs((340, "kernelbase.dll!GetLastError", "0x3afc"))
        events += [call(343, "kernelbase.dll!FormatMessageW"),
                   sc(344, "NtGetMUIRegistryInfo", ["0x0", "0x7fbff520", "0x0", "0x7fc01000"], by="default",
                      reason="mui_registry_cache_unsupported"),
                   ret(346, 343, "kernelbase.dll!FormatMessageW", "0x0")]
        events += pairs((347, "kernelbase.dll!LocalFree", "0x0"))
        events += exit_tail(351, 353, "0x00000001", "0x1", 350, "MSVCRT.dll!exit")
        row = self.run_case(SHA_D11, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")
        self.assertIn("LoadLibraryExW", row["note"])


class NewFieldTest(CaseTest):
    """220 새 칸 읽기 — param_strs · stop rcx · 객체 이름 (계획 Q01 :94-109, :175-182)."""

    def test_n1_dll_not_found_name(self):
        # r220_rv1 000226b0dd37 seq 216 — param_strs ["libcrypto-3-x64.dll"] (0xc0000135 세부)
        events = [start(SHA_N1), named(sc(216, "NtRaiseHardError", ["0xc0000135", "0x1", "0x1", "0x7fbff358"],
                                          by="default", reason="hard_error_dialog_unsupported"),
                                       param_strs=["libcrypto-3-x64.dll"])] + finish(218, code=1)
        row = self.run_case(SHA_N1, "normal", events, META_EXIT1, stderr=stderr_init(SHA_N1, "0xc0000135"))
        self.assertEqual(row["candidate"], "init → dll_not_found → libcrypto-3-x64.dll")
        self.assertIn("DLL libcrypto-3-x64.dll", row["note"])

    def test_n2_proc_not_found_text(self):
        # r220_rv1 1c895c506438 seq 576 ~ 699 — param_strs FVEWIZ.dll 이 짐작 (마지막 image_map VssTrace.DLL) 을 갈음
        events = [start(SHA_N2), imap(685, "VssTrace.DLL", "0x7ffffd470000", "0x19000"),
                  named(sc(699, "NtRaiseHardError", ["0xc0000138", "0x3", "0x2", "0x7fbff098"], by="default",
                           reason="hard_error_dialog_unsupported"),
                        param_strs=["C:\\WINDOWS\\SYSTEM32\\FVEWIZ.dll"])] + finish(701, code=1)
        row = self.run_case(SHA_N2, "normal", events, META_EXIT1, stderr=stderr_init(SHA_N2, "0xc0000138"))
        self.assertEqual(row["candidate"], "init → proc_not_found → ordinal")
        self.assertIn("FVEWIZ.dll", row["note"])
        self.assertNotIn("[추측]", row["note"])

    def test_n3_hard_error_text(self):
        # r220_rv1 0d05e81c571a seq 726 ~ 737 — param_strs `Session Manager Initialization` (6a′ note 글)
        events = [start(SHA_C1E), call(726, "ntdll.dll!RtlAdjustPrivilege"),
                  sc(727, "NtOpenProcessToken", [SELF, "0x28"]), ret(730, 726, "ntdll.dll!RtlAdjustPrivilege", "0x0"),
                  call(731, "ntdll.dll!NtRaiseHardError"),
                  named(sc(732, "NtRaiseHardError", ["0xc000021a", "0x4", "0x1", "0x7fbffe80"], by="default",
                           reason="hard_error_dialog_unsupported"), param_strs=["Session Manager Initialization"]),
                  ret(733, 731, "ntdll.dll!NtRaiseHardError", "0x0"), call(734, "ntdll.dll!NtTerminateProcess"),
                  sc(735, "NtTerminateProcess", [SELF, "0x0"])] + finish(736, "0x00000000")
        row = self.run_case(SHA_C1E, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → hard_error → 0xc000021a")
        self.assertIn("Session Manager Initialization", row["note"])

    def test_n4a_stop_rcx_piece(self):
        # r220_rv1 013e39a52193 seq 419 ~ 436 — stop rcx 0x7fffffa052f0 = combase.dll+0x3352f0 (다섯째 조각)
        events = [start(SHA_N4A), ntdll(), imap(184, "combase.dll", "0x7fffff6d0000", "0x385000"),
                  entry(324, "0x140001db0"), call(419, "combase.dll!CoInitializeEx"),
                  halt(436, "UC_ERR_READ_UNMAPPED", "0x18000fa7d", rsp="0x7fbfc320", rcx="0x7fffffa052f0")] + finish(437)
        row = self.run_case(SHA_N4A, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"],
                         "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d → combase.dll+0x3352f0")
        self.assertIn("rcx combase.dll+0x3352f0", row["note"])

    def test_n4b_stop_rcx_in_exe(self):
        # r220_rv1 0780aef80d43 seq 673 ~ 674 — stop rcx 0x140051260 = exe 안 (조각 없음 · note 만)
        exe = f"{SHA_N4B}.exe"
        events = [start(SHA_N4B), dict(imap(5, exe, "0x140000000", "0x59000", tid=None), fn="MmMapViewOfSectionEx"),
                  ntdll(), entry(324, "0x1400261f0"), call(673, "ntdll.dll!RtlEnterCriticalSection"),
                  halt(674, "UC_ERR_READ_UNMAPPED", "0x18000fa7d", rsp="0x7fbffbd0", rcx="0x140051260")] + finish(675)
        row = self.run_case(SHA_N4B, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertIn("rcx 0780aef80d43", row["note"])

    def test_n5a_object_name_chain(self):
        # r220_rv1 2547138e7138 seq 297 ~ 323 — NtCreateFile obj_name (6b note `이름 …`)
        exe = f"{SHA_C2A}.exe"
        path = f"\\??\\C:\\Users\\acl11\\Desktop\\{exe}"
        events = [start(SHA_C2A), call(297, "kernel32.dll!CreateFileA"),
                  call(298, "kernelbase.dll!CreateFileA", chain=297),
                  named(sc(299, "NtCreateFile", ["0x7fbff9d0", "0x80100080"], by="default",
                           reason="create_options_unsupported"), obj_root="0x0", obj_name=path, obj_attr="0x40"),
                  ret(300, 297, "kernel32.dll!CreateFileA", SELF), call(302, "MSVCRT.dll!exit"),
                  sc(310, "NtTerminateProcess", ["0x0", "0x65"]), sc(322, "NtTerminateProcess", [SELF, "0x65"])]
        row = self.run_case(SHA_C2A, "malware", events + finish(323, "0x00000065"), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")
        self.assertIn("이름 \\??\\C:\\Users\\acl11\\Desktop\\", row["note"])

    def test_n5b_object_name_known(self):
        # r220_rv1 313eae524412 seq 173 ~ 199 — NtOpenFile obj_name \Device\CNG (알려진 꼴 note `이름 …`)
        events = [start(SHA_C3C), imap(173, "bcryptPrimitives.dll", "0x7fffffa60000", "0xac000")]
        events += [named(sc(seq, "NtOpenFile", ["0x7fbfef10", "0x100001"], by="default", reason="path_prefix_unsupported"),
                         obj_root="0x0", obj_name="\\Device\\CNG", obj_attr="0x40") for seq in range(193, 198)]
        events += [sc(198, "NtSetEvent", ["0x44"])] + finish(199, code=1)
        row = self.run_case(SHA_C3C, "normal", events, META_EXIT1, stderr=stderr_init(SHA_C3C, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed → bcryptPrimitives.dll")
        self.assertIn("이름 \\Device\\CNG", row["note"])


class NotHitTest(CaseTest):
    """안 걸려야 하는 것 (계획 216 :163 · Q01 :184 — 만든 이벤트, 대표 없음)."""

    def exit_case(self, *middle, status="0x00000000"):
        """start + middle + 자기 NtTerminateProcess + process_exit (종료 0)."""
        last = max(event["seq"] for event in middle) + 1 if middle else 1
        events = [start("d" * 64)] + list(middle) + [sc(last, "NtTerminateProcess", [SELF, "0x0"])]
        return self.run_case("d" * 64, "normal", events + finish(last + 1, status), META_EXIT0)

    def bad_call(self, seq, fn="kernel32.dll!CreateFileA", rax=SELF):
        """기본 대답이 든 맨 위 부름 세 줄."""
        return [call(seq, fn), sc(seq + 1, "NtCreateFile", ["0x0"], by="default", reason="create_options_unsupported"),
                ret(seq + 2, seq, fn, rax)]

    def counted_call(self, seq, fn, syscall):
        """셈 부름 하나 — 부름 안 syscall 한 줄 (NOISE 아님)."""
        return [call(seq, fn), sc(seq + 1, syscall, ["0x0"]), ret(seq + 2, seq, fn, "0x1")]

    def test_distance_two(self):
        # Q01 고침: 사이 부름은 부름 안 syscall 이 있고 NOISE 아닌 셈 부름 둘 (216 CloseHandle·GetLastError 는 이제 안 셈)
        row = self.exit_case(*self.bad_call(10), *self.counted_call(13, "kernel32.dll!SetEvent", "NtSetEvent"),
                             *self.counted_call(16, "kernel32.dll!ReadFile", "NtReadFile"))
        self.assertEqual(row["candidate"], "done")
        self.assertIn("끝 앞 기본 대답 NtCreateFile", row["note"])

    def test_noise_calls_not_counted(self):
        # 셈 안 하는 부름 (CloseHandle 안 syscall 있어도 NOISE · GetLastError 는 syscall 없음) → 거리 0 → 6b
        row = self.exit_case(*self.bad_call(10), *self.counted_call(13, "kernel32.dll!CloseHandle", "NtClose"),
                             call(16, "kernel32.dll!GetLastError"), ret(17, 16, "kernel32.dll!GetLastError", "0x2"))
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")

    def test_no_fail_table_rax_zero(self):
        row = self.exit_case(*self.bad_call(10, fn="kernel32.dll!GetSystemInfo", rax="0x0"))
        self.assertEqual(row["candidate"], "done")

    def test_outside_without_handle_zero(self):
        events = (entry(5, "0x140001000"),
                  sc(10, "NtCreateUserProcess", ["0x0"], by="default", reason="process_attribute_unsupported"),
                  sc(11, "NtClose", ["0x0"], status="0xc000007c", by="service"))
        self.assertEqual(self.exit_case(*events)["candidate"], "done")

    def test_handle_zero_needs_null_handle(self):
        events = (entry(5, "0x140001000"),
                  sc(10, "NtCreateUserProcess", ["0x0"], by="default", reason="process_attribute_unsupported"),
                  sc(11, "NtClose", ["0x44"], status="0xc0000008", by="service"))
        self.assertEqual(self.exit_case(*events)["candidate"], "done")

    def test_minus_one_exit_not_bad(self):
        row = self.exit_case(*self.bad_call(10, rax="0x68"), status="0xffffffff")
        self.assertEqual(row["candidate"], "done")

    def test_hard_error_before_load_fail(self):
        events = (sc(5, "NtRaiseHardError", ["0xc0000142", "0x1"], by="default", reason="hard_error_dialog_unsupported"),
                  call(10, "kernel32.dll!LoadLibraryA"), imap(11, "user32.dll", "0x7fffff890000", "0x1cf000"),
                  sc(12, "NtUnmapViewOfSection", [SELF, "0x7fffff890000"], by="service"),
                  ret(13, 10, "kernel32.dll!LoadLibraryA", "0x0"))
        self.assertEqual(self.exit_case(*events)["candidate"], "exit → hard_error → 0xc0000142")

    def test_rcx_outside_modules(self):
        events = [start("d" * 64), ntdll(), entry(7, "0x140001000"),
                  halt(8, "UC_ERR_READ_UNMAPPED", "0x18000fa7d", rcx="0x7fbff490")] + finish(9)
        row = self.run_case("d" * 64, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xfa7d")
        self.assertIn("rcx 모듈 밖 0x7fbff490", row["note"])

    def test_param_strs_not_text_list(self):
        for value in (None, 7, [], ["a", 1]):
            with self.subTest(param_strs=value):
                self.setUp()
                event = named(sc(10, "NtRaiseHardError", ["0xc0000135", "0x1"], by="default",
                                 reason="hard_error_dialog_unsupported"), param_strs=value)
                events = [start("d" * 64), event] + finish(11, code=1)
                row = self.run_case("d" * 64, "normal", events, META_EXIT1)
                self.assertEqual(row["candidate"], "init → dll_not_found")
                self.assertIn("DLL 이름은 로그에 없음", row["note"])

    def test_value_name_in_done_note(self):
        event = named(sc(10, "NtQueryValueKey", ["0x44", "0x7fbff000"], by="default", reason="value_unsupported"),
                      value_name="ProxyEnable")
        row = self.exit_case(event)
        self.assertEqual(row["candidate"], "done")
        self.assertIn("이름 ProxyEnable", row["note"])

    def test_unknown_field_ignored(self):
        plain = self.exit_case(*self.bad_call(10))
        self.setUp()
        middle = self.bad_call(10)
        middle[1] = named(middle[1], rip="0x7fffffb36790")
        other = self.exit_case(*middle)
        self.assertEqual((other["candidate"], other["note"]), (plain["candidate"], plain["note"]))

    def test_success_rax(self):
        self.assertEqual(self.exit_case(*self.bad_call(10, rax="0x68"))["candidate"], "done")

    def test_syscall_bridge_rax_zero(self):
        self.assertEqual(self.exit_case(*self.bad_call(10, fn="ntdll.dll!NtCreateFile", rax="0x0"))["candidate"], "done")

    def test_hard_error_notice(self):
        row = self.exit_case(sc(10, "NtRaiseHardError", ["0x50000018", "0x1"], by="default",
                                reason="hard_error_dialog_unsupported"))
        self.assertEqual(row["candidate"], "done")

    def test_load_library_nothing_mapped(self):
        row = self.exit_case(call(10, "kernel32.dll!LoadLibraryA"), ret(11, 10, "kernel32.dll!LoadLibraryA", "0x0"))
        self.assertEqual(row["candidate"], "done")

    def test_error_after_end_start(self):
        events = [start("d" * 64), sc(10, "NtTerminateProcess", ["0x0", "0x0"])] + self.bad_call(11)
        events += [sc(14, "NtTerminateProcess", [SELF, "0x0"])] + finish(15, "0x00000000")
        row = self.run_case("d" * 64, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertNotIn("끝 앞", row["note"])

    def test_time_limit_big_events(self):
        events = [start("d" * 64), sc(1, "NtProtectVirtualMemory", [SELF]), sc(2, "NtProtectVirtualMemory", [SELF]),
                  sc(3, "NtClose", ["0x4"])]
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):   # 마지막 seq ≥ 문턱 과 같은 꼴
            row = self.run_case("d" * 64, "normal", events, META_TIME)
        self.assertEqual(row["candidate"], "init → time_limit → NtProtectVirtualMemory")

    def test_known_before_map(self):
        events = [start("d" * 64), sc(10, "NtOpenSection", ["0x0"], status="0xc000003a"),
                  imap(11, "user32.dll", "0x7ffffee80000", "0x1cf000")] + finish(12, code=1)
        row = self.run_case("d" * 64, "normal", events, META_EXIT1, stderr=stderr_init("d" * 64, "0xc0000142"))
        self.assertEqual(row["candidate"], "init → dll_init_failed")
        self.assertIn("마지막 실패 syscall NtOpenSection", row["note"])

    def test_stop_inside_exe(self):
        events = [start("d" * 64), imap(5, f"{'d' * 64}.exe", "0x140000000", "0x10000", tid=None), ntdll(),
                  entry(7, "0x140001000"), halt(8, "UC_ERR_READ_UNMAPPED", "0x140001000")] + finish(9)
        row = self.run_case("d" * 64, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED")


class SummaryTest(CaseTest):
    """summary ⑧ (done 끝 앞 기본 대답) · ⑦ (원인 말 새 줄)."""

    def summary(self):
        """가짜 회차를 분류해 summary.md 글."""
        out_dir = os.path.join(self.root, "out")
        self.assertEqual(self.run_main("--jobs", "1", "--out-dir", out_dir)[0], 0)
        with open(os.path.join(out_dir, "summary.md"), encoding="utf-8") as file:
            return file.read()

    def test_done_default_table(self):
        # Q01: c2b 는 이제 6b′ (exit) — ⑧ 재료는 부름 밖 잘못 뒤 핸들 0 실패가 없는 done 으로
        sha = "e" * 64
        events = [start(sha), entry(5, "0x140001000"),
                  sc(10, "NtCreateUserProcess", ["0x0"], by="default", reason="process_attribute_unsupported"),
                  sc(11, "NtTerminateProcess", [SELF, "0x0"])] + finish(12, "0x00000000")
        self.sample([], meta=META_EXIT0, raw=jsonl(events), set_name="malware", sha=sha)
        self.sample([], meta=META_EXIT0, raw=jsonl(c2a_events()), set_name="malware", sha=SHA_C2A)
        summary = self.summary()
        done_part = summary.split("## done 끝 앞 기본 대답 (사슬 아님)")[1]
        self.assertIn("| NtCreateUserProcess | process_attribute_unsupported | 1 | 0 | 1 |", done_part)
        cause_part = summary.split("## 이번에 쓴 원인 말")[1].split("## ")[0]
        self.assertIn("| syscall_default |", cause_part)

    def test_d9_cause_words(self):
        # D9 — QA 9 (summary ⑦ 원인 말 = lab/bottleneck_types.csv 뜻): r01 85cad4100179 seq 344 ~ 542 (dll_init_failed)
        # · r01 c8d1e8264119 seq 288 ~ 307 (hard_error)
        self.sample([], meta=META_EXIT0, raw=jsonl(d6_events()), set_name="normal", sha=SHA_D6)
        self.sample([], meta=META_EXIT0, raw=jsonl(c1b_events()), set_name="normal", sha=SHA_C1B)
        cause_part = self.summary().split("## 이번에 쓴 원인 말")[1].split("## ")[0]
        lines = {line.split(" | ")[0]: line for line in cause_part.splitlines() if line.startswith("| ")}
        self.assertIn("LoadLibrary", lines["| dll_init_failed"])
        self.assertIn("D77 ②", lines["| hard_error"])


def k1_events():
    """r02 89f5252b5f15 seq 205 ~ 249 — fprintf (caller exe) 뒤 ExitProcess(1)."""
    return [start(SHA_K1), entry(205, "0x140001300"), call(239, "MSVCRT.dll!__iob_func"),
            call(242, "MSVCRT.dll!fprintf"),
            sc(243, "NtAllocateVirtualMemory", [SELF, "0x7fbff660", "0x0", "0x7fbff6a0", "0x1000", "0x25900000004"],
               by="service")] + exit_tail(246, 247, "0x00000001", "0x1", 245, "kernel32.dll!ExitProcess")


def k3_events():
    """r02 d8f771ca3bf9 seq 179 ~ 185 — 진입하자마자 ExitProcess(0)."""
    return [start(SHA_K3), entry(179, "0x140001000")] + exit_tail(182, 183, "0x00000000", "0x0", 181,
                                                                  "kernel32.dll!ExitProcess")


def busy_syscalls(first, count):
    """같은 꼴 syscall 줄 count 개 (r02 9a5d0a5d689e seq 232 NtAllocateVirtualMemory 꼴 — 되풀이로 줄임)."""
    return [sc(seq, "NtAllocateVirtualMemory", [SELF, "0x7fbffa20", "0x0", "0x7fbffa60", "0x100001000", "0x4"],
               by="service") for seq in range(first, first + count)]


class DoneKindTest(CaseTest):
    """237 done 꼴 넷 — 꼴마다 r02 대표 (계획 237 :100-106)."""

    def assert_done(self, row, kind):
        """후보 done · 꼴 · note 머리."""
        self.assertEqual((row["candidate"], row["done_kind"]), ("done", kind))
        self.assertTrue(row["note"].startswith(f"done 꼴 {kind} ("), row["note"])

    def test_k1_fprintf_nonzero_text(self):
        # r02 89f5252b5f15 seq 205 ~ 249 — __iob_func 239 는 글 아님 · fprintf 242 가 첫 글 · 진입 뒤 syscall 243 하나
        row = self.run_case(SHA_K1, "normal", k1_events(), META_EXIT0)
        self.assert_done(row, "nonzero_text")
        self.assertIn("진입 뒤 syscall 1 · 글 fprintf seq 242", row["note"])
        self.assertIn("정상 종료 process_exit 0x00000001 seq 248", row["note"])

    def test_k2_no_text_nonzero_silent(self):
        # r02 0a7e0062cd19 seq 211 ~ 284 — SetUnhandledExceptionFilter · __getmainargs · exit(1), 글 부름 없음
        events = [start(SHA_K2), entry(211, "0x140001400"), call(220, "kernel32.dll!SetUnhandledExceptionFilter"),
                  sc(222, "NtQueryVirtualMemory", [SELF, "0x140001ca0", "0x0", "0x7fbffba0", "0x30", "0x7fbffc30"]),
                  sc(224, "NtQueryVirtualMemory", [SELF, "0x140001ca0", "0x2", "0x7fbffc58", "0x21a", "0x0"],
                     by="default", reason="mapped_filename_unavailable"),
                  call(240, "MSVCRT.dll!__getmainargs")]
        events += exit_tail(270, 282, "0x00000001", "0x1", 265, "MSVCRT.dll!exit")
        row = self.run_case(SHA_K2, "normal", events, META_EXIT0)
        self.assert_done(row, "nonzero_silent")
        self.assertIn("진입 뒤 syscall 2 · 글 0", row["note"])

    def test_k3_exit_at_once_zero_light(self):
        # r02 d8f771ca3bf9 seq 179 ~ 185 — 끝 시작 줄 182 자신은 안 셈
        row = self.run_case(SHA_K3, "normal", k3_events(), META_EXIT0)
        self.assert_done(row, "zero_light")
        self.assertIn("진입 뒤 syscall 0)", row["note"])

    def test_k4_many_syscalls_zero_busy(self):
        # r02 9a5d0a5d689e seq 206 ~ 486 — 진입 뒤 끝 시작 468 앞 syscall 200 넘음 (101 줄 되풀이로 줄임)
        events = [start(SHA_K4), entry(206, "0x140001300")] + busy_syscalls(232, 101)
        events += exit_tail(468, 484, "0x00000000", "0x0")
        row = self.run_case(SHA_K4, "normal", events, META_EXIT0)
        self.assert_done(row, "zero_busy")
        self.assertIn("진입 뒤 syscall 101)", row["note"])

    def test_k5_cpp_sputn_nonzero_text(self):
        # r02 eb037c65e603 seq 284 ~ 499 — C++ basic_streambuf::sputn (caller exe) 뒤 종료 1
        events = [start(SHA_K5), entry(284, "0x1401b46dc"), call(420, SPUTN),
                  sc(421, "NtAllocateVirtualMemory", [SELF, "0x7fbfe950", "0x0", "0x7fbfe990", "0x1000", "0x100000004"],
                     by="service"), ret(422, 420, SPUTN, "0x85")] + exit_tail(496, 497, "0x00000001", "0x1")
        row = self.run_case(SHA_K5, "normal", events, META_EXIT0)
        self.assert_done(row, "nonzero_text")
        self.assertIn("글 ?sputn@?$basic_streambuf seq 420", row["note"])


class DoneKindEdgeTest(CaseTest):
    """237 done 꼴 가장자리 (계획 237 :108-119 — 만든 이벤트, 대표 없음)."""

    def kind_case(self, middle, status="0x00000001", tail=()):
        """start · entry 5 · middle · NtTerminateProcess(0) · tail · SELF · process_exit → 한 줄."""
        last = max([event["seq"] for event in middle] + [5]) + 1
        events = [start("d" * 64), entry(5, "0x140001000")] + list(middle)
        events.append(sc(last, "NtTerminateProcess", ["0x0", "0x0"]))
        events += [dict(event, seq=last + 1 + index) for index, event in enumerate(tail)]
        seq_self = last + 1 + len(tail)
        events += [sc(seq_self, "NtTerminateProcess", [SELF, "0x0"])] + finish(seq_self + 1, status)
        return self.run_case("d" * 64, "normal", events, META_EXIT0)

    def test_n1_exactly_100_zero_light(self):
        # 끝 시작 뒤 NtClose 셋은 안 셈
        tail = [sc(0, "NtClose", ["0x44"]) for _ in range(3)]
        row = self.kind_case(busy_syscalls(10, 100), status="0x00000000", tail=tail)
        self.assertEqual(row["done_kind"], "zero_light")
        self.assertIn("진입 뒤 syscall 100)", row["note"])

    def test_n2_dll_caller_not_text(self):
        row = self.kind_case([call(10, "MSVCRT.dll!fprintf", caller="dll")])
        self.assertEqual(row["done_kind"], "nonzero_silent")

    def test_n3_before_entry_not_text(self):
        events = [start("d" * 64), call(3, "MSVCRT.dll!printf"), entry(5, "0x140001000")]
        events += exit_tail(10, 11, "0x00000001", "0x1")
        row = self.run_case("d" * 64, "normal", events, META_EXIT0)
        self.assertEqual(row["done_kind"], "nonzero_silent")

    def test_n4_after_end_start_not_text(self):
        row = self.kind_case([], tail=[call(0, "MSVCRT.dll!fwrite")])
        self.assertEqual(row["done_kind"], "nonzero_silent")

    def test_n5_buffer_and_file_calls_not_text(self):
        row = self.kind_case([call(10, "MSVCRT.dll!sprintf"), call(11, "ucrtbase.dll!__acrt_iob_func"),
                              call(12, "MSVCRT.dll!fflush")])
        self.assertEqual(row["done_kind"], "nonzero_silent")
        self.assertIn("글 0", row["note"])

    def test_n6_ucrt_o_prefix_text(self):
        row = self.kind_case([call(10, "ucrtbase.dll!_o_fputc")])
        self.assertEqual(row["done_kind"], "nonzero_text")
        self.assertIn("글 fputc seq 10", row["note"])

    def test_n7_fake_done_chain_no_kind(self):
        # r01 2547138e7138 seq 297 ~ 324 (test_c2a_create_file_then_exit 사건) — 가짜 done 사슬로 병목
        row = self.run_case(SHA_C2A, "malware", c2a_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile")
        self.assertIsNone(row["done_kind"])
        self.assertNotIn("done 꼴", row["note"])

    def test_n8_nonzero_ignores_count(self):
        row = self.kind_case(busy_syscalls(10, 500))
        self.assertEqual(row["done_kind"], "nonzero_silent")
        self.assertIn("진입 뒤 syscall 500 · 글 0", row["note"])

    def test_anon_write_file_text(self):
        row = self.kind_case([call(10, "kernel32.dll!WriteFile", caller="anon")])
        self.assertEqual(row["done_kind"], "nonzero_text")
        self.assertIn("글 WriteFile seq 10", row["note"])


class DoneKindOutputTest(CaseTest):
    """237 done 꼴이 나오는 곳 — CSV 머리 · summary ⑨ · load_types · bottleneck_types.csv (계획 237 :64-71)."""

    summary = SummaryTest.summary           # 상속하면 SummaryTest 시험이 두 번 돌아 도우미만 빌림

    def test_csv_column_last(self):
        old = ("sha256", "set", "candidate", "note", "stage", "cause", "detail", "end_seq", "bad_lines",
               "default_lines", "default_top", "anon_calls", "dll_modules", "dll_inner", "exit_code", "signal",
               "timed_out", "wall_s", "max_rss_kb", "events_bytes", "diag_bytes")
        self.assertEqual(round_classify.CSV_COLUMNS, old + ("done_kind", "child_made", "child_ran", "child_exited", "child_end", "child_note")
                         + ("syscall_lines", "exit_status", "tail_defaults", "afd_defaults", "connect_fail", "wf_threads")
                         + ("beh_try", "beh_reach", "inet_open_null", "winhttp_send_false") + ("dump_missing", "child_limit"))

    def test_summary_done_kind_table(self):
        self.sample([], meta=META_EXIT0, raw=jsonl(k1_events()), set_name="malware", sha=SHA_K1)
        self.sample([], meta=META_EXIT0, raw=jsonl(k3_events()), set_name="normal", sha=SHA_K3)
        self.sample([], meta=META_EXIT0, raw=jsonl(c2a_events()), set_name="normal", sha=SHA_C2A)
        summary = self.summary()
        self.assertGreater(summary.index("## done 꼴"), summary.index("## done 끝 앞 기본 대답 (사슬 아님)"))
        lines = [line for line in summary.split("## done 꼴")[1].split("## ")[0].splitlines() if line.startswith("| ")][1:]
        self.assertEqual([line.split(" | ")[0] for line in lines],
                         ["| zero_busy", "| zero_light", "| nonzero_text", "| nonzero_silent"])
        self.assertIn("| 0 | 0 | 0 |", lines[0])
        self.assertIn("| 0 | 1 | 1 | d8f771ca3bf9 · seq 184 |", lines[1])
        self.assertIn("| 1 | 0 | 1 | 89f5252b5f15 · seq 248 |", lines[2])
        self.assertIn("| 0 | 0 | 0 |", lines[3])

    def test_load_types_skips_done(self):
        path = os.path.join(self.root, "types.csv")
        self.write(self.root, "types.csv", "cause,detail,meaning,first_round\ndeadlock,-,뜻,01\n"
                   "done,zero_busy,뜻,03\n".encode())
        types = round_classify.load_types(path)
        self.assertEqual(types, {"deadlock"})
        self.assertEqual(round_classify.check_bottleneck("exit → done", types), "cause")

    def test_bottleneck_types_done_rows(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab", "bottleneck_types.csv")
        rows = [fields for _, fields in round_classify.read_csv_rows(path)[1:] if fields[0] == "done"]
        self.assertEqual([(fields[1], fields[2]) for fields in rows], list(round_classify.DONE_KINDS))


def on(pid, event, tid=None):
    """W02 — 줄 pid·tid 를 바꾸되 seq·ev·pid·tid 차례를 지킨다."""
    out = {"seq": event["seq"], "ev": event["ev"], "pid": pid, "tid": tid or TID}
    out.update((key, value) for key, value in event.items() if key not in out)
    return out


def child_map(seq, name, size, pid, parent="0x1004"):
    """W02 — 부모 줄의 target.pid 로 자식 exe·ntdll 을 올린다."""
    base = NTDLL_BASE if name == "ntdll.dll" else "0x140000000"
    return dict(on(parent, imap(seq, name, base, size)), fn="MmMapViewOfSectionEx", target={"pid": pid})


def child_made(seq, pid, tid, parent="0x1004"):
    """W02 — 팀원 성공 NtCreateUserProcess 의 child 장부."""
    return dict(on(parent, sc(seq, "NtCreateUserProcess", [])), child={"pid": pid, "tid": tid})


class ChildProcessTest(CaseTest):
    """W02 — 여러 프로세스 로그: 루트 판정은 루트 줄로 · 자식 장부 칸 (계획 K1~K6)."""

    summary = SummaryTest.summary
    sha1 = "0411589551ab684892e3cc776674df0f07bcdbb931c29da93c2afd08fe077336"
    sha2 = "6f237ca43382d389421a084b18e0e32b522d60a10727d4742c9822ad64c9d999"
    sha3 = "cdba0c78aaf8293ceb8455b146b2df98a8fd9d1f478d28cea36e9907072528f8"
    sha4 = "276a0408605a30e5df7856df877dee19e5f83fad8bb9e61b070b245cd3d3f6af"
    sha5 = "4394ebfd9149d8cdfa87466cb6ad910fae35e2ad21d159e1a80ae8023015f513"

    def k1_events(self):
        """rN09b_rv1 0411589551ab seq 2809~7067 — 자식 사슬을 루트 끝과 가른다."""
        child = "0x101c"
        events = [start(self.sha1), entry(179, "0x4687a0"),
                  child_map(2809, "taskkill.exe", "0x1d000", child),
                  child_map(2810, "ntdll.dll", NTDLL_SIZE, child), child_made(2814, child, "0x1020")]
        middle = [entry(3622, "0x140001350"), call(4085, "combase.dll!CoCreateInstance"),
                  sc(4571, "NtQuerySecurityAttributesToken", ["0xfffffffffffffffc"], by="default",
                     reason="security_attribute_name_lookup_unsupported"),
                  ret(4633, 4085, "combase.dll!CoCreateInstance", "0x0"),
                  sc(5361, "NtTerminateProcess", ["0x0", "0x1"]),
                  sc(5406, "NtTerminateProcess", [SELF, "0x1"]),
                  {"seq": 5407, "ev": "process_exit", "status": "0x00000001"}]
        events += [on(child, event, "0x1020") for event in middle]
        return events + [sc(7065, "NtTerminateProcess", [SELF, "0x0"])] + finish(7066, "0x00000000")

    def k4_events(self):
        """rN10b_rv1 276a0408605a seq 1446~1607 — target 맵만 있고 자기 줄 없는 자식."""
        return [start(self.sha4), entry(178, "0x140001000"),
                child_map(1446, "svchost.exe", "0x13000", "0x1018"),
                child_map(1447, "ntdll.dll", NTDLL_SIZE, "0x1018"), child_made(1451, "0x1018", "0x101c"),
                call(1590, "kernel32.dll!CreateRemoteThread"), sc(1591, "NtDuplicateObject", []),
                sc(1592, "NtQueryInformationProcess", ["0x104", "0x0"]),
                sc(1593, "NtQueryInformationProcess", ["0x104", "0x25"], by="default",
                   reason="unsupported_process_info_class"), sc(1594, "NtClose", ["0x104"]),
                ret(1595, 1590, "kernel32.dll!CreateRemoteThread", "0x0"),
                call(1596, "kernel32.dll!ExitProcess"), sc(1597, "NtTerminateProcess", ["0x0", "0x0"]),
                sc(1605, "NtTerminateProcess", [SELF, "0x0"])] + finish(1606, "0x00000000")

    def assert_children(self, row, events, ran, exited):
        """만듦은 넣은 팀원 성공 줄 수, 자식 후보는 기존 문법 검사로 확인한다."""
        made = sum(event["ev"] == "syscall" and event.get("name") == "NtCreateUserProcess"
                   and event.get("by") == "team" and event.get("status") == "0x00000000"
                   and isinstance(event.get("child"), dict) for event in events)
        self.assertEqual(tuple(row[key] for key in ("child_made", "child_ran", "child_exited")),
                         (made, ran, exited))
        if row["child_end"]:
            self.assertIsNone(round_classify.check_bottleneck(row["child_end"], None))

    def test_k1_child_chain_not_root_end(self):
        # rN09b_rv1 0411589551ab seq 4571·5407·7066 — 옛 루트 후보는 자식 syscall_default
        events = self.k1_events()
        row = self.run_case(self.sha1, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assert_children(row, events, 1, 1)
        self.assertEqual(row["child_end"], "exit → syscall_default → NtQuerySecurityAttributesToken")
        self.assertTrue(row["child_note"].startswith("0x101c (taskkill.exe) seq 4571 — "))

    def test_k2_root_exit_first_child_hard_error(self):
        # rN09b_rv1 6f237ca43382 seq 1418·1622·1929·1931 — 옛 후보 exit → proc_not_found → ordinal
        child = "0x1018"
        events = [start(self.sha2), entry(178, "0x140001000"),
                  child_map(1413, "notepad.exe", "0x5a000", child),
                  child_map(1414, "ntdll.dll", NTDLL_SIZE, child), child_made(1418, child, "0x101c"),
                  sc(1621, "NtTerminateProcess", [SELF, "0x0"]),
                  {"seq": 1622, "ev": "process_exit", "pid": "0x1004", "tid": TID, "status": "0x00000000"},
                  on(child, named(sc(1929, "NtRaiseHardError", ["0xc0000138", "0x3"], by="default",
                                     reason="hard_error_dialog_unsupported"),
                                  param_strs=["C:\\Windows\\System32\\notepad.exe"]), "0x101c"),
                  on(child, {"seq": 1931, "ev": "run_end", "exit": 1}, "0x101c")]
        row = self.run_case(self.sha2, "malware", events, META_EXIT1,
                            stderr=f"user thread run failed: /sample/{self.sha2}.exe status=0xc0000001\n")
        self.assertEqual((row["candidate"], row["stage"]), ("done", "exit"))
        self.assert_children(row, events, 1, 0)
        self.assertEqual(row["child_end"], "init → proc_not_found → ordinal")

    def test_k3_child_stop_ends_run(self):
        # rN09b_rv1 cdba0c78aaf8 seq 9880·9881·9885·10125 — 옛 넷째 조각 e0z2w7je.exe+0x11b9
        child = "0x1064"
        events = [start(self.sha3), imap(5, self.sha3 + ".exe", "0x140000000", "0x89000", tid=None),
                  ntdll(), entry(371, "0x140002c88"), child_map(9880, "e0z2w7je.exe", "0x89000", child),
                  child_map(9881, "ntdll.dll", NTDLL_SIZE, child), child_made(9885, child, "0x1068"),
                  on(child, entry(10103, "0x1400012b0"), "0x1068"),
                  on(child, halt(10125, "UC_ERR_INSN_INVALID", "0x1400011b9", rsp="0x7fbff9c0",
                                 rcx="0x74260cc664a30000"), "0x1068"),
                  on(child, {"seq": 10126, "ev": "run_end", "exit": 0}, "0x1068")]
        row = self.run_case(self.sha3, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID")
        self.assertTrue(row["note"].startswith("자식 0x1064 (e0z2w7je.exe) · stop UC_ERR_INSN_INVALID seq 10125"))
        self.assertEqual(row["end_seq"], 10125)
        self.assertEqual(row["child_end"], row["candidate"])
        self.assert_children(row, events, 1, 0)

    def test_k4_made_not_ran(self):
        # rN10b_rv1 276a0408605a seq 1451·1593 — 만들었어도 target 맵은 자기 줄이 아님
        events = self.k4_events()
        row = self.run_case(self.sha4, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtQueryInformationProcess")
        self.assertEqual(row["end_seq"], 1593)
        self.assert_children(row, events, 0, 0)
        self.assertIsNone(row["child_end"])
        self.assertIsNone(row["child_note"])

    def test_k5_grandchild_text_not_root(self):
        # rN09b_rv1 4394ebfd9149 seq 9085·12181·23115·27316·27508·27656 — 옛 nonzero_text
        events = [start(self.sha5), entry(488, "0x140657f40"),
                  child_map(9080, "cmd.exe", "0x70000", "0x1014"),
                  child_map(9081, "ntdll.dll", NTDLL_SIZE, "0x1014"), child_made(9085, "0x1014", "0x1018"),
                  on("0x1014", entry(9387, "0x140001000"), "0x1018"),
                  child_map(12176, self.sha5 + ".exe", "0x6f2000", "0x1024", parent="0x1014"),
                  child_map(12177, "ntdll.dll", NTDLL_SIZE, "0x1024", parent="0x1014"),
                  child_made(12181, "0x1024", "0x1028", parent="0x1014"),
                  on("0x1024", entry(12703, "0x140657f40"), "0x1028"),
                  on("0x1024", call(23115, "ucrtbase.dll!fwrite"), "0x1028")]
        for pid, tid, seq in (("0x1024", "0x1028", 27316), ("0x1014", "0x1018", 27508),
                              ("0x1004", TID, 27656)):
            events += [on(pid, sc(seq - 1, "NtTerminateProcess", [SELF, "0x1"]), tid),
                       on(pid, {"seq": seq, "ev": "process_exit", "status": "0x00000001"}, tid)]
        events += [on("0x1004", {"seq": 27657, "ev": "run_end", "exit": 0})]
        row = self.run_case(self.sha5, "normal", events, META_EXIT0)
        self.assertEqual((row["candidate"], row["done_kind"]), ("done", "nonzero_silent"))
        self.assert_children(row, events, 2, 2)
        self.assertIsNone(row["child_end"])

    def test_k6_virtual_child_one_process(self):
        # r07 4394ebfd9149 seq 9064·9155·9156 — child.pid 는 줄 pid 가 아님
        stop = dict(halt(9155, "NO_READY_THREAD", "0x180160e42"),
                    waiters=[{"tid": TID, "name": "NtWaitForSingleObject"}])
        events = [start(self.sha5), entry(488, "0x140657f40"), child_made(9064, "0x3004", "0x3008"),
                  stop, on("0x1004", {"seq": 9156, "ev": "run_end", "exit": 0})]
        row = self.run_case(self.sha5, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → deadlock → NtWaitForSingleObject")
        self.assertEqual(row["note"], "stop NO_READY_THREAD seq 9155 — 잠든 스레드 1")
        self.assertEqual(row["end_seq"], 9155)
        self.assert_children(row, events, 0, 0)
        self.assertIsNone(row["child_end"])

    def test_target_bad_shape_stays_line_pid(self):
        # W02 표 2 · W01 S2 — 틀린 target 네 꼴은 줄 pid 에 남긴다
        for index, target in enumerate(("0x1018", {}, {"pid": 5}, {"pid": "zz"})):
            with self.subTest(target=target):
                sha = f"{index:064x}"
                events = [start(sha), entry(2, "0x140001000"),
                          dict(imap(3, sha + ".exe", "0x140000000", "0x10000"), target=target),
                          halt(4, "UC_ERR_INSN_INVALID", "0x140001010")]
                row = self.run_case(sha, "normal", events, META_EXIT0)
                self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID")
                self.assert_children(row, events, 0, 0)
                self.assertIsNone(row["child_end"])

    def test_summary_child_section(self):
        # rN09b_rv1 0411589551ab · rN10b_rv1 276a0408605a — 대표는 루트 end_seq 아닌 자식 4571
        self.sample([], meta=META_EXIT0, raw=jsonl(self.k1_events()), set_name="malware", sha=self.sha1)
        self.sample([], meta=META_EXIT0, raw=jsonl(self.k4_events()), set_name="malware", sha=self.sha4)
        summary = self.summary()
        section = "## " + summary.rstrip("\n").split("## ")[-1]
        self.assertTrue(section.startswith("## 자식 프로세스\n"))
        self.assertIn("자식 만든 샘플 2 (악성 2 / 정상 0) · 만듦 2 · 돎 1 · 끝남 1 · 장부만 1", section)
        body = [line for line in section.splitlines() if line.startswith("| ")][1:]
        self.assertEqual(body, [f"| exit → syscall_default | 1 | 0 | 1 | {self.sha1[:12]} · seq 4571 |"])
        self.assertTrue(summary.endswith("\n"))
        self.assertFalse(summary.endswith("\n\n"))

    def test_rerun_child_cells_blank(self):
        """W02 표 19 — rerun 은 빈 다섯 칸, 보통 단일 프로세스는 0,0,0,,."""
        self.sample([], meta=False, sha=self.sha1)
        self.run_case(self.sha2, "normal", [start(self.sha2)] + finish(2, "0x00000000"), META_EXIT0)
        self.summary()
        path = os.path.join(self.root, "out", "classify.csv")
        with open(path, encoding="utf-8") as file:
            rows = file.read().splitlines()[1:]
        fields = list(csv.reader(rows))
        i = round_classify.CSV_COLUMNS.index("child_made")
        self.assertEqual(next(row for row in fields if row[0] == self.sha1)[i:i + 5], ["", "", "", "", ""])
        self.assertEqual(next(row for row in fields if row[0] == self.sha2)[i:i + 5], ["0", "0", "0", "", ""])


class GradeSignalTest(CaseTest):
    """W03 G1~G5 — 실행 전체 신호와 루트 종료값."""

    def test_g1_syscall_lines_root_exit(self):
        # r07 348ca98abc14 seq 619 · rN10b_rv1 4394ebfd9149 — 자식과 루트 종료를 가름
        events = [start(SHA_K1), sc(10, "NtClose", []), sc(11, "NtClose", []),
                  child_map(12, "child.exe", "0x1000", "0x1010"),
                  on("0x1010", sc(13, "NtClose", [])),
                  on("0x1010", dict(seq=14, ev="process_exit", status="0x1"))] + finish(619, status="0xc0000374")
        row = self.run_case(SHA_K1, "normal", events, META_EXIT0)
        self.assertEqual(row["syscall_lines"], 3)
        self.assertEqual(row["exit_status"], "0xc0000374")

    def test_g2_tail_defaults_last80(self):
        # r07 122789db14d0 seq 238166 ~ — 끝 80 비어 있지 않은 줄, 깨진 마지막 줄 포함
        events = [start(SHA_K1), sc(1, "NtClose", [], by="default")]
        events += [dict(ev="padding", seq=i + 2) for i in range(round_classify.GRADE_TAIL_LINES)]
        events += [sc(100 + i, "NtClose", [], by="default") for i in range(3)]
        raw = jsonl(events).replace(b"\n", b"\n\n") + b"broken\n"
        path = self.sample([], meta=META_LOG, raw=raw, sha=SHA_K1)
        row = round_classify.classify_sample(path)
        self.assertEqual(row["tail_defaults"], 3)

    def test_g3_afd_connect(self):
        # r07 0caa6f5d1fe6 seq 715 · 1159 — AFD 기본 대답, connect 실패는 끝 뒤에도 셈
        events = [start(SHA_K1)]
        for seq, by in ((715, "default"), (716, "team")):
            events.append(named(sc(seq, "NtCreateFile", [], by=by, reason="extended_attributes_unsupported"),
                                obj_root="0x0", obj_name="\\Device\\Afd\\Endpoint"))
        events += finish(1000, status="0x0")
        for i, rax in enumerate(("0xffffffff", "0xffffffffffffffff", "0x0")):
            events += [call(1158 + i * 2, "WS2_32.dll!connect"), ret(1159 + i * 2, 1158 + i * 2, "WS2_32.dll!connect", rax)]
        row = self.run_case(SHA_K1, "normal", events, META_EXIT0)
        self.assertEqual((row["afd_defaults"], row["connect_fail"]), (1, 2))

    def test_g4_worker_factory_last(self):
        # r07 156992597bdf seq 3177 — tid 마다 마지막 syscall, tid 없는 줄은 제외
        events = [start(SHA_K1), sc(3177, "NtReleaseWorkerFactoryWorker", [], by="default"),
                  sc(3178, "NtReleaseWorkerFactoryWorker", [], by="default", tid="0x1010"),
                  sc(3179, "NtClose", [], tid="0x1010"),
                  sc(3180, "NtReleaseWorkerFactoryWorker", [], by="default", tid=None)]
        row = self.run_case(SHA_K1, "malware", events, META_LOG)
        self.assertEqual(row["wf_threads"], 1)

    def test_g5_rerun_blank(self):
        # r07 신호 없음 — meta 없는 rerun 은 새 칸 열도 빈칸
        path = self.sample([], meta=False, sha=SHA_K1)
        row = round_classify.classify_sample(path)
        self.assertEqual(row["candidate"], "rerun")
        self.assertTrue(all(row[key] is None for key in round_classify.CSV_COLUMNS[-10:]))


class DoneChainTest(CaseTest):
    """W04 D1~D13 — done 바로 앞 규칙 셋과 원인 말."""

    summary = SummaryTest.summary
    SHA_W1 = "1045f5137b6f1dae238194bcf8ba9afcb3b196c25824b89e963f98d68cbb2d91"
    SHA_W2 = "325f14d807ec2c6906947ae493f5dab038ccbe0d860e07f3118e66934f4b53b8"
    SHA_W3 = "009ee3f5c3363f2e86ee4e1bc815ea75575f4411f2986932d5636a4a154c3a55"
    SHA_W4 = "01d56e9f4bfc02d3b968b1cea2f4ed8870df97ac4caba245e528ee5ddbe1d8c8"
    SHA_W5 = "571488e253924b2d6ec010d3a87d59372c3a9b09c06792a6f7ca80a1e4aa0c77"
    SHA_W6 = "21e21eeb6df3489875f227bacb2c69fe3b4ad156adfbdb1db13b4e8dac5b818d"
    SHA_W7 = "7a40439b06a33880487661b519f116a6a6d48b1c684bce79adfd5666875f23fd"
    SHA_W8 = "610317bc9e383ae5208d3c5181d53fd0fe2bd608b58a066367ef03c092f1a18e"
    SHA_W9 = "348ca98abc1412baa3304f193b23a865a656441a936571c9e396cbebc7d76e93"
    CLR_FILE = "\\??\\C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.dll"
    IMAGE_CANDIDATE = "exit → syscall_fail → NtCreateSection"
    MOUNT_CANDIDATE = "exit → syscall_default → NtCreateFile → mount_point_manager"

    def file_open(self, seq, handle, name):
        """성공한 열기 줄에 로그의 out.FileHandle 을 붙인다."""
        return dict(named(sc(seq, "NtCreateFile", []), obj_root="0x0", obj_name=name), out={"FileHandle": handle})

    def image_section(self, seq, attributes, handle, address="0x7fbfe178", status="0xc0000008", by="service"):
        """로그 꼴 이미지 섹션 줄."""
        return sc(seq, "NtCreateSection", [address, "0xf0005", "0x0", "0x0", "0x2", attributes, handle], status, by)

    def d1_events(self, middle_name=None, opens=True):
        """r07 1045f5137b6f seq 3697 ~ 4513 — CLR 이미지 섹션 실패."""
        events = [start(self.SHA_W1)]
        if opens:
            events += [self.file_open(3697, "0x1e0", self.CLR_FILE),
                       self.file_open(3700, "0x1e4", middle_name or self.CLR_FILE)]
        return events + [self.image_section(3704, "0x101000000", "0x1e0"),
                         sc(4512, "NtTerminateProcess", [SELF, "0xffffffff"])] + finish(4513, "0xffffffff")

    def mount(self, seq):
        """MPM 기본 대답 — obj_root 0 이므로 객체 이름 그대로."""
        return named(sc(seq, "NtCreateFile", [], by="default", reason="path_prefix_unsupported"),
                     obj_root="0x0", obj_name="\\??\\MountPointManager")

    def heap_events(self):
        """r07 348ca98abc14 seq 612 ~ 619 — 힙 깨짐 종료."""
        return [start(self.SHA_W9), sc(612, "NtClose", ["0x0"], "0xc0000008", "service"),
                sc(614, "NtClose", []), sc(615, "NtClose", []), sc(616, "NtClose", []),
                sc(618, "NtTerminateProcess", [SELF, "0xc0000374"])] + finish(619, "0xc0000374")

    def test_d1_clr_image_section(self):
        # r07 1045f5137b6f seq 3697 ~ 4513 — 가운데 열기가 달라도 핸들로 찾음
        row = self.run_case(self.SHA_W1, "malware", self.d1_events(), META_EXIT0)
        self.assertEqual(row["candidate"], self.IMAGE_CANDIDATE)
        self.assertEqual(row["end_seq"], 3704)
        self.assertIn("우리 몸 NtCreateSection (SEC_IMAGE) 0xc0000008 seq 3704 · 파일 mscorlib.dll", row["note"])
        self.assertIn("process_exit 0xffffffff seq 4513", row["note"])
        self.assertIsNone(row["done_kind"])
        for opens, middle in ((True, "\\??\\C:\\x\\other.dll"), (False, None)):
            with self.subTest(opens=opens):  # 합성 — 다른 파일 열기 / 열기 줄 없음
                sha = f"{int(opens):064x}"
                events = self.d1_events(middle, opens)
                events[0] = start(sha)
                row = self.run_case(sha, "malware", events, META_EXIT0)
                self.assertEqual(row["candidate"], self.IMAGE_CANDIDATE)
                if opens:
                    self.assertIn(" · 파일 mscorlib.dll", row["note"])
                else:
                    self.assertNotIn(" · 파일", row["note"])

    def test_d2_clr_image_section_normal(self):
        # r07 325f14d807ec seq 3613 ~ 3881 — 정상 CLR
        events = [start(self.SHA_W2), self.file_open(3613, "0x224", self.CLR_FILE),
                  self.image_section(3620, "0x101000000", "0x224"),
                  sc(3880, "NtTerminateProcess", [SELF, "0xffffffff"])] + finish(3881, "0xffffffff")
        row = self.run_case(self.SHA_W2, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], self.IMAGE_CANDIDATE)
        self.assertEqual(row["end_seq"], 3620)

    def test_d3_no_execute_not_caught(self):
        # r07 009ee3f5c336 seq 1795 ~ 1800 — NO_EXECUTE 실패 뒤 데이터 섹션 성공
        name = "\\??\\C:\\Windows\\System32\\mswsock.dll"
        events = [start(self.SHA_W3), self.file_open(1795, "0x11c", name),
                  self.image_section(1796, "0x11000000", "0x11c"), sc(1797, "NtClose", ["0x11c"]),
                  self.file_open(1799, "0x11c", name),
                  self.image_section(1800, "0x8000000", "0x11c", status="0x00000000", by="team"),
                  sc(1801, "NtTerminateProcess", [SELF, "0x1"])] + finish(1802, "0x00000001")
        self.assertEqual(self.run_case(self.SHA_W3, "malware", events, META_EXIT0)["candidate"], "done")

    def test_d4_image_section_exit_zero(self):
        # r07 01d56e9f4bfc seq 352 — SEC_IMAGE 실패여도 종료 0
        events = [start(self.SHA_W4), self.image_section(352, "0x1000000", "0xb0", "0x7fbffbd8"),
                  sc(353, "NtTerminateProcess", [SELF, "0x0"])] + finish(354, "0x00000000")
        self.assertEqual(self.run_case(self.SHA_W4, "malware", events, META_EXIT0)["candidate"], "done")

    def test_d5_mount_point_dartvm(self):
        # r07 571488e25392 seq 1861 ~ 2019 — 끝 앞 글 내기 둘은 셈 부름
        fn = "kernel32.dll!GetFinalPathNameByHandleW"
        events = [start(self.SHA_W5), call(1861, fn),
                  call(1862, "kernelbase.dll!GetFinalPathNameByHandleW", chain=1861),
                  self.mount(1865), ret(1866, 1861, fn, "0x0")]
        for begin in (1898, 1914):
            events += [call(begin, "kernel32.dll!WriteFile"), sc(begin + 2, "NtWriteFile", []),
                       ret(begin + 3, begin, "kernel32.dll!WriteFile", "0x1")]
        events += [sc(1929, "NtTerminateProcess", ["0x0", "0xff"]),
                   sc(2018, "NtTerminateProcess", [SELF, "0xff"])] + finish(2019, "0x000000ff")
        row = self.run_case(self.SHA_W5, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], self.MOUNT_CANDIDATE)
        self.assertEqual(row["end_seq"], 1865)
        self.assertIn("끝 앞 기본 대답 NtCreateFile (path_prefix_unsupported) seq 1865", row["note"])
        self.assertIn("process_exit 0x000000ff seq 2019", row["note"])
        self.assertIn(" · 이름 \\??\\MountPointManager", row["note"])

    def test_d6_mount_point_zig(self):
        # r07 21e21eeb6df3 seq 609 ~ 666 — 직접 ntdll 부름과 reason 없는 IOCTL 실패
        fn, ioctl = "ntdll.dll!NtCreateFile", "ntdll.dll!NtDeviceIoControlFile"
        events = [start(self.SHA_W6), call(609, fn), self.mount(610), ret(611, 609, fn, "0x0"),
                  call(612, ioctl), sc(613, "NtDeviceIoControlFile", ["0xaaaaaaaaaaaaaaaa"], "0xc0000008"),
                  ret(614, 612, ioctl, "0xc0000008"), sc(665, "NtTerminateProcess", [SELF, "0x3"])]
        row = self.run_case(self.SHA_W6, "normal", events + finish(666, "0x00000003"), META_EXIT0)
        self.assertEqual(row["candidate"], self.MOUNT_CANDIDATE)
        self.assertEqual(row["end_seq"], 610)

    def test_d7_mount_point_far(self):
        # r07 7a40439b06a3 seq 4694 ~ 11474 — 끝 창 밖 기본 대답
        self.assertGreater(11473 - 4694, round_classify.DONE_NOTE_SEQ)
        events = [start(self.SHA_W7), self.mount(4694), sc(11473, "NtTerminateProcess", [SELF, "0x1"])]
        row = self.run_case(self.SHA_W7, "normal", events + finish(11474, "0x00000001"), META_EXIT0)
        self.assertEqual(row["candidate"], "done")

    def test_d8_mount_point_exit_zero(self):
        # r07 610317bc9e38 seq 2716 ~ 3286 — 종료 0
        events = [start(self.SHA_W8), self.mount(2716), sc(2884, "NtTerminateProcess", ["0x0", "0x0"]),
                  sc(3285, "NtTerminateProcess", [SELF, "0x0"])] + finish(3286, "0x00000000")
        self.assertEqual(self.run_case(self.SHA_W8, "normal", events, META_EXIT0)["candidate"], "done")

    def test_d9_heap_corruption_exit(self):
        # r07 348ca98abc14 seq 612 ~ 619 — 일반 service 실패를 넓게 잡지 않음
        row = self.run_case(self.SHA_W9, "malware", self.heap_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → fail_exit → 0xc0000374")
        self.assertEqual(row["end_seq"], 619)
        self.assertIsNone(row["done_kind"])
        self.assertEqual(row["exit_status"], "0xc0000374")
        self.assertIn("실패 꼴 종료값 (D113 — 힙 깨짐 · CLR) → 끝 (process_exit 0xc0000374 seq 619)", row["note"])

    def test_d10_clr_exit(self):
        # r06 1045f5137b6f seq 631 ~ 655 — CLR 실패 종료값
        events = [start(self.SHA_W1), sc(631, "NtTerminateProcess", ["0x0", "0x80131700"]),
                  sc(654, "NtTerminateProcess", [SELF, "0x80131700"])] + finish(655, "0x80131700")
        row = self.run_case(self.SHA_W1, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → fail_exit → 0x80131700")

    def test_d11_child_fail_exit(self):
        # r07 348ca98abc14 seq 619 · 합성 G1 꼴 — 자식 실패는 child_end 에만
        events = [start(SHA_K1), sc(10, "NtClose", []), child_map(12, "child.exe", "0x1000", "0x1010"),
                  on("0x1010", sc(13, "NtClose", [])),
                  on("0x1010", sc(14, "NtTerminateProcess", [SELF, "0xc0000374"])),
                  on("0x1010", dict(seq=15, ev="process_exit", status="0xc0000374")),
                  sc(16, "NtTerminateProcess", [SELF, "0x0"])] + finish(17, "0x00000000")
        row = self.run_case(SHA_K1, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertEqual(row["child_end"], "exit → fail_exit → 0xc0000374")

    def test_d12_summary_cause_words(self):
        # r07 1045f5137b6f seq 3704 · 348ca98abc14 seq 619 — 같은 회차의 원인 말
        self.sample([], meta=META_EXIT0, raw=jsonl(self.d1_events()), set_name="malware", sha=self.SHA_W1)
        self.sample([], meta=META_EXIT0, raw=jsonl(self.heap_events()), set_name="malware", sha=self.SHA_W9)
        section = self.summary().split("## 이번에 쓴 원인 말")[1].split("## ")[0]
        self.assertIn("| fail_exit |", section)
        syscall = next(line for line in section.splitlines() if line.startswith("| syscall_fail |"))
        self.assertIn("by service", syscall)
        self.assertLess(section.index("| syscall_fail |"), section.index("| fail_exit |"))

    def test_d13_types_fail_exit(self):
        # W04 C — 실제 원인 말 표의 새 줄 하나
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab", "bottleneck_types.csv")
        self.assertIn("fail_exit", round_classify.load_types(path))
        # 318 — 315 세부 줄 fail_exit,0x80131623 은 셈 밖
        rows = [fields for _, fields in round_classify.read_csv_rows(path)[1:] if fields[0] == "fail_exit" and fields[1] == ""]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0][1], rows[0][3]), ("", "08"))


def exc(seq, reason, rip, code, insn_bytes=None, first_chance=True, mem=None):
    """예외 줄의 판정에 닿는 칸을 만든다."""
    # Src/EventLog.cpp ST_EXCEPTION :286-319 · WriteException :765-793
    event = dict({"seq": seq, "ev": "exception"}, **ids(TID), reason=reason, rip=rip, code=code,
                 first_chance=first_chance)
    if insn_bytes is not None:
        event["insn_bytes"] = insn_bytes
    if mem is not None:
        event["mem"] = mem
    return event


class ExceptionEndTest(CaseTest):
    """X04a — 예외 끝 꼴·AVX·IL 전용·일꾼 종료 사례를 지킨다."""

    sha1 = "28e6971a30845f6239fa8efd7841237a50b82808ae3d30093676f0fff347c80f"
    sha2 = "99a9e0c9abd7b992ee1429729bdd241be396b3a245f4a5f72647acebd1bc47a1"
    sha3 = "0769bc2606709ae776d7a821a3783c576884f0f2919bce4ed7f5464611d65572"
    sha4 = "02a4bea6997eeb2aba21ca8e31d8bd933e1fb1990196a533d11cbb8ff50cef73"
    sha5 = "092b2fd34aee91886a2cc9e9ea84688116e6b37f7fe48d7f3d3bf8e80d3ebd6e"
    sha10 = "5e1d7ed440028b43d375c9ef1c451ae41533ac8db344a0e13d89def501169e8a"
    sha12 = "6c9c45fbe531f5a89190a1b6ddf674edb4aa2d1b53e215e237b78ab7cd7bfb8b"
    avx = "c5fc104518c5fc114070c5fc1045a8"
    other = "c59fe6fb89e54883ec1048895f3f3b"
    il_diag = ("2026-11-20 22:21:25.902 [p0003|t0003|e2] INFO  pe_emulator - "
               "LdrpInitializeProcess cor header=0x402000 size=0x48 flags=0x1 ilonly=1 usecor=1\n")
    pending_diag = ("2026-11-20 22:21:25.933 [p0003|t0003|e2] ERROR pe_emulator - "
                    "LdrpCorInitialize mscoree load pending\n")

    def case_row(self, *args):
        """같은 샘플의 여러 끝 꼴을 별도 임시 회차에서 분류한다."""
        # X5·X6·X12·X13·X14 — SHA 를 바꾸지 않고 비교함.
        self.case_number = getattr(self, "case_number", 0) + 1
        with mock.patch.object(self, "round_dir", os.path.join(self.root, f"case{self.case_number}")):
            return self.run_case(*args)

    def avx_events(self, stopped=False):
        """rX03_rv1·r09 092b2fd34aee seq 830 · 914 ~ 917 — 같은 명령의 두 끝 꼴."""
        events = [start(self.sha5), entry(728, "0x1414099d0")]
        if stopped:
            return events + [dict(halt(830, "UC_ERR_INSN_INVALID", "0x140b8ff06"), insn_bytes=self.avx)]
        return events + [exc(830, "UC_ERR_INSN_INVALID", "0x140b8ff06", "0xc000001d", self.avx),
                         sc(914, "NtRaiseHardError", ["0xd0000144"], by="default"),
                         sc(916, "NtTerminateProcess", [SELF, "0xc000001d"])] + finish(917, "0xc000001d")

    def old_stop_events(self):
        """r09 02a4bea6997e seq 320 ~ 321 — AVX 기준 밖인 잘못 명령."""
        return [start(self.sha4), entry(178, "0x14007d180"),
                dict(halt(320, "UC_ERR_INSN_INVALID", "0x140001de4", rcx="0x140bd30c8"),
                     insn_bytes=self.other)] + finish(321, "0xc000001d")

    def loop_events(self, count):
        """rX03_rv1 5e1d7ed44002 seq 178 · 1225 · 1238 · 1241 ~ · 5588 ~ 5589."""
        events = [start(self.sha10), ntdll(), entry(178, "0x140001691"),
                  exc(1225, "UC_ERR_READ_UNMAPPED", "0x25996f4138a", "0xc0000005"),
                  exc(1238, "UC_ERR_INSN_INVALID", "0x25996f4138b", "0xc000001d", "ffff696b746f6d746b6b62746b6a6e")]
        events += [sc(1241 + 3 * i, "NtRaiseException",
                      [hex(0x7FBFFDC0 if i == 0 else 0x7FBFF350 - (i - 1) * 0x5A0),
                       hex(0x7FBFF8D0 if i == 0 else 0x7FBFF3F0 - (i - 1) * 0x5A0), "0x0", "0x3"],
                      by="default", reason="exception_dispatch_unsupported") for i in range(count)]
        return events + [halt(5588, "UC_ERR_WRITE_UNMAPPED", "0x180012cf6", rcx="0x7fa00f0c")] + finish(5589, "0xc0000005")

    def child_events(self, stopped=False):
        """rX03_rv1·r09 6c9c45fbe531 seq 2263 · 2766 · 4149 ~ 4224 — 루트 정상 종료 추가."""
        pid, tid = "0x1018", "0x101c"
        events = [start(self.sha12), entry(173, "0x140083b40"),
                  child_map(2092, "cmstp.exe", "0x1e000", pid), child_made(2097, pid, tid),
                  on(pid, imap(2263, "kernel32.dll", "0x7ffffff20000", "0xcb000"), tid),
                  on(pid, entry(2766, "0x140001140"), tid)]
        if stopped:
            events += [on(pid, halt(4149, "UC_ERR_READ_UNMAPPED", "0x7ffffff4ff87", rcx="0x25996d8a508"), tid),
                       on(pid, finish(4150, "0xc0000005")[0], tid)]
        else:
            events += [on(pid, exc(4149, "UC_ERR_READ_UNMAPPED", "0x7ffffff4ff87", "0xc0000005"), tid),
                       on(pid, sc(4217, "NtRaiseHardError", ["0xd0000144"], by="default"), tid),
                       on(pid, sc(4223, "NtTerminateProcess", [SELF, "0xc0000005"]), tid),
                       on(pid, finish(4224, "0xc0000005")[0], tid)]
        return events + [sc(5000, "NtTerminateProcess", [SELF, "0x0"])] + finish(5001, "0x00000000")

    def il_row(self, diag):
        """rY03_rv1 242c3f596de9 seq 92 ~ 94 · diag 71 · 135 — IL 전용 초기화 실패."""
        sha = "242c3f596de9d602862a753ab772b6d2a02094bb330d719fd205bde1253bb005"
        events = [start(sha), sc(92, "NtSetInformationProcess", [SELF, "0x70", "0x7fbff570", "0x8"],
                                   by="default", reason="unsupported_process_info_class"),
                  sc(93, "NtSetInformationThread", ["0xfffffffffffffffe", "0x39", "0x7fbff540", "0x18"],
                     by="default", reason="unsupported_thread_info_class")] + finish(94, code=1)
        return self.case_row(sha, "malware", events, META_EXIT1, stderr_init(sha, "0xc0000001"), diag)

    def test_x01_unhandled_exe(self):
        # rX03_rv1 28e6971a3084 seq 176 · 190 · 277 · 281 ~ 283
        events = [start(self.sha1), entry(176, "0x14000c0a0"),
                  exc(190, "UC_ERR_READ_UNMAPPED", "0x14001a6bb", "0xc0000005"),
                  sc(277, "NtRaiseHardError", ["0xd0000144"], by="default"),
                  sc(281, "NtTerminateProcess", [SELF, "0xc0000005"])] + finish(282, "0xc0000005")
        row = self.run_case(self.sha1, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED")
        self.assertEqual(row["end_seq"], 190)
        self.assertIn("0xd0000144", row["note"])

    def test_x02_unhandled_dll(self):
        # rX03_rv1 99a9e0c9abd7 seq 173 · 227 · 335 · 433 ~ 437
        events = [start(self.sha2), imap(173, "MSVCRT.dll", "0x7fffffa60000", "0xa9000"),
                  entry(227, "0x401500"), exc(335, "UC_ERR_READ_UNMAPPED", "0x7fffffadb7e1", "0xc0000005"),
                  sc(433, "NtRaiseHardError", ["0xd0000144"], by="default"),
                  sc(435, "NtTerminateProcess", [SELF, "0xc0000005"])] + finish(436, "0xc0000005")
        row = self.run_case(self.sha2, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → msvcrt.dll+0x7b7e1")
        self.assertEqual(row["end_seq"], 335)

    def test_x03_handled(self):
        # rX03_rv1 0769bc260670 seq 1553 · 2099 ~ 2100
        events = [start(self.sha3), entry(178, "0x10e4058"),
                  exc(1553, "UC_ERR_WRITE_UNMAPPED", "0xa44d1c", "0xc0000005"),
                  sc(2099, "NtTerminateProcess", [SELF, "0x0"])] + finish(2100, "0x00000000")
        self.assertEqual(self.run_case(self.sha3, "malware", events, META_EXIT0)["candidate"], "done")
        for bad in ({}, {"rip": "not-hex"}, {"code": "not-hex"}, {"reason": None}):
            with self.subTest(bad=bad):
                scan = round_classify.EventScan()
                scan.feed(dict(exc(1, "UC_ERR_INSN_INVALID", "0x1", "0xc000001d"), **bad)
                          if bad else {"ev": "exception"})
                self.assertFalse(scan.exceptions)

    def test_x04_handled_other_instruction(self):
        # rX03_rv1 02a4bea6997e seq 320 · 1139 ~ 1140
        events = [start(self.sha4), entry(178, "0x14007d180"),
                  exc(320, "UC_ERR_INSN_INVALID", "0x140001de4", "0xc000001d", self.other),
                  sc(1139, "NtTerminateProcess", [SELF, "0x2"])] + finish(1140, "0x00000002")
        self.assertEqual(self.run_case(self.sha4, "malware", events, META_EXIT0)["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID → handled_exit")

    def test_x05_avx_exception(self):
        # rX03_rv1 092b2fd34aee seq 830 · 914 ~ 917
        row = self.run_case(self.sha5, "normal", self.avx_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID → avx256")
        self.assertEqual(row["end_seq"], 830)

    def test_x06_avx_stop_c5(self):
        # r09 092b2fd34aee seq 830 — 새 exception 끝과 candidate 같음
        old = self.case_row(self.sha5, "normal", self.avx_events(True), META_EXIT1)
        new = self.case_row(self.sha5, "normal", self.avx_events(), META_EXIT0)
        self.assertEqual(old["candidate"], new["candidate"])

    def test_x07_avx_stop_c4(self):
        # r09 db62898f62c7 seq 1831 · QA r09 AVX 도구 규칙
        sha = "db62898f62c73048b209475dd5dcec2c34867fba74182bd8a16ce340bdb27058"
        events = [start(sha), entry(785, "0x140172430"),
                  dict(halt(1831, "UC_ERR_INSN_INVALID", "0x140043817"), insn_bytes="c4c17e6f43c8c5fdef4c2460c5fe7f")]
        self.assertEqual(self.run_case(sha, "malware", events, META_EXIT1)["candidate"],
                         "entry → cpu_exception → UC_ERR_INSN_INVALID → avx256")
        for data in ("c5fc11", "c57d6f", "c5fc10", "c4c17e"):
            self.assertTrue(round_classify.is_avx256(data), data)
        for data in (self.other, None, "zz", "c5", "c4c1", "c5fc", "c4c27e", "c5f810"):
            self.assertFalse(round_classify.is_avx256(data), data)

    def test_x08_other_stop(self):
        # r09 02a4bea6997e seq 320 ~ 321
        row = self.run_case(self.sha4, "malware", self.old_stop_events(), META_EXIT1)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID")
        self.assertEqual(row["end_seq"], 320)

    def test_x09_root_fault_child_timeout(self):
        # r09 02a4bea6997e seq 320 ~ 321 + QA ① 자식 한도 꼴
        events = self.old_stop_events()[:-1] + [child_map(322, "child.exe", "0x10000", "0x1018"),
                                               on("0x1018", entry(323, "0x140001000"))]
        row = self.run_case(self.sha4, "malware", events, META_TIME)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID")
        self.assertEqual(row["end_seq"], 320)

    def test_x10_exception_loop(self):
        # rX03_rv1 5e1d7ed44002 seq 1238 · 1241 ~ · 5588 — 원래 예외로 판정
        count = round_classify.DEFAULT_LOOP_MIN
        row = self.run_case(self.sha10, "malware", self.loop_events(count), META_EXIT1)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_INSN_INVALID")
        self.assertEqual(row["end_seq"], 1238)
        self.assertIn(f"NtRaiseException 기본 대답 되풀이 {count}", row["note"])
        self.assertIn("seq 5588", row["note"])

    def test_x11_below_loop_threshold(self):
        # rX03_rv1 5e1d7ed44002 seq 5588 — 문턱 아래는 기존 stop 판정
        row = self.run_case(self.sha10, "malware", self.loop_events(round_classify.DEFAULT_LOOP_MIN - 1), META_EXIT1)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_WRITE_UNMAPPED → ntdll.dll+0x12cf6")
        self.assertEqual(row["end_seq"], 5588)

    def test_x12_child_exception(self):
        # rX03_rv1 6c9c45fbe531 seq 4149 · 4217 · 4223 ~ 4224
        row = self.run_case(self.sha12, "malware", self.child_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertEqual(row["child_end"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → kernel32.dll+0x2ff87")
        self.assertIn("seq 4149", row["child_note"])

    def test_x13_child_stop_grade(self):
        # r09 6c9c45fbe531 seq 4149 ~ 4150 — 새 꼴과 자식 판정·grade 같음
        old = self.case_row(self.sha12, "malware", self.child_events(True), META_EXIT0)
        new = self.case_row(self.sha12, "malware", self.child_events(), META_EXIT0)
        self.assertEqual(old["candidate"], "done")
        self.assertEqual(old["child_end"], new["child_end"])
        grade = round_classify.grade_sample(self.sha12, "malware", "done", old)
        self.assertEqual((grade["grade"], grade["grade_rule"]), ("fault", "child_end"))

    def test_x14_ilonly(self):
        # rY03_rv1 242c3f596de9 seq 92 ~ 94 · diag 71 · 135
        row = self.il_row(self.il_diag + self.pending_diag)
        self.assertEqual(row["candidate"], "init → no_native_entry → LdrpCorInitialize")
        self.assertEqual(row["end_seq"], 94)
        self.assertIn("IL 전용 .NET", row["note"])
        self.assertEqual(self.il_row(self.il_diag)["candidate"], "init → no_native_entry")
        last = self.pending_diag.replace("LdrpCorInitialize", "LdrpLastPending")
        self.assertEqual(self.il_row(self.il_diag + self.pending_diag + last)["detail"], "LdrpLastPending")

    def test_x15_without_ilonly(self):
        # rY03_rv1 242c3f596de9 — ilonly 문 없으면 기존 엔진 실패
        self.assertEqual(self.il_row(self.pending_diag)["candidate"], "init → engine_failed → 0xc0000001")

    def test_x16_worker_exit(self):
        # rZ01_rv1 a87ec35ffa4d seq 323 ~ 347 — 일꾼 Wait 시간 초과는 잘못 아님
        sha = "a87ec35ffa4d698eddfe69cea22dccba56afe78fbd34529672d3eedc98b84350"
        events = [start(sha), entry(270, "0x1400192e0"),
                  sc(326, "NtWaitForWorkViaWorkerFactory", ["0x64"], status="0x00000102", tid="0x100c"),
                  sc(329, "NtTerminateThread", ["0x0", "0x0"], tid="0x100c"),
                  sc(330, "NtWaitForWorkViaWorkerFactory", ["0x64"], status="0x00000102", tid="0x1010"),
                  sc(334, "NtTerminateThread", ["0x0", "0x0"], tid="0x1010"),
                  sc(339, "NtTerminateThread", ["0x0", "0x0"], status="0xc00000db"),
                  sc(340, "NtTerminateProcess", ["0x0", "0x0"]),
                  sc(345, "NtTerminateProcess", [SELF, "0x0"])] + finish(346, "0x00000000")
        row = self.run_case(sha, "malware", events, META_EXIT0)
        self.assertEqual((row["candidate"], row["done_kind"]), ("done", "zero_light"))
        self.assertNotIn("0x102", row["note"])


class SecondChanceTest(CaseTest):
    """합친 판 둘째 기회 줄에서 원인 예외와 fastfail 판정을 지킨다."""

    case_row = ExceptionEndTest.case_row

    def test_e1_fastfail(self):
        """fastfail 둘째 기회는 종료값과 같은 원인 예외로 남긴다."""
        # r306 rv1 0e8c5884bb51 seq 183 · 355 · 703 ~ 705 [추측] 도구 규칙
        sha = "0e8c5884bb51b2a3cec41b6e6fde9465a983fff3ecd94632ef5aba39e5a18a07"
        fault = exc(703, "UC_ERR_EXCEPTION", "0x7fffff74527e", "0xc0000409", first_chance=False)
        events = [start(sha), ntdll(), imap(183, "ucrtbase.dll", "0x7fffff6a0000", "0x14c000"),
                  entry(355, "0x7ff61a372060"), fault] + finish(704, "0xc0000409")
        row = self.run_case(sha, "normal", events, META_EXIT0)
        offset = 0x7FFFFF74527E - 0x7FFFFF6A0000
        self.assertEqual(row["candidate"], f"entry → cpu_exception → UC_ERR_EXCEPTION → ucrtbase.dll+{offset:#x}")
        self.assertEqual(row["end_seq"], fault["seq"])
        self.assertTrue(row["note"].startswith(
            f"exception {fault['reason']} seq {fault['seq']} → process_exit 0xc0000409 seq {events[-2]['seq']}"))

    def test_e2_raise_after_first_chance(self):
        """둘째 기회 사본만 빼고 칸이 없는 옛 예외는 그대로 넣는다."""
        # r306 rv1 1cde41cfffd3 seq 179 · 184 · 187 ~ 190 [추측] 도구 규칙
        sha = "1cde41cfffd3de0aedad63c0a8515e1ce5eea507e8133aed0f637d316c93800a"
        first = exc(184, "UC_ERR_FETCH_UNMAPPED", "0x0", "0xc0000005")
        second = exc(187, "NtRaiseException", "0x0", "0xc0000005", first_chance=False)
        events = [start(sha), ntdll(), entry(179, "0x7ff61a3ffb60"), first, second,
                  {"seq": 188, "ev": "process_exit", **ids(TID), "status": "0xc0000005"},
                  sc(189, "NtRaiseException", ["0x7fbffce0", "0x7fbff7f0", "0x0", "0x3"], by="service")]
        events += finish(190)
        row = self.case_row(sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_FETCH_UNMAPPED")
        self.assertEqual(row["end_seq"], first["seq"])
        self.assertTrue(row["note"].startswith(
            f"exception {first['reason']} seq {first['seq']} → process_exit 0xc0000005 seq {events[-3]['seq']}"))
        del second["first_chance"]
        old = self.case_row(sha, "normal", events, META_EXIT0)
        self.assertEqual(old["candidate"], "entry → cpu_exception → NtRaiseException")
        self.assertEqual(old["end_seq"], second["seq"])

    def test_e3_handler_exit(self):
        """처리기가 다른 코드로 끝내면 첫 CPU 예외를 처리기 끝으로 고른다."""
        # r306 rv1 594d8f794628 seq 107 · 277 · 1000 · 20096 · 20138 ~ 20141 [추측] 도구 규칙
        sha = "594d8f794628199b92489a42eb97832ef86f23c99561d5115c0b4bd172932cf9"
        first = exc(20096, "UC_ERR_READ_UNMAPPED", "0x7ffffef492a3", "0xc0000005")
        events = [start(sha), ntdll(), imap(107, "kernelbase.dll", "0x7fffff8a0000", "0x402000"),
                  imap(277, "user32.dll", "0x7ffffef40000", "0x1cf000"), entry(1000, "0x407ca0"), first,
                  exc(20138, "NtRaiseException", "0x7fffff9641ca", "0x0eedfade", first_chance=False),
                  {"seq": 20139, "ev": "process_exit", **ids(TID), "status": "0x0eedfade"},
                  sc(20140, "NtRaiseException", ["0x7fbffd10", "0x7fbff6c0", "0x0", "0x3"], by="service")]
        events += finish(20141)
        row = self.run_case(sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → handled_exit")
        self.assertEqual(row["end_seq"], first["seq"])
        self.assertIn(f"rip user32.dll+{0x7FFFFEF492A3 - 0x7FFFFEF40000:#x}", row["note"])

    def test_e4_child_exception(self):
        """루트 정상 종료 뒤 자식 예외도 첫 원인으로 분류한다."""
        # r306 rv1 180e93a091f8 seq 177 · 457 ~ 462 · 779 · 861 ~ 862 · 1106 · 2132 ~ 2136 [추측] 도구 규칙
        sha = "180e93a091f8ab584a827da92c560c78f468c45f2539f73ab2deb308fb837b38"
        child, tid = "0x1010", "0x1014"
        first = exc(2132, "UC_ERR_READ_UNMAPPED", "0x7fffff9876e0", "0xc0000005")
        events = [start(sha), ntdll(), entry(177, "0x7ff61a387130"),
                  child_map(457, "defrag.exe", "0x3b000", child), child_map(458, "ntdll.dll", NTDLL_SIZE, child),
                  child_made(462, child, tid),
                  on(child, imap(779, "kernelbase.dll", "0x7fffff8a0000", "0x402000"), tid),
                  sc(861, "NtTerminateProcess", [SELF, "0x0"]),
                  on("0x1004", {"seq": 862, "ev": "process_exit", "status": "0x00000000"}),
                  on(child, entry(1106, "0x7fffffd9a2e0"), "0x1018"), on(child, first, tid),
                  on(child, exc(2133, "NtRaiseException", "0x7fffff9876e0", "0xc0000005", first_chance=False), tid),
                  on(child, {"seq": 2134, "ev": "process_exit", "status": "0xc0000005"}, tid),
                  on(child, finish(2136)[0], tid)]
        row = self.run_case(sha, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        offset = 0x7FFFFF9876E0 - 0x7FFFFF8A0000
        self.assertEqual(row["child_end"],
                         f"entry → cpu_exception → UC_ERR_READ_UNMAPPED → kernelbase.dll+{offset:#x}")
        self.assertIn(f"seq {first['seq']}", row["child_note"])
        self.assertNotIn("NtRaiseException", row["child_note"])


class StuckRuleTest(CaseTest):
    """r11 알림 등록 막힘의 교착·한도와 반례를 확인한다."""

    SHA = "038cc0421ef5641c0565b39f51a4ce2bb768fa8190da3971c785e292c2f704d2"

    def notify(self, first, port, second, close, create, tid):
        """알림 성공 둘과 포트 기본 대답·이벤트 만들기만 남긴다."""
        # r11 038cc0421ef5 seq 82390 ~ 82427 · 009d7da84784 seq 2197 ~ 2230 [추측] 도구 규칙
        handle, event, iosb = {82390: ("0x238", "0x23c", "0x7f1fcf80"),
                               2197: ("0x1a4", "0x220", "0x7fbfe400"),
                               21983: ("0x5ec", "0x5f0", "0x7fbfa3e0"),
                               40933: ("0x230", "0x234", "0x7fbfb970")}[first]
        args = [handle, event, "0x0", "0x0", iosb, "0x7fff0012000f"]
        return [sc(first, "NtDeviceIoControlFile", args, tid=tid),
                named(sc(port, "NtAlpcConnectPort", [], by="default", reason="alpc_message_attributes_unsupported", tid=tid),
                      port_name="\\RPC Control\\epmapper"),
                sc(second, "NtDeviceIoControlFile", args, tid=tid),
                sc(close, "NtClose", [], tid=tid), sc(create, "NtCreateEvent", [], tid=tid)]

    def stuck_events(self):
        """대표 한도 로그에서 막힌 스레드 구간을 줄인다."""
        # r11 038cc0421ef5 seq 82214 · 82388 ~ 82428 [추측] 도구 규칙
        return ([start(self.SHA), ntdll(), entry(7, "0x140001000"),
                 call(82214, "winhttp.dll!WinHttpSendRequest", caller="anon", tid="0x101c"),
                 named(sc(82388, "NtCreateFile", [], tid="0x101c"), obj_name="\\??\\Nsi")]
                + self.notify(82390, 82399, 82425, 82426, 82427, "0x101c")
                + [sc(82428, "NtAllocateVirtualMemory", [], by="service", tid="0x101c")])

    def waiting_tail(self, last):
        """다른 스레드 기다림을 최다로 만들고 마지막 seq 를 맞춘다."""
        # r11 038cc0421ef5 seq 82428 뒤 0x1010 고리 [추측] 도구 규칙
        return [sc(last - 19 + i, "NtWaitForSingleObject", [], tid="0x1010") for i in range(20)]

    def log_row(self, events, last=None):
        """문턱을 넘긴 기다림 꼬리를 붙여 로그 한도를 분류한다."""
        # r11 038cc0421ef5 seq 82428 뒤 [추측] 도구 규칙
        last = 82428 + round_classify.STUCK_QUIET_LINES + 1 if last is None else last
        return self.run_case(self.SHA, "malware", events + self.waiting_tail(last), META_LOG)

    def test_s1_stuck_limit(self):
        """막힌 부름과 알림·포트 수를 끝 창보다 먼저 설명한다."""
        # r11 038cc0421ef5 seq 82214 ~ 82428 [추측] 도구 규칙
        events = self.stuck_events()
        row = self.log_row(events)
        self.assertEqual(row["candidate"], "entry → log_limit → NtWaitForSingleObject → nsi_notify_rpc")
        for piece in ("막힌 스레드 0x101c", "WinHttpSendRequest seq 82214",
                      f"Nsi 0x12000f 성공 ×{sum(e.get('name') == 'NtDeviceIoControlFile' for e in events)}",
                      f"epmapper 기본 대답 ×{sum(e.get('name') == 'NtAlpcConnectPort' for e in events)}"):
            self.assertIn(piece, row["note"])
        self.assertLess(row["note"].index("막힌 스레드"), row["note"].index("끝 1000 줄"))

    def test_s2_quiet_boundary(self):
        """조용한 줄 수가 문턱과 같으면 막힘 후보에서 뺀다."""
        # r11 038cc0421ef5 seq 82428 기준 경계 [추측] 도구 규칙
        row = self.log_row(self.stuck_events(), 82428 + round_classify.STUCK_QUIET_LINES)
        self.assertNotIn("nsi_notify_rpc", row["candidate"])

    def test_s3_no_epmapper(self):
        """포트 근거가 없으면 막힘을 추정하지 않는다."""
        # r11 038cc0421ef5 seq 82399 제거 [추측] 도구 규칙
        row = self.log_row([e for e in self.stuck_events() if e["seq"] != 82399])
        self.assertNotIn("nsi_notify_rpc", row["candidate"])

    def test_s4_nsi_failed(self):
        """알림 실패는 성공 횟수로 세지 않는다."""
        # r11 038cc0421ef5 seq 82390 · 82425 실패 반례 [추측] 도구 규칙
        events = self.stuck_events()
        for event in events:
            if event.get("name") == "NtDeviceIoControlFile":
                event["status"] = "0xc0000024"
        self.assertNotIn("nsi_notify_rpc", self.log_row(events)["candidate"])

    def test_s5_call_returned(self):
        """돌아온 부름은 조용하더라도 열린 망 부름이 아니다."""
        # r11 038cc0421ef5 seq 82214 부름에 반환을 더한 반례 [추측] 도구 규칙
        events = self.stuck_events() + [ret(82429, 82214, "winhttp.dll!WinHttpSendRequest", "0x0", tid="0x101c")]
        row = self.log_row(events, 82429 + round_classify.STUCK_QUIET_LINES + 1)
        self.assertNotIn("nsi_notify_rpc", row["candidate"])

    def test_s6_create_outside_three(self):
        """최근 syscall 셋에서 이벤트 만들기가 밀리면 후보가 아니다."""
        # r11 038cc0421ef5 seq 82427 뒤 닫기 셋 반례 [추측] 도구 규칙
        events = self.stuck_events() + [sc(seq, "NtClose", [], tid="0x101c") for seq in range(82429, 82432)]
        row = self.log_row(events, 82431 + round_classify.STUCK_QUIET_LINES + 1)
        self.assertNotIn("nsi_notify_rpc", row["candidate"])

    def deadlock_events(self, with_call=True):
        """교착은 열린 부름이 없는 대표도 같은 알림 근거로 만든다."""
        # r11 009d7da84784 seq 2063 ~ 2233 · 12bd04e583ef seq 21983 ~ 22017 [추측] 도구 규칙
        events = [start(self.SHA), ntdll(), entry(7, "0x140001000")]
        if with_call:
            events += [call(2063, "WINHTTP.DLL!WinHttpSendRequest")]
            events += self.notify(2197, 2204, 2228, 2229, 2230, TID)
        else:
            events += self.notify(21983, 21990, 22014, 22015, 22016, TID)
        stop = halt(2233 if with_call else 22017, "NO_READY_THREAD", "0x7fffffee0e42")
        stop["waiters"] = [{"tid": TID, "name": "NtWaitForSingleObject"},
                           {"tid": "0x100c", "name": "NtWaitForWorkViaWorkerFactory"},
                           {"tid": "0x1010", "name": "NtWaitForWorkViaWorkerFactory"}]
        return events + [stop]

    def test_s7_deadlock_call(self):
        """교착의 기존 기다림 설명 앞에 열린 부름을 보탠다."""
        # r11 009d7da84784 seq 2063 ~ 2233 [추측] 도구 규칙
        events = self.deadlock_events()
        row = self.run_case(self.SHA, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → deadlock → NtWaitForSingleObject → nsi_notify_rpc")
        self.assertEqual(row["end_seq"], events[-1]["seq"])
        self.assertTrue(row["note"].startswith("stop NO_READY_THREAD seq 2233 · 막힌 스레드 0x1008 WINHTTP.DLL!WinHttpSendRequest seq 2063"))
        self.assertTrue(row["note"].endswith(f"— 잠든 스레드 {len(events[-1]['waiters'])}"))

    def test_s8_deadlock_no_call(self):
        """교착에는 망 부름 기록이 없어도 막힌 스레드를 붙인다."""
        # r11 12bd04e583ef seq 21983 ~ 22017 [추측] 도구 규칙
        row = self.run_case(self.SHA, "normal", self.deadlock_events(False), META_EXIT0)
        self.assertEqual(row["candidate"], "entry → deadlock → NtWaitForSingleObject → nsi_notify_rpc")
        self.assertIn("막힌 스레드 0x1008 마지막 NtCreateEvent", row["note"])
        self.assertNotIn("WinHttp", row["note"])

    def test_s9_proxy_counterexample(self):
        """epmapper 없는 프록시 부름은 막힘으로 바꾸지 않는다."""
        # r11 009ee3f5c336 seq 2640 · 267072 ~ 267078 · 267346 [추측] 도구 규칙
        events = [start(self.SHA), ntdll(), entry(7, "0x140001000"),
                  sc(2640, "NtDeviceIoControlFile", ["0x238", "0x23c", "0x0", "0x0", "0x0", "0x12000f"]),
                  call(267072, "winhttp.dll!WinHttpGetProxyForUrl", tid="0x1024")]
        names = ("NtCreateEvent", "NtCreateEvent", "NtSetInformationObject", "NtCreateEvent",
                 "NtOpenThreadToken", "NtReleaseWorkerFactoryWorker")
        events += [sc(267073 + i, name, [], tid="0x1024") for i, name in enumerate(names)]
        self.assertNotIn("nsi_notify_rpc", self.log_row(events, 267346)["candidate"])

    def test_s10_stuck_time(self):
        """시간 한도에서도 끝 창의 API 이름 뒤에 막힘을 붙인다."""
        # r11 09ebf22d19a2 seq 40756 · 40931 ~ 40970 · 176234 [추측] 도구 규칙
        events = [start(self.SHA), ntdll(), entry(7, "0x140001000"),
                  call(40756, "winhttp.dll!WinHttpSendRequest", caller="anon"),
                  named(sc(40931, "NtCreateFile", []), obj_name="\\??\\Nsi")]
        events += self.notify(40933, 40941, 40967, 40968, 40969, TID)
        events += [sc(40970, "NtAllocateVirtualMemory", [], by="service")]
        events += [call(176215 + i, "kernel32.dll!GetQueuedCompletionStatusEx", tid="0x1010") for i in range(20)]
        row = GradeLoopTest.time_case(self, self.SHA, events)
        self.assertEqual(row["candidate"], "entry → time_limit → GetQueuedCompletionStatusEx → nsi_notify_rpc")


    def test_s11_team_epmapper(self):
        """서버 없음 답을 받은 포트 연결에는 알림 막힘을 붙이지 않는다."""
        # r306 rv1 009d7da84784 seq 2191 꼴 · S7 줄 차례 유지 [추측] 도구 규칙
        events = self.deadlock_events()
        for i, event in enumerate(events):
            if event.get("name") == "NtAlpcConnectPort":
                events[i] = named(sc(event["seq"], "NtAlpcConnectPort", [], status="0xc0000034", by="team"),
                                  port_name="\\RPC Control\\epmapper")
        row = self.run_case(self.SHA, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → deadlock → NtWaitForSingleObject")


class CopyRuleTest(CaseTest):
    """r11 사본 가짜 성공의 이름·옵션·순서 경계를 확인한다."""

    SHA = "01d56e9f4bfc02d3b968b1cea2f4ed8870df97ac4caba245e528ee5ddbe1d8c8"
    DEST = "\\??\\C:\\ProgramData\\bluqj.exe"

    def creates(self, first=2959, second=2969, options="0x10000044", dest=None):
        """원본과 목적지의 확장 만들기 기본 대답을 만든다."""
        # r11 01d56e9f4bfc seq 2959 · 2969 · 1045f5137b6f seq 11983 · 11993 [추측] 도구 규칙
        sha = "1045f5137b6f1dae238194bcf8ba9afcb3b196c25824b89e963f98d68cbb2d91" if first == 11983 else self.SHA
        source = "\\??\\C:\\Users\\acl11\\Desktop\\" + sha + ".exe"
        source_args, dest_args = {
            2959: (["0x7fbff758", "0x80100080", "0x7fbff858", "0x7fbff788", "0x0", "0x0", "0x5", "0x1"],
                   ["0x7fbfd658", "0xc0150081", "0x7fbfd880", "0x7fbfd6e0", "0x0", "0x0", "0x0", "0x7fff00000005"]),
            8778: (["0x7fbff298", "0x80100080", "0x7fbff398", "0x7fbff2c8", "0x0", "0x0", "0x5", "0x1"],
                   ["0x7fbfd198", "0xc0150081", "0x7fbfd3c0", "0x7fbfd220", "0x0", "0x0", "0x0", "0x5"]),
            11983: (["0x7fbfe188", "0x80100080", "0x7fbfe288", "0x7fbfe1b8", "0x0", "0x0", "0x5", "0x1"],
                    ["0x7fbfc088", "0xc0150081", "0x7fbfc2b0", "0x7fbfc110", "0x0", "0x7fff00000000", "0x0", "0x5"])}[first]
        if first == 8778:
            source = "\\??\\C:\\Users\\acl11\\AppData\\Roaming\\AskLink\\4.0.39.0\\AskLink.exe"
            dest = source.replace("AskLink.exe", "AskLinkSession.exe")
        return [named(sc(first, "NtCreateFile", source_args + ["0x10200044" if options != "0x420060" else options],
                         by="default", reason="create_options_unsupported"), obj_name=source),
                named(sc(second, "NtCreateFile", dest_args + [options], by="default", reason="create_options_unsupported"),
                      obj_name=dest or self.DEST)]

    def copy_events(self, status="0xc0000034", options="0x10000044", reopen=3181):
        """CopyFile 성공 반환 뒤 사본 재열기와 정상 종료를 남긴다."""
        # r11 01d56e9f4bfc seq 271 · 2955 ~ 2980 · 3181 · 3366 · 3459 ~ 3460 [추측] 도구 규칙
        events = [start(self.SHA), ntdll(), entry(271, "0x140002d34"), call(2955, "kernel32.dll!CopyFileA")]
        events += self.creates(options=options) + [ret(2980, 2955, "kernel32.dll!CopyFileA", "0x1")]
        events += [named(sc(reopen, "NtOpenFile", [], status), obj_name=self.DEST)] if reopen else []
        events += [sc(3366, "NtTerminateProcess", ["0x0", "0x0"]), sc(3459, "NtTerminateProcess", [SELF, "0x0"])]
        return sorted(events + finish(3460, "0x00000000"), key=lambda event: event["seq"])

    def test_c1_copy_done(self):
        """가짜 성공을 done 대신 최초 목적지 만들기 위치로 돌린다."""
        # r11 01d56e9f4bfc seq 2969 → 3181 → 3460 [추측] 도구 규칙
        row = self.run_case(self.SHA, "malware", self.copy_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile → copyfile_fake_success")
        self.assertEqual((row["end_seq"], row["stage"], row["done_kind"]), (2969, "exit", None))
        self.assertIn("옵션 0x10000044 seq 2969", row["note"])
        self.assertIn("0xc0000034 seq 3181", row["note"])

    def test_c2_not_reused(self):
        """만들기만 있고 재사용 실패가 없으면 done 을 지킨다."""
        # r11 77193b76e714 seq 8778 · 8788 (다시 안 씀) [추측] 도구 규칙
        events = [start(self.SHA), ntdll(), entry(271, "0x140002d34")]
        events += self.creates(8778, 8788) + finish(8789, "0x00000000")
        self.assertEqual(self.run_case(self.SHA, "malware", events, META_EXIT0)["candidate"], "done")

    def test_c3_reopen_success(self):
        """재열기 성공은 사본 없음의 근거가 아니다."""
        # r11 01d56e9f4bfc seq 3181 성공 반례 [추측] 도구 규칙
        row = self.run_case(self.SHA, "malware", self.copy_events(status="0x00000000"), META_EXIT0)
        self.assertEqual(row["candidate"], "done")

    def test_c4_no_extended_bit(self):
        """확장 만들기 비트 없는 같은 이유 글은 제외한다."""
        # r11 01d56e9f4bfc seq 2959 · 2969 옵션 반례 [추측] 도구 규칙
        row = self.run_case(self.SHA, "malware", self.copy_events(options="0x420060"), META_EXIT0)
        self.assertEqual(row["candidate"], "done")

    def test_c5_copy_limit(self):
        """옵션 위 비트를 버리고 한도 세부 뒤에도 사본 실패를 붙인다."""
        # r11 1045f5137b6f seq 11983 · 11993 → 12020 [추측] 도구 규칙
        dest = "\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp\\0zoohbdnpdck.scr"
        events = [start(self.SHA), ntdll(), entry(271, "0x140002d34")]
        events += self.creates(11983, 11993, "0x7ff610000044", dest)
        events += [named(sc(12020, "NtCreateFile", [], "0xc0000034"), obj_name=dest)]
        events += [call(12021 + i, "ucrtbase.dll!memcpy") for i in range(20)]
        row = self.run_case(self.SHA, "malware", events, META_LOG)
        self.assertEqual(row["candidate"], "entry → log_limit → memcpy → copyfile_fake_success")

    def test_c6_reopen_first(self):
        """만들기보다 먼저 나온 없음은 사본 실패로 잇지 않는다."""
        # r11 01d56e9f4bfc seq 3181 을 2950 으로 옮긴 순서 반례 [추측] 도구 규칙
        row = self.run_case(self.SHA, "malware", self.copy_events(reopen=2950), META_EXIT0)
        self.assertEqual(row["candidate"], "done")


    def test_c7_child_copy_root_reopen(self):
        """자식 만들기와 루트 재열기를 실행 전체로 잇고 자식 판정은 지킨다."""
        # r11 9bf329ab9bea seq 1673 · 2716 ~ 2741 (자식 0x1018) · 3247 (루트) · 8608 ~ 8610 [추측] 도구 규칙
        sha = "9bf329ab9beaeaeb83697a149f08bb4334ca5add93c76d8389c4c11ccae0ecbc"
        child, tid = "0x1018", "0x101c"
        folder = "\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp\\"
        source, dest = folder + "REG9680.tmp", folder + "registry_SIH.txt"
        source_args = ["0x7fbff648", "0x80100080", "0x7fbff748", "0x7fbff678", "0x0",
                       "0x33003300000000", "0x7d004300000005", "0x1", "0x10200044"]
        dest_args = ["0x7fbfd548", "0xc0150081", "0x7fbfd770", "0x7fbfd5d0", "0x0",
                     "0x25900000000", "0x0", "0x7fff00000005", "0x25910000044"]
        events = [start(sha), ntdll(), entry(519, "0x7ff61a371480"),
                  child_map(1671, "reg.exe", "0x20000", child), child_map(1672, "ntdll.dll", NTDLL_SIZE, child),
                  on("0x1004", child_made(1673, child, tid), "0x1014")]
        middle = [entry(1967, "0x7ff61a371310"), call(2716, "kernelbase.dll!CopyFileW"),
                  named(sc(2720, "NtCreateFile", source_args, by="default", reason="create_options_unsupported"),
                        obj_name=source),
                  named(sc(2730, "NtCreateFile", dest_args, by="default", reason="create_options_unsupported"),
                        obj_name=dest), ret(2741, 2716, "kernelbase.dll!CopyFileW", "0x1"),
                  {"seq": 3242, "ev": "process_exit", "status": "0x00000000"}]
        events += [on(child, event, tid) for event in middle]
        events += [named(sc(3247, "NtCreateFile", [], "0xc0000034", tid="0x1014"), obj_name=dest),
                   sc(8608, "NtTerminateProcess", [SELF, "0x80070057"])] + finish(8609, "0x80070057")
        row = self.run_case(sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtCreateFile → copyfile_fake_success")
        self.assertEqual((row["end_seq"], row["stage"]), (2730, "exit"))
        self.assertIn("옵션 0x10000044 seq 2730", row["note"])
        self.assertIn("NtCreateFile 0xc0000034 seq 3247", row["note"])
        self.assertNotIn("copyfile_fake_success", row["child_end"] or "")


    def test_c8_copy_after_root_exit(self):
        """루트 종료 뒤 자식 사본은 제외하고 종료를 늦추면 근거로 쓴다."""
        # r11 1c3512436ae6 seq 658 · 10040 ~ 10045 · 10832 · 11711 ~ 11712 · 15736 · 15763 · 15766 [추측] 도구 규칙
        sha = "1c3512436ae699c6d4ddb61628a030b90c85dae2c0465e879a815b0d3858c07f"
        child, tid = "0x1018", "0x101c"
        dest = "\\??\\C:\\Users\\acl11\\AppData\\Local\\Cache\\4xp8zvpi\\icjapwfo.exe"
        args = ["0x7fbfcaa8", "0xc0150081", "0x7fbfccd0", "0x7fbfcb30", "0x0", "0x7fff00000000",
                "0x0", "0x25900000005", "0x10000044", "0x7fbfcca0", "0x25900000020"]
        events = [start(sha), ntdll(), entry(658, "0x7ff61a67a76c"),
                  child_map(10040, sha + ".exe", "0x578000", child),
                  child_map(10041, "ntdll.dll", NTDLL_SIZE, child), child_made(10045, child, tid),
                  on(child, entry(10832, "0x7ff61a67a76c"), tid)]
        terminate = sc(11711, "NtTerminateProcess", [SELF, "0x0"])
        exited = on("0x1004", {"seq": 11712, "ev": "process_exit", "status": "0x00000000"})
        events += [terminate, exited,
                   on(child, named(sc(15736, "NtCreateFile", args, by="default",
                                      reason="create_options_unsupported"), obj_name=dest), tid),
                   on(child, named(sc(15763, "NtCreateFile", [], status="0xc0000034"), obj_name=dest), tid)]
        reopened = events[-1]
        # seq 15766 자식 줄을 남겨 루트 끝을 늦춰도 끝 주인과 META_TIME 판정 경로를 지킨다.
        events += [on(child, ret(15766, 15765, "kernel32.dll!GetLastError", "0x2"), tid)]
        row = ExceptionEndTest.case_row(self, sha, "malware", events, META_TIME)
        self.assertEqual(row["candidate"], "done")
        self.assertNotIn("copyfile_fake_success", row["child_end"] or "")
        terminate["seq"], exited["seq"] = reopened["seq"] + 1, reopened["seq"] + 2
        later = ExceptionEndTest.case_row(self, sha, "malware", sorted(events, key=lambda e: e["seq"]), META_TIME)
        self.assertEqual(later["candidate"], "exit → syscall_default → NtCreateFile → copyfile_fake_success")


class GradeLoopTest(CaseTest):
    """QA r09 손 보정의 고리·실패 종료·기다림·이유 표 사례다."""

    SHA_NSI = "009ee3f5c3363f2e86ee4e1bc815ea75575f4411f2986932d5636a4a154c3a55"
    SHA_PORT = "00f799dc6756579035e233ae0212704407dc30cfba938152baea9e2cfc21edf7"
    SHA_CHILD = "0e9b7cf7b38ec7d33278e3b5c883636871b53ce987ebcc298acdc26a0fd44268"
    SHA_BIND = "113293ec6a77e2b12dbf554bb2548fadfd5bab249b16f45882e2d6dbe255b394"
    summary = SummaryTest.summary

    def test_p1_connect_offline(self):
        """포트 기본 대답 없는 ConnectEx 고리는 오프라인 재시도로 쓴다."""
        # r11 6b8870a3bd01 seq 10687 · 10724 [추측] 도구 규칙
        events = [start(self.SHA_PORT), ntdll(), entry(7, "0x140001000")]
        events += [sc(10687 + i * (10724 - 10687), "NtDeviceIoControlFile",
                      ["0x134", "0x0", "0x0", "0xc000088ae8", "0xc000088ae8", "0x259000120c7"],
                      "0xc000023c") for i in range(round_classify.CONNECT_EX_MIN)]
        row = self.time_case(self.SHA_PORT, events)
        self.assertEqual(row["candidate"], "entry → time_limit → NtDeviceIoControlFile → connect_offline_retry")
        self.assertIn(f"ConnectEx 0xc000023c ×{round_classify.CONNECT_EX_MIN} · 포트 묶기 기본 대답 ×0", row["note"])

    def nsi_events(self):
        """위 비트가 섞인 Nsi 열기·어댑터 묻기 두 쌍이다."""
        # r09 009ee3f5c336 seq 263202 ~ 263208
        events = [start(self.SHA_NSI), ntdll(), entry(7, "0x140001000")]
        rows = ((263202, ["0x7fbff910", "0x100080", "0x7fbff998", "0x7fbff940", "0x0", "0x0",
                          "0x3", "0x1", "0x20040", "0x0", "0x0"],
                 [SELF, "0x220", "0x0", "0x0", "0x7fbffad0", "0x10012000f", "0x7fbffae0", "0x68", "0x7fbffae0", "0x68"]),
                (263206, ["0x7fbff7f0", "0x100080", "0x7fbff878", "0x7fbff820", "0x0", "0x0",
                          "0x3", "0x1", "0x20040", "0x0", "0x7fff00000000"],
                 [SELF, "0x220", "0x0", "0x0", "0x7fbffb00", "0x9a880012001b", "0x7fbffa90", "0x70", "0x7fbffa90", "0x70"]))
        for seq, opening, ioctl in rows:
            events += [named(sc(seq, "NtCreateFile", opening, by="default", reason="path_prefix_unsupported"),
                             obj_root="0x0", obj_name="\\??\\Nsi"),
                       sc(seq + 2, "NtDeviceIoControlFile", ioctl, "0xc0000024")]
        return events

    def port_events(self, turns):
        """포트 묶기 둘·ConnectEx 하나인 바퀴를 seq만 옮겨 쌓는다."""
        # r09 00f799dc6756 seq 17378 · 17381 · 17384 · 17388
        events = [start(self.SHA_PORT), ntdll(), entry(7, "0x140001000")]
        for turn in range(turns):
            delta = turn * 100
            for seq, args in ((17378, ["0x134", "0x7fbffd40", "0x7fbffd30", "0x10", "0x1e"]),
                              (17381, ["0x134", "0x7fbffd40", "0x7fbffd68", "0x4", "0x29"])):
                events.append(sc(seq + delta, "NtSetInformationFile", args, by="default",
                                 reason="unsupported_file_information_class"))
            events += [sc(17384 + delta, "NtDeviceIoControlFile",
                          ["0x134", "0x130", "0x0", "0x0", "0x7fbffc08", "0x12003",
                           "0x7fbffc50", "0x14", "0x7fbffc50", "0x25900000010"], "0x00000103"),
                       sc(17388 + delta, "NtDeviceIoControlFile",
                          ["0x134", "0x0", "0x0", "0xc00008f768", "0xc00008f768", "0x259000120c7",
                           "0x7fbffc78", "0x2590000001a", "0x0", "0x0"], "0xc000023c")]
        return events

    def time_case(self, sha, events):
        """작은 시험 로그에서도 조용한 시간 가지를 지나 고리를 본다."""
        # [추측] 도구 규칙 — QA r09 손 보정, 기존 P1 시험과 같은 패치
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):
            return self.run_case(sha, "malware", events, META_TIME)

    def test_l1_nsi_loop(self):
        """Nsi 고리 세부와 잘리지 않는 note 앞자리를 확인한다."""
        # r09 009ee3f5c336 seq 263202 ~ 263208
        events = self.nsi_events()
        row = self.time_case(self.SHA_NSI, events)
        counts = self.net_counts(events)
        self.assertEqual(row["candidate"], "entry → time_limit → NtCreateFile → nsi_unsupported")
        self.assertIn(f"\\??\\Nsi 열기 기본 대답 ×{counts['nsi']}", row["note"])
        self.assertIn(f"어댑터 묻기 0xc0000024 ×{counts['nsi_fail']}", row["note"])
        self.assertLess(row["note"].index("끝 3000 줄"), row["note"].index("끝 1000 줄"))

    def net_counts(self, events):
        """사례에 넣은 표시별 줄 수를 센다."""
        # [추측] 도구 규칙 — QA r09 손 보정의 표시 수
        return {"nsi": sum(event.get("name") == "NtCreateFile" for event in events),
                "nsi_fail": sum(event.get("status") == "0xc0000024" for event in events),
                "connect_ex": sum(event.get("status") == "0xc000023c" for event in events),
                "port": sum(event.get("name") == "NtSetInformationFile" for event in events)}

    def test_l2_nsi_below(self):
        """Nsi 열기가 문턱 아래면 기존 한도 세부를 쓴다."""
        # r09 009ee3f5c336 seq 263202 · 263204
        row = self.time_case(self.SHA_NSI, self.nsi_events()[:5])
        self.assertEqual(row["cause"], "time_limit")
        self.assertNotIn("nsi_unsupported", row["candidate"])
        self.assertNotIn("끝 3000 줄", row["note"])

    def test_l3_port_loop(self):
        """ConnectEx 문턱과 포트 줄 수·전체 실패 수를 확인한다."""
        # r09 00f799dc6756 seq 17378 ~ 17388 반복 꼴
        events = self.port_events(round_classify.CONNECT_EX_MIN)
        row = self.time_case(self.SHA_PORT, events)
        counts = self.net_counts(events)
        self.assertEqual(row["candidate"], "entry → time_limit → NtSetInformationFile → iocp_bind_default")
        self.assertEqual(row["connect_fail"], counts["connect_ex"])
        self.assertIn(f"ConnectEx 0xc000023c ×{counts['connect_ex']} · 포트 묶기 기본 대답 ×{counts['port']}", row["note"])

    def test_l4_port_below(self):
        """ConnectEx 문턱 아래는 고리로 가르지 않는다."""
        # r09 00f799dc6756 seq 17378 ~ 17388 반복 꼴
        events = self.port_events(round_classify.CONNECT_EX_MIN - 1)
        row = self.run_case(self.SHA_PORT, "malware", events, META_LOG)
        self.assertNotIn("iocp_bind_default", row["candidate"])
        self.assertEqual(row["connect_fail"], self.net_counts(events)["connect_ex"])

    def test_l5_outside_window(self):
        """고리가 창 밖으로 밀려도 전체 ConnectEx 실패 셈은 남는다."""
        # r09 00f799dc6756 seq 17378 ~ 17388 + 창을 밀어내는 팀원 닫기 꼴
        events = self.port_events(round_classify.CONNECT_EX_MIN)
        count = self.net_counts(events)["connect_ex"]
        events += [sc(20000 + i, "NtClose", []) for i in range(round_classify.NET_TAIL_LINES)]
        row = self.run_case(self.SHA_PORT, "malware", events, META_LOG)
        self.assertNotIn("iocp_bind_default", row["candidate"])
        self.assertNotIn("nsi_unsupported", row["candidate"])
        self.assertEqual(row["connect_fail"], count)

    def test_l6_quiet_first(self):
        """논리 줄이 적은 실행은 고리보다 조용한 시간 판정이 먼저다."""
        # r09 009ee3f5c336 seq 263202 ~ 263208 축약 꼴
        events = self.nsi_events()
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", max(event["seq"] for event in events) + 1):
            row = self.run_case(self.SHA_NSI, "malware", events, META_TIME)
            self.assertEqual(row["candidate"], "entry → time_limit → no_events")

    def child_events(self, status):
        """PowerShell 자식 종료와 루트 정상 종료를 나눈다."""
        # r09 0e9b7cf7b38e seq 4308 · 4309 · 4313 · 16041 ~ 16042 · 21480
        pid, tid = "0x1020", "0x1024"
        return [start(self.SHA_CHILD), entry(7, "0x140001000"),
                child_map(4308, "powershell.exe", "0x7a000", pid),
                child_map(4309, "ntdll.dll", NTDLL_SIZE, pid), child_made(4313, pid, tid),
                on(pid, sc(16041, "NtTerminateProcess", [SELF, status, "0x7fbffa80", "0x7fc01290"]), tid),
                on(pid, {"seq": 16042, "ev": "process_exit", "status": status}, tid),
                sc(21479, "NtTerminateProcess", [SELF, "0x0"])] + finish(21480, "0x00000000")

    def test_l7_child_start_failure(self):
        """자식 시작 실패가 루트 done의 grade를 결함으로 바꾼다."""
        # r09 0e9b7cf7b38e seq 16041 ~ 16042
        row = self.run_case(self.SHA_CHILD, "malware", self.child_events("0xffff0000"), META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertEqual(row["child_end"], "exit → fail_exit → 0xffff0000")
        self.assertTrue(row["child_note"].startswith("0x1020 (powershell.exe) seq 16042"))
        grade = round_classify.grade_sample(self.SHA_CHILD, "malware", "done", row)
        self.assertEqual((grade["grade"], grade["grade_rule"]), ("fault", "child_end"))

    def test_l8_child_exit_one(self):
        """평범한 자식 종료 1은 새 실패 종료값에 포함하지 않는다."""
        # r09 0e9b7cf7b38e seq 16041 ~ 16042의 종료값만 바꾼 지킴 꼴
        row = self.run_case(self.SHA_CHILD, "malware", self.child_events("0x00000001"), META_EXIT0)
        self.assertFalse(row["child_end"])

    def bind_events(self):
        """성공한 bind의 alertable 기다림과 ConnectEx 실패를 줄인다."""
        # r09 113293ec6a77 seq 45836 ~ 45846 · 45870
        fn, close = "WS2_32.dll!bind", "WS2_32.dll!closesocket"
        return [start(self.SHA_BIND), entry(7, "0x140001000"), call(45836, fn),
                sc(45837, "NtDeviceIoControlFile", ["0x140", "0x130", "0x0", "0x0", "0x7fbffc08", "0x12003",
                                                   "0x7fbffc50", "0x14", "0x7fbffc50", "0x25900000010"], "0x00000103"),
                sc(45838, "NtWaitForSingleObject", ["0x130", "0x101", "0x0", "0x4"],
                   by="default", reason="alertable_wait_unsupported"),
                sc(45839, "NtDeviceIoControlFile", ["0x140", "0x130", "0x0", "0x0", "0x7fbffa08", "0x12047",
                                                   "0x7fbffa20", "0xa8", "0x0", "0x0"]), ret(45840, 45836, fn, "0x0"),
                sc(45841, "NtDeviceIoControlFile", ["0x140", "0x0", "0x0", "0xc00007e868", "0xc00007e868", "0x259000120c7",
                                                   "0x7fbffc78", "0x2590000001a", "0x0", "0x0"], "0xc000023c"),
                call(45842, close), sc(45843, "NtClose", ["0x140", "0x0", "0x1", "0x7fc01000"]),
                ret(45844, 45842, close, "0x0"), call(45845, "kernel32.dll!ExitProcess"),
                sc(45846, "NtTerminateProcess", ["0x0", "0x0", "0x0", "0x7fc01000"])] + finish(45870, "0x00000000")

    def test_l9_bind_wait(self):
        """bind 안 기다림 기본 대답은 done 사슬·note에서 뺀다."""
        # r09 113293ec6a77 seq 45836 ~ 45870
        row = self.run_case(self.SHA_BIND, "malware", self.bind_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertNotIn("alertable_wait_unsupported", row["note"])

    def connect_events(self, name="connect"):
        """connect 실패 앞 기다림 사례, 부름 이름만 바꿀 수도 있다."""
        # r09 2879f277aa73 seq 630 · 633 · 634 · 636 · 691 · 692 · 743 · 744
        fn = f"WS2_32.dll!{name}"
        return [start(SHA_D4A), entry(7, "0x140001000"), call(630, fn),
                sc(633, "NtDeviceIoControlFile", ["0xb8", "0xb4", "0x0", "0x0", "0x7fbffa28", "0x12003",
                                                "0x7fbffa70", "0x14", "0x7fbffa70", "0x10"], "0x00000103"),
                sc(634, "NtWaitForSingleObject", ["0xb4", "0x1", "0x0", "0x4"],
                   by="default", reason="alertable_wait_unsupported"),
                sc(636, "NtDeviceIoControlFile", ["0xb8", "0xb4", "0x0", "0x0", "0x7fbffa38", "0x12007",
                                                "0x7fbffa50", "0x7fff00000028", "0x0", "0x0"], "0xc000023c"),
                named(sc(691, "NtCreateFile", ["0x7fbff170", "0x3", "0x7fbff198", "0x7fbff178", "0x0", "0x7fff00000080",
                                              "0x3", "0x7fff00000003", "0x0", "0x0", "0x0"], "0xc0000034"),
                      obj_root="0x0", obj_name="\\Device\\RasAcd"), ret(692, 630, fn, "0xffffffff"),
                sc(743, "NtTerminateProcess", [SELF, "0xffffffff", "0x7fbffdb0", "0x7fbff8c8"])] + finish(744, "0xffffffff")

    def test_l10_connect_wait(self):
        """connect 안 기다림 기본 대답도 끝 사슬의 잘못이 아니다."""
        # r09 2879f277aa73 seq 630 ~ 744
        row = self.run_case(SHA_D4A, "malware", self.connect_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "done")

    def test_l11_other_wait(self):
        """WSAConnect 안 같은 기다림은 기존 끝 사슬을 유지한다."""
        # r09 2879f277aa73 seq 630 ~ 744의 부름 이름만 바꾼 지킴 꼴
        row = self.run_case(SHA_D4A, "malware", self.connect_events("WSAConnect"), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtWaitForSingleObject")

    def test_l12_reason_head(self):
        """표 둘은 이유 머리로 묶고 각 note에는 꼬리를 남긴다."""
        # r09 6a3a4b0552cc seq 846 + 갈래 Z Z05b 이유 꼬리 꼴 [추측]
        sha = "6a3a4b0552cc98c9e45f85eecee968c0108535b52ec0f8c5f835e7e0322c66f9"
        for sample_sha, suffix in ((sha, "0x60001"), ("e" * 64, "0x20010")):
            reason = f"process_attribute_unsupported:{suffix}"
            events = [start(sample_sha), entry(7, "0x140001000"),
                      sc(846, "NtCreateUserProcess", ["0x7fbfd568", "0x7fbfd608", "0x2000000", "0x2000000",
                                                    "0x0", "0x0", "0x200", "0x1", "0x25996d6fae0",
                                                    "0x7fbfd9a0", "0x7fbfe3f0"], by="default", reason=reason),
                      sc(847, "NtTerminateProcess", [SELF, "0x0"])] + finish(848, "0x00000000")
            row = self.run_case(sample_sha, "malware", events, META_EXIT0)
            self.assertEqual(row["candidate"], "done")
            self.assertIn(reason, row["note"])
        summary = self.summary()
        for title in ("## 기본 대답 syscall", "## done 끝 앞 기본 대답 (사슬 아님)"):
            part = summary.split(title)[1].split("\n## ")[0]
            self.assertEqual(part.count("| NtCreateUserProcess | process_attribute_unsupported | 2 | 0 | 2 |"), 1)
            self.assertNotIn(":0x60001", part)
            self.assertNotIn(":0x20010", part)


class HandRuleTest(CaseTest):
    """r10 손 판정 여섯 규칙과 거리·스레드·글 경계를 확인한다."""

    sha = "00d6741be24af51280db56a551dab51344f2b879313005ddadf3fba143dd036f"
    sha_late = "22bcb0eb5a8cfefe75f0d6f0e93cea6793d640520cf86c970dab8bf7596cbdcd"
    sha_lock = "26b01ec22df2c17ac7f5703aa547d36706e8d58412136ced0344a8ced4d86038"
    head = "2026-11-21 03:51:07.718 [p0003|t0003|e2] "

    def standard(self, text, offset=0, size=44, stream="error"):
        """표준 글 조각을 실제 진단 줄 꼴로 감싼다."""
        # r10 00d6741be24a diag 1589 [추측] 도구 규칙
        return self.head + f"INFO  pe_emulator - ParentStandardText stream={stream} offset={offset} size={size} text={text}\n"

    def assembly_case(self, sha, seq, entry_seq, diag, name, exception):
        """어셈블리 예외 글의 판정과 이름을 확인한다."""
        # r10 0c59a605a918 seq 15557 ~ 15560 · 201e0d8fffa6 seq 15083 ~ 15086 [추측] 도구 규칙
        events = [start(sha), entry(entry_seq, "0x18001a2e0", tid="0x100c"),
                  sc(seq, "NtRaiseHardError", ["0xd0000144"], by="default"),
                  sc(seq + 2, "NtTerminateProcess", [SELF, "0xe0434352"])] + finish(seq + 3, "0xe0434352")
        row = self.run_case(sha, "normal", events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144 → assembly_not_found")
        self.assertIn(name, row["note"])
        self.assertIn(exception, row["note"])

    def test_h05_assembly(self):
        """CLR 어셈블리 이름을 여러 글 조각에서 찾는다."""
        # r10 0c59a605a918 seq 15557 ~ 15560 · diag 1715 · 1716 · 1722 [추측] 도구 규칙
        diag = (self.standard(r"\x0aUnhandled Exception: System.IO.FileNotFoundException: Could not load file or assembly 'Microsoft.TestPlatform.CoreUtilities, Ve", size=128)
                + self.standard(r"rsion\x3d15.0.0.0, Culture\x3dneutral, PublicKeyToken\x3db03f5f7f11d50a3a' or one of its dependencies. \xc1\xf6\xc1\xa4\xb5\xc8 \xc6\xc4\xc0\xcf\xc0\xbb \xc3\xa3\xc0\xbb \xbc\xf6 \xbe\xf8\xbd\xc0\xb4\xcf\xb4\xd9.\x0d\x0a ", offset=128, size=128)
                + self.standard(r"  \xc0\xa7\xc4\xa1: Microsoft.VisualStudio.TestPlatform.TestHost.Program.Main(String[] args)\x0a", offset=256, size=81).replace("07.718", "07.744"))
        self.assembly_case("0c59a605a918356ae01ba2adee3e81041e5e1e5dd984bed817ff7a447b410dd9", 15557, 241,
                           diag, "Microsoft.TestPlatform.CoreUtilities", "FileNotFoundException")

    def test_h17_korean_assembly(self):
        """한국어 어셈블리 오류 글에서 이름을 찾는다."""
        # r322 64cbf09cbb18 seq 16045 · diag 1817 · 1818 · 1824 [추측] 도구 규칙
        diag = (self.standard(r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: System.IO.FileNotFoundException: \xc6\xc4\xc0\xcf\xc0\xcc\xb3\xaa \xbe\xee\xbc\xc0\xba\xed\xb8\xae 'wrapper, Version\x3d1.7.0.0, Culture\x3dneutral, PublicKeyTok", offset=0, size=128)
                + self.standard(r"en\x3dnull' \xb6\xc7\xb4\xc2 \xbf\xa9\xb1\xe2\xbf\xa1 \xc1\xbe\xbc\xd3\xb5\xc7\xbe\xee \xc0\xd6\xb4\xc2 \xc6\xc4\xc0\xcf\xc0\xcc\xb3\xaa \xbe\xee\xbc\xc0\xba\xed\xb8\xae \xc1\xdf \xc7\xcf\xb3\xaa\xb8\xa6 \xb7\xce\xb5\xe5\xc7\xd2 \xbc\xf6 \xbe\xf8\xbd\xc0\xb4\xcf\xb4\xd9. \xc1\xf6\xc1\xa4\xb5\xc8 \xc6\xc4\xc0\xcf\xc0\xbb \xc3\xa3\xc0\xbb \xbc\xf6 \xbe\xf8\xbd\xc0\xb4\xcf\xb4\xd9.\x0d\x0a   at graphe", offset=128, size=128)
                + self.standard(r"r.RawAcceleration..ctor()\x0d\x0a   at grapher.Program.Main()\x0a", offset=256, size=56))
        self.assembly_case("64cbf09cbb181b81abd3432e9184b896dd227ec258deda547074f5985cfad88d", 16045, 241,
                           diag, "wrapper", "FileNotFoundException")

    def test_h06_native_dll(self):
        """CLR 네이티브 DLL 예외 글의 이름을 찾는다."""
        # r10 201e0d8fffa6 seq 15083 ~ 15086 · diag 1718 · 1719 [추측] 도구 규칙
        diag = (self.standard(r"\x0aUnhandled Exception: System.DllNotFoundException: Unable to load DLL 'ControlModule.dll': \xc1\xf6\xc1\xa4\xb5\xc8 \xb8\xf0\xb5\xe2\xc0\xbb \xc3\xa3\xc0\xbb \xbc\xf6 \xbe\xf8\xbd\xc0\xb4\xcf\xb4\xd9. (Exce", size=128)
                + self.standard(r"ption from HRESULT: 0x8007007E)\x0d\x0a   \xc0\xa7\xc4\xa1: IntelAudioService.Logger.AudioServiceLogger.SetLogMessageDelegate(LoggerDelegate _logg", offset=128, size=128))
        diag = diag.replace("03:51:07.718", "03:54:07.207")
        self.assembly_case("201e0d8fffa62400ca13be62f4ef661bc8cccea5b86ebfdbfd89195bf8b0b258", 15083, 240,
                           diag, "ControlModule.dll", "DllNotFoundException")

    def test_h07_handled(self):
        """예외 뒤 처리기의 실패 종료를 예외 단계로 돌린다."""
        # r10 04f8d7fc2b31 seq 179 · 22045 · 22977 ~ 22978 [추측] 도구 규칙
        sha = "04f8d7fc2b314771e1ecbf15951d59f0e1cb7914503c88cfb6972ff6a824e314"
        events = [start(sha), entry(179, "0x1400908e0"),
                  exc(22045, "UC_ERR_READ_UNMAPPED", "0x14158fdbb", "0xc0000005"),
                  sc(22977, "NtTerminateProcess", [SELF, "0x2"])] + finish(22978, "0x00000002")
        row = self.run_case(sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_READ_UNMAPPED → handled_exit")
        self.assertEqual((row["end_seq"], row["stage"], row["done_kind"]), (22045, "entry", None))

    def message_events(self, seq=1565):
        """예외 뒤 메시지 창과 기본 대답 끝을 만든다."""
        # r10 0769bc260670 seq 178 · 1553 · 1565 ~ 1567 · 2099 ~ 2100 [추측] 도구 규칙
        fn = "user32.dll!MessageBoxExW"
        return [start(ExceptionEndTest.sha3), entry(178, "0x10e4058"),
                exc(1553, "UC_ERR_WRITE_UNMAPPED", "0xa44d1c", "0xc0000005"), call(seq, fn),
                sc(seq + 1, "NtUserGetThreadState", [], by="default", reason="unknown_syscall"),
                ret(seq + 2, seq, fn, "0x0"), sc(2099, "NtTerminateProcess", [SELF, "0x0"])] + finish(2100, "0x00000000")

    def test_h08_message(self):
        """예외에 가까운 메시지 창을 원래 예외에 연결한다."""
        # r10 0769bc260670 seq 1553 → 1565 [추측] 도구 규칙
        row = self.run_case(ExceptionEndTest.sha3, "malware", self.message_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "entry → cpu_exception → UC_ERR_WRITE_UNMAPPED → handled_exit")
        self.assertEqual(row["end_seq"], 1553)
        self.assertIn("MessageBoxExW seq 1565", row["note"])

    def test_h09_message_far(self):
        """메시지 창 거리 문턱 바로 밖에서는 기존 판정을 유지한다."""
        # r10 0769bc260670 seq 1553의 거리만 바꾼 지킴 [추측] 도구 규칙
        events = self.message_events(1553 + round_classify.MESSAGE_BOX_LINES + 1)
        row = self.run_case(ExceptionEndTest.sha3, "malware", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtUserGetThreadState")

    def late_events(self, missing=True):
        """늦은 import와 DLL 이름 실패 줄을 만든다."""
        # r10 22bcb0eb5a8c seq 268 · 2752 · 2765 · 2768 · 2771 · 2784 ~ 2785 [추측] 도구 규칙
        events = [start(self.sha_late), entry(268, "0x140038948"), call(2752, "kernel32.dll!LoadLibraryExA")]
        if missing:
            events.append(named(sc(2765, "NtQueryAttributesFile", [], status="0xc0000034"), obj_root="0x0",
                                obj_name=r"\??\C:\Windows\System32\WindowsPowerShell\v1.0\liblldb.dll"))
        return events + [ret(2768, 2752, "kernel32.dll!LoadLibraryExA", "0x0"),
                         dict(call(2771, "kernel32.dll!RaiseException"), args=["0xc06d007e"]),
                         sc(2784, "NtTerminateProcess", [SELF, "0xc06d007e"])] + finish(2785, "0xc06d007e")

    def test_h10_late_import(self):
        """늦은 import 종료 앞 DLL 실패 이름을 고른다."""
        # r10 22bcb0eb5a8c seq 2765 ~ 2785 [추측] 도구 규칙
        row = self.run_case(self.sha_late, "normal", self.late_events(), META_EXIT0)
        self.assertEqual(row["candidate"], "exit → dll_not_found → liblldb.dll")
        self.assertEqual(row["end_seq"], 2765)
        self.assertIn("liblldb.dll", row["note"])
        self.assertIn("0xc0000034", row["note"])

    def test_h11_late_no_name(self):
        """못 찾은 DLL 이름이 없으면 기존 done을 유지한다."""
        # r10 22bcb0eb5a8c seq 2765를 뺀 지킴 [추측] 도구 규칙
        row = self.run_case(self.sha_late, "normal", self.late_events(False), META_EXIT0)
        self.assertEqual(row["candidate"], "done")

    def lock_cycle(self, shift):
        """실제 락 고리 한 바퀴의 seq만 옮긴다."""
        # r10 26b01ec22df2 seq 234988 ~ 235007 [추측] 도구 규칙
        events = []
        for base, fn in ((234988, "QueryPerformanceCounter"), (234992, "QueryPerformanceCounter"),
                         (234996, "GetSystemTimePreciseAsFileTime"), (235000, "GetSystemTimePreciseAsFileTime")):
            root = "kernel32.dll!" + fn
            chain = "ntdll.dll!RtlQueryPerformanceCounter" if fn == "QueryPerformanceCounter" else "kernelbase.dll!" + fn
            events.extend([call(base, root), call(base + 1, chain, chain=base),
                           sc(base + 2, "NtQueryPerformanceCounter", []),
                           ret(base + 3, base, root, "0x1" if fn == "QueryPerformanceCounter" else "0x1dc7ab1")])
        for base, fn in ((235004, "ntdll.dll!RtlReleaseSRWLockExclusive"), (235006, "ntdll.dll!RtlAcquireSRWLockExclusive")):
            events.extend([call(base, fn), ret(base + 1, base, fn, "0x7fc01000")])
        return [dict(event, seq=event["seq"] + shift, tid="0x1008") for event in events]

    def lock_events(self, cycles):
        """문턱에 맞춰 필요한 수의 락 고리를 만든다."""
        # r10 26b01ec22df2 seq 999 · 234988 ~ 235007 [추측] 도구 규칙
        return [start(self.sha_lock), entry(999, "0x14731f61c", tid="0x1008")] + [
            event for i in range(cycles) for event in self.lock_cycle(i * 20)]

    def test_h12_lock(self):
        """락 되잡기와 한 스레드 쏠림을 후보와 note에 붙인다."""
        # r10 26b01ec22df2 seq 234988 ~ 235007 반복 [추측] 도구 규칙
        cycles = round_classify.LOCK_PAIRS + 1
        events = self.lock_events(cycles)
        tail = events[-round_classify.NET_TAIL_LINES:]
        top = sum(event.get("tid") == "0x1008" for event in tail)
        row = self.run_case(self.sha_lock, "normal", events, META_LOG)
        self.assertEqual(row["candidate"], "entry → log_limit → NtQueryPerformanceCounter → lock_starve")
        piece = f"락 놓기 → 곧 잡기 ×{cycles} · 한 스레드 {top} / {len(tail)} 줄"
        self.assertIn(piece, row["note"])
        self.assertLess(row["note"].index(piece), row["note"].index("끝 1000 줄"))

    def test_h13_lock_threshold(self):
        """되잡기 수가 문턱과 같으면 락 굶음을 붙이지 않는다."""
        # r10 26b01ec22df2 seq 234988 ~ 235007 반복 수 지킴 [추측] 도구 규칙
        row = self.run_case(self.sha_lock, "normal", self.lock_events(round_classify.LOCK_PAIRS), META_LOG)
        self.assertNotIn("lock_starve", row["candidate"])
        self.assertNotIn("락 놓기", row["note"])

    def test_h14_lock_shared(self):
        """다른 스레드 줄이 충분하면 락 굶음을 붙이지 않는다."""
        # r10 26b01ec22df2 seq 234988 ~ 235007의 다른 스레드 지킴 [추측] 도구 규칙
        events = self.lock_events(round_classify.LOCK_PAIRS + 1)
        top = sum(event.get("tid") == "0x1008" for event in events)
        count = 0
        while top > round_classify.LOCK_SHARE * (len(events) + count):
            count += 1
        other = [sc(events[-1]["seq"] + 1 + i, "NtWaitForAlertByThreadId", [], tid="0x100c") for i in range(count)]
        # 창보다 작은 합성 로그이므로 전체 비지 않은 줄 수가 분모다.
        events += other
        self.assertLessEqual(len(events), round_classify.NET_TAIL_LINES)
        self.assertLessEqual(top, round_classify.LOCK_SHARE * len(events))
        row = self.run_case(self.sha_lock, "normal", events, META_LOG)
        self.assertNotIn("lock_starve", row["candidate"])

    def test_h15_child(self):
        """자식의 예외 뒤 실패 종료는 새 루트 규칙에서 제외한다."""
        # r10 04f8d7fc2b31 seq 22045 → 22978의 자식 지킴 (W02 꼴) [추측] 도구 규칙
        events = [start(self.sha), entry(1, "0x1"), child_map(2, "child.exe", "0x1000", "0x1020"),
                  child_made(3, "0x1020", "0x1024"),
                  on("0x1020", exc(4, "UC_ERR_READ_UNMAPPED", "0x1", "0xc0000005"), "0x1024"),
                  on("0x1020", sc(5, "NtTerminateProcess", [SELF, "0x2"]), "0x1024"),
                  on("0x1020", dict(seq=6, ev="process_exit", status="0x00000002"), "0x1024"),
                  sc(7, "NtTerminateProcess", [SELF, "0x0"])] + finish(8, "0x00000000")
        row = self.run_case(self.sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertFalse(row["child_end"])

    def test_h16_standard(self):
        """표준 글 줄 머리와 진단 값의 분리를 확인한다."""
        # r10 00d6741be24a diag 1589의 줄 머리 지킴 [추측] 도구 규칙
        diag = (self.standard("A", size=1, stream="output") + self.standard("B", size=1)
                + "ParentStandardText stream=output offset=0 size=1 text=X\n"
                + self.head + "ERROR pe_emulator - ParentStandardText stream=error offset=0 size=1 text=Y\n"
                + self.head + "INFO  pe_emulator - ApiTraceSummary calls=1 dll_inner=3\n")
        path = self.sample([], diag=diag)
        found = round_classify.scan_diag(os.path.join(path, "diag.log"))
        self.assertEqual(found["std_text"], "AB")
        self.assertEqual(found["dll_inner"], 3)


class WindowEpmapperTest(CaseTest):
    """r12 epmapper 고리와 창 만들기 기본 대답을 대표 줄로 확인한다."""

    def loop_events(self, prefix, count, first=111158):
        """스레드 셋의 토큰 조회·epmapper 연결 실패를 반복한다."""
        # r12 009d7da84784 seq 111158 ~ 111160 [추측] 도구 규칙
        events = [start(prefix.ljust(64, "0")), ntdll(), entry(240, "0x140001000")]
        for i in range(count):
            s, t = first + 3 * i, ("0x1008", "0x1014", "0x1018")[i % 3]
            events += [sc(s, "NtOpenThreadToken", ["0xfffffffffffffffe", "0xe", "0x1", "0x7fbfd0b0"],
                          "0xc000007c", tid=t),
                       sc(s + 1, "NtQueryInformationToken", ["0xfffffffffffffffa", "0x1d", "0x7fbfcee0", "0x4", "0x7fbfcfe8"], tid=t),
                       named(sc(s + 2, "NtAlpcConnectPort", [], "0xc0000034", tid=t),
                             port_name="\\RPC Control\\epmapper")]
        return events

    def limit_case(self, prefix, events, meta=META_TIME):
        """작은 로그에서도 끝 구간 시간 판정을 거친다."""
        with mock.patch.object(round_classify, "QUIET_EVENT_LINES", 1):
            return self.run_case(prefix.ljust(64, "0"), "malware", events, meta)

    def window_events(self, prefix, window, hard=None, status="0xd0000144", exit_code="0xe0434352", end=10110):
        """팀원 클래스 등록 뒤 창 만들기 기본 대답과 종료를 만든다."""
        events = [start(prefix.ljust(64, "0")), entry(240, "0x140001000"),
                  sc(window - 2, "NtUserRegisterClassExWOW", [], "0x0000c000"),
                  sc(window - 1, "NtUserGetAtomName", [], "0x00000001"),
                  sc(window, "NtUserCreateWindowEx", [], by="default", reason="unknown_syscall"),
                  sc(window + 1, "NtUserUnregisterClass", [], by="default", reason="unknown_syscall")]
        if hard is not None:
            args = ([status, "0x0", "0x0", "0x0", "0x1", "0x7fbfec20"] if status == "0xd0000409"
                    else [status, "0x4", "0x0", "0x7fbfecb0", "0x1", "0x7fbfec40"])
            events += [sc(hard, "NtRaiseHardError", args, by="default", reason="hard_error_dialog_unsupported")]
        return events + [sc(end - 1, "NtTerminateProcess", [SELF, exit_code])] + finish(end, exit_code)

    def oom_case(self, prefix, events):
        """실제 진단 줄 꼴의 OOM 표준 글을 붙인다."""
        diag = HandRuleTest.standard(self, r"\x0aUnhandled Exception: OutOfMemoryException.\x0a")
        return self.run_case(prefix.ljust(64, "0"), "normal", events, META_EXIT0, diag=diag)

    head = HandRuleTest.head

    def test_t1_epmapper_time(self):
        # r12 009d7da84784 seq 111155 ~ 111207 [추측] 도구 규칙
        events = self.loop_events("009d7da84784", round_classify.EPMAPPER_RETRY_MIN + 3)
        row = self.limit_case("009d7da84784", events)
        n = sum(event.get("name") == "NtAlpcConnectPort" for event in events)
        self.assertEqual(row["candidate"], "entry → time_limit → NtAlpcConnectPort → epmapper_retry")
        self.assertIn(f"epmapper 연결 팀원 0xc0000034 ×{n}", row["note"])

    def test_t2_epmapper_log(self):
        # r12 090df03cf728 끝 3000 줄 ×388 · 문턱 경계 [추측] 도구 규칙
        for count in (round_classify.EPMAPPER_RETRY_MIN, round_classify.EPMAPPER_RETRY_MIN - 1):
            with self.subTest(count=count):
                prefix = "090df03cf728" + f"{count:x}"
                events = self.loop_events(prefix, count)
                row = self.limit_case(prefix, events, META_LOG)
                if count == round_classify.EPMAPPER_RETRY_MIN:
                    self.assertEqual(row["candidate"], "entry → log_limit → NtAlpcConnectPort → epmapper_retry")
                else:
                    self.assertNotIn("epmapper_retry", row["candidate"])

    def test_t3_copy_first(self):
        # r12 092664e3e946 seq 1249 → 1306 [추측] 도구 규칙
        events = self.loop_events("092664e3e946", round_classify.EPMAPPER_RETRY_MIN)
        dest = "\\??\\C:\\Users\\acl11\\AppData\\Roaming\\Microsoft\\Windows\\Services\\wlrmdr.exe"
        events += [named(sc(1249, "NtCreateFile", ["0x0"] * 8 + ["0x10000044"],
                            by="default", reason="create_options_unsupported"), obj_name=dest),
                   named(sc(1306, "NtCreateFile", [], "0xc0000034"), obj_name=dest)]
        row = self.limit_case("092664e3e946", sorted(events, key=lambda e: e["seq"]), META_LOG)
        self.assertTrue(row["candidate"].endswith("→ copyfile_fake_success"))
        self.assertNotIn("epmapper_retry", row["candidate"])

    def test_t4_outside_tail(self):
        # r12 12bd04e583ef epmapper 마지막 seq 22263 뒤 다른 줄 7000 [추측] 도구 규칙
        events = self.loop_events("12bd04e583ef", round_classify.EPMAPPER_RETRY_MIN)
        last = events[-1]["seq"]
        events += [sc(last + i + 1, "NtQueryPerformanceCounter", []) for i in range(round_classify.NET_TAIL_LINES)]
        row = self.limit_case("12bd04e583ef", events)
        self.assertNotIn("epmapper_retry", row["candidate"])

    def test_t5_window_oom(self):
        # r12 00d6741be24a seq 10006 → 10107 → 10110 · 거리 경계 [추측] 도구 규칙
        for hard in (10107, 10006 + round_classify.WINDOW_FAIL_LINES + 1):
            with self.subTest(hard=hard):
                prefix = "00d6741be24a" + f"{hard:x}"
                events = self.window_events(prefix, 10006, hard=hard, end=hard + 3)
                row = self.oom_case(prefix, events)
                if hard == 10107:
                    self.assertEqual(row["candidate"], "exit → syscall_default → NtUserCreateWindowEx")
                    self.assertEqual(row["end_seq"], 10006)
                    for text in ("seq 10006", "0xd0000144", "OutOfMemoryException"):
                        self.assertIn(text, row["note"])
                else:
                    self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144")

    def test_t7_window_text(self):
        """OOM 글 조각·한국어 머리·글 없는 경계를 확인한다."""
        # r12 00d6741be24a seq 10006 → 10107 · 옛 h02 (글 없음) · h04 (글 조각 이음) 뜻을 창 만들기 규칙 위에서 이음 [추측] 도구 규칙
        standard = lambda *args, **kwargs: HandRuleTest.standard(self, *args, **kwargs)
        # r10 00d6741be24a diag 1589
        english = (standard(r"\x0aUnhandled Exception: OutOfMem", size=30)
                   + standard(r"oryException.\x0a", offset=30, size=14))
        # r321 1b35cec5442d diag 1786
        korean = standard(r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: OutOfMemoryException.\x0a", size=43)
        for suffix, diag in (("a", english), ("b", korean), ("c", "")):
            with self.subTest(text=suffix):
                prefix = "00d6741be24a" + suffix
                events = self.window_events(prefix, 10006, hard=10107, end=10110)
                row = self.run_case(prefix.ljust(64, "0"), "normal", events, META_EXIT0, diag=diag)
                if diag:
                    self.assertEqual(row["candidate"], "exit → syscall_default → NtUserCreateWindowEx")
                    self.assertEqual(row["end_seq"], 10006)
                else:
                    self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144")

    def test_t6_other_hard_status(self):
        # r12 462971f3f033 seq 65522 → 65621 → 65623 [추측] 도구 규칙
        events = self.window_events("462971f3f033", 65522, hard=65621, status="0xd0000409",
                                    exit_code="0xc0000409", end=65623)
        row = self.oom_case("462971f3f033", events)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtUserCreateWindowEx")
        self.assertEqual(row["end_seq"], 65522)

    def test_t7_window_exit(self):
        # r12 31e28286a08f seq 907 → 3086 · 3087 [추측] 도구 규칙
        events = self.window_events("31e28286a08f", 907, exit_code="0x8007000e", end=3087)
        row = self.run_case("31e28286a08f".ljust(64, "0"), "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → syscall_default → NtUserCreateWindowEx")
        self.assertEqual((row["end_seq"], row["stage"], row["done_kind"]), (907, "exit", None))
        self.assertIn("0x8007000e", row["note"])

    def test_t8_no_window(self):
        # r12 d7d34a398511 seq 11092 · 11093 (창 만들기 0) [추측] 도구 규칙
        sha = "d7d34a398511".ljust(64, "0")
        events = [start(sha), entry(240, "0x140001000"),
                  sc(11092, "NtTerminateProcess", [SELF, "0x8007000e"])] + finish(11093, "0x8007000e")
        row = self.run_case(sha, "normal", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")


class BehaviorReachTest(CaseTest):
    """계획 = _workspace/00_planner/311_beh-reach.md — B1 ~ B9, [추측] 도구 규칙."""

    # @brief 32 비트 자기 핸들과 실제 남 프로세스 핸들을 구분한다.
    # @note 우리 시험 (431): 32 비트 자기 핸들과 실제 남 프로세스 핸들을 구분한다.
    def test_pfuzzer_self_handles(self):
        """32 비트 자기 핸들과 실제 남 프로세스 핸들을 구분한다."""

        # p01 4420d56e7d96 seq 1366 · 1369 · 3255 [추측] 도구 규칙
        events = [
            dict(call(1366, "ntdll.dll!NtMapViewOfSection"),
                 args="0x130,0xffffffff,0x7fbbfed8,0x0,0x0,0x0,0x7fbbfdfc,0x1".split(",")),
            dict(call(1369, "ntdll.dll!NtUnmapViewOfSection"),
                 args="0xffffffff,0x13f0000,0xc845754c,0x81c736,0x961688,0x257,0x340cb695,0x203".split(",")),
            dict(call(3255, "KERNEL32.DLL!WriteProcessMemory"),
                 args="0xffffffff,0x170005,0x7fbbef24,0x5,0x0,0x170000,0xd4a09be9,0x77eba077".split(","))]
        self.behavior_case("4420d56e7d96", events, None, None)
        # p01 22aabdf54161 seq 1704 [추측] 도구 규칙
        self.behavior_case("22aabdf54161", [
            dict(call(1704, "KERNEL32.DLL!VirtualAllocEx"),
                 args="0xffffffff,0x0,0x100,0x3000,0x40,0x406232,0x406232,0x0".split(","))], None, None)
        # p01 af942d89cfb5 seq 2459 [추측] 도구 규칙
        self.behavior_case("af942d89cfb5", [
            dict(call(2459, "ntdll.dll!NtUnmapViewOfSection", caller="anon"),
                 args="0xffffffff,0x400000,0x6aa000,0x0,0x0,0x6000,0x10000,0x1".split(","))], None, None)
        # p01 f079cb2f1e6f seq 1799 [추측] 도구 규칙
        self.behavior_case("f079cb2f1e6f", [
            dict(call(1799, "KERNEL32.DLL!WriteProcessMemory"),
                 args="0xffffffff,0x775d5df0,0x7fbbeb2c,0x6,0x0,0xffffffff,0x775d5df0,0x775d0000".split(","))], None, None)
        # p01 2996f383acd6 seq 6122 [추측] 도구 규칙
        self.behavior_case("2996f383acd6", [
            dict(call(6122, "ntdll.dll!NtUnmapViewOfSection"),
                 args="0x150,0x400000,0xce40b481,0x941a78,0x0,0x77d832e0,0x77d6d6a0,0x44".split(","))], "i", None)


    def behavior_case(self, sha12, events, tried, reached, inet=0, winhttp=0):
        """대표 줄을 감싼 샘플에서 새 칸 넷만 확인한다."""
        sha = sha12.ljust(64, "0")
        row = self.run_case(sha, "malware", [start(sha)] + events, META_EXIT0)
        self.assertEqual(tuple(row[key] for key in ("beh_try", "beh_reach", "inet_open_null", "winhttp_send_false")),
                         (tried, reached, inet, winhttp))

    def test_b1_registry(self):
        """r12 536a20ad2c2d seq 989 — [추측] 도구 규칙: 기본 대답은 도달 아님."""
        args = ["0x10c", "0x7fbff5b0", "0x0", "0x1", "0x25996ddac40", "0xbc"]
        self.behavior_case("536a20ad2c2d", [sc(989, "NtSetValueKey", args)], "r", "r")
        self.behavior_case("536a20ad2c2e", [sc(989, "NtSetValueKey", args, by="default")], "r", None)

    def test_b2_file_reach(self):
        """r12 5df31bb43910 seq 209 — [추측] 도구 규칙: 디스포지션 아래 32 비트."""
        args = ["0x7fbe9ea0", "0x40100080", "0x7fbe9f28", "0x7fbe9ed0", "0x0", "0x80", "0x0",
                "0xffff000000000005", "0x20060", "0x0", "0x0"]
        path = "\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp\\0ABFF1AA\\Launcher_2.exe"
        self.behavior_case("5df31bb43910", [named(sc(209, "NtCreateFile", args), obj_name=path)], "f", "f")

    def test_b3_file_guards(self):
        """r12 38545e8c5d9f seq 764 — [추측] 도구 규칙: 열기·폴더·장치는 제외."""
        args = ["0x7fbfb308", "0xc0150081", "0x7fbfb530", "0x7fbfb390", "0x0", "0x0", "0x0",
                "0x5", "0x10000044", "0x7fbfb500", "0x20"]
        path = "\\??\\C:\\ProgramData\\Google\\Chrome\\spyll45atb\\google.exe"
        events = [named(sc(764, "NtCreateFile", args, by="default", reason="create_options_unsupported"), obj_name=path)]
        opened, directory = args.copy(), args.copy()
        opened[7], directory[8] = "0x1", "0x21"
        events += [named(sc(765, "NtCreateFile", opened), obj_name=path),
                   named(sc(766, "NtCreateFile", directory), obj_name=path),
                   named(sc(767, "NtCreateFile", args), obj_name="\\Device\\Afd\\Endpoint")]
        self.behavior_case("38545e8c5d9f", events, "f", None)

    def test_b4_process_inject(self):
        """r12 b9f239f6670f seq 311/399/409/410 — [추측] 도구 규칙: 프로세스·주입."""
        events = [sc(311, "NtCreateUserProcess", ["0x7fbfd418", "0x7fbfd4b8", "0x2000000", "0x2000000",
                    "0x0", "0x0", "0x0", "0x1", "0x25996dc9840", "0x7fbfd850", "0x7fbfe2a0"]),
                  sc(399, "NtWriteVirtualMemory", ["0x90", "0x25996cb0000", "0x25996dca0b0", "0x11c0", "0x0"]),
                  sc(409, "NtProtectVirtualMemory", ["0x90", "0x7fbffe38", "0x7fbffe28", "0x10", "0x0"],
                     status="0xc0000005", by="service"),
                  sc(410, "NtCreateThreadEx", ["0x7fbffe20", "0x20000000", "0x0", "0x90", "0x25996cc0000",
                                             "0x25996cc0000", "0x0", "0x0", "0x0", "0x0", "0x0"])]
        self.behavior_case("b9f239f6670f", events, "pi", "pi")

    def test_b5_wer(self):
        """r12 33376f74c2f0 seq 247 · r442a 011c24bce46c seq 16391 — [추측] 도구 규칙: WER 제외."""
        args = ["0x7fbfc7d8", "0x7fbfc878", "0x2000000", "0x2000000", "0x0", "0x0", "0x604", "0x1",
                "0x25996dc8b20", "0x7fbfcc10", "0x7fbfd660"]
        event = sc(247, "NtCreateUserProcess", args, by="default", reason="process_flags_unsupported:0x400")
        self.behavior_case("33376f74c2f0", [event], None, None)
        event = dict(event, team_reason="process_attribute_unsupported:0x60001")
        self.behavior_case("33376f74c2f1", [event], "p", None)
        args = list(R442A_WER_ARGS)
        event = sc(16391, "NtCreateUserProcess", args, status="0xc0000061")
        self.behavior_case("011c24bce46c", [event], None, None)
        args = list(R442A_WER_ARGS)
        args[6] = "0x204"
        event = sc(16391, "NtCreateUserProcess", args, status="0xc0000061")
        self.behavior_case("011c24bce46d", [event], "p", None)
        event = sc(16391, "NtCreateUserProcess", list(R442A_WER_ARGS), status="0xc0000022")
        self.behavior_case("011c24bce46e", [event], "p", None)

    def test_b6_inject_scm(self):
        """r12 21e51ee7ba87 seq 1009/1013/1493/1494/1499 — [추측] 도구 규칙."""
        events = [call(1009, "ntdll.dll!NtMapViewOfSection"), call(1013, "kernelbase.dll!WriteProcessMemory"),
                  call(1493, "advapi32.dll!OpenSCManagerW"), call(1494, "sechost.dll!OpenSCManagerW", chain=1493),
                  ret(1499, 1493, "advapi32.dll!OpenSCManagerW", "0x0")]
        # r12 b9f239f6670f seq 98 꼴 — 자기 손잡이 뷰는 주입 도달 아님.
        events.insert(0, sc(98, "NtMapViewOfSection", ["0x5c", SELF]))
        self.behavior_case("21e51ee7ba87", events, "is", None)

    def test_b7_network_reach(self):
        """r12 14c2fb861560 seq 560/565 — [추측] 도구 규칙: 팀원 실패도 망 도달."""
        events = [call(560, "WS2_32.dll!connect"), sc(565, "NtDeviceIoControlFile",
                  ["0xb4", "0xb0", "0x0", "0x0", "0x7fbffa38", "0x12007", "0x7fbffa50",
                   "0x7fff00000028", "0x0", "0x0"], status="0xc000023c")]
        self.behavior_case("14c2fb861560", events, "n", "n")

    def test_b8_winhttp_false(self):
        """r12 009d7da84784 seq 2047/2418/2440/2632 — [추측] 도구 규칙."""
        fn = "WINHTTP.DLL!WinHttpSendRequest"
        events = [call(2047, fn), ret(2418, 2047, fn, "0x0"), call(2440, fn), ret(2632, 2440, fn, "0x0"),
                  call(2633, fn, caller="sys"), ret(2634, 2633, fn, "0x0")]
        self.behavior_case("009d7da84784", events, "n", None, winhttp=2)

    def test_b9_internet_null(self):
        """r12 70eb836ff3d3 seq 6081/6823/6958/6959 — [추측] 도구 규칙."""
        fn = "WININET.dll!InternetOpenA"
        events = [call(6081, fn, caller="anon", tid="0x101c"), ret(6823, 6081, fn, "0x0", tid="0x101c"),
                  call(6958, fn, caller="anon", tid="0x101c"), ret(6959, 6958, fn, "0x0", tid="0x101c")]
        self.behavior_case("70eb836ff3d3", events, "n", None, inet=2)


    def test_inject_self_handle(self):
        # r16 0005921df448 seq 2932 · 3308965802e9 seq 594 · 306ef92a9e86 seq 3585 · 7533 [추측] 도구 규칙
        own = dict(call(2932, "kernel32.dll!WriteProcessMemory"),
                   args=["0xffffffffffffffff","0x7ffafb8d0008","0x7fbfed88","0x5","0x0","0x14023fb80","0x3","0x100000000"])
        remote = dict(own, args=["0x1dc"] + own["args"][1:])
        apc = dict(call(594, "kernel32.dll!QueueUserAPC"),
                   args=["0x25996f50000","0xfffffffffffffffe","0x0","0x0","0x0","0x0","0x0","0xffffffff00000004"])
        paired = dict(call(3585, "kernel32.dll!WriteProcessMemory"),
                      args=["0xffffffffffffffff","0x7ffafb8d0008","0x7fbfef18","0x5","0x0","0x7ff61a451df0","0x5","0x25900000000"])
        writing = sc(7533, "NtWriteVirtualMemory",
                     ["0x1dc","0x25996cb0000","0x25996e37930","0x11c0","0x0"], tid="0x102c")
        self.behavior_case("0005921df448", [own], None, None)
        self.behavior_case("0005921df449", [remote], "i", None)
        self.behavior_case("3308965802e9", [apc], None, None)
        self.behavior_case("306ef92a9e86", [paired, writing], None, None)
        paired = dict(paired, args=["0x1dc"] + paired["args"][1:])
        self.behavior_case("306ef92a9e87", [paired, writing], "i", "i")


class DumpMissingTest(CaseTest):
    """318 — r13 대표 줄의 덤프 누락과 CLR 원인 규칙 [추측] 도구 규칙."""

    config = r"microsoft.net\framework64\v4.0.30319\config\machine.config"
    wpf = r"microsoft.net\framework64\v4.0.30319\wpf\wpfgfx_v0400.dll"
    sha_config = "12ff78d8473fb442b17879dd3f563754e0869837850d0bff6e623a5b26c5e771"
    sha_forms = "1b35cec5442df800c2b24af800b6d6fb91ef9262e6c086a54fdaa869d5a880df"
    summary = SummaryTest.summary
    standard = HandRuleTest.standard
    head = HandRuleTest.head

    def missing(self, seq, rel, name="NtCreateFile", status="0xc0000034"):
        """r13 12ff78d8473f seq 944 · 00d6741be24a seq 16648 의 누락 줄."""
        raw = rel.replace("microsoft.net\\framework64\\", "Microsoft.NET\\Framework64\\").replace("\\wpf\\", "\\WPF\\")
        return named(sc(seq, name, ["0x7fbf9c08", "0x7fbf9c38", "0x0", "0x0"], status=status),
                     obj_name="\\??\\C:\\Windows\\" + raw)

    def hard_end(self, seq, terminate):
        """r13 CLR 하드 에러와 자기 종료 줄."""
        return [sc(seq, "NtRaiseHardError", ["0xd0000144", "0x4", "0x0", "0x7fbfc0f0", "0x1", "0x7fbfc080"],
                   by="default", reason="hard_error_dialog_unsupported"),
                sc(terminate, "NtTerminateProcess", [SELF, "0xe0434352"])] + finish(terminate + 1, "0xe0434352")

    def dump_case(self, sha, events, index, diag=""):
        """사례마다 겹치지 않는 폴더와 임시 색인을 쓴다."""
        path = self.sample([], raw=jsonl(events), sha=sha, diag=diag)
        with mock.patch.object(round_classify, "DUMP_INDEX", frozenset(index)):
            return round_classify.classify_sample(path)

    def test_config_hard_error(self):
        # r13 12ff78d8473f seq 944 → 20971 → 23742 [추측] 도구 규칙
        for i, (index, resource) in enumerate((({self.config}, True), (set(), True), ({self.config}, False))):
            with self.subTest(index=index, resource=resource):
                events = [start(self.sha_config), entry(240, "0x140001000"), self.missing(944, self.config)]
                if resource:
                    events.append(imap(20971, "System.Configuration.resources.dll", "0x500000", "0x1000"))
                row = self.dump_case(f"{i:064x}", events + self.hard_end(23742, 23796), index)
                expected = "exit → syscall_fail → framework_path_table → machine.config" if index and resource else "exit → hard_error → 0xd0000144"
                self.assertEqual(row["candidate"], expected)
                self.assertEqual(row["dump_missing"], int(bool(index)))
                if index and resource:
                    self.assertEqual(row["end_seq"], 944)
                    for text in ("seq 944", "System.Configuration.resources.dll", "seq 20971", "0xd0000144"):
                        self.assertIn(text, row["note"])

    def test_station_hard_error(self):
        # r13 1b35cec5442d seq 15409 ~ 15412 → 15596 → 15836 [추측] 도구 규칙
        for i, (caller, rax, config) in enumerate((("anon", "0x0", False), ("dll", "0x0", False),
                                                  ("anon", "0x1c", False), ("anon", "0x0", True))):
            with self.subTest(caller=caller, rax=rax, config=config):
                events = [start(self.sha_forms), entry(240, "0x140001000"), self.missing(944, self.config),
                          call(15409, "user32.dll!GetProcessWindowStation", caller=caller),
                          call(15410, "win32u.dll!NtUserGetProcessWindowStation", caller=caller, chain=15409),
                          sc(15411, "NtUserGetProcessWindowStation", ["0x1", "0x7fbfeed0", "0x7c2c40a8a2b5", "0x2"],
                             by="default", reason="unknown_syscall"),
                          ret(15412, 15409, "user32.dll!GetProcessWindowStation", rax)]
                if config:
                    events.append(imap(15500, "System.Configuration.resources.dll", "0x500000", "0x1000"))
                events.append(imap(15596, "System.Windows.Forms.resources.dll", "0x600000", "0x1000"))
                row = self.dump_case(f"{i:064x}", events + self.hard_end(15836, 15838), {self.config})
                expected = ("exit → syscall_fail → framework_path_table → machine.config" if config else
                            "exit → syscall_default → NtUserGetProcessWindowStation" if caller == "anon" and rax == "0x0" else
                            "exit → hard_error → 0xd0000144")
                self.assertEqual(row["candidate"], expected)
                if i == 0:
                    self.assertEqual(row["end_seq"], 15411)
                    for text in ("seq 15409", "seq 15411", "System.Windows.Forms.resources.dll"):
                        self.assertIn(text, row["note"])

    def test_wpf_hard_error(self):
        # r13 00d6741be24a seq 16643 ~ 16651 → 21805 [추측] 도구 규칙
        for i, (index, query) in enumerate((({self.wpf}, 16648), (set(), 16648), ({self.wpf}, 16640))):
            with self.subTest(index=index, query=query):
                middle = [call(16643, "kernel32.dll!LoadLibraryW", caller="anon"),
                          self.missing(query, self.wpf, "NtQueryAttributesFile"),
                          ret(16651, 16643, "kernel32.dll!LoadLibraryW", "0x0")]
                events = [start(HandRuleTest.sha), entry(240, "0x140001000")] + sorted(middle, key=lambda e: e["seq"])
                row = self.dump_case(f"{i:064x}", events + self.hard_end(21805, 21807), index,
                                     self.standard(r"\x0a ---> System.DllNotFoundException: C:"))
                expected = ("exit → syscall_fail → framework_path_table → wpfgfx_v0400.dll" if i == 0 else
                            "exit → hard_error → 0xd0000144 → assembly_not_found")
                self.assertEqual(row["candidate"], expected)
                if i == 0:
                    self.assertEqual(row["end_seq"], 16648)
                    for text in ("LoadLibraryW seq 16643", "seq 16648"):
                        self.assertIn(text, row["note"])

    def test_run_wide_missing_count(self):
        # r13 3fd1b43c2c06 꼴 — 루트 종료 뒤 자식 누락도 셈 [추측] 도구 규칙
        ko = r"microsoft.net\framework64\v4.0.30319\ko\mscorrc.dll"
        ps = r"System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psm1"
        ok = r"System32\exists.dll"
        events = [start(SHA_C2B), entry(240, "0x140001000"), child_map(300, "child.exe", "0x1000", "0x1010"),
                  child_made(301, "0x1010", "0x1014"), sc(400, "NtTerminateProcess", [SELF, "0x0"]),
                  on("0x1004", {"seq": 401, "ev": "process_exit", "status": "0x00000000"})]
        queries = [self.missing(500, self.config), self.missing(501, self.config), self.missing(502, ko),
                   self.missing(503, ps), self.missing(504, r"System32\absent.dll"),
                   self.missing(505, ok, status="0x00000000"),
                   named(self.missing(506, self.config), obj_name=r"\??\C:\Users\user\machine.config"),
                   named(self.missing(507, self.config), obj_name=r"\??\C:\WINDOWS\Microsoft.Net\Framework64\v4.0.30319\Config\machine.config")]
        events += [on("0x1010", event, "0x1014") for event in queries]
        row = self.dump_case(SHA_C2B, events, {self.config, ko, ps.casefold(), ok.casefold()})
        self.assertEqual(row["candidate"], "done")
        self.assertEqual(row["dump_missing"], 3)

    def test_missing_summary(self):
        # r13 12ff78d8473f seq 944 의 셈을 summary 에도 씀 [추측] 도구 규칙
        folder = os.path.join(self.dump_root, "Microsoft.NET", "Framework64", "v4.0.30319", "Config")
        os.makedirs(folder)
        self.write(folder, "machine.config", b"")
        for i, set_name in enumerate(("malware", "normal", "normal")):
            sha = f"{i:064x}"
            events = [start(sha)] + ([self.missing(944, self.config)] if i < 2 else [])
            self.sample([], raw=jsonl(events), set_name=set_name, sha=sha)
        lines = self.summary().splitlines()
        limit = next(i for i, line in enumerate(lines) if line.startswith("| 한도에 닿은 수 (time_limit / log_limit / memory_limit) |"))
        self.assertEqual(lines[limit + 1], "| 덤프에 있는데 없다 함 (dump_missing ≥ 1) 샘플 | 2 (악성 1 / 정상 1) |")


class EndShapeTest(CaseTest):
    """320 — r13 끝 꼴 다섯 (파이프 듣기 · CLR FailFast · InternetOpen NULL · MessageBox 0 · WinHttpSendRequest epmapper) [추측] 도구 규칙."""

    def shape(self, sha, events, candidate, end_seq=None, set_name="normal"):
        """각 반례의 독립 폴더에서 후보와 원인 줄을 확인한다."""
        row = self.run_case(sha, set_name, [start(sha), entry(7, "0x140001000")] + events, META_EXIT0)
        self.assertEqual(row["candidate"], candidate)
        if end_seq is not None:
            self.assertEqual(row["end_seq"], end_seq)
        return row

    def test_pipe_listen(self):
        """파이프 듣기는 잠든 스레드 하나와 열린 ConnectNamedPipe 가 모두 필요하다."""
        # r13 05b829ad2c0a seq 323 → 346 [추측] 도구 규칙
        sha = "05b829ad2c0a099046f59532844d2bf22ec2a0bc71cd82d2fadd05e9bfa763a9"
        for i, fn, name, extra in ((0, "ConnectNamedPipe", "NtFsControlFile", []),
                                  (1, "ConnectNamedPipe", "NtFsControlFile", [{"tid": "0x1010", "name": "NtWaitForWorkViaWorkerFactory"}]),
                                  (2, "ReadFile", "NtFsControlFile", []),
                                  (3, "ConnectNamedPipe", "NtWaitForSingleObject", [])):
            with self.subTest(i=i):
                stop = halt(346, "NO_READY_THREAD", "0x7fffffee1824", tid="0x1010", rsp="0x7f7ffbb8")
                stop["waiters"] = [dict(tid=TID, rip="0x7fffffee14e2", num="0x39", name=name,
                                        args=["0x98", "0x0", "0x0", "0x0"], deadline=False)] + extra
                candidate = f"entry → deadlock → {name}" + (" → pipe_listen" if i == 0 else "")
                row = self.shape(sha if i == 0 else f"{i:064x}",
                                 [call(323, "kernel32.dll!" + fn), stop] + finish(347), candidate, 346)
                if i == 0:
                    self.assertIn("ConnectNamedPipe seq 323", row["note"])

    def test_clr_failfast(self):
        """CLR FailFast 종료값은 짝인 하드 에러가 있어야 새 규칙에 든다."""
        # r13 1cac7cd058bc seq 13802 → 13804 [추측] 도구 규칙
        sha = "1cac7cd058bc49af02080bcb7ad7f7545935d9a74335c5ab6856bdc7bb9ad924"
        cases = (("0x90131623", "0x80131623", "exit → fail_exit → 0x80131623", 13802),
                 (None, "0x80131623", "done", 13804),
                 ("0xc0000005", "0x80131623", "exit → hard_error → 0xc0000005", 13802),
                 ("0x90131623", "0x80131700", "exit → fail_exit → 0x80131700", 13804))
        for i, (hard, status, candidate, end) in enumerate(cases):
            with self.subTest(i=i):
                events = [] if hard is None else [sc(13802, "NtRaiseHardError",
                         [hard, "0x0", "0x0", "0x0", "0x1", "0x7fbf9d30"],
                         by="default", reason="hard_error_dialog_unsupported")]
                events += [sc(13803, "NtTerminateProcess", [SELF, status])] + finish(13804, status)
                row = self.shape(sha if i == 0 else f"{i:064x}", events, candidate, end)
                if i == 0:
                    self.assertIn("0x90131623", row["note"])
                    self.assertIsNone(row["done_kind"])

    def test_inet_open_null(self):
        """InternetOpen NULL 뒤 널 읽기를 가르되 기존 DLL 자리 조각을 우선한다."""
        # r13 2db23dbabf20 seq 457 · 1340 · 1365 ~ 1367 [추측] 도구 규칙
        sha = "2db23dbabf20814d496c61778c178ecf7a0da76f199f5476f45b4bbd650a4dd4"
        fn, rip = "wininet.DLL!InternetOpenA", "0x25996d70030"
        for i, addr, rax, tail in ((0, "0x0", "0x0", " → inet_open_null"),
                                   (1, "0x10", "0x0", ""), (2, "0x0", "0xcc0004", ""),
                                   (3, "0x0", "0x0", " → combase.dll+0x30")):
            with self.subTest(i=i):
                events = [call(457, fn, caller="anon"), ret(1340, 457, fn, rax)]
                if i == 3:
                    events += [imap(1350, "combase.dll", "0x25996d70000", "0x1000")]
                events += [exc(1365, "UC_ERR_READ_UNMAPPED", rip, "0xc0000005", mem={"addr": addr, "state": "free"}),
                           exc(1366, "NtRaiseException", rip, "0xc0000005", first_chance=False)]
                row = self.shape(sha if i == 0 else f"{i:064x}", events + finish(1367, "0xc0000005"),
                                 "entry → cpu_exception → UC_ERR_READ_UNMAPPED" + tail, 1365, "malware")
                if i == 0:
                    self.assertIn("InternetOpenA rax 0 seq 1340", row["note"])

    def sysdm_events(self):
        """0xe 뒤에도 앞선 DPI 기본 대답을 원인으로 남긴다."""
        # r13 02bd4dea03c4 seq 846 ~ 926 [추측] 도구 규칙 · 849 [정적] run86 A13
        fn = "SYSDM.CPL!DisplaySYSDMCPL"
        return [call(846, fn),
                sc(847, "NtUserGetDpiForCurrentProcess", ["0x25996d70000", "0x0", "0x0", "0x0"], by="default", reason="unknown_syscall"),
                sc(848, "NtUserSetProcessDpiAwarenessContext", ["0x6011", "0x0", "0x7fbffda8", "0x0"], by="default", reason="unknown_syscall"),
                sc(849, "NtUserGetThreadState", ["0xe", "0x1", "0x0", "0x0"], by="default", reason="unknown_syscall"),
                ret(850, 846, fn, "0x0"), sc(852, "NtTerminateProcess", ["0x0", "0x0", "0x0", "0x7fc01000"])] + finish(926, "0x00000000")

    def test_message_box_zero(self):
        """MessageBox 0 뒤 종료와 그 안의 실제 기본 대답 우선순위를 확인한다."""
        # r13 06e4802a9a71 seq 439 ~ 479 [추측] 도구 규칙 · 440 [정적] run86 A13
        sha = "06e4802a9a719a76e3a4407302a431af3ad485a6d5fe0830b3033af3e441a212"
        fn = "user32.dll!MessageBoxW"
        for i, rax, arg, candidate in ((0, "0x0", "0xe", "exit → syscall_default → message_box_zero"),
                                      (1, "0x1", "0xe", "done"),
                                      (2, "0x0", "0x1", "exit → syscall_default → NtUserGetThreadState")):
            with self.subTest(i=i):
                events = [call(439, fn), sc(440, "NtUserGetThreadState", [arg, "0x7fbefe20", "0x0", "0x7fbefe00"],
                          by="default", reason="unknown_syscall"), ret(441, 439, fn, rax),
                          sc(478, "NtTerminateProcess", [SELF, "0xffffffff"])] + finish(479, "0xffffffff")
                row = self.shape(sha if i == 0 else f"{i:064x}", events, candidate, (439, 479, 440)[i])
                self.assertEqual(row["default_lines"], 1)
        with self.subTest(sysdm=True):
            self.shape("02bd4dea03c4cc533e97d6cbbd4f95de60ff5fd6bcdc83230e840007b8a56694", self.sysdm_events(),
                       "exit → syscall_default → NtUserSetProcessDpiAwarenessContext", 848)

    def test_winhttp_epmapper(self):
        """같은 송신 호출 안의 epmapper 실패만 송신 실패에 연결한다."""
        # r13 4872aaaf95cb seq 32894 → 32925 · 33020 → 33117 → 33502 [추측] 도구 규칙
        sha = "4872aaaf95cbe4e6cdab401914549f72da86dd485a3a708cd86af87bc47d229c"
        fn = "WINHTTP.dll!WinHttpSendRequest"
        for i, tid, port in ((0, TID, "epmapper"), (1, TID, None),
                             (2, "0x102c", "epmapper"), (3, TID, "lsasspirpc")):
            with self.subTest(i=i):
                events = [call(32894, fn)]
                if port:
                    events += [named(sc(seq, "NtAlpcConnectPort", [], status="0xc0000034", tid=tid),
                               port_name="\\RPC Control\\" + port) for seq in (32925, 33020)]
                events += [sc(33112, "NtSetInformationThread", ["0xfffffffffffffffe", "0xa", "0x7fbfd420", "0x4"],
                              by="default", reason="unsupported_thread_info_class"), ret(33117, 32894, fn, "0x0"),
                           sc(33501, "NtTerminateProcess", [SELF, "0x1"])] + finish(33502, "0x00000001")
                candidate = ("exit → syscall_fail → NtAlpcConnectPort → winhttp_send_false" if i == 0
                             else "exit → syscall_default → NtSetInformationThread")
                row = self.shape(sha if i == 0 else f"{i:064x}", events, candidate, 32925 if i == 0 else 33112, "malware")
                if i == 0:
                    for text in ("seq 32894", "epmapper", "×2"):
                        self.assertIn(text, row["note"])


class ClrEndTextTest(CaseTest):
    """r14 CLR 끝 글 셋과 앞선 기본 대답의 연결을 확인한다."""

    head = HandRuleTest.head
    # r14 068577c2d351 diag 1759 · 00d6741be24a diag 1945 [추측] 도구 규칙
    tostring = r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: \x0a   Exception.ToString()\xc0\xcc \xbd\xc7\xc6\xd0\xc7\xcf\xbf\xa9 \xbf\xb9\xbf\xdc \xb9\xae\xc0\xda\xbf\xad\xc0\xbb \xc0\xce\xbc\xe2\xc7\xd2 \xbc\xf6 \xbe\xf8\xbd\xc0\xb4\xcf\xb4\xd9.\x0a"
    # r14 1b35cec5442d diag 1786 · 201e0d8fffa6 diag 1755 [추측] 도구 규칙
    oom = r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: OutOfMemoryException.\x0a"

    def clr_case(self, prefix, events, hard, hard_tail, diag, group="normal"):
        """줄인 재료 뒤에 CLR 하드 에러와 예외 종료를 붙인다."""
        sha = prefix.ljust(64, "0")
        events = [start(sha), entry(214, "0x7fffffd17850")] + events
        events += [sc(hard, "NtRaiseHardError", ["0xd0000144", "0x4", "0x0"] + hard_tail,
                      by="default", reason="hard_error_dialog_unsupported"),
                   sc(hard + 1, "NtTerminateProcess", [SELF, "0xe0434352"])]
        return self.run_case(sha, group, events + finish(hard + 2, "0xe0434352"), META_EXIT0, diag=diag)

    def station_events(self, station, buffer, maps, base, kind="0x2"):
        """이름 묻기와 mscorlib 매핑 줄을 만든다."""
        events = ([sc(station, "NtUserGetObjectInformation", ["0x20000", kind, buffer, "0x40"],
                      by="default", reason="unknown_syscall")] if station is not None else [])
        return events + [imap(seq, "mscorlib.dll", base, "0x532000") for seq in maps]

    def probe_events(self, seq, name, args):
        """앱 어셈블리 네 경로의 not-found 줄을 만든다."""
        folder = r"\??\C:\Users\acl11\Desktop"
        paths = (f"{name}.dll", f"{name}\\{name}.dll", f"{name}.exe", f"{name}\\{name}.exe")
        return [named(sc(seq + i, "NtQueryAttributesFile", args, status=status),
                      obj_name=folder + "\\" + path)
                for i, (path, status) in enumerate(zip(paths, ("0xc0000034", "0xc000003a") * 2))]

    def test_station_name_probe(self):
        """앱 네 줄 꼴만 환경 꼬리를 더하고 resources는 제외한다."""
        # r14 068577c2d351 seq 11004 ~ 11007 · 14989 ~ 15109 · diag 1759 [추측] 도구 규칙
        for suffix in ("", ".resources"):
            with self.subTest(suffix=suffix):
                events = self.probe_events(11004, "Microsoft.Msix.Utils" + suffix,
                                           ["0x7fbfb3d0", "0x7fbfb400", "0x0", "0x0"])
                events += [sc(14989, "NtUserGetProcessWindowStation",
                              ["0x0", "0x7ffffcf72fc8", "0x7fbf6610", "0x7fbf6608"], status="0x00020000"),
                           sc(14990, "NtUserGetThreadDesktop", [TID, "0x0", "0x7fbf5d68", "0x0"], status="0x00020400")]
                events += self.station_events(14991, "0x7fbf5db0", (15022, 15036), "0x7ff4ec2b0000")
                diag = HandRuleTest.standard(self, self.tostring, size=91)
                row = self.clr_case("068577c2d351" + ("b" if suffix else "a"), events, 15106,
                                    ["0x7fbfaa90", "0x1", "0x7fbfaa20"], diag)
                expected = "exit → syscall_default → NtUserGetObjectInformation → exception_tostring_failed"
                self.assertEqual(row["candidate"], expected + ("" if suffix else " → assembly_not_found"))
                self.assertEqual(row["end_seq"], 14991)
                self.assertIn("seq 14991", row["note"])
                if not suffix:
                    self.assertIn("Microsoft.Msix.Utils", row["note"])

    def test_station_name_fault(self):
        """네 줄 꼴 없는 ToString 실패는 기본 대답에 연결한다."""
        # r14 00d6741be24a seq 22902 → 22933 · 22947 → 23017 · diag 1945 [추측] 도구 규칙
        events = self.station_events(22902, "0x7fbf8ed0", (22933, 22947), "0x7ff4eb3b0000")
        row = self.clr_case("00d6741be24a", events, 23017, ["0x7fbfdbb0", "0x1", "0x7fbfdb40"],
                            HandRuleTest.standard(self, self.tostring, size=91))
        self.assertEqual(row["candidate"], "exit → syscall_default → NtUserGetObjectInformation → exception_tostring_failed")
        self.assertEqual(row["end_seq"], 22902)

    def test_station_name_oom(self):
        """한국어 OOM 한 줄과 앱 네 줄 꼴의 유무를 확인한다."""
        # r14 1b35cec5442d seq 13016 ~ 13019 · 14619 → 14769 · diag 1786 [추측] 도구 규칙
        # r14 201e0d8fffa6 seq 14071 → 14226 · diag 1755 [추측] 도구 규칙
        cases = (("1b35cec5442d", 14619, "0x7fbf4950", (14652, 14666), "0x7ff4eb9f0000", 14769,
                  ["0x7fbf2640", "0x1", "0x7fbf25d0"], True),
                 ("201e0d8fffa6", 14071, "0x7fbfa5d0", (14108, 14122), "0x7ff4ec090000", 14226,
                  ["0x7fbfdd10", "0x1", "0x7fbfdca0"], False))
        for prefix, station, buffer, maps, base, hard, tail, probe in cases:
            with self.subTest(prefix=prefix):
                events = self.probe_events(13016, "Microsoft.Diagnostics.Tracing.EventSource",
                                           ["0x7fbf8c40", "0x7fbf8c70", "0x0", "0x0"]) if probe else []
                events += self.station_events(station, buffer, maps, base)
                row = self.clr_case(prefix, events, hard, tail, HandRuleTest.standard(self, self.oom, size=43))
                expected = "exit → syscall_default → NtUserGetObjectInformation → exception_text_oom"
                self.assertEqual(row["candidate"], expected + (" → assembly_not_found" if probe else ""))
                self.assertEqual(row["end_seq"], station)

    def test_station_name_edges(self):
        """이름 묻기 누락·종류·거리·매핑 부족이면 글만 설명한다."""
        # r14 068577c2d351 seq 14991 → 15022 · 15036 → 15106 · diag 1759 [추측] 도구 규칙
        cases = ((None, "0x2", (15022, 15036)), (14991, "0x1", (15022, 15036)),
                 (15106 - round_classify.STATION_NAME_LINES - 1, "0x2", (15022, 15036)),
                 (14991, "0x2", (15022,)))
        for i, (station, kind, maps) in enumerate(cases):
            with self.subTest(i=i):
                events = self.station_events(station, "0x7fbf5db0", maps, "0x7ff4ec2b0000", kind)
                row = self.clr_case("068577c2d351" + str(i), events, 15106,
                                    ["0x7fbfaa90", "0x1", "0x7fbfaa20"],
                                    HandRuleTest.standard(self, self.tostring, size=91))
                self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144 → exception_tostring_failed")
                self.assertEqual(row["end_seq"], 15106)

    def test_gdiplus_startup(self):
        """GDI+ 시작 실패의 마지막 기본 대답만 원인으로 고른다."""
        # r14 12ff78d8473f seq 19094 → 19100 · 19103 → 19107 → 19943 · diag 1951 · 1952 [추측] 도구 규칙
        diag = (HandRuleTest.standard(self, r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: System.TypeInitializationException: 'Gdip'\xc0\xc7 \xc7\xfc\xbd\xc4 \xc0\xcc\xb4\xcf\xbc\xc8\xb6\xf3\xc0\xcc\xc0\xfa\xbf\xa1\xbc\xad \xbf\xb9\xbf\xdc\xb8\xa6 Throw\xc7\xdf\xbd\xc0\xb4\xcf\xb4\xd9. ---> System.Runtim", size=128)
                + HandRuleTest.standard(self, r"e.InteropServices.ExternalException: GDI+\xbf\xa1\xbc\xad \xc0\xcf\xb9\xdd \xbf\xc0\xb7\xf9\xb0\xa1 \xb9\xdf\xbb\xfd\xc7\xdf\xbd\xc0\xb4\xcf\xb4\xd9.\x0d\x0a   \xc0\xa7\xc4\xa1: System.Drawing.SafeNativeMethods.Gdip.Initiali", offset=128, size=128))
        for rax in ("0x1", "0x0"):
            with self.subTest(rax=rax):
                fn = "gdiplus.dll!GdiplusStartup"
                events = [call(19094, fn, caller="anon"),
                          sc(19100, "NtQueryInformationProcess", [SELF, "0x25", "0x7fbfcc30", "0x40", "0x0"],
                             by="default", reason="unsupported_process_info_class"),
                          sc(19103, "NtGdiCreateRectRgn", ["0x0", "0x0", "0x1", "0x1"],
                             by="default", reason="unknown_syscall"), ret(19107, 19094, fn, rax)]
                row = self.clr_case("12ff78d8473f" + rax[-1], events, 19943,
                                    ["0x7fbfc0f0", "0x1", "0x7fbfc080"], diag, "malware")
                expected = "exit → syscall_default → NtGdiCreateRectRgn → gdiplus_startup"
                self.assertEqual(row["candidate"], expected if rax == "0x1" else "exit → hard_error → 0xd0000144")
                self.assertEqual(row["end_seq"], 19103 if rax == "0x1" else 19943)

    def test_compatible_dc(self):
        """화면 DC 반환 0과 두 조각에 나뉜 예외 글을 함께 본다."""
        # r14 0dd86dcb86cc seq 18679 → 18682 → 18683 → 19234 · diag 1879 · 1880 [추측] 도구 규칙
        diag = (HandRuleTest.standard(self, r"\x0a\xc3\xb3\xb8\xae\xb5\xc7\xc1\xf6 \xbe\xca\xc0\xba \xbf\xb9\xbf\xdc: System.ComponentModel.Win32Exception: \xb1\xb8\xbc\xba \xb7\xb9\xc1\xf6\xbd\xba\xc6\xae\xb8\xae \xb5\xa5\xc0\xcc\xc5\xcd\xba\xa3\xc0\xcc\xbd\xba\xb0\xa1 \xbc\xd5\xbb\xf3\xb5\xc7\xbe\xfa\xbd\xc0\xb4\xcf\xb4\xd9\x0d\x0a   \xc0\xa7\xc4\xa1: System.Window", size=128)
                + HandRuleTest.standard(self, r"s.Forms.ContainerControl.GetFontAutoScaleDimensions()\x0d\x0a   \xc0\xa7\xc4\xa1: System.Windows.Forms.ContainerControl.get_CurrentAutoScaleDimens", offset=128, size=128))
        for rax in ("0x0", "0x1"):
            with self.subTest(rax=rax):
                fn = "gdi32.dll!CreateCompatibleDC"
                events = [call(18679, fn, caller="anon"),
                          sc(18682, "NtGdiCreateCompatibleDC", ["0x0", "0x1", "0x14d1", "0x0"],
                             by="default", reason="unknown_syscall"), ret(18683, 18679, fn, rax)]
                row = self.clr_case("0dd86dcb86cc" + rax[-1], events, 19234,
                                    ["0x7fbfdb60", "0x1", "0x7fbfdaf0"], diag, "malware")
                expected = "exit → syscall_default → NtGdiCreateCompatibleDC"
                self.assertEqual(row["candidate"], expected if rax == "0x0" else "exit → hard_error → 0xd0000144")
                self.assertEqual(row["end_seq"], 18682 if rax == "0x0" else 19234)


class LimitGradeTest(CaseTest):
    """336 — 주소 꼭대기·폴더 훑기와 프로세스 한도 진단 사례."""

    def image_group(self, index, above):
        """r15 의 네 줄을 복사해 seq 와 첫 주소만 바꾼다."""
        # r15 0005921df448 seq 26932 ~ 26935 [추측] 도구 규칙
        lines = (
            '{"seq":26932,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!VirtualAlloc","to":"0x7fffffce2150","caller":"exe","callee":"sys","from":"0x1403e96c9","from_mod":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979.exe","args":["0x8000017617b0","0x1000","0x3000","0x40","0x1","0x14023fb80","0x0","0x14023fb80"]}',
            '{"seq":26933,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernelbase.dll!VirtualAlloc","to":"0x7fffff956790","chain":26932,"caller":"exe","callee":"sys","from":"0x1403e96c9","from_mod":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979.exe","args":["0x8000017617b0","0x1000","0x3000","0x40","0x1","0x14023fb80","0x0","0x14023fb80"]}',
            '{"seq":26934,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7fffffee10c2","num":"0x18","name":"NtAllocateVirtualMemory","args":["0xffffffffffffffff","0x7fbfecd0","0x0","0x7fbfecd8","0x100003000","0x40"],"status":"0xc000000d","by":"team"}',
            '{"seq":26935,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":26932,"fn":"kernel32.dll!VirtualAlloc","rax":"0x0"}')
        events = [json.loads(line) for line in lines]
        for event in events:
            event["seq"] += index * 4
        events[1]["chain"] += index * 4
        events[3]["call"] += index * 4
        address = hex(0x8000017617B0 + index * 0x1000) if above else hex(round_classify.USER_SPACE_LAST)
        events[0]["args"][0] = events[1]["args"][0] = address
        return events

    def test_image_top_scan(self):
        """문턱 바로 위·아래를 chain 중복 없이 구별한다."""
        # r15 0005921df448 seq 26932 ~ 26935 (첫 넘음 2928) [추측] 도구 규칙
        sha = "0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979"
        minimum = round_classify.IMAGE_TOP_SCAN_MIN
        group_lines = len(self.image_group(0, False))
        repeats = max(minimum, round_classify.QUIET_EVENT_LINES // group_lines + 1)
        for count in (minimum, minimum - 1):
            with self.subTest(count=count):
                sha = sha[:62] + f"{count:02x}"
                events = [start(sha), ntdll(), entry(178, "0x140001000")]
                for index in range(repeats):
                    events += self.image_group(index, index < count)
                self.assertGreaterEqual(events[-1]["seq"], round_classify.QUIET_EVENT_LINES)
                row = self.run_case(sha, "malware", events, META_TIME)
                expected = "entry → time_limit → NtAllocateVirtualMemory"
                self.assertEqual(row["candidate"], expected + (" → image_top_scan" if count == minimum else ""))
                if count == minimum:
                    self.assertIn(f"×{minimum}", row["note"])

    def test_file_walk(self):
        """끝 창 폴더 조회 문턱 위·아래를 구별한다."""
        # r15 05b9f915afb9 seq 236299 · 끝 236204 ~ 239203 [추측] 도구 규칙
        sha = "05b9f915afb91b36115a25cec09270f2119922488b9224d8b3a49caefae54ab7"
        raw = '{"seq":236299,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7fffffee3752","num":"0x14d","name":"NtQueryDirectoryFileEx","args":["0x2cc","0x0","0x0","0x0","0x7f8feee8","0x7f8fef30","0x268","0x2","0x2","0x7f8fee88"],"file_name":"*","status":"0x00000000","by":"team"}'
        for count in (48, 39):
            with self.subTest(count=count):
                sha = sha[:62] + f"{count:02x}"
                events = [start(sha), ntdll(), entry(178, "0x140001000")]
                for index in range(round_classify.NET_TAIL_LINES):
                    seq = 236204 + index
                    if index < count:
                        event = dict(json.loads(raw), seq=seq)
                    elif index < 148:
                        event = sc(seq, "NtClose", ["0x104"])
                    else:
                        event = call(seq, "ntdll.dll!RtlEnterCriticalSection")
                    events.append(event)
                row = self.run_case(sha, "malware", events, META_LOG)
                detail = "NtQueryDirectoryFileEx → file_walk" if count == 48 else "RtlEnterCriticalSection"
                self.assertEqual(row["candidate"], "entry → log_limit → " + detail)

    def test_child_limit_count(self):
        """성공 진단을 빼고 한도에 걸린 자식만 센다."""
        # r15 01b6ef6c4ab7 seq 1356 · 24953 · diag 439 · 3216 [추측] 도구 규칙
        sha = "01b6ef6c4ab706ba81cff58a66bba31b999e90392452646a0bbcaa0a0ba4b4f4"
        lines = (
            r'{"seq":1356,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7fffffee27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfd598","0x7fbfd638","0x2000000","0x2000000","0x0","0x0","0x200","0x1","0x25996dd7670","0x7fbfd9d0","0x7fbfe420"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0xcc","ThreadHandle":"0xc8"},"child":{"pid":"0x1014","tid":"0x1018","image_path":"C:\\Windows\\System\\vFhOmXk.exe","command_line":"C:\\Windows\\System\\vFhOmXk.exe"}}',
            r'{"seq":24953,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7fffffee27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfd598","0x7fbfd638","0x2000000","0x2000000","0x0","0x0","0x200","0x1","0x25996dd7ed0","0x7fbfd9d0","0x7fbfe420"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0x10c","ThreadHandle":"0x110"},"child":{"pid":"0x3004","tid":"0x3008","image_path":"C:\\Windows\\System\\tFQXVcO.exe","command_line":"C:\\Windows\\System\\tFQXVcO.exe"}}')
        diag = (r"2026-11-23 15:39:54.218 [p0003|t0003|e2] INFO  pe_emulator - prepare_process status=0x00000000 reason=ok pid=0x1014 tid=0x1018 peb=0x7fc00000 teb=0x7fc01000 image_base=0x7ff61a370000 params=0x7fd00000 flags=0x4001 image=C:\Windows\System\vFhOmXk.exe" + "\n"
                r"2026-11-23 15:40:01.158 [p0003|t0003|e2] ERROR pe_emulator - prepare_process status=0x00000000 reason=limit pid=0x0 tid=0x0 peb=0x0 teb=0x0 image_base=0x0 params=0x0 flags=0x0 image=C:\Windows\System\tFQXVcO.exe" + "\n")
        events = [start(sha), entry(178, "0x140001000"),
                  child_map(1354, "vFhOmXk.exe", "0x13000", "0x1014"),
                  child_map(1355, "ntdll.dll", NTDLL_SIZE, "0x1014"), json.loads(lines[0]),
                  on("0x1014", entry(1357, "0x140001000"), "0x1018"), json.loads(lines[1])]
        row = self.run_case(sha, "malware", events, META_EXIT0, diag=diag)
        self.assertEqual(tuple(row[key] for key in ("child_made", "child_ran", "child_limit")), (2, 1, 1))


class FakeDoneCutTest(CaseTest):
    """r16 가짜 done 셋과 0 성공 함수의 종료 후보 제외를 확인한다."""

    # lab/runs/round16/<set>/<sha>/events.jsonl 원본에서 필요한 줄만 보존한다.
    materials = {
        "015b699c3604": r'''{"sha":"015b699c3604dcd6c2f4c84b2bec52747024c97d32fbdf627c713b9181d035be","set":"normal","events":[
            {"seq":3775,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!DialogBoxParamA","to":"0x7ffafa54a3b0","import":"USER32.dll!DialogBoxParamA","caller":"exe","callee":"sys","from":"0x7ff61a3768bd","from_mod":"015b699c3604dcd6c2f4c84b2bec52747024c97d32fbdf627c713b9181d035be.exe","args":["0x7ff61a370000","0xc9","0x0","0x7ff61a374000","0x7fbffe50","0x25996e27f60","0x259970712c0","0x7ff61a3f3943"]},
            {"seq":3778,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":3775,"fn":"user32.dll!DialogBoxParamA","rax":"0xffffffffffffffff"},
            {"seq":3784,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":3881,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffc60","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":3882,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}] }''',
        "0402afd1e323": r'''{"sha":"0402afd1e3231da4841a093040f861b1af321f3dd6740c879de9d1e3d600d95e","set":"normal","events":[
            {"seq":867,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"combase.dll!CoUninitialize","to":"0x7ffafa8c06b0","import":"api-ms-win-core-com-l1-1-0.dll!CoUninitialize","caller":"exe","callee":"sys","from":"0x7ff61a376104","from_mod":"0402afd1e3231da4841a093040f861b1af321f3dd6740c879de9d1e3d600d95e.exe","args":["0x9a8d4768497d0000","0x2","0x7fbfe320","0x0","0x0","0x0","0x0","0x8"]},
            {"seq":905,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaf81902","num":"0x1032","name":"NtUserRegisterWindowMessage","args":["0x7fbfe860","0x26","0x7fbfe900","0x0"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":910,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x25","0x7fbfe830","0x40","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
            {"seq":913,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x25","0x7fbfe830","0x40","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
            {"seq":919,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":867,"fn":"combase.dll!CoUninitialize","rax":"0x0"},
            {"seq":933,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":991,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffd80","0x7fbff898"],"status":"0x00000000","by":"team"},
            {"seq":992,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}] }''',
        "057a3b2227fe": r'''{"sha":"057a3b2227feff96ab503a2bd01957bc6d28663e3d185a800fe00f2abe94f03e","set":"normal","events":[
            {"seq":2229,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINMM.dll!mciSendStringW","to":"0x7ffaf97235c0","import":"WINMM.dll!mciSendStringW","caller":"exe","callee":"sys","from":"0x7ff61a3747bc","from_mod":"057a3b2227feff96ab503a2bd01957bc6d28663e3d185a800fe00f2abe94f03e.exe","args":["0x7ff61a431f70","0x0","0x0","0x0","0x0","0x7ff61a3f4b28","0x7ff61a3f4b10","0x7ff61a3f4b18"]},
            {"seq":2282,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1222","num":"0x23","name":"NtQueryVirtualMemory","args":["0xffffffffffffffff","0x7ffaf9710000","0x3","0x7fbff628","0x30","0x0"],"status":"0x00000000","by":"default","team_reason":"region_commit_charge_unavailable"},
            {"seq":2349,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":2229,"fn":"WINMM.dll!mciSendStringW","rax":"0x0"},
            {"seq":2651,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!ExitProcess","to":"0x7ffafb5d1410","import":"KERNEL32.dll!ExitProcess","caller":"exe","callee":"sys","from":"0x7ff61a3956f8","from_mod":"057a3b2227feff96ab503a2bd01957bc6d28663e3d185a800fe00f2abe94f03e.exe","args":["0x1","0x0","0x9e","0x2f8","0x25996e31698","0x25996e316a0","0x25996e316a0","0x25996e31700"]},
            {"seq":2743,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}] }''',
        "11509896d431": r'''{"sha":"11509896d4316b6f9bc5a95724dee167f58ac4d2cb079fcafb6c63032548c72d","set":"normal","events":[
            {"seq":1950,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!GetMessageW","to":"0x7ffafa9127f0","import":"USER32.dll!GetMessageW","caller":"exe","callee":"sys","from":"0x7ff61a3bbcfd","from_mod":"11509896d4316b6f9bc5a95724dee167f58ac4d2cb079fcafb6c63032548c72d.exe","args":["0x7fbffe10","0x0","0x0","0x0","0x25980000000","0x7ffa80000000","0x25980000000","0x7ff680000000"]},
            {"seq":1951,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafade1342","num":"0x1004","name":"NtUserGetMessage","args":["0x7fbffe10","0x0","0x0","0x0"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":1952,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1950,"fn":"user32.dll!GetMessageW","rax":"0x0"},
            {"seq":1957,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"CERTCA.DLL!#802","to":"0x7ffaf972f7a0","import":"certcli.dll!#213","caller":"exe","callee":"sys","from":"0x7ff61a3bbd26","from_mod":"11509896d4316b6f9bc5a95724dee167f58ac4d2cb079fcafb6c63032548c72d.exe","args":["0x7ff61a3ec3f8","0x0","0x0","0x0","0x25980000000","0x7ffa80000000","0x25980000000","0x7ff680000000"]},
            {"seq":1958,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c24f2","num":"0xba","name":"NtCreateMutant","args":["0x7fbff868","0x1f0001","0x7fbff880","0x0"],"obj_root":"0x104","obj_name":"Local\\SM0:4100:304:WilStaging_02","obj_attr":"0x80","status":"0x40000000","by":"team","out":{"MutantHandle":"0x1c0"}},
            {"seq":1972,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1957,"fn":"CERTCA.DLL!#802","rax":"0x7fc01000"},
            {"seq":1986,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"certcli.dll!DllMain","to":"0x7ffaf9b3a440","caller":"exe","callee":"sys","from":"0x7ff61a398175","from_mod":"11509896d4316b6f9bc5a95724dee167f58ac4d2cb079fcafb6c63032548c72d.exe","args":["0x7ffaf9b30000","0x66726572","0x0","0x70","0x0","0x7ff61a3bbd43","0x7ffaf97e9f18","0x7ffaf9b30000"]},
            {"seq":1987,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c24f2","num":"0xba","name":"NtCreateMutant","args":["0x7fbff808","0x1f0001","0x7fbff820","0x0"],"obj_root":"0x104","obj_name":"Local\\SM0:4100:304:WilStaging_02","obj_attr":"0x80","status":"0x40000000","by":"team","out":{"MutantHandle":"0x1c0"}},
            {"seq":2001,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1986,"fn":"certcli.dll!DllMain","rax":"0x1"},
            {"seq":2175,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":2246,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffcf0","0x7fbff808"],"status":"0x00000000","by":"team"},
            {"seq":2247,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}] }''',
        "28495e642b2a": r'''{"sha":"28495e642b2a465474a4edc58380eaf8b7ee580f3fbcb4141061deadafe9b885","set":"normal","events":[
            {"seq":1922,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!DialogBoxIndirectParamW","to":"0x7ffafa802180","import":"USER32.dll!DialogBoxIndirectParamW","caller":"exe","callee":"sys","from":"0x7ff61a37631c","from_mod":"28495e642b2a465474a4edc58380eaf8b7ee580f3fbcb4141061deadafe9b885.exe","args":["0x0","0x25996e321f0","0x0","0x7ff61a375b90","0x7ff61a485be8","0x7fbfafe4","0x4","0x0"]},
            {"seq":1925,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1922,"fn":"user32.dll!DialogBoxIndirectParamW","rax":"0xffffffffffffffff"},
            {"seq":2026,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteExW","to":"0x7ffaf9c013f0","import":"SHELL32.dll!ShellExecuteExW","caller":"exe","callee":"sys","from":"0x7ff61a3f0d15","from_mod":"28495e642b2a465474a4edc58380eaf8b7ee580f3fbcb4141061deadafe9b885.exe","args":["0x7fbf9d00","0x7ff61a495070","0x6","0x0","0x800000000","0x2","0x0","0x21"]},
            {"seq":2329,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafab5aee2","num":"0x14e1","name":"NtUserMsgWaitForMultipleObjectsEx","args":["0x2","0x7fbf98b0","0xffffffff","0x1cff","0x7ffa00000000"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":2330,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fa2","num":"0xf","name":"NtClose","args":["0x23c","0x10","0x0","0x2"],"status":"0x00000000","by":"team"},
            {"seq":2331,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":2026,"fn":"SHELL32.dll!ShellExecuteExW","rax":"0x1"},
            {"seq":2696,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":2806,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffdd0","0x7fc01290"],"status":"0x00000000","by":"team"},
            {"seq":2807,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}] }''',
        "38b2907ac252": r'''{"sha":"38b2907ac252586868e2b70a98b7fcbab65ba029be0f0125d7b009c8f7498856","set":"normal","events":[
            {"seq":406,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"MSVCRT.dll!rand_s","to":"0x7ffafb103f90","caller":"exe","callee":"sys","from":"0x7ff61a377e48","from_mod":"38b2907ac252586868e2b70a98b7fcbab65ba029be0f0125d7b009c8f7498856.exe","args":["0x7fbffe7c","0x7ffafb103f90","0x4b6","0x4b8","0x7ff61a377eb0","0x7ff61a377ea0","0x25997111318","0x7ff61a377ea8"]},
            {"seq":461,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x56","0x7fbfecf0","0xb0","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
            {"seq":475,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":406,"fn":"MSVCRT.dll!rand_s","rax":"0x0"},
            {"seq":486,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!DialogBoxParamW","to":"0x7ffafaf66260","import":"USER32.dll!DialogBoxParamW","caller":"exe","callee":"sys","from":"0x7ff61a3716f8","from_mod":"38b2907ac252586868e2b70a98b7fcbab65ba029be0f0125d7b009c8f7498856.exe","args":["0x0","0x81","0x0","0x7ff61a3714c0","0x7ff61a379060","0x7ff61a371419","0x8","0x8a"]},
            {"seq":552,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaed12c2","num":"0x1000","name":"NtUserGetThreadState","args":["0xe","0x7ff61a3810a0","0x0","0x0"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":553,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaed12c2","num":"0x1000","name":"NtUserGetThreadState","args":["0xe","0x0","0x7fbffb58","0x0"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":554,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":486,"fn":"user32.dll!DialogBoxParamW","rax":"0xffffffffffffffff"},
            {"seq":562,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":582,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffd80","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":583,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}] }''',
        "0005921df448": r'''{"sha":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979","set":"malware","events":[
            {"seq":3335,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteEx","to":"0x7ffafa0d13d0","caller":"exe","callee":"sys","from":"0x1400043c6","from_mod":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979.exe","args":["0x7fbfed90","0x2013d0","0x7ffaf9ed0000","0x718da0","0x0","0x80","0x0","0x25996e21530"]},
            {"seq":3853,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaf8aee2","num":"0x14e1","name":"NtUserMsgWaitForMultipleObjectsEx","args":["0x2","0x7fbfe8c0","0xffffffff","0x1cff","0x7ffa00000000"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},
            {"seq":3854,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fa2","num":"0xf","name":"NtClose","args":["0x1f8","0x10","0x0","0x2"],"status":"0x00000000","by":"team"},
            {"seq":3855,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":3335,"fn":"SHELL32.dll!ShellExecuteEx","rax":"0x1"},
            {"seq":3864,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!ExitProcess","to":"0x7ffafb5d1410","caller":"exe","callee":"sys","from":"0x140006a12","from_mod":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979.exe","args":["0x0","0x41410","0x7ffafb590000","0xa65f0","0xabec1843","0x140002194","0x0","0x4"]},
            {"seq":3903,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":3992,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffda0","0x7fbff8b8"],"status":"0x00000000","by":"team"},
            {"seq":3993,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"},
            {"seq":3994,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}] }''',
        "06f39b7745fc": r'''{"sha":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174","set":"malware","events":[
            {"seq":1451,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!DialogBoxIndirectParamA","to":"0x7ffafa956610","import":"USER32.dll!DialogBoxIndirectParamA","caller":"exe","callee":"sys","from":"0x7ff61a377b46","from_mod":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174.exe","args":["0x7ff61a370000","0x7ff61a3983dc","0x0","0x7ff61a373910","0x0","0x0","0x0","0x7ff61a3732f6"]},
            {"seq":1454,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1451,"fn":"user32.dll!DialogBoxIndirectParamA","rax":"0xffffffffffffffff"},
            {"seq":1473,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!MessageBoxA","to":"0x7ffafa976e40","import":"USER32.dll!MessageBoxA","caller":"exe","callee":"sys","from":"0x7ff61a37500e","from_mod":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174.exe","args":["0x0","0x25996e22f50","0x7ff61a37d578","0x10010","0x3","0x0","0x6972745364616f4c","0x727245202928676e"]},
            {"seq":1475,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1473,"fn":"user32.dll!MessageBoxA","rax":"0x0"},
            {"seq":1479,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!SetCurrentDirectoryA","to":"0x7ffafb5ebf10","import":"KERNEL32.dll!SetCurrentDirectoryA","caller":"exe","callee":"sys","from":"0x7ff61a376302","from_mod":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174.exe","args":["0x7ff61a3797d0","0xd7","0x7ff59a77d8e0","0x25996e22f50","0x7fbffe68","0x0","0x7ff61a379820","0x7ffafb719b06"]},
            {"seq":1481,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1422","num":"0x33","name":"NtOpenFile","args":["0x7fbffc58","0x100020","0x7fbffbd8","0x7fbffbc8","0x3","0x21"],"obj_root":"0x0","obj_name":"\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"FileHandle":"0x58"}},
            {"seq":1484,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1479,"fn":"kernel32.dll!SetCurrentDirectoryA","rax":"0x1"},
            {"seq":1485,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!FindFirstFileA","to":"0x7ffafb5e7170","import":"KERNEL32.dll!FindFirstFileA","caller":"exe","callee":"sys","from":"0x7ff61a3720ec","from_mod":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174.exe","args":["0x7fbffbb0","0x7fbffa70","0x2d","0x0","0x7fbffc80","0x7ffafb68c468","0x25996e25740","0x25996e25740"]},
            {"seq":1487,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1422","num":"0x33","name":"NtOpenFile","args":["0x7fbff400","0x100001","0x7fbff478","0x7fbff468","0x7","0x25900004021"],"obj_root":"0x0","obj_name":"\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp\\IXP000.TMP\\","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"FileHandle":"0x160"}},
            {"seq":1489,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1485,"fn":"kernel32.dll!FindFirstFileA","rax":"0x25996e1ba10"},
            {"seq":1519,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x8007042b","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
            {"seq":1555,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x8007042b","0x7fbffcf0","0x7fbff808"],"status":"0x00000000","by":"team"},
            {"seq":1556,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x8007042b"}] }''',
    }

    def material(self, prefix):
        """각 subTest 에 독립된 r16 원본 줄과 시작·끝 줄을 준다."""
        data = json.loads(self.materials[prefix])
        events = [start(data["sha"]), ntdll(), entry(7, "0x140001000")] + data["events"]
        if events[-1]["ev"] != "run_end":
            events += finish(events[-1]["seq"] + 1)
        return data["sha"], data["set"], events

    def check_cut(self, material, candidate, end=None):
        """줄인 로그의 후보와 원인 줄을 확인한다."""
        self.setUp()                       # 같은 원본 SHA 의 subTest 도 폴더를 따로 둔다.
        sha, group, events = material
        row = self.run_case(sha, group, sorted(events, key=lambda event: event["seq"]), META_EXIT0)
        self.assertEqual(row["candidate"], candidate)
        if end is not None:
            self.assertEqual(row["end_seq"], end)
        return row

    def test_shell_execute_cut(self):
        # r16 0005921df448 seq 3335 → 3853 → 3855 → 3993 [추측] 도구 규칙
        for variant in ("cut", "child", "team", "gap"):
            with self.subTest(variant=variant):
                sha, group, events = self.material("0005921df448")
                wait = next(event for event in events if event["seq"] == 3853)
                if variant == "child":
                    events += [sc(3865, "NtCreateUserProcess", [], by="team")]
                elif variant == "team":
                    wait["by"] = "team"
                    wait.pop("team_reason")
                elif variant == "gap":
                    wait["seq"] = 3851
                candidate = "exit → syscall_default → NtUserMsgWaitForMultipleObjectsEx → shell_execute_cut"
                self.check_cut((sha, group, events), candidate if variant == "cut" else "done",
                               3853 if variant == "cut" else 3993)

    def test_dialog_box_fail(self):
        # r16 06f39b7745fc seq 1451 → 1454 → 1556 · 015b699c3604 seq 3775 → 3778 → 3882 [추측] 도구 규칙
        for prefix, changed, end in (("06f39b7745fc", False, 1451), ("015b699c3604", False, 3775),
                                      ("06f39b7745fc", True, 1556)):
            with self.subTest(prefix=prefix, changed=changed):
                sha, group, events = self.material(prefix)
                if changed:
                    next(event for event in events if event["seq"] == 1454)["rax"] = "0x1"
                self.check_cut((sha, group, events), "done" if changed else "exit → syscall_default → dialog_box_fail", end)

    def test_get_message_quit(self):
        # r16 11509896d431 seq 1950 → 1951 → 1952 → 2247 [추측] 도구 규칙
        for variant in ("quit", "three", "team"):
            with self.subTest(variant=variant):
                sha, group, events = self.material("11509896d431")
                if variant == "three":
                    original = [event for event in events if 1950 <= event["seq"] <= 1952]
                    for offset in (-20, -10):
                        for event in original:
                            extra = dict(event, seq=event["seq"] + offset)
                            if "call" in extra:
                                extra["call"] += offset
                            events.append(extra)
                elif variant == "team":
                    event = next(event for event in events if event["seq"] == 1951)
                    event["by"] = "team"
                    event.pop("team_reason")
                candidate = "exit → syscall_default → NtUserGetMessage" if variant == "quit" else "done"
                row = self.check_cut((sha, group, events), candidate, 1951 if variant == "quit" else 2247)
                self.assertIsNone(round_classify.R06_NOTE_RE.match(row["note"]))

    def test_zero_success_api(self):
        # r16 38b2907ac252 seq 406 → 583 · 0402afd1e323 seq 867 → 992 · 057a3b2227fe seq 2229 → 2743 [추측] 도구 규칙
        cases = (("38b2907ac252", False, "exit → syscall_default → dialog_box_fail", 486),
                 ("0402afd1e323", False, "done", 992), ("057a3b2227fe", False, "done", 2743),
                 ("0402afd1e323", True, "exit → syscall_default → NtQueryInformationProcess", 913))
        for prefix, changed, candidate, end in cases:
            with self.subTest(prefix=prefix, changed=changed):
                sha, group, events = self.material(prefix)
                if changed:
                    for event in events:
                        if event.get("fn") == "combase.dll!CoUninitialize":
                            event["fn"] = "advapi32.dll!RegisterEventSourceW"
                self.check_cut((sha, group, events), candidate, end)

    def test_fake_done_order(self):
        # r16 28495e642b2a seq 1922 → 1925 → 2026 → 2329 → 2331 → 2807 [추측] 도구 규칙
        self.check_cut(self.material("28495e642b2a"),
                       "exit → syscall_default → NtUserMsgWaitForMultipleObjectsEx → shell_execute_cut", 2329)


class EndTextTest(CaseTest):
    """루트 끝 글과 진단의 원본 줄로 QA 342 ①·⑤·⑥ 을 확인한다."""

    summary = SummaryTest.summary
    materials = {
        "01638eac0098": r'''{"sha":"01638eac00982621fda32b5df6c328ea3362b04101c19a4be918da3524bb54c4","set":"normal","events":[{"seq":710,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!fputws","to":"0x7ffafac971c0","import":"api-ms-win-crt-stdio-l1-1-0.dll!fputws","caller":"exe","callee":"sys","from":"0x7ff61a372414","from_mod":"01638eac00982621fda32b5df6c328ea3362b04101c19a4be918da3524bb54c4.exe","args":["0x25996e24ab0","0x7ffafad58cf0","0x26","0x30","0x5b","0x25996e24ab0","0x7ff61a3927e8","0x25996e163a8"]},{"seq":962,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x8000809a","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":988,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x8000809a","0x7fbffe00","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":989,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x8000809a"}],"diag":"2026-11-24 01:47:34.597 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=93 text=The application to execute does not exist: 'C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5cPixiEditor.Desktop.dll'.\\x0d\\x0a\n"}''',
        "0649f1bebace": r'''{"sha":"0649f1bebacef4f17b6694201abc6dde152c333468d2314b4f7104d34d70c7aa","set":"normal","events":[{"seq":1020,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!__stdio_common_vfwprintf","to":"0x7ffafa7f9ce0","import":"api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vfwprintf","caller":"exe","callee":"sys","from":"0x7ff61a37b200","from_mod":"0649f1bebacef4f17b6694201abc6dde152c333468d2314b4f7104d34d70c7aa.exe","args":["0x24","0x7ffafa918cf0","0x7ff61a38fe9c","0x25996e21cc0","0x7fbffc10","0x0","0x9a8d39396e7d","0x7ffafa918cf0"]},{"seq":1263,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008095","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1289,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008095","0x7fbffe00","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":1290,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008095"}],"diag":"2026-11-24 01:48:03.039 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=This executable is not bound to a managed DLL to execute. The binding value is: 'c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4\n2026-11-24 01:48:03.113 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=20 text=a3960714caef0c4f2'\\x0d\\x0a\n"}''',
        "0ce799cff604": r'''{"sha":"0ce799cff60409b3cfd64a85fa19669474eef157d9b369ecc31c41e456c4f2a5","set":"normal","events":[{"seq":1413,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!__stdio_common_vfwprintf","to":"0x7ffafa7f9ce0","import":"api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vfwprintf","caller":"exe","callee":"sys","from":"0x7ff61a37b200","from_mod":"0ce799cff60409b3cfd64a85fa19669474eef157d9b369ecc31c41e456c4f2a5.exe","args":["0x24","0x7ffafa918cf0","0x7ff61a38fe9c","0x25996e21cc0","0x7fbff960","0x0","0x9a8d3939630d","0x7ffafa918cf0"]},{"seq":1679,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008083","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1705,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008083","0x7fbffe00","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":1706,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008083"}],"diag":"2026-11-24 01:48:29.904 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=You must install .NET to run this application.\\x0d\\x0a\\x0d\\x0aApp: C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5c0ce799cff60409b3cfd64a85fa19669474eef157d9b369ecc3\n2026-11-24 01:48:29.904 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=128 text=1c41e456c4f2a5.exe\\x0d\\x0aArchitecture: x64\\x0d\\x0aApp host version: 10.0.14\\x0d\\x0a.NET location: Not found\\x0d\\x0a\\x0d\\x0aThe following locations were searc\n2026-11-24 01:48:29.904 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=256 size=128 text=hed:\\x0d\\x0a  Application directory:\\x0d\\x0a    C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5c\\x0d\\x0a  Environment variable:\\x0d\\x0a    DOTNET_ROOT_X64 \\x3d <not set>\\x0d\\x0a    DOTNE\n2026-11-24 01:48:29.904 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=384 size=128 text=T_ROOT \\x3d <not set>\\x0d\\x0a  Registered location:\\x0d\\x0a    HKLM\\x5cSOFTWARE\\x5cdotnet\\x5cSetup\\x5cInstalledVersions\\x5cx64\\x5cInstallLocation \\x3d <not set>\\x0d\\x0a  \n2026-11-24 01:48:29.904 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=512 size=128 text=Default location:\\x0d\\x0a    C:\\x5cProgram Files\\x5cdotnet\\x0d\\x0a\\x0d\\x0aLearn more:\\x0d\\x0ahttps://aka.ms/dotnet/app-launch-failed\\x0d\\x0a\\x0d\\x0aDownload the .NET runt\n2026-11-24 01:48:29.978 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=640 size=119 text=ime:\\x0d\\x0ahttps://aka.ms/dotnet-core-applaunch?missing_runtime\\x3dtrue&arch\\x3dx64&rid\\x3dwin-x64&os\\x3dwin10&apphost_version\\x3d10.0.14\\x0d\\x0a\n"}''',
        "01e4ff14c8bd": r'''{"sha":"01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a345ed1f891348898","set":"normal","events":[{"seq":838,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c37d2","num":"0x151","name":"NtQueryFullAttributesFile","args":["0x7fbff970","0x7fbff9a0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\??\\C:\\Users\\acl11\\Desktop\\01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a345ed1f891348898.exe","obj_attr":"0x40","status":"0xc0000034","by":"team"},{"seq":1206,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!__stdio_common_vfwprintf","to":"0x7ffafaab9ce0","import":"api-ms-win-crt-stdio-l1-1-0.dll!__stdio_common_vfwprintf","caller":"exe","callee":"sys","from":"0x7ff61a91b9db","from_mod":"01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a345ed1f891348898.exe","args":["0x24","0x7ffafabd8cf0","0x7ff61aa918cc","0x25996e276e0","0x7fbffc30","0x0","0x7ffafabd8cf0","0x7ff61a91ba2d"]},{"seq":1244,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"advapi32.dll!RegisterEventSourceW","to":"0x7ffafb11e0d0","import":"ADVAPI32.dll!RegisterEventSourceW","caller":"exe","callee":"sys","from":"0x7ff61a3ed639","from_mod":"01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a345ed1f891348898.exe","args":["0x0","0x7ff61aa9d610","0x78","0x80","0x0","0x0","0x25996e29cd0","0x7ff61a93596b"]},{"seq":1292,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1","0x7fbff1e8","0x30","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},{"seq":1293,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x3","0x7fbff220","0x58","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},{"seq":1322,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1244,"fn":"advapi32.dll!RegisterEventSourceW","rax":"0x0"},{"seq":1467,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008085","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1520,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008085","0x7fbffe00","0x7ff61a9359e0"],"status":"0x00000000","by":"team"},{"seq":1521,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008085"},{"seq":1522,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":"2026-11-24 01:47:37.156 [p0003|t0003|e2] WARN  pe_emulator - TeamHostFileReader too_large host=/sample/01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a345ed1f891348898.exe size=75131060 limit=67108864\n2026-11-24 01:47:37.185 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=Failed to resolve full path of the current executable [C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5c01e4ff14c8bd31839f70be21444b6d84c4502f8cef24be9a34\n2026-11-24 01:47:37.271 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=21 text=5ed1f891348898.exe]\\x0d\\x0a\n"}''',
        "0a29dd5346b3": r'''{"sha":"0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48d5fdce3ed5be03","set":"malware","events":[{"seq":817,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c37d2","num":"0x151","name":"NtQueryFullAttributesFile","args":["0x7fbff970","0x7fbff9a0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\??\\C:\\Users\\acl11\\Desktop\\0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48d5fdce3ed5be03.exe","obj_attr":"0x40","status":"0xc0000034","by":"team"},{"seq":840,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!fputws","to":"0x7ffafab171c0","import":"api-ms-win-crt-stdio-l1-1-0.dll!fputws","caller":"exe","callee":"sys","from":"0x7ff61a8cce86","from_mod":"0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48d5fdce3ed5be03.exe","args":["0x25996e2bfa0","0x7ffafabd8cf0","0x2","0x7ff61a93cc78","0x25996e16520","0x7ff61a8cf563","0x0","0x128"]},{"seq":875,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"advapi32.dll!RegisterEventSourceW","to":"0x7ffafb11e0d0","import":"ADVAPI32.dll!RegisterEventSourceW","caller":"exe","callee":"sys","from":"0x7ff61a8ccee9","from_mod":"0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48d5fdce3ed5be03.exe","args":["0x0","0x7ff61aa46bc8","0x78","0x80","0x25996e29d30","0x47","0x90","0x7ff61a6255db"]},{"seq":923,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1","0x7fbff1e8","0x30","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},{"seq":924,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x3","0x7fbff220","0x58","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},{"seq":954,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":875,"fn":"advapi32.dll!RegisterEventSourceW","rax":"0x0"},{"seq":1091,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008085","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1144,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008085","0x7fbffe00","0x7ff61a9336b0"],"status":"0x00000000","by":"team"},{"seq":1145,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008085"},{"seq":1146,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":"2026-11-25 15:00:06.454 [p0003|t0003|e2] WARN  pe_emulator - TeamHostFileReader too_large host=/sample/0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48d5fdce3ed5be03.exe size=459758569 limit=268435456\n2026-11-25 15:00:06.465 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=Failed to resolve full path of the current executable [C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5c0a29dd5346b3c8e47443428a6fb72406f1a60b8e65a1855f48\n2026-11-25 15:00:06.547 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=21 text=d5fdce3ed5be03.exe]\\x0d\\x0a\n"}''',
        "224306c3bafc": r'''{"sha":"224306c3bafcf7f108b02e46aecba6edc10b55ac08ef8b0d8f83efc7182c9d9d","set":"normal","events":[{"seq":1407,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!WriteFile","to":"0x7ffafb5e7580","import":"KERNEL32.dll!WriteFile","caller":"exe","callee":"sys","from":"0x7ff61a38d971","from_mod":"224306c3bafcf7f108b02e46aecba6edc10b55ac08ef8b0d8f83efc7182c9d9d.exe","args":["0xc","0x7fbf7010","0x1","0x7fbf7000","0x0","0x0","0x0","0x0"]},{"seq":2423,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0xffffffff","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":2448,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xffffffff","0x7fbffd80","0x7fbff898"],"status":"0x00000000","by":"team"},{"seq":2449,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xffffffff"}],"diag":"2026-11-24 01:50:00.296 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=117 text=[PYI-4100:ERROR] Failed to load Python DLL 'C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5cpython39.dll'.\\x0d\\x0aLoadLibrary: ??? ??? ?? ? ????.\\x0d\\x0d\\x0a\n"}''',
        "46cfd6d3213d": r'''{"sha":"46cfd6d3213d187f8b90ad435e41f6deb4c7d9c56a01b233ecfeb1d5d70eed47","set":"normal","events":[{"seq":943,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"MSVCP140.dll!?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z","to":"0x7ffafa39bde0","import":"MSVCP140.dll!?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z","caller":"exe","callee":"sys","from":"0x7ff61a3751de","from_mod":"46cfd6d3213d187f8b90ad435e41f6deb4c7d9c56a01b233ecfeb1d5d70eed47.exe","args":["0x7ffafa424420","0x25996e296f0","0x2d","0x0","0xfffffffffffffffe","0x7ffafa4243b0","0x201","0x7ffafb5a2a26"]},{"seq":1033,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1074,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffe00","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":1075,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}],"diag":"2026-11-24 01:52:51.616 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=output offset=0 size=47 text=Unable to load 'amfrt64.dll', error code 126.\\x0d\\x0a\n"}''',
        "05fb3370457b": r'''{"sha":"05fb3370457b45818cf5c078a1b7353ffee827b7230ed5a9b32126db54b98c7a","set":"normal","events":[{"seq":889,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ntdll.dll!NtWriteFile","to":"0x7ffafb7c0eb0","import":"ntdll.dll!NtWriteFile","caller":"exe","callee":"sys","from":"0x7ff61a380182","from_mod":"05fb3370457b45818cf5c078a1b7353ffee827b7230ed5a9b32126db54b98c7a.exe","args":["0x8","0x0","0x0","0x0","0x7fbff640","0x25996e21ca0","0x49","0x0"]},{"seq":908,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":926,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbff6e0","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":927,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}],"diag":"2026-11-24 01:47:57.451 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=output offset=0 size=73 text={\"event\":\"error\",\"message\":\"Failed to install global OS keyboard hook.\"}\\x0a\n"}''',
        "25b58392dfc3": r'''{"sha":"25b58392dfc39233bb2cfdb8d2109d7be6c99adbaee0e0232a636e1dbf08175e","set":"normal","events":[{"seq":1002,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"MSVCRT.dll!fwprintf","to":"0x7ffafabbc2f0","import":"msvcrt.dll!fwprintf","caller":"exe","callee":"sys","from":"0x7ff61a3737ff","from_mod":"25b58392dfc39233bb2cfdb8d2109d7be6c99adbaee0e0232a636e1dbf08175e.exe","args":["0x7ffafac0da60","0x7ff61a377bd0","0x3afc","0x3afc","0x0","0x0","0x0","0x0"]},{"seq":1121,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":1133,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffd70","0x7fbff888"],"status":"0x00000000","by":"team"},{"seq":1134,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}],"diag":"2026-11-24 01:50:17.239 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text={ErrorPrintf(): LoadString failed, Error 15100, (0x00003AFC)}\\x0d\\x0a\\xbf\\xc0\\xb7\\xf9 [15100]:\\xb8\\xae\\xbc\\xd2\\xbd\\xba \\xb7\\xce\\xb4\\xf5\\xb0\\xa1 MUI \\xc6\\xc4\\xc0\\xcf\\xc0\\xbb \\xc3\\xa3\\xc1\\xf6 \\xb8\\xf8\\xc7\\xdf\\xbd\\xc0\\xb4\\xcf\\xb4\\xd9.\\x0d\\x0d\\x0a\\xbf\\xc0\\xb7\\xf9 [14\n2026-11-24 01:50:17.240 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=66 text=]:\\xb8\\xde\\xb8\\xf0\\xb8\\xae \\xb8\\xae\\xbc\\xd2\\xbd\\xba\\xb0\\xa1 \\xba\\xce\\xc1\\xb7\\xc7\\xcf\\xb1\\xe2 \\xb6\\xa7\\xb9\\xae\\xbf\\xa1 \\xc0\\xcc \\xc0\\xdb\\xbe\\xf7\\xc0\\xbb \\xbf\\xcf\\xb7\\xe1\\xc7\\xd2 \\xbc\\xf6 \\xbe\\xf8\\xbd\\xc0\\xb4\\xcf\\xb4\\xd9.\\x0d\\x0d\\x0a\n"}''',
        "21317e24e307": r'''{"sha":"21317e24e3078996a21157bc8e10f74f298e29f6432793f0487266913e7a0821","set":"normal","events":[{"seq":2979,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!WriteFile","to":"0x7ffafb5e7580","caller":"exe","callee":"sys","from":"0x7ff61a385c69","from_mod":"21317e24e3078996a21157bc8e10f74f298e29f6432793f0487266913e7a0821.exe","args":["0xc","0x37f4f75e20c0","0x93","0x37f4f766fa34","0x0","0x12c","0x0","0x25996f50108"]},{"seq":2984,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x65","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":2999,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x65","0x7fbffc40","0x7fbff758"],"status":"0x00000000","by":"team"},{"seq":3000,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000065"}],"diag":"2026-11-24 01:29:41.147 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=\\x1b[0;31mmake stdin raw failed: terminal make raw failed: The handle is invalid.\\x0d\\x0aHint: You can try running tssh in Cygwin, MSYS2,\n2026-11-24 01:29:41.156 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=19 text= or Git Bash.\\x1b[0m\\x0d\\x0a\n"}''',
        "2191ea346f34": r'''{"sha":"2191ea346f3430d3d5817c4ea5f68899dad10e817a606eab92956019bde2a801","set":"normal","events":[{"seq":3033,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ntdll.dll!NtWriteFile","to":"0x7ffafb7c0eb0","import":"ntdll.dll!NtWriteFile","caller":"exe","callee":"sys","from":"0x7ff61a673c90","from_mod":"2191ea346f3430d3d5817c4ea5f68899dad10e817a606eab92956019bde2a801.exe","args":["0xc","0x0","0x0","0x0","0x7fbffa90","0x7ff61a6bf1a6","0x7","0x0"]},{"seq":3198,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":3237,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffe00","0x7fc01290"],"status":"0x00000000","by":"team"},{"seq":3238,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}],"diag":"2026-11-24 01:49:59.455 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=99 text=Error: failed to initialize application\\x0a\\x0aCaused by:\\x0a    \\xec\\x9e\\x91\\xec\\x97\\x85\\xec\\x9d\\x84 \\xec\\x99\\x84\\xeb\\xa3\\x8c\\xed\\x96\\x88\\xec\\x8a\\xb5\\xeb\\x8b\\x88\\xeb\\x8b\\xa4. (os error 0)\\x0a\n"}''',
        "97786c4b5bb7": r'''{"sha":"97786c4b5bb71d2be67e42061a2f5d03db73bbf88228f8710001d770e867bbef","set":"normal","events":[{"seq":1833,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"MSVCRT.dll!_write","to":"0x7fffff753710","import":"msvcrt.dll!_write","caller":"exe","callee":"sys","from":"0x401a57","from_mod":"97786c4b5bb71d2be67e42061a2f5d03db73bbf88228f8710001d770e867bbef.exe","args":["0x4","0x8d82c0","0x8000","0x0","0x0","0x0","0x0","0x0"]},{"seq":12472,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7fffffee1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0xd","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":12512,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7fffffee1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xd","0x7fbffc10","0x7fc01000"],"status":"0x00000000","by":"team"},{"seq":12513,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x0000000d"},{"seq":12514,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":"2026-11-23 15:23:49.862 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=35 text=Can't open nul: Permission denied\\x0d\\x0a\n"}''',
    }

    def material(self, prefix):
        """시험 안 원본 줄에 공통 시작과 run_end 만 붙인다."""
        data = json.loads(self.materials[prefix])
        events = [start(data["sha"]), ntdll(), entry(7, "0x140001000")] + data["events"]
        if events[-1]["ev"] != "run_end":
            events += finish(events[-1]["seq"] + 1)
        return data["sha"], data["set"], events, data["diag"]

    def check_text(self, material, candidate, end, *, new_note=True):
        """독립 폴더에서 후보·원인 줄과 새 note 꼴을 확인한다."""
        self.setUp()
        sha, group, events, diag = material
        row = self.run_case(sha, group, events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], candidate)
        self.assertEqual(row["end_seq"], end)
        if new_note:
            self.assertIsNone(round_classify.R06_NOTE_RE.match(row["note"]))
        return row

    def test_apphost_text(self):
        # r16 01638eac0098 seq 710 · 0649f1bebace seq 1020 · 0ce799cff604 seq 1413 [추측] 도구 규칙
        for prefix, detail, seq in (("01638eac0098", "apphost_app_missing", 710),
                                    ("0649f1bebace", "apphost_app_missing", 1020),
                                    ("0ce799cff604", "dotnet_runtime_missing", 1413)):
            with self.subTest(prefix=prefix):
                row = self.check_text(self.material(prefix), "exit → dll_not_found → " + detail, seq)
                self.assertTrue(row["note"].startswith('글 "'))
                self.assertTrue(row["note"].endswith("[추측]"))

    def test_host_file_too_large(self):
        # r16 01e4ff14c8bd seq 838 → 1206 · AW02c 0a29dd5346b3 seq 817 → 840 [추측] 도구 규칙
        for prefix, variant, seq, limit in (("01e4ff14c8bd", "full", 838, "67108864"),
                                            ("0a29dd5346b3", "full", 817, "268435456"),
                                            ("01e4ff14c8bd", "absent", 1293, ""),
                                            ("01e4ff14c8bd", "outside", 1293, "")):
            with self.subTest(prefix=prefix, variant=variant):
                sha, group, events, diag = self.material(prefix)
                if variant == "absent":
                    diag = "\n".join(line for line in diag.splitlines() if "TeamHostFileReader too_large" not in line)
                elif variant == "outside":
                    diag = diag.replace("host=/sample/", "host=/outside/")
                candidate = "exit → syscall_fail → NtQueryFullAttributesFile → host_file_too_large"
                if variant != "full":
                    candidate = "exit → syscall_default → NtQueryInformationProcess"
                row = self.check_text((sha, group, events, diag), candidate, seq, new_note=variant == "full")
                if variant == "full":
                    self.assertIn("limit=" + limit, row["note"])
                    if prefix == "01e4ff14c8bd":
                        self.assertIn("size=75131060", row["note"])
                else:
                    self.assertIsNotNone(round_classify.R06_NOTE_RE.match(row["note"]))

    def check_decoded(self, prefix, expected):
        """실제 진단 글에서 cp949·UTF-8 해독 결과를 확인한다."""
        diag = self.material(prefix)[3]
        text = "".join(match[1] for line in diag.splitlines() if (match := round_classify.STD_TEXT_RE.match(line)))
        self.assertIn(expected, round_classify.decode_end_text(text))
        self.assertEqual(round_classify.decode_end_text(r"tail\x5"), r"tail\x5")

    def test_exit_text_table(self):
        # r16 224306c3bafc seq 1407 · 25b58392dfc3 seq 1002 · 2191ea346f34 seq 3033 [추측] 도구 규칙
        cases = (("224306c3bafc", "dll_not_found", "python_dll", 1407),
                 ("46cfd6d3213d", "dll_not_found", "app_dll", 943),
                 ("05fb3370457b", "std_error", "keyboard_hook", 889),
                 ("25b58392dfc3", "std_error", "format_message", 1002),
                 ("21317e24e307", "std_error", "handle_invalid", 2979),
                 ("2191ea346f34", "std_error", "error_success_text", 3033))
        for prefix, cause, detail, seq in cases:
            with self.subTest(prefix=prefix):
                self.check_text(self.material(prefix), f"exit → {cause} → {detail}", seq)
        self.assertIn("| std_error |", self.summary().split("## 이번에 쓴 원인 말")[1])
        self.check_decoded("25b58392dfc3", "MUI 파일을 찾지 못했습니다")
        self.check_decoded("2191ea346f34", "작업을 완료했습니다")
        with self.subTest(guard="exit_zero"):
            sha, group, events, diag = self.material("05fb3370457b")
            for event in events:
                if event["ev"] == "process_exit":
                    event["status"] = "0x00000000"
                elif event.get("name") == "NtTerminateProcess":
                    event["args"][1] = "0x0"
            self.check_text((sha, group, events, diag), "done", 927, new_note=False)

    def test_nul_device(self):
        # r15 97786c4b5bb7 seq 1833 → 12513 [추측] 도구 규칙
        self.check_text(self.material("97786c4b5bb7"), "exit → std_error → nul_device", 1833)


    def test_host_file_note_whole(self):
        # r16 01e4ff14c8bd seq 838 · AW02c 0a29dd5346b3 seq 817 [추측] 도구 규칙
        candidate = "exit → syscall_fail → NtQueryFullAttributesFile → host_file_too_large"
        for prefix, seq in (("01e4ff14c8bd", 838), ("0a29dd5346b3", 817)):
            with self.subTest(prefix=prefix):
                row = self.check_text(self.material(prefix), candidate, seq)
                self.assertTrue(row["note"].endswith("[추측]"))
                self.assertNotIn("TeamHostFileReader", row["note"])
                for text in ("size=", "limit=", '"Failed to resolve full path"'):
                    self.assertIn(text, row["note"])
                self.assertLessEqual(len(row["note"]), round_classify.NOTE_LIMIT)


class StopRuleTest(CaseTest):
    """멈춤 세부 넷과 각 규칙의 제외 조건을 원본 줄로 확인한다."""

    materials = {
        "17f99c347607": r'''{"sha":"17f99c347607bdc506be5f204afe1d03c0c09a9f1aceaf11019b2941413d59e4","events":[{"seq":55858,"ev":"stop","pid":"0x1004","tid":"0x1358","reason":"NO_READY_THREAD","rip":"0x7ffafb7c0e42","rsp":"0x727fe178","waiters":[{"tid":"0x1008","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x314","0x0","0x0","0x0"],"deadline":false},{"tid":"0x1358","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x39c","0x0","0x0","0xc03e5"],"deadline":false}]},{"seq":55859,"ev":"run_end","pid":"0x1004","tid":"0x1358","exit":0}],"diag":"2026-11-24 02:12:30.035 [p0003|t0003|e2] ERROR pe_emulator - MiAllocateFromSubAllocatedRegion size=0x2000 no free range\n2026-11-24 02:12:30.035 [p0003|t0003|e2] ERROR pe_emulator - MmCreateTeb status=0xc000009a teb=0x0 size=0x2000\n2026-11-24 02:12:30.036 [p0003|t0003|e2] ERROR pe_emulator - PspAllocateThread status=0xc000009a pid=0x1004 tid=0x13ac\n2026-11-24 02:12:30.036 [p0003|t0003|e2] ERROR pe_emulator - PspCreateThread status=0xc000009a pid=0x1004 tid=0x13ac teb=0x0\n","success_diag":"2026-11-24 02:12:13.933 [p0003|t0003|e2] INFO  pe_emulator - MmCreateTeb status=0x00000000 teb=0x7fc01000 size=0x2000\n"}''',
        "99f4cb721b81": r'''{"sha":"99f4cb721b81268061e52929844bfff4ece475f15bbe60031b857bdf74aacbe6","events":[{"seq":526,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!GetMessageA","to":"0x7ffafafc2670","import":"USER32.dll!GetMessageA","caller":"exe","callee":"sys","from":"0x7ff61a37abea","from_mod":"99f4cb721b81268061e52929844bfff4ece475f15bbe60031b857bdf74aacbe6.exe","args":["0x7fbffed0","0x0","0x0","0x0","0x0","0x25996e15bfa","0x0","0x6400001008"]},{"seq":527,"ev":"syscall","pid":"0x1004","tid":"0x100c","rip":"0x7ffafb7c4a72","num":"0x1e6","name":"NtWaitForWorkViaWorkerFactory","args":["0x64","0x25996e1f800","0x10","0x7faffc58","0x7faffe68"],"status":"0x00000102","by":"team"},{"seq":528,"ev":"syscall","pid":"0x1004","tid":"0x100c","rip":"0x7ffafb7c1262","num":"0x25","name":"NtQueryInformationThread","args":["0xfffffffffffffffe","0xc","0x7faffc08","0x4","0x0"],"status":"0x00000000","by":"team"},{"seq":529,"ev":"syscall","pid":"0x1004","tid":"0x100c","rip":"0x7ffafb7c1822","num":"0x53","name":"NtTerminateThread","args":["0x0","0x0","0x7fc03000","0x0"],"status":"0x00000000","by":"team"},{"seq":530,"ev":"syscall","pid":"0x1004","tid":"0x1010","rip":"0x7ffafb7c4a72","num":"0x1e6","name":"NtWaitForWorkViaWorkerFactory","args":["0x64","0x25996e1fc30","0x10","0x7f9ffc58","0x7f9ffe68"],"status":"0x00000102","by":"team"},{"seq":531,"ev":"syscall","pid":"0x1004","tid":"0x1010","rip":"0x7ffafb7c1262","num":"0x25","name":"NtQueryInformationThread","args":["0xfffffffffffffffe","0xc","0x7f9ffc08","0x4","0x0"],"status":"0x00000000","by":"team"},{"seq":532,"ev":"syscall","pid":"0x1004","tid":"0x1010","rip":"0x7ffafb7c1822","num":"0x53","name":"NtTerminateThread","args":["0x0","0x0","0x7fc05000","0x0"],"status":"0x00000000","by":"team"},{"seq":533,"ev":"stop","pid":"0x1004","tid":"0x1010","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7f9ffbb8","waiters":[{"tid":"0x1008","rip":"0x7ffafaf81342","num":"0x1004","name":"NtUserGetMessage","args":["0x7fbffed0","0x0","0x0","0x0"],"deadline":false}]},{"seq":534,"ev":"run_end","pid":"0x1004","tid":"0x1010","exit":0}],"diag":""}''',
        "251037ceebfb": r'''{"sha":"251037ceebfbacd419b663ebcf0e01ec80a2c46dbfc85f66492c8585b481fb8c","events":[{"seq":950,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x2599724190d","rsp":"0x7fbff750","code":"0xc0000094","info":[],"first_chance":true},{"seq":951,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1622","num":"0x43","name":"NtContinue","args":["0x7fbff190","0x0","0x1","0x0"],"status":"0x00000000","by":"service"},{"seq":952,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0932","num":"0xfb","name":"NtGetContextThread","args":["0xfffffffffffffffe","0x7fbff2b0","0x0","0x0"],"status":"0x00000000","by":"team"},{"seq":953,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0932","num":"0x18","name":"NtAllocateVirtualMemory","args":["0xffffffffffffffff","0x7fbff790","0x0","0x7fbff798","0x3000","0x4"],"status":"0x00000000","by":"service","out":{"BaseAddress":"0x25997300000","RegionSize":"0x200000"}},{"seq":954,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0932","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x7","0x7fbff790","0x8","0x0"],"status":"0x00000000","by":"team"},{"seq":955,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0932","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1e","0x7fbff790","0x8","0x0"],"status":"0xc0000353","by":"team"},{"seq":956,"ev":"stop","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x25997241a03","rsp":"0x7fbff748","rcx":"0x7ffafb660000","vector":"0x2d","insn_bytes":"90c70546ba0200000000008b053cba"},{"seq":957,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":""}''',
        "20c254004f8a": r'''{"sha":"20c254004f8a500948dd3d12224c0722d5b5b797bba8154d92d8d0ec2e5f622b","events":[{"seq":0,"ev":"run_start","exe":"/sample/20c254004f8a500948dd3d12224c0722d5b5b797bba8154d92d8d0ec2e5f622b.exe","api":["exe_dll","exe_sys","dll_exe","dll_dll","dll_sys","sys_exe","sys_dll","anon_exe","anon_dll","anon_sys"]},{"seq":1,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"},{"seq":2,"ev":"phase","fn":"PsLocateSystemDlls","status":"0x00000000"},{"seq":3,"ev":"phase","fn":"PspInitializeSystemDlls","status":"0x00000000"},{"seq":4,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0xc000007b"},{"seq":5,"ev":"phase","fn":"NtCreateUserProcess","status":"0xc000007b"},{"seq":6,"ev":"run_end","exit":1}],"diag":"2026-11-24 02:17:00.375 [p0003|t0003|e2] ERROR pe_emulator - _MapWholeImageFile ecode=20010 status=0xc000007b\n2026-11-24 02:17:00.375 [p0003|t0003|e2] ERROR pe_emulator - MmCreateSpecialImageSection status=0xc000007b\n2026-11-24 02:17:00.375 [p0003|t0003|e2] ERROR pe_emulator - NtCreateUserProcess status=0xc000007b\n","stderr":"process create failed: /sample/20c254004f8a500948dd3d12224c0722d5b5b797bba8154d92d8d0ec2e5f622b.exe status=0xc000007b\n"}''',
    }

    def material(self, prefix):
        """시험 안 원본 줄에 빠진 시작 단계만 붙인다."""
        data = json.loads(self.materials[prefix])
        if data["events"][0]["ev"] != "run_start":
            data["events"] = [start(data["sha"]), ntdll(), entry(7, "0x140001000")] + data["events"]
        return data

    def check_stop(self, data, candidate, meta=META_EXIT0):
        """같은 sha 의 변형마다 폴더를 새로 만들고 후보와 stop seq 를 확인한다."""
        self.setUp()
        row = self.run_case(data["sha"], "malware", data["events"], meta,
                            stderr=data.get("stderr", ""), diag=data["diag"])
        self.assertEqual(row["candidate"], candidate)
        stops = [event["seq"] for event in data["events"] if event["ev"] == "stop"]
        if stops:
            self.assertEqual(row["end_seq"], stops[-1])
        return row

    def test_teb_region_full(self):
        # r16 17f99c347607 seq 55858 → 55859 · QA 342 ② [추측] 도구 규칙
        base = "entry → deadlock → NtWaitForSingleObject"
        for variant in ("full", "absent", "success"):
            with self.subTest(variant=variant):
                data = self.material("17f99c347607")
                count = data["diag"].count("MmCreateTeb status=0xc000009a")
                if variant != "full":
                    data["diag"] = data["success_diag"] if variant == "success" else ""
                row = self.check_stop(data, base + (" → teb_region_full" if variant == "full" else ""))
                if variant == "full":
                    self.assertIn(f"×{count}", row["note"])
                    waiters = next(event["waiters"] for event in data["events"] if event["ev"] == "stop")
                    self.assertIn(f"잠든 스레드 {len(waiters)}", row["note"])

    def test_gui_idle(self):
        # AV03 99f4cb721b81 seq 526 → 533 · 05 343 ⑮ [추측] 도구 규칙
        base = "entry → deadlock → NtUserGetMessage"
        data = self.material("99f4cb721b81")
        row = self.check_stop(data, base + " → gui_idle")
        opened = next(event for event in data["events"] if event["ev"] == "api_call")
        self.assertIn("모두 창 메시지 기다림", row["note"])
        self.assertIn(f"GetMessageA seq {opened['seq']}", row["note"])
        self.assertEqual(round_classify.grade_bottleneck(row["candidate"], row), ("faithful", "gui_idle"))
        self.assertEqual(round_classify.grade_bottleneck(base, row), ("fault", "bottleneck"))
        self.check_gui_wake(base)
        self.check_gui_handles()
        with self.subTest(guard="mixed_waiters"):
            data = self.material("99f4cb721b81")
            stop = next(event for event in data["events"] if event["ev"] == "stop")
            stop["waiters"].append({"tid": "0x100c", "name": "NtWaitForSingleObject"})
            self.assertNotIn("앞서", self.check_stop(data, base)["note"])

    def check_gui_wake(self, base):
        """앞선 깨움 API 가 있으면 기존 후보와 설명 꼬리를 유지한다."""
        with self.subTest(guard="wake_call"):
            data = self.material("99f4cb721b81")
            wake = call(500, "user32.dll!SetTimer")
            data["events"].insert(3, wake)
            row = self.check_stop(data, base)
            self.assertTrue(row["note"].endswith(
                f" · 앞서 SetTimer seq {wake['seq']} — 그 메시지가 안 옴 [추측]"))

    def check_gui_handles(self):
        """메시지 기다림은 핸들 수 아래 32 비트가 0 일 때만 새 조각을 붙인다."""
        for count in ("0x0", "0x2"):
            with self.subTest(handles=count):
                data = self.material("99f4cb721b81")
                stop = next(event for event in data["events"] if event["ev"] == "stop")
                stop["waiters"][0].update(name="NtUserMsgWaitForMultipleObjectsEx",
                                          args=[count, "0x0", "0xffffffff", "0x4ff", "0x0"])
                candidate = "entry → deadlock → NtUserMsgWaitForMultipleObjectsEx"
                self.check_stop(data, candidate + (" → gui_idle" if count == "0x0" else ""))

    def test_vector_0x2d(self):
        # r16 251037ceebfb seq 950 → 957 · QA 342 ⑦ [추측] 도구 규칙
        for vector in ("0x2d", "0xe"):
            with self.subTest(vector=vector):
                data = self.material("251037ceebfb")
                stop = next(event for event in data["events"] if event["ev"] == "stop")
                stop["vector"] = vector
                candidate = "entry → cpu_exception → UC_ERR_EXCEPTION"
                self.check_stop(data, candidate + (" → vector_0x2d" if vector == "0x2d" else ""))

    def test_map_whole_image(self):
        # r16 20c254004f8a seq 0 → 6 · QA 342 ⑧ [추측] 도구 규칙
        for present in (True, False):
            with self.subTest(diag=present):
                data = self.material("20c254004f8a")
                ecode = int(data["diag"].split("_MapWholeImageFile ecode=", 1)[1].split()[0])
                if not present:
                    data["diag"] = ""
                candidate = "load → engine_failed → 0xc000007b"
                row = self.check_stop(data, candidate + (" → MapWholeImageFile" if present else ""), META_EXIT1)
                if present:
                    self.assertIn(f"_MapWholeImageFile ecode {ecode}", row["note"])


class NullReadTest(CaseTest):
    """354 — 원본 API 반환 뒤 널 읽기와 감시 변형을 확인한다."""

    materials = {
        "05dadebaac31": r'''{"sha":"05dadebaac31e9fd676f9572a75ad826bea393970d308e1dc169b8bbcf4a8aff","set":"malware","events":[{"seq":6325,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"wininet.DLL!HttpSendRequestA","to":"0x7ffafaea7e40","caller":"exe","callee":"sys","from":"0x7ff61a373289","from_mod":"05dadebaac31e9fd676f9572a75ad826bea393970d308e1dc169b8bbcf4a8aff.exe","args":["0xcc000c","0x7ff61a3732f6","0xffffffffffffffff","0x0","0x7ff61a3732f6","0x7ff61a3732f6","0x7ff61a3732f6","0xcc000c"],"texts":{"lpszHeaders":"User-Agent: Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; WOW64; Trident/6.0; Touch; MALCJS)\r\n"}},{"seq":6555,"ev":"syscall","pid":"0x1004","tid":"0x1028","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x364","0x0","0x0","0x25996e5d9d8","0x25996e5d9d8","0x624dd2f000120c7","0x7ebfe318","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"},{"seq":6560,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":6325,"fn":"wininet.DLL!HttpSendRequestA","rax":"0x0"},{"seq":6561,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ff61a373150","rsp":"0x7fbffb40","code":"0xc0000005","info":["0x0","0x0"],"first_chance":true,"mem":{"addr":"0x0","state":"free"}},{"seq":6562,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"NtRaiseException","rip":"0x7ff61a373150","rsp":"0x7fbff578","code":"0xc0000005","info":["0x0","0x0"],"first_chance":false},{"seq":6563,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000005"},{"seq":6564,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c32","num":"0x174","name":"NtRaiseException","args":["0x7fbffa70","0x7fbff580","0x0","0x3"],"status":"0x00000000","by":"service"},{"seq":6565,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":""}''',
        "37a82b306178": r'''{"sha":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14","set":"malware","events":[{"seq":12090,"ev":"api_call","pid":"0x1004","tid":"0x101c","fn":"wininet.DLL!HttpSendRequestA","to":"0x7ffafaa07e40","caller":"anon","callee":"sys","from":"0x259dc220169","args":["0xcc000c","0x259dc2201d6","0xffffffffffffffff","0x0","0x259dc2201d6","0x259dc2201d6","0x259dc2201d6","0xcc000c"],"texts":{"lpszHeaders":"User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1; .NET CLR 1.1.4322)\r\n"}},{"seq":13050,"ev":"syscall","pid":"0x1004","tid":"0x1030","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x3b8","0x0","0x0","0x25996e63168","0x25996e63168","0x624dd2f000120c7","0x7e7fe318","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"},{"seq":13055,"ev":"api_ret","pid":"0x1004","tid":"0x101c","call":12090,"fn":"wininet.DLL!HttpSendRequestA","rax":"0x0"},{"seq":13056,"ev":"syscall","pid":"0x1004","tid":"0x1010","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0xb4","0x0","0x0","0x0"],"status":"0x00000000","by":"team"},{"seq":13057,"ev":"api_ret","pid":"0x1004","tid":"0x1010","call":13047,"fn":"kernel32.dll!WaitForSingleObject","rax":"0x0"},{"seq":13058,"ev":"api_call","pid":"0x1004","tid":"0x1010","fn":"kernel32.dll!WaitForMultipleObjects","to":"0x7ffafb5e6fd0","caller":"exe","callee":"sys","from":"0x7ff61a3e2189","from_mod":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe","args":["0x2","0x7f7ffce0","0x0","0xea60","0x0","0x0","0x0","0x0"]},{"seq":13059,"ev":"api_call","pid":"0x1004","tid":"0x1010","fn":"kernelbase.dll!WaitForMultipleObjects","to":"0x7ffafb1a2630","chain":13058,"caller":"exe","callee":"sys","from":"0x7ff61a3e2189","from_mod":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe","args":["0x2","0x7f7ffce0","0x0","0xea60","0x0","0x0","0x0","0x0"]},{"seq":13060,"ev":"exception","pid":"0x1004","tid":"0x101c","reason":"UC_ERR_READ_UNMAPPED","rip":"0x259dc220030","rsp":"0x7f1ffc60","code":"0xc0000005","info":["0x0","0x0"],"first_chance":true,"mem":{"addr":"0x0","state":"free"}},{"seq":13061,"ev":"api_call","pid":"0x1004","tid":"0x101c","fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72200","to":"0x7ff61a3e2200","caller":"sys","callee":"exe","from":"0x7ffafb72c196","from_mod":"ntdll.dll","args":["0x7f1ff3f0","0x6c3e9a51","0x0","0x0","0x25996e17ea0","0x0","0x0","0x25996e17eb0"]},{"seq":13062,"ev":"api_ret","pid":"0x1004","tid":"0x101c","call":13061,"fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72200","rax":"0x0"},{"seq":13063,"ev":"api_call","pid":"0x1004","tid":"0x101c","fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72220","to":"0x7ff61a3e2220","caller":"sys","callee":"exe","from":"0x7ffafb72c196","from_mod":"ntdll.dll","args":["0x7f1feef0","0x6c3e9a51","0x1","0x0","0x25996e17ef0","0x0","0x0","0x25996e17f00"]},{"seq":13064,"ev":"api_ret","pid":"0x1004","tid":"0x101c","call":13063,"fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72220","rax":"0x0"},{"seq":13065,"ev":"api_call","pid":"0x1004","tid":"0x101c","fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72240","to":"0x7ff61a3e2240","caller":"sys","callee":"exe","from":"0x7ffafb72c196","from_mod":"ntdll.dll","args":["0x7f1feef0","0x6c3e9a51","0x1","0x0","0x25996e17f40","0x0","0x0","0x25996e17f50"]},{"seq":13066,"ev":"api_ret","pid":"0x1004","tid":"0x101c","call":13065,"fn":"37a82b306178d9bf25af2c794d675630ce55336cf1cbf5734701e471e1abaa14.exe+0x72240","rax":"0x0"},{"seq":13067,"ev":"exception","pid":"0x1004","tid":"0x101c","reason":"NtRaiseException","rip":"0x259dc220030","rsp":"0x7f1ff698","code":"0xc0000005","info":["0x0","0x0"],"first_chance":false},{"seq":13068,"ev":"process_exit","pid":"0x1004","tid":"0x101c","status":"0xc0000005"}],"diag":""}''',
        "d274af0fcf51": r'''{"sha":"d274af0fcf513c3d489d40aeec5a69d7f3f09db26d5ac2a2c2fb65697259b3c0","set":"malware","events":[{"seq":21387,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!SystemParametersInfoW","to":"0x7ffaf8b6c5c0","caller":"anon","callee":"sys","from":"0x7ffa99d58dc6","args":["0x29","0x1f4","0x7fbfdc20","0x0","0x1f4","0x0","0x0","0x0"]},{"seq":21388,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffaf8b31a62","num":"0x103d","name":"NtUserSystemParametersInfo","args":["0x29","0x1f4","0x7fbfdc20","0x0"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"},{"seq":21389,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":21387,"fn":"user32.dll!SystemParametersInfoW","rax":"0x0"},{"seq":21390,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ffa99d58b2e","rsp":"0x7fbfdf00","code":"0xc0000005","info":["0x0","0x0"],"first_chance":true,"mem":{"addr":"0x0","state":"free"}},{"seq":23184,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfc9b0","0x1","0x7fbfc940"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},{"seq":23186,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000005","0x0","0x7fbfd7c8"],"status":"0x00000000","by":"team"},{"seq":23187,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000005"},{"seq":23188,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}],"diag":""}''',
    }
    material = EndTextTest.material
    candidate = "entry → cpu_exception → UC_ERR_READ_UNMAPPED"

    def check_null(self, material, piece=None):
        """독립 폴더에서 첫 예외 seq 와 API 원인 조각을 확인한다."""
        self.setUp()
        sha, group, events, diag = material
        row = self.run_case(sha, group, events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], self.candidate + (" → " + piece if piece else ""))
        first = next(event for event in events if event["ev"] == "exception")
        self.assertEqual(row["end_seq"], first["seq"])
        self.assertLessEqual(len(row["note"]), round_classify.NOTE_LIMIT)
        return row

    def check_http(self, material):
        """재료에서 반환·연결 seq 를 읽어 note 와 충실 등급을 확인한다."""
        row = self.check_null(material, "http_send_offline")
        events = material[2]
        returned = next(event for event in events if event["ev"] == "api_ret")
        connect = next(event for event in events if event.get("name") == "NtDeviceIoControlFile")
        self.assertIn(f"HttpSendRequestA rax 0 seq {returned['seq']}", row["note"])
        self.assertIn(f"ConnectEx 0xc000023c seq {connect['seq']}", row["note"])
        self.assertEqual(round_classify.grade_bottleneck(row["candidate"], row), ("faithful", "http_send_offline"))

    def test_http_send_offline(self):
        # r16 05dadebaac31 seq 6325 · 6555 · 6560 ~ 6565 · 37a82b306178 seq 12090 · 13050 · 13055 ~ 13068 [추측] 도구 규칙
        for prefix in ("05dadebaac31", "37a82b306178"):
            with self.subTest(prefix=prefix):
                self.check_http(self.material(prefix))
        sha, group, events, diag = self.material("05dadebaac31")
        without_connect = [event for event in events if event.get("name") != "NtDeviceIoControlFile"]
        row = self.check_null((sha, group, without_connect, diag))
        self.assertEqual(round_classify.grade_bottleneck(row["candidate"], row), ("fault", "bottleneck"))
        returned = next(event for event in events if event["ev"] == "api_ret")
        returned["rax"] = "0x1"
        self.check_null((sha, group, events, diag))
        sha, group, events, diag = self.material("37a82b306178")
        waiting = next(event for event in events if event.get("fn", "").endswith("!WaitForMultipleObjects")
                       and "chain" not in event)
        returned = next(event for event in events if event["ev"] == "api_ret")
        waiting["tid"] = returned["tid"]
        self.check_null((sha, group, events, diag))

    def test_spi_null_read(self):
        # r16 d274af0fcf51 seq 21387 ~ 21390 · 23184 · 23186 ~ 23188 [추측] 도구 규칙
        material = self.material("d274af0fcf51")
        events = material[2]
        row = self.check_null(material, "NtUserSystemParametersInfo")
        returned = next(event for event in events if event["ev"] == "api_ret")
        default = next(event for event in events if event.get("name") == "NtUserSystemParametersInfo")
        hard = next(event for event in events if event.get("name") == "NtRaiseHardError")
        self.assertIn(f"SystemParametersInfoW rax 0 seq {returned['seq']}", row["note"])
        self.assertIn(f"(안 기본 대답 seq {default['seq']})", row["note"])
        self.assertTrue(row["note"].endswith(f"NtRaiseHardError {hard['args'][0]} seq {hard['seq']}"))
        self.assertEqual(round_classify.grade_bottleneck(row["candidate"], row), ("fault", "bottleneck"))
        default["by"] = "team"
        self.check_null(material)


class FakeChildTest(CaseTest):
    """360b — 원본 겹침·자식 거절·WerFault 줄과 경계 변형을 확인한다."""

    materials = {
        "20e8ac132992": r'''{"sha":"20e8ac132992310f477965fc981e641eff5c6ee19e961e63eeb4e84635fcc7ea","set":"malware",
"events":[
{"seq":868,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1e","0x7fbff638","0x8","0x0"],"status":"0xc0000353","by":"team"},
{"seq":869,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1e","0x7fbff638","0x8","0x7fbff638"],"status":"0x00000000","by":"default","team_reason":"overlapping_outputs"},
{"seq":870,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":871,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
],"diag":""}''',
        "28ccde0f292a": r'''{"sha":"28ccde0f292a708f10465d72d4836a983acc5e8445ae630737a05e2407e5d5c4","set":"malware",
"events":[
{"seq":755,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff61ff7c0c5","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x1e","0x7fbff500","0x8","0x7fbff500"],"status":"0x00000000","by":"default","team_reason":"overlapping_outputs"},
{"seq":757,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0x50000018","0x4","0x3","0x7fbfe998","0x0","0x7fbff428"],"param_strs":["A debugger has been found running in your system.\nPlease, unload it from memory and restart your program.","28ccde0f292a708f10465d72d4836a983acc5e8445ae630737a05e2407e5d5c4.exe"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":820,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xdeadc0de","0x7fbfe530","0x7fc01290"],"status":"0x00000000","by":"team"},
{"seq":821,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xdeadc0de"}
],"diag":""}''',
        "4cf1a43a0610": r'''{"sha":"4cf1a43a06108184d1ce4fd1c2dac70cdb98fdfb168e0949f84ce88a1e437a00","set":"malware",
"events":[
{"seq":5172,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!CreateProcessA","to":"0x7ffafb5d4b50","import":"KERNEL32.dll!CreateProcessA","caller":"exe","callee":"sys","from":"0x7ff61a377098","from_mod":"4cf1a43a06108184d1ce4fd1c2dac70cdb98fdfb168e0949f84ce88a1e437a00.exe","args":["0x0","0x25996e24d00","0x0","0x0","0x0","0x20","0x0","0x0"],"texts":{"lpCommandLine":"C:\\Users\\acl11\\AppData\\Local\\Temp\\IXP000.TMP\\AutoIt3.exe  Example.a3x"}},
{"seq":5182,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfce58","0x7fbfcef8","0x2000000","0x2000000","0x0","0x0","0x25900000200","0x1","0x25996e300b0","0x7fbfd290","0x7fbfdce0"],"status":"0xc000007b","by":"team"},
{"seq":5183,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":5172,"fn":"kernel32.dll!CreateProcessA","rax":"0x0"},
{"seq":5358,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x800700c1","0x7fbffcf0","0x7fbff808"],"status":"0x00000000","by":"team"},
{"seq":5359,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x800700c1"}
],"diag":""}''',
        "0769bc260670": r'''{"sha":"0769bc2606709ae776d7a821a3783c576884f0f2919bce4ed7f5464611d65572","set":"malware",
"events":[
{"seq":26691,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1002","num":"0x12","name":"NtOpenKey","args":["0x7fbfb120","0x9","0x7fbfb0b0","0x18"],"obj_root":"0x10","obj_name":"WerFault.exe","obj_attr":"0x240","status":"0xc0000034","by":"team"},
{"seq":26693,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfb2d8","0x7fbfb378","0x2000000","0x2000000","0x0","0x0","0x604","0x1","0x259afc4c150","0x7fbfb710","0x7fbfc160"],"status":"0x00000000","by":"default","team_reason":"process_flags_unsupported:0x400"},
{"seq":26728,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xe0434352","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":26729,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xe0434352"}
],"diag":""}''',
    }
    material = EndTextTest.material
    debug_candidate = "exit → syscall_default → NtQueryInformationProcess → debug_object_overlap"
    child_candidate = "exit → syscall_fail → NtCreateUserProcess → pe32_child_rejected"

    def check_child(self, material, candidate, seq=None):
        """독립 폴더에서 후보와 원인 seq 를 확인한다."""
        self.setUp()
        sha, group, events, diag = material
        row = self.run_case(sha, group, events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], candidate)
        if seq is not None:
            self.assertEqual(row["end_seq"], seq)
            self.assertIsNone(round_classify.R06_NOTE_RE.match(row["note"]))
        return row

    def child_events(self, material, name):
        """재료에서 원인 syscall 과 process_exit 를 찾는다."""
        events = material[2]
        syscall = next(event for event in events if event.get("name") == name
                       and (name != "NtQueryInformationProcess" or event.get("by") == "default"))
        exit_event = next(event for event in events if event["ev"] == "process_exit")
        return syscall, exit_event

    def check_debug_variant(self, variant):
        """겹침 거리·팀원 대답·다른 정보 클래스 감시를 확인한다."""
        material = self.material("20e8ac132992")
        overlap, exit_event = self.child_events(material, "NtQueryInformationProcess")
        if isinstance(variant, int):
            exit_event["seq"] = overlap["seq"] + variant
        elif variant == "team":
            overlap.update(by="team", status="0xc0000353")
            overlap.pop("team_reason")
        else:
            overlap["args"][1] = "0x7"
        candidate = self.debug_candidate if variant == 100 else "done"
        self.check_child(material, candidate, overlap["seq"] if variant == 100 else None)

    def test_debug_object_overlap(self):
        # QA 356 ② · r17 20e8ac132992 seq 868 ~ 871 · 28ccde0f292a seq 755 · 757 · 820 · 821 [추측] 도구 규칙
        for prefix in ("20e8ac132992", "28ccde0f292a"):
            with self.subTest(prefix=prefix):
                material = self.material(prefix)
                overlap, _ = self.child_events(material, "NtQueryInformationProcess")
                row = self.check_child(material, self.debug_candidate, overlap["seq"])
                if prefix == "28ccde0f292a":
                    hard = next(event for event in material[2] if event.get("name") == "NtRaiseHardError")
                    self.assertIn(f"seq {hard['seq']}", row["note"])
                    self.assertIn("A debugger has been found", row["note"])
        for variant in (100, 101, "team", "class"):
            with self.subTest(variant=variant):
                self.check_debug_variant(variant)

    def check_pe32_variant(self, variant):
        """자식 거절 거리·status·담당자·없는 글을 확인한다."""
        material = self.material("4cf1a43a0610")
        create, exit_event = self.child_events(material, "NtCreateUserProcess")
        if isinstance(variant, int):
            exit_event["seq"] = create["seq"] + variant
        elif variant == "status":
            create["status"] = "0xc0000034"
        elif variant == "service":
            create["by"] = "service"
        elif variant == "texts":
            next(event for event in material[2] if event["ev"] == "api_call").pop("texts")
        candidate = self.child_candidate if variant in (None, 300, "texts") else "done"
        row = self.check_child(material, candidate, create["seq"] if candidate != "done" else None)
        if candidate != "done":
            self.assertIn("×1", row["note"])
            self.assertIn(f"{exit_event['seq'] - create['seq']} 줄 뒤", row["note"])
            if variant == "texts":
                self.assertNotIn(" · 자식 ", row["note"])
            else:
                self.assertIn("AutoIt3.exe  Example.a3x", row["note"])

    def test_pe32_child_rejected(self):
        # QA 356 ③ · r17 4cf1a43a0610 seq 5172 · 5182 · 5183 · 5358 · 5359 [추측] 도구 규칙
        for variant in (None, 300, 301, "status", "service", "texts"):
            with self.subTest(variant=variant):
                self.check_pe32_variant(variant)

    def check_wer_variant(self, variant):
        """팀원 WER 거절과 플래그·상태 변형의 시도 및 원인 제외를 확인한다."""
        material = self.material("0769bc260670")
        create, _ = self.child_events(material, "NtCreateUserProcess")
        create.pop("team_reason")
        create.update(by="team", status="0xc0000061", args=list(R442A_WER_ARGS))
        if variant == "flags":
            create["args"][6] = "0x204"
        elif variant == "status":
            create["status"] = "0xc0000022"
        row = self.check_child(material, "done")
        if variant is None:
            self.assertIsNone(row["beh_try"])
            self.assertNotIn("NtCreateUserProcess", row["note"])
        else:
            self.assertEqual(row["beh_try"], "p")

    def test_wer_launch_not_cause(self):
        # 05 357 ⑪ · r17 0769bc260670 seq 26691 · 26693 · 26728 · 26729 [추측] 도구 규칙
        for wer in (True, False):
            with self.subTest(wer=wer):
                material = self.material("0769bc260670")
                create, _ = self.child_events(material, "NtCreateUserProcess")
                if not wer:
                    create["team_reason"] = "process_flags_unsupported:0x200"
                row = self.check_child(material, "done")
                if wer:
                    self.assertNotIn("NtCreateUserProcess", row["note"])
                    self.assertIsNone(row["beh_try"])
                else:
                    expected = f"끝 앞 기본 대답 NtCreateUserProcess (process_flags_unsupported:0x200) seq {create['seq']}"
                    self.assertTrue(row["note"].endswith(expected))
                    self.assertEqual(row["beh_try"], "p")
        # 443a · r442a 011c24bce46c seq 16391 [추측] 도구 규칙
        for variant in (None, "flags", "status"):
            with self.subTest(variant=variant):
                self.check_wer_variant(variant)


class ExcTextTest(CaseTest):
    """360c — 예외·끝 글 네 규칙과 경계 변형을 확인한다."""

    materials = {
        "0005921df448": r'''{"sha":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979","set":"malware",
"events":[
{"seq":6,"ev":"image_map","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000"},
{"seq":14847,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c1422","num":"0x33","name":"NtOpenFile","args":["0x7f8fd8e8","0x100080","0x7f8fd910","0x7f8fd940","0x65004400000003","0x65006300000010"],"obj_root":"0x0","obj_name":"\\??\\C:\\Windows","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"FileHandle":"0x520"}},
{"seq":14848,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x520","0x0","0x0","0x0","0x7f8fd870","0xffffffff004d0008","0x0","0x0","0x7f8fd950","0xffffffff00000208"],"status":"0x00000000","by":"default","team_reason":"device_control_code_unverified"},
{"seq":14849,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c0fa2","num":"0xf","name":"NtClose","args":["0x520","0x0","0x7f8fd818","0x0"],"status":"0x00000000","by":"team"},
{"seq":14850,"ev":"exception","pid":"0x1004","tid":"0x1014","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ffafb7c6604","rsp":"0x7f8fd888","code":"0xc0000005","info":["0x0","0x7f900000"],"first_chance":true,"mem":{"addr":"0x7f900000","state":"reserve","base":"0x7f900000","size":"0x100000","type":"private"}},
{"seq":14903,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7f8fca50","0x1","0x7f8fc9e0"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":14905,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000005","0x7f8fc8f0","0x100000"],"status":"0x00000000","by":"team"},
{"seq":14906,"ev":"process_exit","pid":"0x1004","tid":"0x1014","status":"0xc0000005"}
],"diag":""}''',
        "1adb3b5ba962": r'''{"sha":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016","set":"malware",
"events":[
{"seq":42386,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9798580","caller":"exe","callee":"sys","from":"0x7ff61a3f630f","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e5d600","0x0","0x0","0x0","0x25900000000","0x25900000000","0x0","0x7ff61a3e82d3"]},
{"seq":42418,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1d12","num":"0x7b","name":"NtAlpcConnectPort","args":["0x25996e64e68","0x7fbfd820","0x7fbfd830","0x7fbfd890","0x0","0x25996e469b0","0x0","0x0","0x0","0x7fbfd8e0","0x0"],"port_name":"\\RPC Control\\epmapper","status":"0xc0000034","by":"team"},
{"seq":42503,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1d12","num":"0x7b","name":"NtAlpcConnectPort","args":["0x25996e64e68","0x7fbfd820","0x7fbfd830","0x7fbfd890","0x0","0x25996e469d0","0x0","0x0","0x0","0x7fbfd8e0","0x0"],"port_name":"\\RPC Control\\epmapper","status":"0xc0000034","by":"team"},
{"seq":42582,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":42386,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"},
{"seq":42598,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!GetLastError","to":"0x7ffafb5a8640","caller":"exe","callee":"sys","from":"0x7ff61a478721","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e45170","0x25996e45170","0x25996d00d20","0x25996e43260","0x0","0x7ff61a46da95","0x38","0x25996e45170"]},
{"seq":42599,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":42598,"fn":"kernel32.dll!GetLastError","rax":"0x6ba"},
{"seq":42605,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x7ff61a3979ce","rsp":"0x7fbff6d0","code":"0xc0000094","info":[],"first_chance":true},
{"seq":42670,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfe890","0x1","0x7fbfe820"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":42712,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000094","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":42713,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000094"}
],"diag":""}''',
        "f2d2faad3200": r'''{"sha":"f2d2faad3200f3ee6ae733334920e2549be7c9bf12e03b6a531c75ff5640a985","set":"malware",
"events":[
{"seq":159881,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1702","num":"0x4a","name":"NtCreateSection","args":["0x7fbfdbb8","0xf000d","0x0","0x0","0x25900000020","0x8000000","0x22c"],"status":"0x00000000","by":"default","team_reason":"named_or_file_backed_section_unsupported"},
{"seq":166930,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"advapi32.dll!RegisterEventSourceW","to":"0x7ffafb11e0d0","import":"ADVAPI32.dll!RegisterEventSourceW","caller":"exe","callee":"sys","from":"0x7ff61a676679","from_mod":"f2d2faad3200f3ee6ae733334920e2549be7c9bf12e03b6a531c75ff5640a985.exe","args":["0x0","0x7ff61aa841d8","0x78","0x80","0x0","0x0","0x25996e2c1f0","0x7ff61a95a34b"]},
{"seq":166979,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x3","0x7fbff220","0x58","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
{"seq":167015,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":166930,"fn":"advapi32.dll!RegisterEventSourceW","rax":"0x0"},
{"seq":167759,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008089","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":167822,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008089","0x7fbffe00","0x7ff61a95ab90"],"status":"0x00000000","by":"team"},
{"seq":167823,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008089"}
],"diag":"2026-11-25 21:36:18.160 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=Failed to load System.Private.CoreLib.dll (error code 0x80004005)\\x0d\\x0aPath: C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5cSystem.Private.CoreLib.dll\\x0d\\x0aErro\n2026-11-25 21:36:18.250 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=60 text=r message: \\x0d\\x0aFailed to create CoreCLR, HRESULT: 0x80004005\\x0d\\x0a\n"}''',
        "0769bc260670": r'''{"sha":"0769bc2606709ae776d7a821a3783c576884f0f2919bce4ed7f5464611d65572","set":"malware",
"events":[
{"seq":26711,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfdc20","0x1","0x7fbfdbb0"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":26728,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xe0434352","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":26729,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xe0434352"}
],"diag":"2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=\\x0a\\xc3\\xb3\\xb8\\xae\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xb9\\xbf\\xdc: System.Runtime.InteropServices.COMException: \\xc1\\xf6\\xc1\\xa4\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xc0\\xb7\\xf9\\xc0\\xd4\\xb4\\xcf\\xb4\\xd9. (\\xbf\\xb9\\xbf\\xdc\\xb0\\xa1 \\xb9\\xdf\\xbb\\xfd\\xc7\\xd1 HRESULT: 0x80004005 (\n2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=128 text=E_FAIL))\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Threading.Monitor.ObjWait(Boolean exitContext, Int32 millisecondsTimeout, Object obj)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System\n2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=256 size=128 text=.Threading.ManualResetEventSlim.Wait(Int32 millisecondsTimeout, CancellationToken cancellationToken)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Threading.\n2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=384 size=128 text=Tasks.Task.SpinThenBlockingWait(Int32 millisecondsTimeout, CancellationToken cancellationToken)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Threading.Tasks\n2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=512 size=128 text=.Task.InternalWait(Int32 millisecondsTimeout, CancellationToken cancellationToken)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Runtime.CompilerServices.Tas\n2026-11-25 19:24:29.702 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=640 size=128 text=kAwaiter.HandleNonSuccessAndDebuggerNotification(Task task)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Runtime.CompilerServices.TaskAwaiter.GetResult()\\x0d\\x0a \n"}''',
        "2375a6489fc3": r'''{"sha":"2375a6489fc38cf4cc71cd4c8b4765a8e9a13c63f16116827ca6ef6b554b3ec3","set":"malware",
"events":[
{"seq":35061,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfde10","0x1","0x7fbfdda0"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":35063,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xe0434352","0x7fbfdcb0","0x100000"],"status":"0x00000000","by":"team"},
{"seq":35064,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xe0434352"}
],"diag":"2026-11-25 19:39:16.779 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=\\x0a\\xc3\\xb3\\xb8\\xae\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xb9\\xbf\\xdc: System.Runtime.InteropServices.COMException: \\xc1\\xf6\\xc1\\xa4\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xc0\\xb7\\xf9\\xc0\\xd4\\xb4\\xcf\\xb4\\xd9. (\\xbf\\xb9\\xbf\\xdc\\xb0\\xa1 \\xb9\\xdf\\xbb\\xfd\\xc7\\xd1 HRESULT: 0x80004005 (\n2026-11-25 19:39:16.779 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=128 text=E_FAIL))\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Threading.WaitHandle.WaitOneNative(SafeHandle waitableSafeHandle, UInt32 millisecondsTimeout, Boolean \n"}''',
    }
    material = EndTextTest.material
    mount_candidate = "entry → cpu_exception → UC_ERR_READ_UNMAPPED → RtlCopyMemory → mountdev_path_handle"
    send_candidate = "entry → cpu_exception → UC_ERR_EXCEPTION → winhttp_send_false"
    section_candidate = "exit → syscall_default → NtCreateSection → named_or_file_backed_section_unsupported"
    wait_candidate = "exit → hard_error → 0xd0000144 → clr_wait_e_fail"

    def check_exc_text(self, material, candidate, end):
        """변형마다 폴더를 새로 만들고 후보·원인 seq·note 길이를 확인한다."""
        self.setUp()
        sha, group, events, diag = material
        row = self.run_case(sha, group, events, META_EXIT0, diag=diag)
        self.assertEqual(row["candidate"], candidate)
        self.assertEqual(row["end_seq"], end)
        self.assertLessEqual(len(row["note"]), round_classify.NOTE_LIMIT)
        return row

    def event_named(self, events, name):
        """변형할 이벤트를 종류 또는 syscall 이름으로 찾는다."""
        return next(event for event in events if event.get("name") == name or event["ev"] == name)

    def mount_material(self, variant):
        """ioctl 담당자·syscall 거리·스레드·주소·이름 유무를 바꾼다."""
        sha, group, events, diag = self.material("0005921df448")
        ioctl = self.event_named(events, "NtDeviceIoControlFile")
        fault = self.event_named(events, "exception")
        # 공통 ntdll 보다 뒤에 있는 원본 map 을 고른다.
        base = next(event["base"] for event in reversed(events) if event["ev"] == "image_map")
        if variant == "team":
            ioctl.update(by="team", status="0xc0000010")
            ioctl.pop("team_reason")
        elif isinstance(variant, int):
            closed = self.event_named(events, "NtClose")
            for event in events:
                if event["seq"] > closed["seq"]:
                    event["seq"] += variant
            at = events.index(closed) + 1
            events[at:at] = [dict(closed, seq=closed["seq"] + i + 1) for i in range(variant)]
        elif variant == "tid":
            fault["tid"] = "0x1018"
        elif variant == "rip":
            fault["rip"] = hex(int(base, 16) + 0x1667AA)
        elif variant == "name":
            events.remove(self.event_named(events, "NtOpenFile"))
        return sha, group, events, diag

    def check_mount_variant(self, variant):
        """원본 주소 차이로 옛 후보를 계산하고 선택적 핸들 note 를 확인한다."""
        material = self.mount_material(variant)
        events = material[2]
        fault = self.event_named(events, "exception")
        mapped = next(event for event in reversed(events) if event["ev"] == "image_map")
        offset = int(fault["rip"], 16) - int(mapped["base"], 16)
        old = f"entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0x{offset:x}"
        new = variant in (None, 4, "name")
        row = self.check_exc_text(material, self.mount_candidate if new else old, fault["seq"])
        if new:
            ioctl = self.event_named(events, "NtDeviceIoControlFile")
            self.assertIn(f"0x4d0008 기본 대답 seq {ioctl['seq']}", row["note"])
            if variant == "name":
                self.assertNotIn("핸들", row["note"])
            else:
                opened = self.event_named(events, "NtOpenFile")
                name = opened["obj_name"].rsplit("\\", 1)[-1]
                self.assertIn(f" · 핸들 {name}", row["note"])

    def test_mountdev_path_handle(self):
        # QA 356 ① · r17 0005921df448 seq 6 · 14847 ~ 14850 · 14903 · 14905 ~ 14906 [추측] 도구 규칙
        for variant in (None, "team", 5, "tid", "rip", 4, "name"):
            with self.subTest(variant=variant):
                self.check_mount_variant(variant)

    def send_material(self, variant):
        """send 뒤 거리·예외 코드·반환값·스레드를 바꾼다."""
        material = self.material("1adb3b5ba962")
        events = material[2]
        returned = self.event_named(events, "api_ret")
        fault = self.event_named(events, "exception")
        if isinstance(variant, int):
            fault["seq"] = returned["seq"] + variant
        elif variant == "code":
            fault["code"] = "0xc0000005"
            self.event_named(events, "process_exit")["status"] = "0xc0000005"
        elif variant == "rax":
            returned["rax"] = "0x1"
        elif variant == "tid":
            fault["tid"] = "0x1018"
        return material

    def check_send_variant(self, variant):
        """epmapper 실패 셈과 반환부터 예외까지 거리를 원본 줄에서 계산한다."""
        material = self.send_material(variant)
        events = material[2]
        fault = self.event_named(events, "exception")
        new = variant in (None, 100)
        old = "entry → cpu_exception → UC_ERR_EXCEPTION"
        row = self.check_exc_text(material, self.send_candidate if new else old, fault["seq"])
        if new:
            returned = self.event_named(events, "api_ret")
            ports = [event for event in events if event.get("name") == "NtAlpcConnectPort"]
            self.assertIn(f"WinHttpSendRequest rax 0 seq {returned['seq']}", row["note"])
            self.assertIn(f"epmapper 실패 seq {ports[0]['seq']}", row["note"])
            self.assertIn(f"×{len(ports)}", row["note"])
            self.assertIn(f"{fault['seq'] - returned['seq']} 줄 뒤 #DE", row["note"])

    def test_winhttp_send_divide(self):
        # 05 357 ⑩ · r17 1adb3b5ba962 seq 42386 · 42418 · 42503 · 42582 ~ 42713 [추측] 도구 규칙
        for variant in (None, 100, 101, "code", "rax", "tid"):
            with self.subTest(variant=variant):
                self.check_send_variant(variant)

    def check_section_variant(self, variant):
        """파일 섹션 기록과 CoreLib 글이 함께 있을 때만 새 원인을 고른다."""
        sha, group, events, diag = self.material("f2d2faad3200")
        section = self.event_named(events, "NtCreateSection")
        if variant == "remove":
            events.remove(section)
        elif variant == "diag":
            diag = ""
        elif variant == "team":
            section["by"] = "team"
            section.pop("team_reason")
        old = "exit → syscall_default → NtQueryInformationProcess"
        query = self.event_named(events, "NtQueryInformationProcess")
        candidate = self.section_candidate if variant is None else old
        end = section["seq"] if variant is None else query["seq"]
        row = self.check_exc_text((sha, group, events, diag), candidate, end)
        if variant is None:
            self.assertTrue(row["note"].startswith("NtCreateSection 파일 섹션 기본 대답"))
            self.assertIn("Failed to load System.Private.CoreLib.dll", row["note"])
            self.assertIsNone(round_classify.R06_NOTE_RE.match(row["note"]))

    def test_corelib_file_section(self):
        # QA 356 ④ · r17 f2d2faad3200 seq 159881 · 166930 ~ 167823 · diag 518 · 529 [추측] 도구 규칙
        for variant in (None, "remove", "diag", "team"):
            with self.subTest(variant=variant):
                self.check_section_variant(variant)

    def check_wait_variant(self, prefix, variant=None):
        """CLR 상태와 풀린 글의 맨 위 기다림 틀을 확인한다."""
        sha, group, events, diag = self.material(prefix)
        hard = self.event_named(events, "NtRaiseHardError")
        if variant == "frame":
            diag = diag.replace("Monitor.ObjWait", "Monitor.ObjEnter")
        elif variant == "status":
            hard["args"][0] = "0xc0000005"
        old = f"exit → hard_error → {hard['args'][0]}"
        candidate = self.wait_candidate if variant is None else old
        row = self.check_exc_text((sha, group, events, diag), candidate, hard["seq"])
        if variant is None:
            frame = "Monitor.ObjWait" if prefix == "0769bc260670" else "WaitHandle.WaitOneNative"
            self.assertIn(f"맨 위 {frame}", row["note"])

    def test_clr_wait_e_fail(self):
        # 05 357 ⑫ · r17 0769bc260670 seq 26711 ~ 26729 · 2375a6489fc3 seq 35061 ~ 35064 [추측] 도구 규칙
        for prefix, variant in (("0769bc260670", None), ("2375a6489fc3", None),
                                ("0769bc260670", "frame"), ("0769bc260670", "status")):
            with self.subTest(prefix=prefix, variant=variant):
                self.check_wait_variant(prefix, variant)


class EptMapTest(CaseTest):
    """r18 ept_map 응답을 send 실패·끝·고리에 연결한다."""

    materials = {
        # r18 038cc0421ef5 seq 288107 · 288143 · 288164 · 288183
        "038cc0421ef5": r'''{"sha":"038cc0421ef5641c0565b39f51a4ce2bb768fa8190da3971c785e292c2f704d2","set":"malware",
"events":[
{"seq":288107,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa658580","caller":"anon","callee":"sys","from":"0x5e002523d","args":["0x25996e491f0","0x0","0x0","0x0","0x0","0x0","0x0","0x0"]},
{"seq":288143,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x260","0x0","0x25996e4d740","0x25996e583a8","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":288164,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x260","0x0","0x25996e4ee50","0x25996e59d48","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":288183,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":288107,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
],"diag":""}''',
        # r18 045e0dc95dbf seq 1614 · 1838 · 1839 · 1840 · 1841 · 1856 · 1857 · 1858 · 1907 · 1908 · 1909
        "045e0dc95dbf": r'''{"sha":"045e0dc95dbfa3ce9d457810c24751e95c8416762a4452e28ff29bde1c58f8f8","set":"malware",
"events":[
{"seq":1614,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa968580","caller":"exe","callee":"sys","from":"0x7ff61a377556","from_mod":"045e0dc95dbfa3ce9d457810c24751e95c8416762a4452e28ff29bde1c58f8f8.exe","args":["0x25996e33170","0x0","0x0","0x0","0x0","0x0","0x0","0x0"]},
{"seq":1838,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0f62","num":"0xd","name":"NtSetInformationThread","args":["0xfffffffffffffffe","0x5","0x7fbfd148","0x8"],"status":"0x00000000","by":"default","team_reason":"unsupported_thread_info_class"},
{"seq":1839,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1dd2","num":"0x81","name":"NtAlpcCreateSecurityContext","args":["0x1f4","0x0","0x25996e49200","0x0"],"status":"0x00000000","by":"default","team_reason":"alpc_security_context_creation_unsupported"},
{"seq":1840,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0f62","num":"0xd","name":"NtSetInformationThread","args":["0xfffffffffffffffe","0x5","0x7fbfd110","0x8"],"status":"0x00000000","by":"default","team_reason":"unsupported_thread_info_class"},
{"seq":1841,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x1f4","0x0","0x25996e499c0","0x25996e4b428","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":1856,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1614,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"},
{"seq":1857,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!ExitProcess","to":"0x7ffafb5d1410","caller":"exe","callee":"sys","from":"0x7ff61a377568","from_mod":"045e0dc95dbfa3ce9d457810c24751e95c8416762a4452e28ff29bde1c58f8f8.exe","args":["0x1","0x0","0x25996e25e90","0x25996e275b0","0x0","0x0","0x0","0x0"]},
{"seq":1858,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":1907,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbfec10","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":1908,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"},
{"seq":1909,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r18 1adb3b5ba962 seq 42265 · 42299 · 42318 · 42335 · 42358 · 42424 · 42466 · 42467 · 42468
        "1adb3b5ba962": r'''{"sha":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016","set":"malware",
"events":[
{"seq":42265,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9798580","caller":"exe","callee":"sys","from":"0x7ff61a3f630f","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e5b430","0x0","0x0","0x0","0x25900000000","0x25900000000","0x0","0x7ff61a3e82d3"]},
{"seq":42299,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x260","0x0","0x25996e5d370","0x25996e64f68","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":42318,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x260","0x0","0x25996e5bf00","0x25996e64f68","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":42335,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":42265,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"},
{"seq":42358,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x7ff61a3979ce","rsp":"0x7fbff6d0","code":"0xc0000094","info":[],"first_chance":true},
{"seq":42424,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfe890","0x1","0x7fbfe820"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":42466,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000094","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":42467,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000094"},
{"seq":42468,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r18 8ea41018e473 seq 1956 · 2183 · 2198 · 2257 · 2258 · 2259
        "8ea41018e473": r'''{"sha":"8ea41018e473f8acce5c61e176769c7e7710a0874385922f947af6d7719bf865","set":"malware",
"events":[
{"seq":1956,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9a78580","caller":"exe","callee":"sys","from":"0x7ff61a3a9147","from_mod":"8ea41018e473f8acce5c61e176769c7e7710a0874385922f947af6d7719bf865.exe","args":["0x25996e3e7e0","0x0","0x0","0x0","0x0","0x0","0x0","0x40"]},
{"seq":2183,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x224","0x0","0x25996e512e0","0x25996e52d48","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}},
{"seq":2198,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1956,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"},
{"seq":2257,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x568","0x7fbfed70"],"status":"0x00000000","by":"team"},
{"seq":2258,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"},
{"seq":2259,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named
    limit_case = WindowEpmapperTest.limit_case
    send_candidate = "exit → syscall_fail → NtAlpcSendWaitReceivePort → winhttp_send_false"

    def test_ept_map_send_divide(self):
        # r18 1adb3b5ba962 seq 42265 · 42299 · 42318 · 42335 · 42358 [추측] 도구 규칙
        for reply in (None, "0x2"):
            with self.subTest(reply=reply):
                material = self.material("1adb3b5ba962")
                events = material[2]
                maps = [event for event in events if round_classify.ept_map_reply(event)]
                ret = self.event_named(events, "api_ret")
                fault = self.event_named(events, "exception")
                if reply:
                    for event in maps:
                        event["svc"]["reply"] = reply
                candidate = ("entry → cpu_exception → UC_ERR_EXCEPTION" if reply
                             else ExcTextTest.send_candidate)
                row = self.check_exc_text(material, candidate, fault["seq"])
                if reply is None:
                    for text in (f'WinHttpSendRequest rax 0 seq {ret["seq"]}',
                                 f'ept_map "등록 없음" seq {maps[0]["seq"]}', f'×{len(maps)}',
                                 f'{fault["seq"] - ret["seq"]} 줄 뒤 #DE'):
                        self.assertIn(text, row["note"])

    def test_ept_map_send_exit(self):
        # r18 045e0dc95dbf seq 1614 · 1841 · 1856 · 1908 [추측] 도구 규칙
        for other_tid in (False, True):
            with self.subTest(other_tid=other_tid):
                material = self.material("045e0dc95dbf")
                events = material[2]
                call = self.event_named(events, "api_call")
                ret = self.event_named(events, "api_ret")
                maps = [event for event in events if round_classify.ept_map_reply(event)]
                epm = maps[0]
                end = epm["seq"]
                if other_tid:
                    epm["tid"] = "0x1014"
                    end = max(event["seq"] for event in events if event.get("by") == "default")
                candidate = ("exit → syscall_default → NtSetInformationThread" if other_tid
                             else self.send_candidate)
                row = self.check_exc_text(material, candidate, end)
                if not other_tid:
                    for text in (f'seq {call["seq"]}', f'rax 0 seq {ret["seq"]}',
                                 f'ept_map "등록 없음" seq {epm["seq"]}', f"(×{len(maps)})", "→ 끝 ("):
                        self.assertIn(text, row["note"])

    def test_ept_map_send_done(self):
        # r18 8ea41018e473 seq 1956 · 2183 · 2198 · 2257 ~ 2259 [추측] 도구 규칙
        source = self.material("8ea41018e473")[2]
        original = self.event_named(source, "process_exit")["seq"] - self.event_named(source, "api_ret")["seq"]
        for gap in (original, round_classify.SEND_END_LINES, round_classify.SEND_END_LINES + 1):
            with self.subTest(gap=gap):
                material = self.material("8ea41018e473")
                events = material[2]
                ret = self.event_named(events, "api_ret")
                epm = next(event for event in events if round_classify.ept_map_reply(event))
                for offset, event in enumerate(events[-3:], -1):
                    event["seq"] = ret["seq"] + gap + offset
                matched = gap <= round_classify.SEND_END_LINES
                end = epm["seq"] if matched else self.event_named(events, "process_exit")["seq"]
                row = self.check_exc_text(material, self.send_candidate if matched else "done", end)
                if matched:
                    self.assertIn(f"{gap} 줄 뒤 끝", row["note"])
                    self.assertIn(f'ept_map "등록 없음" seq {epm["seq"]}', row["note"])

    def check_ept_loop(self, prefix, n, m):
        """고리 변형마다 다른 sha로 끝 창과 note를 확인한다."""
        data = json.loads(self.materials["038cc0421ef5"])
        call, epm, _, ret = data["events"]
        events = [start(prefix.ljust(64, "0")), ntdll(), entry(7, "0x140001000"), call]
        events += [dict(epm, seq=epm["seq"] + offset) for offset in range(n)]
        if not m:
            ret["rax"] = "0x1"
        events.append(ret)
        row = self.limit_case(prefix, events, META_LOG)
        matched = n >= round_classify.EPT_MAP_LOOP_MIN and m >= 1
        if matched:
            self.assertEqual(row["candidate"],
                             "entry → log_limit → NtAlpcSendWaitReceivePort → ept_map_not_registered")
            self.assertIn(f'ept_map "등록 없음" ×{n}', row["note"])
            self.assertIn(f"WinHttpSendRequest FALSE ×{m}", row["note"])
        else:
            self.assertNotIn("ept_map_not_registered", row["candidate"])
        self.assertLessEqual(len(row["note"]), round_classify.NOTE_LIMIT)

    def test_ept_map_loop(self):
        # r18 038cc0421ef5 seq 288107 · 288143 · 288183 [추측] 도구 규칙
        minimum = round_classify.EPT_MAP_LOOP_MIN
        for prefix, n, m in (("a", minimum, 1), ("b", minimum - 1, 1), ("c", minimum, 0)):
            with self.subTest(n=n, m=m):
                self.check_ept_loop(prefix, n, m)

    def test_rax_zero_fail_winhttp(self):
        # r18 4872aaaf95cb seq 30283 · 30288 · 30670 [추측] 도구 규칙
        note = ("WINHTTP.dll!WinHttpSendRequest 안 기본 대답 NtSetInformationThread "
                "(unsupported_thread_info_class) seq 30283 → rax 0x0 → 끝 (process_exit 0x00000001 seq 30670)")
        fields = ["a" * 64, "malware", "done", ""]
        result = {"names": round_classify.round_names("18"),
                  "rows": [["sha256", "set", "r17_bottleneck", "r17_note"], fields]}
        for fn in ("WINHTTP.dll!WinHttpSendRequest", "combase.dll!CoInitializeEx"):
            with self.subTest(fn=fn):
                row = {"candidate": "exit → syscall_default → NtSetInformationThread",
                       "note": note.replace("WINHTTP.dll!WinHttpSendRequest", fn)}
                found = round_classify.done_rule(row, fields, result)
                if fn.endswith("WinHttpSendRequest"):
                    self.assertIsNone(found)
                else:
                    self.assertEqual(found["key"], ("rule", "r06"))


class EndRootTest(CaseTest):
    """끝 앞 예약 실패·runas 실패·RPCSS bind 거절을 확인한다."""

    materials = {
        # r18 f2d2faad3200 seq 160064 · 168128 · 168177 · 168213 · 168957 · 169020 · 169021 [추측] 도구 규칙
        "f2d2faad3200": r'''{"sha":"f2d2faad3200f3ee6ae733334920e2549be7c9bf12e03b6a531c75ff5640a985","set":"malware",
"events":[
{"seq":160064,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1cb2","num":"0x78","name":"NtAllocateVirtualMemoryEx","args":["0xffffffffffffffff","0x7fbfe138","0x7fbfe140","0x42000","0x25900000001","0x0","0x0"],"status":"0xc000000d","by":"team"},
{"seq":168128,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"advapi32.dll!RegisterEventSourceW","to":"0x7ffafb11e0d0","import":"ADVAPI32.dll!RegisterEventSourceW","caller":"exe","callee":"sys","from":"0x7ff61a676679","from_mod":"f2d2faad3200f3ee6ae733334920e2549be7c9bf12e03b6a531c75ff5640a985.exe","args":["0x0","0x7ff61aa841d8","0x78","0x80","0x0","0x0","0x25996e2c1f0","0x7ff61a95a34b"]},
{"seq":168177,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x3","0x7fbff220","0x58","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
{"seq":168213,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":168128,"fn":"advapi32.dll!RegisterEventSourceW","rax":"0x0"},
{"seq":168957,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x80008089","0x0","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":169020,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x80008089","0x7fbffe00","0x7ff61a95ab90"],"status":"0x00000000","by":"team"},
{"seq":169021,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x80008089"}
],"diag":"2026-11-26 06:17:15.487 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=Failed to load System.Private.CoreLib.dll (error code 0x80070057)\\x0d\\x0aPath: C:\\x5cUsers\\x5cacl11\\x5cDesktop\\x5cSystem.Private.CoreLib.dll\\x0d\\x0aErro\n2026-11-26 06:17:15.576 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=60 text=r message: \\x0d\\x0aFailed to create CoreCLR, HRESULT: 0x80070057\\x0d\\x0a\n"}''',
        # r18 30c8e1a601a7 seq 54482 · 54643 · 62445 · 63311 · 63312 · 63504 · 63505 [추측] 도구 규칙
        "30c8e1a601a7": r'''{"sha":"30c8e1a601a73a6ad520431797be88e65483983eda23af10d8210ce0c77216e2","set":"malware",
"events":[
{"seq":54482,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteExW","to":"0x7ffaf9bb13f0","import":"SHELL32.dll!ShellExecuteExW","caller":"exe","callee":"sys","from":"0x7ff61a3743a2","from_mod":"30c8e1a601a73a6ad520431797be88e65483983eda23af10d8210ce0c77216e2.exe","args":["0x7fbfdc80","0x0","0x6","0x0","0x1","0x0","0x7fbfe6f0","0x7ffafb6a10be"],"texts":{"lpVerb":"runas","lpFile":"C:\\Users\\acl11\\Desktop\\30c8e1a601a73a6ad520431797be88e65483983eda23af10d8210ce0c77216e2.exe","lpParameters":"\/elev"}},
{"seq":54643,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3212","num":"0x123","name":"NtNotifyChangeKey","args":["0x26c","0x268","0x0","0x0","0x7ffafb52fc70","0x10000005","0x1","0x0","0x0","0x1"],"status":"0x00000000","by":"default","team_reason":"registry_notification_engine_unsupported"},
{"seq":62445,"ev":"syscall","pid":"0x1004","tid":"0x106c","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x550","0x0","0x25996e6df50","0x25996e6f688","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x2","rpc_status":"0x6f7"}},
{"seq":63311,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":54482,"fn":"SHELL32.dll!ShellExecuteExW","rax":"0x0"},
{"seq":63312,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!ExitProcess","to":"0x7ffafb5d1410","import":"KERNEL32.dll!ExitProcess","caller":"exe","callee":"sys","from":"0x7ff61a37405d","from_mod":"30c8e1a601a73a6ad520431797be88e65483983eda23af10d8210ce0c77216e2.exe","args":["0x0","0x0","0x7fbfd470","0x7fbfd470","0x1","0x0","0x7fbfe6f0","0x7ffafb6a10be"]},
{"seq":63504,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbfd720","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":63505,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
],"diag":""}''',
        # r18 15e8c703e4f1 seq 588 · 985 · 4687 · 4807 · 4808 · 4809 [추측] 도구 규칙
        "15e8c703e4f1": r'''{"sha":"15e8c703e4f1b61ffcc66bd98c6be8b161fec594745531e75cef0c09ada5b067","set":"malware",
"events":[
{"seq":588,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteExW","to":"0x7ffafa3413f0","import":"SHELL32.dll!ShellExecuteExW","caller":"exe","callee":"sys","from":"0x7ff61a373434","from_mod":"15e8c703e4f1b61ffcc66bd98c6be8b161fec594745531e75cef0c09ada5b067.exe","args":["0x7fbffe58","0x7fbffeb8","0x0","0x7fbffe90","0x7ff61a437f08","0x7ff61a3cfc4f","0x7ff61a437f10","0x7ff61a41f6a8"],"texts":{"lpVerb":"runas","lpFile":"combined_payload.exe"}},
{"seq":985,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c10e2","num":"0x19","name":"NtQueryInformationProcess","args":["0xffffffffffffffff","0x3","0x7fbfe950","0x58","0x0"],"status":"0x00000000","by":"default","team_reason":"unsupported_process_info_class"},
{"seq":4687,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":588,"fn":"SHELL32.dll!ShellExecuteExW","rax":"0x0"},
{"seq":4807,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffd80","0x7fc01000"],"status":"0x00000000","by":"team"},
{"seq":4808,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"},
{"seq":4809,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r18 f3c20762993d seq 25266 · 25750 · 25767 · 25768 · 25769 [추측] 도구 규칙
        "f3c20762993d": r'''{"sha":"f3c20762993d21ddcf0bd3d03e6c77739fb2636427dbeb591a651f1614a81922","set":"malware",
"events":[
{"seq":25266,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x3f8","0x20000","0x25996ec3390","0x25996ef01d8","0x25996ec3390","0x7fbfd8d8","0x25996ef01d8","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe60c73e6","reply":"0x2","rpc_status":"0x6b5"}},
{"seq":25750,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfdc20","0x1","0x7fbfdbb0"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"},
{"seq":25767,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xe0434352","0x0","0x0"],"status":"0x00000000","by":"team"},
{"seq":25768,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xe0434352"},
{"seq":25769,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":"2026-11-26 06:19:45.118 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=\\x0a\\xc3\\xb3\\xb8\\xae\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xb9\\xbf\\xdc: System.Runtime.InteropServices.COMException: \\xc1\\xf6\\xc1\\xa4\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xc0\\xb7\\xf9\\xc0\\xd4\\xb4\\xcf\\xb4\\xd9. (\\xbf\\xb9\\xbf\\xdc\\xb0\\xa1 \\xb9\\xdf\\xbb\\xfd\\xc7\\xd1 HRESULT: 0x80004005 (\n2026-11-26 06:19:45.118 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=128 text=E_FAIL))\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System.Threading.Monitor.ObjWait(Boolean exitContext, Int32 millisecondsTimeout, Object obj)\\x0d\\x0a   \\xc0\\xa7\\xc4\\xa1: System\n"}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named

    def check_placeholder(self, variant):
        """자리표시 예약 비트·실패 상태·끝 글이 함께 있어야 원인을 바꾼다."""
        sha, group, events, diag = self.material("f2d2faad3200")
        reserve = self.event_named(events, "NtAllocateVirtualMemoryEx")
        query = self.event_named(events, "NtQueryInformationProcess")
        if variant == "kind":
            reserve["args"][3] = "0x2000"
        elif variant == "status":
            reserve["status"] = "0x00000000"
        elif variant == "diag":
            diag = ""
        candidate = "exit → syscall_fail → NtAllocateVirtualMemoryEx → placeholder_reserve"
        end = reserve["seq"]
        if variant is not None:
            candidate, end = "exit → syscall_default → NtQueryInformationProcess", query["seq"]
        row = self.check_exc_text((sha, group, events, diag), candidate, end)
        if variant is None:
            self.assertIn(f'{reserve["args"][3]} (자리표시 예약)', row["note"])
            self.assertIn(round_classify.CORELIB_TEXT, row["note"])
            self.assertIsNone(round_classify.R06_NOTE_RE.match(row["note"]))

    def test_placeholder_corelib(self):
        """CoreLib 실패 글과 예약 실패를 묶고 세 가지 반례를 확인한다."""
        # r18 f2d2faad3200 seq 160064 · 168177 · 169021 [추측] 도구 규칙
        for variant in (None, "kind", "status", "diag"):
            with self.subTest(variant=variant):
                self.check_placeholder(variant)

    def check_runas_fault_note(self, row, call, fault, ret, gap):
        """다른 스레드의 첫 fault 와 runas 반환·끝 거리를 확인한다."""
        for text in (f'runas seq {call["seq"]}',
                     f'rpc_status {fault["svc"]["rpc_status"]} seq {fault["seq"]}',
                     f'(스레드 {fault["tid"]})', f'rax 0 seq {ret["seq"]}', f"{gap} 줄 뒤 끝"):
            self.assertIn(text, row["note"])

    def test_runas_fault(self):
        """runas fault 의 원인 줄과 끝 거리 경계를 확인한다."""
        # r18 30c8e1a601a7 seq 54482 · 54643 · 62445 · 63311 · 63505 [추측] 도구 규칙
        for variant in (None, "open", round_classify.RUNAS_END_LINES, round_classify.RUNAS_END_LINES + 1):
            with self.subTest(variant=variant):
                material = self.material("30c8e1a601a7")
                events = material[2]
                call = self.event_named(events, "api_call")
                ret = self.event_named(events, "api_ret")
                fault = next(event for event in events if round_classify.rpc_fault(event))
                query = self.event_named(events, "NtNotifyChangeKey")
                if variant == "open":
                    call["texts"]["lpVerb"] = "open"
                elif isinstance(variant, int):
                    for offset, event in enumerate(events[-3:], -1):
                        event["seq"] = ret["seq"] + variant + offset
                gap = self.event_named(events, "process_exit")["seq"] - ret["seq"]
                matched = variant != "open" and gap <= round_classify.RUNAS_END_LINES
                candidate = ("exit → syscall_fail → NtAlpcSendWaitReceivePort → runas_fail" if matched
                             else "exit → syscall_default → NtNotifyChangeKey")
                row = self.check_exc_text(material, candidate, fault["seq"] if matched else query["seq"])
                if matched:
                    self.check_runas_fault_note(row, call, fault, ret, gap)

    def test_runas_no_fault(self):
        """fault 가 없으면 runas 안의 마지막 기본 대답을 원인으로 쓴다."""
        # r18 15e8c703e4f1 seq 588 · 985 · 4687 · 4808 [추측] 도구 규칙
        for verb in (round_classify.RUNAS_VERB, "open"):
            with self.subTest(verb=verb):
                material = self.material("15e8c703e4f1")
                events = material[2]
                call = self.event_named(events, "api_call")
                call["texts"]["lpVerb"] = verb
                query = self.event_named(events, "NtQueryInformationProcess")
                ret = self.event_named(events, "api_ret")
                candidate = "exit → syscall_default → NtQueryInformationProcess"
                if verb == round_classify.RUNAS_VERB:
                    candidate += round_classify.ARROW + "runas_fail"
                row = self.check_exc_text(material, candidate, query["seq"])
                if verb == round_classify.RUNAS_VERB:
                    self.assertIn("안 기본 대답 NtQueryInformationProcess", row["note"])
                    self.assertIn(f'rax 0 seq {ret["seq"]}', row["note"])

    def test_clr_wait_rpcss(self):
        """기다림 글보다 앞선 RPCSS bind 거절만 새 원인으로 묶는다."""
        # r18 f3c20762993d seq 25266 · 25750 · 25768 [추측] 도구 규칙
        for variant in (None, "remove", "status"):
            with self.subTest(variant=variant):
                material = self.material("f3c20762993d")
                events = material[2]
                fault = next(event for event in events if round_classify.rpc_fault(event))
                hard = self.event_named(events, "NtRaiseHardError")
                if variant == "remove":
                    events.remove(fault)
                elif variant == "status":
                    fault["svc"]["rpc_status"] = "0x6f7"
                candidate = ExcTextTest.wait_candidate
                if variant is None:
                    candidate += round_classify.ARROW + "rpcss_bind_rejected"
                row = self.check_exc_text(material, candidate, hard["seq"])
                if variant is None:
                    self.assertIn("맨 위 Monitor.ObjWait", row["note"])
                    self.assertIn(f'bind fault 0x{round_classify.RPCSS_BIND_FAULT:x} seq {fault["seq"]}', row["note"])
                    self.assertTrue(row["note"].endswith("[추측]"))
                else:
                    self.assertIn("실패한 기다림 syscall 은 로그에 없음", row["note"])


class RsrcVfsTest(CaseTest):
    """자원 표 실패의 순서와 가상 파일 한도 앞뒤의 자식 거절을 확인한다."""

    materials = {
        # r19 05eaed679b9f seq 0 → 7 · 05 374 ⑧ [추측] 도구 규칙
        "05eaed679b9f": r'''{"sha":"05eaed679b9f4fc7850cd828df43e51d2b41907650747c88c02061ebefc0981f","events":[{"seq":0,"ev":"run_start","exe":"/sample/05eaed679b9f4fc7850cd828df43e51d2b41907650747c88c02061ebefc0981f.exe","api":["exe_dll","exe_sys","dll_exe","dll_dll","dll_sys","sys_exe","sys_dll","anon_exe","anon_dll","anon_sys"]},{"seq":1,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"},{"seq":2,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0x00000000"},{"seq":3,"ev":"phase","fn":"PsLocateSystemDlls","status":"0x00000000"},{"seq":4,"ev":"phase","fn":"PspInitializeSystemDlls","status":"0x00000000"},{"seq":5,"ev":"phase","fn":"MmCreateSpecialImageSection","status":"0xc000007b"},{"seq":6,"ev":"phase","fn":"NtCreateUserProcess","status":"0xc000007b"},{"seq":7,"ev":"run_end","exit":1}],"diag":"2026-11-26 14:34:13.308 [p0003|t0003|e2] DEBUG pe_emulator - ParseResourceSection - Resource Language entry parsing failure\n2026-11-26 14:34:13.308 [p0003|t0003|e2] DEBUG pe_emulator - Parse - ResourceSection parsing failure\n2026-11-26 14:34:13.308 [p0003|t0003|e2] DEBUG pe_emulator - Parsing failure.\n2026-11-26 14:34:13.308 [p0003|t0003|e2] ERROR pe_emulator - _MapWholeImageFile ecode=20010 status=0xc000007b\n2026-11-26 14:34:13.308 [p0003|t0003|e2] ERROR pe_emulator - MmCreateSpecialImageSection status=0xc000007b\n2026-11-26 14:34:13.308 [p0003|t0003|e2] ERROR pe_emulator - NtCreateUserProcess status=0xc000007b\n","stderr":"process create failed: /sample/05eaed679b9f4fc7850cd828df43e51d2b41907650747c88c02061ebefc0981f.exe status=0xc000007b\n"}''',
        # r19 36ab5766b676 seq 7292864 → 7378927 · 8096545 · 05 374 ⑪ [추측] 도구 규칙
        "36ab5766b676": r'''{"sha":"36ab5766b6768677867112aa6970714eef527b6b42b02d54d69640ba3e2004c3","events":[{"seq":7292864,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0ec2","num":"0x8","name":"NtWriteFile","args":["0x620","0x0","0x0","0x0","0x7fbff6d0","0x259972c3040","0x5fd000","0x0","0x0"],"status":"0x00000000","by":"default","team_reason":"virtual_fs_total_limit_1GiB"},{"seq":7378919,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!CreateProcessW","to":"0x7ffafb5cbdd0","import":"KERNEL32.DLL!CreateProcessW","caller":"exe","callee":"sys","from":"0x7ff61a39b023","from_mod":"36ab5766b6768677867112aa6970714eef527b6b42b02d54d69640ba3e2004c3.exe","args":["0x0","0x7fbffae0","0x0","0x0","0x0","0x0","0x0","0x0"],"texts":{"lpCommandLine":"C:\\Windows\\System\\xduhgmi.exe"}},{"seq":7378927,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfd598","0x7fbfd638","0x2000000","0x2000000","0x0","0x0","0x200","0x1","0x25996f0d6f0","0x7fbfd9d0","0x7fbfe420"],"status":"0xc000007b","by":"team"},{"seq":7378928,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":7378919,"fn":"kernel32.dll!CreateProcessW","rax":"0x0"},{"seq":7378963,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0ec2","num":"0x8","name":"NtWriteFile","args":["0x620","0x0","0x0","0x0","0x7fbff6d0","0x259972c3040","0x5fd000","0x0","0x0"],"status":"0x00000000","by":"default","team_reason":"virtual_fs_total_limit_1GiB"},{"seq":8096545,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!rand","to":"0x7ffafa8edb40","import":"api-ms-win-crt-utility-l1-1-0.dll!rand","caller":"exe","callee":"sys","from":"0x7ff61a39acea","from_mod":"36ab5766b6768677867112aa6970714eef527b6b42b02d54d69640ba3e2004c3.exe","args":["0x1e","0x45","0x1e","0x4","0x6867666564636261","0x706f6e6d6c6b6a69","0x7877767574737271","0x4645444342417a79"]},{"seq":8096546,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":8096545,"fn":"ucrtbase.dll!rand","rax":"0x394c"}],"diag":"","stderr":""}''',
    }
    material = StopRuleTest.material
    check_stop = StopRuleTest.check_stop
    repeated = LogLoopTest.repeated
    limit_case = LogLoopTest.limit_case
    check_note = LogLoopTest.check_note

    def test_map_whole_rsrc(self):
        """자원 표 실패가 전체 매핑 실패보다 먼저 나와야 세부 말을 붙인다."""
        base = "load → engine_failed → 0xc000007b → MapWholeImageFile"
        for variant in ("present", "absent", "after"):
            with self.subTest(variant=variant):
                data = self.material("05eaed679b9f")
                ecode = int(data["diag"].split("_MapWholeImageFile ecode=", 1)[1].split()[0])
                lines = data["diag"].splitlines(keepends=True)
                rsrc = [line for line in lines if round_classify.RSRC_PARSE_RE.search(line)]
                if variant != "present":
                    data["diag"] = "".join(line for line in lines if line not in rsrc)
                    if variant == "after":
                        data["diag"] += "".join(rsrc)
                candidate = base + (" → rsrc_parse" if variant == "present" else "")
                row = self.check_stop(data, candidate, META_EXIT1)
                if variant == "present":
                    self.assertTrue(row["note"].endswith(round_classify.RSRC_PARSE_NOTE))
                    self.assertIn(f"_MapWholeImageFile ecode {ecode}", row["note"])

    def vfs_parts(self):
        """재료의 줄을 이름과 사건 종류로 골라낸다."""
        data = self.material("36ab5766b676")
        events = data["events"]
        writes = [e for e in events if e.get("name") == "NtWriteFile" and e.get("team_reason")]
        cpw = next(e for e in events if e["ev"] == "api_call" and e.get("fn", "").endswith("!CreateProcessW"))
        create = next(e for e in events if e.get("name") == "NtCreateUserProcess")
        cpr = next(e for e in events if e["ev"] == "api_ret" and e.get("fn", "").endswith("!CreateProcessW"))
        cycle = [e for e in events if e.get("fn", "").endswith("!rand")]
        return data["sha"], writes[0], cpw, create, cpr, writes[1], cycle

    def check_vfs_limit(self, meta, present):
        """시간과 로그 한도에서 가짜 쓰기 말과 끝 창의 수를 확인한다."""
        self.setUp()
        sha, vfs, cpw, create, cpr, _, cycle = self.vfs_parts()
        events = self.repeated(sha, cycle)
        events[3:3] = ([vfs] if present else []) + [cpw, create, cpr]
        row = self.limit_case(sha, events, meta)
        limit = "log_limit" if meta == META_LOG else "time_limit"
        candidate = f"entry → {limit} → rand → api_only_loop"
        self.assertEqual(row["candidate"], candidate + (" → vfs_fake_write" if present else ""))
        self.check_note(row, events)
        if present:
            self.assertIn(f'한도 뒤 쓰기 기본 대답 "성공" 첫 seq {vfs["seq"]} [추측]', row["note"])
        else:
            self.assertNotIn("가상 파일", row["note"])

    def check_vfs_end(self, variant):
        """자식 거절 전에 받은 가상 파일 한도만 자식 거절 셈에서 뺀다."""
        self.setUp()
        sha, vfs, cpw, create, cpr, vfs2, _ = self.vfs_parts()
        events = [start(sha), ntdll(), entry(178, "0x140001000")]
        events += ([vfs] if variant == "before" else []) + [cpw, create, cpr]
        events += [vfs2] if variant == "after" else []
        end = create["seq"] + round_classify.PE32_CHILD_LINES
        events += [sc(end - 1, "NtTerminateProcess", [SELF, "0x0"]),
                   dict(seq=end, ev="process_exit", pid="0x1004", tid=TID, status="0x00000000")]
        row = self.run_case(sha, "malware", events, META_EXIT0)
        expected = "done" if variant == "before" else FakeChildTest.child_candidate
        self.assertEqual(row["candidate"], expected)
        if variant != "before":
            self.assertEqual(row["end_seq"], create["seq"])

    def test_vfs_fake_write(self):
        """가상 파일 한도 유무와 자식 거절 전후의 순서 경계를 확인한다."""
        # r19 36ab5766b676 seq 7292864 → 7378927 · 8096545 · 05 374 ⑪ [추측] 도구 규칙
        for meta in (META_LOG, META_TIME):
            for present in (True, False):
                with self.subTest(meta=meta, present=present):
                    self.check_vfs_limit(meta, present)
        for variant in ("before", "none", "after"):
            with self.subTest(variant=variant):
                self.check_vfs_end(variant)


class RunasDumpTest(CaseTest):
    """ShellExecuteW runas 실패 끝과 덤프에 있는 exe 를 없다 한 CreateProcess 끝을 확인한다."""

    materials = {
        # r19 b3a62167e174 seq 2103 · 2104 · 10159 · 10254 · 10439 · 10440 · 05 374 ⑩ [추측] 도구 규칙
        "b3a62167e174": r'''{"sha":"b3a62167e174ed814d3d2c5e3b41e07c5844e4cdd9347f8394280941318fb467","set":"malware",
"events":[
{"seq":2103,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteW","to":"0x7ffafa6c1410","caller":"exe","callee":"sys","from":"0x7ff61a37fde9","from_mod":"b3a62167e174ed814d3d2c5e3b41e07c5844e4cdd9347f8394280941318fb467.exe","args":["0x0","0x37f4f75501f0","0x37f4f75d2000","0x0","0x0","0x1","0x7ff61a391b8d","0x7ff61a37fd60"],"texts":{"lpOperation":"runas","lpFile":"C:\\Users\\acl11\\Desktop\\b3a62167e174ed814d3d2c5e3b41e07c5844e4cdd9347f8394280941318fb467.exe"}},
{"seq":2104,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"Windows.Storage.dll!ShellExecuteW","to":"0x7ffaf9dc02d0","chain":2103,"caller":"exe","callee":"sys","from":"0x7ff61a37fde9","from_mod":"b3a62167e174ed814d3d2c5e3b41e07c5844e4cdd9347f8394280941318fb467.exe","args":["0x0","0x37f4f75501f0","0x37f4f75d2000","0x0","0x0","0x1","0x7ff61a391b8d","0x7ff61a37fd60"]},
{"seq":10159,"ev":"syscall","pid":"0x1004","tid":"0x102c","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x564","0x0","0x25996e749a0","0x25996e76e18","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x2","rpc_status":"0x6f7"}},
{"seq":10254,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":2103,"fn":"SHELL32.dll!ShellExecuteW","rax":"0x5"},
{"seq":10439,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffc40","0x7fbff758"],"status":"0x00000000","by":"team"},
{"seq":10440,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
],"diag":""}''',
        # r19 7b9778ed8559 seq 639 · 640 · 642 · 647 · 648 · 05 374 ⑫ [추측] 도구 규칙
        "7b9778ed8559": r'''{"sha":"7b9778ed8559d714a26fc42c12a297658c8441ee790377944caa7d2d2eee06a1","set":"malware",
"events":[
{"seq":639,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!CreateProcessA","to":"0x7ffafb5d4b50","import":"KERNEL32.dll!CreateProcessA","caller":"exe","callee":"sys","from":"0x7ff61a3a8488","from_mod":"7b9778ed8559d714a26fc42c12a297658c8441ee790377944caa7d2d2eee06a1.exe","args":["0x0","0x7ff61a410058","0x0","0x0","0x0","0x44","0x0","0x0"],"texts":{"lpCommandLine":"C:\\Windows\\explorer.exe"}},
{"seq":640,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1562","num":"0x3d","name":"NtQueryAttributesFile","args":["0x7fbfca00","0x7fbfca30","0x0","0x0"],"obj_root":"0x0","obj_name":"\\??\\C:\\Windows\\explorer.exe","obj_attr":"0x40","status":"0xc0000034","by":"team"},
{"seq":642,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":639,"fn":"kernel32.dll!CreateProcessA","rax":"0x0"},
{"seq":647,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x568","0x7fbfe9f0"],"status":"0x00000000","by":"team"},
{"seq":648,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
],"diag":""}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named

    def check_runas_w(self, variant):
        """ShellExecuteW · A 반환값 32 경계와 lpOperation 을 바꾼다."""
        material = self.material("b3a62167e174")
        events = material[2]
        call, ret = self.event_named(events, "api_call"), self.event_named(events, "api_ret")
        fault = next(event for event in events if round_classify.rpc_fault(event))
        end = self.event_named(events, "process_exit")["seq"]
        if variant == "open":
            call["texts"]["lpOperation"] = "open"
        elif variant == "A":
            call["fn"] = ret["fn"] = "SHELL32.dll!ShellExecuteA"
        elif variant is not None:
            ret["rax"] = hex(round_classify.SHELL_EXECUTE_FAIL_MAX + (variant == "over"))
        failed = variant not in ("open", "over")
        candidate = "exit → syscall_fail → NtAlpcSendWaitReceivePort → runas_fail" if failed else "done"
        row = self.check_exc_text(material, candidate, fault["seq"] if failed else end)
        if failed:
            for text in (f'{call["fn"].rsplit("!", 1)[1]} runas seq {call["seq"]}',
                         f'rpc_status {fault["svc"]["rpc_status"]} seq {fault["seq"]}', f'(스레드 {fault["tid"]})',
                         f'rax {ret["rax"]} seq {ret["seq"]}', f'{end - ret["seq"]} 줄 뒤 끝'):
                self.assertIn(text, row["note"])

    def test_runas_shell_execute_w(self):
        """맨 위 ShellExecuteW 의 runas 가 32 이하를 돌려주고 곧 끝나면 부름 안 fault 를 원인으로 쓴다."""
        # r19 b3a62167e174 seq 2103 → 10159 → 10254 → 10440 · 05 374 ⑩ [추측] 도구 규칙
        for variant in (None, "A", "max", "over", "open"):
            with self.subTest(variant=variant):
                self.check_runas_w(variant)

    def check_create_missing(self, variant):
        """임시 덤프 뿌리의 exe 유무 · 반환값 · 끝 거리를 바꾼다."""
        self.setUp()
        sha, group, events, diag = self.material("7b9778ed8559")
        call, query = self.event_named(events, "api_call"), self.event_named(events, "NtQueryAttributesFile")
        ret = self.event_named(events, "api_ret")
        if variant != "absent":
            self.write(self.dump_root, "explorer.exe", b"")
        if variant == "rax":
            ret["rax"] = "0x1"
        elif variant in ("edge", "far"):
            for offset, event in enumerate(events[-3:], -1):
                event["seq"] = ret["seq"] + round_classify.CREATE_MISSING_END_LINES + (variant == "far") + offset
        end = self.event_named(events, "process_exit")["seq"]
        with mock.patch.object(round_classify, "DUMP_INDEX", round_classify.build_dump_index(self.dump_root)):
            row = self.run_case(sha, group, events, META_EXIT0, diag=diag)
        matched = variant in (None, "edge")
        self.assertEqual(row["candidate"],
                         "exit → syscall_fail → NtQueryAttributesFile → dump_missing" if matched else "done")
        self.assertEqual(row["end_seq"], query["seq"] if matched else end)
        self.assertEqual(row["dump_missing"], 0 if variant == "absent" else 1)
        if matched:
            child, raw = ("\\".join(value.split("\\")[-2:])
                          for value in (call["texts"]["lpCommandLine"], query["obj_name"]))
            for piece in (f'{call["fn"].rsplit("!", 1)[1]} "{child}" seq {call["seq"]}',
                          f'{query["name"]} {raw} {query["status"]} seq {query["seq"]} (덤프엔 있음)',
                          f'rax 0 seq {ret["seq"]}', f'{end - ret["seq"]} 줄 뒤 끝'):
                self.assertIn(piece, row["note"])
            self.assertLessEqual(len(row["note"]), round_classify.NOTE_LIMIT)

    def test_create_process_dump_missing(self):
        """덤프에 있는 exe 를 없다 듣고 CreateProcessA 가 0 을 돌려준 뒤 곧 끝나면 그 줄을 원인으로 쓴다."""
        # r19 7b9778ed8559 seq 639 → 640 → 642 → 648 · 05 374 ⑫ [추측] 도구 규칙
        for variant in (None, "absent", "rax", "edge", "far"):
            with self.subTest(variant=variant):
                self.check_create_missing(variant)


class NetWallTest(CaseTest):
    """망과 RPC 끝의 근거와 경계값을 확인한다."""

    materials = {
        # r20 038cc0421ef5 seq 82295 → 82814 → 82928 · 05 385 ① [추측] 도구 규칙
        "038cc0421ef5": r'''{"sha":"038cc0421ef5641c0565b39f51a4ce2bb768fa8190da3971c785e292c2f704d2","set":"malware",
"events":[
{"seq":82295,"ev":"api_call","pid":"0x1004","tid":"0x1020","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa658580","caller":"anon","callee":"sys","from":"0x5e002523d","args":["0x25996e37cf0","0x0","0x0","0x7fbff238","0x190","0x190","0x0","0x0"]}
,
{"seq":82814,"ev":"syscall","pid":"0x1004","tid":"0x1020","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x2c4","0x20000","0x25996e4b900","0x25996e56298","0x25996e4b900","0x7effc908","0x25996e56298","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0x4f32adc8","proc":"0x0","reply":"0x3"}}
,
{"seq":82928,"ev":"api_ret","pid":"0x1004","tid":"0x1020","call":82295,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
],"diag":""}''',
        # r20 03bfcbc06625 seq 38998 → 39452 → 1334697 · 05 385 ① [추측] 도구 규칙
        "03bfcbc06625": r'''{"sha":"03bfcbc06625166fcaf3cba8e60bfb90f90a4f4b331b8b9228b272023cf3ec9f","set":"malware",
"events":[
{"seq":38998,"ev":"api_call","pid":"0x1004","tid":"0x1020","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa498580","caller":"anon","callee":"sys","from":"0x70012b42b","args":["0x25996e3ae80","0x0","0x0","0x7fbff218","0x159","0x159","0x0","0x0"]}
,
{"seq":39449,"ev":"syscall","pid":"0x1004","tid":"0x1020","rip":"0x7ffafb7c1d32","num":"0x7c","name":"NtAlpcConnectPortEx","args":["0x25996e587a8","0x7effc390","0x7effc360","0x7effc3c0","0x20000","0x25996e385d0","0x0","0x0","0x0","0x7effc410","0x0"],"obj_root":"0x0","obj_name":"\\RPC Control\\lsasspirpc","obj_attr":"0x0","status":"0x00000000","by":"team","out":{"PortHandle":"0x2b4"},"svc":{"accept":"0x1"}}
,
{"seq":39452,"ev":"syscall","pid":"0x1004","tid":"0x1020","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x2b4","0x20000","0x25996e4e150","0x25996e584e8","0x25996e4e150","0x7effc9a8","0x25996e584e8","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0x4f32adc8","proc":"0x0","reply":"0x3"}}
,
{"seq":39569,"ev":"api_ret","pid":"0x1004","tid":"0x1020","call":38998,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":1334319,"ev":"api_call","pid":"0x1004","tid":"0x33c4","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa498580","caller":"anon","callee":"sys","from":"0x70012b42b","args":["0x25996e885d0","0x0","0x0","0x7fbff218","0x159","0x159","0x0","0x0"]}
,
{"seq":1334585,"ev":"api_ret","pid":"0x1004","tid":"0x33c4","call":1334319,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":1334696,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x289","0x28b"],"status":"0x00000000","by":"team"}
,
{"seq":1334697,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}
,
{"seq":1334698,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 05dadebaac31 seq 3506 → 3806 → 3815 → 4484 · 05 385 ③ ⑬ [추측] 도구 규칙
        "05dadebaac31": r'''{"sha":"05dadebaac31e9fd676f9572a75ad826bea393970d308e1dc169b8bbcf4a8aff","set":"malware",
"events":[
{"seq":3506,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c0de2","num":"0x1","name":"NtWorkerFactoryWorkerReady","args":["0x18","0x0","0x11","0x7f1ffea0"],"status":"0x00000000","by":"team"}
,
{"seq":3804,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f1ff500","0x100080","0x7f1ff588","0x7f1ff530","0x0","0x0","0x3","0x1","0x20040","0x0","0x0"],"obj_root":"0x0","obj_name":"\\??\\Nsi","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"FileHandle":"0x2d8"}}
,
{"seq":3806,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2d8","0x2dc","0x0","0x0","0x7f1ff6c0","0x7ffa0012000f","0x7f1ff6d0","0x68","0x7f1ff6d0","0x714200000068"],"status":"0x00000000","by":"team"}
,
{"seq":3815,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c1d12","num":"0x7b","name":"NtAlpcConnectPort","args":["0x25996e4fe08","0x7f1fe340","0x7f1fe350","0x7f1fe3b0","0x0","0x25996e28e60","0x0","0x0","0x0","0x7f1fe400","0x0"],"port_name":"\\RPC Control\\epmapper","status":"0x00000000","by":"team","out":{"PortHandle":"0x2e0"},"svc":{"accept":"0x1"}}
,
{"seq":3817,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c1f92","num":"0x8f","name":"NtAlpcSetInformation","args":["0x2e0","0x2","0x7f1fe358","0x10"],"status":"0x00000000","by":"team"}
,
{"seq":4484,"ev":"stop","pid":"0x1004","tid":"0x1018","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7f3ffbb8","waiters":[{"tid":"0x1008","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x304","0x0","0x0","0x25996e4fe10"],"deadline":false},{"tid":"0x101c","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x2dc","0x0","0x0","0x7fc0b000"],"deadline":false}]}
,
{"seq":4485,"ev":"run_end","pid":"0x1004","tid":"0x1018","exit":0}
],"diag":""}''',
        # r20 1adb3b5ba962 seq 42410 → 42533 → 42926 · 05 385 ① [추측] 도구 규칙
        "1adb3b5ba962": r'''{"sha":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016","set":"malware",
"events":[
{"seq":42410,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x2dc","0x20000","0x25996e5d920","0x25996e65f58","0x25996e5d920","0x7fbfe528","0x25996e65f58","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0x4f32adc8","proc":"0x0","reply":"0x3"}}
,
{"seq":42532,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!GetLastError","to":"0x7ffafb5a8640","caller":"exe","callee":"sys","from":"0x7ff61a478721","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e45ac0","0x25996e45aa0","0x25996d00d20","0x25996e3c9c0","0x1","0x7ff61a46da95","0x38","0x25996e45ac0"]}
,
{"seq":42533,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":42532,"fn":"kernel32.dll!GetLastError","rax":"0x80090305"}
,
{"seq":42646,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9798580","caller":"exe","callee":"sys","from":"0x7ff61a3f630f","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e5b3b0","0x0","0x0","0x0","0x25900000000","0x25900000000","0x0","0x7ff61a3e82d3"]}
,
{"seq":42903,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":42646,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":42926,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x7ff61a3979ce","rsp":"0x7fbff6d0","code":"0xc0000094","info":[],"first_chance":true}
,
{"seq":42991,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfe890","0x1","0x7fbfe820"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":43033,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000094","0x0","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":43034,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000094"}
,
{"seq":43035,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 24ebacb015c1 seq 48757 → 56894 → 58078 → 58295 · 05 385 ⑥ [추측] 도구 규칙
        "24ebacb015c1": r'''{"sha":"24ebacb015c19d6f4b40cda0a72eebdc4a7ef2390d81c3f7e2684230208e2c6d","set":"malware",
"events":[
{"seq":48757,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"SHELL32.dll!ShellExecuteExW","to":"0x7ffaf9c813f0","import":"SHELL32.dll!ShellExecuteExW","caller":"exe","callee":"sys","from":"0x7ff61a3744c5","from_mod":"24ebacb015c19d6f4b40cda0a72eebdc4a7ef2390d81c3f7e2684230208e2c6d.exe","args":["0x7fbfdc80","0x0","0x6","0x0","0x1","0x0","0x3d","0x7ffaf8cb64ec"],"texts":{"lpVerb":"runas","lpFile":"C:\\Users\\acl11\\Desktop\\24ebacb015c19d6f4b40cda0a72eebdc4a7ef2390d81c3f7e2684230208e2c6d.exe","lpParameters":"\/elev"}}
,
{"seq":56894,"ev":"syscall","pid":"0x1004","tid":"0x1084","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x5dc","0x0","0x25997c3a020","0x25997c3b758","0x0","0x0","0x0","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0xe1af8308","proc":"0x8","reply":"0x3"}}
,
{"seq":58078,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":48757,"fn":"SHELL32.dll!ShellExecuteExW","rax":"0x0"}
,
{"seq":58294,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbfd720","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":58295,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
],"diag":""}''',
        # r20 2db23dbabf20 seq 3917 → 3926 · 05 385 ③ [추측] 도구 규칙
        "2db23dbabf20": r'''{"sha":"2db23dbabf20814d496c61778c178ecf7a0da76f199f5476f45b4bbd650a4dd4","set":"malware",
"events":[
{"seq":3917,"ev":"syscall","pid":"0x1004","tid":"0x1024","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2e0","0x2e8","0x0","0x0","0x7efff6c0","0x7ffa0012000f","0x7efff6d0","0x68","0x7efff6d0","0x37fe00000068"],"status":"0x00000000","by":"team"}
,
{"seq":3926,"ev":"syscall","pid":"0x1004","tid":"0x1024","rip":"0x7ffafb7c1d12","num":"0x7b","name":"NtAlpcConnectPort","args":["0x25996e50f88","0x7effe340","0x7effe350","0x7effe3b0","0x0","0x25996e29110","0x0","0x0","0x0","0x7effe400","0x0"],"port_name":"\\RPC Control\\epmapper","status":"0x00000000","by":"team","out":{"PortHandle":"0x2ec"},"svc":{"accept":"0x1"}}
],"diag":""}''',
        # r20 4872aaaf95cb seq 6061 → 33006 → 33262 → 33646 · 05 385 ① [추측] 도구 규칙
        "4872aaaf95cb": r'''{"sha":"4872aaaf95cbe4e6cdab401914549f72da86dd485a3a708cd86af87bc47d229c","set":"malware",
"events":[
{"seq":6061,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x180","0x20000","0x25996e43680","0x25996e431c8","0x25996e43680","0x7fbfdec8","0x25996e431c8","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0x4f32adc8","proc":"0x0","reply":"0x3"}}
,
{"seq":33006,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9a08580","caller":"exe","callee":"sys","from":"0x7ff61a3a53a8","from_mod":"4872aaaf95cbe4e6cdab401914549f72da86dd485a3a708cd86af87bc47d229c.exe","args":["0x25996e53fa0","0x0","0x0","0x25996e58780","0x10c","0x10c","0x0","0x25996e1d8a0"]}
,
{"seq":33256,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0f62","num":"0xd","name":"NtSetInformationThread","args":["0xfffffffffffffffe","0xa","0x7fbfd420","0x4"],"status":"0x00000000","by":"default","team_reason":"unsupported_thread_info_class"}
,
{"seq":33262,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":33006,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":33645,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffd40","0x7ff61a38bd30"],"status":"0x00000000","by":"team"}
,
{"seq":33646,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}
,
{"seq":33647,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 ae6e815981ca seq 4905695 → 4905715 → 4908665 · 05 385 ⑧ [추측] 도구 규칙
        "ae6e815981ca": r'''{"sha":"ae6e815981ca4ef79e01a1bbaf3927bfc557192c288cb31436ffb9366ef03077","set":"malware",
"events":[
{"seq":4905695,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WS2_32.dll!getaddrinfo","to":"0x7ffaf9bac3a0","import":"WS2_32.dll!getaddrinfo","caller":"exe","callee":"sys","from":"0x14001d2df","from_mod":"ae6e815981ca4ef79e01a1bbaf3927bfc557192c288cb31436ffb9366ef03077.exe","args":["0x25996e3d410","0x25996e332d0","0x0","0x140093890","0x7ffaf8560000","0x7ffe0384","0x0","0x0"],"texts":{"pNodeName":"www.xmmtbxbackup2.com","pServiceName":"2404"}}
,
{"seq":4905699,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7fbfca90","0x3","0x7fbfcab8","0x7fbfca98","0x0","0x80","0x25900000003","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":4905715,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":4905695,"fn":"WS2_32.dll!getaddrinfo","rax":"0x2af9"}
,
{"seq":4908665,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x254","0x0","0x7fbfdc18","0x14"],"status":"0x00000102","by":"team"}
],"diag":""}''',
        # r20 f244c0520231 seq 1596 → 1930 → 2037 → 2214 · 05 385 ⑪ [추측] 도구 규칙
        "f244c0520231": r'''{"sha":"f244c0520231ec5a3fe6eff638cbbc80d778f4b33db88ab278634a7758e5c926","set":"malware",
"events":[
{"seq":1596,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffafae68580","import":"WINHTTP.dll!WinHttpSendRequest","caller":"exe","callee":"sys","from":"0x7ff61a37137a","from_mod":"f244c0520231ec5a3fe6eff638cbbc80d778f4b33db88ab278634a7758e5c926.exe","args":["0x25996e40b90","0x0","0x0","0x0","0x0","0x0","0x0","0x0"]}
,
{"seq":1930,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x26c","0x20000","0x25996e393e0","0x25996e59618","0x25996e393e0","0x7fbfde78","0x25996e59618","0x0"],"status":"0x00000000","by":"team","svc":{"iface":"0x4f32adc8","proc":"0x0","reply":"0x3"}}
,
{"seq":2037,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1596,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":2213,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xffffffff","0x7fbffdb0","0x7fbff8c8"],"status":"0x00000000","by":"team"}
,
{"seq":2214,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xffffffff"}
,
{"seq":2215,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named
    repeated = LogLoopTest.repeated
    limit_case = WindowEpmapperTest.limit_case
    time_case = GradeLoopTest.time_case
    waiting_tail = StuckRuleTest.waiting_tail
    send_candidate = "exit → syscall_fail → NtAlpcSendWaitReceivePort → winhttp_send_false → secpkg_not_found"

    def sspi_events(self, events):
        """연결 답과 마지막 send 반환을 사건에서 고른다."""
        reply = next(event for event in events if round_classify.sspi_reply(event) == 0)
        returns = [event for event in events if event["ev"] == "api_ret"
                   and round_classify.short_name(event["fn"]) == round_classify.SEND_REQUEST_CALL]
        return reply, returns[-1], len(returns)

    def proc_three(self, reply):
        """연결 바로 뒤 꾸러미 호출 답을 만든다."""
        return dict(reply, seq=reply["seq"] + 1, svc=dict(reply["svc"], proc="0x3"))

    def check_send_end(self, material, default=False):
        """선택한 send 부름과 근거 응답이 note 에 남는지 확인한다."""
        reply, ret, count = self.sspi_events(material[2])
        row = self.check_exc_text(material, self.send_candidate, reply["seq"])
        self.assertIn(f'WinHttpSendRequest seq {ret["call"]} rax 0 seq {ret["seq"]} (×{count})', row["note"])
        self.assertIn(f'lsasspirpc 프로시저 0 답 seq {reply["seq"]}', row["note"])
        gap = self.event_named(material[2], "process_exit")["seq"] - ret["seq"]
        self.assertIn("→ 끝 (" if default else f"{gap} 줄 뒤 끝", row["note"])

    def test_secpkg_send_exit(self):
        """SSPI 근거와 꾸러미 호출 유무, 끝 거리 300 줄 경계를 확인한다."""
        # r20 03bfcbc06625 seq 39452 → 1334585 → 1334697 · 05 385 ① [추측] 도구 규칙
        self.check_send_end(self.material("03bfcbc06625"))
        for variant in ("absent", "call", round_classify.SEND_END_LINES, round_classify.SEND_END_LINES + 1):
            material = self.material("03bfcbc06625")
            events = material[2]
            reply, ret, _ = self.sspi_events(events)
            if variant == "absent":
                events.remove(reply)
            elif variant == "call":
                events.append(self.proc_three(reply))
                events.sort(key=lambda event: event["seq"])
            else:
                for offset, event in enumerate(events[-3:], -1):
                    event["seq"] = ret["seq"] + variant + offset
            matched = variant == round_classify.SEND_END_LINES
            end = reply["seq"] if matched else self.event_named(events, "process_exit")["seq"]
            self.check_exc_text(material, self.send_candidate if matched else "done", end)

    def test_secpkg_done_near(self):
        """직전 send 뒤 종료를 SSPI 근거와 잇는다."""
        # r20 f244c0520231 seq 1930 → 2037 → 2214 · 05 385 ⑪ [추측] 도구 규칙
        self.check_send_end(self.material("f244c0520231"))

    def test_secpkg_send_default(self):
        """부름 안 기본 대답보다 SSPI 를 고르고 다른 스레드의 반환을 구별한다."""
        # r20 4872aaaf95cb seq 6061 → 33006 → 33262 · 05 385 ① [추측] 도구 규칙
        self.check_send_end(self.material("4872aaaf95cb"), default=True)
        material = self.material("4872aaaf95cb")
        reply, ret, _ = self.sspi_events(material[2])
        material[2].remove(reply)
        error = self.event_named(material[2], "NtSetInformationThread")
        self.check_exc_text(material, "exit → syscall_default → NtSetInformationThread", error["seq"])
        material = self.material("4872aaaf95cb")
        call = self.event_named(material[2], "api_call")
        material[2].extend([dict(call, seq=ret["seq"] + 1, tid="0x1020"),
                            dict(ret, seq=ret["seq"] + 2, call=ret["seq"] + 1, tid="0x1020")])
        material[2].sort(key=lambda event: event["seq"])
        row = self.check_exc_text(material, self.send_candidate, reply["seq"])
        self.assertIn(f'seq {call["seq"]} rax 0 seq {ret["seq"]}', row["note"])

    def test_secpkg_send_divide(self):
        """일정 거리 안의 나누기 예외에 꾸러미 오류를 붙인다."""
        # r20 1adb3b5ba962 seq 42410 → 42533 → 42903 → 42926 · 05 385 ① [추측] 도구 규칙
        material = self.material("1adb3b5ba962")
        reply, ret, _ = self.sspi_events(material[2])
        fault = self.event_named(material[2], "exception")
        error = next(event for event in material[2] if event.get("rax") == "0x80090305")
        base = "entry → cpu_exception → UC_ERR_EXCEPTION"
        row = self.check_exc_text(material, base + " → winhttp_send_false → secpkg_not_found", fault["seq"])
        for text in (f'GetLastError 0x80090305 seq {error["seq"]}',
                     f'lsasspirpc 프로시저 0 답 seq {reply["seq"]}',
                     f'{fault["seq"] - ret["seq"]} 줄 뒤 #DE'):
            self.assertIn(text, row["note"])
        material[2].remove(reply)
        self.check_exc_text(material, base, fault["seq"])

    def test_secpkg_send_loop(self):
        """send 반복 횟수 문턱과 꾸러미 호출 뒤 해제를 확인한다."""
        # r20 038cc0421ef5 seq 82295 → 82814 → 82928 · 05 385 ① [추측] 도구 규칙
        cycle = json.loads(self.materials["038cc0421ef5"])["events"]
        minimum = round_classify.SEND_LOOP_MIN
        for count, called in ((minimum, False), (minimum - 1, False), (minimum, True)):
            self.setUp()
            events = self.repeated("038cc0421ef5", cycle, count=count)
            reply, ret, _ = self.sspi_events(events)
            if called:
                events.append(self.proc_three(reply))
                events.sort(key=lambda event: event["seq"])
            row = self.limit_case("038cc0421ef5", events)
            if count == minimum and not called:
                expected = self.send_candidate.replace("exit → syscall_fail", "entry → time_limit")
                self.assertEqual(row["candidate"], expected)
                self.assertIn(f'WinHttpSendRequest FALSE ×{count} (마지막 seq {ret["seq"]})', row["note"])
                self.assertIn(f'프로시저 0 답 seq {reply["seq"]}', row["note"])
            else:
                self.assertNotIn("secpkg_not_found", row["candidate"])

    def test_nsi_epm_deadlock(self):
        """같은 스레드 전송은 막힘을 지우고 다른 일꾼은 공장별로 센다."""
        # r20 05dadebaac31 seq 3506 → 3806 → 3815 → 4484 · 05 385 ③ ⑬ [추측] 도구 규칙
        for variant in ("base", "send", "worker"):
            material = self.material("05dadebaac31")
            events = material[2]
            connect = self.event_named(events, "NtAlpcConnectPort")
            ioctl = self.event_named(events, "NtDeviceIoControlFile")
            ready = self.event_named(events, "NtWorkerFactoryWorkerReady")
            if variant == "send":
                events.append(sc(connect["seq"] + 3, "NtAlpcSendWaitReceivePort", [], tid="0x101c"))
            if variant == "worker":
                events.append(dict(ready, seq=connect["seq"] + 5, tid="0x1020"))
            events.sort(key=lambda event: event["seq"])
            base = "entry → deadlock → NtWaitForSingleObject"
            row = self.check_exc_text(material, base + ("" if variant == "send" else " → nsi_notify_rpc"),
                                      self.event_named(events, "stop")["seq"])
            if variant != "send":
                self.assertIn("막힌 스레드 0x101c (공장 0x18 일꾼)", row["note"])
                self.assertIn(f'Nsi 0x12000f seq {ioctl["seq"]} → epmapper 연결 seq {connect["seq"]}', row["note"])
                self.assertIn(f'새 일꾼 {int(variant == "worker")}', row["note"])

    def test_nsi_epm_time(self):
        """조용한 줄 수가 문턱을 넘을 때만 알림 스레드를 고른다."""
        # r20 2db23dbabf20 seq 3917 → 3926 · 05 385 ③ [추측] 도구 규칙
        data = json.loads(self.materials["2db23dbabf20"])
        for offset in (1, 0):
            self.setUp()
            last = data["events"][-1]["seq"] + round_classify.STUCK_QUIET_LINES + offset
            events = [start(data["sha"]), ntdll(), entry(7, "0x140001000")]
            row = self.time_case(data["sha"], events + data["events"] + self.waiting_tail(last))
            if offset:
                self.assertEqual(row["candidate"], "entry → time_limit → NtWaitForSingleObject → nsi_notify_rpc")
                self.assertIn("막힌 스레드 0x1024 (풀 일꾼 아님)", row["note"])
            else:
                self.assertNotIn("nsi_notify_rpc", row["candidate"])

    def test_runas_ept_map_reply(self):
        """runas 안 다른 스레드의 ept_map 답을 근거로 삼는다."""
        # r20 24ebacb015c1 seq 48757 → 56894 → 58078 → 58295 · 05 385 ⑥ [추측] 도구 규칙
        material = self.material("24ebacb015c1")
        events = material[2]
        reply = next(event for event in events if round_classify.ept_map_reply(event))
        call, ret = self.event_named(events, "api_call"), self.event_named(events, "api_ret")
        end = self.event_named(events, "process_exit")
        expected = "exit → syscall_fail → NtAlpcSendWaitReceivePort → runas_fail"
        row = self.check_exc_text(material, expected, reply["seq"])
        for text in (f'ShellExecuteExW runas seq {call["seq"]}',
                     f'ept_map 답 seq {reply["seq"]} (스레드 0x1084', f'rax 0 seq {ret["seq"]}',
                     f'{end["seq"] - ret["seq"]} 줄 뒤 끝'):
            self.assertIn(text, row["note"])
        events.remove(reply)
        self.setUp()
        row = self.run_case(material[0], material[1], events, META_EXIT0)
        self.assertNotIn("runas_fail", row["candidate"])

    def test_dns_retry_loop(self):
        """이름 풀기 실패의 반복 횟수 경계를 확인한다."""
        # r20 ae6e815981ca seq 4905695 → 4905715 · 05 385 ⑧ [추측] 도구 규칙
        data = json.loads(self.materials["ae6e815981ca"])
        for count in (round_classify.LOOP_DNS_MIN, round_classify.LOOP_DNS_MIN - 1):
            self.setUp()
            events = self.repeated("ae6e815981ca", data["events"][:3], count=count)
            padding = [dict(data["events"][-1], seq=4900000 + i) for i in range(round_classify.NET_TAIL_LINES)]
            events[3:3] = padding
            row = self.limit_case("ae6e815981ca", events)
            if count == round_classify.LOOP_DNS_MIN:
                self.assertEqual(row["candidate"], "entry → time_limit → getaddrinfo → connect_offline_retry")
                self.assertIn(f"이름 풀기 0x2af9 {count}", row["note"])
            else:
                self.assertNotIn("connect_offline_retry", row["candidate"])


class GuiChildTest(CaseTest):
    """창·자식·끝 글·WoW64 끝의 근거와 거리 경계를 확인한다."""

    materials = {
        # r20 0001b8a39139 seq 8 → 139 → 297 → 519 → 648 → 657 → 658 → 659 → 660 · 05 385 ⑩ [추측] 도구 규칙
        "0001b8a39139": r'''{"sha":"0001b8a39139c3959dcf14051910801a2ded158932a244b13b351d32177a25cb","set":"malware_x86",
"events":[
{"seq":8,"ev":"image_map","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SysWOW64\\ntdll.dll","base":"0x4b280000","size":"0x1bf000"}
,
{"seq":139,"ev":"phase","pid":"0x1004","tid":"0x1008","fn":"LdrpInitializeProcess","status":"0x00000000"}
,
{"seq":297,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"NtMapViewOfSection","name":"KERNEL32.DLL","path":"C:\\WINDOWS\\SysWOW64\\KERNEL32.DLL","base":"0x10000000","size":"0xf0000"}
,
{"seq":519,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"NtMapViewOfSection","name":"KERNELBASE.dll","path":"C:\\WINDOWS\\SysWOW64\\KERNELBASE.dll","base":"0x7f6e0000","size":"0x2da000"}
,
{"seq":648,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c14a2","num":"0x37","name":"NtOpenSection","args":["0x7fbfe380","0x4","0x7fbfe3f8","0x0"],"obj_root":"0x0","obj_name":"\\Sessions\\1\\Windows\\SharedSection","obj_attr":"0x40","status":"0xc000003a","by":"team"}
,
{"seq":657,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xc0000145","0x1","0x0","0x7fbfee50","0x1","0x7fbbfc80"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":658,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffc1f81","num":"0x7002c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000142","0x206","0x4b2fb2fc"],"status":"0x00000000","by":"team"}
,
{"seq":659,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000142"}
,
{"seq":660,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 001ed28bb197 seq 5555 → 5556 → 5693 → 5699 → 5890 → 6018 · 05 385 ④ [추측] 도구 규칙
        "001ed28bb197": r'''{"sha":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3","set":"malware",
"events":[
{"seq":5555,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!GetDlgItem","to":"0x7ffafa655ae0","import":"USER32.dll!GetDlgItem","caller":"exe","callee":"sys","from":"0x7ff61a3925f1","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x68","0x7fbf22f0","0x800","0x7ff61a3ae9e0","0x0","0x0","0x0"]}
,
{"seq":5556,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":5555,"fn":"user32.dll!GetDlgItem","rax":"0x0"}
,
{"seq":5693,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!MessageBoxW","to":"0x7ffafa69ed90","caller":"exe","callee":"sys","from":"0x7ff61a392a19","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x7fbf32f0","0x7ff61a3c1d60","0x30","0x7ff61a3c1560","0x0","0x0","0x0"],"texts":{"lpText":"\"\"\nfolder is not accessible","lpCaption":"Error"}}
,
{"seq":5699,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":5693,"fn":"user32.dll!MessageBoxW","rax":"0x0"}
,
{"seq":5719,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!EndDialog","to":"0x7ffafa6619e0","import":"USER32.dll!EndDialog","caller":"exe","callee":"sys","from":"0x7ff61a3925c7","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x0","0x7fbf0db8","0x0","0x7ff61a3c1560","0x0","0x0","0x0"]}
,
{"seq":5720,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa6116e2","num":"0x1021","name":"NtUserSetWindowPos","args":["0x10021","0x0","0x0","0x0","0x0","0x0","0x97"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"}
,
{"seq":5721,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa611462","num":"0x100d","name":"NtUserPostMessage","args":["0x10021","0x0","0x0","0x0"],"status":"0x00000001","by":"team"}
,
{"seq":5722,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":5719,"fn":"user32.dll!EndDialog","rax":"0x1"}
,
{"seq":5798,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ole32.dll!OleUninitialize","to":"0x7ffaf9c8a160","caller":"exe","callee":"sys","from":"0x7ff61a39569d","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x7ffafb7c0fa4","0x0","0x7fbffcf8","0x0","0x0","0x1","0x100000000000","0x0"]}
,
{"seq":5800,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa612862","num":"0x10ad","name":"NtUserUnregisterClass","args":["0x7fbff950","0x7ffafab10000","0x7fbff978","0x0"],"status":"0x00000001","by":"team"}
,
{"seq":5812,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":5798,"fn":"ole32.dll!OleUninitialize","rax":"0x0"}
,
{"seq":5890,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":6016,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbffdb0","0x7fbff8c8"],"status":"0x00000000","by":"team"}
,
{"seq":6017,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}
,
{"seq":6018,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 06f39b7745fc seq 1800 → 1801 · 05 385 ② [추측] 도구 규칙
        "06f39b7745fc": r'''{"sha":"06f39b7745fc370b817fc6f4ba226ac2f39994bf7da7296a99feb68d730ed174","set":"malware",
"events":[
{"seq":1800,"ev":"stop","pid":"0x1004","tid":"0x1018","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7f9ffbb8","waiters":[{"tid":"0x1008","rip":"0x7ffafade1402","num":"0x100a","name":"NtUserWaitMessage","args":["0x25996f52420","0x25996f84200","0x7fc01000","0x7fff"],"deadline":false}]}
,
{"seq":1801,"ev":"run_end","pid":"0x1004","tid":"0x1018","exit":0}
],"diag":""}''',
        # r20 0b3c09f4cc67 seq 5077 → 19282 → 46226 → 46231 · 05 385 ⑤ [추측] 도구 규칙
        "0b3c09f4cc67": r'''{"sha":"0b3c09f4cc67e07536c9c77900edf5905e81d1747931c5983e84ce233f35c164","set":"malware",
"events":[
{"seq":2437,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"cmstp.exe","path":"C:\\Windows\\System32\\cmstp.exe","base":"0x7ff61a370000","size":"0x1e000","target":{"pid":"0x1020"}}
,
{"seq":2438,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000","target":{"pid":"0x1020"}}
,
{"seq":3139,"ev":"entry","pid":"0x1020","tid":"0x1024","addr":"0x7ff61a371140"}
,
{"seq":5077,"ev":"syscall","pid":"0x1020","tid":"0x1024","rip":"0x7ffafaa320a2","num":"0x106f","name":"NtUserCreateWindowEx","args":["0x0","0xc000","0xc000","0x7fbfb8e0","0x88000000","0x7ffa80000000","0x7ffa80000000","0x7ffa80000000","0x80000000","0xfffffffffffffffd","0x0","0x7ffafabb0000","0x0","0x25900000000","0x7ffa40000a00","0x7ffa00000000","0x0"],"status":"0x00010010","by":"team"}
,
{"seq":19282,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaa31fa2","num":"0x1067","name":"NtUserFindWindowEx","args":["0x0","0x0","0x7fbffd20","0x7fbffd00","0x7ff600000000"],"status":"0x00000000","by":"default","team_reason":"gui_find_window_unverified"}
,
{"seq":46225,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffc40","0x7fbff758"],"status":"0x00000000","by":"team"}
,
{"seq":46226,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":46231,"ev":"stop","pid":"0x1020","tid":"0x1030","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7fa7fbb8","waiters":[{"tid":"0x1024","rip":"0x7ffafaa31402","num":"0x100a","name":"NtUserWaitMessage","args":["0x25996f62420","0x25996fd4200","0x7fc01000","0x7fff"],"deadline":false}]}
,
{"seq":46232,"ev":"run_end","pid":"0x1020","tid":"0x1030","exit":0}
],"diag":""}''',
        # r20 124851e0082f seq 194512 → 194659 → 200027 · 05 385 ⑦a [추측] 도구 규칙
        "124851e0082f": r'''{"sha":"124851e0082f9d38942824a0a349c8391fa2d1717eacffbd58e48ac6673d680f","set":"malware",
"events":[
{"seq":102461,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"124851e0082f9d38942824a0a349c8391fa2d1717eacffbd58e48ac6673d680f.exe","path":"C:\\Users\\acl11\\Desktop\\124851e0082f9d38942824a0a349c8391fa2d1717eacffbd58e48ac6673d680f.exe","base":"0x7ff61a370000","size":"0x56000","target":{"pid":"0x1014"}}
,
{"seq":102462,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000","target":{"pid":"0x1014"}}
,
{"seq":102466,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbf7978","0x7fbf7a18","0x2000000","0x2000000","0x7fbf8130","0x0","0x25900000204","0x1","0x25996e32d20","0x7fbf7db0","0x7fbf8800"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0xd0","ThreadHandle":"0xcc"},"child":{"pid":"0x1014","tid":"0x1018","image_path":"C:\\Users\\acl11\\Desktop\\124851e0082f9d38942824a0a349c8391fa2d1717eacffbd58e48ac6673d680f.exe","command_line":"124851e0082f9d38942824a0a349c8391fa2d1717eacffbd58e48ac6673d680f.exe"}}
,
{"seq":102981,"ev":"entry","pid":"0x1014","tid":"0x1018","addr":"0x7ff61a37b7d0"}
,
{"seq":194511,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c3ab2","num":"0x168","name":"NtQuerySecurityObject","args":["0x13c","0x7","0x0","0x0","0x7fbf8020"],"status":"0x00000000","by":"default","team_reason":"resource_security_storage_unverified"}
,
{"seq":194512,"ev":"exception","pid":"0x1014","tid":"0x1018","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ffafb74bec0","rsp":"0x7fbf7f98","code":"0xc0000005","info":["0x0","0x0"],"first_chance":true,"mem":{"addr":"0x0","state":"free"}}
,
{"seq":194658,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000005","0x0","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":194659,"ev":"process_exit","pid":"0x1014","tid":"0x1018","status":"0xc0000005"}
,
{"seq":200026,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000005","0x7fbffd80","0x7fbff898"],"status":"0x00000000","by":"team"}
,
{"seq":200027,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000005"}
,
{"seq":200028,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 149a736ef944 seq 2472 → 2473 → 2474 · 05 385 ⑦c [추측] 도구 규칙
        "149a736ef944": r'''{"sha":"149a736ef944f0bd8510cda9d1347fd6026230e040526382fdd9856a28d0a589","set":"malware",
"events":[
{"seq":2472,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xffffffff","0x7fbffd80","0x7fbff898"],"status":"0x00000000","by":"team"}
,
{"seq":2473,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xffffffff"}
,
{"seq":2474,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":"2026-11-27 08:54:30.296 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=93 text=[4100] Failed to extract Crypto\\x5cCipher\\x5c_ARC4.pyd: decompression resulted in return code -3!\\x0d\\x0a\n"}''',
        # r20 20c254004f8a seq 13877 → 13878 → 13879 · 05 385 ⑦c [추측] 도구 규칙
        "20c254004f8a": r'''{"sha":"20c254004f8a500948dd3d12224c0722d5b5b797bba8154d92d8d0ec2e5f622b","set":"malware",
"events":[
{"seq":13877,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x5b4","0x7fbffdd0","0x1400f5d80"],"status":"0x00000000","by":"team"}
,
{"seq":13878,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x000005b4"}
,
{"seq":13879,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":"2026-11-27 08:54:57.912 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=128 text=[0101/024940.016:ERROR:chrome\\x5cwindows_services\\x5cservice_program\\x5cservice.cc:230] Failed to connect to the service control manager:\n2026-11-27 08:54:58.031 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=128 size=70 text= \\xeb\\xa7\\x8c\\xeb\\xa3\\x8c \\xea\\xb8\\xb0\\xea\\xb0\\x84\\xec\\x9d\\xb4 \\xec\\xa7\\x80\\xeb\\x82\\x98\\xec\\x84\\x9c \\xec\\x9e\\x91\\xec\\x97\\x85\\xec\\x9d\\xb4 \\xeb\\xb0\\x98\\xed\\x99\\x98\\xeb\\x90\\x98\\xec\\x97\\x88\\xec\\x8a\\xb5\\xeb\\x8b\\x88\\xeb\\x8b\\xa4. (0x5B4)\\x0d\\x0a\n"}''',
        # r20 28ccde0f292a seq 760 → 765 → 774 → 777 → 837 → 838 → 839 · 05 385 ⑦b [추측] 도구 규칙
        "28ccde0f292a": r'''{"sha":"28ccde0f292a708f10465d72d4836a983acc5e8445ae630737a05e2407e5d5c4","set":"malware",
"events":[
{"seq":760,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff61e8deb72","num":"0xab","name":"NtCreateDebugObject","args":["0x7fbff5e0","0x8","0x7fbff910","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":765,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff61ecdf10c","num":"0x10","name":"NtQueryObject","args":["0x178","0x2","0x25996e2dde0","0x80","0x25996e2dde8"],"status":"0x00000000","by":"default","team_reason":"overlapping_outputs"}
,
{"seq":774,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0x50000018","0x4","0x3","0x7fbfe998","0x0","0x7fbff428"],"param_strs":["A debugger has been found running in your system.\nPlease, unload it from memory and restart your program.","28ccde0f292a708f10465d72d4836a983acc5e8445ae630737a05e2407e5d5c4.exe"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":777,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0xdeadc0de","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":837,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xdeadc0de","0x7fbfe530","0x7fc01290"],"status":"0x00000000","by":"team"}
,
{"seq":838,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xdeadc0de"}
,
{"seq":839,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r20 30438ad34a3f seq 2619 → 2620 · 05 385 ⑫ [추측] 도구 규칙
        "30438ad34a3f": r'''{"sha":"30438ad34a3f3a4c0d8ca14cee517eee0f2465a027c2f806c91d262283a2bff9","set":"malware",
"events":[
{"seq":1919,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"RuntimeBridge.exe","path":"C:\\Users\\acl11\\AppData\\Local\\Microsoft\\Windows\\NetworkTiles\\RuntimeBridge.exe","base":"0x7ff61a370000","size":"0x6a8000","target":{"pid":"0x1014"}}
,
{"seq":1920,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000","target":{"pid":"0x1014"}}
,
{"seq":2417,"ev":"entry","pid":"0x1014","tid":"0x1018","addr":"0x7ff61a3714b0"}
,
{"seq":2603,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffd10","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":2604,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":2618,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c0fe2","num":"0x11","name":"NtQueryInformationFile","args":["0x94","0x7fbfe590","0x7fbfe5d0","0x28","0x4"],"status":"0x00000000","by":"team"}
,
{"seq":2619,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c3ab2","num":"0x168","name":"NtQuerySecurityObject","args":["0x94","0x7","0x0","0x0","0x7fbfe550"],"status":"0x00000000","by":"default","team_reason":"resource_security_storage_unverified"}
,
{"seq":2620,"ev":"exception","pid":"0x1014","tid":"0x1018","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ffafb74bec0","rsp":"0x7fbfe4c8","code":"0xc0000005","info":["0x0","0x0"],"first_chance":true,"mem":{"addr":"0x0","state":"free"}}
,
{"seq":2713,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfd690","0x1","0x7fbfd620"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":2715,"ev":"syscall","pid":"0x1014","tid":"0x1018","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xc0000005","0x0","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":2716,"ev":"process_exit","pid":"0x1014","tid":"0x1018","status":"0xc0000005"}
,
{"seq":2717,"ev":"run_end","pid":"0x1014","tid":"0x1018","exit":0}
],"diag":""}''',
        # r20 56768dc2486a seq 30895 → 30896 → 31059 → 31090 → 31091 → 31092 · 05 385 ⑨ [추측] 도구 규칙
        "56768dc2486a": r'''{"sha":"56768dc2486a0eadfb82e3df6436434d1b6502d542fe6c41e2b52aae948b140f","set":"malware",
"events":[
{"seq":30895,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"gdiplus.dll!GdipCreateFromHDC","to":"0x7ffaf67de3c0","caller":"anon","callee":"sys","from":"0x7ffa99d2157f","args":["0x21000","0x7fbfeb88","0x7ffa99d2157f","0x64","0x7ffaf957e220","0x7c29443ea2b5","0x7ffaf96178b0","0x7fbff348"]}
,
{"seq":30896,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":30895,"fn":"gdiplus.dll!GdipCreateFromHDC","rax":"0x3"}
,
{"seq":31059,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfd8d0","0x1","0x7fbfd860"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":31090,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0xe0434352","0x0","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":31091,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xe0434352"}
,
{"seq":31092,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":"2026-11-27 07:14:39.818 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=error offset=0 size=43 text=\\x0a\\xc3\\xb3\\xb8\\xae\\xb5\\xc7\\xc1\\xf6 \\xbe\\xca\\xc0\\xba \\xbf\\xb9\\xbf\\xdc: OutOfMemoryException.\\x0a\n"}''',
        # r20 ac384387b729 seq 152170 → 152171 → 152172 · 05 385 ⑦c [추측] 도구 규칙
        "ac384387b729": r'''{"sha":"ac384387b72948eab61a99f5470a9c126e63db698f3a7e0779879ec891c55533","set":"malware",
"events":[
{"seq":152170,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffe00","0x7ff61a910810"],"status":"0x00000000","by":"team"}
,
{"seq":152171,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":152172,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":"2026-11-27 06:46:47.474 [p0003|t0003|e2] INFO  pe_emulator - ParentStandardText stream=output offset=0 size=64 text=[+] Persistence set via registry.\\x0d\\x0a[-] Explorer.exe not found.\\x0d\\x0a\n"}''',
        # r20 b87a3e0f5fa8 seq 20187 → 20444 → 20640 · 05 385 ⑤ [추측] 도구 규칙
        "b87a3e0f5fa8": r'''{"sha":"b87a3e0f5fa89f216c26edc4a00f678d7aa80e06c0c9fa497277aa2621449135","set":"malware",
"events":[
{"seq":14981,"ev":"image_map","pid":"0x1004","tid":"0x1014","fn":"MmMapViewOfSectionEx","name":"cmstp.exe","path":"C:\\Windows\\System32\\cmstp.exe","base":"0x7ff61a370000","size":"0x1e000","target":{"pid":"0x1024"}}
,
{"seq":14982,"ev":"image_map","pid":"0x1004","tid":"0x1014","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000","target":{"pid":"0x1024"}}
,
{"seq":14986,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7f8fcb58","0x7f8fcbf8","0x2000000","0x2000000","0x0","0x0","0x0","0x1","0x25996e6bbe0","0x7f8fcf90","0x7f8fd9e0"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0x608","ThreadHandle":"0x604"},"child":{"pid":"0x1024","tid":"0x1028","image_path":"C:\\Windows\\System32\\cmstp.exe","command_line":"\"C:\\Windows\\System32\\cmstp.exe\" \/au \"C:\\Users\\acl11\\AppData\\Local\\Temp\\tmp.ini\""}}
,
{"seq":15868,"ev":"entry","pid":"0x1024","tid":"0x1028","addr":"0x7ff61a371140"}
,
{"seq":20187,"ev":"syscall","pid":"0x1024","tid":"0x1028","rip":"0x7ffafaf820a2","num":"0x106f","name":"NtUserCreateWindowEx","args":["0x10101","0x8002","0x8002","0x7fbfaec8","0x80c808c0","0x3bd","0x219","0x6","0x6","0x0","0x0","0x7ff61a370000","0x0","0x0","0x40000600","0x0","0x0"],"status":"0x00010021","by":"team"}
,
{"seq":20443,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!FindWindowA","to":"0x7ffafb0011c0","caller":"exe","callee":"sys","from":"0x140003731","from_mod":"b87a3e0f5fa89f216c26edc4a00f678d7aa80e06c0c9fa497277aa2621449135.exe","args":["0x0","0x14023a930","0x7fbfed58","0x0","0x0","0x14000316e","0x1","0x7fbfeec0"],"texts":{"lpWindowName":"SoftGuard"}}
,
{"seq":20444,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafaf81fa2","num":"0x1067","name":"NtUserFindWindowEx","args":["0x0","0x0","0x7fbfed18","0x7fbfed38","0x0"],"status":"0x00000000","by":"default","team_reason":"gui_find_window_unverified"}
,
{"seq":20445,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":20443,"fn":"user32.dll!FindWindowA","rax":"0x0"}
,
{"seq":20446,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fa2","num":"0xf","name":"NtClose","args":["0x664","0x14023a400","0x25996d00f60","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":20447,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1442","num":"0x34","name":"NtDelayExecution","args":["0x0","0x7fbfedc8","0xb450","0x0"],"status":"0x00000000","by":"team","out":{"DelayInterval":"0xffffffffffb3b4c0"}}
,
{"seq":20448,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!DeleteFileW","to":"0x7ffafb5e7100","caller":"exe","callee":"sys","from":"0x1400031a1","from_mod":"b87a3e0f5fa89f216c26edc4a00f678d7aa80e06c0c9fa497277aa2621449135.exe","args":["0x7fbfef60","0x13b","0x57100","0x7ffafb590000","0x4000000070","0x0","0x0","0x14023a950"],"texts":{"lpFileName":"C:\\Users\\acl11\\AppData\\Local\\Temp\\tmp.ini"}}
,
{"seq":20449,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernelbase.dll!DeleteFileW","to":"0x7ffafb253f40","chain":20448,"caller":"exe","callee":"sys","from":"0x1400031a1","from_mod":"b87a3e0f5fa89f216c26edc4a00f678d7aa80e06c0c9fa497277aa2621449135.exe","args":["0x7fbfef60","0x13b","0x57100","0x7ffafb590000","0x4000000070","0x0","0x0","0x14023a950"]}
,
{"seq":20450,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1422","num":"0x33","name":"NtOpenFile","args":["0x7fbfeda8","0x10080","0x7fbfed18","0x7fbfecd8","0x7","0x204040"],"obj_root":"0x0","obj_name":"\\??\\C:\\Users\\acl11\\AppData\\Local\\Temp\\tmp.ini","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"FileHandle":"0x1fc"}}
,
{"seq":20451,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fe2","num":"0x11","name":"NtQueryInformationFile","args":["0x1fc","0x7fbfecd8","0x7fbfecd0","0x8","0x23"],"status":"0x00000000","by":"team"}
,
{"seq":20452,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c12a2","num":"0x27","name":"NtSetInformationFile","args":["0x1fc","0x7fbfecd8","0x7fbfeda0","0x4","0x40"],"status":"0x00000000","by":"team"}
,
{"seq":20453,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fa2","num":"0xf","name":"NtClose","args":["0x1fc","0x0","0x7fbfec98","0x0"],"status":"0x00000000","by":"team"}
,
{"seq":20454,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":20448,"fn":"kernel32.dll!DeleteFileW","rax":"0x1"}
,
{"seq":20455,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!ExitProcess","to":"0x7ffafb5d1410","caller":"exe","callee":"sys","from":"0x140006a82","from_mod":"b87a3e0f5fa89f216c26edc4a00f678d7aa80e06c0c9fa497277aa2621449135.exe","args":["0x0","0x18b","0x41410","0x7ffafb590000","0x7fbfff68","0x140005bd9","0x7fbfff68","0x50"]}
,
{"seq":20456,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x0","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":20629,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":20640,"ev":"stop","pid":"0x1024","tid":"0x1034","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7fa7fbb8","waiters":[{"tid":"0x1028","rip":"0x7ffafaf81402","num":"0x100a","name":"NtUserWaitMessage","args":["0x25996f62420","0x25996fd4200","0x7fc01000","0x7fff"],"deadline":false}]}
,
{"seq":20641,"ev":"run_end","pid":"0x1024","tid":"0x1034","exit":0}
],"diag":""}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named

    def api_event(self, events, name, kind):
        """짧은 API 이름과 사건 종류로 부름이나 반환을 찾는다."""
        return next(event for event in events if event["ev"] == kind
                    and round_classify.short_name(event.get("fn", "")) == name)

    def root_exit(self, events):
        """자식 종료와 구분해 루트의 종료 사건을 찾는다."""
        return next(event for event in events if event["ev"] == "process_exit" and event["pid"] == "0x1004")

    def test_gui_wait_message(self):
        """창 기다림만 모였을 때와 일반 기다림이 섞였을 때를 가른다."""
        # 05 385 ② · r20 06f39b7745fc seq 1800 [추측] 도구 규칙
        for variant in ("base", "mixed", "wake"):
            material = self.material("06f39b7745fc")
            events = material[2]
            stop = self.event_named(events, "stop")
            if variant == "mixed":
                stop["waiters"].append({"tid": "0x101c", "rip": "0x7ffafb7c1912", "num": "0x5b",
                                        "name": "NtWaitForMultipleObjects",
                                        "args": ["0x3", "0x7f6ffe68", "0x1", "0x0"], "deadline": False})
            if variant == "wake":
                events.append(call(stop["seq"] - 1, "user32.dll!PostMessageW"))
                events.sort(key=lambda event: event["seq"])
            expected = "entry → deadlock → NtUserWaitMessage" + (" → gui_idle" if variant == "base" else "")
            row = self.check_exc_text(material, expected, stop["seq"])
            if variant == "base":
                self.assertIn("모두 창 메시지 기다림", row["note"])
            if variant == "wake":
                self.assertIn(f'앞서 PostMessageW seq {stop["seq"] - 1}', row["note"])

    def dialog_material(self, variant):
        """컨트롤 반환값·종료값·메시지 상자 뒤 거리만 바꾼다."""
        material = self.material("001ed28bb197")
        events = material[2]
        zero = self.api_event(events, "GetDlgItem", "api_ret")
        box = self.api_event(events, "MessageBoxW", "api_ret")
        if variant == "found":
            zero["rax"] = "0x1"
        if variant == "success":
            self.root_exit(events)["status"] = "0x00000000"
        if variant in ("edge", "far"):
            for i, event in enumerate(events[-4:]):
                event["seq"] = box["seq"] + round_classify.DIALOG_ITEM_END_LINES + i + (variant == "far")
        return material

    def test_dialog_item_missing(self):
        """컨트롤 실패 뒤 가까운 실패 종료만 새 말로 가른다."""
        # 05 385 ④ · r20 001ed28bb197 seq 5556 → 5693 → 5699 → 5890 [추측] 도구 규칙
        for variant in ("base", "found", "edge", "far", "success"):
            material = self.dialog_material(variant)
            events = material[2]
            zero = self.api_event(events, "GetDlgItem", "api_ret")
            box = self.api_event(events, "MessageBoxW", "api_ret")
            active = variant in ("base", "edge")
            expected = "exit → env_value → dialog_item_missing" if active else "done"
            end = zero["seq"] if active else self.root_exit(events)["seq"]
            row = self.check_exc_text(material, expected, end)
            if active:
                gap = events[-4]["seq"] - box["seq"]
                n = sum(e["ev"] == "api_ret" and e.get("fn") == zero["fn"] and e.get("rax") == "0x0"
                        for e in events)
                self.assertIn(f'GetDlgItem rax 0 ×{n} (첫 돌아옴 seq {zero["seq"]})', row["note"])
                self.assertIn(f'MessageBoxW seq {box["call"]} 돌아옴 seq {box["seq"]}', row["note"])
                self.assertIn(f"{gap} 줄 뒤 끝", row["note"])

    def child_window_case(self, prefix, variant):
        """창 만들기 삭제나 자식 종료를 바꿔 루트 판정을 확인한다."""
        material = self.material(prefix)
        events = material[2]
        window = self.event_named(events, "NtUserCreateWindowEx")
        default = self.event_named(events, "NtUserFindWindowEx")
        stop = self.event_named(events, "stop")
        if variant == "missing":
            events.remove(window)
        if variant == "ended":
            events.append({"seq": stop["seq"] - 1, "ev": "process_exit", "pid": window["pid"],
                           "tid": window["tid"], "status": "0x00000000"})
            events.sort(key=lambda event: event["seq"])
        active = variant == "base"
        base = "exit → syscall_default → NtUserFindWindowEx"
        expected = base + " → child_window_not_found" if active else (base if prefix == "b87a3e0f5fa8" else "done")
        end = default["seq"] if expected != "done" else self.root_exit(events)["seq"]
        row = self.check_exc_text(material, expected, end)
        if active:
            self.assertIn(f'자식 {window["pid"]} 창 seq {window["seq"]}', row["note"])
            self.assertEqual(row["child_end"], "entry → deadlock → NtUserWaitMessage → gui_idle")

    def test_child_window_default(self):
        """창 자식이 살아 있을 때만 창 찾기 기본 대답에 근거를 더한다."""
        # 05 385 ⑤ · r20 b87a3e0f5fa8 seq 20187 → 20444 [추측] 도구 규칙
        for variant in ("base", "missing", "ended"):
            self.child_window_case("b87a3e0f5fa8", variant)

    def test_child_window_done(self):
        """정상 종료 루트도 창 자식이 남으면 창 찾기 실패로 가른다."""
        # 05 385 ⑤ · r20 0b3c09f4cc67 seq 5077 → 19282 → 46226 [추측] 도구 규칙
        for variant in ("base", "missing"):
            self.child_window_case("0b3c09f4cc67", variant)

    def test_child_cpu_exit(self):
        """루트와 자식 종료값이 같을 때만 자식 CPU 예외를 잇는다."""
        # 05 385 ⑦a · r20 124851e0082f seq 194512 → 194659 → 200027 [추측] 도구 규칙
        for same in (True, False):
            material = self.material("124851e0082f")
            events = material[2]
            fault = self.event_named(events, "exception")
            if not same:
                next(e for e in events if e["ev"] == "process_exit" and e["pid"] == "0x1014")["status"] = "0x00000001"
            expected = "exit → fail_exit → 0xc0000005 → child_cpu_exception" if same else "done"
            row = self.check_exc_text(material, expected, fault["seq"] if same else self.root_exit(events)["seq"])
            if same:
                self.assertIn(f'= 자식 0x1014 종료값 ← exception UC_ERR_READ_UNMAPPED seq {fault["seq"]}', row["note"])
                self.assertTrue(row["child_end"].endswith(" → sd_query_default"))

    def test_sd_query_null_read(self):
        """SD 묻기 바로 뒤 널 읽기만 자리 조각 뒤에 표시한다."""
        # 05 385 ⑫ · r20 30438ad34a3f seq 2619 → 2620 [추측] 도구 규칙
        for adjacent in (True, False):
            material = self.material("30438ad34a3f")
            events = material[2]
            sd = self.event_named(events, "NtQuerySecurityObject")
            fault = self.event_named(events, "exception")
            if not adjacent:
                sd["seq"] = fault["seq"] - 2
                self.event_named(events, "NtQueryInformationFile")["seq"] = fault["seq"] - 1
                events.sort(key=lambda event: event["seq"])
            row = self.check_exc_text(material, "done", self.root_exit(events)["seq"])
            base = "entry → cpu_exception → UC_ERR_READ_UNMAPPED → ntdll.dll+0xebec0"
            self.assertEqual(row["child_end"], base + (" → sd_query_default" if adjacent else ""))
            if adjacent:
                self.assertIn(f'NtQuerySecurityObject 기본 대답 ({sd["team_reason"]}) seq {sd["seq"]}', row["child_note"])

    def test_query_object_overlap(self):
        """디버그 객체를 만든 뒤 가까운 출력 겹침만 가른다."""
        # 05 385 ⑦b · r20 28ccde0f292a seq 760 → 765 → 838 [추측] 도구 규칙
        for variant in ("base", "missing", "edge", "far"):
            material = self.material("28ccde0f292a")
            events = material[2]
            overlap = self.event_named(events, "NtQueryObject")
            if variant == "missing":
                events.remove(self.event_named(events, "NtCreateDebugObject"))
            if variant in ("edge", "far"):
                end = overlap["seq"] + round_classify.DEBUG_OVERLAP_LINES + (variant == "far")
                self.root_exit(events)["seq"] = end
                self.event_named(events, "run_end")["seq"] = end + 1
            active = variant in ("base", "edge")
            expected = "exit → syscall_default → NtQueryObject → debug_object_overlap" if active else "done"
            row = self.check_exc_text(material, expected,
                                      overlap["seq"] if active else self.root_exit(events)["seq"])
            if active:
                self.assertTrue(row["note"].startswith("NtQueryObject 클래스 0x2 출력"))

    def test_end_text_more(self):
        """새 끝 글 셋과 실패 종료 표의 종료 0 반례를 확인한다."""
        # 05 385 ⑦c · r20 20c254004f8a · 149a736ef944 · ac384387b729 [추측] 도구 규칙
        cases = (("20c254004f8a", "std_error → scm_connect"),
                 ("149a736ef944", "std_error → pyi_decompress"),
                 ("ac384387b729", "env_value → explorer_process_missing"), ("20c254004f8a", None))
        for prefix, detail in cases:
            material = self.material(prefix)
            end = self.root_exit(material[2])
            if detail is None:
                end["status"] = "0x00000000"
            row = self.check_exc_text(material, "exit → " + detail if detail else "done", end["seq"])
            if detail:
                self.assertIn('글 "', row["note"])

    def test_gdip_from_hdc(self):
        """GDI+ 실패 반환과 하드 에러 사이 거리의 경계를 확인한다."""
        # [정적] run147 · 05 385 ⑨ · r20 56768dc2486a seq 30895 → 30896 → 31059
        for variant in ("base", "zero", "edge", "far"):
            material = self.material("56768dc2486a")
            events = material[2]
            call_event = self.api_event(events, "GdipCreateFromHDC", "api_call")
            ret = self.api_event(events, "GdipCreateFromHDC", "api_ret")
            hard = self.event_named(events, "NtRaiseHardError")
            if variant == "zero":
                ret["rax"] = "0x0"
            if variant in ("edge", "far"):
                ret["seq"] = hard["seq"] - round_classify.GDIP_HDC_LINES - (variant == "far")
                call_event["seq"] = ret["seq"] - 1
                ret["call"] = call_event["seq"]
            base = "exit → hard_error → 0xd0000144 → exception_text_oom"
            active = variant in ("base", "edge")
            row = self.check_exc_text(material, base + (" → gdip_create_from_hdc" if active else ""), hard["seq"])
            if active:
                self.assertIn(f'GdipCreateFromHDC seq {call_event["seq"]} → 3 seq {ret["seq"]}', row["note"])

    def wow64_material(self, variant):
        """진입점 없는 원본에서 공유 섹션 이름이나 WoW64 경로만 바꾼다."""
        data = json.loads(self.materials["0001b8a39139"])
        events = [start(data["sha"])] + data["events"]
        fail = self.event_named(events, "NtOpenSection")
        mapped = next(e for e in events if e["ev"] == "image_map" and e["name"] == "KERNELBASE.dll")
        if variant == "other":
            fail["obj_name"] = fail["obj_name"].replace("SharedSection", "OtherSection")
        if variant == "native":
            for event in events:
                if event["ev"] == "image_map":
                    event["path"] = event["path"].replace("SysWOW64", "System32")
        return (data["sha"], data["set"], events, data["diag"]), fail, mapped

    def test_wow64_init_failure(self):
        """WoW64 초기화 실패만 매핑 DLL 과 확인한 벽 이름으로 가른다."""
        # [정적] run152 · 05 385 ⑩ · r20 0001b8a39139 seq 648 → 657 → 659
        for variant in ("base", "other", "native"):
            material, fail, mapped = self.wow64_material(variant)
            hard = self.event_named(material[2], "NtRaiseHardError")
            base = "init → dll_init_failed → KERNELBASE.dll"
            expected = base + " → csr_shared_section" if variant == "base" else base
            if variant == "native":
                expected = "exit → hard_error → 0xc0000145"
            row = self.check_exc_text(material, expected, fail["seq"] if variant == "base" else hard["seq"])
            if variant == "base":
                self.assertIn(f'NtOpenSection {fail["obj_name"]} {fail["status"]} seq {fail["seq"]}', row["note"])
                self.assertIn(f'SysWOW64 KERNELBASE.dll seq {mapped["seq"]}', row["note"])
            if variant == "other":
                self.assertIn(f'마지막 실패 syscall NtOpenSection {fail["status"]} seq {fail["seq"]}', row["note"])


class EndClueTest(CaseTest):
    """r21 끝 · 자식 · 망 실마리와 거리 경계를 확인한다."""

    materials = {
        # r21 0005921df448 seq 17258 → 21289 → 22411 → 22465 → 28964 → 28965 → 30594 → 30595 · 05 394 ② [추측] 도구 규칙
        "0005921df448": r'''{"sha":"0005921df4484d8e1d4319b40efc52389e75b8e8e1653afc7cd47379a2d65979","set":"malware",
"events":[
{"seq":17258,"ev":"syscall","pid":"0x1004","tid":"0x1014","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7f8fcb58","0x7f8fcbf8","0x2000000","0x2000000","0x0","0x0","0x0","0x1","0x25996e56480","0x7f8fcf90","0x7f8fd9e0"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0x618","ThreadHandle":"0x614"},"child":{"pid":"0x1028","tid":"0x102c","image_path":"C:\\Windows\\System32\\cmstp.exe","command_line":"\"C:\\Windows\\System32\\cmstp.exe\" \/au \"C:\\Users\\acl11\\AppData\\Local\\Temp\\tmp.ini\""}}
,
{"seq":21289,"ev":"api_call","pid":"0x1028","tid":"0x102c","fn":"CMLUA.DLL!_GetCoCreateInstanceAsAdminHandle","to":"0x7ffaf62f1c10","caller":"exe","callee":"sys","from":"0x7ff61a37f729","from_mod":"cmstp.exe","args":["0x0","0x7ff61a38a8a0","0x7ff61a385cd0","0x7ff61a385cb0","0x7ff61a38a898","0x7ff61a375dea","0x67","0x7ff61a375e39"]}
,
{"seq":22411,"ev":"syscall","pid":"0x1028","tid":"0x102c","rip":"0x7ffafb7c1d32","num":"0x7c","name":"NtAlpcConnectPortEx","args":["0x25996e5d938","0x7fbf7d80","0x7fbf7d50","0x7fbf7db0","0x20000","0x25996e49bf0","0x0","0x0","0x0","0x7fbf7e00","0x0"],"obj_root":"0x0","obj_name":"\\RPC Control\\lsapolicylookup","obj_attr":"0x0","status":"0xc0000034","by":"team"}
,
{"seq":22465,"ev":"api_ret","pid":"0x1028","tid":"0x102c","call":21289,"fn":"CMLUA.DLL!_GetCoCreateInstanceAsAdminHandle","rax":"0x800706ba"}
,
{"seq":28964,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffda0","0x7fbff8b8"],"status":"0x00000000","by":"team"}
,
{"seq":28965,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":30594,"ev":"process_exit","pid":"0x1028","tid":"0x102c","status":"0x00000001"}
,
{"seq":30595,"ev":"run_end","pid":"0x1028","tid":"0x102c","exit":0}
],"diag":""}''',
        # r21 001ed28bb197 seq 4281 → 4282 → 6897 → 6898 → 7423
        # → 7424 → 7563 → 7569 → 7589 → 7590 → 7591 → 7592 → 7668 → 7670 → 7680 → 7757 → 7884 → 7885
        # 05 394 ③ [추측] 도구 규칙
        "001ed28bb197": r'''{"sha":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3","set":"malware",
"events":[
{"seq":4281,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!SetWindowTextW","to":"0x7ffafa68de00","import":"USER32.dll!SetWindowTextW","caller":"exe","callee":"sys","from":"0x7ff61a392d00","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10102","0x7fbf2200","0xe","0x0","0x7ff61a3ae9e0","0x0","0x0","0x0"]}
,
{"seq":4282,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":4281,"fn":"user32.dll!SetWindowTextW","rax":"0x1"}
,
{"seq":6897,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!SetWindowTextW","to":"0x7ffafa68de00","import":"USER32.dll!SetWindowTextW","caller":"exe","callee":"sys","from":"0x7ff61a393a48","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10102","0x7fbdc0c0","0x7d7","0x0","0x7fbd9ff1","0x1000","0x0","0x0"]}
,
{"seq":6898,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":6897,"fn":"user32.dll!SetWindowTextW","rax":"0x1"}
,
{"seq":7423,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!GetDlgItemTextW","to":"0x7ffafa6616d0","import":"USER32.dll!GetDlgItemTextW","caller":"exe","callee":"sys","from":"0x7ff61a39259b","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x66","0x7fbf22f0","0x800","0x7ff61a3ae9e0","0x0","0x0","0x0"]}
,
{"seq":7424,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":7423,"fn":"user32.dll!GetDlgItemTextW","rax":"0x0"}
,
{"seq":7563,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!MessageBoxW","to":"0x7ffafa69ed90","caller":"exe","callee":"sys","from":"0x7ff61a392a19","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x7fbf32f0","0x7ff61a3c1d60","0x30","0x7ff61a3c1560","0x0","0x0","0x0"],"texts":{"lpText":"\"\"\nfolder is not accessible","lpCaption":"Error"}}
,
{"seq":7569,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":7563,"fn":"user32.dll!MessageBoxW","rax":"0x0"}
,
{"seq":7589,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"user32.dll!EndDialog","to":"0x7ffafa6619e0","import":"USER32.dll!EndDialog","caller":"exe","callee":"sys","from":"0x7ff61a3925c7","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x10021","0x0","0x7fbf0db8","0x0","0x7ff61a3c1560","0x0","0x0","0x0"]}
,
{"seq":7590,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa6116e2","num":"0x1021","name":"NtUserSetWindowPos","args":["0x10021","0x0","0x0","0x0","0x0","0x0","0x97"],"status":"0x00000000","by":"default","team_reason":"unknown_syscall"}
,
{"seq":7591,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa611462","num":"0x100d","name":"NtUserPostMessage","args":["0x10021","0x0","0x0","0x0"],"status":"0x00000001","by":"team"}
,
{"seq":7592,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":7589,"fn":"user32.dll!EndDialog","rax":"0x1"}
,
{"seq":7668,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ole32.dll!OleUninitialize","to":"0x7ffaf9c8a160","caller":"exe","callee":"sys","from":"0x7ff61a39569d","from_mod":"001ed28bb197b4a9ae1d113dfe44d3db21518c610b18229a49b5bbdd8a59f3a3.exe","args":["0x7ffafb7c0fa4","0x0","0x7fbffcf8","0x0","0x0","0x1","0x100000000000","0x0"]}
,
{"seq":7670,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafa612862","num":"0x10ad","name":"NtUserUnregisterClass","args":["0x7fbff950","0x7ffafab10000","0x7fbff978","0x0"],"status":"0x00000001","by":"team"}
,
{"seq":7680,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":7668,"fn":"ole32.dll!OleUninitialize","rax":"0x0"}
,
{"seq":7757,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":7884,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}
,
{"seq":7885,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r21 01b6ef6c4ab7 seq 7378994 → 8096548 → 8096549 · 05 394 ① [추측] 도구 규칙
        "01b6ef6c4ab7": r'''{"sha":"01b6ef6c4ab706ba81cff58a66bba31b999e90392452646a0bbcaa0a0ba4b4f4","set":"malware",
"events":[
{"seq":7378994,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0ec2","num":"0x8","name":"NtWriteFile","args":["0x628","0x0","0x0","0x0","0x7fbff6d0","0x259972c3040","0x5fd000","0x0","0x0"],"status":"0xc000007f","by":"team"}
,
{"seq":8096548,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ucrtbase.dll!rand","to":"0x7ffafa8edb40","import":"api-ms-win-crt-utility-l1-1-0.dll!rand","caller":"exe","callee":"sys","from":"0x7ff61a39acea","from_mod":"01b6ef6c4ab706ba81cff58a66bba31b999e90392452646a0bbcaa0a0ba4b4f4.exe","args":["0x2","0x163","0x2","0x4","0x6867666564636261","0x706f6e6d6c6b6a69","0x7877767574737271","0x4645444342417a79"]}
,
{"seq":8096549,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":8096548,"fn":"ucrtbase.dll!rand","rax":"0x305d"}
],"diag":""}''',
        # r21 01ba27b7bf4c seq 329259 → 347740 · 05 394 ① [추측] 도구 규칙
        "01ba27b7bf4c": r'''{"sha":"01ba27b7bf4c569df89cd7cae41b7f1692eac0207ec1d33bfe82d6aa3a4a1d33","set":"malware",
"events":[
{"seq":329259,"ev":"syscall","pid":"0x1004","tid":"0x1018","rip":"0x7ffafb7c0ec2","num":"0x8","name":"NtWriteFile","args":["0x220","0x0","0x0","0x0","0x7f3ffdb0","0xc0010c6000","0xa9d10e","0x0","0x0"],"status":"0xc000007f","by":"team"}
,
{"seq":347740,"ev":"syscall","pid":"0x1004","tid":"0x101c","rip":"0x7ffafb7c16e2","num":"0x49","name":"NtQueryVolumeInformationFile","args":["0x220","0x7f1ffdb0","0x7f1ffdd0","0x8","0x9a8d00000004"],"status":"0x00000000","by":"team"}
],"diag":""}''',
        # r21 045e0dc95dbf seq 1614 → 2194 → 2766 → 2785 → 2787 → 2846 → 2847 → 2848 · 05 394 ④ [추측] 도구 규칙
        "045e0dc95dbf": r'''{"sha":"045e0dc95dbfa3ce9d457810c24751e95c8416762a4452e28ff29bde1c58f8f8","set":"malware",
"events":[
{"seq":1614,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffafa968580","caller":"exe","callee":"sys","from":"0x7ff61a377556","from_mod":"045e0dc95dbfa3ce9d457810c24751e95c8416762a4452e28ff29bde1c58f8f8.exe","args":["0x25996e33170","0x0","0x0","0x0","0x0","0x0","0x0","0x0"]}
,
{"seq":2194,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3bb2","num":"0x170","name":"NtQueryWnfStateData","args":["0x7ffafb428bb0","0x0","0x0","0x7fbfe1a0","0x7fbfe1b0","0x7fbfe1a8"],"status":"0x00000000","by":"default","team_reason":"wnf_empty_query_security_unverified"}
,
{"seq":2766,"ev":"syscall","pid":"0x1004","tid":"0x1018","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f3fef80","0x3","0x7f3fefa8","0x7f3fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":2785,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":1614,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":2787,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x1","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":2846,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x1","0x7fbfec10","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":2847,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000001"}
,
{"seq":2848,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r21 1adb3b5ba962 seq 43171 → 43512 → 43517 → 43540 → 43608 → 43651 → 43652 · 05 394 ④ [추측] 도구 규칙
        "1adb3b5ba962": r'''{"sha":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016","set":"malware",
"events":[
{"seq":43171,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.dll!WinHttpSendRequest","to":"0x7ffaf9798580","caller":"exe","callee":"sys","from":"0x7ff61a3f630f","from_mod":"1adb3b5ba962f7eb431c9440abce7dd0269b8fb3e7b4235628b2cd8f5345b016.exe","args":["0x25996e28ae0","0x0","0x0","0x0","0x25900000000","0x25900000000","0x0","0x7ff61a3e82d3"]}
,
{"seq":43512,"ev":"syscall","pid":"0x1004","tid":"0x1030","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2ec","0x0","0x0","0x25996e49ec8","0x25996e49ec8","0x259000120c7","0x7f1fe8a8","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"}
,
{"seq":43517,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":43171,"fn":"WINHTTP.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":43540,"ev":"exception","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_EXCEPTION","rip":"0x7ff61a3979ce","rsp":"0x7fbff6d0","code":"0xc0000094","info":[],"first_chance":true}
,
{"seq":43608,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c3c52","num":"0x175","name":"NtRaiseHardError","args":["0xd0000144","0x4","0x0","0x7fbfe890","0x1","0x7fbfe820"],"status":"0x00000000","by":"default","team_reason":"hard_error_dialog_unsupported"}
,
{"seq":43651,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0xc0000094"}
,
{"seq":43652,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r21 1d3193d3f480 seq 149034 → 149035 → 149036 → 149037 → 149126
        # → 149162 → 149163 → 149164
        # 05 394 ① [추측] 도구 규칙
        "1d3193d3f480": r'''{"sha":"1d3193d3f4806b993f8bf3874f0bfbacfedd860a82ed8b6ab26a9a0d30338a7d","set":"malware",
"events":[
{"seq":149034,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernel32.dll!WriteFile","to":"0x7ffafb5e7580","import":"KERNEL32.dll!WriteFile","caller":"exe","callee":"sys","from":"0x1400056eb","from_mod":"1d3193d3f4806b993f8bf3874f0bfbacfedd860a82ed8b6ab26a9a0d30338a7d.exe","args":["0x58","0x25996e35dc0","0x8000","0x7fbffb20","0x0","0x0","0x6a67700","0x7ffafa7f436a"]}
,
{"seq":149035,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"kernelbase.dll!WriteFile","to":"0x7ffafb232070","chain":149034,"import":"KERNEL32.dll!WriteFile","caller":"exe","callee":"sys","from":"0x1400056eb","from_mod":"1d3193d3f4806b993f8bf3874f0bfbacfedd860a82ed8b6ab26a9a0d30338a7d.exe","args":["0x58","0x25996e35dc0","0x8000","0x7fbffb20","0x0","0x0","0x6a67700","0x7ffafa7f436a"]}
,
{"seq":149036,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0ec2","num":"0x8","name":"NtWriteFile","args":["0x58","0x0","0x0","0x0","0x7fbffab0","0x25996e35dc0","0x8000","0x0","0x0"],"status":"0xc000007f","by":"team"}
,
{"seq":149037,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":149034,"fn":"kernel32.dll!WriteFile","rax":"0x0"}
,
{"seq":149126,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0x0","0x8007042b","0x0","0x7fc01000"],"status":"0x00000000","by":"team"}
,
{"seq":149162,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x8007042b","0x7fbffcf0","0x7fbff808"],"status":"0x00000000","by":"team"}
,
{"seq":149163,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x8007042b"}
,
{"seq":149164,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
    }
    material = EndTextTest.material
    check_exc_text = ExcTextTest.check_exc_text
    event_named = ExcTextTest.event_named
    api_event = GuiChildTest.api_event
    root_exit = GuiChildTest.root_exit
    repeated = LogLoopTest.repeated
    limit_case = LogLoopTest.limit_case
    check_note = LogLoopTest.check_note

    def check_disk_note(self, row, write, gap=None, ended=None):
        """쓰기 줄에서 계산한 디스크 가득 근거를 확인한다."""
        if gap is None:
            text = f'가상 파일 한도 뒤 쓰기 0xc000007f (STATUS_DISK_FULL) 첫 seq {write["seq"]}'
        else:
            text = (f'팀원 NtWriteFile 0xc000007f (가상 파일 한도 — D187) seq {write["seq"]}'
                    f' → {gap} 줄 뒤 끝 (process_exit {ended["status"]} seq {ended["seq"]})')
        self.assertIn(text, row["note"])

    def disk_limit_case(self, meta, variant):
        """각 한도마다 새 재료와 폴더에서 성공·기본 대답 반례를 만든다."""
        self.setUp()
        prefix = "01b6ef6c4ab7" if meta == META_LOG else "01ba27b7bf4c"
        data = json.loads(self.materials[prefix])
        write = data["events"][0]
        if variant != "full":
            write["status"] = "0x00000000"
        if variant == "fake":
            write.update(by="default", team_reason="virtual_fs_total_limit_1GiB")
        if meta == META_LOG:
            events = self.repeated(data["sha"], data["events"][1:])
            events[3:3] = [write]
            base = "entry → log_limit → rand → api_only_loop"
        else:
            events = [start(data["sha"]), ntdll(), entry(178, "0x140001000")] + data["events"]
            base = "entry → time_limit → NtQueryVolumeInformationFile"
        row = self.limit_case(data["sha"], events, meta)
        suffix = {"full": " → vfs_disk_full", "success": "", "fake": " → vfs_fake_write"}[variant]
        self.assertEqual(row["candidate"], base + suffix)
        if meta == META_LOG:
            self.check_note(row, events)
        if variant == "full":
            self.check_disk_note(row, write)
        if variant == "success":
            self.assertNotIn("가상 파일", row["note"])

    def test_vfs_disk_full_limit(self):
        """두 한도에서 팀원 디스크 가득과 옛 가짜 쓰기를 구분한다."""
        # 05 394 ① · r21 01b6ef6c4ab7 · 01ba27b7bf4c [추측] 도구 규칙
        for meta in (META_LOG, META_TIME):
            for variant in ("full", "success", "fake"):
                with self.subTest(meta=meta, variant=variant):
                    self.disk_limit_case(meta, variant)

    def test_vfs_disk_full_exit(self):
        """가득 찬 쓰기 뒤 실패 종료의 거리 경계와 성공 종료를 확인한다."""
        # 05 394 ① · r21 1d3193d3f480 [추측] 도구 규칙
        for variant in ("base", "edge", "far", "success"):
            material = self.material("1d3193d3f480")
            events = material[2]
            write = self.event_named(events, "NtWriteFile")
            if variant in ("edge", "far"):
                for i, event in enumerate(events[-4:]):
                    event["seq"] = write["seq"] + round_classify.VFS_FULL_END_LINES + i + (variant == "far")
            ended = self.root_exit(events)
            if variant == "success":
                ended["status"] = "0x00000000"
            active = variant in ("base", "edge")
            expected = "exit → syscall_fail → NtWriteFile → vfs_disk_full" if active else "done"
            row = self.check_exc_text(material, expected, write["seq"] if active else ended["seq"])
            if active:
                self.check_disk_note(row, write, events[-4]["seq"] - write["seq"], ended)

    def test_child_elevation_fail(self):
        """승격 부름 안 연결 실패와 실패 종료가 함께 있는 자식만 잇는다."""
        # 05 394 ② · r21 0005921df448 [추측] 도구 규칙
        for variant in ("base", "success", "returned", "missing"):
            material = self.material("0005921df448")
            events = material[2]
            alpc = self.event_named(events, "NtAlpcConnectPortEx")
            ret = self.api_event(events, "_GetCoCreateInstanceAsAdminHandle", "api_ret")
            ended = next(e for e in events if e["ev"] == "process_exit" and e["pid"] == "0x1028")
            if variant == "success":
                ended["status"] = "0x00000000"
            if variant == "returned":
                ret["rax"] = "0x0"
            if variant == "missing":
                events.remove(alpc)
            active = variant == "base"
            expected = "exit → syscall_fail → NtAlpcConnectPortEx → child_elevation_fail" if active else "done"
            row = self.check_exc_text(material, expected, alpc["seq"] if active else self.root_exit(events)["seq"])
            if active:
                self.assertIn(f'자식 0x1028 _GetCoCreateInstanceAsAdminHandle seq {ret["call"]}'
                              f' rax 0x800706ba seq {ret["seq"]}', row["note"])
                self.assertIn(f'← NtAlpcConnectPortEx lsapolicylookup 0xc0000034 seq {alpc["seq"]}', row["note"])
                self.assertIn(f'→ 종료 0x00000001 seq {ended["seq"]}', row["note"])
                self.assertIn("[추측]", row["note"])

    def window_material(self, variant):
        """빈 글·상자 뒤 거리·설정 앞 읽기의 반례를 만든다."""
        material = self.material("001ed28bb197")
        events = material[2]
        zero = self.api_event(events, "GetDlgItemTextW", "api_ret")
        opened = self.api_event(events, "GetDlgItemTextW", "api_call")
        first = self.api_event(events, "SetWindowTextW", "api_call")
        box = self.api_event(events, "MessageBoxW", "api_ret")
        if variant == "length":
            zero["fn"] = opened["fn"] = "user32.dll!GetWindowTextLengthW"
        if variant == "text":
            zero["rax"] = "0x5"
        if variant == "success":
            self.root_exit(events)["status"] = "0x00000000"
        if variant in ("edge", "far"):
            for i, event in enumerate(events[-3:]):
                event["seq"] = box["seq"] + round_classify.DIALOG_ITEM_END_LINES + i + (variant == "far")
        if variant == "before":
            opened["seq"], zero["seq"] = first["seq"] - 2, first["seq"] - 1
            zero["call"] = opened["seq"]
            events.sort(key=lambda event: event["seq"])
        return material, zero, box

    def check_window_note(self, row, events, zero, box):
        """설정 성공 수와 반환 거리에서 기대 note 를 계산한다."""
        setters = [e for e in events if e["ev"] == "api_ret" and e.get("rax") != "0x0"
                   and round_classify.short_name(e.get("fn", "")) in round_classify.WINDOW_TEXT_SET_CALLS]
        self.assertIn(f'SetWindowTextW rax 0x1 ×{len(setters)} (첫 돌아옴 seq {setters[0]["seq"]})', row["note"])
        self.assertIn(f'{round_classify.short_name(zero["fn"])} rax 0 seq {zero["seq"]}', row["note"])
        self.assertIn(f'MessageBoxW seq {box["call"]} 돌아옴 seq {box["seq"]}', row["note"])
        end_start = self.event_named(events, "NtTerminateProcess")["seq"]
        self.assertIn(f'{end_start - box["seq"]} 줄 뒤 끝', row["note"])

    def test_window_text_lost(self):
        """글을 설정한 뒤 빈 읽기와 가까운 실패 종료만 가른다."""
        # 05 394 ③ · r21 001ed28bb197 [추측] 도구 규칙
        for variant in ("base", "length", "edge", "text", "success", "far", "before"):
            material, zero, box = self.window_material(variant)
            active = variant in ("base", "length", "edge")
            expected = "exit → env_value → window_text_lost" if active else "done"
            row = self.check_exc_text(material, expected, zero["seq"] if active else self.root_exit(material[2])["seq"])
            if active:
                self.check_window_note(row, material[2], zero, box)

    def test_offline_send_divide(self):
        """앞 부름 epmapper 실패가 있어도 send 안 망 없음 뒤 나눗셈 예외를 잇는다."""
        # 05 394 ④ · r21 1adb3b5ba962 · 앞 부름 epmapper 실패가 있어도 [추측] 도구 규칙
        for variant in ("base", "missing", "before", "rpc_before"):
            material = self.material("1adb3b5ba962")
            events = material[2]
            clue = self.event_named(events, "NtDeviceIoControlFile")
            ret = self.api_event(events, "WinHttpSendRequest", "api_ret")
            exc = self.event_named(events, "exception")
            if variant == "missing":
                events.remove(clue)
            if variant == "before":
                clue["seq"] = ret["call"] - 1
                events.sort(key=lambda event: event["seq"])
            if variant == "rpc_before":
                call = self.api_event(events, "WinHttpSendRequest", "api_call")
                early_call, early_ret = (json.loads(json.dumps(e)) for e in (call, ret))
                early_call["seq"] = call["seq"] - round_classify.SEND_END_LINES
                wall = named(sc(early_call["seq"] + 1, "NtAlpcConnectPort", [], status="0xc0000034",
                                by="team", tid=call["tid"]), port_name="\\RPC Control\\epmapper")
                wall["pid"] = call["pid"]
                early_ret.update(seq=early_call["seq"] + 2, call=early_call["seq"])
                events[events.index(call):events.index(call)] = [early_call, wall, early_ret]
            base = "entry → cpu_exception → UC_ERR_EXCEPTION"
            active = variant in ("base", "rpc_before")
            expected = base + " → winhttp_send_false → http_send_offline" if active else base
            row = self.check_exc_text(material, expected, exc["seq"])
            if active:
                self.assertIn(f'WinHttpSendRequest rax 0 seq {ret["seq"]} ← 망 없음 ConnectEx 0xc000023c'
                              f' seq {clue["seq"]} → {exc["seq"] - ret["seq"]} 줄 뒤 #DE [추측]', row["note"])

    def test_offline_send_exit(self):
        """망 없음과 부름 안 기본 대답을 잇되 스스로 끝난 send 는 그대로 둔다."""
        # 05 394 ④ · r21 045e0dc95dbf [추측] 도구 규칙
        for variant in ("base", "missing", "no_default"):
            material = self.material("045e0dc95dbf")
            events = material[2]
            clue = self.event_named(events, "NtCreateFile")
            default = self.event_named(events, "NtQueryWnfStateData")
            ret = self.api_event(events, "WinHttpSendRequest", "api_ret")
            ended = self.root_exit(events)
            if variant == "missing":
                events.remove(clue)
            if variant == "no_default":
                events.remove(default)
            expected = {"base": "exit → syscall_fail → NtCreateFile → winhttp_send_false → http_send_offline",
                        "missing": "exit → syscall_default → NtQueryWnfStateData", "no_default": "done"}[variant]
            end = {"base": clue["seq"], "missing": default["seq"], "no_default": ended["seq"]}[variant]
            row = self.check_exc_text(material, expected, end)
            if variant == "base":
                self.assertIn(f'WinHttpSendRequest seq {ret["call"]} rax 0 seq {ret["seq"]}'
                              f' ← 망 없음 \\Device\\RasAcd 0xc0000034 seq {clue["seq"]}'
                              f' → 끝 (process_exit 0x00000001 seq {ended["seq"]})', row["note"])


class SendOfflineLoopTest(CaseTest):
    """r22 망 없음 send 고리와 끝 기본 대답의 경계를 확인한다."""

    limit_case = LogLoopTest.limit_case
    materials = {
        # r22 009d7da84784 seq 380212 → … → 381354 · 05 400 ⑥ [추측] 도구 규칙
        "009d7da84784": r'''{"sha":"009d7da847847ad1d6e02a28fb8076602bd9fe91882ad1905bc32902bab447ee","set":"malware",
"events":[
{"seq":380212,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.DLL!WinHttpSendRequest","to":"0x7ffafa798580","caller":"exe","callee":"sys","from":"0x7ff61a37cb62","from_mod":"009d7da847847ad1d6e02a28fb8076602bd9fe91882ad1905bc32902bab447ee.exe","args":["0x25996e393c0","0x0","0x0","0x25996e2ac80","0x16f","0x16f","0x0","0x25996e2ac80"]}
,
{"seq":380525,"ev":"syscall","pid":"0x1004","tid":"0x5100","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f7fef80","0x3","0x7f7fefa8","0x7f7fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":380550,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":380212,"fn":"WINHTTP.DLL!WinHttpSendRequest","rax":"0x0"}
,
{"seq":380577,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.DLL!WinHttpSendRequest","to":"0x7ffafa798580","caller":"exe","callee":"sys","from":"0x7ff61a37cb62","from_mod":"009d7da847847ad1d6e02a28fb8076602bd9fe91882ad1905bc32902bab447ee.exe","args":["0x25996e393c0","0x0","0x0","0x25996e2ac80","0x16f","0x16f","0x0","0x25996e2ac80"]}
,
{"seq":380916,"ev":"syscall","pid":"0x1004","tid":"0x5110","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f7fef80","0x3","0x7f7fefa8","0x7f7fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":380941,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":380577,"fn":"WINHTTP.DLL!WinHttpSendRequest","rax":"0x0"}
,
{"seq":380965,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.DLL!WinHttpSendRequest","to":"0x7ffafa798580","caller":"exe","callee":"sys","from":"0x7ff61a37cb62","from_mod":"009d7da847847ad1d6e02a28fb8076602bd9fe91882ad1905bc32902bab447ee.exe","args":["0x25996e393c0","0x0","0x0","0x25996e2ac80","0x16f","0x16f","0x0","0x25996e2ac80"]}
,
{"seq":381297,"ev":"syscall","pid":"0x1004","tid":"0x5124","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f7fef80","0x3","0x7f7fefa8","0x7f7fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":381308,"ev":"syscall","pid":"0x1004","tid":"0x5124","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2e8","0x2b4","0x0","0x0","0x7f7ff620","0x120bf","0x7f7ff5f0","0xffffffff00000020","0x25996e1ef20","0x8"],"status":"0x00000000","by":"default","team_reason":"afd_tli_ioctl_unverified"}
,
{"seq":381322,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":380965,"fn":"WINHTTP.DLL!WinHttpSendRequest","rax":"0x0"}
,
{"seq":381346,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"WINHTTP.DLL!WinHttpSendRequest","to":"0x7ffafa798580","caller":"exe","callee":"sys","from":"0x7ff61a37cb62","from_mod":"009d7da847847ad1d6e02a28fb8076602bd9fe91882ad1905bc32902bab447ee.exe","args":["0x25996e393c0","0x0","0x0","0x25996e2ac80","0x16f","0x16f","0x0","0x25996e2ac80"]}
,
{"seq":381354,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c16c2","num":"0x48","name":"NtCreateEvent","args":["0x7fbfe338","0x1f0003","0x0","0x0","0x0"],"status":"0x00000000","by":"team","out":{"EventHandle":"0x2ac"}}
],"diag":""}''',
        # r22 3bb5bf520eb2 seq 337719 → … → 370688 · 05 400 ⑥ [추측] 도구 규칙
        "3bb5bf520eb2": r'''{"sha":"3bb5bf520eb23961d31d5af97d67bea6fff6e111c96eac490044c5b9720a04af","set":"malware",
"events":[
{"seq":337719,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"wininet.dll!HttpSendRequestW","to":"0x7ffaf9c9e3e0","caller":"exe","callee":"sys","from":"0x7ff61a37d404","from_mod":"3bb5bf520eb23961d31d5af97d67bea6fff6e111c96eac490044c5b9720a04af.exe","args":["0xcc000c","0x25996e684c0","0x20","0x25996e363e0","0x84","0x0","0x400000","0x0"],"texts":{"lpszHeaders":"Content-Type: application\/json\r\n"}}
,
{"seq":346338,"ev":"syscall","pid":"0x1004","tid":"0x147c","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2224","0x0","0x0","0x25996e74e28","0x25996e74e28","0x624dd2f000120c7","0x7f9fe318","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"}
,
{"seq":346343,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":337719,"fn":"wininet.dll!HttpSendRequestW","rax":"0x0"}
,
{"seq":347079,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"wininet.dll!HttpSendRequestW","to":"0x7ffaf9c9e3e0","caller":"exe","callee":"sys","from":"0x7ff61a37d404","from_mod":"3bb5bf520eb23961d31d5af97d67bea6fff6e111c96eac490044c5b9720a04af.exe","args":["0xcc000c","0x25996e68100","0x20","0x25996e363e0","0x84","0x0","0x400000","0x0"],"texts":{"lpszHeaders":"Content-Type: application\/json\r\n"}}
,
{"seq":355705,"ev":"syscall","pid":"0x1004","tid":"0x1498","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2224","0x0","0x0","0x25996e758a8","0x25996e758a8","0x624dd2f000120c7","0x7f8fe318","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"}
,
{"seq":355710,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":347079,"fn":"wininet.dll!HttpSendRequestW","rax":"0x0"}
,
{"seq":356447,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"wininet.dll!HttpSendRequestW","to":"0x7ffaf9c9e3e0","caller":"exe","callee":"sys","from":"0x7ff61a37d404","from_mod":"3bb5bf520eb23961d31d5af97d67bea6fff6e111c96eac490044c5b9720a04af.exe","args":["0xcc000c","0x25996e687c0","0x20","0x25996e363e0","0x84","0x0","0x400000","0x0"],"texts":{"lpszHeaders":"Content-Type: application\/json\r\n"}}
,
{"seq":365071,"ev":"syscall","pid":"0x1004","tid":"0x14b8","rip":"0x7ffafb7c0ea2","num":"0x7","name":"NtDeviceIoControlFile","args":["0x2224","0x0","0x0","0x25996e74f08","0x25996e74f08","0x624dd2f000120c7","0x7fafe318","0x7ffa0000001a","0x0","0x7ffa00000000"],"status":"0xc000023c","by":"team"}
,
{"seq":365076,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":356447,"fn":"wininet.dll!HttpSendRequestW","rax":"0x0"}
,
{"seq":365817,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"wininet.dll!HttpSendRequestW","to":"0x7ffaf9c9e3e0","caller":"exe","callee":"sys","from":"0x7ff61a37d404","from_mod":"3bb5bf520eb23961d31d5af97d67bea6fff6e111c96eac490044c5b9720a04af.exe","args":["0xcc000c","0x25996e684c0","0x20","0x25996e363e0","0x84","0x0","0x400000","0x0"],"texts":{"lpszHeaders":"Content-Type: application\/json\r\n"}}
,
{"seq":365885,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0xc8","0x0","0x7fbfa838","0x0"],"status":"0x00000102","by":"team"}
,
{"seq":370645,"ev":"syscall","pid":"0x1004","tid":"0x14e0","rip":"0x7ffafb7c4872","num":"0x1d6","name":"NtTraceControl","args":["0xc","0x0","0x0","0x7fc06710","0x10","0x7f9fd908"],"status":"0x00000000","by":"default","team_reason":"trace_control_backend_unsupported"}
,
{"seq":370646,"ev":"syscall","pid":"0x1004","tid":"0x14e0","rip":"0x7ffafb7c4872","num":"0x1d6","name":"NtTraceControl","args":["0xc","0x0","0x0","0x7fc06710","0x10","0x7f9fd908"],"status":"0x00000000","by":"default","team_reason":"trace_control_backend_unsupported"}
,
{"seq":370650,"ev":"syscall","pid":"0x1004","tid":"0x14e0","rip":"0x7ffafb7c11e2","num":"0x21","name":"NtQueryInformationToken","args":["0x28ac","0x1a","0x7f9fd288","0x4","0x7f9fd290"],"status":"0x00000000","by":"default","team_reason":"token_information_class_unsupported"}
,
{"seq":370680,"ev":"syscall","pid":"0x1004","tid":"0x14e0","rip":"0x7ffafb7c15c2","num":"0x40","name":"NtOpenEvent","args":["0x7f9fc220","0x100001","0x7f9fc1e0","0x0"],"obj_root":"0x0","obj_name":"\\KernelObjects\\MaximumCommitCondition","obj_attr":"0x0","status":"0x00000000","by":"default","team_reason":"object_name_syntax_unverified"}
,
{"seq":370688,"ev":"syscall","pid":"0x1004","tid":"0x14e0","rip":"0x7ffafb7c14a2","num":"0x37","name":"NtOpenSection","args":["0x7f9fc7b0","0xd","0x7f9fc710","0x5"],"obj_root":"0x4c","obj_name":"clbcatq.dll","obj_attr":"0x40","status":"0x00000000","by":"team","out":{"SectionHandle":"0x28ac"}}
],"diag":""}''',
    }

    def check_loop(self, material, detail, grade, clue_name=None):
        """사건에서 센 수와 거리를 후보·잣대·망 없음 note 에 대조한다."""
        # 05 400 ⑥ · 기대 수는 줄인 재료의 사건에서 직접 읽음 [추측] 도구 규칙
        sha, events = material["sha"], material["events"]
        row = self.limit_case(sha, [start(sha), ntdll(), entry(178, "0x140001000")] + events, META_TIME)
        self.assertEqual(row["candidate"], "entry → time_limit → " + detail)
        self.assertEqual(round_classify.grade_bottleneck(row["candidate"], row), grade)
        if clue_name:
            returns = [e for e in events if e["ev"] == "api_ret" and e["rax"] == "0x0"]
            ret = returns[-1]
            clue = next(e for e in reversed(events) if e.get("name") == clue_name)
            name = round_classify.short_name(ret["fn"])
            text = (clue["obj_name"] if clue_name == "NtCreateFile" else "ConnectEx") + " " + clue["status"]
            self.assertIn(f' · {name} 0 ×{len(returns)} (마지막 돌아옴 seq {ret["seq"]})'
                          f' ← 망 없음 {text} seq {clue["seq"]}'
                          f' · 끝까지 {events[-1]["seq"] - ret["seq"]} 줄 [추측]', row["note"])
        return row

    def test_send_offline_loop_wall(self):
        """세 번의 망 없음 실패와 마지막 결과·실마리·끝 거리 경계를 확인한다."""
        # r22 009d7da84784 · 05 400 ⑥ [추측] 도구 규칙
        for variant in ("base", "edge", "first", "no_clue", "rax1", "far"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["009d7da84784"])
                events = material["events"]
                returns = [e for e in events if e["ev"] == "api_ret"]
                clue = next(e for e in reversed(events) if e.get("name") == "NtCreateFile")
                if variant == "first":
                    del events[:events.index(returns[0]) + 1]
                if variant == "no_clue":
                    events.remove(clue)
                if variant == "rax1":
                    returns[-1]["rax"] = "0x1"
                if variant in ("edge", "far"):
                    events[-1]["seq"] = returns[-1]["seq"] + round_classify.SEND_OFFLINE_END_LINES
                    events[-1]["seq"] += int(variant == "far")
                active = variant in ("base", "edge")
                detail = "WinHttpSendRequest" + (" → connect_offline_retry" if active else "")
                grade = ("faithful", "limit_connect_retry") if active else ("undecided", "limit_service_wall")
                self.check_loop(material, detail, grade, "NtCreateFile" if active else None)

    def test_send_offline_loop_tail(self):
        """끝 창 밖의 ConnectEx 고리를 살리고 끝 기본 대답 수와 기존 창 고리를 보존한다."""
        # r22 3bb5bf520eb2 · 05 400 ⑥ · wait 를 늘려 진짜 끝 창처럼 ConnectEx 를 밀어냄 [추측] 도구 규칙
        for variant in ("base", "no_connect", "near"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["3bb5bf520eb2"])
                events = material["events"]
                wait = next(e for e in events if e.get("name") == "NtWaitForSingleObject")
                if variant != "near":
                    events[events.index(wait):events.index(wait) + 1] = [
                        dict(wait, seq=wait["seq"] + i) for i in range(round_classify.NET_TAIL_LINES)]
                if variant == "no_connect":
                    events[:] = [e for e in events if e.get("name") != "NtDeviceIoControlFile"]
                detail = {"base": "HttpSendRequestW → connect_offline_retry", "no_connect": "NtWaitForSingleObject",
                          "near": "NtDeviceIoControlFile → connect_offline_retry"}[variant]
                grade = ("fault", "limit_tail_defaults") if variant == "no_connect" else (
                    "faithful", "limit_connect_retry")
                row = self.check_loop(material, detail, grade, "NtDeviceIoControlFile" if variant == "base" else None)
                if variant == "base":
                    tail = events[-round_classify.GRADE_TAIL_LINES:]
                    count = sum(e["ev"] == "syscall" and e.get("by") == "default" for e in tail)
                    self.assertEqual(int(row["tail_defaults"]), count)


class X86WallWordTest(CaseTest):
    """x86 벽 말과 장부 자식·끝 뒤 send 의 경계를 확인한다."""

    limit_case = LogLoopTest.limit_case
    check_loop = SendOfflineLoopTest.check_loop
    materials = {
        # r22 00095f51eb3f seq 778 → … → 1396 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "00095f51eb3f": r'''{"sha":"00095f51eb3faa8a93601bf0e5ad896ee8b111d844e7413dc7fcbb4e2d370df1","set":"malware_x86","events":[
{"seq":778,"ev":"image_map","pid":"0x1004","tid":"0x1008","fn":"NtMapViewOfSection","name":"USER32.dll","path":"C:\\WINDOWS\\SysWOW64\\USER32.dll","base":"0x77880000","size":"0x1e7000"}
,
{"seq":1394,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1f72","num":"0x8e","name":"NtAlpcSendWaitReceivePort","args":["0x98","0x20000","0x7fbfdea0","0x0","0x7fbfdea0","0x7fbfde60","0x0","0x0"],"status":"0x00000000","by":"default","team_reason":"legacy_lpc_message_service_unconfigured"}
,
{"seq":1395,"ev":"stop","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_READ_UNMAPPED","rip":"0x778b125b","rsp":"0x7fbbf430","rcx":"0x0","insn_bytes":"f601040f843a010000c7051cfd9577","mem":{"addr":"0x0","state":"free"}}
,
{"seq":1396,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r22 00065e5ed7cf seq 7 → … → 1170 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "00065e5ed7cf": r'''{"sha":"00065e5ed7cffbb9bb4090711edbb5570790b981913bf65ec9eb9dd8539438e2","set":"malware_x86","events":[
{"seq":7,"ev":"image_map","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SYSTEM32\\ntdll.dll","base":"0x7ffafb660000","size":"0x267000"}
,
{"seq":8,"ev":"image_map","fn":"MmMapViewOfSectionEx","name":"ntdll.dll","path":"C:\\WINDOWS\\SysWOW64\\ntdll.dll","base":"0x77e40000","size":"0x1bf000"}
,
{"seq":1168,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c0fc2","num":"0x10","name":"NtQueryObject","args":["0xcc","0x1","0x7fbfe2c0","0x210","0x0"],"status":"0x00000000","by":"default","team_reason":"object_name_information_unavailable"}
,
{"seq":1169,"ev":"stop","pid":"0x1004","tid":"0x1008","reason":"UC_ERR_READ_UNMAPPED","rip":"0x7ffafb7c6592","rsp":"0x7fbfe228","rcx":"0x5e00a0","insn_bytes":"0f1004114883c110f6c10f74124883","mem":{"addr":"0x0","state":"free"}}
,
{"seq":1170,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r22 009b2025c432 seq 986 → … → 1395 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "009b2025c432": r'''{"sha":"009b2025c43202f2c643e46d27b30ca5e0f33b7da37841a661838aa07ac34938","set":"malware_x86","events":[
{"seq":986,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff91f81","num":"0x1a0008","name":"NtWriteFile","args":["0x0","0x0","0x0","0x0","0x7fbfeed8","0x514768","0x2b","0x0","0x0"],"status":"0xc0000008","by":"team"}
,
{"seq":987,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff91f81","num":"0x1a0008","name":"NtWriteFile","args":["0x0","0x0","0x0","0x0","0x7fbfeed8","0x7fbbfe67","0x1","0x0","0x0"],"status":"0xc0000008","by":"team"}
,
{"seq":1393,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ff91f81","num":"0x7002c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x2","0x206","0x77eb9c7c"],"status":"0x00000000","by":"team"}
,
{"seq":1394,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000002"}
,
{"seq":1395,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r22 70ed41327068 seq 180 → … → 54990 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "70ed41327068": r'''{"sha":"70ed41327068060f68a7272cc705ba1eecfa11430e308023eb82d7964f42ed1d","set":"malware","events":[
{"seq":180,"ev":"entry","pid":"0x1004","tid":"0x1008","addr":"0x7ff61a392be8"}
,
{"seq":54747,"ev":"syscall","pid":"0x1004","tid":"0x100c","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fafcf38","0x7fafcfd8","0x2000000","0x2000000","0x0","0x0","0x0","0x1","0x25996e1c7c0","0x7fafd370","0x7fafddc0"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0x8c","ThreadHandle":"0x90"},"child":{"pid":"0x3004","tid":"0x3008","image_path":"C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\MSBuild.exe","command_line":"\"C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\MSBuild.exe\""}}
,
{"seq":54860,"ev":"syscall","pid":"0x1004","tid":"0x100c","rip":"0x7ffafb7c1262","num":"0x25","name":"NtQueryInformationThread","args":["0x90","0x1d","0x25996e00000","0x2cc","0x0"],"status":"0xc000000d","by":"team"}
,
{"seq":54988,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c1342","num":"0x2c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x0","0x7fbffd80","0x7fbff898"],"status":"0x00000000","by":"team"}
,
{"seq":54989,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000000"}
,
{"seq":54990,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r22 37df2119a4cd seq 1440 → … → 1913 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "37df2119a4cd": r'''{"sha":"37df2119a4cd4d7ffe8ca784411fbf7838b676efb9a27cd5db4e9a357c8b17ef","set":"malware_x86","events":[
{"seq":1440,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfe3a8","0x7fbfe3d8","0x2000000","0x2000000","0x7fbfee30","0x0","0x204","0x7ffa00000001","0x187310","0x7fbfe520","0x7fbfed00"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0xcc","ThreadHandle":"0xd0"},"child":{"pid":"0x3004","tid":"0x3008","image_path":"C:\\Users\\acl11\\Desktop\\37df2119a4cd4d7ffe8ca784411fbf7838b676efb9a27cd5db4e9a357c8b17ef.exe","command_line":"37df2119a4cd4d7ffe8ca784411fbf7838b676efb9a27cd5db4e9a357c8b17ef.exe"}}
,
{"seq":1579,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0xfff91f81","num":"0xd0004","name":"NtWaitForSingleObject","args":["0xcc","0x0","0x0","0x77eba0cc"],"status":"0x00000000","by":"default","team_reason":"wait_would_block"}
,
{"seq":1911,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0xfff91f81","num":"0x7002c","name":"NtTerminateProcess","args":["0xffffffffffffffff","0x103","0x202","0x77eb9c7c"],"status":"0x00000000","by":"team"}
,
{"seq":1912,"ev":"process_exit","pid":"0x1004","tid":"0x1008","status":"0x00000103"}
,
{"seq":1913,"ev":"run_end","pid":"0x1004","tid":"0x1008","exit":0}
],"diag":""}''',
        # r22 4cf1a43a0610 seq 513 → … → 5255 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "4cf1a43a0610": r'''{"sha":"4cf1a43a06108184d1ce4fd1c2dac70cdb98fdfb168e0949f84ce88a1e437a00","set":"malware","events":[
{"seq":513,"ev":"entry","pid":"0x1004","tid":"0x1008","addr":"0x7ff61a371150"}
,
{"seq":5196,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c27d2","num":"0xd1","name":"NtCreateUserProcess","args":["0x7fbfce58","0x7fbfcef8","0x2000000","0x2000000","0x0","0x0","0x25900000200","0x1","0x25996e300b0","0x7fbfd290","0x7fbfdce0"],"status":"0x00000000","by":"team","out":{"ProcessHandle":"0x164","ThreadHandle":"0x168"},"child":{"pid":"0x3004","tid":"0x3008","image_path":"C:\\Users\\acl11\\AppData\\Local\\Temp\\IXP000.TMP\\AutoIt3.exe","command_line":"C:\\Users\\acl11\\AppData\\Local\\Temp\\IXP000.TMP\\AutoIt3.exe  Example.a3x"}}
,
{"seq":5254,"ev":"stop","pid":"0x1004","tid":"0x1018","reason":"NO_READY_THREAD","rip":"0x7ffafb7c1824","rsp":"0x7f9ffbb8","waiters":[{"tid":"0x1008","rip":"0x7ffafb7c0e42","num":"0x4","name":"NtWaitForSingleObject","args":["0x164","0x0","0x0","0xf"],"deadline":false}]}
,
{"seq":5255,"ev":"run_end","pid":"0x1004","tid":"0x1018","exit":0}
],"diag":""}''',
        # r22 89de93e69e89 seq 11207 → … → 573198 · QA 398 ①·③ · 403a 판정 [추측] 도구 규칙
        "89de93e69e89": r'''{"sha":"89de93e69e898d5da92c572f472fc8d0b3b1162eb8d98d4790d2fd6ff849de5b","set":"malware","events":[
{"seq":11207,"ev":"process_exit","pid":"0x1030","tid":"0x1034","status":"0x00000001"}
,
{"seq":572064,"ev":"api_call","pid":"0x1004","tid":"0x5be4","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffaf8b58580","caller":"anon","callee":"sys","from":"0x3600384cd","args":["0x25996eaa2a0","0x0","0x0","0x7fbfedf8","0x159","0x159","0x0","0x0"]}
,
{"seq":572153,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffaf8b58580","caller":"anon","callee":"sys","from":"0x3600384cd","args":["0x25996ea94f0","0x0","0x0","0x0","0x0","0x0","0x0","0x64003800630066"]}
,
{"seq":572472,"ev":"syscall","pid":"0x1004","tid":"0x5bf0","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f6fef80","0x3","0x7f6fefa8","0x7f6fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":572499,"ev":"api_ret","pid":"0x1004","tid":"0x5be4","call":572064,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":572549,"ev":"syscall","pid":"0x1004","tid":"0x5b80","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f8fef80","0x3","0x7f8fefa8","0x7f8fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":572574,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":572153,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":572627,"ev":"api_call","pid":"0x1004","tid":"0x5bf8","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffaf8b58580","caller":"anon","callee":"sys","from":"0x3600384cd","args":["0x25996ea8740","0x0","0x0","0x7fbfedf8","0x159","0x159","0x0","0x0"]}
,
{"seq":572699,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"winhttp.dll!WinHttpSendRequest","to":"0x7ffaf8b58580","caller":"anon","callee":"sys","from":"0x3600384cd","args":["0x25996eaa2a0","0x0","0x0","0x0","0x0","0x0","0x0","0x64003800630066"]}
,
{"seq":573040,"ev":"syscall","pid":"0x1004","tid":"0x5c0c","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f6fef80","0x3","0x7f6fefa8","0x7f6fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":573067,"ev":"api_ret","pid":"0x1004","tid":"0x5bf8","call":572627,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":573129,"ev":"syscall","pid":"0x1004","tid":"0x5b80","rip":"0x7ffafb7c1862","num":"0x55","name":"NtCreateFile","args":["0x7f8fef80","0x3","0x7f8fefa8","0x7f8fef88","0x0","0x80","0x3","0x3","0x0","0x0","0x0"],"obj_root":"0x0","obj_name":"\\Device\\RasAcd","obj_attr":"0x40","status":"0xc0000034","by":"team"}
,
{"seq":573151,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":572699,"fn":"winhttp.dll!WinHttpSendRequest","rax":"0x0"}
,
{"seq":573198,"ev":"api_call","pid":"0x1004","tid":"0x5c10","fn":"winhttp.dll!WinHttpAddRequestHeaders","to":"0x7ffaf8b5ad50","caller":"anon","callee":"sys","from":"0x3600383c1","args":["0x25996eaabc0","0x25996e5f060","0xffffffff","0xa0000000","0x0","0x0","0x800100","0x0"]}
],"diag":""}''',
    }


    def wall_case(self, material):
        """재료의 식별자·사건을 풀어 같은 실행 틀로 분류한다."""
        # QA 398 ①·③ · r22 재료를 변형마다 새로 읽음 [추측] 도구 규칙
        sha, set_name, events = material["sha"], material["set"], material["events"]
        return self.run_case(sha, set_name, [start(sha)] + events, META_EXIT0)

    def test_stop_csr_message_default(self):
        """같은 스레드 바로 앞 CSR 기본 대답만 붙이고 모듈 표기는 보존한다."""
        # QA 398 ① · r22 00095f51eb3f [추측] 도구 규칙
        for variant in ("base", "upper", "reason", "tid", "gap", "team"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["00095f51eb3f"])
                image, call, stop = material["events"][:3]
                if variant == "upper":
                    image["name"] = "USER32.DLL"
                if variant == "reason":
                    call["team_reason"] = "legacy_lpc_message_access_unverified"
                if variant == "tid":
                    call["tid"] = "0x100c"
                if variant == "gap":
                    call["seq"] -= 1
                if variant == "team":
                    call["by"] = "team"
                    del call["team_reason"]
                rva = int(stop["rip"], 16) - int(image["base"], 16)
                piece = f'user32.dll+0x{rva:x}'
                expected = "init → cpu_exception → UC_ERR_READ_UNMAPPED → " + piece
                if variant in ("base", "upper"):
                    expected += " → csr_message_default"
                row = self.wall_case(material)
                self.assertEqual(row["candidate"], expected)
                self.assertIn(f'rip {image["name"]}+0x{rva:x}', row["note"])

    def test_stop_key_name_default(self):
        """복사 함수 범위 안팎과 기본 대답 여부에 따라 key 말을 붙인다."""
        # QA 398 ① · r22 00065e5ed7cf [추측] 도구 규칙
        for variant in ("base", "copy_end", "outside", "team"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["00065e5ed7cf"])
                events = material["events"]
                image = next(e for e in events if "system32" in e.get("path", "").casefold())
                call, stop = events[2:4]
                base = int(image["base"], 16)
                if variant == "copy_end":
                    stop["rip"] = hex(base + 0x166604)
                if variant == "outside":
                    stop["rip"] = hex(base + round_classify.RTL_COPY_MEMORY[1])
                if variant == "team":
                    call["by"] = "team"
                piece = f'ntdll.dll+0x{int(stop["rip"], 16) - base:x}'
                if variant != "team":
                    piece = (piece if variant == "outside" else "RtlCopyMemory") + " → key_name_default"
                row = self.wall_case(material)
                self.assertEqual(row["candidate"], "init → cpu_exception → UC_ERR_READ_UNMAPPED → " + piece)

    def test_exit_std_handle_zero(self):
        """실패 종료 전 핸들 0 쓰기만 표준 핸들 말로 고른다."""
        # QA 398 ① · r22 009b2025c432 [추측] 도구 규칙
        for variant in ("base", "zero", "handle"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["009b2025c432"])
                events = material["events"]
                writes = [e for e in events if e.get("name") == "NtWriteFile"]
                ended = next(e for e in events if e["ev"] == "process_exit")
                if variant == "zero":
                    ended["status"] = "0x00000000"
                if variant == "handle":
                    for write in writes:
                        write["args"][0] = "0x8"
                row = self.wall_case(material)
                expected = "exit → syscall_fail → NtWriteFile → std_handle_zero" if variant == "base" else "done"
                self.assertEqual(row["candidate"], expected)
                if variant == "base":
                    first = writes[0]["seq"]
                    self.assertEqual(row["end_seq"], first)
                    note = (f"NtWriteFile 핸들 0 → 0x{round_classify.HANDLE_ZERO_STATUS:08x}"
                            f' ×{len(writes)} 첫 seq {first} → 끝 (process_exit {ended["status"]}'
                            f' seq {ended["seq"]}) — 표준 핸들 0 [추측]')
                    self.assertEqual(row["note"], note)

    def test_root_child_context_fail(self):
        """안 돈 자식의 문맥 질문 실패가 끝 문턱 안에 있을 때만 고른다."""
        # QA 398 ③ · r22 70ed41327068 [추측] 도구 규칙
        for variant in ("base", "edge", "far", "ran"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["70ed41327068"])
                events = material["events"]
                made, query, terminate = events[1:4]
                if variant in ("edge", "far"):
                    shift = query["seq"] + round_classify.CHILD_CONTEXT_LINES - terminate["seq"]
                    shift += int(variant == "far")
                    for event in events[-3:]:
                        event["seq"] += shift
                if variant == "ran":
                    events.insert(2, dict(ev="entry", seq=made["seq"] + 1, pid=made["child"]["pid"],
                                          tid=made["child"]["tid"], addr="0x140001000"))
                row = self.wall_case(material)
                active = variant in ("base", "edge")
                expected = "exit → syscall_fail → NtQueryInformationThread → child_not_running" if active else "done"
                self.assertEqual(row["candidate"], expected)
                if active:
                    self.assertEqual(row["end_seq"], query["seq"])
                    self.assertIn(f'→ {terminate["seq"] - query["seq"]} 줄 뒤 끝', row["note"])
                    self.assertIn(f'안 돈 자식 0x{int(made["child"]["pid"], 16):x}', row["note"])

    def test_root_exit_still_active(self):
        """안 돈 자식과 STILL_ACTIVE 종료를 함께 보되 다른 종료값은 둔다."""
        # QA 398 ③ · r22 37df2119a4cd [추측] 도구 규칙
        for variant in ("base", "one"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["37df2119a4cd"])
                events = material["events"]
                made = events[0]
                ended = next(e for e in events if e["ev"] == "process_exit")
                if variant == "one":
                    ended["status"] = "0x00000001"
                row = self.wall_case(material)
                expected = "exit → fail_exit → " + ended["status"] + " → child_not_running"
                self.assertEqual(row["candidate"], expected if variant == "base" else "done")
                if variant == "base":
                    self.assertEqual(row["end_seq"], ended["seq"])
                    self.assertIn(f'안 돈 자식 0x{int(made["child"]["pid"], 16):x}', row["note"])

    def test_deadlock_unrun_child(self):
        """안 돈 자식 프로세스 핸들 기다림과 스레드 핸들을 가른다."""
        # QA 398 ① · r22 4cf1a43a0610 seq 5196 → 5254 [추측] 도구 규칙
        for variant in ("base", "thread"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["4cf1a43a0610"])
                made, stop = material["events"][1:3]
                waiter = stop["waiters"][0]
                if variant == "thread":
                    waiter["args"][0] = made["out"]["ThreadHandle"]
                row = self.wall_case(material)
                expected = "entry → deadlock → NtWaitForSingleObject"
                self.assertEqual(row["candidate"], expected + (" → child_not_running" if variant == "base" else ""))
                if variant == "base":
                    self.assertTrue(row["note"].endswith(
                        f' · 기다림 핸들 {waiter["args"][0]} = 안 돈 자식 0x{int(made["child"]["pid"], 16):x} [추측]'))

    def test_send_offline_after_child_exit(self):
        """자식 끝 뒤에도 send 실패 고리를 세고 마지막 성공이면 말을 거둔다."""
        # 403a 판정 · r22 89de93e69e89 [추측] 도구 규칙
        for variant in ("base", "rax1", "no_child"):
            with self.subTest(variant=variant):
                self.setUp()
                material = json.loads(self.materials["89de93e69e89"])
                events = material["events"]
                if variant == "rax1":
                    ret = next(e for e in reversed(events) if e["ev"] == "api_ret")
                    ret["rax"] = "0x1"
                if variant == "no_child":
                    events[:] = [e for e in events if e["ev"] != "process_exit"]
                active = variant != "rax1"
                detail = "WinHttpSendRequest → connect_offline_retry" if active else "NtCreateFile"
                grade = ("faithful", "limit_connect_retry") if active else ("undecided", "limit_service_wall")
                self.check_loop(material, detail, grade, "NtCreateFile" if active else None)


class LateHardTest(CaseTest):
    """467b — 늦은 루트 하드 에러와 HotPatch 기본 대답 거름의 경계를 확인한다."""

    def test_late_delphi(self):
        # p03 521fbefb2477 seq 935031 → 935058 → 936156 — 끝 시작 뒤 하드 에러, 종료 0 아님일 때만 6a″.
        sha = "521fbefb247706537f3b0f629c3e832db3a926d7fe47337d14d13e9cdc77e26f"
        events = [start(sha), entry(2065, "0x8f9d44"),
                  sc(935031, "NtTerminateProcess", ["0x0", "0xc0000008"]),
                  sc(935058, "NtRaiseHardError", ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbf4d0"],
                     by="default", reason="hard_error_dialog_unsupported"),
                  call(935061, "KERNEL32.DLL!RtlUnwind"),
                  sc(935063, "NtQueryInformationProcess", [SELF, "0x22"]),
                  ret(935065, 935061, "KERNEL32.DLL!RtlUnwind", "0x0"),
                  sc(936045, "NtTerminateProcess", ["0x0", "0x1"], by="default",
                     reason="terminate_null_handle_after_terminating_unverified"),
                  sc(936155, "NtTerminateProcess", [SELF, "0x1"])]
        for status, candidate in (("0xc0000008", "exit → hard_error → 0xd0000144"), ("0x00000000", "done")):
            with self.subTest(status=status):
                self.setUp()
                row = self.run_case(sha, "pfuzzer", events + finish(936156, status), META_EXIT0)
                self.assertEqual(row["candidate"], candidate)
                if candidate != "done":
                    self.assertEqual(row["end_seq"], 935058)
                    self.assertTrue(row["note"].startswith("NtRaiseHardError 0xd0000144 seq 935058 → 끝 ("))

    def test_late_root_only(self):
        # p03 3c096962f3f4 seq 3710 → 3765 — 자식 하드 에러는 루트 done 유지, 만든 루트 3720 꼴은 6a″.
        sha = "3c096962f3f447b1a0d136c730f0d979faafb01f22eddedccfc801bc167e0925"
        hard = sc(3710, "NtRaiseHardError", ["0xc0000145", "0x1", "0x0", "0x7fbfee50", "0x1", "0x7fbbfc80"],
                  by="default", reason="hard_error_dialog_unsupported")
        child = [child_map(2992, "cmd.exe", "0x5f000", "0x100c"), child_made(2995, "0x100c", "0x1010"),
                 on("0x100c", hard, "0x1010"),
                 on("0x100c", sc(3711, "NtTerminateProcess", [SELF, "0xc0000142"]), "0x1010"),
                 on("0x100c", finish(3712, "0xc0000142")[0], "0x1010")]
        for root, candidate in ((False, "done"), (True, "exit → hard_error → 0xc0000145")):
            with self.subTest(root=root):
                self.setUp()
                events = [start(sha), entry(773, "0x4b5d8e")] + ([] if root else child)
                events += [sc(3716, "NtTerminateProcess", ["0x0", "0xffffffff"])]
                if root:  # 만든 이벤트 — 대표 없음, 같은 오류를 루트 끝 시작 뒤로 옮긴 경계.
                    events.append(dict(hard, seq=3720))
                events += [sc(3764, "NtTerminateProcess", [SELF, "0xffffffff"])] + finish(3765, "0xffffffff")
                self.assertEqual(self.run_case(sha, "pfuzzer", events, META_EXIT0)["candidate"], candidate)

    def test_far_exit_hard(self):
        # p03 대표 없음 (만든 이벤트) seq 10 → 20 — 셈 부름 둘로 6a′ 거리 밖, 6a″ 는 종료 0 아님만 잡음.
        sha = "d" * 64
        events = [start(sha), entry(5, "0x140001000"),
                  sc(10, "NtRaiseHardError", ["0xd0000144", "0x4"],
                     by="default", reason="hard_error_dialog_unsupported")]
        events += NotHitTest.counted_call(self, 13, "kernel32.dll!SetEvent", "NtSetEvent")
        events += NotHitTest.counted_call(self, 16, "kernel32.dll!ReadFile", "NtReadFile")
        for value, candidate in (("0x1", "exit → hard_error → 0xd0000144"), ("0x0", "done")):
            with self.subTest(value=value):
                self.setUp()
                tail = [sc(19, "NtTerminateProcess", [SELF, value])] + finish(20, f"0x{int(value, 16):08x}")
                row = self.run_case(sha, "pfuzzer", events + tail, META_EXIT0)
                self.assertEqual(row["candidate"], candidate)
                if candidate != "done":
                    self.assertEqual(row["end_seq"], 10)

    def test_hot_patch_vb6(self):
        # p03 027bf17a7ad0 seq 56435 → 57763 → 57766 — HotPatch 원인은 거르고 집계 1 유지, 늦은 하드 에러 판정.
        # 꾸밈은 seq 56281 NtTraceControl 기본 대답을 뺀 꼴 — 실로그 r03 은 exit → syscall_default → NtTraceControl (467b 02)
        sha = "027bf17a7ad08037899e5921cb5acc125156f6e5b65bbab8ad05465eb63a00ee"
        events = [start(sha), entry(2221, "0x89b641"), call(56280, "combase.dll!CoCreateInstance"),
                  sc(56435, "NtManageHotPatch", ["0x8", "0x7fbfe540", "0x30", "0x7fbbe620"],
                     by="default", reason="hot_patch_management_unverified"),
                  ret(56469, 56280, "combase.dll!CoCreateInstance", "0x0"),
                  sc(57736, "NtTerminateProcess", ["0x0", "0xc0000008"]),
                  sc(57763, "NtRaiseHardError", ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbf1b4"],
                     by="default", reason="hard_error_dialog_unsupported"),
                  sc(57765, "NtTerminateProcess", [SELF, "0x40010004"])] + finish(57766, "0xc0000008")
        row = self.run_case(sha, "pfuzzer", events, META_EXIT0)
        self.assertEqual(row["candidate"], "exit → hard_error → 0xd0000144")
        self.assertNotIn("NtManageHotPatch", row["candidate"])
        self.assertNotIn("NtManageHotPatch", row["note"])
        self.assertIn("NtManageHotPatch×1", row["default_top"])

    def test_hot_patch_done_note(self):
        # p03 7883f01096db seq 8893 → 8987 — 부름 밖 HotPatch 도 done note 에서 거르고 집계 1 유지.
        sha = "7883f01096db9bcf090c2317749b6873036c27ba92451b212b8645770e1f0b8a"
        events = [start(sha), entry(1230, "0x43576b"),
                  sc(8893, "NtManageHotPatch", ["0x8", "0x7fbfe540", "0x30", "0x7fbbf7b0"],
                     by="default", reason="hot_patch_management_unverified"),
                  sc(8910, "NtTerminateProcess", ["0x0", "0x0"]),
                  sc(8986, "NtTerminateProcess", [SELF, "0x0"])] + finish(8987, "0x00000000")
        row = self.run_case(sha, "pfuzzer", events, META_EXIT0)
        self.assertEqual(row["candidate"], "done")
        self.assertNotIn("NtManageHotPatch", row["note"])
        self.assertIn("NtManageHotPatch×1", row["default_top"])


class WerChildTest(CaseTest):
    """485b — 진짜 WER 넷과 일반 자식, 추적 경계 여섯을 확인한다."""

    def material_7539(self):
        """r485_rv1 7539259e161c의 판정에 필요한 원문 칸만 보존한다."""
        # r485_rv1 7539259e161c seq 0 · 140 · 773 · 774 · 848 · 868 · 869 · 870 · 874 · 1216 · 1219 · 1220 · 4017 · 4018
        events = [
            {"seq": 0, "ev": "run_start", "exe": "/sample/7539259e161ce051c5c4ef7e189a3caa8dffb27150631fdcd3da860451eb28ec.exe", "api": ["exe_dll", "exe_sys", "dll_exe", "dll_dll", "dll_sys", "sys_exe", "sys_dll", "anon_exe", "anon_dll", "anon_sys"]},
            {"seq": 140, "ev": "phase", "pid": "0x1004", "tid": "0x1008", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq": 773, "ev": "entry", "pid": "0x1004", "tid": "0x1008", "addr": "0x401000"},
            {"seq": 774, "ev": "exception", "pid": "0x1004", "tid": "0x1008", "reason": "UC_ERR_READ_UNMAPPED", "rip": "0x270cb", "rsp": "0x7fbbff70", "code": "0xc0000005", "info": ["0x0", "0x78d8655"], "first_chance": True, "mem": {"addr": "0x78d8655", "state": "free"}},
            {"seq": 848, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x604", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0xc0000061", "by": "team"},
            {"seq": 868, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "WerFault.exe", "path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "base": "0x400000", "size": "0x89000", "target": {"pid": "0x100c"}},
            {"seq": 869, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "base": "0x7ffafb660000", "size": "0x267000", "target": {"pid": "0x100c"}},
            {"seq": 870, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SysWOW64\\ntdll.dll", "base": "0x77e40000", "size": "0x1bf000", "target": {"pid": "0x100c"}},
            {"seq": 874, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x205", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0x00000000", "by": "team", "out": {"ProcessHandle": "0x108", "ThreadHandle": "0x104"}, "child": {"pid": "0x100c", "tid": "0x1010", "image_path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "command_line": "C:\\WINDOWS\\SysWOW64\\WerFault.exe -u -p 4100 -s 240"}},
            {"seq": 1216, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c3c52", "num": "0x175", "name": "NtRaiseHardError", "args": ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbfa58"], "status": "0x00000000", "by": "default", "team_reason": "hard_error_dialog_unsupported"},
            {"seq": 1219, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0xc0000005", "0x206", "0x0"], "status": "0x00000000", "by": "team"},
            {"seq": 1220, "ev": "process_exit", "pid": "0x1004", "tid": "0x1008", "status": "0xc0000005"},
            {"seq": 4017, "ev": "process_exit", "pid": "0x100c", "tid": "0x1010", "status": "0x00000001"},
            {"seq": 4018, "ev": "run_end", "pid": "0x100c", "tid": "0x1010", "exit": 0},
        ]
        return "7539259e161ce051c5c4ef7e189a3caa8dffb27150631fdcd3da860451eb28ec", events, {"exit_code": 0, "signal": None, "timed_out": False}

    def material_92c2(self):
        """r485_rv1 92c2785dee34의 판정에 필요한 원문 칸만 보존한다."""
        # r485_rv1 92c2785dee34 seq 0 · 140 · 1043 · 1044 · 1088 · 1108 · 1109 · 1110 · 1114 · 1257 · 1272 · 1275 · 1276 · 1437 · 2700 · 2701 · 3587 · 4256 · 4257 · 4258
        events = [
            {"seq": 0, "ev": "run_start", "exe": "/sample/92c2785dee343825573d78e50584f86d85a2c20363708782937e070a8ef1d997.exe", "api": ["exe_dll", "exe_sys", "dll_exe", "dll_dll", "dll_sys", "sys_exe", "sys_dll", "anon_exe", "anon_dll", "anon_sys"]},
            {"seq": 140, "ev": "phase", "pid": "0x1004", "tid": "0x1008", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq": 1043, "ev": "entry", "pid": "0x1004", "tid": "0x1008", "addr": "0x401000"},
            {"seq": 1044, "ev": "exception", "pid": "0x1004", "tid": "0x1008", "reason": "UC_ERR_EXCEPTION", "rip": "0x40323f", "rsp": "0x7fbbff78", "code": "0xc0000096", "info": [], "first_chance": True, "insn_bytes": "ef4dc5f539f1128b84ff8bff558bec"},
            {"seq": 1088, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x604", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0xc0000061", "by": "team"},
            {"seq": 1108, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "WerFault.exe", "path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "base": "0x400000", "size": "0x89000", "target": {"pid": "0x100c"}},
            {"seq": 1109, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "base": "0x7ffafb660000", "size": "0x267000", "target": {"pid": "0x100c"}},
            {"seq": 1110, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SysWOW64\\ntdll.dll", "base": "0x77e40000", "size": "0x1bf000", "target": {"pid": "0x100c"}},
            {"seq": 1114, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x205", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0x00000000", "by": "team", "out": {"ProcessHandle": "0x120", "ThreadHandle": "0x11c"}, "child": {"pid": "0x100c", "tid": "0x1010", "image_path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "command_line": "C:\\WINDOWS\\SysWOW64\\WerFault.exe -u -p 4100 -s 276"}},
            {"seq": 1257, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x1a", "name": "NtWaitForMultipleObjects32", "args": ["0x7fbbf9e000000003", "0x7fbbf9e0", "0x1", "0x0", "0x0"], "status": "0x00000000", "by": "default", "team_reason": "wait_object_type_unsupported"},
            {"seq": 1272, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c3c52", "num": "0x175", "name": "NtRaiseHardError", "args": ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbfa60"], "status": "0x00000000", "by": "default", "team_reason": "hard_error_dialog_unsupported"},
            {"seq": 1275, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0xc0000096", "0x206", "0x0"], "status": "0x00000000", "by": "team"},
            {"seq": 1276, "ev": "process_exit", "pid": "0x1004", "tid": "0x1008", "status": "0xc0000096"},
            {"seq": 1437, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ffafb7c1222", "num": "0x23", "name": "NtQueryVirtualMemory", "args": ["0xffffffffffffffff", "0x0", "0x4", "0x7fbfe508", "0x10", "0x0"], "status": "0x00000000", "by": "default", "team_reason": "information_class_unsupported"},
            {"seq": 2700, "ev": "api_call", "pid": "0x100c", "tid": "0x1010", "fn": "WerFault.exe+0x5b840", "to": "0x45b840", "caller": "sys", "callee": "exe", "from": "0x77d65d49", "from_mod": "KERNEL32.DLL", "args": ["0x7fc01000", "0x77d65d30", "0x7fbbffdc", "0x77eae1fb", "0x7fc01000", "0xa91b59f9", "0x0", "0x0"]},
            {"seq": 2701, "ev": "entry", "pid": "0x100c", "tid": "0x1010", "addr": "0x45b840"},
            {"seq": 3587, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ffafb7c1162", "num": "0x1d", "name": "NtCreateKey", "args": ["0x7fbfe478", "0xf013f", "0x7fbfe498", "0x0", "0x7fbfe570", "0x0", "0x7fbbf7ac"], "obj_root": "0xfc", "obj_name": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CPSS", "obj_attr": "0x40", "status": "0x00000000", "by": "team", "out": {"KeyHandle": "0x248", "Disposition": "0x2"}},
            {"seq": 4256, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0x1", "0x202", "0x77eb9c7c"], "status": "0x00000000", "by": "team"},
            {"seq": 4257, "ev": "process_exit", "pid": "0x100c", "tid": "0x1010", "status": "0x00000001"},
            {"seq": 4258, "ev": "run_end", "pid": "0x100c", "tid": "0x1010", "exit": 0},
        ]
        return "92c2785dee343825573d78e50584f86d85a2c20363708782937e070a8ef1d997", events, {"exit_code": 0, "signal": None, "timed_out": False}

    def material_2e59(self):
        """r485_rv1 2e59b2c58368의 판정에 필요한 원문 칸만 보존한다."""
        # r485_rv1 2e59b2c58368 seq 0 · 140 · 1040 · 1041 · 1115 · 1135 · 1136 · 1137 · 1141 · 1299 · 1302 · 1303 · 4284 · 4285
        events = [
            {"seq": 0, "ev": "run_start", "exe": "/sample/2e59b2c583685ea874b84874b1f6515d73d7c5f0766b4aa0693187d5c2d244ad.exe", "api": ["exe_dll", "exe_sys", "dll_exe", "dll_dll", "dll_sys", "sys_exe", "sys_dll", "anon_exe", "anon_dll", "anon_sys"]},
            {"seq": 140, "ev": "phase", "pid": "0x1004", "tid": "0x1008", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq":1040,"ev":"syscall","pid":"0x1004","tid":"0x1008","rip":"0x7ffafb7c4812","num":"0x1d3","name":"NtTestAlert","args":["0x0","0x0","0x7fbfe478","0x0"],"status":"0x00000000","by":"team"},
            {"seq": 1041, "ev": "exception", "pid": "0x1004", "tid": "0x1008", "reason": "UC_ERR_FETCH_UNMAPPED", "rip": "0x0", "rsp": "0x7fbbff78", "code": "0xc0000005", "info": ["0x8", "0x0"], "first_chance": True, "mem": {"addr": "0x0", "state": "free"}},
            {"seq": 1115, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x604", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0xc0000061", "by": "team"},
            {"seq": 1135, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "WerFault.exe", "path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "base": "0x400000", "size": "0x89000", "target": {"pid": "0x100c"}},
            {"seq": 1136, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "base": "0x7ffafb660000", "size": "0x267000", "target": {"pid": "0x100c"}},
            {"seq": 1137, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SysWOW64\\ntdll.dll", "base": "0x77e40000", "size": "0x1bf000", "target": {"pid": "0x100c"}},
            {"seq": 1141, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x205", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0x00000000", "by": "team", "out": {"ProcessHandle": "0x124", "ThreadHandle": "0x120"}, "child": {"pid": "0x100c", "tid": "0x1010", "image_path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "command_line": "C:\\WINDOWS\\SysWOW64\\WerFault.exe -u -p 4100 -s 268"}},
            {"seq": 1299, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c3c52", "num": "0x175", "name": "NtRaiseHardError", "args": ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbfa60"], "status": "0x00000000", "by": "default", "team_reason": "hard_error_dialog_unsupported"},
            {"seq": 1302, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0xc0000005", "0x206", "0x0"], "status": "0x00000000", "by": "team"},
            {"seq": 1303, "ev": "process_exit", "pid": "0x1004", "tid": "0x1008", "status": "0xc0000005"},
            {"seq": 4284, "ev": "process_exit", "pid": "0x100c", "tid": "0x1010", "status": "0x00000001"},
            {"seq": 4285, "ev": "run_end", "pid": "0x100c", "tid": "0x1010", "exit": 0},
        ]
        return "2e59b2c583685ea874b84874b1f6515d73d7c5f0766b4aa0693187d5c2d244ad", events, {"exit_code": 0, "signal": None, "timed_out": False}

    def material_2d15(self):
        """r485_rv1 2d153f5e7426의 판정에 필요한 원문 칸만 보존한다."""
        # r485_rv1 2d153f5e7426 seq 0 · 140 · 298 · 1311 · 1441 · 1520 · 1540 · 1541 · 1542 · 1546 · 1860 · 1889 · 1898 · 1899 · 4696 · 4697
        events = [
            {"seq": 0, "ev": "run_start", "exe": "/sample/2d153f5e7426754a183c8fb3790ae14147951750d6f99b722814e8e5b487b60b.exe", "api": ["exe_dll", "exe_sys", "dll_exe", "dll_dll", "dll_sys", "sys_exe", "sys_dll", "anon_exe", "anon_dll", "anon_sys"]},
            {"seq": 140, "ev": "phase", "pid": "0x1004", "tid": "0x1008", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq": 298, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "NtMapViewOfSection", "name": "KERNEL32.DLL", "path": "C:\\WINDOWS\\SysWOW64\\KERNEL32.DLL", "base": "0x77d50000", "size": "0xf0000"},
            {"seq": 1311, "ev": "entry", "pid": "0x1004", "tid": "0x1008", "addr": "0x40d3a7"},
            {"seq": 1441, "ev": "exception", "pid": "0x1004", "tid": "0x1008", "reason": "UC_ERR_READ_UNMAPPED", "rip": "0x77d81afb", "rsp": "0x7fbbfedc", "code": "0xc0000005", "info": ["0x0", "0x1591d8"], "first_chance": True, "mem": {"addr": "0x1591d8", "state": "free"}},
            {"seq": 1520, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x604", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0xc0000061", "by": "team"},
            {"seq": 1540, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "WerFault.exe", "path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "base": "0x400000", "size": "0x89000", "target": {"pid": "0x100c"}},
            {"seq": 1541, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "base": "0x7ffafb660000", "size": "0x267000", "target": {"pid": "0x100c"}},
            {"seq": 1542, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SysWOW64\\ntdll.dll", "base": "0x77e40000", "size": "0x1bf000", "target": {"pid": "0x100c"}},
            {"seq": 1546, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x205", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfecb0"], "status": "0x00000000", "by": "team", "out": {"ProcessHandle": "0x1a4", "ThreadHandle": "0x1a0"}, "child": {"pid": "0x100c", "tid": "0x1010", "image_path": "C:\\WINDOWS\\SysWOW64\\WerFault.exe", "command_line": "C:\\WINDOWS\\SysWOW64\\WerFault.exe -u -p 4100 -s 396"}},
            {"seq": 1860, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ffafb7c1222", "num": "0x23", "name": "NtQueryVirtualMemory", "args": ["0xffffffffffffffff", "0x0", "0x4", "0x7fbfe508", "0x10", "0x0"], "status": "0x00000000", "by": "default", "team_reason": "information_class_unsupported"},
            {"seq": 1889, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c3c52", "num": "0x175", "name": "NtRaiseHardError", "args": ["0xd0000144", "0x4", "0x0", "0x7fbfee40", "0x1", "0x7fbbf9c8"], "status": "0x00000000", "by": "default", "team_reason": "hard_error_dialog_unsupported"},
            {"seq": 1898, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0xc0000005", "0x206", "0x0"], "status": "0x00000000", "by": "team"},
            {"seq": 1899, "ev": "process_exit", "pid": "0x1004", "tid": "0x1008", "status": "0xc0000005"},
            {"seq": 4696, "ev": "process_exit", "pid": "0x100c", "tid": "0x1010", "status": "0x00000001"},
            {"seq": 4697, "ev": "run_end", "pid": "0x100c", "tid": "0x1010", "exit": 0},
        ]
        return "2d153f5e7426754a183c8fb3790ae14147951750d6f99b722814e8e5b487b60b", events, {"exit_code": 0, "signal": None, "timed_out": False}

    def material_0f01(self):
        """r485_rv1 0f01e1755973의 판정에 필요한 원문 칸만 보존한다."""
        # r485_rv1 0f01e1755973 seq 0 · 140 · 1439 · 2278 · 2279 · 2280 · 2284 · 2720 · 2721 · 2851 · 3000 · 15267 · 26777 · 26778 · 26779
        events = [
            {"seq": 0, "ev": "run_start", "exe": "/sample/0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545.exe", "api": ["exe_dll", "exe_sys", "dll_exe", "dll_dll", "dll_sys", "sys_exe", "sys_dll", "anon_exe", "anon_dll", "anon_sys"]},
            {"seq": 140, "ev": "phase", "pid": "0x1004", "tid": "0x1008", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq": 1439, "ev": "entry", "pid": "0x1004", "tid": "0x1008", "addr": "0x407e36"},
            {"seq": 2278, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545.exe", "path": "C:\\Users\\acl11\\Desktop\\0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545.exe", "base": "0x400000", "size": "0xc5000", "target": {"pid": "0x100c"}},
            {"seq": 2279, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", "base": "0x7ffafb660000", "size": "0x267000", "target": {"pid": "0x100c"}},
            {"seq": 2280, "ev": "image_map", "pid": "0x1004", "tid": "0x1008", "fn": "MmMapViewOfSectionEx", "name": "ntdll.dll", "path": "C:\\WINDOWS\\SysWOW64\\ntdll.dll", "base": "0x77e40000", "size": "0x1bf000", "target": {"pid": "0x100c"}},
            {"seq": 2284, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ffafb7c27d2", "num": "0xd1", "name": "NtCreateUserProcess", "args": ["0x7fbfe3a8", "0x7fbfe3d8", "0x2000000", "0x2000000", "0x0", "0x0", "0x0", "0x7ffa00000001", "0x187310", "0x7fbfe520", "0x7fbfed10"], "status": "0x00000000", "by": "team", "out": {"ProcessHandle": "0x1ac", "ThreadHandle": "0x1a8"}, "child": {"pid": "0x100c", "tid": "0x1010", "image_path": "C:\\Users\\acl11\\Desktop\\0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545.exe", "command_line": "0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545.exe"}},
            {"seq": 2720, "ev": "syscall", "pid": "0x1004", "tid": "0x1008", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0x0", "0x206", "0x77eb9c7c"], "status": "0x00000000", "by": "team"},
            {"seq": 2721, "ev": "process_exit", "pid": "0x1004", "tid": "0x1008", "status": "0x00000000"},
            {"seq": 2851, "ev": "phase", "pid": "0x100c", "tid": "0x1010", "fn": "LdrpInitializeProcess", "status": "0x00000000"},
            {"seq": 3000, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ffafb7c1242", "num": "0x24", "name": "NtOpenThreadToken", "args": ["0xfffffffffffffffe", "0x2001c", "0x0", "0x7fbfe5c0"], "status": "0xc000007c", "by": "team"},
            {"seq": 15267, "ev": "entry", "pid": "0x100c", "tid": "0x1014", "addr": "0x4596eb"},
            {"seq": 26777, "ev": "syscall", "pid": "0x100c", "tid": "0x1010", "rip": "0x7ff91f81", "num": "0x7002c", "name": "NtTerminateProcess", "args": ["0xffffffffffffffff", "0x7d0", "0x206", "0x77eb9c7c"], "status": "0x00000000", "by": "team"},
            {"seq": 26778, "ev": "process_exit", "pid": "0x100c", "tid": "0x1010", "status": "0x000007d0"},
            {"seq": 26779, "ev": "run_end", "pid": "0x100c", "tid": "0x1010", "exit": 0},
        ]
        return "0f01e1755973e953a153b72eaa256b2015983d5ee25e42d6bb84d982510b3545", events, {"exit_code": 0, "signal": None, "timed_out": False}

    # r485_rv1/cls/{n60a,n30a}/classify.csv — HEAD 판정과 note 원문.
    expected = {"7539": {"candidate": "entry → cpu_exception → UC_ERR_READ_UNMAPPED", "stage": "entry", "end_seq": 774, "exit_status": "0xc0000005", "note": "exception UC_ERR_READ_UNMAPPED seq 774 → process_exit 0xc0000005 seq 1220 · NtRaiseHardError 0xd0000144 seq 1216"}, "92c2": {"candidate": "entry → cpu_exception → UC_ERR_EXCEPTION", "stage": "entry", "end_seq": 1044, "exit_status": "0xc0000096", "note": "exception UC_ERR_EXCEPTION seq 1044 → process_exit 0xc0000096 seq 1276 · NtRaiseHardError 0xd0000144 seq 1272"}, "2e59": {"candidate": "init → cpu_exception → UC_ERR_FETCH_UNMAPPED", "stage": "init", "end_seq": 1041, "exit_status": "0xc0000005", "note": "exception UC_ERR_FETCH_UNMAPPED seq 1041 → process_exit 0xc0000005 seq 1303 · NtRaiseHardError 0xd0000144 seq 1299 · 은퇴 뒤 진입점 전"}, "2d15": {"candidate": "entry → cpu_exception → UC_ERR_READ_UNMAPPED → kernel32.dll+0x31afb", "stage": "entry", "end_seq": 1441, "exit_status": "0xc0000005", "note": "exception UC_ERR_READ_UNMAPPED seq 1441 → process_exit 0xc0000005 seq 1899 · NtRaiseHardError 0xd0000144 seq 1889"}}

    def check_counts(self, row, events, excluded=("0x100c",)):
        """사건 목록에서 WER pid·대상 맵을 빼고 창과 syscall 수를 계산한다."""
        kept = [e for e in events if e.get("ev") in round_classify.WER_RUN_EVENTS or (
            e.get("pid") not in excluded and not (
                e.get("ev") == "image_map" and e.get("target", {}).get("pid") in excluded))]
        default = lambda e: e.get("ev") == "syscall" and e.get("by") == "default"
        self.assertEqual(row["syscall_lines"], sum(e.get("ev") == "syscall" for e in kept))
        self.assertEqual(row["default_lines"], sum(map(default, kept)))
        self.assertEqual(row["tail_defaults"], sum(map(default, kept[-round_classify.GRADE_TAIL_LINES:])))

    def check_wer(self, key, material):
        """루트 판정은 HEAD 그대로, 자식·행위는 비고 note만 더한다."""
        sha, events, meta = material
        row = self.run_case(sha, "pfuzzer", events, meta)
        for field, value in self.expected[key].items():
            if field == "note":
                value += " · WER 자식 0x100c 끝 0x00000001"
            self.assertEqual(row[field], value, field)
        self.assertEqual([row[k] for k in ("child_made", "child_ran", "child_exited")], [0, 0, 0])
        for field in ("child_end", "beh_try", "beh_reach"):
            self.assertIsNone(row[field], field)
        self.check_counts(row, events)

    def test_wer_92c2(self):
        """예외 뒤 WoW64 WER 실행 전체를 거른다."""
        self.check_wer("92c2", self.material_92c2())

    def test_wer_2e59(self):
        """은퇴 뒤 진입점 전 예외 판정을 유지한다."""
        self.check_wer("2e59", self.material_2e59())

    def test_wer_2d15(self):
        """부모가 끝나기 전 끼어든 WER 줄도 거른다."""
        self.check_wer("2d15", self.material_2d15())

    def test_wer_7539(self):
        """이미지 밖 읽기 예외의 루트 판정을 유지한다."""
        self.check_wer("7539", self.material_7539())

    def variant(self, events, number):
        """92c2 원문의 경계만 바꾼다 (추가 사건은 대표 없음)."""
        by_seq = {e["seq"]: e for e in events}
        if number == 1:
            by_seq[1108].update(name="other.exe", path=r"C:\WINDOWS\SysWOW64\other.exe")
            by_seq[1114]["child"]["image_path"] = r"C:\WINDOWS\SysWOW64\other.exe"
        elif number == 2:
            for seq in (1108, 1109, 1110, 1114):
                by_seq[seq]["tid"] = "0x1014"
        elif number == 3:
            events.remove(by_seq[1088])
        elif number in (4, 5):
            # 만든 이벤트 — 대표 없음: 성공 뒤 보통 자식 / WER가 만든 손자.
            child = dict(by_seq[1114], seq=1115, child=dict(pid="0x1018", image_path=r"C:\other.exe"))
            if number == 5:
                child.update(pid="0x100c", tid="0x1010")
                events.extend([dict(by_seq[1437], seq=1116, pid="0x1018"),
                               dict(by_seq[3587], seq=1117, pid="0x1018")])
            events.append(child)
        elif number == 6:
            by_seq[1108]["path"] = r"C:\WINDOWS\System32\WerFault.exe"
            by_seq[1114]["child"]["image_path"] = by_seq[1108]["path"]
        return sorted(events, key=lambda e: e["seq"])

    def test_wer_variants(self):
        """같은 스레드·무장·성공 뒤 해제·손자·x64 경로 경계를 확인한다."""
        for number in range(1, 7):
            with self.subTest(number=number):
                self.setUp()
                sha, events, meta = self.material_92c2()
                events = self.variant(events, number)
                row = self.run_case(sha, "pfuzzer", events, meta)
                ordinary = number <= 4
                self.assertEqual(row["child_made"], int(ordinary))
                if ordinary:
                    self.assertIn("p", row["beh_try"])
                    if number <= 3:
                        self.assertEqual(row["child_ran"], 1)
                        self.assertIn("p", row["beh_reach"])
                else:
                    self.assertIsNone(row["beh_try"])
                    self.check_counts(row, events, ("0x100c", "0x1018"))
                if number == 6:
                    self.assertEqual(row["note"], self.expected["92c2"]["note"] + " · WER 자식 0x100c 끝 0x00000001")

    def test_normal_child_0f01(self):
        """flags 0의 보통 자식은 만들기·실행·종료와 행위가 모두 남는다."""
        sha, events, meta = self.material_0f01()
        row = self.run_case(sha, "pfuzzer", events, meta)
        self.assertEqual([row[k] for k in ("child_made", "child_ran", "child_exited")], [1, 1, 1])
        self.assertIn("p", row["beh_try"])
        self.assertIn("p", row["beh_reach"])
        self.assertNotIn("WER 자식", row["note"])


class QuietLinesTest(CaseTest):
    """506 — 조용함 논리 줄 경계와 접힌 긴 API 고리를 구별한다."""

    # 502 n1 (r25 PFUZZER) 38238f8a4dc3 seq 1042 · 10008826 ~ 10017024 (repeat 둘 · 실제 끝 seq 10017024 · 987059 B)
    LINES_3823 = (
        '{"seq":1042,"ev":"entry","pid":"0x1004","tid":"0x1008","addr":"0x406e37"}',
        '{"seq":10008826,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"USER32.dll!GetScrollBarInfo","to":"0x778e4670","import":"USER32.dll!GetScrollBarInfo","caller":"exe","callee":"sys","from":"0x40311a","from_mod":"38238f8a4dc3f3b670335bd53aafae4d31692b6380533d06306913d1816d9bc4.exe","args":["0x0","0x0","0x0","0xa","0x0","0x77dd43f8","0x0","0x7fbbf47c"]}',
        '{"seq":10008827,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":10008826,"fn":"USER32.dll!GetScrollBarInfo","rax":"0x0"}',
        '{"seq":10008828,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"KERNEL32.DLL!IsProcessorFeaturePresent","to":"0x77d6ba70","import":"KERNEL32.dll!IsProcessorFeaturePresent","caller":"exe","callee":"sys","from":"0x403121","from_mod":"38238f8a4dc3f3b670335bd53aafae4d31692b6380533d06306913d1816d9bc4.exe","args":["0x0","0xa","0x0","0x77dd43f8","0x0","0x7fbbf47c","0x2d","0x42ca44"]}',
        '{"seq":10008829,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"KERNELBASE.dll!IsProcessorFeaturePresent","to":"0x77bd7690","chain":10008828,"import":"KERNEL32.dll!IsProcessorFeaturePresent","caller":"exe","callee":"sys","from":"0x403121","from_mod":"38238f8a4dc3f3b670335bd53aafae4d31692b6380533d06306913d1816d9bc4.exe","args":["0x0","0xa","0x0","0x77dd43f8","0x0","0x7fbbf47c","0x2d","0x42ca44"]}',
        '{"seq":10008830,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":10008828,"fn":"KERNEL32.DLL!IsProcessorFeaturePresent","rax":"0x0"}',
        '{"seq":10008831,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"KERNEL32.DLL!GetTickCount","to":"0x77d6dbf0","import":"KERNEL32.dll!GetTickCount","caller":"exe","callee":"sys","from":"0x403111","from_mod":"38238f8a4dc3f3b670335bd53aafae4d31692b6380533d06306913d1816d9bc4.exe","args":["0xa","0x0","0x77dd43f8","0x0","0x7fbbf47c","0x2d","0x42ca44","0x201e90"]}',
        '{"seq":10008832,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":10008831,"fn":"KERNEL32.DLL!GetTickCount","rax":"0x98995e"}',
        '{"seq":10008833,"ev":"repeat","pid":"0x1004","tid":"0x1008","period":7,"lines":4096}',
        '{"seq":10012929,"ev":"repeat","pid":"0x1004","tid":"0x1008","period":7,"lines":4096}',
    )
    # 502 n1 (r25 PFUZZER) c057351817ae seq 1250 · 617993 ~ 626190 (repeat 둘 · 실제 끝 seq 24243726 · 848435 B)
    LINES_C057 = (
        '{"seq":1250,"ev":"entry","pid":"0x1004","tid":"0x1008","addr":"0x40737e"}',
        '{"seq":617993,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"USER32.dll!CharUpperW","to":"0x778b7360","caller":"exe","callee":"sys","from":"0x80bf2c","from_mod":"c057351817aed450137d0445d192900399d35498d8523bcb52264edf7e56b54c.exe","args":["0x0","0x7785b980","0x78dd1b","0x7fbbfdb8","0x7fc01000","0x0","0x0","0x0"]}',
        '{"seq":617994,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"KERNELBASE.dll!CharUpperW","to":"0x77bb5ef0","chain":617993,"caller":"exe","callee":"sys","from":"0x80bf2c","from_mod":"c057351817aed450137d0445d192900399d35498d8523bcb52264edf7e56b54c.exe","args":["0x0","0x7785b980","0x78dd1b","0x7fbbfdb8","0x7fc01000","0x0","0x0","0x0"]}',
        '{"seq":617995,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":617993,"fn":"USER32.dll!CharUpperW","rax":"0x0"}',
        '{"seq":617996,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"KERNEL32.DLL!SetLastError","to":"0x77d64f00","caller":"exe","callee":"sys","from":"0x80bf30","from_mod":"c057351817aed450137d0445d192900399d35498d8523bcb52264edf7e56b54c.exe","args":["0x0","0x7785b980","0x78dd1b","0x7fbbfdb8","0x7fc01000","0x0","0x0","0x0"]}',
        '{"seq":617997,"ev":"api_call","pid":"0x1004","tid":"0x1008","fn":"ntdll.dll!RtlRestoreLastWin32Error","to":"0x77ea2030","chain":617996,"caller":"exe","callee":"sys","from":"0x80bf30","from_mod":"c057351817aed450137d0445d192900399d35498d8523bcb52264edf7e56b54c.exe","args":["0x0","0x7785b980","0x78dd1b","0x7fbbfdb8","0x7fc01000","0x0","0x0","0x0"]}',
        '{"seq":617998,"ev":"api_ret","pid":"0x1004","tid":"0x1008","call":617996,"fn":"KERNEL32.DLL!SetLastError","rax":"0x7fc05000"}',
        '{"seq":617999,"ev":"repeat","pid":"0x1004","tid":"0x1008","period":6,"lines":4096}',
        '{"seq":622095,"ev":"repeat","pid":"0x1004","tid":"0x1008","period":6,"lines":4096}',
    )

    def test_quiet_line_edge(self):
        """마지막 논리 seq 가 문턱 바로 아래일 때만 조용함으로 본다."""
        # 506 경계 — 문턱 바로 아래 · 위 (줄은 지어냄) [추측] 도구 규칙
        for last in (round_classify.QUIET_EVENT_LINES - 1, round_classify.QUIET_EVENT_LINES):
            with self.subTest(last=last):
                sha = f"{last:064x}"
                events = [start(sha), ntdll(), entry(178, "0x140001000"),
                          sc(last - 1, "NtProtectVirtualMemory", [SELF]),
                          sc(last, "NtProtectVirtualMemory", [SELF])]
                row = self.run_case(sha, "malware", events, META_TIME)
                detail = "no_events" if last < round_classify.QUIET_EVENT_LINES else "NtProtectVirtualMemory"
                self.assertEqual(row["candidate"], "entry → time_limit → " + detail)
                self.assertEqual(row["end_seq"], last)
                self.assertLess(len(jsonl(events)), 1 << 20)
                if last < round_classify.QUIET_EVENT_LINES:
                    self.assertIn(f"마지막 seq {last}", row["note"])

    def folded_case(self, sha, lines, fn):
        """참고 줄을 그대로 쓰고 펼친 마지막 seq 로 긴 고리 판정을 확인한다."""
        # [추측] 도구 규칙 — 끝 창 3000 줄 syscall 0, 세부는 끝 1000 줄 API 최다 이름.
        head = [json.dumps(event, ensure_ascii=False, separators=(",", ":")) for event in (start(sha), ntdll())]
        raw = ("\n".join(head + list(lines)) + "\n").encode("utf-8")
        repeat = json.loads(lines[-1])
        last = repeat["seq"] + repeat["lines"] - 1
        self.assertGreaterEqual(last, round_classify.QUIET_EVENT_LINES)
        self.assertLess(len(raw), 1 << 20)
        self.assertIn(b'"ev":"repeat"', raw)
        path = self.sample([], meta=META_TIME, raw=raw, set_name="pfuzzer", sha=sha)
        row = round_classify.classify_sample(path)
        self.assertEqual(row["candidate"], f"entry → time_limit → {fn} → api_only_loop")
        self.assertNotIn("no_events", row["candidate"])
        self.assertEqual(row["end_seq"], last)
        self.assertIn(f"끝 1000 줄 최다 {fn}×", row["note"])
        self.assertIn(f"마지막 seq {last}", row["note"])

    def test_folded_busy_3823(self):
        """GetScrollBarInfo 접힌 고리는 파일이 작아도 조용함이 아니다."""
        # 502 n1 (r25 PFUZZER) 38238f8a4dc3 — 위 참고 줄 그대로, 펼친 끝 seq 는 repeat 에서 센다.
        sha = "38238f8a4dc3f3b670335bd53aafae4d31692b6380533d06306913d1816d9bc4"
        self.folded_case(sha, self.LINES_3823, "GetScrollBarInfo")

    def test_folded_busy_c057(self):
        """CharUpperW 접힌 고리는 파일이 작아도 조용함이 아니다."""
        # 502 n1 (r25 PFUZZER) c057351817ae — 위 참고 줄 그대로, 펼친 끝 seq 는 repeat 에서 센다.
        sha = "c057351817aed450137d0445d192900399d35498d8523bcb52264edf7e56b54c"
        self.folded_case(sha, self.LINES_C057, "CharUpperW")


if __name__ == "__main__":
    unittest.main()
