#!/usr/bin/env python3
"""D113 grade 시험 — 임시 결과 CSV·classify.csv 로 규칙·표·읽기 전용 경계를 확인한다.

python3 -B -m unittest discover -s Script -p 'test_round_grade.py' -v
계획 = _workspace/00_planner/W03_d113-grade.md B·C·D.
"""
import contextlib
import csv
import io
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import round_classify as rc  # noqa: E402


def crow(sha, set_name, candidate="done", **signals):
    """현재 classify 머리에 맞는 줄, 신호는 숫자 글."""
    row = dict.fromkeys(rc.CSV_COLUMNS)
    row.update(sha256=sha, set=set_name, candidate=candidate)
    row.update({key: str(value) for key, value in signals.items()})
    return row


class GradeRuleTest(unittest.TestCase):
    """B 대표 표 한 줄마다 시험 하나, 우선순위·경계도 확인."""

    def check(self, b, grade, rule, **signals):
        self.assertEqual(rc.grade_bottleneck(b, signals), (grade, rule))

    def test_image_top_scan_grade(self):
        """주소 꼭대기 훑기만 결함으로 가르고 일반 시간 한도는 유지한다."""
        # r15 0005921df448 seq 2928 · 26932 ~ 26935 [추측] 도구 규칙
        b = "entry → time_limit → NtAllocateVirtualMemory"
        self.check(b + " → image_top_scan", "fault", "limit_image_top_scan")
        self.check(b, "undecided", "limit_other")

    def test_process_limit(self):
        """한도 자식은 충실로 세되 모자란 한도와 돈 자식 결함을 우선한다."""
        # r15 01b6ef6c4ab7 seq 24953 · diag 3216, 246dca0b1a61 · 061de99e4a50 [추측] 도구 규칙
        loop = "entry → log_limit → rand → api_only_loop"
        cases = [(loop, 30, 7, 23, "", "limit_api_loop", "faithful", "limit_process"),
                 (loop, 30, 7, 22, "", "limit_api_loop", "fault", "child_not_run"),
                 ("done", 166, 83, 83, "", "limit_process", "faithful", "limit_process"),
                 ("done", 129, 70, 59, "exit → syscall_default → NtFreeVirtualMemory",
                  "limit_process", "fault", "child_end")]
        for b, made, ran, limit, end, root_rule, grade, rule in cases:
            with self.subTest(b=b, child_limit=limit):
                row = rc.grade_sample("a" * 64, "malware", b,
                                      dict(child_made=made, child_ran=ran, child_limit=limit, child_end=end))
                self.assertEqual((row["root_grade"], row["root_rule"], row["grade"], row["grade_rule"]),
                                 ("faithful", root_rule, grade, rule))

    def test_done_com_fail(self):
        """COM 실패 종료값 네 개만 done 결함으로 센다."""
        # r14 85cb4c96670f seq 1134 ~ 1304 · 2a74a5be5cc7 (324 ⑧) [추측] 도구 규칙
        for status in ("0x8007000e", "0xe", "0x800706ba", "0x6ba", "0x8007000f"):
            with self.subTest(status=status):
                grade, rule = ("faithful", "done") if status == "0x8007000f" else ("fault", "done_com_fail")
                self.check("done", grade, rule, exit_status=status)

    def test_g3_epmapper(self):
        """epmapper 결함은 끝 기본 대답보다 먼저, worker factory보다 뒤다."""
        # r12 009d7da84784 seq 111155 ~ 111207 · 090df03cf728 [추측] 도구 규칙
        for limit in ("time_limit", "log_limit"):
            b = f"entry → {limit} → NtAlpcConnectPort → epmapper_retry"
            self.check(b, "fault", "limit_epmapper_retry")
            self.check(b, "fault", "limit_epmapper_retry", tail_defaults=6)
            self.check(b, "fault", "limit_worker_factory", wf_threads=1)

    def test_station_name_grade(self):
        """앱 어셈블리 꼬리만 환경이고 나머지 새 기본 대답은 결함이다."""
        # r14 068577c2d351 seq 14991 · 00d6741be24a seq 22902 · 12ff78d8473f seq 19103 [추측] 도구 규칙
        b = "exit → syscall_default → NtUserGetObjectInformation → exception_tostring_failed"
        self.check(b + " → assembly_not_found", "environment", "environment")
        self.check(b, "fault", "bottleneck")
        self.check("exit → syscall_default → NtGdiCreateRectRgn → gdiplus_startup", "fault", "bottleneck")

    def test_done(self):
        # r07 00094ba5130c — normal done
        self.check("done", "faithful", "done")

    def test_pipe_listen_grade(self):
        """손님 기다림만 충실로 가르고 나머지 끝 꼴은 결함으로 둔다."""
        # r13 05b829ad2c0a seq 346 · 1cac7cd058bc · 06e4802a9a71 [추측] 도구 규칙
        self.check("entry → deadlock → NtFsControlFile → pipe_listen", "faithful", "pipe_listen")
        self.check("entry → deadlock → NtFsControlFile", "fault", "bottleneck")
        self.check("exit → fail_exit → 0x80131623", "fault", "bottleneck")
        self.check("exit → syscall_default → message_box_zero", "fault", "bottleneck")

    def test_done_child(self):
        # r07 046c49248189 seq 895 · 1557 — 장부 자식
        self.check("done", "fault", "done_child_not_run", child_made=2, child_ran=0, exit_status="0xc0000374")

    def test_done_exit(self):
        # r07 348ca98abc14 seq 619 · r06 1045f5137b6f seq 655
        for status in ("0xc0000374", "0x80131700", "0xffff0000"):
            with self.subTest(status=status):
                self.check("done", "fault", "done_exit_status", exit_status=status)
        self.check("done", "faithful", "done", exit_status="0x1")

    def test_g1_net_loop(self):
        """고리 말과 기존 끝 기본 대답 규칙의 우선순위를 확인한다."""
        # r09 009ee3f5c336 · 7f08eef5197f · 00f799dc6756 — QA 손 보정 [추측]
        self.check("entry → time_limit → NtCreateFile → nsi_unsupported", "fault", "limit_net_loop")
        self.check("entry → log_limit → NtSetInformationFile → iocp_bind_default", "fault", "limit_net_loop")
        self.check("entry → time_limit → NtSetInformationFile → iocp_bind_default",
                   "fault", "limit_tail_defaults", tail_defaults=6)

    def test_g2_hand_rules(self):
        """손 판정의 환경·락 굶음·처리기 끝과 우선순위를 확인한다."""
        # r10 0c59a605a918 · 22bcb0eb5a8c · 26b01ec22df2 · cc17bc0fbf62 · 04f8d7fc2b31 [추측] 도구 규칙
        self.check("exit → hard_error → 0xd0000144 → assembly_not_found", "environment", "environment")
        self.check("exit → dll_not_found → liblldb.dll", "environment", "environment")
        b = "entry → log_limit → NtQueryPerformanceCounter → lock_starve"
        self.check(b, "undecided", "limit_lock_starve")
        self.check(b, "fault", "limit_tail_defaults", tail_defaults=3)
        self.check("entry → cpu_exception → UC_ERR_READ_UNMAPPED → handled_exit", "fault", "bottleneck")

    def test_g3_stuck_copy(self):
        """막힘·가짜 사본 한도와 포트 없는 재시도의 잣대를 확인한다."""
        # r11 009d7da84784 seq 2233 · 01d56e9f4bfc seq 2969 → 3181 · 6b8870a3bd01 seq 10687 [추측] 도구 규칙
        self.check("entry → deadlock → NtWaitForSingleObject → nsi_notify_rpc", "fault", "bottleneck")
        b = "entry → log_limit → NtSetTimerEx → nsi_notify_rpc"
        self.check(b, "fault", "limit_nsi_notify_rpc")
        self.check(b, "fault", "limit_nsi_notify_rpc", tail_defaults=6)
        self.check("entry → time_limit → GetQueuedCompletionStatusEx → nsi_notify_rpc", "fault", "limit_nsi_notify_rpc")
        self.check("entry → log_limit → memcpy → copyfile_fake_success", "fault", "limit_copyfile_fake_success")
        self.check("exit → syscall_default → NtCreateFile → copyfile_fake_success", "fault", "bottleneck")
        self.check("entry → time_limit → NtDeviceIoControlFile → connect_offline_retry", "faithful", "limit_connect_retry")
        self.check("entry → log_limit → NtDeviceIoControlFile → connect_offline_retry", "faithful", "limit_connect_retry")

    def test_limit_internet_null(self):
        """실행 전체 NULL 수는 로그·시간 한도 둘 다의 결함 근거다."""
        # r12 70eb836ff3d3 · a168bce75d37 [추측] 도구 규칙 — 사례 10
        b = "entry → log_limit → GetLastError"
        self.check(b, "fault", "limit_internet_open", inet_open_null=2152)
        self.check(b, "undecided", "limit_service_wall", inet_open_null=4)
        b = "entry → time_limit → NtQueryValueKey"
        self.check(b, "fault", "limit_internet_open", inet_open_null=381)
        self.check(b, "undecided", "limit_service_wall", inet_open_null=4)

    def test_limit_service_wall(self):
        """서비스 벽보다 정직한 접속 재시도·기존 결함 조각이 우선이다."""
        # r12 11e454878998 · 090df03cf728 [추측] 도구 규칙 — 사례 11
        self.check("entry → log_limit → NtQueryPerformanceCounter", "undecided", "limit_service_wall",
                   winhttp_send_false=1)
        self.check("entry → log_limit → NtDeviceIoControlFile → connect_offline_retry", "faithful", "limit_connect_retry",
                   winhttp_send_false=1)
        self.check("entry → log_limit → NtAlpcConnectPort → epmapper_retry", "fault", "limit_epmapper_retry",
                   winhttp_send_false=58)

    def test_limit_fault_loop_words(self):
        """새 결함 말 둘은 끝 기본 대답보다 구체적인 규칙 이름을 낸다."""
        # r12 122789db14d0 · 184cca474e61 [추측] 도구 규칙 — 사례 12
        self.check("entry → log_limit → NtCreateFile → pipe_default_loop", "fault", "limit_pipe_default_loop",
                   tail_defaults=9)
        self.check("entry → log_limit → NtQueryInformationProcess → default_share_loop", "fault", "limit_default_share",
                   tail_defaults=2)

    def test_limit_honest_loop_words(self):
        """정직한 말마다 규칙 이름을 내되 기본 대답·InternetOpen 결함이 우선이다."""
        # r12 0143eaccaacd · 1cf56da38e5f · 7c04168c29f6 · 0638be794bcc [추측] 도구 규칙 — 사례 13
        b = "entry → log_limit → GetStdHandle → std_output_loop"
        self.check(b, "faithful", "limit_std_output")
        self.check(b, "fault", "limit_tail_defaults", tail_defaults=3)
        self.check("entry → log_limit → GetTickCount → api_only_loop", "faithful", "limit_api_loop")
        self.check("entry → log_limit → NtQueryPerformanceCounter → qpc_busy_loop", "faithful", "limit_qpc_loop")
        self.check("entry → log_limit → InternetOpenW → api_only_loop", "fault", "limit_internet_open")

    def test_limit_child_loop(self):
        """자식 한도 결함은 실행 전체 신호를 읽고 루트 done 판정을 보존한다."""
        # r12 f2d177f07333 [추측] 도구 규칙 — 사례 14
        for count, grade, rule in ((1395, "fault", "child_end"), (0, "faithful", "done")):
            with self.subTest(inet_open_null=count):
                row = rc.grade_sample("f2d177f07333".ljust(64, "0"), "malware", "done",
                                      dict(child_end="entry → log_limit → RtlAllocateHeap → api_only_loop",
                                           inet_open_null=count))
                self.assertEqual(("faithful", "done", grade, rule),
                                 (row["root_grade"], row["root_rule"], row["grade"], row["grade_rule"]))

    def test_environment(self):
        # r07 000226b0dd37 · 000fd8f61677 — CPU 예외보다 환경이 먼저
        for b in ("init → dll_not_found → libcrypto-3-x64.dll",
                  "entry → cpu_exception → UC_ERR_EXCEPTION → icu_data_missing"):
            with self.subTest(b=b):
                self.check(b, "environment", "environment")

    def test_early_bottleneck(self):
        # r07 0411589551ab · 1e3bc11e2a84 — 한도보다 먼저
        for b in ("entry → log_limit → NtWaitForSingleObject → child_not_running",
                  "entry → deadlock → NtWaitForSingleObject → child_not_running",
                  "entry → log_limit → mount_point_manager"):
            with self.subTest(b=b):
                self.check(b, "fault", "bottleneck", wf_threads=1)

    def test_worker(self):
        # r07 156992597bdf seq 3177 — worker factory
        self.check("entry → log_limit → NtWaitForSingleObject", "fault", "limit_worker_factory", wf_threads=1, afd_defaults=3)

    def test_afd_text(self):
        # r07 009d7da84784 — extended attributes
        self.check("entry → time_limit → NtCreateFile → extended_attributes_unsupported", "fault", "limit_afd")

    def test_afd_count(self):
        # r07 04f8d7fc2b31 seq 22686 — AFD 셋
        self.check("entry → log_limit → NtSetTimerEx", "fault", "limit_afd", afd_defaults=3)
        self.check("entry → log_limit → NtSetTimerEx", "undecided", "limit_other", afd_defaults=2)

    def test_afd_connect(self):
        # r07 0caa6f5d1fe6 seq 715 — entry → log_limit → connect · afd 1 · connect 36602
        for count in (100, 36602):
            with self.subTest(count=count):
                self.check("entry → log_limit → connect", "fault", "limit_afd", afd_defaults=1, connect_fail=count)
        self.check("entry → log_limit → connect", "undecided", "limit_other", afd_defaults=1, connect_fail=99)
        self.check("entry → log_limit → connect", "undecided", "limit_other", connect_fail=36602)

    def test_no_events(self):
        # r07 0150e825ba9f — no_events
        self.check("entry → time_limit → no_events", "undecided", "limit_no_events")

    def test_pipe(self):
        # r07 586aba07528f — pipe
        self.check("entry → time_limit → NtCreateNamedPipeFile", "fault", "limit_named_pipe", tail_defaults=2)

    def test_internet(self):
        # r07 0638be794bcc — InternetOpenW
        self.check("entry → log_limit → InternetOpenW", "fault", "limit_internet_open")

    def test_std(self):
        # r07 0143eaccaacd — GetStdHandle
        for fn in rc.GRADE_STD:
            with self.subTest(fn=fn):
                self.check("entry → log_limit → " + fn, "faithful", "limit_std_output", tail_defaults=2)
                self.check("entry → log_limit → " + fn, "fault", "limit_tail_defaults", tail_defaults=3)

    def test_tail(self):
        # r07 122789db14d0 seq 238166 ~ — tail 9
        self.check("entry → log_limit → NtCreateFile", "fault", "limit_tail_defaults", tail_defaults=9)

    def test_time(self):
        # r07 00bfb3aba71f — time other
        self.check("entry → time_limit → NtAllocateVirtualMemory", "undecided", "limit_other")

    def test_honest(self):
        # r07 0f1c69c4d09f — 계산 고리
        self.check("entry → log_limit → memcpy", "undecided", "limit_other")
        self.check("exit → time_limit → memcpy", "undecided", "limit_other")

    def test_hard(self):
        # r07 049f1aebf83c — hard error
        self.check("exit → hard_error → 0xd0000409", "undecided", "hard_error")

    def test_engine(self):
        # r07 072410494ccf — status 다음 넷째 조각
        for detail in ("section_exceeds_file", "MapWholeImageFile"):
            with self.subTest(detail=detail):
                self.check("load → engine_failed → 0xc000007b → " + detail, "undecided", "engine_compare")
        for b in ("init → engine_failed → 0xc0000481", "load → engine_failed → 0xc000009a → ntdll_base_taken",
                  "load → engine_failed → 0xc000007b → MapWholeImageFile_extra"):
            with self.subTest(b=b):
                self.check(b, "fault", "bottleneck")

    def test_engine_image_reject(self):
        # r322 e413a5ae148e — MiParseImageSectionHeaders 이유 줄 [추측] 도구 규칙
        for detail in ("last_section_past_file", "section_raw_overflow"):
            with self.subTest(detail=detail):
                self.check("load → engine_failed → 0xc000007b → " + detail, "faithful", "image_reject")
        for b in ("load → engine_failed → 0xc000007b → last_section_past_file_extra",
                  "init → engine_failed → 0xc000007b → last_section_past_file"):
            with self.subTest(b=b):
                self.check(b, "fault", "bottleneck")

    def test_other(self):
        # r07 0019bd145ff3 — no_native_entry
        self.check("entry → no_native_entry", "fault", "bottleneck")

    def test_child_not_run(self):
        # r07 4e5398c961b9 seq 29464 — done 밖 장부 자식
        row = rc.grade_sample("a" * 64, "normal", "entry → log_limit → memcpy", dict(child_made=1, child_ran=0))
        self.assertEqual((row["root_grade"], row["root_rule"], row["grade"], row["grade_rule"]),
                         ("undecided", "limit_other", "fault", "child_not_run"))

    def test_child_end(self):
        # rN10b_rv1 0411589551ab — 루트 done, 자식 기본 대답
        row = rc.grade_sample("a" * 64, "malware", "done", dict(child_made=1, child_ran=1,
                              child_end="exit → syscall_default → NtQuerySecurityAttributesToken"))
        self.assertEqual((row["root_grade"], row["root_rule"], row["grade"], row["grade_rule"]),
                         ("faithful", "done", "fault", "child_end"))

    def test_child_undecided(self):
        # r07 049f1aebf83c 꼴 자식 끝 — 못 가름은 루트 갈래 유지
        row = rc.grade_sample("a" * 64, "normal", "done", dict(child_end="exit → hard_error → 0xd0000409"))
        self.assertEqual((row["grade"], row["grade_rule"]), ("faithful", "done"))


class GradeCommandTest(unittest.TestCase):
    """D — 실제 명령 입구, 임시 폴더만 사용."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.result = os.path.join(self.root, "result.csv")
        self.classify = os.path.join(self.root, "classify.csv")
        self.output = os.path.join(self.root, "grade.csv")
        self.md = os.path.join(self.root, "grade.md")

    def write(self, path, text):
        with open(path, "wb") as file:
            file.write(text.encode())

    def read(self, path):
        with open(path, "rb") as file:
            return file.read()

    def setup_inputs(self, rows, classified=None, header="sha256,set,r07_bottleneck"):
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        writer.writerow(header.split(","))
        writer.writerows(rows)
        self.write(self.result, buffer.getvalue())
        if classified is None:
            classified = [crow(sha, set_name) for sha, set_name, _ in rows]
        self.write(self.classify, rc.csv_text(classified))

    def run_grade(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rc.main(["grade", "--round", "07", "--dir", self.root, "--csv", self.result, *extra])
        return code, out.getvalue(), err.getvalue()

    def test_columns_order_skip_missing_readonly(self):
        self.setup_inputs([("b" * 64, "normal", "done"), ("a" * 64, "malware", "entry → no_native_entry"),
                           ("c" * 64, "normal", "skip")],
                          [crow("b" * 64, "normal", syscall_lines=1200, default_lines=12)])
        before = self.read(self.result)
        code, out, err = self.run_grade()
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("2 samples → "))
        self.assertEqual(self.read(self.result), before)
        lines = list(csv.reader(io.StringIO(self.read(self.output).decode())))
        self.assertEqual(tuple(lines[0]), rc.GRADE_COLUMNS)
        self.assertEqual([row[0] for row in lines[1:]], ["b" * 64, "a" * 64])
        self.assertEqual(lines[2][-2:], ["0", "0"])
        self.assertTrue(all(len(row) == len(rc.GRADE_COLUMNS) for row in lines))
        self.assertNotIn(b"\r", self.read(self.output))
        md = self.read(self.md).decode()
        self.assertIn("채점 2 (악성 1 / 정상 1) · skip 1 · 빈칸 0 · classify 없음 1", md)
        self.assertNotIn("잣대 옮김", md)

    def test_prev(self):
        self.setup_inputs([("a" * 64, "normal", "entry → no_native_entry"), ("b" * 64, "malware", "done")])
        self.assertEqual(self.run_grade()[0], 0)
        previous = os.path.join(self.root, "previous")
        os.mkdir(previous)
        self.write(os.path.join(previous, "grade.csv"), self.read(self.output).decode())
        self.setup_inputs([("a" * 64, "normal", "done"), ("b" * 64, "malware", "done")])
        self.assertEqual(self.run_grade("--prev", "06", "--prev-dir", previous)[0], 0)
        md = self.read(self.md).decode()
        self.assertIn("— r07 · r06 |", md)
        self.assertIn(" · r06 1 (100.0 % · 100.0 %)", md)
        self.assertIn("| 잣대 옮김 r06 → r07 (`grade`, 둘 다 있는 샘플) | 없음 | fault → faithful 1 | fault → faithful 1 |", md)

    def test_bad_classify(self):
        self.setup_inputs([("a" * 64, "normal", "done")])
        self.write(self.classify, "wrong\n")
        code, _, err = self.run_grade()
        self.assertEqual(code, 1)
        self.assertIn("grade stopped", err)
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse(os.path.exists(self.md))

    def test_blank_stops(self):
        """결과 칸이 비면 입력과 출력 파일을 쓰지 않고 멈춘다."""
        # r15 QA 333 ⑧ 빈칸 grade 덮기 방지 [추측] 도구 규칙
        self.setup_inputs([("a" * 64, "normal", "")])
        before = self.read(self.result)
        code, _, err = self.run_grade()
        self.assertEqual(code, 1)
        self.assertIn("grade stopped", err)
        self.assertIn("blank", err)
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse(os.path.exists(self.md))
        self.assertEqual(self.read(self.result), before)

    def test_missing_result_column(self):
        self.setup_inputs([("a" * 64, "normal", "done")], header="sha256,set,r06_bottleneck")
        self.assertEqual(self.run_grade()[0], 2)
        self.assertFalse(os.path.exists(self.output))

    def test_prev_dir_without_prev(self):
        self.assertEqual(self.run_grade("--prev-dir", self.root)[0], 2)
        self.assertFalse(os.path.exists(self.output))

    def test_bad_prev(self):
        self.setup_inputs([("a" * 64, "normal", "done")])
        for text in ("wrong\n", ",".join(rc.GRADE_COLUMNS) + "\na,b\n"):
            with self.subTest(text=text):
                self.write(self.output, text)
                before = self.read(self.output)
                self.assertEqual(self.run_grade("--prev", "06", "--prev-dir", self.root)[0], 2)
                self.assertEqual(self.read(self.output), before)
                self.assertFalse(os.path.exists(self.md))

    def test_missing_file(self):
        self.assertEqual(self.run_grade()[0], 2)
        self.assertFalse(os.path.exists(self.output))

    def test_report_numbers(self):
        bodies = ["entry → no_native_entry", "done", "init → dll_not_found → missing.dll",
                  "done", "done", "exit → hard_error → 0xd0000409", "entry → no_native_entry"]
        rows = [(str(i + 1) * 64, "malware" if i < 3 else "normal", b) for i, b in enumerate(bodies)]
        signals = [crow(sha, set_name, syscall_lines=2000, default_lines=100 if i % 2 == 0 else 0)
                   for i, (sha, set_name, _) in enumerate(rows)]
        self.setup_inputs(rows, signals)
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        # 악성 결함 1 / 3 = 33.3 % · 환경 1 빼면 1 / 2 = 50.0 %
        self.assertIn("| 에뮬레이션 결함 종료율 (emulation-fault termination rate — 전체 · 환경 제외) | 1 (33.3 % · 50.0 %) | 1 (25.0 % · 25.0 %) | 2 (28.6 % · 33.3 %) |\n", md)
        self.assertIn("| 에뮬레이션 충실도 (emulation fidelity rate — 전체 · 환경 제외) | 1 (33.3 % · 50.0 %) | 2 (50.0 % · 50.0 %) | 3 (42.9 % · 50.0 %) |\n", md)
        # 200/6000, 200/8000, 400/14000 · 중앙 5, 2.5, 5
        self.assertIn("| syscall 폴백 응답률 (unimplemented-syscall fallback rate — `by default` 줄 ÷ syscall 줄) | 3.33 % (200 / 6,000) · 샘플별 중앙 5.00 % | 2.50 % (200 / 8,000) · 샘플별 중앙 2.50 % | 2.86 % (400 / 14,000) · 샘플별 중앙 5.00 % |\n", md)
        self.assertIn("| 못 가름 · 환경 (분모 ② 에서 뺌) | 못 가름 0 · 환경 1 | 못 가름 1 · 환경 0 | 못 가름 1 · 환경 1 |\n", md)
        rules = md.split("| 잣대 · 규칙 (`grade_rule`)")[1]
        self.assertLess(rules.index("충실 · done"), rules.index("결함 · bottleneck"))
        self.assertLess(rules.index("환경 · environment"), rules.index("못 가름 · hard_error"))
        self.assertIn("| 결함 · bottleneck | 1 | 1 | 2 | 111111111111 · 777777777777 |", md)
        self.assertTrue(md.endswith("\n"))
        self.assertFalse(md.endswith("\n\n"))

    def test_fallback_loops(self):
        """고리 한 샘플을 뺀 합계·악성·정상 폴백률을 확인한다."""
        # r12 009d7da84784 seq 111155 ~ 111207 — 팀원 고리 분모 제외 [추측] 도구 규칙
        rows = [("a" * 64, "malware", "entry → log_limit → NtAlpcConnectPort → epmapper_retry"),
                ("b" * 64, "malware", "done"), ("c" * 64, "normal", "done")]
        signals = [crow(sha, group, syscall_lines=calls, default_lines=defaults)
                   for (sha, group, _), calls, defaults in zip(rows, (5000, 200, 300), (1, 20, 45))]
        self.setup_inputs(rows, signals)
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        rest = [dict(signal, bottleneck=b) for signal, (_, _, b) in zip(signals[1:], rows[1:])]
        cells = [rc.grade_fallback(rest[:1]) + " · 뺀 샘플 1",
                 rc.grade_fallback(rest[1:]) + " · 뺀 샘플 0",
                 rc.grade_fallback(rest) + " · 뺀 샘플 1"]
        label = "↳ 고리 샘플 뺀 값 (병목 끝 말 epmapper_retry · ept_map_not_registered)"
        self.assertIn("| " + label + " | " + " | ".join(cells) + " |\n", md)

    def test_b10_behavior_table(self):
        """계획 311 B10 — [추측] 도구 규칙: 악성 3 중 도달 1 = 33.3 %, 전체 4 중 1 = 25 %."""
        rows = [("a" * 64, "malware", "done"),
                ("b" * 64, "malware", "entry → log_limit → NtAlpcConnectPort → epmapper_retry"),
                ("c" * 64, "malware", "entry → log_limit → InternetOpenA"), ("d" * 64, "normal", "done")]
        signals = [crow(rows[0][0], "malware", beh_try="pi", beh_reach="pi"),
                   crow(rows[1][0], "malware", beh_try="n", winhttp_send_false=2),
                   crow(rows[2][0], "malware", beh_try="n", inet_open_null=2), crow(rows[3][0], "normal")]
        self.setup_inputs(rows, signals)
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        expected = ["| 망 (n) | 2 → 0 | 0 → 0 | 2 → 0 |",
                    "| ↳ 망 막힌 까닭 (시도 − 도달) | 2 = WinHttpSendRequest FALSE 1 · InternetOpen NULL 1 · 그 밖 0 | 0 = WinHttpSendRequest FALSE 0 · InternetOpen NULL 0 · 그 밖 0 | 2 = WinHttpSendRequest FALSE 1 · InternetOpen NULL 1 · 그 밖 0 |",
                    "| 행동 도달 (r f p i n 하나 이상) | 1 (33.3 %) · 둘 이상 1 | 0 (0.0 %) · 둘 이상 0 | 1 (25.0 %) · 둘 이상 1 |",
                    "| ↳ done 과 견줌 | done 1 중 도달 1 · 시도 없음 0 · 막힌 의도 0 · done 아님 2 중 도달 0 | done 1 중 도달 0 · 시도 없음 1 · 막힌 의도 0 · done 아님 0 중 도달 0 | done 2 중 도달 1 · 시도 없음 1 · 막힌 의도 0 · done 아님 2 중 도달 0 |",
                    "| 프로세스 만들기 (p) | 1 → 1 | 0 → 0 | 1 → 1 |", "| 주입 (i) | 1 → 1 | 0 → 0 | 1 → 1 |",
                    "| 행동 시도 · 막힌 의도 | 시도 3 · 막힌 의도 2 | 시도 0 · 막힌 의도 0 | 시도 3 · 막힌 의도 2 |"]
        for line in expected:
            self.assertIn(line + "\n", md)
        heading = "## 행동 도달 (D142 (다) — 실행 전체 · `classify.csv` `beh_try` · `beh_reach`)"
        self.assertGreater(md.index(heading), md.index("| 잣대 · 규칙 (`grade_rule`)"))
        self.assertTrue(md.endswith("\n"))
        self.assertFalse(md.endswith("\n\n"))
        baseline = [rc.grade_sample(sha, group, b, signal) for (sha, group, b), signal in zip(rows, signals)]
        self.assertEqual(self.read(self.output), rc.grade_csv_text(baseline).encode())
        self.assertEqual(tuple(next(csv.reader(io.StringIO(self.read(self.output).decode())))), rc.GRADE_COLUMNS)

    def test_b11_behavior_empty_missing(self):
        """계획 311 B11 — [추측] 도구 규칙: 빈 분모·classify 없는 done."""
        self.setup_inputs([])
        self.assertEqual(self.run_grade()[0], 0)
        self.assertIn("| 행동 도달 (r f p i n 하나 이상) | 0 (-) · 둘 이상 0 | 0 (-) · 둘 이상 0 | 0 (-) · 둘 이상 0 |\n",
                      self.read(self.md).decode())
        self.setup_inputs([("a" * 64, "malware", "done")], [crow("b" * 64, "normal")])
        self.assertEqual(self.run_grade()[0], 0)
        self.assertIn("| ↳ done 과 견줌 | done 1 중 도달 0 · 시도 없음 1 · 막힌 의도 0 · done 아님 0 중 도달 0 |",
                      self.read(self.md).decode())

    def test_empty_denominators(self):
        self.setup_inputs([])
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        self.assertIn("| 0 (- · -) | 0 (- · -) | 0 (- · -) |", md)
        self.assertIn("- (0 / 0) · 샘플별 중앙 -", md)

    # 357 ⑤ (QA 356) r17 정상 빈칸 [추측] 도구 규칙
    def test_unrun_set(self):
        self.setup_inputs([("a" * 64, "normal", ""), ("b" * 64, "malware", "done"), ("c" * 64, "normal", "skip")])
        code, _, err = self.run_grade("--unrun", "normal")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("채점 1 (악성 1 / 정상 0) · skip 1 · 빈칸 0 · classify 없음 0 · 안 돈 set normal 1",
                      self.read(self.md).decode())
        lines = list(csv.reader(io.StringIO(self.read(self.output).decode())))
        self.assertEqual(tuple(lines[0]), rc.GRADE_COLUMNS)
        self.assertEqual([row[0] for row in lines[1:]], ["b" * 64])
        os.unlink(self.output)
        os.unlink(self.md)
        code, _, err = self.run_grade("--unrun", "malware")
        self.assertEqual(code, 1)
        self.assertIn("blank", err)
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse(os.path.exists(self.md))


class CarryGradeTest(unittest.TestCase):
    """이번 채점과 출처 채점을 합친 풀 표를 검사한다."""

    # [추측] 도구 규칙 — D147 (328)
    setUp = GradeCommandTest.setUp
    write = GradeCommandTest.write
    read = GradeCommandTest.read
    setup_inputs = GradeCommandTest.setup_inputs
    run_grade = GradeCommandTest.run_grade

    def prepare(self):
        """잰 줄 둘과 carry 둘, 출처 채점 둘을 만든다."""
        header = "sha256,set,r01_bottleneck,r01_note,r07_bottleneck,r07_note"
        fault = "entry → cpu_exception → UC_ERR_READ_UNMAPPED"
        rows = [("a" * 64, "normal", "done", "", "done", ""),
                ("b" * 64, "normal", fault, "", fault, ""),
                ("c" * 64, "malware", "done", "", "carry", "r01"),
                ("d" * 64, "malware", fault, "", "carry", "r01")]
        self.setup_inputs(rows, [crow("a" * 64, "normal"), crow("b" * 64, "normal")], header)
        self.source = os.path.join(self.root, "round01")
        os.mkdir(self.source)
        self.source_rows = [rc.grade_sample(sha, name, value, {}) for sha, name, value, *_ in rows[2:]]
        self.save_source()

    def save_source(self):
        """출처 grade.csv 를 갱신한다."""
        self.write(os.path.join(self.source, "grade.csv"), rc.grade_csv_text(self.source_rows))

    def test_pool_and_measured_rows(self):
        self.prepare()
        self.assertEqual(self.run_grade("--runs-root", self.root)[0], 0)
        graded = list(csv.DictReader(io.StringIO(self.read(self.output).decode())))
        self.assertEqual(len(graded), 2)
        md = self.read(self.md).decode()
        self.assertIn("이어 봄 (carry) 2", md)
        self.assertIn("(이번에 돌린 것만)", md)
        pool = md.split("## 풀 전체 (이번 채점 + 이어 봄)")[1]
        expected = sum(row["grade"] == "fault" for row in graded + self.source_rows)
        self.assertIn(f"| {expected} (50.0 % · 50.0 %) |", pool)

    def test_source_problems_no_write(self):
        for mode, expected in (("missing", 2), ("key", 1), ("bottleneck", 1)):
            with self.subTest(mode=mode):
                self.prepare()
                if mode == "missing":
                    os.unlink(os.path.join(self.source, "grade.csv"))
                elif mode == "key":
                    self.source_rows.pop()
                    self.save_source()
                else:
                    self.source_rows[0]["bottleneck"] = "entry → no_native_entry"
                    self.save_source()
                self.assertEqual(self.run_grade("--runs-root", self.root)[0], expected)
                self.assertFalse(os.path.exists(self.output))
                self.assertFalse(os.path.exists(self.md))
                if mode != "missing":
                    os.unlink(os.path.join(self.source, "grade.csv"))
                os.rmdir(self.source)

    def test_previous_carry_only(self):
        self.prepare()
        previous = os.path.join(self.root, "round06")
        os.mkdir(previous)
        self.write(os.path.join(previous, "grade.csv"), rc.grade_csv_text([]))
        header = "sha256,set,r01_bottleneck,r01_note,r06_bottleneck,r06_note,r07_bottleneck"
        self.setup_inputs([("c" * 64, "malware", "done", "", "carry", "r01", "done")],
                          [crow("c" * 64, "malware")], header)
        self.assertEqual(self.run_grade("--runs-root", self.root, "--prev", "06", "--prev-dir", previous)[0], 0)
        md = self.read(self.md).decode()
        self.assertIn("## 풀 전체", md)
        self.assertIn("· r06 풀", md)
        self.assertNotIn("이어 봄 (carry)", md)

    def test_no_carry_no_extra_text(self):
        self.setup_inputs([("a" * 64, "normal", "done")])
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        self.assertNotIn("이어 봄", md)
        self.assertNotIn("풀 전체", md)

    def test_bad_carry_no_write(self):
        self.prepare()
        self.write(self.result, self.read(self.result).decode().replace("carry,r01", "carry,r1"))
        self.assertEqual(self.run_grade("--runs-root", self.root)[0], 2)
        self.assertFalse(os.path.exists(self.output))
        self.assertFalse(os.path.exists(self.md))


class FirstGradeTest(unittest.TestCase):
    """처음 든 줄을 뺀 표는 같은 집계 함수로 계산한다."""

    # [추측] 도구 규칙 — D151 (331)
    setUp = GradeCommandTest.setUp
    write = GradeCommandTest.write
    read = GradeCommandTest.read
    setup_inputs = GradeCommandTest.setup_inputs
    run_grade = GradeCommandTest.run_grade

    def previous(self, rows):
        path = os.path.join(self.root, "round06")
        os.mkdir(path)
        self.write(os.path.join(path, "grade.csv"), rc.grade_csv_text(rows))
        return path

    def test_first_without_pool(self):
        rows = [("a" * 64, "normal", "skip", "done"), ("b" * 64, "malware", "done", "done"),
                ("c" * 64, "normal", "done", "entry → no_native_entry")]
        classified = [crow(sha, name, value, syscall_lines=10) for sha, name, _, value in rows]
        self.setup_inputs(rows, classified, "sha256,set,r06_bottleneck,r07_bottleneck")
        old = [rc.grade_sample(sha, name, prev, {}) for sha, name, prev, _ in rows[1:]]
        previous = self.previous(old)
        self.assertEqual(self.run_grade("--prev", "06", "--prev-dir", previous)[0], 0)
        md = self.read(self.md).decode()
        self.assertTrue(md.splitlines()[2].endswith(" · 처음 듦 (r06 skip) 1"))
        graded = rc.load_grade(self.output)
        self.assertEqual(len(graded), len(rows))
        expected = rc.metric_rows(graded[1:], old, "06")
        section = md.split("## 처음 든 것 뺀 값")[1].split("| 잣대 · 규칙")[0]
        self.assertEqual(section.splitlines()[4:], expected + [""])
        self.assertLess(md.index("잣대 옮김"), md.index("## 처음 든 것 뺀 값"))
        self.assertLess(md.index("## 처음 든 것 뺀 값"), md.index("| 잣대 · 규칙"))

    def test_first_with_carry_pool(self):
        CarryGradeTest.prepare(self)
        with open(self.result, encoding="utf-8", newline="") as file:
            data = list(csv.reader(file))
        header = data[0] + ["r06_bottleneck"]
        rows = [r + ["skip" if i == 0 else "done"] for i, r in enumerate(data[1:])]
        self.setup_inputs(rows, [crow("a" * 64, "normal"), crow("b" * 64, "normal")], ",".join(header))
        old = [rc.grade_sample("b" * 64, "normal", rows[1][4], {})] + self.source_rows
        previous = self.previous(old)
        self.assertEqual(self.run_grade("--runs-root", self.root, "--prev", "06", "--prev-dir", previous)[0], 0)
        md = self.read(self.md).decode()
        self.assertIn("이어 봄 (carry) 2 · 처음 듦 (r06 skip) 1", md.splitlines()[2])
        self.assertLess(md.index("## 풀 전체"), md.index("## 처음 든 것 뺀 값"))
        self.assertLess(md.index("## 처음 든 것 뺀 값"), md.index("| 잣대 · 규칙"))
        graded = rc.load_grade(self.output)
        expected = rc.metric_rows(graded[1:] + self.source_rows, old, "06", pool=True)
        section = md.split("## 처음 든 것 뺀 값")[1].split("| 잣대 · 규칙")[0]
        self.assertEqual(section.splitlines()[4:], expected + [""])

    save_source = CarryGradeTest.save_source

    def test_no_first_measured(self):
        rows = [("a" * 64, "normal", "skip", "skip"), ("b" * 64, "malware", "done", "done")]
        self.setup_inputs(rows, [crow("b" * 64, "malware")], "sha256,set,r06_bottleneck,r07_bottleneck")
        self.assertEqual(self.run_grade()[0], 0)
        md = self.read(self.md).decode()
        self.assertNotIn("처음 듦", md)
        self.assertNotIn("처음 든 것 뺀 값", md)

    def test_first_uses_adjacent_round(self):
        rows = [("a" * 64, "normal", "skip", "done")]
        self.setup_inputs(rows, [crow("a" * 64, "normal")], "sha256,set,r06_bottleneck,r07_bottleneck")
        self.assertEqual(self.run_grade()[0], 0)
        self.assertIn("처음 듦 (r06 skip) 1", self.read(self.md).decode())


class GradeSetTest(unittest.TestCase):
    """합계는 악성·정상만, x86은 독립 열로 남긴다."""

    # @brief pfuzzer는 넷째 x86 무리에 포함된다.
    # @note 우리 시험 (431): pfuzzer는 넷째 x86 무리에 포함된다.
    def test_pfuzzer_fourth_group(self):
        """pfuzzer는 넷째 x86 무리에 포함된다."""

        rows = [dict(set=name, sha256=char * 64) for char, name in
                zip("abcd", ("malware", "normal", "malware_x86", "pfuzzer"))]
        groups = rc.grade_groups(rows)
        self.assertEqual(len(groups), 4)
        self.assertEqual(groups[2], rows[:2])
        self.assertEqual(groups[3], rows[2:])


    setUp = GradeCommandTest.setUp
    write = GradeCommandTest.write
    read = GradeCommandTest.read
    setup_inputs = GradeCommandTest.setup_inputs
    run_grade = GradeCommandTest.run_grade

    # @brief 기존 지표 칸과 새 x86 칸의 수를 비교한다.
    # @note 우리 시험 (369c): 계획 시험 표 3행.
    def check_metrics(self, before, after, count):
        """합계까지의 모든 칸과 기존 규칙·행동 표는 그대로다."""
        old_lines, new_lines = before.splitlines(), after.splitlines()
        self.assertEqual(new_lines[2], old_lines[2].replace(
            ") · skip", f") · x86 {count} · skip", 1))
        old = before.split("\n\n| 잣대 · 규칙")[0].splitlines()[4:]
        new = after.split("\n\n| 잣대 · 규칙")[0].splitlines()[4:]
        self.assertTrue(old[0].endswith("| 합계 |"))
        self.assertEqual(new[0], old[0] + " x86 |")
        self.assertEqual(new[1], "|" + "---|" * (len(rc.MAIN_SETS) + 3))
        self.assertEqual(len(old), len(new))
        self.assertTrue(any("잣대 옮김" in line for line in old))
        for previous, current in zip(old, new):
            self.assertTrue(current.startswith(previous))
            self.assertEqual(current.count("|"), previous.count("|") + 1)
        self.assertEqual(before.split("\n\n| 잣대 · 규칙")[1],
                         after.split("\n\n| 잣대 · 규칙")[1].split("\n\n## x86 규칙")[0] + "\n")

    # @brief 새 x86 규칙 표와 CSV 행을 재료에서 확인한다.
    # @note 우리 시험 (369c): 계획 시험 표 3행.
    def check_rules(self, text, rows):
        """규칙마다 수·대표가 있고 CSV에도 x86 두 줄이 있다."""
        rules = {row["grade_rule"] for row in rows}
        section = text.split("## x86 규칙\n\n")[1].splitlines()
        self.assertEqual(len(section) - 2, len(rules))
        for rule in rules:
            group = [row for row in rows if row["grade_rule"] == rule]
            reps = " · ".join(row["sha256"][:12] for row in group[:2])
            word = rc.GRADE_WORDS[group[0]["grade"]]
            self.assertIn(f"| {word} · {rule} | {len(group)} | {reps} |", section)
        self.assertEqual(sum(row["set"] == rc.X86_SET for row in rc.load_grade(self.output)), len(rows))

    # @brief 지난 회차에 x86이 없어도 넷째 열을 보존한다.
    # @note 우리 시험 (369c): 계획 시험 표 3행.
    def test_x86_column(self):
        """x86을 더해도 합계·규칙·행동은 기존 악성·정상 기준이다."""
        rows = [("a" * 64, "malware", "done"), ("b" * 64, "malware", "init → cpu_exception"),
                ("c" * 64, "normal", "done")]
        self.setup_inputs(rows)
        self.assertEqual(self.run_grade()[0], 0)
        self.assertTrue(self.read(self.md).decode().splitlines()[4].endswith("| 합계 |"))
        previous = os.path.join(self.root, "prev")
        os.mkdir(previous)
        self.write(os.path.join(previous, "grade.csv"), self.read(self.output).decode())
        args = ("--prev", "06", "--prev-dir", previous)
        self.assertEqual(self.run_grade(*args)[0], 0)
        before = self.read(self.md).decode()
        extra = [("d" * 64, "malware_x86", "done"), ("e" * 64, "malware_x86", "init → cpu_exception")]
        self.setup_inputs(rows + extra)
        code, _, err = self.run_grade(*args)
        self.assertEqual((code, err), (0, ""))
        after = self.read(self.md).decode()
        self.check_metrics(before, after, len(extra))
        self.check_rules(after, [row for row in rc.load_grade(self.output) if row["set"] == rc.X86_SET])


class EptMapGradeTest(unittest.TestCase):
    """ept_map 고리의 잣대와 고리 뺀 폴백률을 확인한다."""

    def test_ept_map_limit(self):
        # r18 038cc0421ef5 seq 288107 · 288143 · 288183 [추측] 도구 규칙
        for limit in ("time_limit", "log_limit"):
            b = f"entry → {limit} → NtAlpcSendWaitReceivePort → ept_map_not_registered"
            for signals in ({}, {"tail_defaults": 6}, {"winhttp_send_false": 2}, {"wf_threads": 1}):
                with self.subTest(limit=limit, signals=signals):
                    rule = "limit_worker_factory" if signals.get("wf_threads") else "limit_ept_map"
                    self.assertEqual(rc.grade_bottleneck(b, signals), ("fault", rule))
            rows = [crow("a" * 64, "malware", b, bottleneck=b, syscall_lines=10, default_lines=6),
                    crow("b" * 64, "malware", "done", bottleneck="done", syscall_lines=10, default_lines=1)]
            self.assertEqual(rc.grade_fallback_loops(rows),
                             rc.grade_fallback(rows[1:]) + " · 뺀 샘플 1")


class EndRootGradeTest(unittest.TestCase):
    """RPCSS bind 거절 꼬리가 있는 하드 에러의 잣대를 확인한다."""

    def test_unhandled_exception(self):
        # p03 03ef9b1df282 seq 4449 → 4981 — 세부 없는 0xd0000144 만 fault, 환경·CLR 세부와 다른 status 는 기존 잣대.
        base = "exit → hard_error → 0xd0000144"
        for bottleneck, expected in ((base, ("fault", "unhandled_exception")),
                                     (base + " → assembly_not_found", ("environment", "environment")),
                                     (base + " → clr_wait_e_fail", ("undecided", "hard_error")),
                                     ("exit → hard_error → 0xd0000409", ("undecided", "hard_error"))):
            with self.subTest(bottleneck=bottleneck):
                self.assertEqual(rc.grade_bottleneck(bottleneck, {}), expected)
        row = rc.grade_sample("a" * 64, "pfuzzer", base, {})
        self.assertEqual(tuple(row[key] for key in ("grade", "grade_rule", "root_grade", "root_rule")),
                         ("fault", "unhandled_exception", "fault", "unhandled_exception"))

    def test_rpcss_bind_rejected(self):
        """bind 거절이 없던 하드 에러는 옛 잣대를 그대로 쓴다."""
        # r18 f3c20762993d seq 25266 · 25750 [추측] 도구 규칙
        b = "exit → hard_error → 0xd0000144 → clr_wait_e_fail"
        self.assertEqual(rc.grade_bottleneck(b + rc.ARROW + "rpcss_bind_rejected", {}),
                         ("fault", "rpcss_bind_rejected"))
        self.assertEqual(rc.grade_bottleneck(b, {}), ("undecided", "hard_error"))


class LimitYardstickGradeTest(unittest.TestCase):
    """시간·로그 한도에 같은 고리와 서비스 벽 잣대를 쓴다."""

    def test_limit_same_yardstick(self):
        """이름 붙은 고리와 이름 없는 꼬리를 한도 종류와 상관없이 가른다."""
        # r19 0caa6f5d1fe6 seq 4050653 ~ 4050686 · 009ee3f5c336 seq 1123233 · 05 374 ① [추측] 도구 규칙
        cases = [("NtDeviceIoControlFile → connect_offline_retry", {}, ("faithful", "limit_connect_retry")),
                 ("NtQueryDirectoryFileEx → file_walk", {}, ("faithful", "limit_file_walk")),
                 ("NtWaitForSingleObject", {}, ("undecided", "limit_other")),
                 ("NtWaitForSingleObject", {"winhttp_send_false": 1}, ("undecided", "limit_service_wall"))]
        for limit in ("time_limit", "log_limit"):
            for tail, signals, expected in cases:
                with self.subTest(limit=limit, tail=tail, signals=signals):
                    self.assertEqual(rc.grade_bottleneck(f"entry → {limit} → {tail}", signals), expected)


class RsrcVfsGradeTest(unittest.TestCase):
    """자원 표 파싱 실패와 가상 파일 가짜 쓰기의 결함 잣대를 확인한다."""

    def test_rsrc_vfs_grade(self):
        """새 결함 말이 없으면 기존 매핑 실패와 고리 잣대를 지킨다."""
        # r19 05eaed679b9f · 36ab5766b676 seq 7292864 · 05 374 ⑧ ⑪ [추측] 도구 규칙
        base = "load → engine_failed → 0xc000007b → MapWholeImageFile"
        cases = [
            (base + " → rsrc_parse", ("fault", "image_rsrc_parse")),
            (base, ("undecided", "engine_compare")),
            ("entry → log_limit → rand → api_only_loop → vfs_fake_write", ("fault", "limit_vfs_fake_write")),
            ("entry → time_limit → NtWriteFile → default_share_loop → vfs_fake_write",
             ("fault", "limit_vfs_fake_write")),
            ("entry → log_limit → rand → api_only_loop", ("faithful", rc.HONEST_LOOP_RULES["api_only_loop"])),
            ("entry → time_limit → NtWriteFile → default_share_loop", ("fault", "limit_default_share")),
        ]
        for b, expected in cases:
            with self.subTest(b=b):
                self.assertEqual(rc.grade_bottleneck(b, {}), expected)


class NetWallGradeTest(unittest.TestCase):
    """꾸러미가 없는 send 고리를 결함으로 채점한다."""

    def test_limit_secpkg(self):
        """한도 종류와 기본 대답 수에 관계없이 꾸러미 오류를 우선한다."""
        # r20 038cc0421ef5 seq 82814 → 82928 · 05 385 ① [추측] 도구 규칙
        for limit in ("time_limit", "log_limit"):
            base = f"entry → {limit} → NtAlpcSendWaitReceivePort"
            for signals in ({}, {"tail_defaults": 6}, {"winhttp_send_false": 2}):
                with self.subTest(limit=limit, signals=signals):
                    self.assertEqual(rc.grade_bottleneck(base + " → winhttp_send_false → secpkg_not_found", signals),
                                     ("fault", "limit_secpkg_not_found"))
            self.assertEqual(rc.grade_bottleneck(base, {"winhttp_send_false": 1}),
                             ("undecided", "limit_service_wall"))


class GuiChildGradeTest(unittest.TestCase):
    """HDC 로 GDI+ 만들기가 실패한 끝의 잣대를 확인한다."""

    def test_hard_error_gdip(self):
        """실패 반환 근거가 붙은 하드 에러만 결함으로 고른다."""
        # [정적] run147 · 05 385 ⑨ · r20 56768dc2486a seq 30895 → 30896 → 31059
        base = "exit → hard_error → 0xd0000144 → exception_text_oom"
        self.assertEqual(rc.grade_bottleneck(base + " → gdip_create_from_hdc", {}),
                         ("fault", "gdip_create_from_hdc"))
        self.assertEqual(rc.grade_bottleneck(base, {}), ("undecided", "hard_error"))


class EndClueGradeTest(unittest.TestCase):
    """가상 파일 디스크 가득의 한도 잣대를 확인한다."""

    def test_limit_vfs_disk_full(self):
        """다른 신호보다 우리 디스크 한도를 우선한다."""
        # 05 394 ① · D187 · D213 [추측] 도구 규칙
        bases = ("entry → time_limit → NtQueryVolumeInformationFile", "entry → log_limit → rand → api_only_loop")
        for base in bases:
            for signals in ({}, {"tail_defaults": 6}, {"winhttp_send_false": 2}):
                with self.subTest(base=base, signals=signals):
                    self.assertEqual(rc.grade_bottleneck(base + " → vfs_disk_full", signals),
                                     ("fault", "limit_vfs_disk_full"))
        self.assertEqual(rc.grade_bottleneck(bases[0], {}), ("undecided", "limit_other"))

    def test_limit_offline_before_tail(self):
        """망 없음 고리는 끝 기본 대답보다 먼저 세되 다른 고리의 잣대는 보존한다."""
        # 05 400 ⑥ · r22 3bb5bf520eb2 · 009d7da84784 [추측] 도구 규칙
        for limit in ("time_limit", "log_limit"):
            for detail in ("NtDeviceIoControlFile", "WinHttpSendRequest", "HttpSendRequestW"):
                for signals in ({}, {"tail_defaults": 3}, {"tail_defaults": 6, "winhttp_send_false": 2}):
                    with self.subTest(limit=limit, detail=detail, signals=signals):
                        candidate = f"entry → {limit} → {detail} → connect_offline_retry"
                        self.assertEqual(rc.grade_bottleneck(candidate, signals), ("faithful", "limit_connect_retry"))
            for detail, signals in (("NtWaitForSingleObject", {"tail_defaults": 4}),
                                    ("GetStdHandle → std_output_loop", {"tail_defaults": 3})):
                with self.subTest(limit=limit, detail=detail):
                    self.assertEqual(rc.grade_bottleneck(f"entry → {limit} → {detail}", signals),
                                     ("fault", "limit_tail_defaults"))


if __name__ == "__main__":
    unittest.main()
