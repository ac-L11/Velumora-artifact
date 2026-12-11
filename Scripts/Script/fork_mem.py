#!/usr/bin/env python3
"""사용: fork_mem.py --sample SHA --hold all --round fm513 --emulator BIN --out DIR.

계획 = _workspace/00_planner/513_fork-mem.md
"""
import argparse
import collections
import csv
import errno
import hashlib
import json
import math
import os
import re
import resource
import select
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

sys.dont_write_bytecode = True
import round_runner as rr
import deep_runner as dr
import explore_drive as ed

# [추측] 도구 규칙 — 513 (D461): 표와 한도는 계획의 공통 비교 약속이다.
TICK_COLUMNS = ("t_s", "phase", "asks", "held", "parent_rss_kb", "parent_pss_kb", "parent_pss_anon_kb", "parent_private_clean_kb", "parent_private_dirty_kb", "parent_swap_kb", "parent_anon_huge_kb", "parent_minflt", "parent_utime_s", "parent_stime_s", "held_rss_kb", "held_pss_kb", "held_pss_anon_kb", "held_private_clean_kb", "held_private_dirty_kb", "held_swap_kb", "held_anon_huge_kb", "slice_current_kb", "slice_anon_kb", "slice_file_kb", "mem_available_kb", "director_rss_kb", "tick_s")
SLEEPER_COLUMNS = ("seq", "name", "target", "t_s", "pid", "candidates", "held", "skip", "answer_ms", "end_reason", "end_t_s", "rss_kb", "pss_kb", "private_dirty_kb", "exclusive_kb", "f")
VMA_COLUMNS = ("t_s", "seq", "pid", "row", "class", "rank", "size_kb", "private_dirty_kb", "perms", "name")
SUMMARY_KEYS = ("sha256", "set", "hold", "from_seq", "keep", "emulator_sha256", "parent_end", "parent_wall_s", "parent_utime_s", "parent_stime_s", "box_cpu_s", "parent_minflt", "parent_last_seq", "asks", "held_total", "held_max", "ambiguous", "skips", "evicted_mem", "evicted_keep", "gone", "oom_kill", "slice_anon_max_kb", "slice_anon_after_kb", "private_dirty_kb_p50", "private_dirty_kb_p90", "private_dirty_kb_max", "private_dirty_kb_sum", "private_dirty_kb_mean", "exclusive_kb", "base_kb", "base_from", "fit_46gib", "pages", "zero_pct", "dup_pct", "zlib_ratio", "content_errors", "content_cut", "vma_top_classes", "answer_ms_p50", "answer_ms_max", "director_rss_max_kb", "tick_s_max", "box_end", "left_procs", "socket_dir_left", "end")
# [추측] 도구 규칙 — 513 (D461): proc(5) smaps_rollup의 일곱 kB 칸을 쓴다.
ROLLUP = dict(Rss="rss_kb", Pss="pss_kb", Pss_Anon="pss_anon_kb", Private_Clean="private_clean_kb",
              Private_Dirty="private_dirty_kb", Swap="swap_kb", AnonHugePages="anon_huge_kb")
HELLO_SECONDS, STOP_WAIT_S = 10.0, 1.0
CGROUP_ROOT = "/sys/fs/cgroup"


def now():
    """시험에서 바꿀 단일 단조 시계를 읽는다."""
    return time.monotonic()


def pidfd_open(pid):
    """확인할 실행의 수명 핸들을 연다."""
    return os.pidfd_open(pid)


def pidfd_done(fd):
    """fd 개수 한도와 무관하게 실행 끝을 살핀다."""
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(0))


def send_signal(fd, sig):
    """검증한 수명 핸들에만 신호를 보낸다."""
    try:
        signal.pidfd_send_signal(fd, sig)
    except ProcessLookupError:
        pass


def wait_fd(fd, seconds, pump=lambda: None):
    """소켓을 처리하면서 수명 핸들의 끝을 기다린다."""
    deadline = now() + seconds
    while not pidfd_done(fd) and now() < deadline:
        pump()
        time.sleep(0.002)
    return pidfd_done(fd)


def read_text(path):
    """작은 커널 글 파일을 읽는다."""
    with open(path, encoding="utf-8", errors="replace") as file:
        return file.read()


def proc_stat(pid, proc_root="/proc"):
    """이름 안 괄호를 보존하고 상태와 CPU 누적값을 읽는다."""
    # [추측] 도구 규칙 — 513 (D461): proc(5) stat 칸 3, 10, 14, 15, 22.
    fields = read_text(os.path.join(proc_root, str(pid), "stat")).rsplit(")", 1)[1].split()
    hz = os.sysconf("SC_CLK_TCK")
    return dict(state=fields[0], minflt=int(fields[7]), utime_s=int(fields[11]) / hz,
                stime_s=int(fields[12]) / hz, starttime=int(fields[19]))


def in_slice(pid, group, proc_root="/proc"):
    """통합 cgroup 경로가 우리 slice 아래인지 확인한다."""
    if not group:
        return False
    try:
        lines = read_text(os.path.join(proc_root, str(pid), "cgroup")).splitlines()
        return any(line.startswith("0::") and (line[3:] == group or
                   line[3:].startswith(group.rstrip("/") + "/")) for line in lines)
    except OSError:
        return False


def rollup(pid, proc_root="/proc"):
    """프로세스의 일곱 메모리 칸을 kB로 읽는다."""
    fields = dict((line.split(":", 1)[0], int(line.split()[1])) for line in
                  read_text(os.path.join(proc_root, str(pid), "smaps_rollup")).splitlines()
                  if line.split(":", 1)[0] in ROLLUP)
    return {dest: fields.get(source, 0) for source, dest in ROLLUP.items()}


def group_fields(folder, name):
    """cgroup의 이름 붙은 누적값을 읽는다."""
    try:
        return {key: int(value) for key, value in
                (line.split() for line in read_text(os.path.join(folder, name)).splitlines())}
    except (OSError, ValueError, TypeError):
        return {}


def group_memory(folder):
    """slice 현재량과 익명·파일 메모리를 kB로 읽는다."""
    fields = group_fields(folder, "memory.stat")
    current = int(read_text(os.path.join(folder, "memory.current")))
    return dict(slice_current_kb=current / 1024, slice_anon_kb=fields.get("anon", 0) / 1024,
                slice_file_kb=fields.get("file", 0) / 1024)


def group_procs(folder):
    """slice와 아래 scope에 남은 pid를 중복 없이 센다."""
    found = set()
    if folder:
        for root, _, files in os.walk(folder):
            if "cgroup.procs" in files:
                try:
                    found.update(int(x) for x in read_text(os.path.join(root, "cgroup.procs")).split())
                except FileNotFoundError:
                    pass
    return len(found)


def slice_group(round_id):
    """systemd에서 우리 slice의 통합 경로를 찾는다."""
    code, text = rr.run_quiet(["systemctl", "--user", "show", "-p", "ControlGroup", "--value",
                               rr.slice_name(round_id)])
    return text.strip() if code == 0 else ""


def smaps(pid, proc_root="/proc"):
    """VMA 주소와 이름 및 private 메모리를 읽는다."""
    result, current = [], None
    for line in read_text(os.path.join(proc_root, str(pid), "smaps")).splitlines():
        match = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\d+\s*(.*)$", line)
        if match:
            lo, hi, perms, name = match.groups()
            current = dict(lo=int(lo, 16), hi=int(hi, 16), perms=perms, name=name,
                           private_dirty_kb=0, private_clean_kb=0)
            current["size_kb"] = (current["hi"] - current["lo"]) / 1024
            result.append(current)
        elif current is not None and line.startswith(("Private_Dirty:", "Private_Clean:")):
            current["private_dirty_kb" if line.startswith("Private_Dirty:") else
                    "private_clean_kb"] = int(line.split()[1])
    return result


def vma_class(vma):
    """VMA를 비교할 여섯 갈래로 나눈다."""
    name, perms = vma["name"], vma["perms"]
    if name in ("[heap]", "[stack]"):
        return name[1:-1]
    if not name or name.startswith("[anon:"):
        if perms.startswith("rwx"):
            return "anon_rwx"
        if perms.startswith("rw"):
            return "anon_rw"
    return "file" if name.startswith("/") else "other"


def vma_rows(row, t_s, proc_root="/proc"):
    """갈래별 합과 private dirty 상위 열 VMA를 만든다."""
    maps = smaps(row["pid"], proc_root)
    common = dict(t_s=t_s, seq=row["seq"], pid=row["pid"])
    totals = {name: 0 for name in ("heap", "stack", "anon_rwx", "anon_rw", "file", "other")}
    for vma in maps:
        totals[vma_class(vma)] += vma["private_dirty_kb"]
    result = [dict(common, row="class", **{"class": name}, private_dirty_kb=value)
              for name, value in totals.items()]
    for rank, vma in enumerate(sorted(maps, key=lambda v: v["private_dirty_kb"], reverse=True)[:10], 1):
        result.append(dict(common, row="top", rank=rank, **{"class": vma_class(vma)},
                           **{key: vma[key] for key in ("size_kb", "private_dirty_kb", "perms", "name")}))
    return result


def new_child(parent, known, group, proc_root="/proc"):
    """새 자식 중 시작시각과 pid가 가장 큰 후보를 고른다."""
    candidates = []
    for pid in set(rr.proc_children(proc_root, parent)):
        try:
            stat = proc_stat(pid, proc_root)
            identity = (pid, stat["starttime"])
            if identity not in known and stat["state"] not in ("Z", "X") and in_slice(pid, group, proc_root):
                candidates.append(identity)
        except (OSError, ValueError, IndexError):
            continue
    chosen = max(candidates, key=lambda item: (item[1], item[0])) if candidates else None
    if chosen:
        known.add(chosen)
    return chosen, len(candidates)


def hold_skip(args, seq, held, anon):
    """변형·차례·복제 수·익명 메모리 순으로 재울지 판단한다."""
    if args.hold == "none":
        return "variant"
    if args.hold == "late" and seq < args.from_seq:
        return "from_seq"
    if held >= args.max_held:
        return "cap"
    if anon >= args.hold_bytes:
        return "mem"
    return ""


class Content:
    """복제 전체의 익명 독점 쪽 내용을 중복 없이 센다."""

    def __init__(self, deadline, proc_root="/proc"):
        """내용 집합과 읽기 기한을 준비한다."""
        self.deadline, self.proc_root = deadline, proc_root
        self.page_size = os.sysconf("SC_PAGE_SIZE")
        self.pages = self.zeros = self.compressed = 0
        self.hashes, self.errors, self.cut = set(), collections.Counter(), False

    def expired(self):
        """전체 내용 셈 기한을 확인한다."""
        self.cut = self.cut or now() >= self.deadline
        return self.cut

    def add_pages(self, data):
        """쪽별 영 내용과 중복 및 압축 크기를 누적한다."""
        for offset in range(0, len(data), self.page_size):
            page = data[offset:offset + self.page_size]
            if len(page) != self.page_size:
                raise OSError(errno.EIO, "short memory page")
            self.pages += 1
            self.zeros += not any(page)
            if any(page):
                self.hashes.add(hashlib.blake2b(page, digest_size=16).digest())
            self.compressed += len(zlib.compress(page, 1))

    def ranges(self, pagemap, vma):
        """존재하면서 혼자 쓰는 쪽을 최대 1 MiB로 묶는다."""
        # [추측] 도구 규칙 — 513 (D461): admin-guide/mm/pagemap.rst bit 63·56.
        start = end = None
        for address in range(vma["lo"], vma["hi"], self.page_size):
            if self.expired():
                break
            data = os.pread(pagemap, 8, address // self.page_size * 8)
            if len(data) != 8:
                raise OSError(errno.EIO, "short pagemap entry")
            value, = struct.unpack("<Q", data)
            selected = bool(value & (1 << 63) and value & (1 << 56))
            if start is not None and (not selected or address - start >= 1024 * 1024):
                yield start, end - start
                start = None
            if selected:
                start = address if start is None else start
                end = address + self.page_size
        if start is not None:
            yield start, end - start

    def read_vma(self, pagemap, memory, vma):
        """VMA 하나를 읽되 실패는 errno별로 남긴다."""
        total = 0
        try:
            for start, size in self.ranges(pagemap, vma):
                if self.expired():
                    break
                data = os.pread(memory, size, start)
                if len(data) != size:
                    raise OSError(errno.EIO, "short memory range")
                self.add_pages(data)
                total += size / 1024
        except OSError as error:
            self.errors[str(error.errno)] += 1
        return total

    def measure(self, row):
        """private 값이 있는 익명 VMA만 내용 셈에 넣는다."""
        total = 0
        try:
            folder = os.path.join(self.proc_root, str(row["pid"]))
            with open(os.path.join(folder, "pagemap"), "rb") as pm, open(os.path.join(folder, "mem"), "rb") as mem:
                for vma in smaps(row["pid"], self.proc_root):
                    if self.expired():
                        break
                    name = vma["name"]
                    anonymous = not name or name in ("[heap]", "[stack]") or name.startswith("[anon:")
                    if anonymous and vma["private_dirty_kb"] + vma["private_clean_kb"] > 0:
                        total += self.read_vma(pm.fileno(), mem.fileno(), vma)
        except OSError as error:
            self.errors[str(error.errno)] += 1
        row["exclusive_kb"] = total


class Director:
    """상자 하나와 답을 기다리는 부모 및 잠든 복제를 관리한다."""

    def __init__(self, args, ctx, proc_root="/proc", cgroup_root=CGROUP_ROOT):
        """실행 전 소유 자원과 표의 빈 값을 준비한다."""
        self.args, self.ctx, self.proc_root, self.cgroup_root = args, ctx, proc_root, cgroup_root
        self.group = ctx.get("group", "")
        self.folder = os.path.join(cgroup_root, self.group.lstrip("/")) if self.group else None
        self.selector = selectors.DefaultSelector()
        self.socket_dir = self.listener = self.conn = self.job = None
        self.parent = self.parent_fd = None
        self.parent_killed, self.accepted = False, False
        self.buffer, self.hello = b"", False
        self.start = now()
        self.rows, self.ticks, self.vmas, self.known, self.handles = [], [], [], set(), {}
        self.ambiguous = self.held_max = 0
        self.parent_end, self.parent_wall, self.end = "", None, "done"
        self.box_end, self.left_procs, self.socket_left = "", 0, False
        self.parent_last_seq, self.after, self.last_parent = 0, 0, {}
        self.cpu0, self.oom0 = ctx.get("cpu0"), ctx.get("oom0", 0)
        self.content = Content(float("inf"), proc_root)

    def live(self):
        """아직 끝내지 않은 잠든 복제를 차례대로 찾는다."""
        return sorted((row for row in self.rows if row["held"] and not row["end_reason"]),
                      key=lambda row: row["seq"])

    def socket_setup(self):
        """짧고 비공개인 Unix 소켓을 연다."""
        self.socket_dir = tempfile.mkdtemp(prefix="fork-mem-")
        os.chmod(self.socket_dir, 0o700)
        path = os.path.join(self.socket_dir, "s")
        if len(os.fsencode(path)) >= 108:
            raise ValueError("branch socket path is at least 108 bytes")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(path)
        self.listener.listen()
        self.listener.setblocking(False)
        self.selector.register(self.listener, selectors.EVENT_READ, "listen")

    def launch(self):
        """동일 정책과 메모리 한도로 상자 하나를 띄운다."""
        args, ctx = self.args, self.ctx
        box = os.path.join(os.path.abspath(args.out), "box")
        policy_dir = os.path.join(os.path.abspath(args.out), "policy")
        os.makedirs(policy_dir)
        policy = os.path.join(policy_dir, "m001.json")
        with open(policy, "w", encoding="utf-8") as file:
            file.write(ed.policy_text("m001", []))
        rr.reset_sample_dir(box)
        branch = None
        if args.hold != "plain":
            self.socket_setup()
            branch = dict(write=box, policies=policy_dir, socket_dir=self.socket_dir)
        binds, exe = rr.build_bwrap_args(args.emulator, ctx["libs"],
            rr.dump_mounts(ctx["system32"], ctx["nls"]), ctx["exe"], box, False, policy=policy, branch=branch)
        cmd = rr.build_command(args.emulator, binds, exe, box, args.api, args.round,
            args.mem_bytes, args.log_bytes, args.parent_s + args.hold_s, policy_box=rr.POLICY_BOX_PATH,
            explore_out=os.path.join(box, "blocks.txt"),
            deep_branch=rr.BRANCH_SOCKET if branch else None, tasks_max=args.max_held + 32)
        with open(os.path.join(box, "stdout.txt"), "wb") as out, open(os.path.join(box, "stderr.txt"), "wb") as err:
            proc = subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        self.start = now()
        self.job = rr.Job(ctx["set"], ctx["exe"], ctx["sha"], box, exe, proc, self.start, rr.utc_now())

    def resolve_group(self):
        """상자가 뜬 뒤 늦게 생긴 slice 경로를 최대 5초 찾는다."""
        deadline = now() + 5
        while not self.group and now() < deadline:
            self.group = slice_group(self.args.round)
            if not self.group:
                time.sleep(0.1)
        if not self.group:
            raise RuntimeError("slice ControlGroup unavailable")
        self.folder = os.path.join(self.cgroup_root, self.group.lstrip("/"))

    def accept(self):
        """첫 이음만 받고 자격 없는 이음에는 신호를 보내지 않는다."""
        conn, _ = self.listener.accept()
        pid, _, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        already_accepted, self.accepted = self.accepted, True
        if already_accepted or not in_slice(pid, self.group, self.proc_root):
            rr.warn("WARN: rejected extra or outside-slice hello")
            conn.close()
            return
        conn.setblocking(False)
        self.conn, self.peer = conn, pid
        self.selector.register(conn, selectors.EVENT_READ, "conn")

    def pump(self):
        """기다림 없이 인사와 물음을 처리한다."""
        for key, _ in self.selector.select(0):
            if key.data == "listen":
                self.accept()
            else:
                self.receive()

    def close_conn(self):
        """이음을 감시 목록에서 빼고 닫는다."""
        if self.conn is not None:
            self.selector.unregister(self.conn)
            self.conn.close()
            self.conn = None

    def receive(self):
        """줄 단위로 인사를 검증하고 물음에 답한다."""
        try:
            data = self.conn.recv(65536)
        except BlockingIOError:
            return
        if not data:
            self.close_conn()
            return
        self.buffer += data
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            message = json.loads(line)
            if not self.hello:
                if not self.receive_hello(message):
                    return
            else:
                self.answer(message)

    def receive_hello(self, message):
        """pidfd를 먼저 열고 소속과 생존을 확인한 부모만 받아들인다."""
        try:
            fd = pidfd_open(self.peer)
        except ProcessLookupError:
            fd = None
        if fd is not None:
            if (message.get("hello") == "m001" and in_slice(self.peer, self.group, self.proc_root)
                    and not pidfd_done(fd)):
                self.parent_fd = fd
                self.parent, self.hello = self.peer, True
                return True
            os.close(fd)
        rr.warn("WARN: invalid hello")
        self.close_conn()
        return False

    def answer(self, message):
        """판단이 실패해도 빈 가지 답을 반드시 보낸다."""
        received = now()
        row = dict(seq=message["seq"], name=message.get("name", ""), target=message.get("target", ""),
                   t_s=received - self.start, pid="", candidates=0, held=0, skip="", answer_ms=0,
                   end_reason="", end_t_s="", exclusive_kb="", f="")
        self.rows.append(row)
        try:
            self.decide(row)
        except Exception as error:
            row["skip"] = "error"
            rr.warn(f"WARN: hold decision: {type(error).__name__}: {error}")
        finally:
            self.send_answer()
            row["answer_ms"] = (now() - received) * 1000

    def send_answer(self):
        """작은 답도 비동기 쓰기에서 잘리지 않게 전부 보낸다."""
        data = memoryview(b'{"branches":[]}\n')
        while data:
            try:
                data = data[self.conn.send(data):]
            except BlockingIOError:
                time.sleep(0.002)

    def decide(self, row):
        """검증된 새 복제만 골라 정책에 따라 재운다."""
        chosen, count = new_child(self.parent, self.known, self.group, self.proc_root)
        row["candidates"] = count
        self.ambiguous += count != 1
        if chosen is None:
            row["skip"] = "none_found"
            return
        row["pid"] = chosen[0]
        anon = group_fields(self.folder, "memory.stat").get("anon", 0)
        row["skip"] = hold_skip(self.args, row["seq"], len(self.live()), anon)
        if row["skip"]:
            return
        self.stop_child(row, chosen)
        self.held_max = max(self.held_max, len(self.live()))
        if self.args.hold == "keep":
            while len(self.live()) > self.args.keep:
                self.finish(self.live()[0], "keep")

    def stop_child(self, row, identity):
        """pid 재사용을 검사한 뒤 멈춤 상태를 확인한다."""
        fd = pidfd_open(identity[0])
        try:
            same = proc_stat(identity[0], self.proc_root)["starttime"] == identity[1]
        except BaseException:
            os.close(fd)
            raise
        if not same:
            os.close(fd)
            row["skip"] = "none_found"
            return
        self.handles[id(row)] = fd
        send_signal(fd, signal.SIGSTOP)
        deadline = now() + STOP_WAIT_S
        while now() < deadline:
            try:
                if proc_stat(identity[0], self.proc_root)["state"] == "T":
                    row["held"] = 1
                    return
            except (OSError, ValueError, IndexError):
                break
            time.sleep(0.002)
        row["skip"] = "stop_fail"
        self.finish(row, "abort")

    def finish(self, row, reason):
        """복제 하나를 한 번만 끝내고 끝난 까닭을 보존한다."""
        if row["end_reason"]:
            return
        row["end_reason"], row["end_t_s"] = reason, now() - self.start
        fd = self.handles.get(id(row))
        if fd is not None and reason != "gone":
            send_signal(fd, signal.SIGKILL)

    def plain_parent(self):
        """상자 자손 중 우리 slice의 에뮬레이터 하나만 고른다."""
        matches = []
        for pid in rr.tree_walk(self.job.proc.pid, self.proc_root)[1]:
            try:
                if read_text(os.path.join(self.proc_root, str(pid), "comm")).strip() == "pe_emulator" and \
                        in_slice(pid, self.group, self.proc_root):
                    matches.append(pid)
            except OSError:
                continue
        if len(matches) == 1:
            self.parent_fd = pidfd_open(matches[0])
            self.parent = matches[0]

    def find_parent(self):
        """10초 동안 인사나 plain 부모를 찾는다."""
        deadline = self.start + HELLO_SECONDS
        while self.parent_fd is None and now() < deadline:
            if self.args.hold == "plain":
                self.plain_parent()
            else:
                self.pump()
            if self.job.proc.poll() is not None:
                break
            time.sleep(0.002)
        if self.parent_fd is None:
            self.parent_end = "no_hello"

    def kill_parent(self):
        """허용된 부모 수명 핸들에 딱 한 번 종료를 청한다."""
        if self.parent_fd is not None and not self.parent_killed and not pidfd_done(self.parent_fd):
            self.parent_killed = True
            if self.args.hold == "plain":
                if self.job.proc.poll() is None:
                    self.job.proc.kill()
            else:
                send_signal(self.parent_fd, signal.SIGKILL)

    def run_parent(self):
        """부모가 끝나거나 부모 시간 한도까지 틱을 모은다."""
        next_tick = now()
        while self.parent_fd is not None and not pidfd_done(self.parent_fd):
            self.pump()
            if now() >= self.start + self.args.parent_s:
                self.parent_end = "limit"
                self.kill_parent()
                if not wait_fd(self.parent_fd, 10, self.pump):
                    raise RuntimeError("parent did not exit after limit")
                break
            if now() >= next_tick:
                self.tick("run")
                next_tick = now() + self.args.tick
            time.sleep(0.002)
        if not self.parent_end:
            self.parent_end = "exit"
        self.parent_wall = now() - self.start

    def read_sleeper(self, row):
        """복제 끝을 살피고 메모리를 읽은 직후 물음을 처리한다."""
        try:
            if pidfd_done(self.handles[id(row)]):
                self.finish(row, "gone")
            else:
                row.update(rollup(row["pid"], self.proc_root))
        except (OSError, ValueError):
            if pidfd_done(self.handles[id(row)]):
                self.finish(row, "gone")
        finally:
            self.pump()

    def evict_memory(self):
        """익명 메모리가 문턱 아래로 갈 때까지 이른 복제부터 끝낸다."""
        while self.live() and group_fields(self.folder, "memory.stat").get("anon", 0) >= self.args.hold_bytes:
            row = self.live()[0]
            self.finish(row, "mem")
            wait_fd(self.handles[id(row)], 2, self.pump)

    def sample_vmas(self, t_s):
        """이른·가운데·늦은 복제의 마지막 run VMA만 남긴다."""
        rows = self.live()
        self.vmas = []
        if rows:
            for index in sorted({0, len(rows) // 2, len(rows) - 1}):
                try:
                    self.vmas.extend(vma_rows(rows[index], t_s, self.proc_root))
                except OSError:
                    pass
                finally:
                    self.pump()

    def tick(self, phase):
        """부모와 복제 메모리를 읽고 소켓 처리 사이에 틱을 만든다."""
        started = now()
        tick = dict(t_s=started - self.start, phase=phase, asks=len(self.rows))
        if phase == "run":
            try:
                self.last_parent = dict(rollup(self.parent, self.proc_root), **proc_stat(self.parent, self.proc_root))
            except (OSError, ValueError, IndexError):
                pass
            tick.update({"parent_" + key: value for key, value in self.last_parent.items()})
            self.pump()
        for row in list(self.live()):
            self.read_sleeper(row)
        live = self.live()
        tick.update({"held_" + key: sum(row.get(key, 0) for row in live) for key in ROLLUP.values()})
        tick.update(group_memory(self.folder))
        tick.update(held=len(live), asks=len(self.rows), mem_available_kb=dr.mem_available_kb(os.path.join(self.proc_root, "meminfo")),
                    director_rss_kb=director_rss(self.proc_root))
        if phase == "run":
            self.evict_memory()
            self.sample_vmas(tick["t_s"])
        tick["tick_s"] = now() - started
        self.ticks.append(tick)

    def end_measure(self):
        """끝 틱과 마지막 seq 및 독점 쪽 내용을 재고 복제를 끝낸다."""
        self.tick("end")
        snapshot_t = now() - self.start
        self.after = group_memory(self.folder)["slice_anon_kb"]
        self.parent_last_seq = last_seq(os.path.join(self.job.sample_dir, "events.jsonl"))
        for row in self.rows:
            row["f"] = round(row["seq"] / self.parent_last_seq, 4) if self.parent_last_seq else None
        self.content.deadline = self.start + self.args.parent_s + self.args.hold_s - 30
        for row in self.live():
            self.content.measure(row)
        for row in self.live():
            self.finish(row, "parent_end")
            row["end_t_s"] = snapshot_t

    def cleanup_processes(self):
        """예외에서도 복제·부모·상자 순으로 끝내고 잔류 수를 센다."""
        for row in self.rows:
            if id(row) in self.handles and not row["end_reason"]:
                reason = "gone" if pidfd_done(self.handles[id(row)]) else "abort"
                self.finish(row, reason)
        self.kill_parent()
        for fd in self.handles.values():
            wait_fd(fd, 10)
        if self.parent_fd is not None:
            wait_fd(self.parent_fd, 10)
        if self.job is not None:
            try:
                self.job.proc.wait(10)
                self.box_end = "exit"
            except subprocess.TimeoutExpired:
                self.job.proc.kill()
                self.job.proc.wait(10)
                self.box_end = "killed"
        deadline = now() + 5
        while group_procs(self.folder) and now() < deadline:
            time.sleep(0.1)
        self.left_procs = group_procs(self.folder)

    def close(self):
        """fd와 소켓 폴더를 닫고 실제 잔류 여부를 남긴다."""
        for fd in list(self.handles.values()) + ([self.parent_fd] if self.parent_fd is not None else []):
            os.close(fd)
        for key in list(self.selector.get_map().values()):
            key.fileobj.close()
        self.selector.close()
        if self.socket_dir:
            shutil.rmtree(self.socket_dir)
        self.socket_left = bool(self.socket_dir and os.path.lexists(self.socket_dir))

    def execute(self):
        """실행과 예외 모두 같은 정리 및 결과 기록을 거친다."""
        try:
            self.launch()
            self.resolve_group()
            self.find_parent()
            if self.parent_fd is not None:
                self.run_parent()
                self.end_measure()
        except KeyboardInterrupt:
            self.end = "interrupted"
        except Exception as error:
            self.end = "error:" + type(error).__name__
            rr.warn(f"WARN: {self.end}: {error}")
        finally:
            try:
                self.cleanup_processes()
            finally:
                try:
                    self.close()
                finally:
                    try:
                        write_outputs(self)
                    finally:
                        rr.stop_round_slice(self.args.round)
        if self.end == "interrupted":
            return 130
        return 0 if self.end == "done" and self.left_procs == 0 and self.parent_end in ("exit", "limit") else 1


def director_rss(proc_root="/proc"):
    """지휘자의 VmRSS를 가짜 proc에서도 읽는다."""
    if proc_root == "/proc":
        return dr.branch_rss(os.getpid())
    for line in read_text(os.path.join(proc_root, str(os.getpid()), "status")).splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return None


def last_seq(path):
    """펼친 이벤트 중 줄바꿈으로 끝난 마지막 seq를 읽는다."""
    last = 0
    stream = rr.open_box_log(path)
    if stream is not None:
        with stream:
            for line in stream:
                if isinstance(line, bytes):
                    line = line.decode("utf-8", errors="replace")
                match = re.match(r'^\{"seq":(\d+)', line)
                if line.endswith("\n") and match:
                    last = int(match.group(1))
    return last


def percentile(values, q):
    """빈 값은 null로 두고 가까운 순위 백분위를 구한다."""
    values = sorted(values)
    return values[max(0, math.ceil(q * len(values)) - 1)] if values else None


def content_summary(content):
    """독점 쪽의 내용 비율을 전체 쪽 수 기준으로 구한다."""
    pages = content.pages
    return dict(pages=pages, zero_pct=100 * content.zeros / pages if pages else None,
                dup_pct=100 * (pages - content.zeros - len(content.hashes)) / pages if pages else None,
                zlib_ratio=round(content.compressed / (pages * content.page_size), 4) if pages else None,
                content_errors=dict(content.errors), content_cut=content.cut)


def memory_summary(director):
    """끝 복제의 분포와 호스트 46 GiB에 들어갈 수를 센다."""
    rows = [r for r in director.rows if r["end_reason"] == "parent_end"]
    dirty = [r.get("private_dirty_kb", 0) for r in rows]
    exclusive = sum(r.get("exclusive_kb", 0) or 0 for r in rows)
    fallback = director.content.cut or bool(director.content.errors)
    base = director.after - (sum(dirty) if fallback else exclusive)
    mean = sum(dirty) / len(dirty) if dirty else None
    # [추측] 도구 규칙 — 513 (D461): 46 GiB는 계획의 호스트 free -g 관찰값이다.
    return dict(private_dirty_kb_p50=percentile(dirty, 0.5), private_dirty_kb_p90=percentile(dirty, 0.9),
                private_dirty_kb_max=max(dirty) if dirty else None, private_dirty_kb_sum=sum(dirty),
                private_dirty_kb_mean=mean, exclusive_kb=exclusive, base_kb=base,
                base_from="private_dirty" if fallback else "pagemap",
                fit_46gib=math.floor((46 * 1024 ** 2 - base) / mean) if mean else None)


def summary(d):
    """약속된 열쇠만 쓰는 요약 장부를 만든다."""
    result = dict.fromkeys(SUMMARY_KEYS)
    result.update(sha256=d.ctx["sha"], set=d.ctx["set"], hold=d.args.hold, from_seq=d.args.from_seq,
        keep=d.args.keep, emulator_sha256=d.ctx["emulator_sha256"], parent_end=d.parent_end,
        parent_wall_s=d.parent_wall, parent_last_seq=d.parent_last_seq, asks=len(d.rows),
        held_total=sum(r["held"] for r in d.rows), held_max=d.held_max, ambiguous=d.ambiguous,
        skips=dict(collections.Counter(r["skip"] for r in d.rows if r["skip"])),
        evicted_mem=sum(r["end_reason"] == "mem" for r in d.rows),
        evicted_keep=sum(r["end_reason"] == "keep" for r in d.rows),
        gone=sum(r["end_reason"] == "gone" for r in d.rows), slice_anon_after_kb=d.after,
        box_end=d.box_end, left_procs=d.left_procs, socket_dir_left=d.socket_left, end=d.end)
    for key in ("utime_s", "stime_s", "minflt"):
        result["parent_" + key] = d.last_parent.get(key)
    cpu1 = dr.slice_cpu_stat(d.args.round, d.cgroup_root)
    result["box_cpu_s"] = (cpu1["usage_usec"] - d.cpu0["usage_usec"]) / 1e6 if cpu1 and d.cpu0 else None
    result["oom_kill"] = group_fields(d.folder, "memory.events").get("oom_kill", 0) - d.oom0
    for source, dest in (("slice_anon_kb", "slice_anon_max_kb"), ("director_rss_kb", "director_rss_max_kb"),
                         ("tick_s", "tick_s_max")):
        result[dest] = max((t.get(source) or 0 for t in d.ticks), default=0)
    answers = [r["answer_ms"] for r in d.rows]
    result.update(answer_ms_p50=percentile(answers, 0.5), answer_ms_max=max(answers, default=None))
    totals = collections.Counter()
    for row in d.vmas:
        if row["row"] == "class":
            totals[row["class"]] += row["private_dirty_kb"]
    result.update(vma_top_classes=totals.most_common(3), **memory_summary(d), **content_summary(d.content))
    return result


def write_outputs(director):
    """세 CSV와 원자적 JSON 요약을 UTF-8로 남긴다."""
    os.makedirs(director.args.out, exist_ok=True)
    for name, columns, rows in (("ticks", TICK_COLUMNS, director.ticks),
                                 ("sleepers", SLEEPER_COLUMNS, director.rows),
                                 ("vmas", VMA_COLUMNS, director.vmas)):
        with open(os.path.join(director.args.out, name + ".csv"), "w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(file, columns, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    rr.write_json_atomic(os.path.join(director.args.out, "summary.json"), summary(director))


def round_arg(text):
    """slice 층을 만들지 않는 2~16자 회차만 받는다."""
    if re.fullmatch(r"[a-z0-9]{2,16}", text) is None:
        raise argparse.ArgumentTypeError("round must be 2 to 16 lowercase letters or digits")
    return text


def parser():
    """비교 변형과 시간 및 메모리 한도 옵션을 정한다."""
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--sample", required=True)
    result.add_argument("--set", choices=rr.ALL_SETS, default=None)
    result.add_argument("--samples-root", default=dr.parser().get_default("samples_root"))
    result.add_argument("--hold", choices=("plain", "none", "all", "late", "keep"), required=True)
    result.add_argument("--from-seq", type=int)
    result.add_argument("--keep", type=int, default=16)
    result.add_argument("--round", type=round_arg, required=True)
    result.add_argument("--emulator", required=True)
    result.add_argument("--out", required=True)
    for name, default in (("api", rr.DEFAULT_API), ("mem-total", "8G"), ("hold-mem", "6G"), ("log-max", "2G")):
        result.add_argument("--" + name, default=default)
    for name, default in (("parent-s", 180.0), ("hold-s", 600.0), ("tick", 2.0)):
        result.add_argument("--" + name, type=float, default=default)
    result.add_argument("--max-held", type=int, default=1024)
    return result


def parse_args(argv=None):
    """파일을 건드리기 전에 옵션 값의 범위를 검사한다."""
    command = parser()
    args = command.parse_args(argv)
    if re.fullmatch(r"[0-9a-f]{12,64}", args.sample) is None:
        command.error("sample must be 12 to 64 lowercase hex digits")
    if args.hold == "late" and (args.from_seq is None or args.from_seq <= 0):
        command.error("late requires positive --from-seq")
    if args.keep < 0 or args.max_held < 1 or any(not math.isfinite(v) or v <= 0 for v in
                                               (args.parent_s, args.hold_s, args.tick)):
        command.error("invalid count or time limit")
    return args


def preflight(args, cgroup_root=CGROUP_ROOT):
    """샘플과 실행 도구 및 빈 slice와 fd 한도를 검사한다."""
    ctx = dr.select_sample(args)
    rr.check_tools()
    ctx["system32"], ctx["nls"] = rr.check_emulator(args.emulator)
    ctx["libs"] = rr.find_libs(args.emulator)
    ctx["emulator_sha256"] = rr.file_sha256(args.emulator)
    args.mem_bytes, args.hold_bytes, args.log_bytes = map(rr.parse_size, (args.mem_total, args.hold_mem, args.log_max))
    if os.path.lexists(args.out):
        raise ValueError("out already exists")
    rr.set_round_slice(args.round, args.mem_bytes)
    ctx["group"] = slice_group(args.round)
    folder = os.path.join(cgroup_root, ctx["group"].lstrip("/")) if ctx["group"] else None
    if group_procs(folder):
        raise ValueError("slice already has processes")
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < args.max_held + 64:
        raise ValueError("fd soft limit below max-held + 64")
    ctx["cpu0"] = dr.slice_cpu_stat(args.round, cgroup_root) or {"usage_usec": 0}
    ctx["oom0"] = group_fields(folder, "memory.events").get("oom_kill", 0)
    return ctx


def interrupt(signum, frame):
    """SIGTERM도 공통 정리 경로로 보낸다."""
    raise KeyboardInterrupt


def main(argv=None):
    """시작 실패와 실행 중 실패를 구별해 종료한다."""
    args = parse_args(argv)
    try:
        ctx = preflight(args)
    except (OSError, ValueError, TypeError) as error:
        print("fork_mem: " + str(error).replace("\n", " "), file=sys.stderr)
        return 2
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        return Director(args, ctx).execute()
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    sys.exit(main())
