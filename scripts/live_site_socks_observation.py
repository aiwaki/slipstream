"""Observe one exact loopback SOCKS handshake during a protected browser navigation.

Arming never waits for the capture backend. TCP gaps invalidate the associated
flow and only new complete SOCKS handshakes select the target. Timing and the
loopback port alone cannot tie a connection to a browser. A hello prefix is
the first handshake type byte, not a result of certificate validation.
"""
import contextlib
import json
import math
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

PORT = 9954
GREET = b"\x05\x01\x00"
CURL_GREET = b"\x05\x02\x00\x01"  # Apple curl can also offer GSSAPI.
HOST = b"xpersonatoy.com"
CONNECT = b"\x05\x01\x00\x03" + bytes([len(HOST)]) + HOST + b"\x01\xbb"
MAX_FLOWS = 32
MAX_PACKETS = 8192
MAX_SECONDS = 35
# The listener is ready before the existing install, active and Safari setup
# phases. Their time is excluded from the packet window until the parent sends B.
MAX_SETUP_SECONDS = 180 + 90 + 75
START_TIMEOUT = 12.0
BPF_SETUP_TIMEOUT = 3.0
STOP_TIMEOUT = 1.0
CONTROL = struct.Struct("!cd")
STARTUP_ERRORS = {
    b"I": "worker_import_failed", b"F": "bpf_setup_failed",
    b"T": "bpf_setup_timeout", b"C": "control_setup_failed",
}
MASK = (1 << 32) - 1
GUARD = {
    "CI": "true", "GITHUB_ACTIONS": "true", "SLIPSTREAM_DISPOSABLE_CI": "1",
    "SLIPSTREAM_RELEASE_READINESS": "1", "RUNNER_ENVIRONMENT": "github-hosted",
    "GITHUB_REPOSITORY": "aiwaki/slipstream", "GITHUB_REF": "refs/heads/main",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_JOB": "exact-candidate-readiness",
    "GITHUB_WORKFLOW_REF": "aiwaki/slipstream/.github/workflows/release-readiness.yml@refs/heads/main",
}


def _permitted():
    return (sys.platform == "darwin" and os.geteuid() == 0
            and all(os.environ.get(key) == value for key, value in GUARD.items()))


def _empty(state, reason):
    return {"schema_version": 1, "state": state, "reason": reason, "safari_attributed": False,
            "absence_proves_no_dial": False,
            "elapsed_ms": None, "counts": None, "coverage_limits": [], "flows": []}


class _FirstRecord:
    """Keep only the fixed record header and first type/clear-alert fields."""
    def __init__(self):
        self.prefix = bytearray()
        self.result = None

    def feed(self, data, ms):
        if self.result is not None or not data:
            return
        if not self.prefix and data[0] not in (20, 21, 22, 23):
            self.result = {"kind": "other", "at_ms": ms}
            return
        need = 5 - len(self.prefix)
        if need > 0:
            self.prefix.extend(data[:need])
            data = data[need:]
        if len(self.prefix) < 5:
            return
        content = self.prefix[0]
        size = int.from_bytes(self.prefix[3:5], "big")
        kind = "other"
        detail = {}
        if self.prefix[1] == 3 and self.prefix[2] <= 4 and 0 < size <= (1 << 14) + 256:
            if content == 22 or (content == 21 and size == 2):
                wanted = 6 if content == 22 else 7
                self.prefix.extend(data[:wanted - len(self.prefix)])
                if len(self.prefix) < wanted:
                    return
                if content == 22:
                    kind = {1:"client_hello_prefix", 2:"server_hello_prefix"}.get(self.prefix[5], "other_handshake")
                elif self.prefix[5] in (1, 2):
                    kind = "clear_alert"
                    detail = {"alert_level": self.prefix[5], "alert_description": self.prefix[6]}
            elif content == 23:
                kind = "application_data"
            elif content == 20:
                kind = "change_cipher_spec"
        self.result = {"kind":kind, "at_ms":ms, **detail}
        self.prefix.clear()

    def report(self, closed):
        if self.result:
            return self.result
        return {"kind":"partial_header" if self.prefix else ("closed" if closed else "not_observed")}


class _Flow:
    def __init__(self, syn, greetings):
        self.greetings = greetings
        self.greeting_prefix = bytearray()
        self.greeting_complete = False
        self.syn = syn
        self.seq = [(syn + 1) & MASK, None]
        self.server_syn = None
        self.client_offset = self.server_offset = 0
        self.methods_ok = self.target = self.excluded = False
        self.reply_header = bytearray()
        self.reply_skip = 0
        self.reply_state = "no_reply"
        self.reply_code = None
        self.target_ms = self.reply_ms = None
        self.first = [_FirstRecord(), _FirstRecord()]
        self.client_data_before_reply = False
        self.closed = [None, None]
        self.problem = None

    def client(self, data, ms):
        # Match only the fixed greetings for this window. A different byte
        # marks an unrelated protocol; retain neither it nor its destination.
        while data and not self.greeting_complete:
            self.greeting_prefix.append(data[0])
            data = data[1:]
            if not any(g.startswith(self.greeting_prefix) for g in self.greetings):
                self.greeting_prefix.clear()
                self.excluded = True
                return
            if self.greeting_prefix in self.greetings:
                self.greeting_prefix.clear()
                self.greeting_complete = True
        if data and not self.target:
            if not self.methods_ok:
                self.problem = "handshake_order"
                return
            n = min(len(data), len(CONNECT) - self.client_offset)
            if data[:n] != CONNECT[self.client_offset:self.client_offset + n]:
                self.excluded = True
                return
            self.client_offset += n
            data = data[n:]
            if self.client_offset == len(CONNECT):
                self.target, self.target_ms = True, ms
        if data and self.reply_state != "accepted":
            self.client_data_before_reply = True
        self.first[0].feed(data, ms)

    def server(self, data, ms):
        if not self.methods_ok:
            if not self.greeting_complete:
                self.problem = "handshake_order"
                return
            method = b"\x05\x00"
            n = min(len(data), len(method) - self.server_offset)
            if data[:n] != method[self.server_offset:self.server_offset + n]:
                self.excluded = True
                return
            self.server_offset += n
            data = data[n:]
            self.methods_ok = self.server_offset == len(method)
        if not data:
            return
        if not self.target:
            self.problem = "handshake_order"
            return
        if self.reply_state == "no_reply":
            self.reply_state = "partial_reply"
        if self.reply_state == "partial_reply":
            if len(self.reply_header) < 4:
                n = min(len(data), 4 - len(self.reply_header))
                self.reply_header.extend(data[:n])
                data = data[n:]
                if len(self.reply_header) < 4:
                    return
                version, code, reserved, atyp = self.reply_header
                if version != 5 or reserved or atyp not in (1,3,4) or code > 8:
                    self.problem = "malformed_reply"
                    return
                self.reply_code = code
                if code:
                    self.reply_state, self.reply_ms = "rejected", ms
                    return
                self.reply_skip = {1:6, 3:-1, 4:18}[atyp]
            if self.reply_skip == -1:
                if not data:
                    return
                if not data[0]:
                    self.problem = "malformed_reply"
                    return
                self.reply_skip, data = data[0] + 2, data[1:]
            n = min(len(data), self.reply_skip)
            self.reply_skip -= n
            data = data[n:]
            if self.reply_skip:
                return
            self.reply_state, self.reply_ms = "accepted", ms
        if self.reply_state == "accepted":
            self.first[1].feed(data, ms)

    def segment(self, side, seq, data, flags, ms):
        if self.excluded or self.problem:
            return
        expected = self.seq[side]
        if expected is None:
            self.problem = "missing_syn"
            return
        delta = ((seq - expected + (1 << 31)) & MASK) - (1 << 31)
        if delta > 0:
            self.problem = "sequence_gap"
            return
        if delta < 0:
            if len(data) + bool(flags & 1) <= -delta:
                return  # Complete retransmission, including duplicated loopback delivery.
            self.problem = "partial_overlap"
            return
        if data and self.closed[side]:
            self.problem = "data_after_close"
            return
        self.seq[side] = (expected + len(data) + bool(flags & 1)) & MASK
        if data:
            (self.server if side else self.client)(data, ms)
        if flags & 5 and self.closed[side] is None:
            self.closed[side] = {"kind":"rst" if flags & 4 else "fin", "at_ms":ms}

    def report(self):
        return {"greeting":"no_auth_selected", "connect_at_ms":self.target_ms,
                "reply":self.reply_state, "reply_code":self.reply_code, "reply_at_ms":self.reply_ms,
                "uncertainty":self.problem, "client_first":self.first[0].report(self.closed[0]),
                "client_data_before_accepted_reply":self.client_data_before_reply,
                "server_first":self.first[1].report(self.closed[1]),
                "client_close":self.closed[0], "server_close":self.closed[1]}


class _Tracker:
    def __init__(self, curl_control=False):
        self.greetings = (GREET, CURL_GREET) if curl_control else (GREET,)
        self.flows = {}
        # A local port may be reused. Keep each bounded connection once so
        # the report includes earlier partial and unrelated handshakes too.
        self.connections = []
        self.captured_packets = self.packets = 0
        self.limits = set()

    def segment(self, port, side, seq, ack, flags, data, ms):
        if self.packets >= MAX_PACKETS:
            self.limits.add("packet_limit")
            return
        self.packets += 1
        flow = self.flows.get(port)
        if flags & 2:
            if data or flags & 5:
                self.limits.add("unsupported_syn")
                if flow is not None:
                    flow.problem = "unsupported_syn"
                return
            if side == 0 and not (flags & 16):
                if flow is None or seq != flow.syn:
                    self.flows.pop(port, None)
                    if len(self.connections) >= MAX_FLOWS:
                        self.limits.add("flow_limit")
                        return
                    self.flows[port] = _Flow(seq, self.greetings)
                    self.connections.append(self.flows[port])
            elif side == 1 and flow is not None and flags & 16 and ack == (flow.syn + 1) & MASK:
                if flow.server_syn is None:
                    flow.server_syn, flow.seq[1] = seq, (seq + 1) & MASK
                elif seq != flow.server_syn:
                    flow.problem = "syn_changed"
            else:
                self.limits.add("untracked_handshake")
            return
        if flow is None:
            if data:
                self.limits.add("midstream_data")
            return
        if not flow.excluded and (data or flags & 5):
            flow.segment(side, seq, data, flags, ms)
            if flow.problem:
                self.limits.add(flow.problem)

    def packet(self, packet, ip_type, tcp_type, ms):
        if self.captured_packets >= MAX_PACKETS:
            self.limits.add("packet_limit")
            return
        self.captured_packets += 1
        ip, tcp = packet.getlayer(ip_type), packet.getlayer(tcp_type)
        if ip is None or tcp is None or ip.src != "127.0.0.1" or ip.dst != "127.0.0.1":
            return
        if ip.version != 4 or ip.proto != 6 or ip.payload is not tcp:
            return
        if not ((tcp.sport == PORT) ^ (tcp.dport == PORT)):
            return
        if ip.frag or int(ip.flags) & 1:
            self.limits.add("fragmented_ip")
            return
        side = int(tcp.sport == PORT)
        header_size = tcp.dataofs * 4
        size = ip.len - ip.ihl * 4 - header_size
        wire = memoryview(tcp.original)
        if ip.ihl < 5 or header_size < 20 or size < 0 or len(wire) < header_size + size:
            self.limits.add("truncated_packet")
            return
        self.segment(tcp.dport if side else tcp.sport, side, tcp.seq, tcp.ack, int(tcp.flags),
                     wire[header_size:header_size + size], ms)

    def report(self, elapsed_ms=None):
        flows = [f.report() for f in self.connections if f.target]
        excluded = sum(f.excluded for f in self.connections)
        counts = {
            "captured_packets": self.captured_packets,
            "parsed_segments": self.packets,
            "accepted_client_syns": len(self.connections),
            "complete_greetings": sum(f.greeting_complete for f in self.connections),
            "no_auth_selections": sum(f.methods_ok for f in self.connections),
            "exact_connects": len(flows),
            "excluded_before_connect": excluded,
            "unclassified_before_connect": len(self.connections) - len(flows) - excluded,
        }
        result = _empty("partial" if self.limits else "observed", "window_ended")
        result.update(flows=flows, counts=counts, coverage_limits=sorted(self.limits),
                      elapsed_ms=elapsed_ms)
        return result


class _Window:
    """Atomic pipe messages and kernel packet timestamps delimit one navigation."""
    def __init__(self, fd):
        self.fd = fd
        self.lock = threading.Lock()
        self.begin = self.end = None
        self.armed_monotonic = None
        self.closed = False
        os.set_blocking(fd, False)

    def refresh(self):
        with self.lock:
            while not self.closed:
                try:
                    frame = os.read(self.fd, CONTROL.size)
                except BlockingIOError:
                    break
                if not frame:
                    self.closed = True
                    break
                marker, stamp = CONTROL.unpack(frame)
                if marker == b"B" and self.begin is None:
                    self.begin = stamp
                    self.armed_monotonic = time.monotonic()
                elif marker == b"E" and self.begin is not None and self.end is None:
                    self.end = stamp
                else:
                    raise ValueError("invalid observer control sequence")

    def elapsed_ms(self, stamp):
        self.refresh()
        # A buffered BPF packet may predate arming even if delivered later.
        if (self.begin is None or not math.isfinite(stamp) or stamp < self.begin
                or stamp > self.begin + MAX_SECONDS or (self.end is not None and stamp > self.end)):
            return None
        return round((stamp - self.begin) * 1000)


def _startup_failure(marker):
    sys.stdout.buffer.write(marker)
    sys.stdout.buffer.flush()
    return 1


def _worker(curl_control=False):
    if not _permitted():
        return 1
    try:
        from scapy.all import AsyncSniffer, IP, TCP
        from scapy.arch.bpf.supersocket import L2bpfListenSocket
    except Exception:
        return _startup_failure(b"I")

    ready = threading.Event()
    tracker = _Tracker(curl_control)
    try:
        window = _Window(sys.stdin.fileno())
    except (OSError, ValueError):
        return _startup_failure(b"C")

    def sample(packet):
        try:
            ms = window.elapsed_ms(float(packet.time))
            if ms is not None:
                tracker.packet(packet, IP, TCP, ms)
        except (AttributeError, IndexError, TypeError, ValueError):
            if window.begin is not None:
                tracker.limits.add("invalid_packet")

    # This macOS listen backend raises if its kernel filter cannot be attached.
    try:
        sniffer = AsyncSniffer(L2socket=L2bpfListenSocket, iface="lo0",
                               filter="ip and src host 127.0.0.1 and dst host 127.0.0.1 and tcp port 9954",
                               promisc=False, store=False, prn=sample, started_callback=ready.set,
                               stop_filter=lambda _: tracker.captured_packets >= MAX_PACKETS)
        sniffer.start()
    except Exception:
        return _startup_failure(b"F")
    if not ready.wait(BPF_SETUP_TIMEOUT):
        setup_failed = sniffer.exception is not None or not sniffer.thread.is_alive()
        return _startup_failure(b"F" if setup_failed else b"T")
    sys.stdout.buffer.write(b"R")
    sys.stdout.buffer.flush()
    setup_deadline = time.monotonic() + MAX_SETUP_SECONDS
    while True:
        window.refresh()
        if window.closed or window.end is not None:
            break
        if not sniffer.running:
            tracker.limits.add("packet_limit" if tracker.captured_packets >= MAX_PACKETS else "capture_ended_early")
            break
        if window.armed_monotonic is not None and time.monotonic() >= window.armed_monotonic + MAX_SECONDS:
            tracker.limits.add("time_limit")
            break
        if window.begin is None and time.monotonic() >= setup_deadline:
            break
        select.select([window.fd], [], [], 0.2)
    if not sniffer.running and tracker.captured_packets < MAX_PACKETS:
        tracker.limits.add("capture_ended_early")
    if sniffer.running:
        sniffer.stop(join=False)
    sniffer.join(STOP_TIMEOUT)
    if sniffer.thread.is_alive():
        return 1
    if window.begin is None:
        return 1
    if tracker.captured_packets >= MAX_PACKETS:
        tracker.limits.add("packet_limit")
    end = window.end if window.end is not None else time.time()
    elapsed_ms = max(0, min(MAX_SECONDS * 1000, round((end - window.begin) * 1000)))
    sys.stdout.buffer.write(json.dumps(tracker.report(elapsed_ms)).encode("ascii"))
    return 0


class _Observation:
    def __init__(self, curl_control=False):
        self.curl_control = curl_control
        self.child = None
        self.result = _empty("unavailable", "not_protected_ci")
        self.ready = self.armed = self.attempted = False

    def start(self):
        if not _permitted():
            return
        self.result = _empty("unavailable", "navigation_not_armed")
        try:
            self.child = subprocess.Popen(
                [sys.executable, "-I", "-B", os.path.abspath(__file__),
                 "--curl-control-child" if self.curl_control else "--child"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={**{key:os.environ[key] for key in GUARD}, "PATH":os.defpath + ":/usr/sbin:/sbin"},
                start_new_session=True,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            self.result = _empty("unavailable", "worker_spawn_failed")
            return
        try:
            os.set_blocking(self.child.stdin.fileno(), False)
            if select.select([self.child.stdout], [], [], START_TIMEOUT)[0]:
                marker = os.read(self.child.stdout.fileno(), 1)
                if marker == b"R" and self.child.poll() is None:
                    self.ready = True
                    return
                reason = ("worker_exited" if marker in (b"", b"R")
                          else STARTUP_ERRORS.get(marker, "control_protocol_error"))
            else:
                reason = "worker_ready_timeout"
        except (OSError, ValueError):
            reason = "control_setup_failed"
        self.result = _empty("unavailable", reason)
        self.stop()

    def begin_navigation(self):
        """Immediately arm an already listening worker; never wait for it here."""
        child = self.child
        if child is None or not self.ready or self.attempted:
            return False
        self.attempted = True
        if child.poll() is not None:
            self.result = _empty("unavailable", "worker_exited_before_navigation")
            return False
        try:
            self.armed = os.write(child.stdin.fileno(), CONTROL.pack(b"B", time.time())) == CONTROL.size
        except (OSError, ValueError):
            self.armed = False
        if not self.armed:
            self.result = _empty("unavailable", "control_write_failed")
            # Reap after navigation. A failed control write cannot delay Safari.
            with contextlib.suppress(OSError):
                os.killpg(child.pid, signal.SIGTERM)
        return self.armed

    def stop(self):
        child, self.child = self.child, None
        if child is None:
            return
        try:
            if self.armed:
                # The child may already have returned bounded partial evidence.
                with contextlib.suppress(BrokenPipeError):
                    os.write(child.stdin.fileno(), CONTROL.pack(b"E", time.time()))
            data, _ = child.communicate(timeout=STOP_TIMEOUT + 0.5)
            if self.armed:
                self.result = _empty("unavailable", "capture_cleanup")
                if child.returncode == 0 and 0 < len(data) <= 64 * 1024:
                    result = json.loads(data)
                    if (isinstance(result, dict) and result.get("state") in ("observed","partial")
                            and result.get("safari_attributed") is False
                            and result.get("absence_proves_no_dial") is False
                            and isinstance(result.get("flows"), list) and len(result["flows"]) <= MAX_FLOWS):
                        self.result = result
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if self.armed:
                self.result = _empty("unavailable", "capture_cleanup")
        finally:
            if child.poll() is None:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    with contextlib.suppress(OSError):
                        os.killpg(child.pid, sig)
                    try:
                        child.wait(timeout=0.3)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                if self.armed:
                    self.result = _empty("unavailable", "capture_cleanup")
                if child.poll() is None:
                    self.result = _empty("unavailable", "cleanup_unconfirmed")
                    self.child = child
            for pipe in (child.stdin, child.stdout):
                with contextlib.suppress(OSError):
                    pipe.close()

    def report(self):
        return self.result


@contextlib.contextmanager
def observe_owned_socks(*, curl_control=False):
    observation = _Observation(curl_control)
    try:
        try:
            observation.start()
        except (OSError, ValueError, subprocess.SubprocessError):
            observation.result = _empty("unavailable", "capture_start")
        yield observation
    finally:
        try:
            observation.stop()
        except (OSError, ValueError, subprocess.SubprocessError):
            observation.result = _empty("unavailable", "capture_cleanup")


if __name__ == "__main__" and sys.argv[1:] in (["--child"], ["--curl-control-child"]):
    raise SystemExit(_worker(curl_control=sys.argv[1] == "--curl-control-child"))
