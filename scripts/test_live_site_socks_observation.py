"""Hermetic protocol and lifecycle checks for the protected loopback observer."""
import json
import io
import os
import signal
import struct
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import live_site_socks_observation as obs


SYN, ACK, FIN, RST = 2, 16, 1, 4
OK = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
CH = b"\x16\x03\x01\x00\x20\x01" + b"x" * 31
SH = b"\x16\x03\x03\x00\x20\x02" + b"y" * 31
ALERT = b"\x15\x03\x03\x00\x02\x02\x28"


class Wire:
    def __init__(self, client_seq=100, *, curl_control=False):
        self.tracker = obs._Tracker(curl_control)
        self.port = 40000
        self.seq = [client_seq + 1, 201]
        self.ms = 0
        self.tracker.segment(self.port, 0, client_seq, 0, SYN, b"", 0)
        self.tracker.segment(self.port, 1, 200, self.seq[0] & obs.MASK, SYN | ACK, b"", 0)

    def send(self, side, data, flags=ACK):
        self.ms += 1
        self.tracker.segment(self.port, side, self.seq[side] & obs.MASK, self.seq[1-side] & obs.MASK,
                             flags, data, self.ms)
        self.seq[side] += len(data) + bool(flags & FIN)

    def handshake(self, request=obs.CONNECT):
        for side, data in ((0, obs.GREET), (1, b"\x05\x00"), (0, request)):
            for byte in data:
                self.send(side, bytes([byte]))

    def flow(self):
        flow, = self.tracker.report()["flows"]
        return flow


@pytest.mark.parametrize("reply_address", [
    OK, b"\x05\x00\x00\x04" + bytes(range(16)) + b"\x12\x34",
    b"\x05\x00\x00\x03\x04test\x12\x34",
])
def test_segmented_socks_and_coalesced_tls_reply(reply_address):
    wire = Wire(client_seq=obs.MASK - 1)
    wire.handshake()
    for b in reply_address[:-1]:
        wire.send(1, bytes([b]))
    wire.send(1, reply_address[-1:] + SH)
    for b in CH:
        wire.send(0, bytes([b]))
    wire.send(1, b"", ACK | FIN)
    f = wire.flow()
    assert f["reply"] == "accepted" and f["reply_code"] == 0
    assert f["server_first"]["kind"] == "server_hello_prefix" and f["client_first"]["kind"] == "client_hello_prefix"
    assert f["server_close"]["kind"] == "fin" and f["uncertainty"] is None
    report = wire.tracker.report()
    assert report["safari_attributed"] is False
    assert not any(k in json.dumps(report) for k in ("xpersonatoy", "40000", "127.0.", "test", "xxxx", "yyyy"))


def test_clear_alert_retransmission_and_unrelated_payload_are_not_retained():
    wire = Wire()
    wire.handshake()
    wire.send(1, OK)
    wire.send(0, CH)
    wire.tracker.segment(wire.port, 0, wire.seq[0]-len(CH), wire.seq[1], ACK, CH, wire.ms)
    for data in (ALERT[:4], ALERT[4:6], ALERT[6:]):
        wire.send(1, data)
    wire.send(1, b"private strings after first TLS record" * 500)
    f = wire.flow()
    assert f["uncertainty"] is None
    assert f["server_first"] == {"kind":"clear_alert","alert_level":2,"alert_description":40,"at_ms":wire.ms-1}
    assert not wire.tracker.flows[wire.port].first[1].prefix


@pytest.mark.parametrize("failure,expected", [
    (b"", "no_reply"), (b"\x05\x07\x00\x01", "rejected"), (b"\x05\x00", "partial_reply"),
])
def test_no_reply_rejection_and_partial_close(failure, expected):
    wire = Wire()
    wire.handshake()
    wire.send(1, failure)
    wire.send(1, b"", ACK | RST)
    f = wire.flow()
    assert f["reply"] == expected
    assert f["server_first"]["kind"] == "closed" and f["server_close"]["kind"] == "rst"


@pytest.mark.parametrize("bad", [b"\x04\x00\x00\x01", b"\x05\x00\x01\x01",
                                  b"\x05\x00\x00\x07", b"\x05\x00\x00\x03\x00"])
def test_malformed_reply_never_qualifies(bad):
    wire = Wire()
    wire.handshake()
    wire.send(1, bad + SH)
    assert wire.flow()["uncertainty"] == "malformed_reply"
    assert wire.flow()["reply"] != "accepted"


@pytest.mark.parametrize("connect_record", [
    obs.CONNECT[:-1] + b"\x50", obs.CONNECT.replace(b"xpersonatoy", b"zpersonatoy"),
    b"\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb",
])
def test_other_destinations_never_emit_flow_details(connect_record):
    wire = Wire()
    wire.handshake(connect_record)
    wire.send(1, OK + ALERT)
    assert wire.tracker.report()["flows"] == []


@pytest.mark.parametrize("offset,reason", [(2,"sequence_gap"),(-2,"partial_overlap")])
def test_missing_or_ambiguous_segments_cannot_supply_tls_evidence(offset, reason):
    wire = Wire()
    wire.handshake()
    wire.send(1, OK)
    wire.tracker.segment(wire.port,1,wire.seq[1]+offset,wire.seq[0],ACK,ALERT,wire.ms)
    assert wire.flow()["uncertainty"] == reason
    assert wire.flow()["server_first"]["kind"] == "not_observed"
    assert reason in wire.tracker.report()["coverage_limits"]


def test_missing_syn_and_bounded_concurrent_flows():
    t = obs._Tracker()
    t.segment(41000, 0, 100, 0, ACK, obs.GREET + obs.CONNECT + CH, 0)
    assert t.report()["coverage_limits"] == ["midstream_data"]
    for i in range(obs.MAX_FLOWS+7):
        t.segment(42000+i, 0, 100, 0, SYN, b"", 1)
    assert len(t.flows) == obs.MAX_FLOWS and t.report()["flows"] == []
    assert "flow_limit" in t.report()["coverage_limits"]



def test_empty_window_and_unavailable_capture_are_distinct():
    report = obs._Tracker().report()
    assert report["state"] == "observed" and report["flows"] == []
    assert set(report["counts"].values()) == {0}
    assert report["absence_proves_no_dial"] is False
    assert obs._empty("unavailable", "capture_start")["counts"] is None


def test_partial_and_excluded_flows_are_counted_after_port_reuse():
    wire = Wire()
    wire.send(0, obs.GREET[:2])
    tracker = wire.tracker
    tracker.segment(wire.port, 0, 100, 0, SYN, b"", 3)  # retransmission
    tracker.segment(wire.port, 0, 800, 0, SYN, b"", 4)
    tracker.segment(wire.port, 1, 900, 801, SYN | ACK, b"", 5)
    tracker.segment(wire.port, 0, 801, 901, ACK, obs.GREET, 6)
    tracker.segment(wire.port, 1, 901, 804, ACK, b"\x05\x00", 7)
    tracker.segment(wire.port, 0, 804, 903, ACK, obs.CONNECT.replace(obs.HOST, b"private.invalid"), 8)
    report = tracker.report()
    assert report["flows"] == [] and report["absence_proves_no_dial"] is False
    assert report["counts"]["accepted_client_syns"] == 2
    assert report["counts"]["complete_greetings"] == report["counts"]["no_auth_selections"] == 1
    assert report["counts"]["exact_connects"] == 0
    assert report["counts"]["excluded_before_connect"] == report["counts"]["unclassified_before_connect"] == 1
    assert "private" not in json.dumps(report)


@pytest.mark.parametrize(("greeting", "control", "matches"), [
    (obs.GREET, False, True), (obs.GREET, True, True),
    (obs.CURL_GREET, True, True), (obs.CURL_GREET, False, False),
    (b"\x05\x02\x00\x02", True, False),
])
def test_control_greeting_is_scoped_and_exact(greeting, control, matches):
    wire = Wire(curl_control=control)
    for byte in greeting:
        wire.send(0, bytes([byte]))
    wire.send(1, b"\x05\x00")
    wire.send(0, obs.CONNECT)
    counts = wire.tracker.report()["counts"]
    assert counts["complete_greetings"] == counts["no_auth_selections"] == counts["exact_connects"] == int(matches)
    assert counts["excluded_before_connect"] == int(not matches)
    assert wire.tracker.report()["safari_attributed"] is False


def test_missing_hosted_marker_never_opens_capture(monkeypatch):
    for k,v in obs.GUARD.items():
        monkeypatch.setenv(k,v)
    monkeypatch.setattr(obs.sys, "platform", "darwin")
    monkeypatch.setattr(obs.os, "geteuid", lambda:0)
    monkeypatch.delenv("RUNNER_ENVIRONMENT")
    with patch.object(obs.subprocess, "Popen", side_effect=AssertionError("capture forbidden")):
        with obs.observe_owned_socks() as observed:
            pass
    assert observed.report()["reason"] == "not_protected_ci"


def test_cleanup_failure_reaps_worker_and_keeps_navigation_outcome(monkeypatch):
    monkeypatch.setattr(obs, "_permitted", lambda:True)
    for key, value in obs.GUARD.items():
        monkeypatch.setenv(key, value)
    child = Mock(pid=999)
    monkeypatch.setattr(obs.os, "read", lambda *_:b"R")
    monkeypatch.setattr(obs.os, "write", lambda _, b:len(b))
    monkeypatch.setattr(obs.os, "set_blocking", lambda *_:None)
    child.communicate.side_effect = subprocess.TimeoutExpired("observer",1)
    child.poll.side_effect = [None, None, None, -signal.SIGKILL]
    child.wait.side_effect = [subprocess.TimeoutExpired("observer",1), -signal.SIGKILL]
    monkeypatch.setattr(obs.select, "select", lambda *args:([child.stdout],[],[]))
    killed = []
    monkeypatch.setattr(obs.os, "killpg", lambda pid,sig:killed.append((pid,sig)))
    with patch.object(obs.subprocess,"Popen",return_value=child):
        with pytest.raises(RuntimeError, match="navigation"):
            with obs.observe_owned_socks() as observed:
                assert observed.begin_navigation()
                raise RuntimeError("navigation")
    assert [s for _,s in killed] == [signal.SIGTERM,signal.SIGKILL]
    assert observed.report()["reason"] == "capture_cleanup"
    assert not observed.report()["flows"]


@pytest.fixture
def pipe_worker(monkeypatch):
    """Run only the test's unprivileged pipe peer, never the capture worker."""
    for key, value in obs.GUARD.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(obs, "_permitted", lambda: True)
    real_popen = subprocess.Popen
    children = []
    def install(program):
        def launch(_argv, **kwargs):
            child = real_popen([obs.sys.executable, "-I", "-B", "-c", program], **kwargs)
            children.append(child)
            return child
        monkeypatch.setattr(obs.subprocess, "Popen", launch)
        return children
    return install


def test_preparation_waits_before_yield_and_navigation_only_writes_boundaries(pipe_worker, monkeypatch):
    children = pipe_worker("""
import json, os, struct, time
control = struct.Struct("!cd")
time.sleep(0.03)
os.write(1, b"R")
start, begin = control.unpack(os.read(0, control.size))
stop, end = control.unpack(os.read(0, control.size))
assert start == b"B" and stop == b"E" and end >= begin
os.write(1, json.dumps(dict(state="observed", safari_attributed=False, absence_proves_no_dial=False,
                            flows=[])).encode("ascii"))
""")
    with obs.observe_owned_socks() as observed:
        assert observed.ready and not observed.armed
        with monkeypatch.context() as m:
            m.setattr(obs.select, "select", Mock(side_effect=AssertionError("wait during navigation")))
            assert observed.begin_navigation()
            assert not observed.begin_navigation()
    assert children[0].returncode == 0 and observed.child is None
    assert observed.report()["state"] == "observed"


@pytest.mark.parametrize(("marker", "reason"), [
    (b"I", "worker_import_failed"), (b"F", "bpf_setup_failed"), (b"T", "bpf_setup_timeout"),
    (b"C", "control_setup_failed"), (b"", "worker_exited"), (b"?", "control_protocol_error"),
])
def test_startup_error_is_bounded_and_child_reaped_before_yield(pipe_worker, marker, reason):
    children = pipe_worker(f"import os; os.write(1, {marker!r}); os._exit(1)")
    with obs.observe_owned_socks() as observed:
        assert observed.child is None and children[0].returncode == 1
        assert children[0].stdin.closed and children[0].stdout.closed
        assert not observed.begin_navigation()
    assert observed.report() == obs._empty("unavailable", reason)


def test_startup_timeout_reaps_silent_child_before_yield(pipe_worker, monkeypatch):
    children = pipe_worker("import sys; sys.stdin.buffer.read()")
    monkeypatch.setattr(obs, "START_TIMEOUT", 0.05)
    with obs.observe_owned_socks() as observed:
        assert children[0].poll() is not None and observed.child is None
        assert not observed.begin_navigation()
    assert observed.report()["reason"] == "worker_ready_timeout"


def test_worker_exiting_after_confirmed_ready_cannot_be_armed(pipe_worker):
    children = pipe_worker('import os; os.write(1, b"R"); os.read(0, 1)')
    with obs.observe_owned_socks() as observed:
        assert observed.ready
        children[0].terminate()
        children[0].wait(timeout=2)
        assert not observed.begin_navigation()
        assert not observed.begin_navigation()
    assert observed.report()["reason"] == "worker_exited_before_navigation"


def test_failed_boundary_write_cannot_retry_or_delay_navigation(pipe_worker, monkeypatch):
    children = pipe_worker('import os; os.write(1, b"R"); os.read(0, 9)')
    with obs.observe_owned_socks() as observed:
        with monkeypatch.context() as m:
            m.setattr(obs.os, "write", Mock(side_effect=BrokenPipeError("private detail")))
            assert not observed.begin_navigation()
            assert not observed.begin_navigation()
    assert children[0].poll() is not None
    assert observed.report() == obs._empty("unavailable", "control_write_failed")


def test_arming_and_closing_use_packet_timestamp_not_callback_order():
    read_fd, write_fd = os.pipe()
    try:
        window = obs._Window(read_fd)
        assert window.elapsed_ms(100) is None
        os.write(write_fd, obs.CONTROL.pack(b"B", 101.0))
        assert window.elapsed_ms(100.99) is None
        assert window.elapsed_ms(101.25) == 250
        os.write(write_fd, obs.CONTROL.pack(b"E", 102.0))
        assert window.elapsed_ms(101.75) == 750
        assert window.elapsed_ms(102.01) is None
        assert window.elapsed_ms(150) is None
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_parser_on_inert_scapy_ipv4_bytes_and_preexisting_stream():
    from scapy.layers.inet import IP, TCP

    def capture(tracker, side, seq, ack, flags, data):
        client_port = 42020
        ports = (obs.PORT, client_port) if side else (client_port, obs.PORT)
        # Construct bytes locally; checksums are irrelevant to passive decoding.
        tcp = struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 8192, 0, 0)
        loop = b"\x7f\x00\x00\x01"
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40+len(data), 0, 0, 64, 6, 0, loop, loop)
        tracker.packet(IP(ip+tcp+data), IP, TCP, 5)

    tracker = obs._Tracker()
    capture(tracker, 0, 100, 0, ACK, obs.GREET + obs.CONNECT)
    assert tracker.report()["flows"] == []
    for side, seq, ack, flags, data in (
        (0, 100, 0, SYN, b""), (1, 200, 101, SYN|ACK, b""),
        (0, 101, 201, ACK, obs.GREET), (1, 201, 104, ACK, b"\x05\x00"),
        (0, 104, 203, ACK, obs.CONNECT), (1, 203, 104+len(obs.CONNECT), ACK, OK+ALERT),
    ):
        capture(tracker, side, seq, ack, flags, data)
    report = tracker.report()
    assert report["counts"] == {
        "captured_packets": 7, "parsed_segments": 7, "accepted_client_syns": 1,
        "complete_greetings": 1, "no_auth_selections": 1, "exact_connects": 1,
        "excluded_before_connect": 0, "unclassified_before_connect": 0,
    }
    assert report["coverage_limits"] == ["midstream_data"]
    rows = report["flows"]
    assert len(rows) == 1 and rows[0]["server_first"]["alert_description"] == 40


@pytest.mark.parametrize(("stage", "expected"), [
    ("import", b"I"), ("control", b"C"), ("bpf_error", b"F"), ("bpf_timeout", b"T"),
])
def test_worker_exposes_only_fixed_startup_marker(monkeypatch, stage, expected):
    class UnreadySniffer:
        def __init__(self, **_):
            self.thread = SimpleNamespace(is_alive=lambda: stage == "bpf_timeout")
            self.exception = OSError("private detail") if stage == "bpf_error" else None

        def start(self):
            pass

    read_fd, write_fd = os.pipe()
    result = io.BytesIO()
    try:
        monkeypatch.setattr(obs, "_permitted", lambda: True)
        monkeypatch.setattr(obs, "BPF_SETUP_TIMEOUT", 0)
        monkeypatch.setitem(obs.sys.modules, "scapy.all", None if stage == "import" else
                            SimpleNamespace(AsyncSniffer=UnreadySniffer, IP=object, TCP=object))
        monkeypatch.setitem(obs.sys.modules, "scapy.arch.bpf.supersocket",
                            SimpleNamespace(L2bpfListenSocket=object))
        monkeypatch.setattr(obs.sys, "stdin", SimpleNamespace(fileno=lambda: read_fd))
        monkeypatch.setattr(obs.sys, "stdout", SimpleNamespace(buffer=result))
        if stage == "control":
            monkeypatch.setattr(obs, "_Window", Mock(side_effect=OSError("private detail")))
        assert obs._worker() == 1
    finally:
        os.close(read_fd)
        os.close(write_fd)
    assert result.getvalue() == expected


@pytest.mark.parametrize(("preparation_seconds", "can_arm"), [(300, True), (360, False)])
def test_preinstall_listener_outlives_install_and_active_wait_but_expires(monkeypatch, preparation_seconds, can_arm):
    class ListeningSniffer:
        def __init__(self, **options):
            self.ready = options["started_callback"]
            self.thread = SimpleNamespace(is_alive=lambda: False)
            self.running = False

        def start(self):
            self.running = True
            self.ready()

        def stop(self, join):
            assert not join
            self.running = False

        def join(self, _timeout):
            pass

    read_fd, write_fd = os.pipe()
    result = io.BytesIO()
    now = [0]
    controls = iter((b"B", b"E"))
    def wait(*_):
        if not now[0]:
            now[0] = preparation_seconds
        else:
            os.write(write_fd, obs.CONTROL.pack(next(controls), time.time()))
        return [], [], []

    try:
        monkeypatch.setattr(obs, "_permitted", lambda: True)
        monkeypatch.setattr(obs.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(obs.select, "select", wait)
        monkeypatch.setitem(obs.sys.modules, "scapy.all",
                            SimpleNamespace(AsyncSniffer=ListeningSniffer, IP=object, TCP=object))
        monkeypatch.setitem(obs.sys.modules, "scapy.arch.bpf.supersocket",
                            SimpleNamespace(L2bpfListenSocket=object))
        monkeypatch.setattr(obs.sys, "stdin", SimpleNamespace(fileno=lambda: read_fd))
        monkeypatch.setattr(obs.sys, "stdout", SimpleNamespace(buffer=result))
        status = obs._worker()
    finally:
        os.close(read_fd)
        os.close(write_fd)
    if can_arm:
        assert status == 0 and result.getvalue().startswith(b"R")
        report = json.loads(result.getvalue()[1:])
        assert report["state"] == "observed" and report["flows"] == []
    else:
        assert status == 1 and result.getvalue() == b"R"


def test_worker_reports_backend_ending_early_without_a_clean_absence_claim(monkeypatch):
    class EndedSniffer:
        def __init__(self, **options):
            self.ready = options["started_callback"]
            self.thread = SimpleNamespace(is_alive=lambda: False)
            self.running = False

        def start(self):
            self.ready()

        def join(self, _timeout):
            pass

    read_fd, write_fd = os.pipe()
    result = io.BytesIO()
    try:
        os.write(write_fd, obs.CONTROL.pack(b"B", time.time()))
        monkeypatch.setattr(obs, "_permitted", lambda: True)
        monkeypatch.setitem(obs.sys.modules, "scapy.all",
                            SimpleNamespace(AsyncSniffer=EndedSniffer, IP=object, TCP=object))
        monkeypatch.setitem(obs.sys.modules, "scapy.arch.bpf.supersocket",
                            SimpleNamespace(L2bpfListenSocket=object))
        monkeypatch.setattr(obs.sys, "stdin", SimpleNamespace(fileno=lambda: read_fd))
        monkeypatch.setattr(obs.sys, "stdout", SimpleNamespace(buffer=result))
        assert obs._worker() == 0
    finally:
        os.close(read_fd)
        os.close(write_fd)
    assert result.getvalue().startswith(b"R")
    report = json.loads(result.getvalue()[1:])
    assert report["state"] == "partial" and report["flows"] == []
    assert report["coverage_limits"] == ["capture_ended_early"]
    assert report["absence_proves_no_dial"] is False
