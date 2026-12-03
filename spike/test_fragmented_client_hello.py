"""Verify that reviewed Geph routes forward a complete TLS ClientHello."""

import asyncio
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import ssl
from unittest.mock import AsyncMock, Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

import tproxy
from test_traffic_contracts import static_tls_fixture_record


HOST = "xpersonatoy.com"


@pytest.fixture(scope="module")
def tls_cert_chain(tmp_path_factory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    chain = tmp_path_factory.mktemp("tls-server") / "chain.pem"
    chain.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    chain.with_suffix(".key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return chain


@pytest.fixture(scope="module")
def tls_server_context(tls_cert_chain):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_cert_chain, tls_cert_chain.with_suffix(".key"))
    return context


def tls_record(type_and_version, payload):
    return type_and_version + len(payload).to_bytes(2, "big") + payload


def client_hello_wire(split):
    outgoing = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=HOST)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    return fragment_client_hello(outgoing.read(), split)


def fragment_client_hello(wire, split):
    body = wire[5:]
    assert wire[0] == 22 and len(body) == int.from_bytes(wire[3:5], "big")
    if split == "single":
        return wire
    name_offset = body.index(HOST.encode())
    cut = {
        "header_1": 1,
        "header_2": 2,
        "header_3": 3,
        "before_sni": name_offset - 9,  # Before the server_name extension header.
        "inside_sni": name_offset + 4,
        "after_sni": name_offset + len(HOST),
    }[split]
    assert 0 < cut < len(body)
    return tls_record(wire[:3], body[:cut]) + tls_record(wire[:3], body[cut:])


@pytest.fixture
def ready_owned_route(monkeypatch):
    route_policy = tproxy.runtime_route_policy

    def select_route(host):
        assert host == HOST, "route selection requires the complete SNI"
        policy = route_policy(host)
        assert policy["route_class"] == tproxy.ROUTE_GEO_EXIT
        return policy

    monkeypatch.setattr(tproxy, "orig_dst", lambda _sock: ("192.0.2.1", 443))
    monkeypatch.setattr(tproxy, "runtime_route_policy", select_route)
    monkeypatch.setattr(tproxy, "owned_geph_route_required", lambda: True)
    monkeypatch.setattr(tproxy, "smart_dns_route_enabled", lambda _host: False)
    monkeypatch.setattr(tproxy, "GEPH_ENABLED", True)
    monkeypatch.setattr(tproxy, "_geph_owned", True)
    monkeypatch.setattr(tproxy, "_geph_port", tproxy.GEPH_OWNED_PORT)
    monkeypatch.setattr(tproxy, "_geph_restart_draining", False)
    monkeypatch.setattr(tproxy, "_retry_pending_auto_geph_confirmations_after_drain", lambda: False)
    monkeypatch.setattr(tproxy, "geo_exit_backend_ready", lambda now: True)
    monkeypatch.setattr(tproxy, "runtime_route_circuit_allows", lambda *args, **kwargs: True)
    monkeypatch.setattr(tproxy, "runtime_route_circuit_record_result", lambda *args, **kwargs: None)
    monkeypatch.setattr(tproxy, "clear_geph_route_failure", lambda: None)


@pytest.mark.parametrize("split", [
    "single", "header_1", "header_2", "header_3", "before_sni", "inside_sni", "after_sni",
])
def test_owned_route_forwards_original_client_hello(
    monkeypatch, tls_server_context, ready_owned_route, split,
):
    wire = client_hello_wire(split)
    received = bytearray()
    upstream_dials = []

    async def dial_owned(host, port, first_flight):
        upstream_dials.append((host, port))
        tls_in, tls_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        server = tls_server_context.wrap_bio(tls_in, tls_out, server_side=True)
        reader = asyncio.StreamReader()
        writer = Mock(spec=asyncio.StreamWriter)

        def receive(data):
            received.extend(data)
            tls_in.write(data)
            with pytest.raises(ssl.SSLWantReadError):
                server.do_handshake()
            server_flight = tls_out.read()
            if server_flight:
                reader.feed_data(server_flight)
                reader.feed_eof()

        writer.write.side_effect = receive
        receive(first_flight)
        return reader, writer

    async def unexpected_recovery(host):
        pytest.fail(f"owned recovery for {host} after only {len(received)}/{len(wire)} TLS bytes")

    monkeypatch.setattr(tproxy, "_coalesced_owned_geph_recovery_for_replay", unexpected_recovery)
    monkeypatch.setattr(tproxy, "dial_via_geph", dial_owned)

    async def exercise():
        reader = asyncio.StreamReader()
        first_record_end = 5 + int.from_bytes(wire[3:5], "big")
        reader.feed_data(wire[:first_record_end])
        if first_record_end < len(wire):
            asyncio.get_running_loop().call_later(0.01, reader.feed_data, wire[first_record_end:])
        browser = Mock(spec=asyncio.StreamWriter)
        # A TLS client keeps the connection open while it waits for ServerHello.
        browser.write.side_effect = lambda _data: reader.feed_eof()
        await asyncio.wait_for(tproxy.handle(reader, browser), timeout=8)
        return b"".join(call.args[0] for call in browser.write.call_args_list)

    reply = asyncio.run(exercise())
    assert upstream_dials == [(HOST, 443)]
    assert bytes(received) == wire
    assert reply[:1] == b"\x16" and reply[5:6] == b"\x02"  # TLS handshake, ServerHello.


@pytest.mark.parametrize("failure", ["eof", "wrong_record_type", "total_deadline"])
def test_invalid_continuation_closes_before_routing(monkeypatch, failure):
    original = client_hello_wire("single")
    header, hello = original[:3], original[5:]
    first = tls_record(header, hello[:1])
    remainder = tls_record(header, hello[1:])
    route = Mock(side_effect=AssertionError("incomplete ClientHello reached route selection"))
    dial = AsyncMock(side_effect=AssertionError("incomplete ClientHello reached upstream"))
    monkeypatch.setattr(tproxy, "orig_dst", lambda _sock: ("192.0.2.1", 443))
    monkeypatch.setattr(tproxy, "runtime_route_policy", route)
    monkeypatch.setattr(tproxy, "dial_plain", dial)
    monkeypatch.setattr(tproxy, "dial_via_geph", dial)
    monkeypatch.setattr(tproxy, "CLIENT_HELLO_READ_TIMEOUT", 0.1)

    async def exercise():
        reader = asyncio.StreamReader()
        reader.feed_data(first)
        if failure == "eof":
            reader.feed_data(remainder[:-1])
            reader.feed_eof()
        elif failure == "wrong_record_type":
            reader.feed_data(b"\x17" + remainder[1:])
            reader.feed_eof()
        writer = Mock(spec=asyncio.StreamWriter)
        handler = asyncio.create_task(tproxy.handle(reader, writer))

        async def feed_slowly():
            # Each record arrives well inside a per-read timeout, but completing
            # the entire handshake this way would exceed the absolute deadline.
            for byte in hello[1:]:
                await asyncio.sleep(0.005)
                reader.feed_data(tls_record(header, bytes([byte])))

        feeder = asyncio.create_task(feed_slowly()) if failure == "total_deadline" else None
        try:
            await asyncio.wait_for(handler, timeout=1)
        finally:
            if feeder is not None:
                feeder.cancel()
                await asyncio.gather(feeder, return_exceptions=True)
        writer.close.assert_called()

    asyncio.run(exercise())
    route.assert_not_called()
    dial.assert_not_awaited()


@pytest.mark.parametrize("split", ["single", "after_sni"])
def test_application_data_stays_out_of_replayable_client_hello(split):
    wire = client_hello_wire(split)
    application_data = tls_record(b"\x17\x03\x03", b"separate record")

    async def read():
        reader = asyncio.StreamReader()
        reader.feed_data(wire + application_data)
        reader.feed_eof()
        header = await reader.readexactly(5)
        first_flight, host = await tproxy._read_tls_first_flight(reader, header)
        assert host == HOST
        assert header + first_flight == wire
        assert await reader.read() == application_data

    asyncio.run(read())


def test_local_reframing_preserves_following_records():
    wire = client_hello_wire("after_sni")
    first_end = 5 + int.from_bytes(wire[3:5], "big")
    following = wire[first_end:]
    rewritten = tproxy.make_blob(wire[:5], wire[5:], HOST, cap=8)
    assert rewritten.endswith(following)
    reframed = rewritten[:-len(following)]
    assert reframed != wire[:first_end]
    restored = bytearray()
    while reframed:
        assert reframed[:3] == wire[:3]
        length = int.from_bytes(reframed[3:5], "big")
        assert 0 < length <= len(reframed) - 5
        restored.extend(reframed[5:5 + length])
        reframed = reframed[5 + length:]
    assert bytes(restored) == wire[5:first_end]


@pytest.mark.parametrize("bound", ["exact_wire", "short_wire", "short_handshake"])
def test_fragmented_hello_enforces_retained_wire_bound(monkeypatch, bound):
    wire = client_hello_wire("after_sni")
    first_end = 5 + int.from_bytes(wire[3:5], "big")
    handshake_size = len(wire) - 2 * tproxy.TLS_RECORD_HEADER_SIZE
    limit = {
        "exact_wire": len(wire),
        "short_wire": len(wire) - 1,
        "short_handshake": handshake_size - 1,
    }[bound]
    monkeypatch.setattr(tproxy, "CLIENT_HELLO_MAX_WIRE_BYTES", limit)

    async def read():
        reader = asyncio.StreamReader()
        reader.feed_data(wire)
        reader.feed_eof()
        header = await reader.readexactly(5)
        if bound == "exact_wire":
            flight, host = await tproxy._read_tls_first_flight(reader, header)
            assert host == HOST and header + flight == wire
            return
        with pytest.raises(ValueError, match="first-flight limit"):
            await tproxy._read_tls_first_flight(reader, header)
        # A too-large handshake is rejected before the next record header.
        # Otherwise the header reveals the overrun before its body is read.
        unread_start = first_end if bound == "short_handshake" else first_end + 5
        assert await reader.read() == wire[unread_start:]

    asyncio.run(read())


@pytest.mark.parametrize("tail_in_name_list", [False, True])
def test_quic_observes_complete_sni_before_later_extensions(monkeypatch, tail_in_name_list):
    if tail_in_name_list:
        hello = static_tls_fixture_record(HOST, additional_server_names=b"\x01\x00\x01x")[5:]
    else:
        hello = client_hello_wire("single")[5:]
    name_end = hello.index(HOST.encode()) + len(HOST)
    assert name_end < len(hello)
    fragments = {
        b"first": (0, hello[:name_end - 1]),
        b"next": (name_end - 1, hello[name_end - 1:name_end]),
    }
    monkeypatch.setattr(
        tproxy, "_quic_initial_crypto_fragments",
        lambda packet: ({"dcid": b"fixture"}, [fragments[packet]]),
    )
    flows = OrderedDict()
    flow = ("192.0.2.1", 51000, "198.51.100.1", 443)
    assert tproxy._observe_quic_initial_sni(flows, flow, b"first", now=1) is None
    assert flows
    assert tproxy._observe_quic_initial_sni(flows, flow, b"next", now=2) == HOST
    assert not flows


def test_slow_tls_shaped_telegram_record_keeps_direct_route(monkeypatch):
    endpoint = ("149.154.167.50", 443)
    record = tls_record(b"\x16\x03\x01", b"\x01\x00\x02\x00opaque MTProto payload")
    monkeypatch.setattr(tproxy, "orig_dst", lambda _sock: endpoint)
    monkeypatch.setattr(tproxy, "CLIENT_HELLO_READ_TIMEOUT", 0.02)
    monkeypatch.setattr(tproxy, "note_telegram_direct_success", Mock())
    route = Mock(side_effect=AssertionError("Telegram DC reached TLS routing"))
    monkeypatch.setattr(tproxy, "runtime_route_policy", route)

    async def exercise():
        upstream = asyncio.StreamReader()
        upstream.feed_data(b"peer reply")
        upstream.feed_eof()
        dial = AsyncMock(return_value=(upstream, Mock(spec=asyncio.StreamWriter)))
        monkeypatch.setattr(tproxy, "dial_plain", dial)
        reader = asyncio.StreamReader()
        reader.feed_data(record[:5])

        def finish_record():
            reader.feed_data(record[5:])
            reader.feed_eof()

        asyncio.get_running_loop().call_later(0.06, finish_record)
        writer = Mock(spec=asyncio.StreamWriter)
        await asyncio.wait_for(tproxy.handle(reader, writer), timeout=1)
        dial.assert_awaited_once_with(*endpoint, record)
        writer.write.assert_called_once_with(b"peer reply")

    asyncio.run(exercise())
    route.assert_not_called()
