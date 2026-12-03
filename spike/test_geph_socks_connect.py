"""Exercise the two Geph SOCKS5 clients against a loopback-only fake peer."""
import asyncio

import pytest

import tproxy


HOST = b"resource.example"
CONNECT = b"\x05\x01\x00\x03" + bytes([len(HOST)]) + HOST + b"\x01\xbb"
FLIGHT = b"test-first-flight"
IPV4 = b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"
TIMEOUT = 0.3


async def exchange(monkeypatch, mode, reply, *, fragmented=False, pause=0.0):
    observed = asyncio.get_running_loop().create_future()
    timeout = 3.0 if fragmented else TIMEOUT

    async def serve(reader, writer):
        try:
            assert await reader.readexactly(3) == b"\x05\x01\x00"
            for block in ((b"\x05", b"\x00") if fragmented else (b"\x05\x00",)):
                writer.write(block)
                await writer.drain()
                if fragmented:
                    await asyncio.sleep(0.005)
            assert await reader.readexactly(len(CONNECT)) == CONNECT
            for block in reply:
                await asyncio.sleep(pause or (0.005 if fragmented else 0))
                writer.write(block)
                await writer.drain()
            sent = await reader.read(1)
            if sent:
                sent += await reader.readexactly(len(FLIGHT) - 1)
                writer.write(b"Y")
                await writer.drain()
            observed.set_result(sent)
        except (ConnectionError, asyncio.IncompleteReadError):
            observed.set_result(b"")
        except Exception as exc:
            observed.set_exception(exc)
        finally:
            writer.close()

    def blocking_client():
        upstream = tproxy._socks5_connect_blocking(HOST.decode(), 443, timeout)
        if upstream is None:
            return None
        with upstream:
            upstream.sendall(FLIGHT)
            return upstream.recv(1)

    async def client():
        if mode == "blocking":
            return await asyncio.to_thread(blocking_client)
        upstream = await tproxy.dial_via_geph(HOST.decode(), 443, FLIGHT)
        if upstream is None:
            return None
        reader, writer = upstream
        try:
            return await reader.readexactly(1)
        finally:
            await tproxy._close_stream_writer(writer)

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    async with server:
        monkeypatch.setattr(tproxy, "_geph_port", server.sockets[0].getsockname()[1])
        monkeypatch.setattr(tproxy, "GEPH_SOCKS_SETUP_TIMEOUT", timeout, raising=False)
        result = await asyncio.wait_for(client(), timeout + 1)
        return result, await asyncio.wait_for(observed, timeout + 1)


@pytest.mark.parametrize("mode", ["async", "blocking"])
@pytest.mark.parametrize("reply", [
    IPV4, b"\x05\x00\x00\x04" + bytes(range(16)) + b"\xff\xf0",
    b"\x05\x00\x00\x03\x05bound\x00\x00",
])
def test_fragmented_connect_reply_consumes_complete_bound_endpoint(monkeypatch, mode, reply):
    chunks = [bytes([byte]) for byte in reply]
    assert asyncio.run(exchange(monkeypatch, mode, chunks, fragmented=True)) == (b"Y", FLIGHT)


@pytest.mark.parametrize("mode", ["async", "blocking"])
@pytest.mark.parametrize("reply", [
    IPV4[:5], IPV4[:-1], b"\x05\x00\x00\x03\x04x",
    b"\x04" + IPV4[1:], IPV4[:2] + b"\x01" + IPV4[3:],
    b"\x05\x00\x00\x09\x00\x00", b"\x05\x00\x00\x03\x00\x00\x00",
])
def test_incomplete_or_invalid_connect_never_sends_first_flight(monkeypatch, mode, reply):
    assert asyncio.run(exchange(monkeypatch, mode, [reply])) == (None, b"")


@pytest.mark.parametrize("mode", ["async", "blocking"])
def test_connect_deadline_is_shared_by_header_and_tail(monkeypatch, mode):
    assert asyncio.run(exchange(monkeypatch, mode, [IPV4[:4], IPV4[4:]], pause=0.19)) == (None, b"")
