"""A verified TLS client fetches a complete HTTP response through the proxy."""

import asyncio
import ssl
from unittest.mock import AsyncMock

import pytest

import tproxy
from test_fragmented_client_hello import (
    HOST,
    fragment_client_hello,
    ready_owned_route,
    tls_cert_chain,
    tls_server_context,
)


async def fetch_with_fragmented_hello(reader, writer, trust, request):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=trust)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname=HOST)
    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    writer.write(fragment_client_hello(outgoing.read(), "after_sni"))
    await writer.drain()

    async def exchange(operation):
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                writer.write(outgoing.read())
                await writer.drain()
                encrypted = await reader.read(16384)
                assert encrypted, "proxy closed before the TLS exchange completed"
                incoming.write(encrypted)
            else:
                writer.write(outgoing.read())
                await writer.drain()
                return result

    await exchange(client.do_handshake)
    await exchange(lambda: client.write(request))
    response = bytearray()
    while chunk := await exchange(client.read):
        response.extend(chunk)
    await exchange(client.unwrap)
    return bytes(response)


def test_fragmented_client_hello_serves_verified_https(
    monkeypatch, ready_owned_route, tls_cert_chain, tls_server_context,
):
    request = f"GET /fragmented HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
    body = b"fragmented ClientHello reached the origin\n" * 800
    response = (
        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
    )
    recovery = AsyncMock(return_value=False)
    monkeypatch.setattr(tproxy, "_coalesced_owned_geph_recovery_for_replay", recovery)

    async def http_origin(reader, writer):
        try:
            assert await reader.readuntil(b"\r\n\r\n") == request
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def run():
        async with asyncio.TaskGroup() as tasks:
            origin = await asyncio.start_server(
                lambda r, w: tasks.create_task(http_origin(r, w)),
                "127.0.0.1", 0, ssl=tls_server_context,
            )
            async with origin:
                async def dial_owned(host, port, first_flight):
                    assert (host, port) == (HOST, 443)
                    upstream = await asyncio.open_connection(*origin.sockets[0].getsockname())
                    upstream[1].write(first_flight)
                    return upstream

                dial = AsyncMock(side_effect=dial_owned)
                monkeypatch.setattr(tproxy, "dial_via_geph", dial)
                proxy = await asyncio.start_server(
                    lambda r, w: tasks.create_task(tproxy.handle(r, w)), "127.0.0.1", 0,
                )
                async with proxy:
                    reader, writer = await asyncio.open_connection(*proxy.sockets[0].getsockname())
                    try:
                        actual = await fetch_with_fragmented_hello(
                            reader, writer, tls_cert_chain, request,
                        )
                        assert actual == response
                    finally:
                        writer.close()
                        await writer.wait_closed()
        dial.assert_awaited_once()
        recovery.assert_not_awaited()

    asyncio.run(asyncio.wait_for(run(), timeout=10))
