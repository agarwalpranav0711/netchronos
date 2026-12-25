#!/usr/bin/env python3
"""
Stdlib-only localhost/lab TCP fault-injection proxy (`research/D20` safe loopback fallback
when `sch_netem` is unavailable in the host kernel). Injects deterministic delay/jitter
or RST terminations (`SO_LINGER=0`) cleanly over 127.0.0.1 or RFC 5737 targets only.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import random
import socket
import struct
import sys

ALLOWED_NETS = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def validate_loopback_or_lab(host: str) -> str:
    ip = ipaddress.IPv4Address(host)
    if not any(ip in net for net in ALLOWED_NETS):
        raise ValueError(f"host {host!r} refused: only loopback or RFC 5737 TEST-NET allowed")
    return str(ip)


async def relay_direction(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    rng: random.Random,
    delay_ms: float,
    jitter_ms: float,
    rst_every: int,
    conn_idx: int,
) -> None:
    try:
        chunk_num = 0
        while True:
            data = await reader.read(8192)
            if not data:
                break
            chunk_num += 1
            if rst_every > 0 and (conn_idx % rst_every == 0) and chunk_num == 1:
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                writer.close()
                return
            if delay_ms > 0 or jitter_ms > 0:
                d = max(0.0, delay_ms + rng.uniform(-jitter_ms, jitter_ms)) / 1000.0
                if d > 0:
                    await asyncio.sleep(d)
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def run_proxy(
    listen_host: str,
    listen_port: int,
    upstream_host: str,
    upstream_port: int,
    delay_ms: float,
    jitter_ms: float,
    rst_every: int,
    seed: int,
    ready_cb=None,
) -> None:
    validate_loopback_or_lab(listen_host)
    validate_loopback_or_lab(upstream_host)
    rng = random.Random(seed)
    conn_counter = 0

    async def handle_client(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        nonlocal conn_counter
        conn_counter += 1
        idx = conn_counter
        try:
            u_reader, u_writer = await asyncio.open_connection(upstream_host, upstream_port)
        except OSError:
            c_writer.close()
            return
        await asyncio.gather(
            relay_direction(c_reader, u_writer, rng, delay_ms, jitter_ms, rst_every, idx),
            relay_direction(u_reader, c_writer, rng, delay_ms, jitter_ms, 0, idx),
            return_exceptions=True,
        )

    server = await asyncio.start_server(handle_client, listen_host, listen_port)
    addr = server.sockets[0].getsockname()
    if ready_cb is not None:
        ready_cb(addr[1])
    async with server:
        await server.serve_forever()


async def self_test() -> None:
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            writer.close()

    up = await asyncio.start_server(echo, "127.0.0.1", 0)
    up_port = up.sockets[0].getsockname()[1]
    proxy_port_fut: asyncio.Future[int] = asyncio.get_running_loop().create_future()

    proxy_task = asyncio.create_task(
        run_proxy(
            "127.0.0.1",
            0,
            "127.0.0.1",
            up_port,
            delay_ms=2.0,
            jitter_ms=1.0,
            rst_every=2,
            seed=42,
            ready_cb=lambda p: proxy_port_fut.set_result(p),
        )
    )
    try:
        p_port = await proxy_port_fut
        # Conn 1 succeeds
        r1, w1 = await asyncio.open_connection("127.0.0.1", p_port)
        w1.write(b"ping")
        await w1.drain()
        assert await r1.readexactly(4) == b"ping"
        w1.close()
        # Conn 2 receives fault-injected RST
        r2, w2 = await asyncio.open_connection("127.0.0.1", p_port)
        w2.write(b"rst-me")
        await w2.drain()
        try:
            res = await r2.read(16)
            assert res == b""
        except ConnectionResetError:
            pass
        w2.close()
        print(f"LAB_PROXY_SELF_TEST_OK upstream={up_port} proxy={p_port}")
    finally:
        proxy_task.cancel()
        up.close()
        await asyncio.gather(proxy_task, up.wait_closed(), return_exceptions=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Stdlib loopback TCP fault proxy")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=int, default=18080)
    ap.add_argument("--upstream-host", default="127.0.0.1")
    ap.add_argument("--upstream-port", type=int, default=8080)
    ap.add_argument("--delay-ms", type=float, default=5.0)
    ap.add_argument("--jitter-ms", type=float, default=2.0)
    ap.add_argument("--rst-every", type=int, default=0)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    if args.self_test:
        asyncio.run(self_test())
        return 0

    try:
        asyncio.run(
            run_proxy(
                args.listen_host,
                args.listen_port,
                args.upstream_host,
                args.upstream_port,
                args.delay_ms,
                args.jitter_ms,
                args.rst_every,
                args.seed,
            )
        )
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

