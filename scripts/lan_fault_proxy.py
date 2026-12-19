#!/usr/bin/env python3
"""
EvBulut fault-injection & bandwidth-shaping TCP proxy (zero external dependencies).

Supports:
  - One-shot cut after N forwarded bytes (--cut-at-bytes)
  - Periodic cuts every N bytes (--cut-every-bytes)
  - Bandwidth cap (--rate-mbps, e.g. 1000 for 1GbE, 10000 for 10GbE)
  - Artificial one-way latency (--rtt-ms)
  - TCP RST abort (--rst) vs graceful FIN close
  - NDJSON event output to stdout for automated harnesses
"""

import argparse
import asyncio
import json
import socket
import struct
import sys
import time
from typing import Optional


def emit(event: str, **fields) -> None:
    payload = {"event": event, "ts": round(time.time(), 3), **fields}
    print(json.dumps(payload), flush=True)


def force_rst(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
    writer.close()


class FaultState:
    def __init__(self, cut_at: int, cut_every: int, max_cuts: int) -> None:
        self.cut_at = cut_at
        self.cut_every = cut_every
        self.max_cuts = max_cuts
        self.total_c2s = 0
        self.since_last_cut = 0
        self.cuts_done = 0

    def should_cut(self) -> bool:
        if self.max_cuts > 0 and self.cuts_done >= self.max_cuts:
            return False
        if self.cut_at > 0 and self.cuts_done == 0 and self.total_c2s >= self.cut_at:
            return True
        if self.cut_every > 0 and self.since_last_cut >= self.cut_every:
            return True
        return False


def parse_host_port(spec: str) -> tuple[str, int]:
    host, _, port_str = spec.rpartition(":")
    if not host or not port_str:
        raise argparse.ArgumentTypeError(f"Expected host:port, got {spec!r}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Invalid port: {port}")
    return host, port


async def pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    state: Optional[FaultState],
    args: argparse.Namespace,
    conn_id: int,
    direction: str,
) -> bool:
    chunk_size = 64 * 1024
    rate_bytes_per_sec = (args.rate_mbps * 1_000_000.0 / 8.0) if args.rate_mbps > 0 else 0.0
    one_way_sec = (args.rtt_ms / 2000.0) if args.rtt_ms > 0 else 0.0
    tokens = 0.0
    last_ts = time.monotonic()

    try:
        while True:
            data = await reader.read(chunk_size)
            if not data:
                break
            if one_way_sec > 0:
                await asyncio.sleep(one_way_sec)
            if rate_bytes_per_sec > 0:
                now = time.monotonic()
                tokens += (now - last_ts) * rate_bytes_per_sec
                last_ts = now
                if tokens < len(data):
                    await asyncio.sleep((len(data) - tokens) / rate_bytes_per_sec)
                    last_ts = time.monotonic()
                    tokens = 0.0
                else:
                    tokens -= len(data)

            writer.write(data)
            await writer.drain()

            if state is not None and direction == "c2s":
                state.total_c2s += len(data)
                state.since_last_cut += len(data)
                if state.should_cut():
                    state.cuts_done += 1
                    state.since_last_cut = 0
                    emit(
                        "fault_cut",
                        conn=conn_id,
                        cut=state.cuts_done,
                        totalBytesC2S=state.total_c2s,
                        mode="rst" if args.rst else "fin",
                    )
                    return True
    except (ConnectionError, OSError, asyncio.CancelledError):
        return False
    return False


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target: tuple[str, int],
    state: FaultState,
    args: argparse.Namespace,
    conn_counter: list[int],
) -> None:
    conn_counter[0] += 1
    conn_id = conn_counter[0]
    emit("connect", conn=conn_id)
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(target[0], target[1])
    except OSError as exc:
        emit("upstream_error", conn=conn_id, error=str(exc))
        client_writer.close()
        return

    t1 = asyncio.create_task(pipe(client_reader, upstream_writer, state, args, conn_id, "c2s"))
    t2 = asyncio.create_task(pipe(upstream_reader, client_writer, None, args, conn_id, "s2c"))
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()

    cut_triggered = any(t.result() for t in done if not t.cancelled() and t.exception() is None)
    if cut_triggered and args.rst:
        force_rst(client_writer)
        force_rst(upstream_writer)
    else:
        client_writer.close()
        upstream_writer.close()
    emit("disconnect", conn=conn_id, cutTriggered=cut_triggered, totalBytesC2S=state.total_c2s)


async def run_server(args: argparse.Namespace) -> None:
    listen = parse_host_port(args.listen)
    target = parse_host_port(args.target)
    state = FaultState(args.cut_at_bytes, args.cut_every_bytes, args.max_cuts)
    conn_counter = [0]

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, target, state, args, conn_counter),
        listen[0],
        listen[1],
    )
    sockets = server.sockets or []
    bound_port = sockets[0].getsockname()[1] if sockets else listen[1]
    emit("listening", host=listen[0], port=bound_port, target=args.target)
    async with server:
        await server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="EvBulut fault-injection TCP proxy.")
    parser.add_argument("--listen", required=True, help="Local host:port to listen on (port 0 for ephemeral).")
    parser.add_argument("--target", required=True, help="Upstream host:port (evbulut_cli recv).")
    parser.add_argument("--cut-at-bytes", type=int, default=0, help="Drop connection once after N C2S bytes.")
    parser.add_argument("--cut-every-bytes", type=int, default=0, help="Drop connection every N C2S bytes.")
    parser.add_argument("--max-cuts", type=int, default=1, help="Maximum injected cuts (0 = unlimited).")
    parser.add_argument("--rate-mbps", type=float, default=0.0, help="Bandwidth cap in Mbps (0 = unlimited).")
    parser.add_argument("--rtt-ms", type=float, default=0.0, help="Artificial RTT delay in milliseconds.")
    parser.add_argument("--rst", action="store_true", help="Abort connections with TCP RST instead of FIN.")
    args = parser.parse_args()
    try:
        asyncio.run(run_server(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
