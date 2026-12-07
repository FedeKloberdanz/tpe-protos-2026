#!/usr/bin/env python3
"""
Suite de pruebas de estrés y benchmarks para Hito 5 (socks5d + socks5ctl).

Utiliza únicamente librería estándar de Python 3 (asyncio) para evitar cuellos
de botella por hilos al escalar hasta 1000 clientes concurrentes.

Escenarios implementados:
  1. Barrido de concurrencia y degradación (1, 10, 50, 100, 250, 500, 750, 1000)
     con medición de tasa de éxito, FDs pico (>1024), throughput agregado y por
     cliente, latencia conexión+primer byte (p50/p95/p99), RSS pico y 0 leaks.
  2. Impacto de io_buffer_size en caliente (1024, 4096, 16384, 65536 bytes) sin
     reiniciar socks5d (1 cliente x 64 MiB y 100 clientes x 1 MiB).
  3. Gestión concurrente (socks5ctl metrics / users add|list|del) mientras 500
     túneles SOCKSv5 sincronizados transfieren tráfico sostenido.
  4. Resiliencia ante agotamiento de FDs (EMFILE con RLIMIT_NOFILE=64): túneles
     existentes siguen transfiriendo, CPU sin busy-loop (<25%), y recuperación
     limpia al liberar conexiones.
  5. Exportación de resultados a benchmarks/concurrency.csv, benchmarks/bufsize.csv
     y benchmarks/env_info.txt.
"""

import asyncio
import csv
import datetime
import math
import os
import platform
import resource
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_BIN = os.path.join(REPO_ROOT, "socks5d")
CTL_BIN = os.path.join(REPO_ROOT, "socks5ctl")
BENCH_DIR = os.path.join(REPO_ROOT, "benchmarks")

SOCKS_USER = "stress"
SOCKS_PASS = "secret"
TARGET_NOFILE = 8192

CONCURRENCY_LEVELS = [1, 10, 50, 100, 250, 500, 750, 1000]
BUFSIZE_VALUES = [1024, 4096, 16384, 65536]

# Bloque determinista de 64 KiB para verificación rápida byte a byte (sin copias extra)
PATTERN_LEN = 65536
PATTERN_BLOCK = bytes(((i * 131 + 17) & 0xFF) for i in range(PATTERN_LEN))
PATTERN_DOUBLE = PATTERN_BLOCK + PATTERN_BLOCK
PATTERN_MV = memoryview(PATTERN_DOUBLE)


def verify_pattern_chunk(chunk: bytes, offset: int) -> None:
    """Verifica que `chunk` coincida exactamente con el patrón determinista desde `offset`."""
    n = len(chunk)
    pos = 0
    cur_off = offset % PATTERN_LEN
    mv = memoryview(chunk)
    while pos < n:
        step = min(PATTERN_LEN, n - pos)
        if mv[pos : pos + step] != PATTERN_MV[cur_off : cur_off + step]:
            raise ValueError(f"Corrupción de datos detectada en offset {offset + pos}")
        pos += step
        cur_off = (cur_off + step) % PATTERN_LEN


def find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return s.getsockname()[1]


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def count_proc_fds(pid: int) -> int:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return 0


def read_proc_rss_mib(pid: int) -> float:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def read_proc_cpu_ticks(pid: int) -> int:
    with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
        data = f.read()
    rparen = data.rfind(")")
    if rparen == -1:
        raise RuntimeError(f"Formato inesperado en /proc/{pid}/stat: {data!r}")
    fields = data[rparen + 2 :].split()
    # Después de ')': index 0 es campo 3 (state), index 11 es campo 14 (utime), index 12 es campo 15 (stime)
    utime = int(fields[11])
    stime = int(fields[12])
    return utime + stime


class ProcMonitor:
    """Muestrea FDs y RSS de socks5d desde un hilo liviano independiente del loop asyncio."""

    def __init__(self, pid: int, interval: float = 0.015):
        self.pid = pid
        self.interval = interval
        self.peak_fds = 0
        self.peak_rss_mib = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _sample_once(self) -> None:
        fds = count_proc_fds(self.pid)
        rss = read_proc_rss_mib(self.pid)
        if fds > self.peak_fds:
            self.peak_fds = fds
        if rss > self.peak_rss_mib:
            self.peak_rss_mib = rss

    def _run(self) -> None:
        while not self._stop.is_set():
            self._sample_once()
            self._stop.wait(self.interval)

    def start(self) -> None:
        self._sample_once()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> Tuple[int, float]:
        self._sample_once()
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        return self.peak_fds, self.peak_rss_mib


class StressDestServer:
    """
    Servidor TCP destino local en asyncio para las pruebas de estrés.

    Protocolo binario mínimo de 9 bytes tras establecer el túnel SOCKSv5:
      - byte 0: modo ('D' = download, 'S' = stream continuo, 'E' = echo)
      - bytes 1..8: uint64 big-endian (cantidad de bytes en 'D', chunk en 'S', ignorado en 'E')
    """

    def __init__(self, host: str = "127.0.0.1"):
        self.host = host
        self.port: int = 0
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=0,
            backlog=4096,
            reuse_address=True,
            limit=256 * 1024,
        )
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            hdr = await reader.readexactly(9)
            mode = hdr[0:1]
            param = struct.unpack("!Q", hdr[1:9])[0]

            if mode == b"D":
                remaining = param
                offset = 0
                while remaining > 0:
                    to_send = min(PATTERN_LEN, remaining)
                    off = offset % PATTERN_LEN
                    writer.write(PATTERN_MV[off : off + to_send])
                    await writer.drain()
                    remaining -= to_send
                    offset += to_send
            elif mode == b"S":
                chunk_size = max(1024, min(PATTERN_LEN, param if param > 0 else 8192))
                offset = 0
                while not writer.is_closing():
                    off = offset % PATTERN_LEN
                    writer.write(PATTERN_MV[off : off + chunk_size])
                    await writer.drain()
                    offset += chunk_size
                    # Pequeña pausa cooperativa para mantener 500 flujos activos en paralelo
                    await asyncio.sleep(0.01)
            elif mode == b"E":
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


class AsyncProxyServer:
    """Gestiona una instancia de ./socks5d drenando stdout y stderr asíncronamente."""

    def __init__(self, args: List[str], preexec_fn=None):
        self.args = args
        self.preexec_fn = preexec_fn
        self.proc: Optional[asyncio.subprocess.Process] = None
        self._stdout_task: Optional[asyncio.Task] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._ready = asyncio.Event()
        self._listen_lines = 0
        self.stderr_chunks: List[bytes] = []
        self.stdout_bytes = 0

    @property
    def pid(self) -> int:
        assert self.proc is not None
        return self.proc.pid

    async def start(
        self,
        mng_host: str,
        mng_port: int,
        expected_listen_lines: int = 2,
        timeout: float = 5.0,
    ) -> None:
        self.proc = await asyncio.create_subprocess_exec(
            SERVER_BIN,
            *self.args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            preexec_fn=self.preexec_fn,
        )
        self._stdout_task = asyncio.create_task(self._drain_stdout(expected_listen_lines))
        self._stderr_task = asyncio.create_task(self._drain_stderr())

        try:
            await asyncio.wait_for(self._ready.wait(), timeout=timeout)
            # Confirmar que socks5d ya completó socksv5_init(), mgmt_init() y entró al selector
            r, w = await asyncio.wait_for(asyncio.open_connection(mng_host, mng_port), timeout=timeout)
            try:
                greeting = await asyncio.wait_for(r.readline(), timeout=timeout)
                assert greeting.startswith(b"+OK MNGP/1.0"), f"Saludo mgmt inesperado: {greeting!r}"
                w.write(b"QUIT\r\n")
                await w.drain()
                await asyncio.wait_for(r.readline(), timeout=timeout)
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass
            # Breve espera para que el selector cierre el socket de probe antes de medir baseline_fds
            await asyncio.sleep(0.05)
        except asyncio.TimeoutError as exc:
            await self.stop(check_rc=False)
            stderr_txt = b"".join(self.stderr_chunks).decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Timeout esperando inicio de socks5d ({self.args}):\n{stderr_txt}"
            ) from exc

        if self.proc.returncode is not None:
            stderr_txt = b"".join(self.stderr_chunks).decode("utf-8", errors="replace")
            raise RuntimeError(
                f"socks5d terminó prematuramente (rc={self.proc.returncode}):\n{stderr_txt}"
            )

    async def _drain_stdout(self, expected_listen_lines: int) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        buf = b""
        while True:
            chunk = await self.proc.stdout.read(65536)
            if not chunk:
                break
            self.stdout_bytes += len(chunk)
            if not self._ready.is_set():
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if b"Listening on TCP " in line:
                        self._listen_lines += 1
                        if self._listen_lines >= expected_listen_lines:
                            self._ready.set()
                            buf = b""
                            break

    async def _drain_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        while True:
            chunk = await self.proc.stderr.read(65536)
            if not chunk:
                break
            self.stderr_chunks.append(chunk)

    async def stop(self, check_rc: bool = True) -> None:
        if self.proc is None:
            return
        if self.proc.returncode is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=8.0)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
                raise AssertionError("socks5d no terminó a tiempo ante SIGTERM")
        if self._stdout_task is not None:
            await self._stdout_task
        if self._stderr_task is not None:
            await self._stderr_task
        if check_rc:
            stderr_txt = b"".join(self.stderr_chunks).decode("utf-8", errors="replace")
            assert self.proc.returncode == 0, (
                f"socks5d terminó con rc={self.proc.returncode}:\n{stderr_txt}"
            )


async def run_ctl_async(
    mng_host: str, mng_port: int, args: List[str], timeout: float = 10.0
) -> Tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = await asyncio.create_subprocess_exec(
        CTL_BIN,
        "-L",
        mng_host,
        "-P",
        str(mng_port),
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise AssertionError(f"Timeout ejecutando socks5ctl {args}")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return (
        proc.returncode if proc.returncode is not None else -1,
        out_b.decode("utf-8", errors="replace"),
        err_b.decode("utf-8", errors="replace"),
        elapsed_ms,
    )


def parse_kv(text: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for line in text.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


async def get_metrics_async(mng_host: str, mng_port: int) -> Tuple[Dict[str, int], float]:
    rc, out, err, dt_ms = await run_ctl_async(mng_host, mng_port, ["metrics"])
    assert rc == 0, f"socks5ctl metrics falló (rc={rc}): {err}"
    return {k: int(v) for k, v in parse_kv(out).items()}, dt_ms


async def wait_clean_state(
    proxy: AsyncProxyServer, mng_host: str, mng_port: int, baseline_fds: int, timeout: float = 5.0
) -> Tuple[int, Dict[str, int]]:
    deadline = time.monotonic() + timeout
    last_fds = count_proc_fds(proxy.pid)
    last_metrics: Dict[str, int] = {}
    while time.monotonic() < deadline:
        last_fds = count_proc_fds(proxy.pid)
        last_metrics, _ = await get_metrics_async(mng_host, mng_port)
        if last_metrics.get("current_connections", -1) == 0 and last_fds <= baseline_fds:
            return last_fds, last_metrics
        await asyncio.sleep(0.05)
    return last_fds, last_metrics


def build_socks_auth(user: str, passwd: str) -> bytes:
    u = user.encode("utf-8")
    p = passwd.encode("utf-8")
    return bytes([0x01, len(u)]) + u + bytes([len(p)]) + p


def build_socks_connect_ipv4(ip: str, port: int) -> bytes:
    return bytes([0x05, 0x01, 0x00, 0x01]) + socket.inet_pton(socket.AF_INET, ip) + struct.pack("!H", port)


async def socks5_handshake(
    socks_host: str,
    socks_port: int,
    dest_host: str,
    dest_port: int,
    user: str = SOCKS_USER,
    passwd: str = SOCKS_PASS,
    limit: int = 256 * 1024,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(socks_host, socks_port, limit=limit)
    try:
        # HELLO (0x02 username/password)
        writer.write(b"\x05\x01\x02")
        await writer.drain()
        hello_resp = await reader.readexactly(2)
        if hello_resp != b"\x05\x02":
            raise RuntimeError(f"HELLO inesperado: {hello_resp!r}")

        # AUTH RFC 1929
        writer.write(build_socks_auth(user, passwd))
        await writer.drain()
        auth_resp = await reader.readexactly(2)
        if auth_resp != b"\x01\x00":
            raise RuntimeError(f"AUTH falló: {auth_resp!r}")

        # CONNECT IPv4
        writer.write(build_socks_connect_ipv4(dest_host, dest_port))
        await writer.drain()
        hdr = await reader.readexactly(4)
        if hdr[0] != 0x05 or hdr[1] != 0x00:
            raise RuntimeError(f"CONNECT falló con REP=0x{hdr[1]:02x}")
        atyp = hdr[3]
        if atyp == 0x01:
            await reader.readexactly(6)
        elif atyp == 0x04:
            await reader.readexactly(18)
        elif atyp == 0x03:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)
        else:
            raise RuntimeError(f"ATYP inesperado en reply: 0x{atyp:02x}")
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def run_download_client(
    socks_host: str,
    socks_port: int,
    dest_host: str,
    dest_port: int,
    nbytes: int,
) -> Tuple[bool, float, Optional[str]]:
    """
    Ejecuta un cliente SOCKSv5 completo (auth + CONNECT + descarga verificada).
    Retorna (ok, latency_first_byte_ms, error_msg).
    """
    t0 = time.perf_counter()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await socks5_handshake(socks_host, socks_port, dest_host, dest_port)
        writer.write(b"D" + struct.pack("!Q", nbytes))
        await writer.drain()

        received = 0
        first_byte_ms = 0.0
        while received < nbytes:
            chunk = await reader.read(65536)
            if not chunk:
                raise EOFError(f"EOF prematuro tras {received}/{nbytes} bytes")
            if received == 0:
                first_byte_ms = (time.perf_counter() - t0) * 1000.0
            verify_pattern_chunk(chunk, received)
            received += len(chunk)

        if received != nbytes:
            raise ValueError(f"Longitud recibida incorrecta: {received} != {nbytes}")
        return True, first_byte_ms, None
    except Exception as exc:
        return False, 0.0, f"{type(exc).__name__}: {exc}"
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def bytes_for_concurrency(n: int) -> int:
    # Volumen ajustado para estabilidad estadística en baja concurrencia y velocidad en alta concurrencia
    if n == 1:
        return 16 * 1024 * 1024
    if n == 10:
        return 4 * 1024 * 1024
    return 1 * 1024 * 1024


async def scenario_1_concurrency_sweep(
    proxy: AsyncProxyServer,
    socks_host: str,
    socks_port: int,
    mng_host: str,
    mng_port: int,
    dest_port: int,
    baseline_fds: int,
) -> List[Dict[str, object]]:
    print("\n=== Escenario 1: Barrido de concurrencia y degradación (1..1000 clientes) ===")
    rows: List[Dict[str, object]] = []

    for n in CONCURRENCY_LEVELS:
        nbytes = bytes_for_concurrency(n)
        mon = ProcMonitor(proxy.pid, interval=0.015)
        mon.start()
        t_start = time.perf_counter()
        results = await asyncio.gather(
            *(
                run_download_client(socks_host, socks_port, socks_host, dest_port, nbytes)
                for _ in range(n)
            )
        )
        elapsed_s = time.perf_counter() - t_start
        peak_fds, peak_rss_mib = mon.stop()

        ok_results = [r for r in results if r[0]]
        errors = [r[2] for r in results if not r[0]]
        success_rate = (len(ok_results) / n) * 100.0
        latencies = [r[1] for r in ok_results]

        total_mib = (len(ok_results) * nbytes) / (1024.0 * 1024.0)
        agg_mibs = total_mib / elapsed_s if elapsed_s > 0 else 0.0
        per_client_mibs = agg_mibs / n if n > 0 else 0.0

        p50 = percentile(latencies, 50)
        p95 = percentile(latencies, 95)
        p99 = percentile(latencies, 99)

        final_fds, metrics = await wait_clean_state(proxy, mng_host, mng_port, baseline_fds)

        print(
            f"  N={n:4d} ({nbytes // (1024 * 1024):2d} MiB/cli) | "
            f"ok={success_rate:5.1f}% | FDs={peak_fds:4d} (final={final_fds}) | "
            f"t={elapsed_s:5.2f}s | agg={agg_mibs:7.2f} MiB/s | cli={per_client_mibs:6.2f} MiB/s | "
            f"lat p50/p95/p99={p50:6.1f}/{p95:6.1f}/{p99:6.1f} ms | RSS={peak_rss_mib:5.2f} MiB"
        )

        assert not errors, f"Errores en N={n} ({len(errors)}/{n}): ejemplo={errors[:3]}"
        assert metrics["current_connections"] == 0, (
            f"current_connections != 0 tras N={n}: {metrics}"
        )
        assert final_fds <= baseline_fds, (
            f"Posible leak de FDs tras N={n}: baseline={baseline_fds}, final={final_fds}"
        )
        assert metrics["log_lines_dropped"] == 0, (
            f"Se perdieron líneas de access log en N={n}: {metrics['log_lines_dropped']}"
        )
        if n >= 750:
            assert peak_fds > 1024, (
                f"Se esperaba superar FD_SETSIZE=1024 en N={n}, pero peak_fds={peak_fds}"
            )

        rows.append(
            {
                "concurrency": n,
                "bytes_per_client": nbytes,
                "success_rate_pct": round(success_rate, 2),
                "peak_fds": peak_fds,
                "baseline_fds": baseline_fds,
                "final_fds": final_fds,
                "total_time_s": round(elapsed_s, 4),
                "agg_throughput_mibs": round(agg_mibs, 2),
                "per_client_throughput_mibs": round(per_client_mibs, 3),
                "lat_p50_ms": round(p50, 2),
                "lat_p95_ms": round(p95, 2),
                "lat_p99_ms": round(p99, 2),
                "peak_rss_mib": round(peak_rss_mib, 2),
            }
        )

    print("[OK] Escenario 1 completado: 100% éxito hasta 1000 clientes, >1024 FDs activos y 0 leaks.")
    return rows


async def scenario_2_bufsize_impact(
    proxy: AsyncProxyServer,
    socks_host: str,
    socks_port: int,
    mng_host: str,
    mng_port: int,
    dest_port: int,
    baseline_fds: int,
) -> List[Dict[str, object]]:
    print("\n=== Escenario 2: Impacto de io_buffer_size en tiempo de ejecución ===")
    rows: List[Dict[str, object]] = []
    workloads = [
        ("single_64m", 1, 64 * 1024 * 1024),
        ("conc_100", 100, 1 * 1024 * 1024),
    ]

    for bufsize in BUFSIZE_VALUES:
        rc, _, err, _ = await run_ctl_async(
            mng_host, mng_port, ["config", "set", "bufsize", str(bufsize)]
        )
        assert rc == 0, f"Error configurando bufsize={bufsize}: {err}"
        rc, out, err, _ = await run_ctl_async(mng_host, mng_port, ["config", "get"])
        assert rc == 0, err
        cfg = parse_kv(out)
        assert cfg.get("io_buffer_size") == str(bufsize), f"Config inesperada: {cfg}"

        for label, clients, nbytes in workloads:
            mon = ProcMonitor(proxy.pid, interval=0.015)
            mon.start()
            t0 = time.perf_counter()
            results = await asyncio.gather(
                *(
                    run_download_client(socks_host, socks_port, socks_host, dest_port, nbytes)
                    for _ in range(clients)
                )
            )
            elapsed_s = time.perf_counter() - t0
            peak_fds, peak_rss_mib = mon.stop()

            ok_count = sum(1 for r in results if r[0])
            errors = [r[2] for r in results if not r[0]]
            assert not errors, f"Errores en bufsize={bufsize}, {label}: {errors[:3]}"

            total_mib = (ok_count * nbytes) / (1024.0 * 1024.0)
            agg_mibs = total_mib / elapsed_s if elapsed_s > 0 else 0.0
            per_cli_mibs = agg_mibs / clients

            final_fds, metrics = await wait_clean_state(proxy, mng_host, mng_port, baseline_fds)
            assert metrics["current_connections"] == 0
            assert final_fds <= baseline_fds

            print(
                f"  bufsize={bufsize:5d} B | {label:10s} | "
                f"t={elapsed_s:5.2f}s | agg={agg_mibs:7.2f} MiB/s | "
                f"cli={per_cli_mibs:6.2f} MiB/s | FDs={peak_fds:3d} | RSS={peak_rss_mib:5.2f} MiB"
            )
            rows.append(
                {
                    "workload": label,
                    "bufsize_bytes": bufsize,
                    "clients": clients,
                    "bytes_per_client": nbytes,
                    "success_rate_pct": round((ok_count / clients) * 100.0, 2),
                    "total_time_s": round(elapsed_s, 4),
                    "agg_throughput_mibs": round(agg_mibs, 2),
                    "per_client_throughput_mibs": round(per_cli_mibs, 3),
                    "peak_fds": peak_fds,
                    "peak_rss_mib": round(peak_rss_mib, 2),
                }
            )

    # Restaurar tamaño de buffer por defecto (16384 B)
    rc, _, err, _ = await run_ctl_async(mng_host, mng_port, ["config", "set", "bufsize", "16384"])
    assert rc == 0, err
    print("[OK] Escenario 2 completado: cambios de bufsize en caliente verificados.")
    return rows


async def scenario_3_concurrent_mgmt(
    proxy: AsyncProxyServer,
    socks_host: str,
    socks_port: int,
    mng_host: str,
    mng_port: int,
    dest_port: int,
    baseline_fds: int,
) -> Dict[str, object]:
    n_clients = 500
    n_rounds = 10
    print(f"\n=== Escenario 3: Gestión concurrente bajo carga pesada ({n_clients} clientes activos) ===")

    ready_count = 0
    all_ready = asyncio.Event()
    stop_event = asyncio.Event()
    total_bytes_verified = 0
    worker_errors: List[str] = []

    async def stream_worker(idx: int) -> None:
        nonlocal ready_count, total_bytes_verified
        writer: Optional[asyncio.StreamWriter] = None
        try:
            reader, writer = await socks5_handshake(socks_host, socks_port, socks_host, dest_port)
            # Pedir stream continuo en bloques de 4 KiB
            writer.write(b"S" + struct.pack("!Q", 4096))
            await writer.drain()

            offset = 0
            signaled = False
            while not stop_event.is_set():
                try:
                    chunk = await asyncio.wait_for(reader.read(32768), timeout=1.0)
                except asyncio.TimeoutError:
                    if stop_event.is_set():
                        break
                    continue
                if not chunk:
                    if not stop_event.is_set():
                        raise EOFError(f"Stream {idx} cerró inesperadamente antes de stop_event")
                    break
                verify_pattern_chunk(chunk, offset)
                offset += len(chunk)
                total_bytes_verified += len(chunk)
                if not signaled:
                    signaled = True
                    ready_count += 1
                    if ready_count >= n_clients:
                        all_ready.set()
        except Exception as exc:
            worker_errors.append(f"worker {idx}: {type(exc).__name__}: {exc}")
            # Desbloquear espera si hubiera fallo para no colgar hasta timeout
            if not all_ready.is_set() and (ready_count + len(worker_errors)) >= n_clients:
                all_ready.set()
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    mon = ProcMonitor(proxy.pid, interval=0.02)
    mon.start()
    workers = [asyncio.create_task(stream_worker(i)) for i in range(n_clients)]

    lat_metrics_ms: List[float] = []
    lat_add_ms: List[float] = []
    lat_list_ms: List[float] = []
    lat_del_ms: List[float] = []
    observed_conns: List[int] = []
    observed_bytes: List[int] = []

    try:
        # Sincronizar que los 500 túneles estén establecidos y recibiendo datos antes de consultar socks5ctl
        await asyncio.wait_for(all_ready.wait(), timeout=30.0)
        assert not worker_errors, f"Fallos arrancando los {n_clients} túneles: {worker_errors[:5]}"
        assert ready_count == n_clients, f"Solo {ready_count}/{n_clients} túneles listos"

        for i in range(n_rounds):
            uname = f"mgmt_load_{i}"
            upass = f"pass_{i}"

            m, dt_m = await get_metrics_async(mng_host, mng_port)
            lat_metrics_ms.append(dt_m)
            observed_conns.append(m["current_connections"])
            observed_bytes.append(m["bytes_transferred"])
            assert m["current_connections"] == n_clients, (
                f"Ronda {i}: esperaba current_connections=={n_clients}, obtuve {m['current_connections']}"
            )

            rc, _, err, dt_a = await run_ctl_async(mng_host, mng_port, ["users", "add", uname, upass])
            assert rc == 0, f"users add falló en ronda {i}: {err}"
            lat_add_ms.append(dt_a)

            rc, out, err, dt_l = await run_ctl_async(mng_host, mng_port, ["users", "list"])
            assert rc == 0, f"users list falló en ronda {i}: {err}"
            assert uname in out.splitlines(), f"Usuario {uname} ausente en users list"
            lat_list_ms.append(dt_l)

            rc, _, err, dt_d = await run_ctl_async(mng_host, mng_port, ["users", "del", uname])
            assert rc == 0, f"users del falló en ronda {i}: {err}"
            lat_del_ms.append(dt_d)

        # Verificar que el tráfico realmente fluyó durante las rondas de gestión
        assert observed_bytes[-1] > observed_bytes[0], (
            f"bytes_transferred no creció bajo carga: {observed_bytes[0]} -> {observed_bytes[-1]}"
        )
    finally:
        stop_event.set()
        await asyncio.gather(*workers, return_exceptions=True)

    peak_fds, peak_rss_mib = mon.stop()
    assert not worker_errors, f"Errores en workers de carga: {worker_errors[:5]}"

    final_fds, metrics_after = await wait_clean_state(proxy, mng_host, mng_port, baseline_fds)
    assert metrics_after["current_connections"] == 0
    assert final_fds <= baseline_fds

    all_lat = lat_metrics_ms + lat_add_ms + lat_list_ms + lat_del_ms
    summary = {
        "active_clients": n_clients,
        "rounds": n_rounds,
        "total_ctl_commands": len(all_lat),
        "observed_current_connections_min": min(observed_conns),
        "observed_current_connections_max": max(observed_conns),
        "bytes_transferred_delta_mib": round(
            (observed_bytes[-1] - observed_bytes[0]) / (1024.0 * 1024.0), 2
        ),
        "total_bytes_verified_mib": round(total_bytes_verified / (1024.0 * 1024.0), 2),
        "ctl_lat_min_ms": round(min(all_lat), 2),
        "ctl_lat_p50_ms": round(percentile(all_lat, 50), 2),
        "ctl_lat_p95_ms": round(percentile(all_lat, 95), 2),
        "ctl_lat_max_ms": round(max(all_lat), 2),
        "metrics_lat_p50_ms": round(percentile(lat_metrics_ms, 50), 2),
        "peak_fds": peak_fds,
        "peak_rss_mib": round(peak_rss_mib, 2),
    }

    print(
        f"  current_connections={summary['observed_current_connections_min']}..{summary['observed_current_connections_max']} | "
        f"tráfico verificado={summary['total_bytes_verified_mib']} MiB | "
        f"delta metrics={summary['bytes_transferred_delta_mib']} MiB | "
        f"FDs pico={peak_fds} | RSS pico={peak_rss_mib:.2f} MiB"
    )
    print(
        f"  latencia socks5ctl ({summary['total_ctl_commands']} cmds): "
        f"min={summary['ctl_lat_min_ms']} ms | p50={summary['ctl_lat_p50_ms']} ms | "
        f"p95={summary['ctl_lat_p95_ms']} ms | max={summary['ctl_lat_max_ms']} ms"
    )
    print("[OK] Escenario 3 completado: gestión responsiva y exacta bajo 500 clientes activos.")
    return summary


async def scenario_4_emfile_resilience(dest_port: int) -> Dict[str, object]:
    nofile_limit = 64
    active_tunnels_target = 24
    raw_filler_count = 30
    print(f"\n=== Escenario 4: Resiliencia ante agotamiento de FDs (EMFILE, RLIMIT_NOFILE={nofile_limit}) ===")

    host = "127.0.0.1"
    socks_port = find_free_port(host)
    mng_port = find_free_port(host)

    def set_low_nofile() -> None:
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile_limit, nofile_limit))

    emfile_proxy = AsyncProxyServer(
        [
            "-l", host, "-p", str(socks_port),
            "-L", host, "-P", str(mng_port),
            "-u", f"{SOCKS_USER}:{SOCKS_PASS}",
        ],
        preexec_fn=set_low_nofile,
    )
    await emfile_proxy.start(host, mng_port)

    tunnels: List[Tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
    fillers: List[Tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []

    try:
        baseline_fds = count_proc_fds(emfile_proxy.pid)
        # 1. Establecer 24 túneles SOCKSv5 activos en modo Echo (48 FDs + ~6 base = ~54 FDs)
        for i in range(active_tunnels_target):
            r, w = await socks5_handshake(host, socks_port, host, dest_port)
            w.write(b"E" + struct.pack("!Q", 0))
            await w.drain()
            probe = f"INIT-{i:02d}".encode("ascii")
            w.write(probe)
            await w.drain()
            echoed = await asyncio.wait_for(r.readexactly(len(probe)), timeout=5.0)
            assert echoed == probe, f"Echo inicial falló en túnel {i}"
            tunnels.append((r, w))

        fds_after_tunnels = count_proc_fds(emfile_proxy.pid)

        # 2. Abrir conexiones TCP crudas SIN completar handshake para llenar hasta 64 FDs y forzar EMFILE en accept()
        for _ in range(raw_filler_count):
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(host, socks_port), timeout=2.0)
                fillers.append((r, w))
            except OSError:
                pass

        await asyncio.sleep(0.25)
        fds_saturated = count_proc_fds(emfile_proxy.pid)

        # Contar cuántas conexiones filler fueron drenadas/cerradas por idle_fd ante EMFILE
        drained_count = 0
        kept_fillers: List[Tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        for r, w in fillers:
            try:
                data = await asyncio.wait_for(r.read(1), timeout=0.01)
                if data == b"":
                    drained_count += 1
                    w.close()
                    try:
                        await w.wait_closed()
                    except Exception:
                        pass
                else:
                    kept_fillers.append((r, w))
            except asyncio.TimeoutError:
                # Sigue abierta en HELLO_READ ocupando un FD en socks5d
                kept_fillers.append((r, w))
            except OSError:
                drained_count += 1
                w.close()
        fillers = kept_fillers

        assert fds_saturated >= nofile_limit - 1, (
            f"No se alcanzó saturación de FDs: fds={fds_saturated}, limite={nofile_limit}"
        )
        assert drained_count > 0, (
            f"No se observaron conexiones descartadas por EMFILE (fds={fds_saturated}, kept={len(fillers)})"
        )

        # 3(a). Verificar que los túneles ya establecidos siguen transfiriendo datos normalmente bajo EMFILE
        payload = PATTERN_BLOCK[:8192]
        for idx, (r, w) in enumerate(tunnels):
            w.write(payload)
            await w.drain()
            got = await asyncio.wait_for(r.readexactly(len(payload)), timeout=5.0)
            assert got == payload, f"Corrupción en túnel {idx} durante saturación EMFILE"

        # 3(b). Medir uso de CPU durante ~1 segundo manteniendo saturación y disparando intentos EMFILE adicionales
        clk_tck = os.sysconf("SC_CLK_TCK")
        ticks_before = read_proc_cpu_ticks(emfile_proxy.pid)
        t_wall_0 = time.perf_counter()

        # Disparar 5 intentos adicionales espaciados durante la ventana de 1 s para confirmar que
        # el drenado vía idle_fd no deja ningún busy-loop en ppoll()
        for _ in range(5):
            await asyncio.sleep(0.2)
            try:
                tr, tw = await asyncio.wait_for(asyncio.open_connection(host, socks_port), timeout=0.5)
                try:
                    await asyncio.wait_for(tr.read(1), timeout=0.1)
                except (asyncio.TimeoutError, OSError):
                    pass
                tw.close()
                try:
                    await tw.wait_closed()
                except Exception:
                    pass
            except OSError:
                pass

        wall_dt = time.perf_counter() - t_wall_0
        ticks_after = read_proc_cpu_ticks(emfile_proxy.pid)
        cpu_seconds = (ticks_after - ticks_before) / float(clk_tck)
        cpu_pct = (cpu_seconds / wall_dt) * 100.0 if wall_dt > 0 else 0.0

        assert cpu_pct < 25.0, (
            f"Posible busy-loop ante EMFILE: CPU={cpu_pct:.1f}% en {wall_dt:.2f}s"
        )

        # 3(c). Cerrar conexiones saturantes y existentes; verificar recuperación limpia
        for _, w in fillers:
            w.close()
        for _, w in fillers:
            try:
                await w.wait_closed()
            except Exception:
                pass
        fillers.clear()

        for _, w in tunnels:
            w.close()
        for _, w in tunnels:
            try:
                await w.wait_closed()
            except Exception:
                pass
        tunnels.clear()

        deadline = time.monotonic() + 4.0
        fds_after_close = count_proc_fds(emfile_proxy.pid)
        while fds_after_close > baseline_fds and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
            fds_after_close = count_proc_fds(emfile_proxy.pid)

        assert fds_after_close <= baseline_fds, (
            f"FDs no volvieron al baseline tras cerrar en EMFILE: base={baseline_fds}, actual={fds_after_close}"
        )

        # Abrir 5 nuevos clientes SOCKSv5 tras la recuperación y verificar transferencia completa
        recovery_ok = 0
        for _ in range(5):
            ok, _, err = await run_download_client(host, socks_port, host, dest_port, 65536)
            assert ok, f"Fallo en recuperación post-EMFILE: {err}"
            recovery_ok += 1

        summary = {
            "nofile_limit": nofile_limit,
            "baseline_fds": baseline_fds,
            "active_tunnels": active_tunnels_target,
            "fds_after_tunnels": fds_after_tunnels,
            "fds_saturated": fds_saturated,
            "emfile_drained_connections": drained_count,
            "cpu_pct_under_emfile": round(cpu_pct, 2),
            "cpu_window_s": round(wall_dt, 2),
            "fds_after_close": fds_after_close,
            "recovery_clients_ok": recovery_ok,
        }
        print(
            f"  baseline={baseline_fds} FDs | con {active_tunnels_target} túneles={fds_after_tunnels} FDs | "
            f"saturado={fds_saturated}/{nofile_limit} FDs | drenadas por EMFILE={drained_count} | "
            f"CPU={cpu_pct:.2f}% ({wall_dt:.2f}s) | post-cierre={fds_after_close} FDs | "
            f"recuperación={recovery_ok}/5 OK"
        )
        print("[OK] Escenario 4 completado: sin busy-loop, túneles intactos y recuperación total.")
        return summary
    finally:
        for _, w in fillers + tunnels:
            w.close()
        await emfile_proxy.stop(check_rc=True)


def collect_env_info(
    initial_nofile: Tuple[int, int],
    effective_nofile: Tuple[int, int],
    mgmt_summary: Dict[str, object],
    emfile_summary: Dict[str, object],
) -> str:
    cpu_model = "unknown"
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass

    mem_total_gib = "unknown"
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    mem_total_gib = f"{kb / (1024.0 * 1024.0):.2f} GiB ({kb} kB)"
                    break
    except OSError:
        pass

    gcc_ver = subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0]
    os_pretty = platform.platform()
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    os_pretty = line.split("=", 1)[1].strip().strip('"')
                    break
    except OSError:
        pass

    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "=== Entorno de ejecución (Hito 5) ===",
        f"Timestamp UTC: {ts}",
        f"OS: {os_pretty}",
        f"Kernel: {platform.uname().system} {platform.uname().release} {platform.uname().version} ({platform.machine()})",
        f"CPU: {cpu_model}",
        f"CPU cores: {os.cpu_count()}",
        f"RAM total: {mem_total_gib}",
        f"GCC: {gcc_ver}",
        f"Python: {platform.python_version()}",
        f"RLIMIT_NOFILE inicial (soft/hard): {initial_nofile[0]} / {initial_nofile[1]}",
        f"RLIMIT_NOFILE efectivo (soft/hard): {effective_nofile[0]} / {effective_nofile[1]}",
        f"SOMAXCONN: {socket.SOMAXCONN}",
        "",
        "=== Resumen Escenario 3 (Gestión bajo 500 clientes activos) ===",
    ]
    for k, v in mgmt_summary.items():
        lines.append(f"{k}: {v}")
    lines.append("")
    lines.append("=== Resumen Escenario 4 (Resiliencia EMFILE) ===")
    for k, v in emfile_summary.items():
        lines.append(f"{k}: {v}")
    lines.append("")
    return "\n".join(lines)


def write_csv(path: str, rows: List[Dict[str, object]]) -> None:
    assert rows, f"No hay filas para exportar en {path}"
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def configure_nofile() -> Tuple[Tuple[int, int], Tuple[int, int]]:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    initial = (soft, hard)
    if soft < TARGET_NOFILE:
        target = TARGET_NOFILE if hard == resource.RLIM_INFINITY else min(hard, TARGET_NOFILE)
        if target > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    effective = resource.getrlimit(resource.RLIMIT_NOFILE)
    print(
        f"RLIMIT_NOFILE: inicial=({initial[0]}, {initial[1]}) -> "
        f"efectivo=({effective[0]}, {effective[1]})"
    )
    assert effective[0] >= 4096, (
        f"RLIMIT_NOFILE efectivo ({effective[0]}) insuficiente para 1000 clientes simultáneos (mínimo 4096)"
    )
    return initial, effective


async def main_async() -> None:
    for binary in (SERVER_BIN, CTL_BIN):
        if not os.path.exists(binary):
            print(f"ERROR: No se encontró {binary}. Ejecutá 'make' primero.", file=sys.stderr)
            sys.exit(1)

    print("=== Ejecutando suite de estrés y benchmarks Hito 5 ===")
    initial_nofile, effective_nofile = configure_nofile()

    os.makedirs(BENCH_DIR, exist_ok=True)

    host = "127.0.0.1"
    socks_port = find_free_port(host)
    mng_port = find_free_port(host)

    dest = StressDestServer(host=host)
    await dest.start()

    proxy = AsyncProxyServer(
        [
            "-l", host, "-p", str(socks_port),
            "-L", host, "-P", str(mng_port),
            "-u", f"{SOCKS_USER}:{SOCKS_PASS}",
        ]
    )
    await proxy.start(host, mng_port)

    try:
        baseline_fds = count_proc_fds(proxy.pid)
        print(
            f"socks5d PID={proxy.pid} (SOCKS={host}:{socks_port}, MNG={host}:{mng_port}, "
            f"DEST={host}:{dest.port}, baseline_fds={baseline_fds})"
        )

        # Escenario 1: Barrido de concurrencia (1..1000)
        conc_rows = await scenario_1_concurrency_sweep(
            proxy, host, socks_port, host, mng_port, dest.port, baseline_fds
        )

        # Escenario 3: Gestión concurrente bajo 500 clientes activos
        mgmt_summary = await scenario_3_concurrent_mgmt(
            proxy, host, socks_port, host, mng_port, dest.port, baseline_fds
        )
    finally:
        await proxy.stop(check_rc=True)

    # Escenario 2 en instancia limpia (sin reiniciarla entre cambios de bufsize) para
    # medir RSS real de 1/4/16/64 KiB sin memoria retenida en el arena de glibc tras N=1000.
    buf_socks_port = find_free_port(host)
    buf_mng_port = find_free_port(host)
    buf_proxy = AsyncProxyServer(
        [
            "-l", host, "-p", str(buf_socks_port),
            "-L", host, "-P", str(buf_mng_port),
            "-u", f"{SOCKS_USER}:{SOCKS_PASS}",
        ]
    )
    await buf_proxy.start(host, buf_mng_port)
    try:
        buf_baseline_fds = count_proc_fds(buf_proxy.pid)
        buf_rows = await scenario_2_bufsize_impact(
            buf_proxy, host, buf_socks_port, host, buf_mng_port, dest.port, buf_baseline_fds
        )
    finally:
        await buf_proxy.stop(check_rc=True)

    try:
        # Escenario 4: Resiliencia ante EMFILE con instancia dedicada (RLIMIT_NOFILE=64)
        emfile_summary = await scenario_4_emfile_resilience(dest.port)
    finally:
        await dest.close()

    # Escenario 5: Exportación de resultados
    conc_csv = os.path.join(BENCH_DIR, "concurrency.csv")
    buf_csv = os.path.join(BENCH_DIR, "bufsize.csv")
    env_txt = os.path.join(BENCH_DIR, "env_info.txt")

    write_csv(conc_csv, conc_rows)
    write_csv(buf_csv, buf_rows)
    with open(env_txt, "w", encoding="utf-8") as f:
        f.write(collect_env_info(initial_nofile, effective_nofile, mgmt_summary, emfile_summary))

    print("\n=== Escenario 5: Resultados exportados ===")
    print(f"  - {conc_csv}")
    print(f"  - {buf_csv}")
    print(f"  - {env_txt}")
    print("\nTodos los escenarios de estrés del Hito 5 finalizaron correctamente.")


def main() -> None:
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
