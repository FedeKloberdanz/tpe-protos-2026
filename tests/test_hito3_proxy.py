#!/usr/bin/env python3
"""
Pruebas de integración de Hito 3 para socks5d:
- CONNECT IPv4, IPv6 (::1) y FQDN (localhost) con verificación de BND.ADDR/BND.PORT
- Fallback multi-IP (si el entorno tiene un nombre con múltiples familias)
- Códigos REP: 0x05 (connection refused), 0x07 (BIND/UDP), 0x08 (ATYP), 0x01 (RSV)
- Request enviado de a 1 byte por vez y pipelining HELLO + AUTH + REQUEST + datos
- Transferencia de 16 MiB (download y full-duplex echo) con integridad SHA-256
- Half-close (shutdown SHUT_WR del cliente y recepción completa de la respuesta)
- Concurrencia (100 clientes simultáneos)
- Desconexiones abruptas (RST) en todos los estados + verificación de 0 leaks de FDs
- Formato del access log en stdout (con usuario y sin usuario `user=-`) y resiliencia ante EPIPE en stdout
- Modo opcional SOCKS5D_VALGRIND=1 para validar 0 errores y 0 leaks definitivos
"""

import concurrent.futures
import hashlib
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_BIN = os.path.join(REPO_ROOT, "socks5d")
USE_VALGRIND = os.environ.get("SOCKS5D_VALGRIND", "0") == "1"

SOCK_TIMEOUT = 20.0 if USE_VALGRIND else 8.0
BYTE_DELAY = 0.005

ACCESS_LINE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z "
    r"ACCESS user=(?P<user>\S+) client=(?P<client>\S+) "
    r"dest=(?P<dest>\S+) status=(?P<status>0x[0-9a-f]{2})$"
)


def find_free_port(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def build_auth(user: str, passwd: str) -> bytes:
    u = user.encode("utf-8")
    p = passwd.encode("utf-8")
    return bytes([0x01, len(u)]) + u + bytes([len(p)]) + p


def build_req_ipv4(ip: str, port: int, cmd: int = 0x01, rsv: int = 0x00) -> bytes:
    return bytes([0x05, cmd, rsv, 0x01]) + socket.inet_pton(socket.AF_INET, ip) + struct.pack("!H", port)


def build_req_ipv6(ip: str, port: int, cmd: int = 0x01) -> bytes:
    return bytes([0x05, cmd, 0x00, 0x04]) + socket.inet_pton(socket.AF_INET6, ip) + struct.pack("!H", port)


def build_req_fqdn(host: str, port: int, cmd: int = 0x01) -> bytes:
    h = host.encode("utf-8")
    return bytes([0x05, cmd, 0x00, 0x03, len(h)]) + h + struct.pack("!H", port)


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def recv_socks_reply(sock):
    """Lee una respuesta SOCKSv5 completa y retorna (ver, rep, rsv, atyp, bnd_addr_str, bnd_port)."""
    hdr = recv_exact(sock, 4)
    assert len(hdr) == 4, f"Cabecera de respuesta truncada: {hdr!r}"
    ver, rep, rsv, atyp = hdr
    assert ver == 0x05, f"VER inválido en respuesta: {ver:#x}"
    assert rsv == 0x00, f"RSV inválido en respuesta: {rsv:#x}"
    if atyp == 0x01:
        raw_addr = recv_exact(sock, 4)
        assert len(raw_addr) == 4
        addr_str = socket.inet_ntop(socket.AF_INET, raw_addr)
    elif atyp == 0x04:
        raw_addr = recv_exact(sock, 16)
        assert len(raw_addr) == 16
        addr_str = socket.inet_ntop(socket.AF_INET6, raw_addr)
    elif atyp == 0x03:
        ln = recv_exact(sock, 1)
        assert len(ln) == 1
        raw_addr = recv_exact(sock, ln[0])
        assert len(raw_addr) == ln[0]
        addr_str = raw_addr.decode("latin1")
    else:
        raise AssertionError(f"ATYP inesperado en respuesta: {atyp:#x}")
    raw_port = recv_exact(sock, 2)
    assert len(raw_port) == 2
    bnd_port = struct.unpack("!H", raw_port)[0]
    return ver, rep, rsv, atyp, addr_str, bnd_port


def expect_eof(sock):
    extra = sock.recv(64)
    assert extra == b"", f"Se esperaba EOF, pero llegaron bytes extra: {extra!r}"


def connect_nodelay(host, port, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(SOCK_TIMEOUT)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((host, port))
    return s


def socks_handshake_auth(sock, user="alice", passwd="secret"):
    sock.sendall(b"\x05\x01\x02")
    assert recv_exact(sock, 2) == b"\x05\x02"
    sock.sendall(build_auth(user, passwd))
    assert recv_exact(sock, 2) == b"\x01\x00"


def set_rst_on_close(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


class ManagedProxy:
    """Ejecuta socks5d drenando stdout continuamente en un hilo para capturar el access log."""

    def __init__(self, args, host="127.0.0.1", port=None, family=socket.AF_INET, close_stdout=False):
        self.args = args
        self.host = host
        self.port = port
        self.family = family
        self.close_stdout = close_stdout
        self.proc = None
        self.lines = []
        self.stderr_text = ""
        self._lock = threading.Lock()
        self._stdout_thread = None
        self._stderr_thread = None

    def start(self):
        cmd = [SERVER_BIN] + self.args
        if USE_VALGRIND:
            cmd = [
                "valgrind",
                "--leak-check=full",
                "--show-leak-kinds=definite",
                "--errors-for-leak-kinds=definite",
                "--error-exitcode=99",
            ] + cmd

        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        if self.close_stdout:
            # Leer la línea inicial "Listening on TCP ..." y cerrar el extremo lector
            self.proc.stdout.readline()
            self.proc.stdout.close()
        else:
            self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
            self._stdout_thread.start()

        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

        deadline = time.monotonic() + (15.0 if USE_VALGRIND else 4.0)
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._join_threads()
                raise RuntimeError(
                    f"socks5d terminó prematuramente (rc={self.proc.returncode}):\n"
                    f"stdout: {self.get_lines()}\nstderr: {self.stderr_text}"
                )
            try:
                with socket.socket(self.family, socket.SOCK_STREAM) as probe:
                    probe.settimeout(0.3)
                    probe.connect((self.host, self.port))
                    return
            except OSError:
                time.sleep(0.05)

        self.proc.kill()
        self.proc.wait()
        self._join_threads()
        raise RuntimeError(f"Timeout esperando a socks5d en {self.host}:{self.port}\nstderr: {self.stderr_text}")

    def _drain_stdout(self):
        try:
            for line in self.proc.stdout:
                with self._lock:
                    self.lines.append(line.rstrip("\r\n"))
        except ValueError:
            pass

    def _drain_stderr(self):
        try:
            self.stderr_text = self.proc.stderr.read()
        except ValueError:
            pass

    def _join_threads(self):
        if self._stdout_thread is not None:
            self._stdout_thread.join(timeout=3.0)
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=3.0)

    def get_lines(self):
        with self._lock:
            return list(self.lines)

    def fd_count(self):
        return len(os.listdir(f"/proc/{self.proc.pid}/fd"))

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=15.0 if USE_VALGRIND else 5.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            self._join_threads()
            raise AssertionError(f"socks5d no terminó con SIGTERM.\nstderr: {self.stderr_text}")
        self._join_threads()
        assert rc == 0, f"Esperaba rc=0 al recibir SIGTERM, obtuve {rc}.\nstderr:\n{self.stderr_text}"


class ThreadedTCPTarget:
    """Servidor TCP local reutilizable para echo / collector / download."""

    def __init__(self, handler_fn, host="127.0.0.1", family=socket.AF_INET):
        self.handler_fn = handler_fn
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(256)
        self.sock.settimeout(0.2)
        self.host = host
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._run_conn, args=(conn,), daemon=True)
            t.start()

    def _run_conn(self, conn):
        try:
            conn.settimeout(SOCK_TIMEOUT)
            self.handler_fn(conn)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def echo_handler(conn):
    while True:
        data = conn.recv(65536)
        if not data:
            break
        conn.sendall(data)
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        pass


DOWNLOAD_SIZE = 16 * 1024 * 1024  # 16 MiB
HALFCLOSE_UP_SIZE = 4 * 1024 * 1024  # 4 MiB
HALFCLOSE_DOWN_SIZE = 1 * 1024 * 1024  # 1 MiB


def deterministic_chunk(seed: int, size: int) -> bytes:
    # Bloque pseudoaleatorio rápido y reproducible
    block = hashlib.sha256(str(seed).encode()).digest()
    rep = (size + len(block) - 1) // len(block)
    return (block * rep)[:size]


DOWNLOAD_BLOCK = deterministic_chunk(42, 65536)
HALFCLOSE_DOWN_BLOCK = deterministic_chunk(99, 65536)


def download_handler(conn):
    remaining = DOWNLOAD_SIZE
    while remaining > 0:
        n = min(remaining, len(DOWNLOAD_BLOCK))
        conn.sendall(DOWNLOAD_BLOCK[:n])
        remaining -= n
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def collector_handler(conn):
    """Lee hasta EOF del cliente, luego envía SHA-256(recibido) + 1 MiB y cierra."""
    h = hashlib.sha256()
    while True:
        data = conn.recv(65536)
        if not data:
            break
        h.update(data)
    conn.sendall(h.digest())
    remaining = HALFCLOSE_DOWN_SIZE
    while remaining > 0:
        n = min(remaining, len(HALFCLOSE_DOWN_BLOCK))
        conn.sendall(HALFCLOSE_DOWN_BLOCK[:n])
        remaining -= n
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def find_dual_stack_hostname():
    """Retorna un hostname que resuelva a IPv4 e IPv6 simultáneamente, o None."""
    for candidate in ("localhost",):
        try:
            infos = socket.getaddrinfo(candidate, 80, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except OSError:
            continue
        fams = {info[0] for info in infos}
        if socket.AF_INET in fams and socket.AF_INET6 in fams:
            return candidate
    return None


def wait_fd_baseline(proxy, baseline, timeout=2.5):
    deadline = time.monotonic() + timeout
    last = proxy.fd_count()
    while time.monotonic() < deadline:
        last = proxy.fd_count()
        if last <= baseline:
            return last
        time.sleep(0.05)
    return last


def run_main_suite():
    proxy_host = "127.0.0.1"
    proxy_port = find_free_port(socket.AF_INET, proxy_host)

    echo4 = ThreadedTCPTarget(echo_handler, host="127.0.0.1", family=socket.AF_INET)
    down4 = ThreadedTCPTarget(download_handler, host="127.0.0.1", family=socket.AF_INET)
    coll4 = ThreadedTCPTarget(collector_handler, host="127.0.0.1", family=socket.AF_INET)

    echo6 = None
    try:
        echo6 = ThreadedTCPTarget(echo_handler, host="::1", family=socket.AF_INET6)
    except OSError:
        echo6 = None

    proxy = ManagedProxy(
        ["-l", proxy_host, "-p", str(proxy_port), "-u", "alice:secret"],
        host=proxy_host,
        port=proxy_port,
    )
    proxy.start()
    try:
        # Esperar un instante para estabilizar el baseline de FDs tras el probe de start()
        time.sleep(0.1)
        baseline_fds = proxy.fd_count()

        # 1. CONNECT IPv4 + eco + BND real
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", echo4.port))
            _, rep, _, atyp, bnd_addr, bnd_port = recv_socks_reply(s)
            assert rep == 0x00, f"IPv4 CONNECT falló: REP={rep:#x}"
            assert atyp == 0x01 and bnd_addr == "127.0.0.1" and bnd_port != 0, (
                f"BND inválido: atyp={atyp}, {bnd_addr}:{bnd_port}"
            )
            payload = b"hello socks5 ipv4"
            s.sendall(payload)
            assert recv_exact(s, len(payload)) == payload
        print("[OK] 1. CONNECT IPv4 + eco + BND.ADDR/BND.PORT reales")

        # 2. CONNECT IPv6 (::1) + eco
        if echo6 is not None:
            with connect_nodelay(proxy_host, proxy_port) as s:
                socks_handshake_auth(s)
                s.sendall(build_req_ipv6("::1", echo6.port))
                _, rep, _, atyp, bnd_addr, bnd_port = recv_socks_reply(s)
                assert rep == 0x00, f"IPv6 CONNECT falló: REP={rep:#x}"
                assert atyp == 0x04 and bnd_addr == "::1" and bnd_port != 0, (
                    f"BND IPv6 inválido: atyp={atyp}, {bnd_addr}:{bnd_port}"
                )
                payload = b"hello socks5 ipv6"
                s.sendall(payload)
                assert recv_exact(s, len(payload)) == payload
            print("[OK] 2. CONNECT IPv6 (::1) + eco")
        else:
            print("[SKIP] 2. IPv6 loopback (::1) no disponible en este entorno")

        # 3. CONNECT FQDN (localhost)
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_fqdn("localhost", echo4.port))
            _, rep, _, atyp, bnd_addr, bnd_port = recv_socks_reply(s)
            assert rep == 0x00, f"FQDN CONNECT falló: REP={rep:#x}"
            assert atyp in (0x01, 0x04) and bnd_port != 0
            payload = b"hello socks5 fqdn localhost"
            s.sendall(payload)
            assert recv_exact(s, len(payload)) == payload
        print("[OK] 3. CONNECT FQDN (localhost) + eco")

        # 4. Fallback multi-IP (si hay nombre dual-stack disponible)
        dual_name = find_dual_stack_hostname()
        if dual_name is not None and echo6 is not None:
            # Escuchamos solo en IPv4 o solo en IPv6; si DNS devuelve la otra familia primero, hace fallback
            with connect_nodelay(proxy_host, proxy_port) as s:
                socks_handshake_auth(s)
                s.sendall(build_req_fqdn(dual_name, echo4.port))
                _, rep, _, _, _, _ = recv_socks_reply(s)
                assert rep == 0x00
                s.sendall(b"fallback-v4")
                assert recv_exact(s, 11) == b"fallback-v4"
            with connect_nodelay(proxy_host, proxy_port) as s:
                socks_handshake_auth(s)
                s.sendall(build_req_fqdn(dual_name, echo6.port))
                _, rep, _, _, _, _ = recv_socks_reply(s)
                assert rep == 0x00
                s.sendall(b"fallback-v6")
                assert recv_exact(s, 11) == b"fallback-v6"
            print(f"[OK] 4. Fallback multi-IP con '{dual_name}'")
        else:
            print("[SKIP] 4. Fallback multi-IP (el entorno no tiene hostname dual-stack local)")

        # 5. Puerto cerrado -> REP=0x05 + BND 0.0.0.0:0 + EOF
        closed_port = find_free_port(socket.AF_INET, "127.0.0.1")
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", closed_port))
            _, rep, _, atyp, bnd_addr, bnd_port = recv_socks_reply(s)
            assert rep == 0x05, f"Esperaba REP=0x05, obtuve {rep:#x}"
            assert atyp == 0x01 and bnd_addr == "0.0.0.0" and bnd_port == 0
            expect_eof(s)
        print("[OK] 5. Puerto cerrado -> REP=0x05 + 0.0.0.0:0 + EOF")

        # 6. Comando no soportado (BIND -> 0x07), ATYP inválido (0x02 -> 0x08), RSV!=0 (-> 0x01)
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", echo4.port, cmd=0x02))
            _, rep, _, atyp, bnd_addr, bnd_port = recv_socks_reply(s)
            assert rep == 0x07, f"BIND debió devolver 0x07, obtuve {rep:#x}"
            assert atyp == 0x01 and bnd_addr == "0.0.0.0" and bnd_port == 0
            expect_eof(s)
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(b"\x05\x01\x00\x02\x01\x02\x03\x04\x00\x50")
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x08, f"ATYP 0x02 debió devolver 0x08, obtuve {rep:#x}"
            expect_eof(s)
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", echo4.port, rsv=0x01))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x01, f"RSV!=0 debió devolver 0x01, obtuve {rep:#x}"
            expect_eof(s)
        print("[OK] 6. Errores de protocolo: BIND->0x07, ATYP->0x08, RSV!=0->0x01")

        # 7. Request enviado de a 1 byte por vez
        with connect_nodelay(proxy_host, proxy_port) as s:
            for b in b"\x05\x01\x02":
                s.sendall(bytes([b]))
                time.sleep(BYTE_DELAY)
            assert recv_exact(s, 2) == b"\x05\x02"
            for b in build_auth("alice", "secret"):
                s.sendall(bytes([b]))
                time.sleep(BYTE_DELAY)
            assert recv_exact(s, 2) == b"\x01\x00"
            for b in build_req_fqdn("localhost", echo4.port):
                s.sendall(bytes([b]))
                time.sleep(BYTE_DELAY)
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00
            msg = b"byte-by-byte-request-ok"
            for b in msg:
                s.sendall(bytes([b]))
                time.sleep(0.002)
            assert recv_exact(s, len(msg)) == msg
        print("[OK] 7. HELLO + AUTH + REQUEST + datos enviados de a 1 byte")

        # 8. Pipelining completo: HELLO + AUTH + REQUEST + datos en un único envío
        with connect_nodelay(proxy_host, proxy_port) as s:
            payload = b"PIPELINED-DATA-PAYLOAD-1234567890"
            blob = (
                b"\x05\x01\x02"
                + build_auth("alice", "secret")
                + build_req_ipv4("127.0.0.1", echo4.port)
                + payload
            )
            s.sendall(blob)
            assert recv_exact(s, 2) == b"\x05\x02"
            assert recv_exact(s, 2) == b"\x01\x00"
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00
            assert recv_exact(s, len(payload)) == payload
        print("[OK] 8. Pipelining completo HELLO + AUTH + REQUEST + datos")

        # 9a. Transferencia grande: 16 MiB download verificando SHA-256
        expected_dl = hashlib.sha256()
        rem = DOWNLOAD_SIZE
        while rem > 0:
            n = min(rem, len(DOWNLOAD_BLOCK))
            expected_dl.update(DOWNLOAD_BLOCK[:n])
            rem -= n

        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", down4.port))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00
            got_hash = hashlib.sha256()
            got_bytes = 0
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                got_hash.update(chunk)
                got_bytes += len(chunk)
            assert got_bytes == DOWNLOAD_SIZE, f"Recibidos {got_bytes} != {DOWNLOAD_SIZE}"
            assert got_hash.digest() == expected_dl.digest(), "SHA-256 download 16 MiB no coincide"

        # 9b. Transferencia grande full-duplex: 16 MiB ida y vuelta por eco (ejerce backpressure)
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", echo4.port))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00

            send_err = []

            def writer():
                try:
                    rem_w = DOWNLOAD_SIZE
                    while rem_w > 0:
                        n = min(rem_w, len(DOWNLOAD_BLOCK))
                        s.sendall(DOWNLOAD_BLOCK[:n])
                        rem_w -= n
                    s.shutdown(socket.SHUT_WR)
                except Exception as exc:
                    send_err.append(exc)

            wt = threading.Thread(target=writer)
            wt.start()

            echo_hash = hashlib.sha256()
            echo_bytes = 0
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                echo_hash.update(chunk)
                echo_bytes += len(chunk)
            wt.join(timeout=SOCK_TIMEOUT)
            assert not send_err, f"Error enviando en echo 16 MiB: {send_err[0]}"
            assert echo_bytes == DOWNLOAD_SIZE, f"Echo recibió {echo_bytes} != {DOWNLOAD_SIZE}"
            assert echo_hash.digest() == expected_dl.digest(), "SHA-256 echo 16 MiB no coincide"
        print("[OK] 9. Transferencia 16 MiB (download + echo full-duplex) SHA-256 verificado")

        # 10. Half-close: cliente envía 4 MiB, shutdown(SHUT_WR) y recibe SHA-256 + 1 MiB completos
        up_block = deterministic_chunk(77, 65536)
        expected_up = hashlib.sha256()
        rem = HALFCLOSE_UP_SIZE
        while rem > 0:
            n = min(rem, len(up_block))
            expected_up.update(up_block[:n])
            rem -= n

        expected_hc_down = hashlib.sha256()
        rem = HALFCLOSE_DOWN_SIZE
        while rem > 0:
            n = min(rem, len(HALFCLOSE_DOWN_BLOCK))
            expected_hc_down.update(HALFCLOSE_DOWN_BLOCK[:n])
            rem -= n

        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", coll4.port))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00

            rem = HALFCLOSE_UP_SIZE
            while rem > 0:
                n = min(rem, len(up_block))
                s.sendall(up_block[:n])
                rem -= n
            s.shutdown(socket.SHUT_WR)

            remote_digest = recv_exact(s, 32)
            assert remote_digest == expected_up.digest(), "El servidor destino no recibió los 4 MiB íntegros antes del FIN"

            down_hash = hashlib.sha256()
            down_bytes = 0
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                down_hash.update(chunk)
                down_bytes += len(chunk)
            assert down_bytes == HALFCLOSE_DOWN_SIZE, f"Half-close download: {down_bytes} != {HALFCLOSE_DOWN_SIZE}"
            assert down_hash.digest() == expected_hc_down.digest(), "SHA-256 half-close download no coincide"
        print("[OK] 10. Half-close (4 MiB upload + SHUT_WR -> SHA-256 + 1 MiB download íntegros)")

        # 11. Concurrencia: 100 clientes simultáneos
        n_clients = 100

        def concurrent_worker(idx: int):
            msg = f"client-{idx:03d}-".encode() + (b"X" * 1024)
            with connect_nodelay(proxy_host, proxy_port) as s:
                socks_handshake_auth(s)
                if idx % 2 == 0:
                    s.sendall(build_req_ipv4("127.0.0.1", echo4.port))
                else:
                    s.sendall(build_req_fqdn("localhost", echo4.port))
                _, rep, _, _, _, _ = recv_socks_reply(s)
                assert rep == 0x00
                s.sendall(msg)
                assert recv_exact(s, len(msg)) == msg
                s.shutdown(socket.SHUT_WR)
                expect_eof(s)

        with concurrent.futures.ThreadPoolExecutor(max_workers=n_clients) as ex:
            futs = [ex.submit(concurrent_worker, i) for i in range(n_clients)]
            for f in futs:
                f.result()
        print(f"[OK] 11. Concurrencia: {n_clients} clientes simultáneos OK")

        # 12. Desconexiones abruptas (RST) en todos los estados + chequeo de 0 leaks de FDs
        for _ in range(10):
            # HELLO parcial
            s = connect_nodelay(proxy_host, proxy_port)
            set_rst_on_close(s)
            s.sendall(b"\x05\x02")
            s.close()

            # AUTH parcial
            s = connect_nodelay(proxy_host, proxy_port)
            set_rst_on_close(s)
            s.sendall(b"\x05\x01\x02")
            recv_exact(s, 2)
            s.sendall(b"\x01\x05ali")
            s.close()

            # REQUEST parcial
            s = connect_nodelay(proxy_host, proxy_port)
            set_rst_on_close(s)
            socks_handshake_auth(s)
            s.sendall(b"\x05\x01\x00\x01\x7f\x00")
            s.close()

            # Cierre inmediato durante RESOLV (FQDN)
            s = connect_nodelay(proxy_host, proxy_port)
            set_rst_on_close(s)
            socks_handshake_auth(s)
            s.sendall(build_req_fqdn("localhost", echo4.port))
            s.close()

            # Cierre abrupto en medio de COPY (download activo)
            s = connect_nodelay(proxy_host, proxy_port)
            set_rst_on_close(s)
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", down4.port))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00
            recv_exact(s, 1024)
            s.close()

        # Confirmar que el proxy sigue sano tras los cierres abruptos
        with connect_nodelay(proxy_host, proxy_port) as s:
            socks_handshake_auth(s)
            s.sendall(build_req_ipv4("127.0.0.1", echo4.port))
            _, rep, _, _, _, _ = recv_socks_reply(s)
            assert rep == 0x00
            s.sendall(b"still-alive")
            assert recv_exact(s, 11) == b"still-alive"

        final_fds = wait_fd_baseline(proxy, baseline_fds)
        assert final_fds <= baseline_fds, (
            f"Posible leak de FDs: baseline={baseline_fds}, actual={final_fds}"
        )
        print(f"[OK] 12. Desconexiones abruptas en todos los estados + 0 leaks de FDs (FDs={final_fds})")

        # 13a. Verificar formato del access log en stdout
        time.sleep(0.15)
        all_lines = proxy.get_lines()
        access_lines = [ln for ln in all_lines if " ACCESS " in ln]
        assert len(access_lines) >= 10, f"Pocas líneas ACCESS capturadas: {access_lines!r}"

        parsed = []
        for ln in access_lines:
            m = ACCESS_LINE_RE.match(ln)
            assert m is not None, f"Línea ACCESS con formato inválido: {ln!r}"
            parsed.append(m.groupdict())

        statuses = {p["status"] for p in parsed}
        assert "0x00" in statuses, f"Falta status=0x00 en log: {statuses}"
        assert "0x05" in statuses, f"Falta status=0x05 en log: {statuses}"
        assert "0x07" in statuses, f"Falta status=0x07 en log: {statuses}"
        assert "0x08" in statuses, f"Falta status=0x08 en log: {statuses}"
        assert "0x01" in statuses, f"Falta status=0x01 en log: {statuses}"
        assert any(p["user"] == "alice" and p["dest"] == f"localhost:{echo4.port}" and p["status"] == "0x00" for p in parsed), (
            "No se encontró log ACCESS de alice -> localhost con status=0x00"
        )
        assert any(p["dest"] == "-" and p["status"] == "0x08" for p in parsed), (
            "No se encontró log ACCESS con dest=- para error de parseo (0x08)"
        )
        print(f"[OK] 13a. Access log verificado ({len(access_lines)} líneas con formato válido)")
    finally:
        proxy.stop()
        echo4.close()
        down4.close()
        coll4.close()
        if echo6 is not None:
            echo6.close()

    # 13b. Access log sin autenticación (user=-) y resiliencia ante stdout roto (EPIPE)
    echo_aux = ThreadedTCPTarget(echo_handler, host="127.0.0.1", family=socket.AF_INET)
    try:
        p_noauth = find_free_port(socket.AF_INET, proxy_host)
        proxy_noauth = ManagedProxy(["-l", proxy_host, "-p", str(p_noauth)], host=proxy_host, port=p_noauth)
        proxy_noauth.start()
        try:
            with connect_nodelay(proxy_host, p_noauth) as s:
                s.sendall(b"\x05\x01\x00")
                assert recv_exact(s, 2) == b"\x05\x00"
                s.sendall(build_req_ipv4("127.0.0.1", echo_aux.port))
                _, rep, _, _, _, _ = recv_socks_reply(s)
                assert rep == 0x00
                s.sendall(b"noauth-ok")
                assert recv_exact(s, 9) == b"noauth-ok"
            time.sleep(0.1)
            lines = [ln for ln in proxy_noauth.get_lines() if " ACCESS " in ln]
            assert len(lines) == 1
            m = ACCESS_LINE_RE.match(lines[0])
            assert m is not None and m.group("user") == "-" and m.group("status") == "0x00", (
                f"Log sin auth inválido: {lines[0]!r}"
            )
        finally:
            proxy_noauth.stop()
        print("[OK] 13b. Access log sin autenticación (user=-) OK")

        # Resiliencia ante lector de stdout cerrado (EPIPE / POLLHUP en logger.c)
        p_epipe = find_free_port(socket.AF_INET, proxy_host)
        proxy_epipe = ManagedProxy(
            ["-l", proxy_host, "-p", str(p_epipe)],
            host=proxy_host,
            port=p_epipe,
            close_stdout=True,
        )
        proxy_epipe.start()
        try:
            for i in range(5):
                with connect_nodelay(proxy_host, p_epipe) as s:
                    s.sendall(b"\x05\x01\x00")
                    assert recv_exact(s, 2) == b"\x05\x00"
                    s.sendall(build_req_ipv4("127.0.0.1", echo_aux.port))
                    _, rep, _, _, _, _ = recv_socks_reply(s)
                    assert rep == 0x00
                    msg = f"epipe-{i}".encode()
                    s.sendall(msg)
                    assert recv_exact(s, len(msg)) == msg
        finally:
            proxy_epipe.stop()
        print("[OK] 13c. Resiliencia ante stdout cerrado (EPIPE/POLLHUP sin busy-loop ni crash)")
    finally:
        echo_aux.close()

    print("[OK] 14. Apagado limpio con SIGTERM (rc=0)")


def main():
    if not os.path.exists(SERVER_BIN):
        print(f"ERROR: No se encontró el binario {SERVER_BIN}. Ejecutá 'make' primero.", file=sys.stderr)
        sys.exit(1)

    mode = "VALGRIND" if USE_VALGRIND else "NORMAL"
    print(f"=== Ejecutando tests de integración Hito 3 ({mode}) ===")
    run_main_suite()
    print(f"\nTodos los tests de integración Hito 3 ({mode}) pasaron correctamente.")


if __name__ == "__main__":
    main()
