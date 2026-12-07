#!/usr/bin/env python3
"""
Pruebas de integración de Hito 4 para socks5d (MNGP/1.0) y socks5ctl:
- Protocolo crudo: saludo, envío byte a byte, pipelining (AUTH + METRICS + QUIT),
  rechazo sin autenticar, credenciales inválidas, re-AUTH, línea > 1024 bytes,
  errores de framing (\n, \r, \0), desconexión abrupta (RST) y 0 leaks de FDs.
- Dot-stuffing en USERS LIST (raw y socks5ctl) y RFC 1929 max (255 + 255 bytes).
- End-to-end con binario real ./socks5ctl:
  * -h, -v, validación de argumentos y rechazo de inyección CR/LF/espacios
  * users add / list / del en caliente y validación inmediata contra SOCKSv5
    (incluyendo que borrar el último usuario NO deja abierto 0x00)
  * metrics con incremento real de conexiones y bytes transferidos
  * config get / set bufsize (válido e inválido) / set disectors (persistencia + nuevas conexiones)
  * IPv6 (-L ::1) si loopback IPv6 está disponible
  * Variables de entorno SOCKS5_ADMIN_USER y SOCKS5_ADMIN_PASS
- Modo opcional SOCKS5D_VALGRIND=1 validando 0 errores, 0 leaks de memoria y
  0 FDs abiertos por la aplicación tanto en socks5d como en socks5ctl.
"""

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
CTL_BIN = os.path.join(REPO_ROOT, "socks5ctl")
USE_VALGRIND = os.environ.get("SOCKS5D_VALGRIND", "0") == "1"

SOCK_TIMEOUT = 20.0 if USE_VALGRIND else 6.0
BYTE_DELAY = 0.004


def find_free_port(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def valgrind_cmd(cmd):
    return [
        "valgrind",
        "--leak-check=full",
        "--show-leak-kinds=definite",
        "--errors-for-leak-kinds=definite",
        "--track-fds=yes",
        "--error-exitcode=99",
    ] + cmd


def assert_valgrind_no_leaked_fds(stderr_text: str, label: str):
    """
    Analiza la salida de --track-fds=yes de Valgrind y falla si quedó abierto
    algún FD creado por el proceso (es decir, distinto de los heredados 0/1/2).
    """
    lines = stderr_text.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r"Open (?:file descriptor|AF_\w+ socket) (\d+):", line)
        if not m:
            continue
        fd_num = int(m.group(1))
        next_line = lines[i + 1] if i + 1 < len(lines) else ""
        if "<inherited from parent>" in next_line:
            continue
        if fd_num <= 2:
            continue
        raise AssertionError(
            f"Valgrind detectó FD abierto al salir en {label}: {line}\n{next_line}\n--- stderr ---\n{stderr_text}"
        )


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def recv_line_crlf(sock, buf: bytearray) -> str:
    while True:
        idx = buf.find(b"\r\n")
        if idx != -1:
            line = bytes(buf[:idx]).decode("utf-8", errors="replace")
            del buf[: idx + 2]
            return line
        chunk = sock.recv(1024)
        if not chunk:
            raise EOFError(f"EOF antes de CRLF (pendiente={bytes(buf)!r})")
        buf.extend(chunk)


def recv_multiline_crlf(sock, buf: bytearray):
    lines = []
    while True:
        ln = recv_line_crlf(sock, buf)
        if ln == ".":
            return lines
        lines.append(ln)


def expect_eof(sock, buf: bytearray = None):
    if buf:
        raise AssertionError(f"Se esperaba EOF pero quedaron bytes en buffer: {bytes(buf)!r}")
    extra = sock.recv(64)
    assert extra == b"", f"Se esperaba EOF pero llegaron bytes extra: {extra!r}"


def send_byte_by_byte(sock, data: bytes, delay: float = BYTE_DELAY):
    for b in data:
        sock.sendall(bytes([b]))
        time.sleep(delay)


def connect_nodelay(host, port, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(SOCK_TIMEOUT)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((host, port))
    return s


def set_rst_on_close(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def build_auth(user: str, passwd: str) -> bytes:
    u = user.encode("utf-8")
    p = passwd.encode("utf-8")
    return bytes([0x01, len(u)]) + u + bytes([len(p)]) + p


def build_req_ipv4(ip: str, port: int) -> bytes:
    return bytes([0x05, 0x01, 0x00, 0x01]) + socket.inet_pton(socket.AF_INET, ip) + struct.pack("!H", port)


def recv_socks_reply_rep(sock) -> int:
    hdr = recv_exact(sock, 4)
    assert len(hdr) == 4 and hdr[0] == 0x05
    rep = hdr[1]
    atyp = hdr[3]
    if atyp == 0x01:
        assert len(recv_exact(sock, 4)) == 4
    elif atyp == 0x04:
        assert len(recv_exact(sock, 16)) == 16
    elif atyp == 0x03:
        ln = recv_exact(sock, 1)[0]
        assert len(recv_exact(sock, ln)) == ln
    assert len(recv_exact(sock, 2)) == 2
    return rep


class EchoServer:
    def __init__(self, host="127.0.0.1"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(SOCK_TIMEOUT)
            while True:
                try:
                    data = conn.recv(16384)
                except OSError:
                    break
                if not data:
                    break
                try:
                    conn.sendall(data)
                except OSError:
                    break

    def close(self):
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2.0)


class ManagedProxy:
    def __init__(self, args, probe_host="127.0.0.1", probe_port=None, probe_family=socket.AF_INET, env=None):
        self.args = args
        self.probe_host = probe_host
        self.probe_port = probe_port
        self.probe_family = probe_family
        self.env = env
        self.proc = None
        self.stderr_text = ""
        self._stdout_thread = None
        self._stderr_thread = None

    def start(self):
        cmd = [SERVER_BIN] + self.args
        if USE_VALGRIND:
            cmd = valgrind_cmd(cmd)

        full_env = os.environ.copy()
        if self.env:
            full_env.update(self.env)

        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=full_env,
        )

        self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

        deadline = time.monotonic() + (18.0 if USE_VALGRIND else 4.0)
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._join()
                raise RuntimeError(
                    f"socks5d terminó prematuramente (rc={self.proc.returncode}):\n{self.stderr_text}"
                )
            try:
                with socket.socket(self.probe_family, socket.SOCK_STREAM) as probe:
                    probe.settimeout(0.3)
                    probe.connect((self.probe_host, self.probe_port))
                    # Drenar saludo si probamos contra el puerto de gestión
                    probe.close()
                    return
            except OSError:
                time.sleep(0.05)

        self.proc.kill()
        self.proc.wait()
        self._join()
        raise RuntimeError(f"Timeout esperando a socks5d en {self.probe_host}:{self.probe_port}\n{self.stderr_text}")

    def _drain_stdout(self):
        try:
            for _ in self.proc.stdout:
                pass
        except ValueError:
            pass

    def _drain_stderr(self):
        try:
            self.stderr_text = self.proc.stderr.read()
        except ValueError:
            pass

    def _join(self):
        if self._stdout_thread:
            self._stdout_thread.join(timeout=2.0)
        if self._stderr_thread:
            self._stderr_thread.join(timeout=2.0)

    def count_fds(self) -> int:
        return len(os.listdir(f"/proc/{self.proc.pid}/fd"))

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=20.0 if USE_VALGRIND else 5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                self._join()
                raise AssertionError(f"socks5d no terminó con SIGTERM:\n{self.stderr_text}")
        self._join()
        assert self.proc.returncode == 0, (
            f"socks5d terminó con rc={self.proc.returncode}:\n{self.stderr_text}"
        )
        if USE_VALGRIND:
            assert_valgrind_no_leaked_fds(self.stderr_text, "socks5d")


def run_ctl(args):
    cmd = [CTL_BIN] + args
    if USE_VALGRIND:
        cmd = valgrind_cmd(cmd)
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0 if USE_VALGRIND else 10.0,
    )
    if USE_VALGRIND:
        assert res.returncode != 99, f"Valgrind reportó errores/leaks en socks5ctl {args}:\n{res.stderr}"
        assert_valgrind_no_leaked_fds(res.stderr, f"socks5ctl {args}")
    return res


def parse_kv(text: str) -> dict:
    out = {}
    for line in text.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def wait_fd_baseline(proxy: ManagedProxy, baseline: int, timeout: float = 2.0) -> int:
    deadline = time.monotonic() + timeout
    cur = proxy.count_fds()
    while cur > baseline and time.monotonic() < deadline:
        time.sleep(0.05)
        cur = proxy.count_fds()
    return cur


def test_ctl_cli_validation():
    # -v
    res = run_ctl(["-v"])
    assert res.returncode == 0, res.stderr
    assert res.stdout == "socks5ctl version 0.1\nITBA Protocolos de Comunicación 2026/2\n", repr(res.stdout)

    # -h
    res = run_ctl(["-h"])
    assert res.returncode == 0, res.stderr
    assert "Usage:" in res.stdout and "metrics" in res.stdout

    # Errores de argumentos y prevención de inyección cliente
    bad_invocations = [
        [],
        ["unknowncmd"],
        ["-P", "0", "metrics"],
        ["-P", "70000", "metrics"],
        ["-a", "nocolon", "metrics"],
        ["-a", "bad user:pass", "metrics"],
        ["users"],
        ["users", "add", "onlyone"],
        ["users", "add", "bad\r\nQUIT", "pass"],
        ["users", "add", "user", "bad pass"],
        ["users", "del", "bad\nuser"],
        ["config", "set", "bufsize", "abc"],
        ["config", "set", "disectors", "maybe"],
    ]
    for bad in bad_invocations:
        r = run_ctl(bad)
        assert r.returncode != 0, f"Se esperaba rc!=0 para {bad}, obtuve 0 (stdout={r.stdout!r})"
        assert r.stderr.strip() != "", f"Se esperaba mensaje en stderr para {bad}"
    print("[OK] 1. Validación CLI de socks5ctl (-v, -h, args inválidos e inyección CR/LF)")


def run_main_suite():
    host = "127.0.0.1"
    socks_port = find_free_port(socket.AF_INET, host)
    mng_port = find_free_port(socket.AF_INET, host)
    echo = EchoServer(host=host)

    # Arrancamos sin usuarios -u para validar el ciclo completo de alta/baja en caliente
    proxy = ManagedProxy(
        ["-l", host, "-p", str(socks_port), "-L", host, "-P", str(mng_port)],
        probe_host=host,
        probe_port=socks_port,
    )
    proxy.start()
    try:
        # 2. Protocolo crudo: saludo, rechazo sin auth, creds inválidas, byte a byte, re-AUTH, QUIT
        with connect_nodelay(host, mng_port) as s:
            buf = bytearray()
            assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"

            # Comandos operativos previos a AUTH -> -ERR sin cerrar
            for cmd in (
                b"METRICS\r\n",
                b"USERS LIST\r\n",
                b"USERS ADD u p\r\n",
                b"USERS DEL u\r\n",
                b"CONFIG GET\r\n",
                b"CONFIG SET BUFSIZE 4096\r\n",
                b"CONFIG SET DISECTORS off\r\n",
            ):
                s.sendall(cmd)
                resp = recv_line_crlf(s, buf)
                assert resp.startswith("-ERR "), f"Esperaba -ERR antes de AUTH para {cmd!r}, obtuve {resp!r}"

            # Credenciales inválidas -> -ERR sin cerrar
            s.sendall(b"AUTH admin wrong\r\n")
            assert recv_line_crlf(s, buf) == "-ERR invalid credentials"
            s.sendall(b"AUTH wrong admin\r\n")
            assert recv_line_crlf(s, buf) == "-ERR invalid credentials"

            # AUTH válido enviado de a 1 byte
            send_byte_by_byte(s, b"AUTH admin admin\r\n")
            assert recv_line_crlf(s, buf) == "+OK authenticated"

            # Segundo AUTH -> -ERR already authenticated sin cerrar
            s.sendall(b"AUTH admin admin\r\n")
            assert recv_line_crlf(s, buf) == "-ERR already authenticated"

            # Comando desconocido / argumentos inválidos -> -ERR sin cerrar
            s.sendall(b"BOGUS\r\n")
            assert recv_line_crlf(s, buf).startswith("-ERR ")
            s.sendall(b"USERS ADD solo_uno\r\n")
            assert recv_line_crlf(s, buf).startswith("-ERR ")

            # QUIT byte a byte -> +OK bye + EOF
            send_byte_by_byte(s, b"QUIT\r\n")
            assert recv_line_crlf(s, buf) == "+OK bye"
            expect_eof(s, buf)
        print("[OK] 2. Protocolo crudo: saludo, rechazo pre-AUTH, creds inválidas y envío byte a byte")

        # 3. Pipelining completo (AUTH + METRICS + QUIT juntos) y QUIT previo a AUTH
        with connect_nodelay(host, mng_port) as s:
            buf = bytearray()
            assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"
            s.sendall(b"AUTH admin admin\r\nMETRICS\r\nQUIT\r\n")
            assert recv_line_crlf(s, buf) == "+OK authenticated"
            assert recv_line_crlf(s, buf) == "+OK"
            m_lines = recv_multiline_crlf(s, buf)
            m_dict = parse_kv("\n".join(m_lines))
            assert "total_connections" in m_dict and "bytes_transferred" in m_dict
            assert recv_line_crlf(s, buf) == "+OK bye"
            expect_eof(s, buf)

        # Pipelining enviado ANTES de leer el saludo
        with connect_nodelay(host, mng_port) as s:
            buf = bytearray()
            s.sendall(b"QUIT\r\n")
            assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"
            assert recv_line_crlf(s, buf) == "+OK bye"
            expect_eof(s, buf)
        print("[OK] 3. Pipelining (AUTH + METRICS + QUIT juntos) y QUIT previo a AUTH")

        # 4. Errores de framing y línea > 1024 bytes -> -ERR + cierre limpio
        with connect_nodelay(host, mng_port) as s:
            buf = bytearray()
            assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"
            s.sendall(b"A" * 1023 + b"\r\n")
            resp = recv_line_crlf(s, buf)
            assert resp == "-ERR line too long", f"Respuesta inesperada para línea >1024: {resp!r}"
            expect_eof(s, buf)

        for bad_frame in (b"METRICS\n", b"METRICS\rX", b"MET\x00RICS\r\n"):
            with connect_nodelay(host, mng_port) as s:
                buf = bytearray()
                assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"
                s.sendall(bad_frame)
                resp = recv_line_crlf(s, buf)
                assert resp == "-ERR invalid framing", f"Esperaba invalid framing para {bad_frame!r}, obtuve {resp!r}"
                expect_eof(s, buf)
        print("[OK] 4. Línea > 1024 bytes y errores de framing (\\n, \\r, \\0) -> -ERR + cierre")

        # 5. Desconexiones abruptas (RST) sin leaks de FDs
        baseline_fds = None if USE_VALGRIND else proxy.count_fds()
        for phase in ("immediate", "mid_cmd", "after_auth"):
            s = connect_nodelay(host, mng_port)
            set_rst_on_close(s)
            buf = bytearray()
            if phase == "mid_cmd":
                recv_line_crlf(s, buf)
                s.sendall(b"AUTH admin ")
            elif phase == "after_auth":
                recv_line_crlf(s, buf)
                s.sendall(b"AUTH admin admin\r\n")
                recv_line_crlf(s, buf)
                s.sendall(b"METR")
            s.close()

        if baseline_fds is not None:
            final_fds = wait_fd_baseline(proxy, baseline_fds)
            assert final_fds <= baseline_fds, f"Posible leak de FDs en mgmt: baseline={baseline_fds}, actual={final_fds}"
        print("[OK] 5. Desconexiones abruptas (RST) sin leaks de FDs")

        # 6. End-to-end ./socks5ctl: users add/list/del en caliente + dot-stuffing + RFC 1929 max + SOCKSv5
        ctl_base = ["-L", host, "-P", str(mng_port)]

        r = run_ctl(ctl_base + ["users", "list"])
        assert r.returncode == 0 and r.stdout == "", f"Esperaba lista vacía: rc={r.returncode}, out={r.stdout!r}"

        # Alta en caliente
        r = run_ctl(ctl_base + ["users", "add", "bob", "s3cr3t"])
        assert r.returncode == 0, r.stderr

        # Duplicado debe fallar
        r = run_ctl(ctl_base + ["users", "add", "bob", "other"])
        assert r.returncode != 0 and "already exists" in r.stderr

        # Conectar inmediatamente al proxy SOCKSv5 con bob:s3cr3t SIN reiniciar socks5d
        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            s.sendall(build_auth("bob", "s3cr3t"))
            assert recv_exact(s, 2) == b"\x01\x00"
            s.sendall(build_req_ipv4(host, echo.port))
            assert recv_socks_reply_rep(s) == 0x00
            s.sendall(b"hot-user-ok")
            assert recv_exact(s, 11) == b"hot-user-ok"

        # Dot-stuffing + RFC 1929 máximo (255 + 255 bytes)
        max_user = "u" * 255
        max_pass = "p" * 255
        assert run_ctl(ctl_base + ["users", "add", ".dotuser", "p1"]).returncode == 0
        assert run_ctl(ctl_base + ["users", "add", "..double", "p2"]).returncode == 0
        assert run_ctl(ctl_base + ["users", "add", max_user, max_pass]).returncode == 0

        # Verificar dot-stuffing crudo en el cable
        with connect_nodelay(host, mng_port) as s:
            buf = bytearray()
            assert recv_line_crlf(s, buf) == "+OK MNGP/1.0 ready"
            s.sendall(b"AUTH admin admin\r\nUSERS LIST\r\nQUIT\r\n")
            assert recv_line_crlf(s, buf) == "+OK authenticated"
            assert recv_line_crlf(s, buf) == "+OK"
            raw_users = recv_multiline_crlf(s, buf)
            assert "..dotuser" in raw_users and "...double" in raw_users, f"Dot-stuffing ausente: {raw_users!r}"
            assert recv_line_crlf(s, buf) == "+OK bye"

        # Verificar des-escaping en socks5ctl users list
        r = run_ctl(ctl_base + ["users", "list"])
        assert r.returncode == 0, r.stderr
        listed = r.stdout.splitlines()
        assert listed == ["bob", ".dotuser", "..double", max_user], f"Lista inesperada: {listed!r}"

        # Verificar login SOCKSv5 con usuario/pass de 255 bytes
        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            s.sendall(build_auth(max_user, max_pass))
            assert recv_exact(s, 2) == b"\x01\x00"
            s.shutdown(socket.SHUT_WR)
            expect_eof(s)

        # Baja en caliente de todos los usuarios
        for u in ("bob", ".dotuser", "..double", max_user):
            assert run_ctl(ctl_base + ["users", "del", u]).returncode == 0
        # Baja de inexistente falla
        r = run_ctl(ctl_base + ["users", "del", "bob"])
        assert r.returncode != 0 and "not found" in r.stderr

        # Verificar que SOCKSv5 ahora rechaza a bob Y NO acepta 0x00 tras borrar el último usuario
        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            s.sendall(build_auth("bob", "s3cr3t"))
            assert recv_exact(s, 2) == b"\x01\x01"
            expect_eof(s)

        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x00")
            assert recv_exact(s, 2) == b"\x05\xff", (
                "Tras borrar el último usuario, el proxy NO debe aceptar 0x00"
            )
            expect_eof(s)
        print("[OK] 6. socks5ctl users add/list/del en caliente + dot-stuffing + 255B + bloqueo 0x00")

        # 7. End-to-end ./socks5ctl: metrics verificando incremento real
        assert run_ctl(ctl_base + ["users", "add", "alice", "secret"]).returncode == 0
        r_before = run_ctl(ctl_base + ["metrics"])
        assert r_before.returncode == 0, r_before.stderr
        m_before = {k: int(v) for k, v in parse_kv(r_before.stdout).items()}

        payload = b"M" * 4096
        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            s.sendall(build_auth("alice", "secret"))
            assert recv_exact(s, 2) == b"\x01\x00"
            s.sendall(build_req_ipv4(host, echo.port))
            assert recv_socks_reply_rep(s) == 0x00
            s.sendall(payload)
            assert recv_exact(s, len(payload)) == payload

        time.sleep(0.05)
        r_after = run_ctl(ctl_base + ["metrics"])
        assert r_after.returncode == 0, r_after.stderr
        m_after = {k: int(v) for k, v in parse_kv(r_after.stdout).items()}

        assert m_after["total_connections"] >= m_before["total_connections"] + 1
        assert m_after["connect_success"] >= m_before["connect_success"] + 1
        assert m_after["bytes_client_to_origin"] >= m_before["bytes_client_to_origin"] + len(payload)
        assert m_after["bytes_origin_to_client"] >= m_before["bytes_origin_to_client"] + len(payload)
        assert m_after["bytes_transferred"] == (
            m_after["bytes_client_to_origin"] + m_after["bytes_origin_to_client"]
        )
        assert m_after["current_connections"] == 0
        assert m_after["max_concurrent_connections"] >= 1
        print("[OK] 7. socks5ctl metrics refleja incremento real de conexiones y bytes")

        # 8. End-to-end ./socks5ctl: config get / set bufsize / set disectors
        r = run_ctl(ctl_base + ["config", "get"])
        assert r.returncode == 0, r.stderr
        cfg = parse_kv(r.stdout)
        assert cfg == {"io_buffer_size": "16384", "disectors_enabled": "on"}, f"Config inicial inesperada: {cfg}"

        assert run_ctl(ctl_base + ["config", "set", "bufsize", "4096"]).returncode == 0
        # Fuera de rango rechazados por el servidor
        r_lo = run_ctl(ctl_base + ["config", "set", "bufsize", "512"])
        assert r_lo.returncode != 0 and "invalid buffer size" in r_lo.stderr
        r_hi = run_ctl(ctl_base + ["config", "set", "bufsize", "131072"])
        assert r_hi.returncode != 0 and "invalid buffer size" in r_hi.stderr

        assert run_ctl(ctl_base + ["config", "set", "disectors", "off"]).returncode == 0
        r = run_ctl(ctl_base + ["config", "get"])
        assert r.returncode == 0
        assert parse_kv(r.stdout) == {"io_buffer_size": "4096", "disectors_enabled": "off"}

        # Verificar que nuevas conexiones SOCKSv5 operan correctamente con bufsize=4096 y disectors=off
        big = bytes((i % 251) for i in range(12000))
        with connect_nodelay(host, socks_port) as s:
            s.sendall(b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            s.sendall(build_auth("alice", "secret"))
            assert recv_exact(s, 2) == b"\x01\x00"
            s.sendall(build_req_ipv4(host, echo.port))
            assert recv_socks_reply_rep(s) == 0x00
            s.sendall(big)
            assert recv_exact(s, len(big)) == big

        assert run_ctl(ctl_base + ["config", "set", "disectors", "on"]).returncode == 0
        assert parse_kv(run_ctl(ctl_base + ["config", "get"]).stdout)["disectors_enabled"] == "on"
        print("[OK] 8. socks5ctl config get / set bufsize (válido/inválido) / set disectors")
    finally:
        proxy.stop()
        echo.close()


def run_ipv6_and_env_suite():
    # 9. Variables de entorno SOCKS5_ADMIN_USER / SOCKS5_ADMIN_PASS
    host = "127.0.0.1"
    socks_port = find_free_port(socket.AF_INET, host)
    mng_port = find_free_port(socket.AF_INET, host)
    proxy = ManagedProxy(
        ["-l", host, "-p", str(socks_port), "-L", host, "-P", str(mng_port)],
        probe_host=host,
        probe_port=socks_port,
        env={"SOCKS5_ADMIN_USER": "OpsAdmin", "SOCKS5_ADMIN_PASS": "Sup3rS3cr3t!"},
    )
    proxy.start()
    try:
        base = ["-L", host, "-P", str(mng_port)]
        # Default admin:admin debe fallar
        r = run_ctl(base + ["config", "get"])
        assert r.returncode != 0 and "invalid credentials" in r.stderr
        # Case distinto en credenciales debe fallar (estrictamente case-sensitive)
        r = run_ctl(base + ["-a", "opsadmin:Sup3rS3cr3t!", "config", "get"])
        assert r.returncode != 0 and "invalid credentials" in r.stderr
        r = run_ctl(base + ["-a", "OpsAdmin:sup3rs3cr3t!", "config", "get"])
        assert r.returncode != 0 and "invalid credentials" in r.stderr
        # Credenciales exactas funcionan
        r = run_ctl(base + ["-a", "OpsAdmin:Sup3rS3cr3t!", "config", "get"])
        assert r.returncode == 0 and "io_buffer_size=16384" in r.stdout
        print("[OK] 9. Credenciales custom vía SOCKS5_ADMIN_USER / SOCKS5_ADMIN_PASS (case-sensitive)")
    finally:
        proxy.stop()

    # 10. IPv6 (-L ::1) si está disponible
    try:
        socks6 = find_free_port(socket.AF_INET6, "::1")
        mng6 = find_free_port(socket.AF_INET6, "::1")
    except OSError:
        print("[SKIP] 10. IPv6 loopback (::1) no disponible en este entorno")
        return

    proxy6 = ManagedProxy(
        ["-l", "::1", "-p", str(socks6), "-L", "::1", "-P", str(mng6)],
        probe_host="::1",
        probe_port=socks6,
        probe_family=socket.AF_INET6,
    )
    proxy6.start()
    try:
        r = run_ctl(["-L", "::1", "-P", str(mng6), "config", "get"])
        assert r.returncode == 0 and "io_buffer_size=16384" in r.stdout, r.stderr
        r = run_ctl(["-L", "::1", "-P", str(mng6), "metrics"])
        assert r.returncode == 0 and "total_connections=" in r.stdout, r.stderr
        print("[OK] 10. Conexión IPv6 (-L ::1) con socks5ctl OK")
    finally:
        proxy6.stop()


def main():
    for path in (SERVER_BIN, CTL_BIN):
        if not os.path.exists(path):
            print(f"ERROR: No se encontró el binario {path}. Ejecutá 'make' primero.", file=sys.stderr)
            sys.exit(1)

    mode = "VALGRIND" if USE_VALGRIND else "NORMAL"
    print(f"=== Ejecutando tests de integración Hito 4 ({mode}) ===")
    test_ctl_cli_validation()
    run_main_suite()
    run_ipv6_and_env_suite()
    print(f"\nTodos los tests de integración Hito 4 ({mode}) pasaron correctamente.")


if __name__ == "__main__":
    main()
