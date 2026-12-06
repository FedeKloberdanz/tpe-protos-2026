#!/usr/bin/env python3
"""
Pruebas de integración de Hito 2 para socks5d:
- Envíos parciales de a 1 byte por vez con TCP_NODELAY y pequeños delays
- HELLO (RFC 1928) y AUTH usuario/contraseña (RFC 1929)
- Pipelining (HELLO + AUTH en el mismo segmento TCP y parcial)
- Concurrencia intercalada entre múltiples clientes
- Modo sin usuarios (-u omitido) con preferencia por 0x02 si el cliente lo ofrece
- Bind IPv6 (::1) si está disponible
"""

import os
import signal
import socket
import subprocess
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_BIN = os.path.join(REPO_ROOT, "socks5d")
BYTE_DELAY = 0.008


def find_free_port(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def start_server(args, host="127.0.0.1", port=None, family=socket.AF_INET):
    cmd = [SERVER_BIN] + args
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(
                f"socks5d terminó prematuramente (rc={proc.returncode}):\nstdout: {out}\nstderr: {err}"
            )
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                probe.connect((host, port))
                return proc
        except OSError:
            time.sleep(0.03)

    proc.terminate()
    out, err = proc.communicate(timeout=3)
    raise RuntimeError(
        f"Timeout esperando a socks5d en {host}:{port}\nstdout: {out}\nstderr: {err}"
    )


def stop_server(proc):
    proc.send_signal(signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(f"socks5d no terminó con SIGTERM.\nstdout: {out}\nstderr: {err}")
    assert proc.returncode == 0, (
        f"Esperaba rc=0 al recibir SIGTERM, obtuve {proc.returncode}.\nstdout: {out}\nstderr: {err}"
    )


def connect_nodelay(host, port, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.connect((host, port))
    return s


def send_byte_by_byte(sock, data, delay=BYTE_DELAY):
    for b in data:
        sock.sendall(bytes([b]))
        time.sleep(delay)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def expect_eof(sock):
    extra = sock.recv(64)
    assert extra == b"", f"Se esperaba EOF pero se recibieron bytes extra: {extra!r}"


def close_after_success(sock):
    # Desde Hito 3, tras 0x05 0x00 / 0x01 0x00 el servidor queda esperando REQUEST.
    # Cerramos escritura del cliente para verificar cierre limpio en REQUEST_READ.
    sock.shutdown(socket.SHUT_WR)
    expect_eof(sock)


def build_auth(user: str, passwd: str) -> bytes:
    u = user.encode("utf-8")
    p = passwd.encode("utf-8")
    return bytes([0x01, len(u)]) + u + bytes([len(p)]) + p


def run_auth_suite():
    host = "127.0.0.1"
    port = find_free_port(socket.AF_INET, host)
    proc = start_server(
        ["-l", host, "-p", str(port), "-u", "alice:secret", "-u", "bob:pass123"],
        host=host,
        port=port,
    )
    try:
        # 1. Caso válido (1 byte por vez)
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x02\x00\x02")
            assert recv_exact(s, 2) == b"\x05\x02", "HELLO válido no respondió 0x05 0x02"
            send_byte_by_byte(s, build_auth("alice", "secret"))
            assert recv_exact(s, 2) == b"\x01\x00", "AUTH válido no respondió 0x01 0x00"
            close_after_success(s)
        print("[OK] 1. HELLO + AUTH válido (byte a byte)")

        # 2. Contraseña incorrecta (1 byte por vez)
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            send_byte_by_byte(s, build_auth("alice", "wrong"))
            assert recv_exact(s, 2) == b"\x01\x01", "AUTH contraseña incorrecta no respondió 0x01 0x01"
            expect_eof(s)
        print("[OK] 2. Contraseña incorrecta (byte a byte -> 0x01 0x01 + cierre)")

        # 3. Usuario inexistente (1 byte por vez)
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            send_byte_by_byte(s, build_auth("eve", "secret"))
            assert recv_exact(s, 2) == b"\x01\x01", "AUTH usuario inexistente no respondió 0x01 0x01"
            expect_eof(s)
        print("[OK] 3. Usuario inexistente (byte a byte -> 0x01 0x01 + cierre)")

        # 4. Método no aceptable (1 byte por vez)
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x02\x00\x01")
            assert recv_exact(s, 2) == b"\x05\xff", "HELLO sin método aceptable no respondió 0x05 0xFF"
            expect_eof(s)
        print("[OK] 4. Método no aceptable (byte a byte -> 0x05 0xFF + cierre)")

        # 5. Versión inválida en HELLO (1 byte por vez)
        with connect_nodelay(host, port) as s:
            try:
                send_byte_by_byte(s, b"\x04\x01\x00")
            except (BrokenPipeError, ConnectionResetError):
                pass
            try:
                data = s.recv(64)
                assert data == b"", f"Versión inválida en HELLO devolvió datos: {data!r}"
            except ConnectionResetError:
                pass
        print("[OK] 5. Versión inválida en HELLO (0x04 -> cierre)")

        # 6. Versión inválida en AUTH (1 byte por vez)
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            try:
                send_byte_by_byte(s, b"\x02\x05alice\x06secret")
            except (BrokenPipeError, ConnectionResetError):
                pass
            try:
                data = s.recv(64)
                assert data == b"", f"Versión inválida en AUTH devolvió datos: {data!r}"
            except ConnectionResetError:
                pass
        print("[OK] 6. Versión inválida en AUTH (0x02 -> cierre)")

        # 7. Pipelining completo: HELLO + AUTH en el mismo segmento TCP
        with connect_nodelay(host, port) as s:
            s.sendall(b"\x05\x01\x02" + build_auth("bob", "pass123"))
            assert recv_exact(s, 4) == b"\x05\x02\x01\x00", "Pipelining completo HELLO+AUTH falló"
            close_after_success(s)
        print("[OK] 7. Pipelining completo HELLO + AUTH en un solo envío")

        # 8. Pipelining parcial: HELLO + primeros 4 bytes de AUTH, luego resto byte a byte
        with connect_nodelay(host, port) as s:
            auth_pkt = build_auth("alice", "secret")
            s.sendall(b"\x05\x01\x02" + auth_pkt[:4])
            assert recv_exact(s, 2) == b"\x05\x02", "Pipelining parcial: fallo en HELLO"
            send_byte_by_byte(s, auth_pkt[4:])
            assert recv_exact(s, 2) == b"\x01\x00", "Pipelining parcial: fallo en AUTH"
            close_after_success(s)
        print("[OK] 8. Pipelining parcial HELLO + AUTH fragmentado")

        # 9. Concurrencia intercalada byte a byte entre 2 clientes simultáneos
        with connect_nodelay(host, port) as s1, connect_nodelay(host, port) as s2:
            h1 = b"\x05\x01\x02"
            h2 = b"\x05\x02\x00\x02"
            for i in range(max(len(h1), len(h2))):
                if i < len(h1):
                    s1.sendall(h1[i : i + 1])
                if i < len(h2):
                    s2.sendall(h2[i : i + 1])
                time.sleep(BYTE_DELAY)
            assert recv_exact(s1, 2) == b"\x05\x02"
            assert recv_exact(s2, 2) == b"\x05\x02"

            a1 = build_auth("alice", "secret")
            a2 = build_auth("bob", "badpass")
            for i in range(max(len(a1), len(a2))):
                if i < len(a1):
                    s1.sendall(a1[i : i + 1])
                if i < len(a2):
                    s2.sendall(a2[i : i + 1])
                time.sleep(BYTE_DELAY)
            assert recv_exact(s1, 2) == b"\x01\x00"
            assert recv_exact(s2, 2) == b"\x01\x01"
            close_after_success(s1)
            expect_eof(s2)
        print("[OK] 9. Concurrencia intercalada byte a byte (2 clientes simultáneos)")
    finally:
        stop_server(proc)
    print("[OK] 10. Apagado limpio con SIGTERM (rc=0)")


def run_no_users_suite():
    host = "127.0.0.1"
    port = find_free_port(socket.AF_INET, host)
    proc = start_server(["-l", host, "-p", str(port)], host=host, port=port)
    try:
        # Sin usuarios cargados y cliente ofrece solo 0x00 -> responde 0x05 0x00
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x01\x00")
            assert recv_exact(s, 2) == b"\x05\x00", "Sin usuarios y solo 0x00 debió responder 0x05 0x00"
            close_after_success(s)
        print("[OK] 11. Sin usuarios + cliente ofrece solo 0x00 -> 0x05 0x00")

        # Sin usuarios pero cliente ofrece [0x00, 0x02] -> prioriza 0x02 y falla AUTH con 0x01
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x02\x00\x02")
            assert recv_exact(s, 2) == b"\x05\x02", "Sin usuarios + [0x00, 0x02] debió seleccionar 0x02"
            send_byte_by_byte(s, build_auth("alice", "secret"))
            assert recv_exact(s, 2) == b"\x01\x01", "AUTH sin usuarios debió responder 0x01 0x01"
            expect_eof(s)
        print("[OK] 12. Sin usuarios + cliente ofrece [0x00, 0x02] -> 0x05 0x02 + AUTH 0x01 0x01")

        # Sin usuarios + método no soportado [0x01] -> 0x05 0xFF
        with connect_nodelay(host, port) as s:
            send_byte_by_byte(s, b"\x05\x01\x01")
            assert recv_exact(s, 2) == b"\x05\xff"
            expect_eof(s)
        print("[OK] 13. Sin usuarios + método no aceptable -> 0x05 0xFF")
    finally:
        stop_server(proc)


def run_ipv6_suite():
    host = "::1"
    try:
        port = find_free_port(socket.AF_INET6, host)
    except OSError:
        print("[SKIP] 14. IPv6 loopback (::1) no disponible en este entorno")
        return

    proc = start_server(
        ["-l", host, "-p", str(port), "-u", "alice:secret"],
        host=host,
        port=port,
        family=socket.AF_INET6,
    )
    try:
        with connect_nodelay(host, port, family=socket.AF_INET6) as s:
            send_byte_by_byte(s, b"\x05\x01\x02")
            assert recv_exact(s, 2) == b"\x05\x02"
            send_byte_by_byte(s, build_auth("alice", "secret"))
            assert recv_exact(s, 2) == b"\x01\x00"
            close_after_success(s)
        print("[OK] 14. Bind IPv6 (::1) + HELLO + AUTH válido byte a byte")
    finally:
        stop_server(proc)


def main():
    if not os.path.exists(SERVER_BIN):
        print(f"ERROR: No se encontró el binario {SERVER_BIN}. Ejecutá 'make' primero.", file=sys.stderr)
        sys.exit(1)

    run_auth_suite()
    run_no_users_suite()
    run_ipv6_suite()
    print("\nTodos los tests de integración Hito 2 pasaron correctamente.")


if __name__ == "__main__":
    main()
