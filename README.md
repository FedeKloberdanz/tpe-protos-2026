# Servidor Proxy SOCKSv5 (`socks5d`) y Cliente de Gestión (`socks5ctl`)

**Materia:** 72.02 — Protocolos de Comunicación (ITBA)  
**Autor:** Federico Kloberdanz (62890) — Grupo N.º 3  

Implementación en C11 de un servidor proxy **SOCKSv5** (RFC 1928 / RFC 1929) con protocolo propio de monitoreo y configuración en tiempo de ejecución **MNGP/1.0**, ambos multiplexados en un único hilo no bloqueante mediante `ppoll(2)` (soporte hasta `65536` descriptores), junto con resolución DNS asíncrona y *access log* no bloqueante.

---

## Requisitos

### Mínimos (compilación y ejecución)
- Linux o WSL2
- `gcc` (C11 y `pthreads`)
- `make`

```bash
sudo apt update
sudo apt install build-essential
```

### Opcionales (pruebas y gráficos)
- `pkg-config` y `check` (`libcheck`) para los tests unitarios en C
- `python3` (solo librería estándar) para pruebas de integración y estrés
- `valgrind` para auditoría de memoria y descriptores
- `imagemagick` (`convert`) o `python3-matplotlib` para exportar gráficos en PNG además de SVG

---

## Compilación

```bash
make          # o: make all
```

Compila con `gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -pedantic -g -pthread -Isrc`, almacena los archivos objeto en `build/` y genera en la raíz del repositorio:
- `./socks5d` — servidor proxy SOCKSv5 + servidor de gestión MNGP/1.0
- `./socks5ctl` — cliente CLI de monitoreo y configuración

Otros targets disponibles:
- `make test` — compila y ejecuta las 11 suites unitarias en `libcheck`
- `make sanitize` — compila y ejecuta binarios y tests unitarios con AddressSanitizer y UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`)
- `make clean` — elimina `build/`, `./socks5d`, `./socks5ctl` y residuos de compilación

> **Nota:** tras correr `make sanitize`, ejecutar `make clean && make` para regenerar los binarios sin sanitizers.

---

## Ejecución y configuración

### Servidor (`socks5d`)

```bash
./socks5d [opciones]
```

| Opción | Descripción | Por defecto |
| :--- | :--- | :--- |
| `-l <addr>` | Dirección IPv4/IPv6 o hostname de escucha SOCKSv5 (`::` habilita dual-stack) | `0.0.0.0` |
| `-p <port>` | Puerto TCP de escucha SOCKSv5 (`1–65535`) | `1080` |
| `-L <addr>` | Dirección IPv4/IPv6 o hostname de escucha MNGP/1.0 | `127.0.0.1` |
| `-P <port>` | Puerto TCP de escucha MNGP/1.0 (`1–65535`) | `8080` |
| `-u <user>:<pass>` | Registra un usuario SOCKSv5 al inicio (repetible hasta 10 veces) | *(sin usuarios)* |
| `-N` | Deshabilita `disectors_enabled` (preparado para 2.ª entrega) | habilitado (`on`) |
| `-h` / `-v` | Muestra ayuda / versión y termina con código `0` | — |

- **Credenciales administrativas (MNGP/1.0):** variables de entorno `SOCKS5_ADMIN_USER` y `SOCKS5_ADMIN_PASS` (por defecto `admin:admin`).
- **Access log:** se emite por `stdout` en formato `<timestamp UTC> ACCESS user=<user|-> client=<ip:port> dest=<host:port|-> status=0x<rep>`.
- **Alta concurrencia (>500 clientes):** asegurarse de contar con suficientes descriptores abiertos en el SO (`ulimit -n 2048` mínimo; recomendado `8192`).

### Cliente de gestión (`socks5ctl`)

```bash
./socks5ctl [-L <addr>] [-P <port>] [-a <user>:<pass>] <subcomando>
```

*(Las opciones deben preceder al subcomando. Precedencia de credenciales: `-a` > `SOCKS5_ADMIN_USER`/`SOCKS5_ADMIN_PASS` > `admin:admin`.)*

Subcomandos disponibles:
- `metrics`
- `users list` | `users add <user> <pass>` | `users del <user>`
- `config get` | `config set bufsize <1024..65536>` | `config set disectors <on|off>`

Códigos de salida: `0` (éxito), `1` (error de red/protocolo/servidor), `2` (error de argumentos).

---

## Ejemplo rápido

```bash
# Terminal 1: levantar un servidor HTTP origen local de prueba
python3 -m http.server 9000 --bind 127.0.0.1

# Terminal 2: iniciar el servidor proxy
SOCKS5_ADMIN_USER=admin SOCKS5_ADMIN_PASS=secret ./socks5d -u alice:pass123

# Terminal 3: probar tráfico SOCKSv5 y administración en caliente
curl -sSI --socks5-hostname alice:pass123@127.0.0.1:1080 http://localhost:9000

export SOCKS5_ADMIN_USER=admin SOCKS5_ADMIN_PASS=secret
./socks5ctl metrics
./socks5ctl users add bob bobpass
./socks5ctl users list
./socks5ctl config set bufsize 32768
./socks5ctl config get
./socks5ctl users del bob
```

---

## Pruebas

```bash
# Unitarias (C / libcheck)
make test

# Sanitizers (ASan + UBSan)
make sanitize

# Integración y estrés (Python 3)
make clean && make
python3 tests/test_hito2_partial.py
python3 tests/test_hito3_proxy.py
python3 tests/test_hito4_mgmt.py
python3 tests/test_hito5_stress.py
python3 tests/plot_benchmarks.py

# Valgrind (memoria y FDs)
SOCKS5D_VALGRIND=1 python3 tests/test_hito3_proxy.py
SOCKS5D_VALGRIND=1 python3 tests/test_hito4_mgmt.py
```

---

## Estructura del repositorio

- `src/` — código fuente en C11 de `socks5d`, `socks5ctl` y suites unitarias (`*_test.c`)
- `Makefile` — archivo de construcción (genera `./socks5d`, `./socks5ctl` y artefactos en `build/`)
- `tests/` — pruebas de integración, suite de estrés y generador de gráficos (`plot_benchmarks.py`)
- `docs/rfc-mngp.txt` — especificación del protocolo de gestión `MNGP/1.0`
- `docs/informe.pdf` — informe técnico del proyecto
