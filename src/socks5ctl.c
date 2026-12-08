/**
 * socks5ctl.c - cliente CLI de monitoreo y configuración para socks5d (MNGP/1.0)
 */
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <netdb.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "mgmt_parser.h"
#include "users.h"

#define DEFAULT_MNG_ADDR   "127.0.0.1"
#define DEFAULT_MNG_PORT   8080
#define DEFAULT_ADMIN_USER "admin"
#define DEFAULT_ADMIN_PASS "admin"
#define IO_TIMEOUT_SEC     15
#define REPLY_LINE_MAX     (MGMT_MAX_LINE_LEN + 2)

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static unsigned char
ascii_tolower(const unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static bool
ascii_streqi(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static void
print_version(void) {
    fprintf(stdout,
            "socks5ctl version 0.1\n"
            "ITBA Protocolos de Comunicación 2026/2\n");
}

static void
print_usage(const char *progname) {
    fprintf(stdout,
            "Usage: %s [OPTION]... <command> [args...]\n"
            "\n"
            "Options:\n"
            "   -h               Imprime la ayuda y termina.\n"
            "   -v               Imprime información sobre la versión y termina.\n"
            "   -L <addr>        Dirección del servidor de gestión (default %s).\n"
            "   -P <port>        Puerto del servidor de gestión (default %u).\n"
            "   -a <user>:<pass> Credenciales de administración (default %s:%s).\n"
            "\n"
            "Commands:\n"
            "   metrics\n"
            "   users list\n"
            "   users add <user> <pass>\n"
            "   users del <user>\n"
            "   config get\n"
            "   config set bufsize <bytes>\n"
            "   config set disectors <on|off>\n"
            "\n",
            progname,
            DEFAULT_MNG_ADDR,
            (unsigned)DEFAULT_MNG_PORT,
            DEFAULT_ADMIN_USER,
            DEFAULT_ADMIN_PASS);
}

static bool
parse_port(const char *s, unsigned short *out) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    char *end = NULL;
    errno     = 0;
    const long val = strtol(s, &end, 10);
    if (end == s || *end != '\0'
        || ((val == LONG_MIN || val == LONG_MAX) && errno == ERANGE)
        || val < 1 || val > USHRT_MAX) {
        return false;
    }
    *out = (unsigned short)val;
    return true;
}

static bool
valid_param_token(const char *s, const size_t max_len) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p <= 0x20 || *p == 0x7F) {
            /* Rechaza espacios, tabs, CR, LF y caracteres de control */
            return false;
        }
        len++;
        if (len > max_len) {
            return false;
        }
    }
    return true;
}

static bool
valid_uint_str(const char *s) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    size_t val = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        const size_t digit = (size_t)(*p - '0');
        if (val > (SIZE_MAX - digit) / 10) {
            return false;
        }
        val = val * 10 + digit;
    }
    return true;
}

static bool
parse_admin_creds(const char *spec, char *user_out, size_t user_sz,
                  char *pass_out, size_t pass_sz) {
    if (spec == NULL) {
        return false;
    }
    const char *colon = strchr(spec, ':');
    if (colon == NULL) {
        return false;
    }
    const size_t ulen = (size_t)(colon - spec);
    const char  *pass = colon + 1;
    const size_t plen = strlen(pass);

    if (ulen == 0 || ulen >= user_sz || plen == 0 || plen >= pass_sz) {
        return false;
    }
    memcpy(user_out, spec, ulen);
    user_out[ulen] = '\0';
    memcpy(pass_out, pass, plen + 1);

    if (!valid_param_token(user_out, USERS_MAX_LEN) ||
        !valid_param_token(pass_out, USERS_MAX_LEN)) {
        secure_zero(user_out, user_sz);
        secure_zero(pass_out, pass_sz);
        return false;
    }
    return true;
}

static void
load_env_cred(const char *env_name, const char *fallback, char *dst, size_t dst_size) {
    const char *val = getenv(env_name);
    if (val != NULL) {
        if (valid_param_token(val, USERS_MAX_LEN) && strlen(val) < dst_size) {
            snprintf(dst, dst_size, "%s", val);
            return;
        }
        fprintf(stderr,
                "warning: %s is invalid (expected 1..%d printable non-whitespace chars), "
                "falling back to default\n",
                env_name, USERS_MAX_LEN);
    }
    snprintf(dst, dst_size, "%s", fallback);
}

static bool
is_reply_ok(const char *line) {
    return strncmp(line, "+OK", 3) == 0 && (line[3] == '\0' || line[3] == ' ');
}

static bool
is_reply_err(const char *line) {
    return strncmp(line, "-ERR", 4) == 0 && (line[4] == '\0' || line[4] == ' ');
}

////////////////////////////////////////////////////////////////////
// I/O de red (manejo de lecturas y escrituras parciales)

struct line_reader {
    int    fd;
    char   buf[2048];
    size_t pos;
    size_t len;
};

static void
line_reader_init(struct line_reader *lr, const int fd) {
    lr->fd  = fd;
    lr->pos = 0;
    lr->len = 0;
}

static int
connect_mgmt(const char *addr, const unsigned short port) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    const int gai_err    = getaddrinfo(addr, port_str, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "error resolving %s:%u: %s\n", addr, (unsigned)port,
                gai_strerror(gai_err));
        return -1;
    }

    int fd         = -1;
    int last_errno = 0;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        const int cand = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (cand < 0) {
            last_errno = errno;
            continue;
        }

        const struct timeval tv = {
            .tv_sec  = IO_TIMEOUT_SEC,
            .tv_usec = 0,
        };
        setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(cand, rp->ai_addr, rp->ai_addrlen) == 0) {
            fd = cand;
            break;
        }
        last_errno = errno;
        close(cand);
    }

    freeaddrinfo(res);

    if (fd < 0) {
        fprintf(stderr, "error connecting to %s:%u: %s\n", addr, (unsigned)port,
                strerror(last_errno != 0 ? last_errno : ECONNREFUSED));
    }
    return fd;
}

static bool
send_all(const int fd, const char *data, const size_t len) {
    size_t sent = 0;
    while (sent < len) {
        const ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            errno = EPIPE;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

/**
 * Lee una línea terminada en "\r\n" y la copia sin el terminador en `out`.
 * Retorna true si tuvo éxito, false ante EOF, error de I/O, framing inválido o línea muy larga.
 */
static bool
read_line(struct line_reader *lr, char *out, const size_t out_size) {
    size_t idx    = 0;
    bool   saw_cr = false;

    while (true) {
        if (lr->pos == lr->len) {
            ssize_t n;
            do {
                n = recv(lr->fd, lr->buf, sizeof(lr->buf), 0);
            } while (n < 0 && errno == EINTR);
            if (n <= 0) {
                return false;
            }
            lr->pos = 0;
            lr->len = (size_t)n;
        }

        const char c = lr->buf[lr->pos++];
        if (saw_cr) {
            if (c == '\n') {
                out[idx] = '\0';
                return true;
            }
            return false;
        }
        if (c == '\0' || c == '\n') {
            return false;
        }
        if (c == '\r') {
            saw_cr = true;
            continue;
        }
        if (idx + 1 >= out_size) {
            return false;
        }
        out[idx++] = c;
    }
}

static void
send_quit_best_effort(const int fd, struct line_reader *lr) {
    if (send_all(fd, "QUIT\r\n", 6)) {
        char bye[REPLY_LINE_MAX];
        (void)read_line(lr, bye, sizeof(bye));
    }
}

static void
print_server_err(const char *line) {
    if (strncmp(line, "-ERR ", 5) == 0 && line[5] != '\0') {
        fprintf(stderr, "server error: %s\n", line + 5);
    } else {
        fprintf(stderr, "server error: %s\n", line);
    }
}

////////////////////////////////////////////////////////////////////
// Punto de entrada

int
main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    const char    *mng_addr = DEFAULT_MNG_ADDR;
    unsigned short mng_port = DEFAULT_MNG_PORT;

    char admin_user[USERS_MAX_LEN + 1];
    char admin_pass[USERS_MAX_LEN + 1];
    snprintf(admin_user, sizeof(admin_user), "%s", DEFAULT_ADMIN_USER);
    snprintf(admin_pass, sizeof(admin_pass), "%s", DEFAULT_ADMIN_PASS);
    bool creds_from_cli = false;

    int ret = 0;

    static const struct option long_options[] = {
        {0, 0, 0, 0}
    };

    int c;
    while ((c = getopt_long(argc, argv, "+hL:P:a:v", long_options, NULL)) != -1) {
        switch (c) {
            case 'h':
                print_usage(argv[0]);
                goto cleanup_creds;
            case 'v':
                print_version();
                goto cleanup_creds;
            case 'L':
                if (optarg == NULL || optarg[0] == '\0') {
                    fprintf(stderr, "invalid management address\n");
                    ret = 2;
                    goto cleanup_creds;
                }
                mng_addr = optarg;
                break;
            case 'P':
                if (!parse_port(optarg, &mng_port)) {
                    fprintf(stderr, "port should be in the range of 1-65535: %s\n", optarg);
                    ret = 2;
                    goto cleanup_creds;
                }
                break;
            case 'a':
                if (!parse_admin_creds(optarg, admin_user, sizeof(admin_user),
                                       admin_pass, sizeof(admin_pass))) {
                    fprintf(stderr, "invalid credentials format, expected <user>:<pass>\n");
                    ret = 2;
                    goto cleanup_creds;
                }
                creds_from_cli = true;
                break;
            default:
                fprintf(stderr, "Try '%s -h' for more information.\n", argv[0]);
                ret = 2;
                goto cleanup_creds;
        }
    }

    const int npos = argc - optind;
    if (npos <= 0) {
        fprintf(stderr, "missing command. Try '%s -h' for usage.\n", argv[0]);
        ret = 2;
        goto cleanup_creds;
    }

    if (!creds_from_cli) {
        load_env_cred("SOCKS5_ADMIN_USER", DEFAULT_ADMIN_USER, admin_user, sizeof(admin_user));
        load_env_cred("SOCKS5_ADMIN_PASS", DEFAULT_ADMIN_PASS, admin_pass, sizeof(admin_pass));
    }

    char **pos           = argv + optind;
    char   wire_cmd[MGMT_MAX_LINE_LEN + 1];
    bool   multiline     = false;
    bool   cmd_has_secret = false;
    int    cmd_len       = -1;

    if (strcmp(pos[0], "metrics") == 0) {
        if (npos != 1) {
            fprintf(stderr, "usage: %s [OPTION]... metrics\n", argv[0]);
            ret = 2;
            goto cleanup_creds;
        }
        cmd_len   = snprintf(wire_cmd, sizeof(wire_cmd), "METRICS\r\n");
        multiline = true;
    } else if (strcmp(pos[0], "users") == 0) {
        if (npos < 2) {
            fprintf(stderr, "missing users subcommand (list|add|del)\n");
            ret = 2;
            goto cleanup_creds;
        }
        if (strcmp(pos[1], "list") == 0) {
            if (npos != 2) {
                fprintf(stderr, "usage: %s [OPTION]... users list\n", argv[0]);
                ret = 2;
                goto cleanup_creds;
            }
            cmd_len   = snprintf(wire_cmd, sizeof(wire_cmd), "USERS LIST\r\n");
            multiline = true;
        } else if (strcmp(pos[1], "add") == 0) {
            if (npos != 4) {
                fprintf(stderr, "usage: %s [OPTION]... users add <user> <pass>\n", argv[0]);
                ret = 2;
                goto cleanup_creds;
            }
            if (!valid_param_token(pos[2], USERS_MAX_LEN) ||
                !valid_param_token(pos[3], USERS_MAX_LEN)) {
                fprintf(stderr, "invalid username or password (1..%d printable non-whitespace chars)\n",
                        USERS_MAX_LEN);
                ret = 2;
                goto cleanup_creds;
            }
            cmd_len        = snprintf(wire_cmd, sizeof(wire_cmd), "USERS ADD %s %s\r\n", pos[2], pos[3]);
            cmd_has_secret = true;
        } else if (strcmp(pos[1], "del") == 0) {
            if (npos != 3) {
                fprintf(stderr, "usage: %s [OPTION]... users del <user>\n", argv[0]);
                ret = 2;
                goto cleanup_creds;
            }
            if (!valid_param_token(pos[2], USERS_MAX_LEN)) {
                fprintf(stderr, "invalid username (1..%d printable non-whitespace chars)\n",
                        USERS_MAX_LEN);
                ret = 2;
                goto cleanup_creds;
            }
            cmd_len = snprintf(wire_cmd, sizeof(wire_cmd), "USERS DEL %s\r\n", pos[2]);
        } else {
            fprintf(stderr, "unknown users subcommand: %s\n", pos[1]);
            ret = 2;
            goto cleanup_creds;
        }
    } else if (strcmp(pos[0], "config") == 0) {
        if (npos < 2) {
            fprintf(stderr, "missing config subcommand (get|set)\n");
            ret = 2;
            goto cleanup_creds;
        }
        if (strcmp(pos[1], "get") == 0) {
            if (npos != 2) {
                fprintf(stderr, "usage: %s [OPTION]... config get\n", argv[0]);
                ret = 2;
                goto cleanup_creds;
            }
            cmd_len   = snprintf(wire_cmd, sizeof(wire_cmd), "CONFIG GET\r\n");
            multiline = true;
        } else if (strcmp(pos[1], "set") == 0) {
            if (npos < 3) {
                fprintf(stderr, "missing config set key (bufsize|disectors)\n");
                ret = 2;
                goto cleanup_creds;
            }
            if (strcmp(pos[2], "bufsize") == 0) {
                if (npos != 4) {
                    fprintf(stderr, "usage: %s [OPTION]... config set bufsize <bytes>\n", argv[0]);
                    ret = 2;
                    goto cleanup_creds;
                }
                if (!valid_uint_str(pos[3])) {
                    fprintf(stderr, "invalid buffer size: %s\n", pos[3]);
                    ret = 2;
                    goto cleanup_creds;
                }
                cmd_len = snprintf(wire_cmd, sizeof(wire_cmd), "CONFIG SET BUFSIZE %s\r\n", pos[3]);
            } else if (strcmp(pos[2], "disectors") == 0) {
                if (npos != 4) {
                    fprintf(stderr, "usage: %s [OPTION]... config set disectors <on|off>\n", argv[0]);
                    ret = 2;
                    goto cleanup_creds;
                }
                const char *val = NULL;
                if (ascii_streqi(pos[3], "on")) {
                    val = "on";
                } else if (ascii_streqi(pos[3], "off")) {
                    val = "off";
                } else {
                    fprintf(stderr, "invalid disectors value (expected on|off): %s\n", pos[3]);
                    ret = 2;
                    goto cleanup_creds;
                }
                cmd_len = snprintf(wire_cmd, sizeof(wire_cmd), "CONFIG SET DISECTORS %s\r\n", val);
            } else {
                fprintf(stderr, "unknown config key: %s\n", pos[2]);
                ret = 2;
                goto cleanup_creds;
            }
        } else {
            fprintf(stderr, "unknown config subcommand: %s\n", pos[1]);
            ret = 2;
            goto cleanup_creds;
        }
    } else {
        fprintf(stderr, "unknown command: %s\n", pos[0]);
        ret = 2;
        goto cleanup_creds;
    }

    if (cmd_len < 0 || (size_t)cmd_len > MGMT_MAX_LINE_LEN) {
        fprintf(stderr, "command exceeds protocol line limit (%d bytes)\n", MGMT_MAX_LINE_LEN);
        ret = 2;
        goto cleanup_cmd;
    }

    char auth_cmd[MGMT_MAX_LINE_LEN + 1];
    const int auth_len = snprintf(auth_cmd, sizeof(auth_cmd), "AUTH %s %s\r\n",
                                  admin_user, admin_pass);
    if (auth_len < 0 || (size_t)auth_len > MGMT_MAX_LINE_LEN) {
        fprintf(stderr, "AUTH command exceeds protocol line limit (%d bytes)\n", MGMT_MAX_LINE_LEN);
        secure_zero(auth_cmd, sizeof(auth_cmd));
        ret = 2;
        goto cleanup_cmd;
    }

    const int fd = connect_mgmt(mng_addr, mng_port);
    if (fd < 0) {
        secure_zero(auth_cmd, sizeof(auth_cmd));
        ret = 1;
        goto cleanup_cmd;
    }

    struct line_reader lr;
    line_reader_init(&lr, fd);
    char line[REPLY_LINE_MAX];

    /* 1. Leer saludo inicial */
    if (!read_line(&lr, line, sizeof(line))) {
        fprintf(stderr, "error reading server greeting\n");
        secure_zero(auth_cmd, sizeof(auth_cmd));
        ret = 1;
        goto cleanup_fd;
    }
    if (!is_reply_ok(line)) {
        fprintf(stderr, "unexpected server greeting: %s\n", line);
        secure_zero(auth_cmd, sizeof(auth_cmd));
        ret = 1;
        goto cleanup_fd;
    }

    /* 2. Autenticar */
    const bool auth_sent = send_all(fd, auth_cmd, (size_t)auth_len);
    secure_zero(auth_cmd, sizeof(auth_cmd));
    if (!auth_sent) {
        fprintf(stderr, "error sending AUTH command: %s\n", strerror(errno));
        ret = 1;
        goto cleanup_fd;
    }

    if (!read_line(&lr, line, sizeof(line))) {
        fprintf(stderr, "error reading AUTH response\n");
        ret = 1;
        goto cleanup_fd;
    }
    if (is_reply_err(line)) {
        print_server_err(line);
        send_quit_best_effort(fd, &lr);
        ret = 1;
        goto cleanup_fd;
    }
    if (!is_reply_ok(line)) {
        fprintf(stderr, "unexpected AUTH response: %s\n", line);
        ret = 1;
        goto cleanup_fd;
    }

    /* 3. Enviar comando de operación */
    const bool cmd_sent = send_all(fd, wire_cmd, (size_t)cmd_len);
    if (cmd_has_secret) {
        secure_zero(wire_cmd, sizeof(wire_cmd));
    }
    if (!cmd_sent) {
        fprintf(stderr, "error sending command: %s\n", strerror(errno));
        ret = 1;
        goto cleanup_fd;
    }

    /* 4. Leer y mostrar respuesta */
    if (!read_line(&lr, line, sizeof(line))) {
        fprintf(stderr, "error reading command response\n");
        ret = 1;
        goto cleanup_fd;
    }
    if (is_reply_err(line)) {
        print_server_err(line);
        send_quit_best_effort(fd, &lr);
        ret = 1;
        goto cleanup_fd;
    }
    if (!is_reply_ok(line)) {
        fprintf(stderr, "unexpected command response: %s\n", line);
        ret = 1;
        goto cleanup_fd;
    }

    if (multiline) {
        while (true) {
            if (!read_line(&lr, line, sizeof(line))) {
                fprintf(stderr, "truncated multiline response from server\n");
                ret = 1;
                goto cleanup_fd;
            }
            if (strcmp(line, ".") == 0) {
                break;
            }
            /* Des-escaping de dot-stuffing */
            const char *out_line = (line[0] == '.' && line[1] == '.') ? (line + 1) : line;
            printf("%s\n", out_line);
        }
    } else {
        if (line[3] == ' ' && line[4] != '\0') {
            printf("%s\n", line + 4);
        } else {
            printf("OK\n");
        }
    }

    /* 5. Cierre ordenado */
    send_quit_best_effort(fd, &lr);
    ret = 0;

cleanup_fd:
    close(fd);
cleanup_cmd:
    if (cmd_has_secret) {
        secure_zero(wire_cmd, sizeof(wire_cmd));
    }
cleanup_creds:
    secure_zero(admin_user, sizeof(admin_user));
    secure_zero(admin_pass, sizeof(admin_pass));
    return ret;
}
