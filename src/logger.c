#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "buffer.h"
#include "logger.h"
#include "metrics.h"

#define LOGGER_BUFFER_SIZE 65536
#define LOGGER_LINE_MAX    2560

static uint8_t     raw_buffer[LOGGER_BUFFER_SIZE];
static buffer      log_buffer;
static fd_selector log_selector = NULL;
static bool        registered   = false;
static bool        broken       = true;   // hasta logger_init() no se escribe
static int         saved_flags  = -1;

static void logger_handle_write(struct selector_key *key);

static const struct fd_handler logger_handler = {
    .handle_read  = NULL,
    .handle_write = logger_handle_write,
    .handle_block = NULL,
    .handle_close = NULL,
};

/** Cuenta las líneas (\n) pendientes en el buffer, para métricas de descarte. */
static unsigned
pending_lines(void) {
    size_t         n;
    const uint8_t *ptr   = buffer_read_ptr(&log_buffer, &n);
    unsigned       lines = 0;
    for (size_t i = 0; i < n; i++) {
        if (ptr[i] == '\n') {
            lines++;
        }
    }
    return lines;
}

/**
 * stdout dejó de ser escribible: se desregistra, se descarta lo pendiente
 * (contabilizándolo) y todo intento posterior se cuenta como descartado.
 */
static void
logger_mark_broken(void) {
    for (unsigned i = pending_lines(); i > 0; i--) {
        metrics_log_dropped();
    }
    buffer_reset(&log_buffer);
    broken = true;
    if (registered) {
        registered = false;
        selector_unregister_fd(log_selector, STDOUT_FILENO);
    }
}

/**
 * Intenta volcar el buffer sin bloquear.
 * Retorna true si quedaron datos pendientes (hay que esperar OP_WRITE).
 */
static bool
logger_flush(void) {
    while (!broken && log_buffer.data != NULL && buffer_can_read(&log_buffer)) {
        size_t   n;
        uint8_t *ptr = buffer_read_ptr(&log_buffer, &n);
        ssize_t  w   = write(STDOUT_FILENO, ptr, n);
        if (w > 0) {
            buffer_read_adv(&log_buffer, w);
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        } else {
            // EPIPE (lector cerrado; SIGPIPE ignorada), EIO, EBADF, ...
            logger_mark_broken();
        }
    }
    return false;
}

static void
logger_update_interest(const bool pending) {
    if (registered) {
        selector_set_interest(log_selector, STDOUT_FILENO, pending ? OP_WRITE : OP_NOOP);
    }
}

static void
logger_handle_write(struct selector_key *key) {
    (void)key;
    // El selector despacha POLLHUP/POLLERR hacia handle_write. Se verifica
    // explícitamente (poll con timeout 0, no bloquea) para no entrar en un
    // busy-loop si el descriptor quedó colgado sin que write() falle.
    struct pollfd pfd = {.fd = STDOUT_FILENO, .events = POLLOUT, .revents = 0};
    if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        logger_mark_broken();
        return;
    }
    logger_update_interest(logger_flush());
}

void
logger_init(fd_selector s) {
    buffer_init(&log_buffer, sizeof(raw_buffer), raw_buffer);
    log_selector = s;
    registered   = false;
    broken       = true;

    saved_flags = fcntl(STDOUT_FILENO, F_GETFL, 0);
    if (saved_flags == -1) {
        return;  // stdout cerrado: todo se contará como descartado
    }
    if (fcntl(STDOUT_FILENO, F_SETFL, saved_flags | O_NONBLOCK) == -1) {
        saved_flags = -1;
        return;
    }
    if (SELECTOR_SUCCESS != selector_register(s, STDOUT_FILENO, &logger_handler, OP_NOOP, NULL)) {
        fcntl(STDOUT_FILENO, F_SETFL, saved_flags);
        saved_flags = -1;
        return;
    }
    registered = true;
    broken     = false;
}

void
logger_close(void) {
    if (registered) {
        registered = false;
        selector_unregister_fd(log_selector, STDOUT_FILENO);
    }
    // vuelco final best-effort sin bloquear (stdout sigue en O_NONBLOCK)
    logger_flush();
    if (log_buffer.data != NULL && buffer_can_read(&log_buffer)) {
        for (unsigned i = pending_lines(); i > 0; i--) {
            metrics_log_dropped();
        }
        buffer_reset(&log_buffer);
    }
    if (saved_flags != -1) {
        fcntl(STDOUT_FILENO, F_SETFL, saved_flags);
        saved_flags = -1;
    }
    broken       = true;
    log_selector = NULL;
}

////////////////////////////////////////////////////////////////////
// Formateo

/** Escapa bytes no imprimibles / espacios / '\\' como \xHH. */
static void
sanitize(char *out, const size_t out_size, const char *in, const size_t in_len) {
    static const char hex[] = "0123456789abcdef";
    size_t            j     = 0;

    for (size_t i = 0; i < in_len && j + 1 < out_size; i++) {
        const unsigned char c = (unsigned char)in[i];
        if (c >= 0x21 && c <= 0x7E && c != '\\') {
            out[j++] = (char)c;
        } else {
            if (j + 4 >= out_size) {
                break;
            }
            out[j++] = '\\';
            out[j++] = 'x';
            out[j++] = hex[c >> 4];
            out[j++] = hex[c & 0x0F];
        }
    }
    out[j] = '\0';
}

static void
format_sockaddr(char *out, const size_t out_size, const struct sockaddr *addr) {
    char ip[INET6_ADDRSTRLEN];

    if (addr != NULL && addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip)) != NULL) {
            snprintf(out, out_size, "%s:%u", ip, (unsigned)ntohs(in->sin_port));
            return;
        }
    } else if (addr != NULL && addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        if (inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip)) != NULL) {
            snprintf(out, out_size, "[%s]:%u", ip, (unsigned)ntohs(in6->sin6_port));
            return;
        }
    }
    snprintf(out, out_size, "-");
}

static void
format_dest(char *out, const size_t out_size, const struct request *req) {
    char host[SOCKS_FQDN_MAX_LEN * 4 + 1];
    char ip[INET6_ADDRSTRLEN];

    if (req == NULL) {
        snprintf(out, out_size, "-");
        return;
    }
    const unsigned port = ntohs(req->dst_port);
    switch (req->atyp) {
        case SOCKS_ATYP_IPV4:
            if (inet_ntop(AF_INET, &req->dst_addr.ipv4, ip, sizeof(ip)) != NULL) {
                snprintf(out, out_size, "%s:%u", ip, port);
                return;
            }
            break;
        case SOCKS_ATYP_IPV6:
            if (inet_ntop(AF_INET6, &req->dst_addr.ipv6, ip, sizeof(ip)) != NULL) {
                snprintf(out, out_size, "[%s]:%u", ip, port);
                return;
            }
            break;
        case SOCKS_ATYP_DOMAIN:
            sanitize(host, sizeof(host), req->dst_addr.fqdn, req->fqdn_len);
            snprintf(out, out_size, "%s:%u", host, port);
            return;
    }
    snprintf(out, out_size, "-");
}

static void
format_timestamp(char *out, const size_t out_size) {
    struct timespec ts;
    struct tm       tm;
    char            base[32];

    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &tm);
    strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(out, out_size, "%s.%03ldZ", base, ts.tv_nsec / 1000000L);
}

void
logger_access(const char *user, const struct sockaddr *client,
              const struct request *req, const uint8_t rep) {
    if (broken) {
        metrics_log_dropped();
        return;
    }

    char ts[48];
    char user_s[255 * 4 + 1];
    char client_s[INET6_ADDRSTRLEN + 16];
    char dest_s[SOCKS_FQDN_MAX_LEN * 4 + 16];
    char line[LOGGER_LINE_MAX];

    format_timestamp(ts, sizeof(ts));
    if (user == NULL || user[0] == '\0') {
        snprintf(user_s, sizeof(user_s), "-");
    } else {
        sanitize(user_s, sizeof(user_s), user, strlen(user));
    }
    format_sockaddr(client_s, sizeof(client_s), client);
    format_dest(dest_s, sizeof(dest_s), req);

    int len = snprintf(line, sizeof(line), "%s ACCESS user=%s client=%s dest=%s status=0x%02x\n",
                       ts, user_s, client_s, dest_s, (unsigned)rep);
    if (len <= 0) {
        metrics_log_dropped();
        return;
    }
    if ((size_t)len >= sizeof(line)) {
        len              = (int)sizeof(line) - 1;
        line[len - 1]    = '\n';
    }

    size_t space;
    buffer_write_ptr(&log_buffer, &space);
    if (space < (size_t)len) {
        buffer_compact(&log_buffer);
    }
    uint8_t *ptr = buffer_write_ptr(&log_buffer, &space);
    if (space < (size_t)len) {
        metrics_log_dropped();
        return;
    }
    memcpy(ptr, line, (size_t)len);
    buffer_write_adv(&log_buffer, len);

    logger_update_interest(logger_flush());
}
