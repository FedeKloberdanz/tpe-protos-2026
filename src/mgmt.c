/**
 * mgmt.c - servidor no bloqueante del protocolo de gestión MNGP/1.0
 *
 * Corre sobre el mismo `selector` que SOCKSv5 con su propia máquina de estados
 * (`stm`), parser incremental byte a byte y soporte para lecturas/escrituras
 * parciales y pipelining de comandos.
 */
#include "mgmt.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "buffer.h"
#include "config.h"
#include "metrics.h"
#include "mgmt_parser.h"
#include "stm.h"
#include "users.h"

#define MGMT_READ_BUF_SIZE   2048
#define MGMT_WRITE_INIT_CAP  4096
#define MGMT_WRITE_MAX_CAP   (4 * 1024 * 1024)

#define MGMT_DEFAULT_USER    "admin"
#define MGMT_DEFAULT_PASS    "admin"
#define MGMT_GREETING        "+OK MNGP/1.0 ready\r\n"

enum mgmt_state {
    MGMT_WRITE = 0,
    MGMT_READ,
    MGMT_DONE,
    MGMT_ERROR,
};

struct mgmt_session {
    int                  fd;
    struct state_machine stm;
    struct mgmt_parser   parser;

    bool authenticated;
    bool closing;

    uint8_t  raw_read[MGMT_READ_BUF_SIZE];
    buffer   read_buffer;

    uint8_t *raw_write;
    size_t   write_cap;
    buffer   write_buffer;
};

#define ATTACHMENT(key) ((struct mgmt_session *)(key)->data)

/** Credenciales de administración (en memoria estática, limpiadas en mgmt_destroy) */
static char   admin_user[USERS_MAX_LEN + 1];
static size_t admin_user_len = 0;
static char   admin_pass[USERS_MAX_LEN + 1];
static size_t admin_pass_len = 0;

/** FD de reserva (/dev/null) para drenar conexiones ante EMFILE/ENFILE */
static int idle_fd = -1;

static const struct state_definition mgmt_statbl[MGMT_ERROR + 1];

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static bool
const_time_eq(const char *a, const size_t a_len, const char *b, const size_t b_len) {
    const size_t max_len = (a_len > b_len) ? a_len : b_len;
    uint8_t      diff    = (a_len != b_len) ? 1 : 0;
    for (size_t i = 0; i < max_len; i++) {
        const uint8_t ca = (i < a_len) ? (uint8_t)a[i] : 0;
        const uint8_t cb = (i < b_len) ? (uint8_t)b[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}

static bool
valid_admin_credential(const char *s, size_t *out_len) {
    if (s == NULL) {
        return false;
    }
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p <= 0x20 || *p == 0x7F) {
            return false;
        }
        len++;
        if (len > USERS_MAX_LEN) {
            return false;
        }
    }
    if (len == 0) {
        return false;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

static void
load_env_credential(const char *env_name, const char *fallback,
                    char *dst, size_t dst_size, size_t *out_len) {
    const char *val = getenv(env_name);
    if (val != NULL) {
        size_t len = 0;
        if (valid_admin_credential(val, &len) && len < dst_size) {
            memcpy(dst, val, len + 1);
            *out_len = len;
            return;
        }
        fprintf(stderr,
                "warning: %s is invalid (expected 1..%d printable non-whitespace chars), "
                "falling back to default\n",
                env_name, USERS_MAX_LEN);
    }
    const size_t flen = strlen(fallback);
    memcpy(dst, fallback, flen + 1);
    *out_len = flen;
}

static void
mgmt_ensure_idle_fd(void) {
    if (idle_fd == -1) {
        idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    }
}

void
mgmt_init(void) {
    load_env_credential("SOCKS5_ADMIN_USER", MGMT_DEFAULT_USER,
                        admin_user, sizeof(admin_user), &admin_user_len);
    load_env_credential("SOCKS5_ADMIN_PASS", MGMT_DEFAULT_PASS,
                        admin_pass, sizeof(admin_pass), &admin_pass_len);
    mgmt_ensure_idle_fd();
}

void
mgmt_destroy(void) {
    secure_zero(admin_user, sizeof(admin_user));
    secure_zero(admin_pass, sizeof(admin_pass));
    admin_user_len = 0;
    admin_pass_len = 0;
    if (idle_fd >= 0) {
        close(idle_fd);
        idle_fd = -1;
    }
}

////////////////////////////////////////////////////////////////////
// Helpers de escritura en el buffer dinámico de salida

static bool
mgmt_write_ensure(struct mgmt_session *s, const size_t needed) {
    size_t avail = 0;
    buffer_write_ptr(&s->write_buffer, &avail);
    if (avail >= needed) {
        return true;
    }

    buffer_compact(&s->write_buffer);
    buffer_write_ptr(&s->write_buffer, &avail);
    if (avail >= needed) {
        return true;
    }

    const size_t used = (size_t)(s->write_buffer.write - s->write_buffer.read);
    if (needed > MGMT_WRITE_MAX_CAP || used > MGMT_WRITE_MAX_CAP - needed) {
        return false;
    }

    size_t new_cap = (s->write_cap > 0) ? s->write_cap : MGMT_WRITE_INIT_CAP;
    while (new_cap < used + needed) {
        if (new_cap >= MGMT_WRITE_MAX_CAP / 2) {
            new_cap = MGMT_WRITE_MAX_CAP;
            break;
        }
        new_cap *= 2;
    }
    if (new_cap < used + needed) {
        return false;
    }

    uint8_t *tmp = malloc(new_cap);
    if (tmp == NULL) {
        return false;
    }
    if (used > 0) {
        memcpy(tmp, s->write_buffer.read, used);
    }
    if (s->raw_write != NULL) {
        secure_zero(s->raw_write, s->write_cap);
        free(s->raw_write);
    }
    s->raw_write = tmp;
    s->write_cap = new_cap;
    buffer_init(&s->write_buffer, new_cap, tmp);
    buffer_write_adv(&s->write_buffer, (ssize_t)used);
    return true;
}

static bool
mgmt_write_bytes(struct mgmt_session *s, const char *data, const size_t len) {
    if (len == 0) {
        return true;
    }
    if (!mgmt_write_ensure(s, len)) {
        return false;
    }
    size_t   avail = 0;
    uint8_t *ptr   = buffer_write_ptr(&s->write_buffer, &avail);
    if (avail < len) {
        return false;
    }
    memcpy(ptr, data, len);
    buffer_write_adv(&s->write_buffer, (ssize_t)len);
    return true;
}

static bool
mgmt_write_str(struct mgmt_session *s, const char *str) {
    return mgmt_write_bytes(s, str, strlen(str));
}

static bool
mgmt_write_printf(struct mgmt_session *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);

    if (needed < 0) {
        return false;
    }
    const size_t ulen = (size_t)needed;
    if (!mgmt_write_ensure(s, ulen + 1)) {
        return false;
    }

    size_t   avail = 0;
    uint8_t *ptr   = buffer_write_ptr(&s->write_buffer, &avail);
    if (avail < ulen + 1) {
        return false;
    }

    va_start(ap, fmt);
    const int written = vsnprintf((char *)ptr, avail, fmt, ap);
    va_end(ap);

    if (written < 0 || (size_t)written != ulen) {
        return false;
    }
    buffer_write_adv(&s->write_buffer, (ssize_t)ulen);
    return true;
}

////////////////////////////////////////////////////////////////////
// Ejecución de comandos MNGP/1.0

static bool
execute_users_list(struct mgmt_session *s) {
    const size_t count = users_count();
    if (count == 0) {
        return mgmt_write_str(s, "+OK\r\n.\r\n");
    }

    const char **names = malloc(count * sizeof(*names));
    if (names == NULL) {
        return mgmt_write_str(s, "-ERR out of memory\r\n");
    }

    const size_t got = users_list(names, count);
    bool         ok  = mgmt_write_str(s, "+OK\r\n");
    for (size_t i = 0; ok && i < got; i++) {
        const char *name = names[i];
        /* Dot-stuffing estilo POP3/SMTP para nombres que comienzan con '.' */
        if (name[0] == '.') {
            ok = mgmt_write_bytes(s, ".", 1);
        }
        if (ok) {
            ok = mgmt_write_str(s, name);
        }
        if (ok) {
            ok = mgmt_write_bytes(s, "\r\n", 2);
        }
    }
    if (ok) {
        ok = mgmt_write_str(s, ".\r\n");
    }

    free(names);
    if (!ok) {
        buffer_reset(&s->write_buffer);
        return mgmt_write_str(s, "-ERR response too large\r\n");
    }
    return true;
}

static bool
execute_command(struct mgmt_session *s) {
    const struct mgmt_parser *p = &s->parser;

    if (p->cmd == MGMT_CMD_QUIT) {
        s->closing = true;
        return mgmt_write_str(s, "+OK bye\r\n");
    }

    if (p->cmd == MGMT_CMD_AUTH) {
        if (s->authenticated) {
            return mgmt_write_str(s, "-ERR already authenticated\r\n");
        }
        const size_t ulen   = strlen(p->arg1);
        const size_t plen   = strlen(p->arg2);
        const bool   u_ok   = const_time_eq(p->arg1, ulen, admin_user, admin_user_len);
        const bool   p_ok   = const_time_eq(p->arg2, plen, admin_pass, admin_pass_len);
        if (u_ok && p_ok) {
            s->authenticated = true;
            return mgmt_write_str(s, "+OK authenticated\r\n");
        }
        return mgmt_write_str(s, "-ERR invalid credentials\r\n");
    }

    if (!s->authenticated) {
        return mgmt_write_str(s, "-ERR authentication required\r\n");
    }

    switch (p->cmd) {
        case MGMT_CMD_METRICS: {
            struct metrics_snapshot m;
            metrics_get(&m);
            return mgmt_write_printf(
                s,
                "+OK\r\n"
                "total_connections=%" PRIu64 "\r\n"
                "current_connections=%" PRIu64 "\r\n"
                "max_concurrent_connections=%" PRIu64 "\r\n"
                "bytes_client_to_origin=%" PRIu64 "\r\n"
                "bytes_origin_to_client=%" PRIu64 "\r\n"
                "bytes_transferred=%" PRIu64 "\r\n"
                "connect_success=%" PRIu64 "\r\n"
                "connect_failed=%" PRIu64 "\r\n"
                "log_lines_dropped=%" PRIu64 "\r\n"
                ".\r\n",
                m.total_connections,
                m.current_connections,
                m.max_concurrent_connections,
                m.bytes_client_to_origin,
                m.bytes_origin_to_client,
                m.bytes_transferred,
                m.connect_success,
                m.connect_failed,
                m.log_lines_dropped);
        }

        case MGMT_CMD_USERS_LIST:
            return execute_users_list(s);

        case MGMT_CMD_USERS_ADD: {
            const enum users_status us = users_add(p->arg1, p->arg2);
            switch (us) {
                case USERS_OK:
                    return mgmt_write_str(s, "+OK user added\r\n");
                case USERS_ALREADY_EXISTS:
                    return mgmt_write_str(s, "-ERR user already exists\r\n");
                case USERS_INVALID_ARG:
                    return mgmt_write_str(s, "-ERR invalid user or password\r\n");
                case USERS_ENOMEM:
                    return mgmt_write_str(s, "-ERR out of memory\r\n");
                default:
                    return mgmt_write_str(s, "-ERR unable to add user\r\n");
            }
        }

        case MGMT_CMD_USERS_DEL: {
            const enum users_status us = users_remove(p->arg1);
            switch (us) {
                case USERS_OK:
                    return mgmt_write_str(s, "+OK user deleted\r\n");
                case USERS_NOT_FOUND:
                    return mgmt_write_str(s, "-ERR user not found\r\n");
                case USERS_INVALID_ARG:
                    return mgmt_write_str(s, "-ERR invalid username\r\n");
                default:
                    return mgmt_write_str(s, "-ERR unable to delete user\r\n");
            }
        }

        case MGMT_CMD_CONFIG_GET:
            return mgmt_write_printf(
                s,
                "+OK\r\n"
                "io_buffer_size=%zu\r\n"
                "disectors_enabled=%s\r\n"
                ".\r\n",
                config_get_io_buffer_size(),
                config_get_disectors_enabled() ? "on" : "off");

        case MGMT_CMD_CONFIG_SET_BUFSIZE:
            if (config_set_io_buffer_size(p->bufsize_val)) {
                return mgmt_write_str(s, "+OK\r\n");
            }
            return mgmt_write_str(s, "-ERR invalid buffer size\r\n");

        case MGMT_CMD_CONFIG_SET_DISECTORS:
            config_set_disectors_enabled(p->disectors_val);
            return mgmt_write_str(s, "+OK\r\n");

        default:
            return mgmt_write_str(s, "-ERR unknown command\r\n");
    }
}

////////////////////////////////////////////////////////////////////
// Handlers de estados de la STM

static unsigned
mgmt_write_ready(struct selector_key *key) {
    struct mgmt_session *s = ATTACHMENT(key);

    if (buffer_can_read(&s->write_buffer)) {
        size_t         count = 0;
        const uint8_t *ptr   = buffer_read_ptr(&s->write_buffer, &count);
        const ssize_t  n     = send(key->fd, ptr, count, MSG_NOSIGNAL);

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return MGMT_WRITE;
            }
            return MGMT_ERROR;
        }
        if (n == 0) {
            return MGMT_ERROR;
        }
        buffer_read_adv(&s->write_buffer, n);
    }

    if (buffer_can_read(&s->write_buffer)) {
        return MGMT_WRITE;
    }

    if (s->closing) {
        return MGMT_DONE;
    }

    if (SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
        return MGMT_ERROR;
    }
    return MGMT_READ;
}

static unsigned
mgmt_read_ready(struct selector_key *key) {
    struct mgmt_session *s = ATTACHMENT(key);

    if (!buffer_can_read(&s->read_buffer)) {
        size_t   count = 0;
        uint8_t *ptr   = buffer_write_ptr(&s->read_buffer, &count);
        if (count == 0) {
            buffer_compact(&s->read_buffer);
            ptr = buffer_write_ptr(&s->read_buffer, &count);
        }
        const ssize_t n = recv(key->fd, ptr, count, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return MGMT_READ;
            }
            return MGMT_ERROR;
        }
        if (n == 0) {
            return MGMT_DONE;
        }
        buffer_write_adv(&s->read_buffer, n);
    }

    bool                         errored = false;
    const enum mgmt_parser_state pst     = mgmt_parser_consume(&s->read_buffer, &s->parser, &errored);

    if (!mgmt_parser_is_done(pst, &errored)) {
        return MGMT_READ;
    }

    bool ok = false;
    if (errored) {
        if (mgmt_parser_is_fatal(pst)) {
            s->closing = true;
        }
        ok = mgmt_write_printf(s, "-ERR %s\r\n", mgmt_parser_error_msg(pst));
    } else {
        ok = execute_command(s);
    }

    /* Limpiar inmediatamente posibles contraseñas en parser y cola libre de raw_read */
    mgmt_parser_close(&s->parser);
    mgmt_parser_init(&s->parser);
    buffer_compact(&s->read_buffer);
    secure_zero(s->read_buffer.write,
                (size_t)(s->read_buffer.limit - s->read_buffer.write));

    if (!ok) {
        return MGMT_ERROR;
    }
    if (SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return MGMT_ERROR;
    }
    return MGMT_WRITE;
}

static const struct state_definition mgmt_statbl[MGMT_ERROR + 1] = {
    {
        .state          = MGMT_WRITE,
        .on_write_ready = mgmt_write_ready,
    },
    {
        .state         = MGMT_READ,
        .on_read_ready = mgmt_read_ready,
    },
    {
        .state = MGMT_DONE,
    },
    {
        .state = MGMT_ERROR,
    },
};

////////////////////////////////////////////////////////////////////
// Handlers de selector y ciclo de vida

static void mgmt_done(struct selector_key *key);

static void
mgmt_read(struct selector_key *key) {
    struct state_machine *stm = &ATTACHMENT(key)->stm;
    if (mgmt_statbl[stm_state(stm)].on_read_ready == NULL) {
        return;
    }
    const enum mgmt_state st = stm_handler_read(stm, key);
    if (st == MGMT_DONE || st == MGMT_ERROR) {
        mgmt_done(key);
    }
}

static void
mgmt_write(struct selector_key *key) {
    struct mgmt_session  *s   = ATTACHMENT(key);
    struct state_machine *stm = &s->stm;
    if (mgmt_statbl[stm_state(stm)].on_write_ready == NULL) {
        return;
    }
    enum mgmt_state st = stm_handler_write(stm, key);

    /* Pipelining: si al terminar de escribir ya hay bytes en read_buffer, procesarlos */
    if (st == MGMT_READ && buffer_can_read(&s->read_buffer)) {
        st = stm_handler_read(stm, key);
    }

    if (st == MGMT_DONE || st == MGMT_ERROR) {
        mgmt_done(key);
    }
}

static void
mgmt_session_free(struct mgmt_session *s) {
    if (s == NULL) {
        return;
    }
    mgmt_parser_close(&s->parser);
    secure_zero(s->raw_read, sizeof(s->raw_read));
    if (s->raw_write != NULL) {
        secure_zero(s->raw_write, s->write_cap);
        free(s->raw_write);
        s->raw_write = NULL;
    }
    s->write_cap = 0;
    free(s);
}

static void
mgmt_close(struct selector_key *key) {
    struct mgmt_session *s = ATTACHMENT(key);
    if (s == NULL) {
        return;
    }
    if (key->fd == s->fd) {
        s->fd = -1;
    }
    close(key->fd);
    mgmt_ensure_idle_fd();
    stm_handler_close(&s->stm, key);
    mgmt_session_free(s);
}

static void
mgmt_done(struct selector_key *key) {
    struct mgmt_session *s = ATTACHMENT(key);
    if (s == NULL) {
        return;
    }
    if (s->fd != -1) {
        /* mgmt_close() realiza el único close(key->fd) */
        selector_unregister_fd(key->s, s->fd);
    }
}

static const struct fd_handler mgmt_handler = {
    .handle_read  = mgmt_read,
    .handle_write = mgmt_write,
    .handle_close = mgmt_close,
};

static struct mgmt_session *
mgmt_session_new(const int fd) {
    struct mgmt_session *s = calloc(1, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }

    s->raw_write = malloc(MGMT_WRITE_INIT_CAP);
    if (s->raw_write == NULL) {
        free(s);
        return NULL;
    }
    s->write_cap = MGMT_WRITE_INIT_CAP;

    s->fd = fd;
    buffer_init(&s->read_buffer, sizeof(s->raw_read), s->raw_read);
    buffer_init(&s->write_buffer, s->write_cap, s->raw_write);

    mgmt_parser_init(&s->parser);

    s->stm.initial   = MGMT_WRITE;
    s->stm.max_state = MGMT_ERROR;
    s->stm.states    = mgmt_statbl;
    stm_init(&s->stm);

    if (!mgmt_write_str(s, MGMT_GREETING)) {
        mgmt_session_free(s);
        return NULL;
    }

    return s;
}

void
mgmt_passive_accept(struct selector_key *key) {
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len = sizeof(client_addr);

    const int client = accept(key->fd, (struct sockaddr *)&client_addr, &client_addr_len);
    if (client == -1) {
        if ((errno == EMFILE || errno == ENFILE) && idle_fd >= 0) {
            close(idle_fd);
            idle_fd = -1;
            const int extra = accept(key->fd, NULL, NULL);
            if (extra >= 0) {
                close(extra);
            }
            idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        }
        return;
    }
    mgmt_ensure_idle_fd();

    if (selector_fd_set_nio(client) == -1) {
        close(client);
        return;
    }

    struct mgmt_session *s = mgmt_session_new(client);
    if (s == NULL) {
        close(client);
        return;
    }

    if (SELECTOR_SUCCESS != selector_register(key->s, client, &mgmt_handler, OP_WRITE, s)) {
        mgmt_session_free(s);
        close(client);
        return;
    }
}
