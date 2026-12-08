/**
 * socks5nio.c - controla el flujo de un proxy SOCKSv5 (sockets no bloqueantes)
 */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "auth.h"
#include "buffer.h"
#include "config.h"
#include "hello.h"
#include "logger.h"
#include "metrics.h"
#include "netutils.h"
#include "request.h"
#include "resolver.h"
#include "socks5nio.h"
#include "stm.h"
#include "users.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

/** Maquina de estados general SOCKSv5 */
enum socks_v5state {
    /**
     * Recibe el saludo `hello` del cliente (RFC 1928) y lo procesa.
     * Intereses: OP_READ sobre client_fd.
     */
    HELLO_READ = 0,

    /**
     * Envía la respuesta de selección de método al cliente.
     * Intereses: OP_WRITE sobre client_fd.
     */
    HELLO_WRITE,

    /**
     * Recibe credenciales usuario/contraseña (RFC 1929) y las valida.
     * Intereses: OP_READ sobre client_fd.
     */
    AUTH_READ,

    /**
     * Envía la respuesta de autenticación RFC 1929 al cliente.
     * Intereses: OP_WRITE sobre client_fd.
     */
    AUTH_WRITE,

    /**
     * Recibe el request SOCKSv5 (consumiendo primero lo ya bufereado).
     * Intereses: OP_READ sobre client_fd.
     */
    REQUEST_READ,

    /**
     * Espera la resolución DNS (hilo detached + selector_notify_block).
     * Intereses: OP_NOOP sobre client_fd. Evento: handle_block en client_fd.
     */
    REQUEST_RESOLV,

    /**
     * Espera que termine el connect() no bloqueante al origen.
     * Intereses: OP_NOOP sobre client_fd, OP_WRITE sobre origin_fd.
     */
    REQUEST_CONNECTING,

    /**
     * Envía la respuesta al request.
     * Intereses: OP_WRITE sobre client_fd, OP_NOOP sobre origin_fd.
     */
    REQUEST_WRITE,

    /**
     * Copia bidireccional cliente <-> origen con backpressure y half-close.
     * Intereses: calculados en cada evento según buffers y `duplex`.
     */
    COPY,

    // Estados terminales
    DONE,
    ERROR,
};

////////////////////////////////////////////////////////////////////
// Definición de variables por estado

/** Usado por HELLO_READ y HELLO_WRITE */
struct hello_st {
    buffer              *rb, *wb;
    struct hello_parser  parser;
    uint8_t              method;
};

/** Usado por AUTH_READ y AUTH_WRITE */
struct auth_st {
    buffer             *rb, *wb;
    struct auth_parser  parser;
    uint8_t             status;
};

/** Usado por REQUEST_READ */
struct request_st {
    buffer               *rb, *wb;
    struct request_parser parser;
};

/** Un extremo de la copia en COPY */
struct copy {
    /** descriptor de este extremo (apunta a client_fd / origin_fd) */
    int         *fd;
    /** buffer donde se escribe lo leído de este extremo */
    buffer      *rb;
    /** buffer de donde se lee lo que se escribe a este extremo */
    buffer      *wb;
    /** sentidos aún abiertos: OP_READ (lectura) y/o OP_WRITE (escritura) */
    fd_interest  duplex;
    /** true si escribir a este extremo es enviar al origen (métricas) */
    bool         to_origin;
    struct copy *other;
};

/*
 * Estructura principal de una conexión SOCKSv5.
 * Se reutiliza mediante un pool para evitar malloc/free por cada cliente.
 */
struct socks5 {
    /** Información del cliente */
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len;
    int                     client_fd;

    /** Información del origen */
    struct sockaddr_storage origin_addr;
    socklen_t               origin_addr_len;
    int                     origin_fd;
    /** lista retornada por getaddrinfo() (ownership) */
    struct addrinfo        *origin_resolution;
    /** próximo candidato a intentar en connect() */
    struct addrinfo        *origin_current;
    /** entrada sintética para ATYP IPv4 / IPv6 (apunta a origin_addr) */
    struct addrinfo         literal_ai;
    /** último errno de un intento de conexión fallido */
    int                     last_connect_errno;
    /** resolución DNS en curso (NULL si no hay) */
    struct dns_job         *dns_job;

    /** Request parseado (fuera de la union: se usa luego para el log) */
    struct request request;
    bool           request_parsed;
    uint8_t        reply_status;

    /** Máquina de estados */
    struct state_machine stm;

    /** Estado por fase del cliente */
    union {
        struct hello_st   hello;
        struct auth_st    auth;
        struct request_st request;
    } client;

    /** Estado de COPY */
    struct copy client_copy;
    struct copy origin_copy;

    /**
     * Buffers de I/O: un único bloque de 2 * raw_buff_size bytes alocado
     * según config_get_io_buffer_size() (se preserva al reutilizar del pool
     * si el tamaño no cambió).
     */
    uint8_t *raw_buff;
    size_t   raw_buff_size;
    /** cliente -> origen (durante el handshake: lo recibido del cliente) */
    buffer   read_buffer;
    /** origen -> cliente (durante el handshake: las respuestas) */
    buffer   write_buffer;

    /** Identidad autenticada */
    bool authenticated;
    char username[USERS_MAX_LEN + 1];

    /** Conteo de referencias (1 por fd registrado) y enlace de pool */
    unsigned       references;
    struct socks5 *next;
};

////////////////////////////////////////////////////////////////////
// Pool de objetos `struct socks5`

static const unsigned max_pool  = 50;
static unsigned       pool_size = 0;
static struct socks5 *pool      = NULL;

/** FD de reserva (/dev/null) para drenar conexiones ante EMFILE/ENFILE */
static int idle_fd = -1;

static const struct state_definition client_statbl[ERROR + 1];

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static void
socksv5_ensure_idle_fd(void) {
    if (idle_fd == -1) {
        idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    }
}

void
socksv5_init(void) {
    socksv5_ensure_idle_fd();
}

static struct socks5 *
socks5_new(const int client_fd) {
    struct socks5 *ret;

    if (pool == NULL) {
        ret = calloc(1, sizeof(*ret));
    } else {
        ret  = pool;
        pool = pool->next;
        pool_size--;
    }

    if (ret == NULL) {
        return NULL;
    }

    // preservar los buffers de un objeto reutilizado del pool
    uint8_t *raw      = ret->raw_buff;
    size_t   raw_size = ret->raw_buff_size;
    memset(ret, 0, sizeof(*ret));

    const size_t want = config_get_io_buffer_size();
    if (raw == NULL || raw_size != want) {
        free(raw);
        raw_size = want;
        raw      = malloc(2 * raw_size);
        if (raw == NULL) {
            free(ret);
            return NULL;
        }
    }
    ret->raw_buff      = raw;
    ret->raw_buff_size = raw_size;

    ret->client_fd         = client_fd;
    ret->origin_fd         = -1;
    ret->origin_resolution = NULL;
    ret->references        = 1;

    ret->stm.initial   = HELLO_READ;
    ret->stm.max_state = ERROR;
    ret->stm.states    = client_statbl;
    stm_init(&ret->stm);

    buffer_init(&ret->read_buffer, raw_size, raw);
    buffer_init(&ret->write_buffer, raw_size, raw + raw_size);

    metrics_connection_opened();
    return ret;
}

/** Libera los recursos de la conexión (última referencia). */
static void
socks5_release_resources(struct socks5 *s) {
    resolver_release(s->dns_job);
    s->dns_job = NULL;
    if (s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }
    s->origin_current = NULL;
    secure_zero(s->username, sizeof(s->username));
    s->authenticated = false;
    if (s->raw_buff != NULL && s->raw_buff_size > 0) {
        secure_zero(s->raw_buff, 2 * s->raw_buff_size);
    }
    metrics_connection_closed();
}

/** Realmente libera la memoria del objeto (ya sin recursos de conexión) */
static void
socks5_destroy_(struct socks5 *s) {
    if (s->raw_buff != NULL && s->raw_buff_size > 0) {
        secure_zero(s->raw_buff, 2 * s->raw_buff_size);
    }
    free(s->raw_buff);
    free(s);
}

/**
 * Destruye un `struct socks5`, teniendo en cuenta las referencias y el pool.
 */
static void
socks5_destroy(struct socks5 *s) {
    if (s == NULL) {
        return;
    }
    if (s->references <= 1) {
        socks5_release_resources(s);
        if (pool_size < max_pool) {
            s->next = pool;
            pool    = s;
            pool_size++;
        } else {
            socks5_destroy_(s);
        }
    } else {
        s->references -= 1;
    }
}

void
socksv5_pool_destroy(void) {
    struct socks5 *next, *s;
    for (s = pool; s != NULL; s = next) {
        next = s->next;
        socks5_destroy_(s);
    }
    pool      = NULL;
    pool_size = 0;
    if (idle_fd >= 0) {
        close(idle_fd);
        idle_fd = -1;
    }
}

/** Obtiene el struct (socks5 *) desde la llave de selección */
#define ATTACHMENT(key) ((struct socks5 *)(key)->data)

////////////////////////////////////////////////////////////////////
// Handlers de selección

static void socksv5_read(struct selector_key *key);
static void socksv5_write(struct selector_key *key);
static void socksv5_block(struct selector_key *key);
static void socksv5_close(struct selector_key *key);

static const struct fd_handler socks5_handler = {
    .handle_read  = socksv5_read,
    .handle_write = socksv5_write,
    .handle_close = socksv5_close,
    .handle_block = socksv5_block,
};

/** Intenta aceptar una nueva conexión entrante */
void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len = sizeof(client_addr);
    struct socks5          *state           = NULL;

    const int client = accept(key->fd, (struct sockaddr *)&client_addr, &client_addr_len);
    if (client == -1) {
        if ((errno == EMFILE || errno == ENFILE) && idle_fd >= 0) {
            // Liberar temporalmente el FD de reserva para drenar y descartar la
            // conexión entrante, evitando busy-loop en ppoll() sobre el socket pasivo.
            close(idle_fd);
            idle_fd = -1;
            const int extra = accept(key->fd, NULL, NULL);
            if (extra >= 0) {
                close(extra);
            }
            idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        }
        goto fail;
    }
    socksv5_ensure_idle_fd();
    if (selector_fd_set_nio(client) == -1) {
        goto fail;
    }
    state = socks5_new(client);
    if (state == NULL) {
        goto fail;
    }
    memcpy(&state->client_addr, &client_addr, client_addr_len);
    state->client_addr_len = client_addr_len;

    if (SELECTOR_SUCCESS != selector_register(key->s, client, &socks5_handler, OP_READ, state)) {
        goto fail;
    }
    return;

fail:
    if (client != -1) {
        close(client);
    }
    socks5_destroy(state);
}

static bool
is_transient_errno(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

////////////////////////////////////////////////////////////////////
// HELLO (RFC 1928)

/**
 * Callback de selección de método:
 * - Si el cliente ofrece 0x02 (USERNAME/PASSWORD), se selecciona 0x02 siempre
 *   (incluso si users_count() == 0, para fallar en AUTH y evitar que borrar
 *   el último usuario en runtime deje el proxy abierto).
 * - Se acepta 0x00 únicamente cuando nunca se cargaron usuarios y el cliente
 *   no ofreció 0x02.
 */
static void
on_hello_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *selected = p->data;

    if (SOCKS_HELLO_USERNAME_PASSWORD == method) {
        *selected = SOCKS_HELLO_USERNAME_PASSWORD;
    } else if (SOCKS_HELLO_NOAUTHENTICATION_REQUIRED == method
               && *selected == SOCKS_HELLO_NO_ACCEPTABLE_METHODS
               && !users_auth_required()) {
        *selected = SOCKS_HELLO_NOAUTHENTICATION_REQUIRED;
    }
}

static void
hello_read_init(const unsigned state, struct selector_key *key) {
    (void)state;
    struct hello_st *d = &ATTACHMENT(key)->client.hello;

    d->rb                              = &ATTACHMENT(key)->read_buffer;
    d->wb                              = &ATTACHMENT(key)->write_buffer;
    d->method                          = SOCKS_HELLO_NO_ACCEPTABLE_METHODS;
    d->parser.data                     = &d->method;
    d->parser.on_authentication_method = on_hello_method;
    hello_parser_init(&d->parser);
}

static void
hello_read_close(const unsigned state, struct selector_key *key) {
    (void)state;
    hello_parser_close(&ATTACHMENT(key)->client.hello.parser);
}

static unsigned
hello_process(const struct hello_st *d) {
    if (-1 == hello_marshall(d->wb, d->method)) {
        return ERROR;
    }
    return HELLO_WRITE;
}

static unsigned
hello_read(struct selector_key *key) {
    struct hello_st *d     = &ATTACHMENT(key)->client.hello;
    unsigned         ret   = HELLO_READ;
    bool             error = false;
    size_t           count;
    uint8_t         *ptr = buffer_write_ptr(d->rb, &count);
    ssize_t          n   = recv(key->fd, ptr, count, 0);

    if (n > 0) {
        buffer_write_adv(d->rb, n);
        const enum hello_state st = hello_consume(d->rb, &d->parser, &error);
        if (hello_is_done(st, &error)) {
            if (error) {
                ret = ERROR;
            } else if (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_WRITE)) {
                ret = hello_process(d);
            } else {
                ret = ERROR;
            }
        }
    } else if (n == 0) {
        ret = ERROR;
    } else {
        ret = is_transient_errno() ? HELLO_READ : ERROR;
    }

    return error ? ERROR : ret;
}

static unsigned
hello_write(struct selector_key *key) {
    struct hello_st *d   = &ATTACHMENT(key)->client.hello;
    unsigned         ret = HELLO_WRITE;
    size_t           count;
    uint8_t         *ptr = buffer_read_ptr(d->wb, &count);
    ssize_t          n   = send(key->fd, ptr, count, MSG_NOSIGNAL);

    if (n > 0) {
        buffer_read_adv(d->wb, n);
        if (!buffer_can_read(d->wb)) {
            if (d->method == SOCKS_HELLO_USERNAME_PASSWORD) {
                ret = (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_READ)) ? AUTH_READ : ERROR;
            } else if (d->method == SOCKS_HELLO_NOAUTHENTICATION_REQUIRED) {
                ret = (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_READ)) ? REQUEST_READ : ERROR;
            } else {
                // 0xFF (sin método aceptable) ya enviado
                ret = DONE;
            }
        }
    } else if (n == 0) {
        ret = ERROR;
    } else {
        ret = is_transient_errno() ? HELLO_WRITE : ERROR;
    }

    return ret;
}

////////////////////////////////////////////////////////////////////
// AUTH (RFC 1929)

static void
auth_read_init(const unsigned state, struct selector_key *key) {
    (void)state;
    struct auth_st *d = &ATTACHMENT(key)->client.auth;

    d->rb     = &ATTACHMENT(key)->read_buffer;
    d->wb     = &ATTACHMENT(key)->write_buffer;
    d->status = SOCKS_AUTH_FAILURE;
    auth_parser_init(&d->parser);
}

static void
auth_read_close(const unsigned state, struct selector_key *key) {
    (void)state;
    auth_parser_close(&ATTACHMENT(key)->client.auth.parser);
}

static unsigned
auth_process(struct selector_key *key) {
    struct socks5  *s = ATTACHMENT(key);
    struct auth_st *d = &s->client.auth;

    const bool no_embedded_nul =
        (strlen(d->parser.uname) == d->parser.ulen) &&
        (strlen(d->parser.passwd) == d->parser.plen);

    if (no_embedded_nul && users_validate(d->parser.uname, d->parser.passwd)) {
        d->status        = SOCKS_AUTH_SUCCESS;
        s->authenticated = true;
        memcpy(s->username, d->parser.uname, d->parser.ulen + 1);
    } else {
        d->status = SOCKS_AUTH_FAILURE;
    }

    if (-1 == auth_marshall(d->wb, d->status)) {
        return ERROR;
    }
    return AUTH_WRITE;
}

static unsigned
auth_read(struct selector_key *key) {
    struct auth_st *d     = &ATTACHMENT(key)->client.auth;
    unsigned        ret   = AUTH_READ;
    bool            error = false;

    // Si ya hay bytes en read_buffer (pipelining tras HELLO), consumirlos primero
    if (!buffer_can_read(d->rb)) {
        size_t   count;
        uint8_t *ptr = buffer_write_ptr(d->rb, &count);
        ssize_t  n   = recv(key->fd, ptr, count, 0);

        if (n > 0) {
            buffer_write_adv(d->rb, n);
        } else if (n == 0) {
            return ERROR;
        } else {
            return is_transient_errno() ? AUTH_READ : ERROR;
        }
    }

    const enum auth_state st = auth_consume(d->rb, &d->parser, &error);
    if (auth_is_done(st, &error)) {
        // Limpiar de inmediato los bytes de contraseña ya consumidos en read_buffer
        buffer_compact(d->rb);
        secure_zero(d->rb->write, (size_t)(d->rb->limit - d->rb->write));
        if (error) {
            ret = ERROR;
        } else if (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_WRITE)) {
            ret = auth_process(key);
        } else {
            ret = ERROR;
        }
    }

    return error ? ERROR : ret;
}

static unsigned
auth_write(struct selector_key *key) {
    struct auth_st *d   = &ATTACHMENT(key)->client.auth;
    unsigned        ret = AUTH_WRITE;
    size_t          count;
    uint8_t        *ptr = buffer_read_ptr(d->wb, &count);
    ssize_t         n   = send(key->fd, ptr, count, MSG_NOSIGNAL);

    if (n > 0) {
        buffer_read_adv(d->wb, n);
        if (!buffer_can_read(d->wb)) {
            if (d->status == SOCKS_AUTH_SUCCESS) {
                ret = (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_READ)) ? REQUEST_READ : ERROR;
            } else {
                // credenciales inválidas: tras enviar los 2 bytes se cierra
                ret = DONE;
            }
        }
    } else if (n == 0) {
        ret = ERROR;
    } else {
        ret = is_transient_errno() ? AUTH_WRITE : ERROR;
    }

    return ret;
}

////////////////////////////////////////////////////////////////////
// REQUEST (RFC 1928 secciones 4, 5 y 6)

/**
 * Único punto donde se decide la respuesta al request: la serializa en
 * write_buffer (con BND.ADDR/BND.PORT reales vía getsockname() si hubo
 * éxito), registra el acceso y las métricas, y pasa a REQUEST_WRITE.
 * Puede invocarse con la key del cliente o del origen.
 */
static unsigned
request_reply(struct selector_key *key, struct socks5 *s, const uint8_t rep) {
    struct sockaddr_storage bnd;
    socklen_t               bnd_len = sizeof(bnd);
    const struct sockaddr  *bnd_ptr = NULL;

    if (rep == SOCKS_REP_SUCCEEDED && s->origin_fd != -1
        && getsockname(s->origin_fd, (struct sockaddr *)&bnd, &bnd_len) == 0) {
        bnd_ptr = (const struct sockaddr *)&bnd;
    }

    // Ya definido el resultado final, liberar la lista DNS para no retenerla en COPY
    if (s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }
    s->origin_current = NULL;

    s->reply_status = rep;
    logger_access(s->authenticated ? s->username : NULL,
                  (const struct sockaddr *)&s->client_addr,
                  s->request_parsed ? &s->request : NULL, rep);
    metrics_connect_result(rep);

    if (-1 == request_marshall(&s->write_buffer, rep, bnd_ptr)) {
        return ERROR;
    }
    if (s->origin_fd != -1
        && SELECTOR_SUCCESS != selector_set_interest(key->s, s->origin_fd, OP_NOOP)) {
        return ERROR;
    }
    if (SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_WRITE)) {
        return ERROR;
    }
    return REQUEST_WRITE;
}

/**
 * Intenta conectar al candidato actual (`origin_current`) y, ante fallos
 * inmediatos, a los siguientes. Nunca bloquea: connect() no bloqueante.
 */
static unsigned
request_connect_next(struct selector_key *key, struct socks5 *s) {
    while (s->origin_current != NULL) {
        struct addrinfo *ai = s->origin_current;
        s->origin_current   = ai->ai_next;  // próximo candidato si éste falla

        const int fd = socket(ai->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            s->last_connect_errno = errno;
            continue;
        }
        if (selector_fd_set_nio(fd) == -1) {
            s->last_connect_errno = errno;
            close(fd);
            continue;
        }

        const int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (r == -1 && errno != EINPROGRESS && errno != EINTR) {
            // fallo inmediato (ECONNREFUSED, ENETUNREACH, ...): siguiente IP
            s->last_connect_errno = errno;
            close(fd);
            continue;
        }

        const fd_interest interest = (r == 0) ? OP_NOOP : OP_WRITE;
        if (SELECTOR_SUCCESS != selector_register(key->s, fd, &socks5_handler, interest, s)) {
            s->last_connect_errno = ENOMEM;
            close(fd);
            continue;
        }
        // ahora client_fd y origin_fd referencian al mismo struct socks5
        s->origin_fd = fd;
        s->references++;

        if (r == 0) {
            return request_reply(key, s, SOCKS_REP_SUCCEEDED);
        }
        return REQUEST_CONNECTING;
    }

    // se agotaron todas las direcciones
    return request_reply(key, s, errno_to_rep(s->last_connect_errno));
}

static void
request_read_init(const unsigned state, struct selector_key *key) {
    (void)state;
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    d->rb              = &s->read_buffer;
    d->wb              = &s->write_buffer;
    d->parser.request  = &s->request;
    s->request_parsed  = false;
    request_parser_init(&d->parser);
}

static void
request_read_close(const unsigned state, struct selector_key *key) {
    (void)state;
    request_parser_close(&ATTACHMENT(key)->client.request.parser);
}

static void
request_set_literal(struct socks5 *s, const int family) {
    memset(&s->literal_ai, 0, sizeof(s->literal_ai));
    s->literal_ai.ai_family   = family;
    s->literal_ai.ai_socktype = SOCK_STREAM;
    s->literal_ai.ai_protocol = IPPROTO_TCP;
    s->literal_ai.ai_addr     = (struct sockaddr *)&s->origin_addr;
    s->literal_ai.ai_addrlen  = s->origin_addr_len;
    s->literal_ai.ai_next     = NULL;
    s->origin_current         = &s->literal_ai;
}

static unsigned
request_process(struct selector_key *key, struct socks5 *s, const enum request_state st,
                const bool error) {
    if (error) {
        return request_reply(key, s, request_error_to_rep(st));
    }
    s->request_parsed     = true;
    s->last_connect_errno = EHOSTUNREACH;

    if (s->request.cmd != SOCKS_REQ_CMD_CONNECT) {
        return request_reply(key, s, SOCKS_REP_COMMAND_UNSUPPORTED);
    }

    // mientras se resuelve / conecta no se consume nada del cliente
    if (SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_NOOP)) {
        return ERROR;
    }

    switch (s->request.atyp) {
        case SOCKS_ATYP_IPV4: {
            struct sockaddr_in *in = (struct sockaddr_in *)&s->origin_addr;
            memset(&s->origin_addr, 0, sizeof(s->origin_addr));
            in->sin_family     = AF_INET;
            in->sin_addr       = s->request.dst_addr.ipv4;
            in->sin_port       = s->request.dst_port;
            s->origin_addr_len = sizeof(*in);
            request_set_literal(s, AF_INET);
            return request_connect_next(key, s);
        }
        case SOCKS_ATYP_IPV6: {
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&s->origin_addr;
            memset(&s->origin_addr, 0, sizeof(s->origin_addr));
            in6->sin6_family   = AF_INET6;
            in6->sin6_addr     = s->request.dst_addr.ipv6;
            in6->sin6_port     = s->request.dst_port;
            s->origin_addr_len = sizeof(*in6);
            request_set_literal(s, AF_INET6);
            return request_connect_next(key, s);
        }
        case SOCKS_ATYP_DOMAIN:
            if (strlen(s->request.dst_addr.fqdn) != s->request.fqdn_len) {
                // NUL embebido: no es un nombre resoluble
                return request_reply(key, s, SOCKS_REP_HOST_UNREACHABLE);
            }
            if (0 != resolver_start(key->s, s->client_fd, s->request.dst_addr.fqdn,
                                    s->request.dst_port, &s->dns_job)) {
                return request_reply(key, s, SOCKS_REP_GENERAL_FAILURE);
            }
            return REQUEST_RESOLV;
    }
    return request_reply(key, s, SOCKS_REP_ATYP_UNSUPPORTED);
}

static unsigned
request_read(struct selector_key *key) {
    struct socks5     *s     = ATTACHMENT(key);
    struct request_st *d     = &s->client.request;
    bool               error = false;

    if (key->fd != s->client_fd) {
        return REQUEST_READ;
    }

    // Pipelining: si ya hay bytes en read_buffer se consumen sin recv()
    if (!buffer_can_read(d->rb)) {
        size_t   count;
        uint8_t *ptr = buffer_write_ptr(d->rb, &count);
        if (count == 0) {
            buffer_compact(d->rb);
            ptr = buffer_write_ptr(d->rb, &count);
        }
        const ssize_t n = recv(key->fd, ptr, count, 0);
        if (n > 0) {
            buffer_write_adv(d->rb, n);
        } else if (n == 0) {
            return ERROR;
        } else {
            return is_transient_errno() ? REQUEST_READ : ERROR;
        }
    }

    const enum request_state st = request_consume(d->rb, &d->parser, &error);
    if (request_is_done(st, &error)) {
        return request_process(key, s, st, error);
    }
    return REQUEST_READ;
}

/**
 * Fin de la resolución DNS (handle_block sobre client_fd).
 */
static unsigned
request_resolv_done(struct selector_key *key) {
    struct socks5   *s       = ATTACHMENT(key);
    struct addrinfo *res     = NULL;
    int              gai_err = 0;
    int              sys_err = 0;

    if (s->dns_job == NULL || !resolver_take_result(s->dns_job, &res, &gai_err, &sys_err)) {
        // notificación espuria (por ejemplo, fd reutilizado): seguir esperando
        return REQUEST_RESOLV;
    }
    resolver_release(s->dns_job);
    s->dns_job = NULL;

    if (gai_err != 0 || res == NULL) {
        if (res != NULL) {
            freeaddrinfo(res);
        }
        return request_reply(key, s, gai_err != 0 ? gai_error_to_rep(gai_err, sys_err)
                                                  : SOCKS_REP_HOST_UNREACHABLE);
    }

    s->origin_resolution = res;
    s->origin_current    = res;
    return request_connect_next(key, s);
}

/**
 * connect() no bloqueante terminó (OP_WRITE sobre origin_fd): éxito o fallo.
 */
static unsigned
request_connecting(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    if (key->fd != s->origin_fd) {
        return REQUEST_CONNECTING;
    }

    int       err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(s->origin_fd, SOL_SOCKET, SO_ERROR, &err, &len) == -1) {
        err = errno;
    }

    if (err == 0) {
        struct sockaddr_storage peer;
        socklen_t               peer_len = sizeof(peer);
        if (getpeername(s->origin_fd, (struct sockaddr *)&peer, &peer_len) == 0) {
            return request_reply(key, s, SOCKS_REP_SUCCEEDED);
        }
        if (errno == ENOTCONN) {
            // evento espurio: el connect sigue en curso
            return REQUEST_CONNECTING;
        }
        err = errno;
    }

    // Fallback multi-IP: descartar este socket y probar con el siguiente.
    // socksv5_close() hace el close(), pone origin_fd = -1 y decrementa references.
    s->last_connect_errno = err;
    selector_unregister_fd(key->s, s->origin_fd);
    return request_connect_next(key, s);
}

static unsigned
request_write(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    buffer        *b = &s->write_buffer;

    if (key->fd != s->client_fd) {
        return REQUEST_WRITE;
    }

    size_t        count;
    uint8_t      *ptr = buffer_read_ptr(b, &count);
    const ssize_t n   = send(key->fd, ptr, count, MSG_NOSIGNAL);

    if (n > 0) {
        buffer_read_adv(b, n);
        if (!buffer_can_read(b)) {
            return (s->reply_status == SOCKS_REP_SUCCEEDED) ? COPY : DONE;
        }
        return REQUEST_WRITE;
    }
    if (n < 0 && is_transient_errno()) {
        return REQUEST_WRITE;
    }
    return ERROR;
}

////////////////////////////////////////////////////////////////////
// COPY

static bool
buffer_has_space(buffer *b) {
    return buffer_can_write(b) || b->read > b->data;
}

static fd_interest
copy_interest(struct copy *c) {
    fd_interest ret = OP_NOOP;
    if ((c->duplex & OP_READ) && buffer_has_space(c->rb)) {
        ret |= OP_READ;
    }
    if ((c->duplex & OP_WRITE) && buffer_can_read(c->wb)) {
        ret |= OP_WRITE;
    }
    return ret;
}

/** Recalcula los intereses de ambos extremos. Retorna el próximo estado. */
static unsigned
copy_update(fd_selector selector, struct socks5 *s) {
    if (s->client_copy.duplex == OP_NOOP && s->origin_copy.duplex == OP_NOOP) {
        return DONE;
    }
    struct copy *ends[] = {&s->client_copy, &s->origin_copy};
    for (unsigned i = 0; i < N(ends); i++) {
        if (*ends[i]->fd != -1
            && SELECTOR_SUCCESS != selector_set_interest(selector, *ends[i]->fd, copy_interest(ends[i]))) {
            return ERROR;
        }
    }
    return COPY;
}

static void
copy_init(const unsigned state, struct selector_key *key) {
    (void)state;
    struct socks5 *s = ATTACHMENT(key);
    struct copy   *c = &s->client_copy;
    struct copy   *o = &s->origin_copy;

    c->fd        = &s->client_fd;
    c->rb        = &s->read_buffer;
    c->wb        = &s->write_buffer;
    c->duplex    = OP_READ | OP_WRITE;
    c->to_origin = false;
    c->other     = o;

    o->fd        = &s->origin_fd;
    o->rb        = &s->write_buffer;
    o->wb        = &s->read_buffer;
    o->duplex    = OP_READ | OP_WRITE;
    o->to_origin = true;
    o->other     = c;

    // Si quedaron bytes del cliente (pipelining) el origen arranca con OP_WRITE
    copy_update(key->s, s);
}

static struct copy *
copy_ptr(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    if (key->fd == s->client_fd) {
        return &s->client_copy;
    }
    if (key->fd == s->origin_fd) {
        return &s->origin_copy;
    }
    return NULL;
}

/** Cierra el sentido de escritura de `c` (shutdown(SHUT_WR)) si aún estaba abierto. */
static void
copy_shutdown_write(struct copy *c) {
    if (c->duplex & OP_WRITE) {
        if (*c->fd != -1) {
            shutdown(*c->fd, SHUT_WR);
        }
        c->duplex &= ~OP_WRITE;
    }
}

static unsigned
copy_read(struct selector_key *key) {
    struct copy *c = copy_ptr(key);
    if (c == NULL) {
        return COPY;
    }
    buffer *b = c->rb;

    if (!buffer_can_write(b)) {
        buffer_compact(b);
    }
    size_t   count;
    uint8_t *ptr = buffer_write_ptr(b, &count);
    if (count > 0 && (c->duplex & OP_READ)) {
        const ssize_t n = recv(key->fd, ptr, count, 0);
        if (n > 0) {
            buffer_write_adv(b, n);
        } else if (n == 0) {
            // half-close: este extremo no enviará más datos
            c->duplex &= ~OP_READ;
            if (!buffer_can_read(b)) {
                copy_shutdown_write(c->other);
            }
        } else if (!is_transient_errno()) {
            return ERROR;
        }
    }
    return copy_update(key->s, ATTACHMENT(key));
}

static unsigned
copy_write(struct selector_key *key) {
    struct copy *c = copy_ptr(key);
    if (c == NULL) {
        return COPY;
    }
    buffer *b = c->wb;

    size_t   count;
    uint8_t *ptr = buffer_read_ptr(b, &count);
    if (count > 0 && (c->duplex & OP_WRITE)) {
        const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
        if (n > 0) {
            buffer_read_adv(b, n);
            metrics_add_bytes(c->to_origin, (size_t)n);
            if (!buffer_can_read(b) && !(c->other->duplex & OP_READ)) {
                // el otro extremo ya cerró y se drenó todo: propagar el FIN
                copy_shutdown_write(c);
            }
        } else if (n < 0 && !is_transient_errno()) {
            return ERROR;
        }
    }
    return copy_update(key->s, ATTACHMENT(key));
}

////////////////////////////////////////////////////////////////////
// Tabla de estados de la STM

static const struct state_definition client_statbl[] = {
    {
        .state         = HELLO_READ,
        .on_arrival    = hello_read_init,
        .on_departure  = hello_read_close,
        .on_read_ready = hello_read,
    },
    {
        .state          = HELLO_WRITE,
        .on_write_ready = hello_write,
    },
    {
        .state         = AUTH_READ,
        .on_arrival    = auth_read_init,
        .on_departure  = auth_read_close,
        .on_read_ready = auth_read,
    },
    {
        .state          = AUTH_WRITE,
        .on_write_ready = auth_write,
    },
    {
        .state         = REQUEST_READ,
        .on_arrival    = request_read_init,
        .on_departure  = request_read_close,
        .on_read_ready = request_read,
    },
    {
        .state          = REQUEST_RESOLV,
        .on_block_ready = request_resolv_done,
    },
    {
        .state          = REQUEST_CONNECTING,
        .on_write_ready = request_connecting,
    },
    {
        .state          = REQUEST_WRITE,
        .on_write_ready = request_write,
    },
    {
        .state          = COPY,
        .on_arrival     = copy_init,
        .on_read_ready  = copy_read,
        .on_write_ready = copy_write,
    },
    {
        .state = DONE,
    },
    {
        .state = ERROR,
    },
};

////////////////////////////////////////////////////////////////////
// Handlers top-level de la conexión

static void socksv5_done(struct selector_key *key);

/** Estados que necesitan handler de lectura/escritura en el estado actual */
static bool
state_has_read(const unsigned st) {
    return client_statbl[st].on_read_ready != NULL;
}

static bool
state_has_write(const unsigned st) {
    return client_statbl[st].on_write_ready != NULL;
}

static void
socksv5_read(struct selector_key *key) {
    struct state_machine *stm = &ATTACHMENT(key)->stm;

    // POLLHUP/POLLERR se despachan a handle_read: si el estado actual no lee,
    // se ignora (stm_handler_read abortaría).
    if (!state_has_read(stm_state(stm))) {
        return;
    }
    const enum socks_v5state st = stm_handler_read(stm, key);

    if (ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_write(struct selector_key *key) {
    struct socks5        *s   = ATTACHMENT(key);
    struct state_machine *stm = &s->stm;

    if (!state_has_write(stm_state(stm))) {
        return;
    }
    enum socks_v5state st = stm_handler_write(stm, key);

    // Pipelining: si al pasar a AUTH_READ / REQUEST_READ ya hay bytes en
    // read_buffer, consumirlos directamente sin esperar un nuevo OP_READ.
    if ((AUTH_READ == st || REQUEST_READ == st) && buffer_can_read(&s->read_buffer)) {
        st = stm_handler_read(stm, key);
    }

    if (ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_block(struct selector_key *key) {
    struct socks5        *s   = ATTACHMENT(key);
    struct state_machine *stm = &s->stm;

    // Una notificación puede llegar a un fd reutilizado por otra conexión:
    // solo se despacha si esta conexión realmente espera una resolución.
    if (key->fd != s->client_fd || REQUEST_RESOLV != stm_state(stm)) {
        return;
    }
    const enum socks_v5state st = stm_handler_block(stm, key);

    if (ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_close(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    if (s == NULL) {
        return;
    }

    if (key->fd == s->client_fd) {
        // Cancelar la resolución pendiente ANTES de cerrar client_fd: el hilo
        // DNS ya no notificará sobre este descriptor.
        resolver_release(s->dns_job);
        s->dns_job   = NULL;
        s->client_fd = -1;
    } else if (key->fd == s->origin_fd) {
        s->origin_fd = -1;
    }

    close(key->fd);
    socksv5_ensure_idle_fd();

    if (s->references <= 1) {
        stm_handler_close(&s->stm, key);
    }
    socks5_destroy(s);
}

static void
socksv5_done(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    if (s == NULL) {
        return;
    }

    const int fds[] = {
        s->client_fd,
        s->origin_fd,
    };

    for (unsigned i = 0; i < N(fds); i++) {
        if (fds[i] != -1) {
            // socksv5_close() cierra el descriptor al desregistrarse;
            // no cerrar nuevamente aquí para evitar double-close y no llamar a abort().
            selector_unregister_fd(key->s, fds[i]);
        }
    }
}
