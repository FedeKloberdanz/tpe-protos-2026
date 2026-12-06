/**
 * socks5nio.c - controla el flujo de un proxy SOCKSv5 (sockets no bloqueantes)
 */
#include <errno.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "auth.h"
#include "buffer.h"
#include "hello.h"
#include "netutils.h"
#include "socks5nio.h"
#include "stm.h"
#include "users.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

#define SOCKS5_BUFFER_SIZE 4096

/** Maquina de estados general SOCKSv5 (Hito 2: HELLO + AUTH) */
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

/*
 * Estructura principal de una conexión SOCKSv5.
 * Se reutiliza mediante un pool para evitar malloc/free por cada cliente.
 */
struct socks5 {
    /** Información del cliente */
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len;
    int                     client_fd;

    /** Información del origen (preparada para Hito 3) */
    struct sockaddr_storage origin_addr;
    socklen_t               origin_addr_len;
    int                     origin_fd;
    struct addrinfo        *origin_resolution;

    /** Máquina de estados */
    struct state_machine stm;

    /** Estado por fase del cliente */
    union {
        struct hello_st hello;
        struct auth_st  auth;
    } client;

    /** Buffers de I/O */
    uint8_t raw_buff_a[SOCKS5_BUFFER_SIZE];
    uint8_t raw_buff_b[SOCKS5_BUFFER_SIZE];
    buffer  read_buffer;
    buffer  write_buffer;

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

static const struct state_definition client_statbl[ERROR + 1];

static struct socks5 *
socks5_new(const int client_fd) {
    struct socks5 *ret;

    if (pool == NULL) {
        ret = malloc(sizeof(*ret));
    } else {
        ret  = pool;
        pool = pool->next;
        pool_size--;
    }

    if (ret == NULL) {
        return NULL;
    }

    memset(ret, 0, sizeof(*ret));

    ret->client_fd         = client_fd;
    ret->origin_fd         = -1;
    ret->origin_resolution = NULL;
    ret->references        = 1;

    ret->stm.initial   = HELLO_READ;
    ret->stm.max_state = ERROR;
    ret->stm.states    = client_statbl;
    stm_init(&ret->stm);

    buffer_init(&ret->read_buffer, N(ret->raw_buff_a), ret->raw_buff_a);
    buffer_init(&ret->write_buffer, N(ret->raw_buff_b), ret->raw_buff_b);

    return ret;
}

static void
socks5_cleanup_fields(struct socks5 *s) {
    if (s->origin_resolution != NULL) {
        freeaddrinfo(s->origin_resolution);
        s->origin_resolution = NULL;
    }
    memset(s->username, 0, sizeof(s->username));
    s->authenticated = false;
}

/** Realmente libera la memoria del objeto */
static void
socks5_destroy_(struct socks5 *s) {
    socks5_cleanup_fields(s);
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
        socks5_cleanup_fields(s);
        if (pool_size < max_pool) {
            s->next = pool;
            pool    = s;
            pool_size++;
        } else {
            free(s);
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
        goto fail;
    }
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
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            ret = HELLO_READ;
        } else {
            ret = ERROR;
        }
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
                if (SELECTOR_SUCCESS == selector_set_interest_key(key, OP_READ)) {
                    ret = AUTH_READ;
                } else {
                    ret = ERROR;
                }
            } else {
                // 0xFF (sin método aceptable) ya enviado, o 0x00 (placeholder Hito 2)
                ret = DONE;
            }
        }
    } else if (n == 0) {
        ret = ERROR;
    } else {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            ret = HELLO_WRITE;
        } else {
            ret = ERROR;
        }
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
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return AUTH_READ;
            }
            return ERROR;
        }
    }

    const enum auth_state st = auth_consume(d->rb, &d->parser, &error);
    if (auth_is_done(st, &error)) {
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
            // Tanto en éxito (placeholder hasta Hito 3) como en fallo (!= 0x00),
            // tras enviar los 2 bytes de respuesta se pasa a DONE.
            ret = DONE;
        }
    } else if (n == 0) {
        ret = ERROR;
    } else {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            ret = AUTH_WRITE;
        } else {
            ret = ERROR;
        }
    }

    return ret;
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
        .state = DONE,
    },
    {
        .state = ERROR,
    },
};

////////////////////////////////////////////////////////////////////
// Handlers top-level de la conexión

static void socksv5_done(struct selector_key *key);

static void
socksv5_read(struct selector_key *key) {
    struct state_machine    *stm = &ATTACHMENT(key)->stm;
    const enum socks_v5state st  = stm_handler_read(stm, key);

    if (ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_write(struct selector_key *key) {
    struct socks5        *s   = ATTACHMENT(key);
    struct state_machine *stm = &s->stm;
    enum socks_v5state    st  = stm_handler_write(stm, key);

    // Si al transicionar HELLO_WRITE -> AUTH_READ ya hay bytes en read_buffer
    // (pipelining), consumirlos directamente sin bloquear esperando OP_READ.
    if (AUTH_READ == st && buffer_can_read(&s->read_buffer)) {
        st = stm_handler_read(stm, key);
    }

    if (ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_block(struct selector_key *key) {
    struct state_machine    *stm = &ATTACHMENT(key)->stm;
    const enum socks_v5state st  = stm_handler_block(stm, key);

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
        s->client_fd = -1;
    } else if (key->fd == s->origin_fd) {
        s->origin_fd = -1;
    }

    close(key->fd);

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
