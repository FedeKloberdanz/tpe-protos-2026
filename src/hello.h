#ifndef HELLO_H_8b4e1a2c9d7f0e3a5c6b1d4f9a2e7c8b
#define HELLO_H_8b4e1a2c9d7f0e3a5c6b1d4f9a2e7c8b

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

#define SOCKS_VERSION 0x05

enum socks_auth_method {
    SOCKS_HELLO_NOAUTHENTICATION_REQUIRED = 0x00,
    SOCKS_HELLO_USERNAME_PASSWORD         = 0x02,
    SOCKS_HELLO_NO_ACCEPTABLE_METHODS     = 0xFF,
};

/**
 * Estados del parser del saludo SOCKSv5 (RFC 1928 Sección 3):
 *   +----+----------+----------+
 *   |VER | NMETHODS | METHODS  |
 *   +----+----------+----------+
 *   | 1  |    1     | 1 to 255 |
 *   +----+----------+----------+
 */
enum hello_state {
    hello_version,
    hello_nmethods,
    hello_methods,
    hello_done,
    hello_error_unsupported_version,
};

struct hello_parser {
    /** Invocado por cada método de autenticación ofrecido por el cliente. */
    void (*on_authentication_method)(struct hello_parser *p, const uint8_t method);

    /** Puntero opaco provisto por el usuario del parser. */
    void *data;

    /******** campos privados ********/
    enum hello_state state;
    uint8_t          remaining;
};

/** Inicializa el parser (preserva `on_authentication_method` y `data`). */
void hello_parser_init(struct hello_parser *p);

/** Alimenta un único byte al parser y retorna el nuevo estado. */
enum hello_state hello_parser_feed(struct hello_parser *p, const uint8_t b);

/**
 * Consume bytes del buffer `b` hasta completar el mensaje `hello`, ocurrir un
 * error o agotar los bytes disponibles en `b`.
 */
enum hello_state hello_consume(buffer *b, struct hello_parser *p, bool *errored);

/**
 * Retorna true si el parser alcanzó un estado terminal (éxito o error).
 * Si `errored != NULL`, lo actualiza según si el estado terminal es de error.
 */
bool hello_is_done(const enum hello_state state, bool *errored);

/** Libera recursos internos del parser (no-op). */
void hello_parser_close(struct hello_parser *p);

/**
 * Serializa la respuesta de selección de método `[VER=0x05, METHOD]` en `b`.
 * Retorna 2 si tuvo éxito o -1 si no hay espacio suficiente en `b`.
 */
int hello_marshall(buffer *b, const uint8_t method);

#endif
