#ifndef AUTH_H_2a7e9c4f1b6d8e0a3c5f7b9d1e4a6c8f
#define AUTH_H_2a7e9c4f1b6d8e0a3c5f7b9d1e4a6c8f

#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

#define SOCKS_AUTH_VERSION 0x01
#define SOCKS_AUTH_MAX_LEN 255

enum socks_auth_status {
    SOCKS_AUTH_SUCCESS = 0x00,
    SOCKS_AUTH_FAILURE = 0x01,
};

/**
 * Estados del parser de sub-negociación usuario/contraseña (RFC 1929):
 *   +----+------+----------+------+----------+
 *   |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
 *   +----+------+----------+------+----------+
 *   | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
 *   +----+------+----------+------+----------+
 */
enum auth_state {
    auth_version,
    auth_ulen,
    auth_uname,
    auth_plen,
    auth_passwd,
    auth_done,
    auth_error_unsupported_version,
    auth_error_invalid_length,
};

struct auth_parser {
    enum auth_state state;
    uint8_t         ulen;
    uint8_t         plen;
    uint16_t        read_idx;
    char            uname[SOCKS_AUTH_MAX_LEN + 1];
    char            passwd[SOCKS_AUTH_MAX_LEN + 1];
};

/** Inicializa el parser de autenticación RFC 1929. */
void auth_parser_init(struct auth_parser *p);

/** Alimenta un único byte al parser y retorna el nuevo estado. */
enum auth_state auth_parser_feed(struct auth_parser *p, const uint8_t b);

/**
 * Consume bytes del buffer `b` hasta completar el mensaje `auth`, ocurrir un
 * error o agotar los bytes disponibles en `b`.
 */
enum auth_state auth_consume(buffer *b, struct auth_parser *p, bool *errored);

/**
 * Retorna true si el parser alcanzó un estado terminal (éxito o error).
 * Si `errored != NULL`, lo actualiza según si el estado terminal es de error.
 */
bool auth_is_done(const enum auth_state state, bool *errored);

/** Limpia datos sensibles del parser (contraseña en memoria). */
void auth_parser_close(struct auth_parser *p);

/**
 * Serializa la respuesta RFC 1929 `[VER=0x01, STATUS]` en `b`.
 * Retorna 2 si tuvo éxito o -1 si no hay espacio suficiente en `b`.
 */
int auth_marshall(buffer *b, const uint8_t status);

#endif
