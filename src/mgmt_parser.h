#ifndef MGMT_PARSER_H_9b3e7f1a5c2d8e4b0a6f3c9d1e7b4a2f
#define MGMT_PARSER_H_9b3e7f1a5c2d8e4b0a6f3c9d1e7b4a2f

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "buffer.h"

/**
 * Longitud máxima total de una línea MNGP/1.0 en el cable, incluyendo "\r\n".
 * Permite sin recortes el máximo de 255 + 255 octetos de RFC 1929 en USERS ADD.
 */
#define MGMT_MAX_LINE_LEN  1024
#define MGMT_MAX_LINE_BODY (MGMT_MAX_LINE_LEN - 2)

enum mgmt_cmd {
    MGMT_CMD_NONE = 0,
    MGMT_CMD_AUTH,
    MGMT_CMD_METRICS,
    MGMT_CMD_USERS_LIST,
    MGMT_CMD_USERS_ADD,
    MGMT_CMD_USERS_DEL,
    MGMT_CMD_CONFIG_GET,
    MGMT_CMD_CONFIG_SET_BUFSIZE,
    MGMT_CMD_CONFIG_SET_DISECTORS,
    MGMT_CMD_QUIT,
};

enum mgmt_parser_state {
    mgmt_line_body = 0,
    mgmt_line_cr,
    mgmt_parser_done,

    /* Errores de sintaxis/comando (no fatales: la sesión permanece abierta) */
    mgmt_error_empty_line,
    mgmt_error_unknown_cmd,
    mgmt_error_invalid_args,
    mgmt_error_invalid_bufsize,
    mgmt_error_invalid_disectors,

    /* Errores de framing (fatales: responder -ERR y cerrar tras drenar) */
    mgmt_error_line_too_long,
    mgmt_error_framing,
};

struct mgmt_parser {
    enum mgmt_parser_state state;
    enum mgmt_cmd          cmd;

    /**
     * Punteros a argumentos dentro de `line` (válidos hasta el próximo
     * `mgmt_parser_init` / `mgmt_parser_close`).
     */
    const char *arg1;
    const char *arg2;
    size_t      bufsize_val;
    bool        disectors_val;

    /* Campos internos */
    char   line[MGMT_MAX_LINE_BODY + 1];
    size_t line_len;
};

/** Inicializa (o reinicia) el parser limpiando campos previos. */
void mgmt_parser_init(struct mgmt_parser *p);

/** Alimenta un único byte al parser y retorna el nuevo estado. */
enum mgmt_parser_state mgmt_parser_feed(struct mgmt_parser *p, uint8_t b);

/**
 * Consume bytes de `b` hasta completar una línea ("\r\n"), detectar un error
 * o agotar los bytes disponibles en `b`. Preserva intactos los bytes extra
 * ante pipelining.
 */
enum mgmt_parser_state mgmt_parser_consume(buffer *b, struct mgmt_parser *p, bool *errored);

/**
 * Retorna true si el parser alcanzó un estado terminal (comando listo o error).
 * Si `errored != NULL`, lo establece en true en cualquier estado de error.
 */
bool mgmt_parser_is_done(enum mgmt_parser_state state, bool *errored);

/**
 * Retorna true si `state` corresponde a un error fatal de framing que obliga
 * a cerrar la conexión tras enviar `-ERR`.
 */
bool mgmt_parser_is_fatal(enum mgmt_parser_state state);

/** Retorna un mensaje descriptivo corto para cualquier estado de error. */
const char *mgmt_parser_error_msg(enum mgmt_parser_state state);

/** Limpia de forma segura la memoria interna del parser (incluyendo contraseñas). */
void mgmt_parser_close(struct mgmt_parser *p);

#endif
