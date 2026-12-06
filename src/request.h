#ifndef REQUEST_H_1d6b9e3a7c0f4a8e2b5d9c1f6a3e8b0d
#define REQUEST_H_1d6b9e3a7c0f4a8e2b5d9c1f6a3e8b0d

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "buffer.h"

/**
 * request.c - parser incremental y serializador del request SOCKSv5
 *             (RFC 1928 secciones 4, 5 y 6).
 *
 *   +----+-----+-------+------+----------+----------+
 *   |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
 *   +----+-----+-------+------+----------+----------+
 *   | 1  |  1  | X'00' |  1   | Variable |    2     |
 *   +----+-----+-------+------+----------+----------+
 */

#define SOCKS_REQUEST_VERSION 0x05

enum socks_req_cmd {
    SOCKS_REQ_CMD_CONNECT = 0x01,
    SOCKS_REQ_CMD_BIND    = 0x02,
    SOCKS_REQ_CMD_UDP     = 0x03,
};

enum socks_addr_type {
    SOCKS_ATYP_IPV4   = 0x01,
    SOCKS_ATYP_DOMAIN = 0x03,
    SOCKS_ATYP_IPV6   = 0x04,
};

enum socks_reply_status {
    SOCKS_REP_SUCCEEDED           = 0x00,
    SOCKS_REP_GENERAL_FAILURE     = 0x01,
    SOCKS_REP_NOT_ALLOWED         = 0x02,
    SOCKS_REP_NETWORK_UNREACHABLE = 0x03,
    SOCKS_REP_HOST_UNREACHABLE    = 0x04,
    SOCKS_REP_CONNECTION_REFUSED  = 0x05,
    SOCKS_REP_TTL_EXPIRED         = 0x06,
    SOCKS_REP_COMMAND_UNSUPPORTED = 0x07,
    SOCKS_REP_ATYP_UNSUPPORTED    = 0x08,
};

#define SOCKS_FQDN_MAX_LEN 255

struct request {
    /** comando crudo: se valida luego de parsear el mensaje completo */
    uint8_t              cmd;
    enum socks_addr_type atyp;
    union {
        char            fqdn[SOCKS_FQDN_MAX_LEN + 1];
        struct in_addr  ipv4;
        struct in6_addr ipv6;
    } dst_addr;
    /** longitud del FQDN (solo ATYP = DOMAIN) */
    uint8_t   fqdn_len;
    /** puerto destino en network byte order */
    in_port_t dst_port;
};

enum request_state {
    request_version,
    request_cmd,
    request_rsv,
    request_atyp,
    request_dstaddr_fqdn_len,
    request_dstaddr,
    request_dstport,
    request_done,

    /** VER != 0x05, RSV != 0x00 o FQDN de longitud 0 -> REP 0x01 */
    request_error,
    /** ATYP desconocido -> REP 0x08 */
    request_error_unsupported_atyp,
};

struct request_parser {
    /** destino del parseo (provisto por el usuario) */
    struct request *request;

    /******** campos privados ********/
    enum request_state state;
    /** bytes a leer en el campo actual */
    uint8_t n;
    /** bytes leídos en el campo actual */
    uint8_t i;
};

/** Inicializa el parser (preserva `request`, que debe ser != NULL). */
void request_parser_init(struct request_parser *p);

/** Alimenta un único byte al parser y retorna el nuevo estado. */
enum request_state request_parser_feed(struct request_parser *p, const uint8_t b);

/**
 * Consume bytes de `b` hasta completar el request, ocurrir un error o agotar
 * los bytes disponibles. Los bytes posteriores al request quedan en `b`.
 */
enum request_state request_consume(buffer *b, struct request_parser *p, bool *errored);

/**
 * Retorna true si el parser llegó a un estado terminal.
 * Si `errored != NULL`, indica si el estado terminal es de error.
 */
bool request_is_done(const enum request_state st, bool *errored);

/** Libera recursos del parser (no-op). */
void request_parser_close(struct request_parser *p);

/** Código REP correspondiente a un estado de error del parser. */
enum socks_reply_status request_error_to_rep(const enum request_state st);

/** Mapea un errno de socket()/connect()/SO_ERROR a un código REP. */
enum socks_reply_status errno_to_rep(const int err);

/** Mapea un error de getaddrinfo() (y errno si es EAI_SYSTEM) a un código REP. */
enum socks_reply_status gai_error_to_rep(const int gai_err, const int sys_errno);

/**
 * Serializa la respuesta:
 *   +----+-----+-------+------+----------+----------+
 *   |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
 *   +----+-----+-------+------+----------+----------+
 * Si `bnd` es NULL o de una familia desconocida emite ATYP=IPv4 0.0.0.0:0.
 *
 * Retorna la cantidad de bytes escritos o -1 si no hay espacio en `b`.
 */
int request_marshall(buffer *b, const uint8_t rep, const struct sockaddr *bnd);

#endif
