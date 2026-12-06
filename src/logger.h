#ifndef LOGGER_H_9e4b2d7f1a6c3e8b0d5f2a9c7e1b4d6a
#define LOGGER_H_9e4b2d7f1a6c3e8b0d5f2a9c7e1b4d6a

#include <stdint.h>
#include <sys/socket.h>

#include "request.h"
#include "selector.h"

/**
 * logger.c - registro de acceso (access log) no bloqueante sobre stdout.
 *
 * Las líneas se acumulan en un buffer en memoria y se vuelcan con write(2)
 * sobre STDOUT_FILENO en modo O_NONBLOCK, suscribiéndose a OP_WRITE en el
 * selector solo mientras haya datos pendientes. Si el buffer se llena, o si
 * stdout deja de ser escribible (EPIPE / POLLHUP / POLLERR), las líneas se
 * descartan y se contabilizan en la métrica `log_lines_dropped`.
 *
 * Formato (una línea por request respondido):
 *   2026-12-06T20:08:33.123Z ACCESS user=alice client=127.0.0.1:54321 dest=example.com:80 status=0x00
 */

/**
 * Pone stdout en modo no bloqueante y lo registra en el selector.
 * El llamador DEBE hacer fflush(stdout) antes, para no mezclar el buffer de
 * stdio con write(2).
 */
void logger_init(fd_selector s);

/**
 * Registra un intento de request.
 * @param user   usuario autenticado o NULL (se imprime "-")
 * @param client dirección del cliente
 * @param req    request parseado o NULL si no se llegó a conocer el destino
 * @param rep    código REP enviado al cliente
 */
void logger_access(const char *user, const struct sockaddr *client,
                   const struct request *req, const uint8_t rep);

/**
 * Desregistra stdout del selector, vuelca lo pendiente (best-effort, sin
 * bloquear) y restaura los flags originales de stdout.
 */
void logger_close(void);

#endif
