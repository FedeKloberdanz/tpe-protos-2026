#ifndef RESOLVER_H_5a8c1e4b7d0f3a6c9e2b5d8f1a4c7e0b
#define RESOLVER_H_5a8c1e4b7d0f3a6c9e2b5d8f1a4c7e0b

#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>

#include "selector.h"

/**
 * resolver.c - resolución de nombres asíncrona.
 *
 * Cada resolución corre getaddrinfo(3) en un hilo detached. Al terminar, el
 * hilo notifica al selector con selector_notify_block(s, notify_fd), que
 * despacha `handle_block` desde el hilo principal.
 *
 * Concurrencia: el `struct dns_job` es compartido entre el hilo y la conexión
 * y tiene un contador de referencias (2 al crearse) protegido por un mutex.
 * Quien suelta la última referencia libera el job (y la lista de addrinfo no
 * reclamada). La notificación al selector se realiza bajo el mismo mutex y
 * solo si la conexión no canceló el job con resolver_release(), por lo que
 * nunca se notifica sobre un descriptor que la conexión ya cerró.
 */

struct dns_job;

/**
 * Lanza la resolución de `host`:`port_nbo` (AF_UNSPEC, SOCK_STREAM).
 * Retorna 0 y deja el job en `*out`, o -1 si no se pudo crear el hilo.
 */
int resolver_start(fd_selector s, int notify_fd, const char *host, in_port_t port_nbo,
                   struct dns_job **out);

/**
 * Si la resolución terminó, transfiere al llamador la lista resultante
 * (`*res`, a liberar con freeaddrinfo) y el código de getaddrinfo y errno.
 * Retorna false si el hilo todavía no terminó (notificación espuria).
 */
bool resolver_take_result(struct dns_job *job, struct addrinfo **res, int *gai_err,
                          int *sys_errno);

/**
 * La conexión suelta su referencia al job: cancela la notificación pendiente
 * (si aún no ocurrió) y libera el job si el hilo ya terminó. Tolera NULL.
 */
void resolver_release(struct dns_job *job);

#endif
