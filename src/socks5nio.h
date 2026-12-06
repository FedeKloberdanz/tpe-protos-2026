#ifndef SOCKS5NIO_H_5e1a9d3c7b2f8a4e6c0d1b9f3a7e5c2d
#define SOCKS5NIO_H_5e1a9d3c7b2f8a4e6c0d1b9f3a7e5c2d

#include "selector.h"

/**
 * Inicializa recursos globales del módulo SOCKSv5 (FD de reserva ante EMFILE).
 */
void socksv5_init(void);

/**
 * Handler del socket pasivo que acepta nuevas conexiones SOCKSv5.
 */
void socksv5_passive_accept(struct selector_key *key);

/**
 * Libera el pool de estructuras `struct socks5` y cierra el FD de reserva.
 */
void socksv5_pool_destroy(void);

#endif
