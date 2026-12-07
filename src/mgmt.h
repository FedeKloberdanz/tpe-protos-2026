#ifndef MGMT_H_2f7c4a9e1d8b5f3a6c0e9d2b4a7f1c8e
#define MGMT_H_2f7c4a9e1d8b5f3a6c0e9d2b4a7f1c8e

#include <stddef.h>

#include "selector.h"

/**
 * Inicializa recursos globales del servidor de gestión MNGP/1.0:
 * credenciales de administración (defaults admin:admin o variables de entorno
 * SOCKS5_ADMIN_USER / SOCKS5_ADMIN_PASS) y FD de reserva ante EMFILE/ENFILE.
 */
void mgmt_init(void);

/**
 * Handler del socket pasivo que acepta nuevas conexiones de gestión MNGP/1.0.
 */
void mgmt_passive_accept(struct selector_key *key);

/**
 * Limpia credenciales en memoria y cierra el FD de reserva del módulo.
 * Debe invocarse luego de `selector_destroy()` para que todas las sesiones
 * activas hayan ejecutado previamente `mgmt_close()`.
 */
void mgmt_destroy(void);

#endif
