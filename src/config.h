#ifndef CONFIG_H_3f8a1c6e9b2d4f7a0c5e8b1d3a6f9c2e
#define CONFIG_H_3f8a1c6e9b2d4f7a0c5e8b1d3a6f9c2e

#include <stdbool.h>
#include <stddef.h>

/**
 * config.c - parámetros del servidor modificables en tiempo de ejecución.
 *
 * Todo el acceso ocurre desde el hilo del selector (incluido el futuro
 * protocolo de gestión), por lo que no se requiere sincronización.
 */

#define CONFIG_IO_BUFFER_DEFAULT 16384
#define CONFIG_IO_BUFFER_MIN     1024
#define CONFIG_IO_BUFFER_MAX     65536

/** Restablece todos los parámetros a sus valores por defecto. */
void config_init(void);

/** Tamaño (en bytes) de cada buffer de I/O para nuevas conexiones. */
size_t config_get_io_buffer_size(void);

/**
 * Cambia el tamaño de los buffers de I/O. Aplica a conexiones nuevas.
 * Retorna false (sin modificar nada) si `size` está fuera de
 * [CONFIG_IO_BUFFER_MIN, CONFIG_IO_BUFFER_MAX].
 */
bool config_set_io_buffer_size(size_t size);

/** Indica si los disectores de credenciales están habilitados. */
bool config_get_disectors_enabled(void);

/** Habilita / deshabilita los disectores de credenciales. */
void config_set_disectors_enabled(bool enabled);

#endif
