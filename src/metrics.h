#ifndef METRICS_H_7c2e9a4f1b8d3e6a0f5c2b9d4e7a1c8f
#define METRICS_H_7c2e9a4f1b8d3e6a0f5c2b9d4e7a1c8f

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * metrics.c - métricas volátiles del servidor (se pierden al reiniciar).
 *
 * Solo se actualizan desde el hilo del selector.
 */

struct metrics_snapshot {
    /** conexiones aceptadas desde el inicio */
    uint64_t total_connections;
    /** conexiones abiertas en este momento */
    uint64_t current_connections;
    /** pico máximo de conexiones concurrentes */
    uint64_t max_concurrent_connections;

    /** bytes efectivamente enviados al origen (cliente -> origen) */
    uint64_t bytes_client_to_origin;
    /** bytes efectivamente enviados al cliente (origen -> cliente) */
    uint64_t bytes_origin_to_client;
    /** suma de ambos sentidos */
    uint64_t bytes_transferred;

    /** requests respondidos con REP = 0x00 */
    uint64_t connect_success;
    /** requests respondidos con REP != 0x00 */
    uint64_t connect_failed;

    /** líneas del access log descartadas (buffer lleno / stdout caído) */
    uint64_t log_lines_dropped;
};

void metrics_init(void);

void metrics_connection_opened(void);
void metrics_connection_closed(void);

void metrics_add_bytes(bool client_to_origin, size_t n);

void metrics_connect_result(uint8_t rep);

void metrics_log_dropped(void);

void metrics_get(struct metrics_snapshot *out);

#endif
