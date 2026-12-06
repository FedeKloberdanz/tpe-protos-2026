#include <string.h>

#include "metrics.h"

static struct metrics_snapshot metrics;

void
metrics_init(void) {
    memset(&metrics, 0, sizeof(metrics));
}

void
metrics_connection_opened(void) {
    metrics.total_connections++;
    metrics.current_connections++;
    if (metrics.current_connections > metrics.max_concurrent_connections) {
        metrics.max_concurrent_connections = metrics.current_connections;
    }
}

void
metrics_connection_closed(void) {
    if (metrics.current_connections > 0) {
        metrics.current_connections--;
    }
}

void
metrics_add_bytes(const bool client_to_origin, const size_t n) {
    if (client_to_origin) {
        metrics.bytes_client_to_origin += n;
    } else {
        metrics.bytes_origin_to_client += n;
    }
    metrics.bytes_transferred += n;
}

void
metrics_connect_result(const uint8_t rep) {
    if (rep == 0x00) {
        metrics.connect_success++;
    } else {
        metrics.connect_failed++;
    }
}

void
metrics_log_dropped(void) {
    metrics.log_lines_dropped++;
}

void
metrics_get(struct metrics_snapshot *out) {
    if (out != NULL) {
        *out = metrics;
    }
}
