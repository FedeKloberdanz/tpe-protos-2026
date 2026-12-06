#include "config.h"

static struct {
    size_t io_buffer_size;
    bool   disectors_enabled;
} config = {
    .io_buffer_size    = CONFIG_IO_BUFFER_DEFAULT,
    .disectors_enabled = true,
};

void
config_init(void) {
    config.io_buffer_size    = CONFIG_IO_BUFFER_DEFAULT;
    config.disectors_enabled = true;
}

size_t
config_get_io_buffer_size(void) {
    return config.io_buffer_size;
}

bool
config_set_io_buffer_size(const size_t size) {
    if (size < CONFIG_IO_BUFFER_MIN || size > CONFIG_IO_BUFFER_MAX) {
        return false;
    }
    config.io_buffer_size = size;
    return true;
}

bool
config_get_disectors_enabled(void) {
    return config.disectors_enabled;
}

void
config_set_disectors_enabled(const bool enabled) {
    config.disectors_enabled = enabled;
}
