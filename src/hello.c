#include "hello.h"

#include <stddef.h>

void
hello_parser_init(struct hello_parser *p) {
    p->state     = hello_version;
    p->remaining = 0;
}

enum hello_state
hello_parser_feed(struct hello_parser *p, const uint8_t b) {
    switch (p->state) {
        case hello_version:
            if (b == SOCKS_VERSION) {
                p->state = hello_nmethods;
            } else {
                p->state = hello_error_unsupported_version;
            }
            break;

        case hello_nmethods:
            p->remaining = b;
            if (p->remaining == 0) {
                p->state = hello_done;
            } else {
                p->state = hello_methods;
            }
            break;

        case hello_methods:
            if (p->on_authentication_method != NULL) {
                p->on_authentication_method(p, b);
            }
            p->remaining--;
            if (p->remaining == 0) {
                p->state = hello_done;
            }
            break;

        case hello_done:
        case hello_error_unsupported_version:
            break;
    }

    return p->state;
}

bool
hello_is_done(const enum hello_state state, bool *errored) {
    bool ret = false;
    bool err = false;

    switch (state) {
        case hello_done:
            ret = true;
            break;
        case hello_error_unsupported_version:
            ret = true;
            err = true;
            break;
        default:
            ret = false;
            break;
    }

    if (errored != NULL) {
        *errored = err;
    }
    return ret;
}

enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored) {
    enum hello_state st = p->state;

    if (hello_is_done(st, errored)) {
        return st;
    }

    while (buffer_can_read(b)) {
        const uint8_t c = buffer_read(b);
        st = hello_parser_feed(p, c);
        if (hello_is_done(st, errored)) {
            break;
        }
    }

    return st;
}

void
hello_parser_close(struct hello_parser *p) {
    (void)p;
}

int
hello_marshall(buffer *b, const uint8_t method) {
    size_t   n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if (n < 2) {
        return -1;
    }
    buff[0] = SOCKS_VERSION;
    buff[1] = method;
    buffer_write_adv(b, 2);
    return 2;
}
