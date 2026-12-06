#include "auth.h"

#include <stddef.h>
#include <string.h>

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

void
auth_parser_init(struct auth_parser *p) {
    memset(p, 0, sizeof(*p));
    p->state = auth_version;
}

enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b) {
    switch (p->state) {
        case auth_version:
            if (b == SOCKS_AUTH_VERSION) {
                p->state = auth_ulen;
            } else {
                p->state = auth_error_unsupported_version;
            }
            break;

        case auth_ulen:
            if (b == 0) {
                p->state = auth_error_invalid_length;
            } else {
                p->ulen     = b;
                p->read_idx = 0;
                p->state    = auth_uname;
            }
            break;

        case auth_uname:
            p->uname[p->read_idx++] = (char)b;
            if (p->read_idx == p->ulen) {
                p->uname[p->ulen] = '\0';
                p->state          = auth_plen;
            }
            break;

        case auth_plen:
            if (b == 0) {
                p->state = auth_error_invalid_length;
            } else {
                p->plen     = b;
                p->read_idx = 0;
                p->state    = auth_passwd;
            }
            break;

        case auth_passwd:
            p->passwd[p->read_idx++] = (char)b;
            if (p->read_idx == p->plen) {
                p->passwd[p->plen] = '\0';
                p->state           = auth_done;
            }
            break;

        case auth_done:
        case auth_error_unsupported_version:
        case auth_error_invalid_length:
            break;
    }

    return p->state;
}

bool
auth_is_done(const enum auth_state state, bool *errored) {
    bool ret = false;
    bool err = false;

    switch (state) {
        case auth_done:
            ret = true;
            break;
        case auth_error_unsupported_version:
        case auth_error_invalid_length:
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

enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored) {
    enum auth_state st = p->state;

    if (auth_is_done(st, errored)) {
        return st;
    }

    while (buffer_can_read(b)) {
        const uint8_t c = buffer_read(b);
        st = auth_parser_feed(p, c);
        if (auth_is_done(st, errored)) {
            break;
        }
    }

    return st;
}

void
auth_parser_close(struct auth_parser *p) {
    secure_zero(p->passwd, sizeof(p->passwd));
    p->plen     = 0;
    p->read_idx = 0;
}

int
auth_marshall(buffer *b, const uint8_t status) {
    size_t   n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if (n < 2) {
        return -1;
    }
    buff[0] = SOCKS_AUTH_VERSION;
    buff[1] = status;
    buffer_write_adv(b, 2);
    return 2;
}
