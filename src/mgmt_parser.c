#include "mgmt_parser.h"

#include <limits.h>
#include <string.h>

static void
secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static unsigned char
ascii_tolower(const unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static bool
ascii_streqi(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool
parse_strict_size(const char *s, size_t *out) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    size_t val = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        const size_t digit = (size_t)(*p - '0');
        if (val > (SIZE_MAX - digit) / 10) {
            return false;
        }
        val = val * 10 + digit;
    }
    *out = val;
    return true;
}

static void
parse_completed_line(struct mgmt_parser *p) {
    if (p->line_len == 0) {
        p->state = mgmt_error_empty_line;
        return;
    }

    bool all_spaces = true;
    for (size_t i = 0; i < p->line_len; i++) {
        const unsigned char c = (unsigned char)p->line[i];
        if (c < 0x20 || c == 0x7F) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        if (c != ' ') {
            all_spaces = false;
        }
    }
    if (all_spaces) {
        p->state = mgmt_error_empty_line;
        return;
    }

    /* Rechazar espacios al principio o al final */
    if (p->line[0] == ' ' || p->line[p->line_len - 1] == ' ') {
        p->state = mgmt_error_invalid_args;
        return;
    }

    /* Tokenizar in-place separando por espacio simple ' ' (máx 4 tokens válidos) */
    char  *tokens[5];
    size_t ntok = 0;
    char  *cur  = p->line;

    while (true) {
        if (ntok >= 5) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        tokens[ntok++] = cur;

        char *sp = strchr(cur, ' ');
        if (sp == NULL) {
            break;
        }
        *sp = '\0';
        cur = sp + 1;
        if (*cur == ' ' || *cur == '\0') {
            /* Espacios consecutivos o trailing */
            p->state = mgmt_error_invalid_args;
            return;
        }
    }

    if (ascii_streqi(tokens[0], "AUTH")) {
        if (ntok != 3) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        p->cmd   = MGMT_CMD_AUTH;
        p->arg1  = tokens[1];
        p->arg2  = tokens[2];
        p->state = mgmt_parser_done;
        return;
    }

    if (ascii_streqi(tokens[0], "METRICS")) {
        if (ntok != 1) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        p->cmd   = MGMT_CMD_METRICS;
        p->state = mgmt_parser_done;
        return;
    }

    if (ascii_streqi(tokens[0], "USERS")) {
        if (ntok < 2) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        if (ascii_streqi(tokens[1], "LIST")) {
            if (ntok != 2) {
                p->state = mgmt_error_invalid_args;
                return;
            }
            p->cmd   = MGMT_CMD_USERS_LIST;
            p->state = mgmt_parser_done;
            return;
        }
        if (ascii_streqi(tokens[1], "ADD")) {
            if (ntok != 4) {
                p->state = mgmt_error_invalid_args;
                return;
            }
            p->cmd   = MGMT_CMD_USERS_ADD;
            p->arg1  = tokens[2];
            p->arg2  = tokens[3];
            p->state = mgmt_parser_done;
            return;
        }
        if (ascii_streqi(tokens[1], "DEL")) {
            if (ntok != 3) {
                p->state = mgmt_error_invalid_args;
                return;
            }
            p->cmd   = MGMT_CMD_USERS_DEL;
            p->arg1  = tokens[2];
            p->state = mgmt_parser_done;
            return;
        }
        p->state = mgmt_error_unknown_cmd;
        return;
    }

    if (ascii_streqi(tokens[0], "CONFIG")) {
        if (ntok < 2) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        if (ascii_streqi(tokens[1], "GET")) {
            if (ntok != 2) {
                p->state = mgmt_error_invalid_args;
                return;
            }
            p->cmd   = MGMT_CMD_CONFIG_GET;
            p->state = mgmt_parser_done;
            return;
        }
        if (ascii_streqi(tokens[1], "SET")) {
            if (ntok < 3) {
                p->state = mgmt_error_invalid_args;
                return;
            }
            if (ascii_streqi(tokens[2], "BUFSIZE")) {
                if (ntok != 4) {
                    p->state = mgmt_error_invalid_args;
                    return;
                }
                size_t sz = 0;
                if (!parse_strict_size(tokens[3], &sz)) {
                    p->state = mgmt_error_invalid_bufsize;
                    return;
                }
                p->cmd         = MGMT_CMD_CONFIG_SET_BUFSIZE;
                p->bufsize_val = sz;
                p->state       = mgmt_parser_done;
                return;
            }
            if (ascii_streqi(tokens[2], "DISECTORS")) {
                if (ntok != 4) {
                    p->state = mgmt_error_invalid_args;
                    return;
                }
                if (ascii_streqi(tokens[3], "on")) {
                    p->disectors_val = true;
                } else if (ascii_streqi(tokens[3], "off")) {
                    p->disectors_val = false;
                } else {
                    p->state = mgmt_error_invalid_disectors;
                    return;
                }
                p->cmd   = MGMT_CMD_CONFIG_SET_DISECTORS;
                p->state = mgmt_parser_done;
                return;
            }
            p->state = mgmt_error_unknown_cmd;
            return;
        }
        p->state = mgmt_error_unknown_cmd;
        return;
    }

    if (ascii_streqi(tokens[0], "QUIT")) {
        if (ntok != 1) {
            p->state = mgmt_error_invalid_args;
            return;
        }
        p->cmd   = MGMT_CMD_QUIT;
        p->state = mgmt_parser_done;
        return;
    }

    p->state = mgmt_error_unknown_cmd;
}

void
mgmt_parser_init(struct mgmt_parser *p) {
    secure_zero(p, sizeof(*p));
    p->state = mgmt_line_body;
    p->cmd   = MGMT_CMD_NONE;
}

enum mgmt_parser_state
mgmt_parser_feed(struct mgmt_parser *p, const uint8_t b) {
    switch (p->state) {
        case mgmt_line_body:
            if (b == '\0' || b == '\n') {
                p->state = mgmt_error_framing;
            } else if (b == '\r') {
                p->state = mgmt_line_cr;
            } else if (p->line_len >= MGMT_MAX_LINE_BODY) {
                p->state = mgmt_error_line_too_long;
            } else {
                p->line[p->line_len++] = (char)b;
            }
            break;

        case mgmt_line_cr:
            if (b == '\n') {
                p->line[p->line_len] = '\0';
                parse_completed_line(p);
            } else {
                p->state = mgmt_error_framing;
            }
            break;

        case mgmt_parser_done:
        case mgmt_error_empty_line:
        case mgmt_error_unknown_cmd:
        case mgmt_error_invalid_args:
        case mgmt_error_invalid_bufsize:
        case mgmt_error_invalid_disectors:
        case mgmt_error_line_too_long:
        case mgmt_error_framing:
            break;
    }

    return p->state;
}

bool
mgmt_parser_is_done(const enum mgmt_parser_state state, bool *errored) {
    bool done = false;
    bool err  = false;

    switch (state) {
        case mgmt_parser_done:
            done = true;
            break;
        case mgmt_error_empty_line:
        case mgmt_error_unknown_cmd:
        case mgmt_error_invalid_args:
        case mgmt_error_invalid_bufsize:
        case mgmt_error_invalid_disectors:
        case mgmt_error_line_too_long:
        case mgmt_error_framing:
            done = true;
            err  = true;
            break;
        case mgmt_line_body:
        case mgmt_line_cr:
            done = false;
            break;
    }

    if (errored != NULL) {
        *errored = err;
    }
    return done;
}

bool
mgmt_parser_is_fatal(const enum mgmt_parser_state state) {
    return state == mgmt_error_line_too_long || state == mgmt_error_framing;
}

const char *
mgmt_parser_error_msg(const enum mgmt_parser_state state) {
    switch (state) {
        case mgmt_error_empty_line:
            return "empty command";
        case mgmt_error_unknown_cmd:
            return "unknown command";
        case mgmt_error_invalid_args:
            return "invalid arguments";
        case mgmt_error_invalid_bufsize:
            return "invalid buffer size";
        case mgmt_error_invalid_disectors:
            return "invalid value";
        case mgmt_error_line_too_long:
            return "line too long";
        case mgmt_error_framing:
            return "invalid framing";
        default:
            return "internal error";
    }
}

enum mgmt_parser_state
mgmt_parser_consume(buffer *b, struct mgmt_parser *p, bool *errored) {
    enum mgmt_parser_state st = p->state;

    if (mgmt_parser_is_done(st, errored)) {
        return st;
    }

    while (buffer_can_read(b)) {
        const uint8_t c = buffer_read(b);
        st = mgmt_parser_feed(p, c);
        if (mgmt_parser_is_done(st, errored)) {
            break;
        }
    }

    return st;
}

void
mgmt_parser_close(struct mgmt_parser *p) {
    if (p == NULL) {
        return;
    }
    secure_zero(p->line, sizeof(p->line));
    p->arg1          = NULL;
    p->arg2          = NULL;
    p->line_len      = 0;
    p->bufsize_val   = 0;
    p->disectors_val = false;
    p->cmd           = MGMT_CMD_NONE;
    p->state         = mgmt_line_body;
}
