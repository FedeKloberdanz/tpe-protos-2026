#include <errno.h>
#include <netdb.h>
#include <string.h>

#include "request.h"

void
request_parser_init(struct request_parser *p) {
    p->state = request_version;
    p->n     = 0;
    p->i     = 0;
    memset(p->request, 0, sizeof(*p->request));
}

static enum request_state
start_port(struct request_parser *p) {
    p->n = 2;
    p->i = 0;
    p->request->dst_port = 0;
    return request_dstport;
}

static enum request_state
atyp(struct request_parser *p, const uint8_t b) {
    p->request->atyp = (enum socks_addr_type)b;
    p->i             = 0;

    switch (b) {
        case SOCKS_ATYP_IPV4:
            p->n = 4;
            return request_dstaddr;
        case SOCKS_ATYP_IPV6:
            p->n = 16;
            return request_dstaddr;
        case SOCKS_ATYP_DOMAIN:
            return request_dstaddr_fqdn_len;
        default:
            return request_error_unsupported_atyp;
    }
}

static enum request_state
dstaddr(struct request_parser *p, const uint8_t b) {
    struct request *r = p->request;

    switch (r->atyp) {
        case SOCKS_ATYP_IPV4:
            ((uint8_t *)&r->dst_addr.ipv4)[p->i] = b;
            break;
        case SOCKS_ATYP_IPV6:
            ((uint8_t *)&r->dst_addr.ipv6)[p->i] = b;
            break;
        case SOCKS_ATYP_DOMAIN:
            r->dst_addr.fqdn[p->i] = (char)b;
            break;
        default:
            return request_error_unsupported_atyp;
    }
    p->i++;

    if (p->i >= p->n) {
        if (r->atyp == SOCKS_ATYP_DOMAIN) {
            r->dst_addr.fqdn[p->i] = '\0';
        }
        return start_port(p);
    }
    return request_dstaddr;
}

enum request_state
request_parser_feed(struct request_parser *p, const uint8_t b) {
    switch (p->state) {
        case request_version:
            p->state = (b == SOCKS_REQUEST_VERSION) ? request_cmd : request_error;
            break;

        case request_cmd:
            p->request->cmd = b;
            p->state        = request_rsv;
            break;

        case request_rsv:
            p->state = (b == 0x00) ? request_atyp : request_error;
            break;

        case request_atyp:
            p->state = atyp(p, b);
            break;

        case request_dstaddr_fqdn_len:
            if (b == 0) {
                p->state = request_error;
            } else {
                p->request->fqdn_len = b;
                p->n                 = b;
                p->i                 = 0;
                p->state             = request_dstaddr;
            }
            break;

        case request_dstaddr:
            p->state = dstaddr(p, b);
            break;

        case request_dstport:
            p->request->dst_port = (in_port_t)((p->request->dst_port << 8) | b);
            p->i++;
            if (p->i >= p->n) {
                // se acumuló en orden de host; se guarda en network byte order
                p->request->dst_port = htons(p->request->dst_port);
                p->state             = request_done;
            }
            break;

        case request_done:
        case request_error:
        case request_error_unsupported_atyp:
            break;
    }
    return p->state;
}

bool
request_is_done(const enum request_state st, bool *errored) {
    bool done = false;
    bool err  = false;

    switch (st) {
        case request_done:
            done = true;
            break;
        case request_error:
        case request_error_unsupported_atyp:
            done = true;
            err  = true;
            break;
        default:
            break;
    }

    if (errored != NULL) {
        *errored = err;
    }
    return done;
}

enum request_state
request_consume(buffer *b, struct request_parser *p, bool *errored) {
    enum request_state st = p->state;

    if (request_is_done(st, errored)) {
        return st;
    }
    while (buffer_can_read(b)) {
        st = request_parser_feed(p, buffer_read(b));
        if (request_is_done(st, errored)) {
            break;
        }
    }
    return st;
}

void
request_parser_close(struct request_parser *p) {
    (void)p;
}

enum socks_reply_status
request_error_to_rep(const enum request_state st) {
    switch (st) {
        case request_done:
            return SOCKS_REP_SUCCEEDED;
        case request_error_unsupported_atyp:
            return SOCKS_REP_ATYP_UNSUPPORTED;
        default:
            return SOCKS_REP_GENERAL_FAILURE;
    }
}

enum socks_reply_status
errno_to_rep(const int err) {
    switch (err) {
        case 0:
            return SOCKS_REP_SUCCEEDED;
        case ENETUNREACH:
        case ENETDOWN:
            return SOCKS_REP_NETWORK_UNREACHABLE;
        case EHOSTUNREACH:
        case EHOSTDOWN:
            return SOCKS_REP_HOST_UNREACHABLE;
        case ECONNREFUSED:
            return SOCKS_REP_CONNECTION_REFUSED;
        case ETIMEDOUT:
            return SOCKS_REP_TTL_EXPIRED;
        case EAFNOSUPPORT:
            return SOCKS_REP_ATYP_UNSUPPORTED;
        default:
            return SOCKS_REP_GENERAL_FAILURE;
    }
}

enum socks_reply_status
gai_error_to_rep(const int gai_err, const int sys_errno) {
    switch (gai_err) {
        case 0:
            return SOCKS_REP_SUCCEEDED;
        case EAI_NONAME:
        case EAI_AGAIN:
        case EAI_FAIL:
#ifdef EAI_NODATA
        case EAI_NODATA:
#endif
#ifdef EAI_ADDRFAMILY
        case EAI_ADDRFAMILY:
#endif
            return SOCKS_REP_HOST_UNREACHABLE;
        case EAI_SYSTEM:
            return errno_to_rep(sys_errno);
        default:
            return SOCKS_REP_GENERAL_FAILURE;
    }
}

int
request_marshall(buffer *b, const uint8_t rep, const struct sockaddr *bnd) {
    const uint8_t *addr     = NULL;
    size_t         addr_len = 4;
    uint8_t        atyp_val = SOCKS_ATYP_IPV4;
    in_port_t      port     = 0;
    static const uint8_t zero[4] = {0, 0, 0, 0};

    if (bnd != NULL && bnd->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)bnd;
        addr = (const uint8_t *)&in->sin_addr;
        port = in->sin_port;
    } else if (bnd != NULL && bnd->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)bnd;
        addr     = (const uint8_t *)&in6->sin6_addr;
        addr_len = 16;
        atyp_val = SOCKS_ATYP_IPV6;
        port     = in6->sin6_port;
    } else {
        addr = zero;
    }

    const size_t total = 4 + addr_len + 2;
    size_t       n;
    uint8_t     *buff = buffer_write_ptr(b, &n);
    if (n < total) {
        return -1;
    }

    buff[0] = SOCKS_REQUEST_VERSION;
    buff[1] = rep;
    buff[2] = 0x00;
    buff[3] = atyp_val;
    memcpy(buff + 4, addr, addr_len);
    memcpy(buff + 4 + addr_len, &port, 2);  // ya en network byte order
    buffer_write_adv(b, (ssize_t)total);
    return (int)total;
}
