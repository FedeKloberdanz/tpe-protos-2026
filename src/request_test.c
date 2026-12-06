#include <arpa/inet.h>
#include <check.h>
#include <errno.h>
#include <netdb.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "request.h"
#include "tests.h"

/** Carga `raw` completo en un buffer y lo parsea. */
static enum request_state
parse_all(const uint8_t *raw, const size_t len, uint8_t *storage, const size_t storage_len,
          buffer *b, struct request_parser *p, struct request *r, bool *errored) {
    p->request = r;
    request_parser_init(p);
    buffer_init(b, storage_len, storage);
    memcpy(storage, raw, len);
    buffer_write_adv(b, (ssize_t)len);
    return request_consume(b, p, errored);
}

START_TEST(test_request_ipv4) {
    const uint8_t raw[] = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90};
    uint8_t       storage[64];
    buffer        b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    ck_assert_uint_eq(r.cmd, SOCKS_REQ_CMD_CONNECT);
    ck_assert_int_eq(r.atyp, SOCKS_ATYP_IPV4);
    ck_assert_uint_eq(ntohl(r.dst_addr.ipv4.s_addr), 0x7F000001);
    ck_assert_uint_eq(ntohs(r.dst_port), 8080);
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST(test_request_ipv6) {
    const uint8_t raw[] = {0x05, 0x01, 0x00, 0x04,
                           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                           0x00, 0x50};
    uint8_t       storage[64];
    buffer        b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    ck_assert_int_eq(r.atyp, SOCKS_ATYP_IPV6);
    ck_assert(memcmp(&r.dst_addr.ipv6, &in6addr_loopback, sizeof(struct in6_addr)) == 0);
    ck_assert_uint_eq(ntohs(r.dst_port), 80);
}
END_TEST

START_TEST(test_request_fqdn) {
    const uint8_t raw[] = {0x05, 0x01, 0x00, 0x03, 11,
                           'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
                           0x01, 0xBB};
    uint8_t       storage[64];
    buffer        b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    ck_assert_int_eq(r.atyp, SOCKS_ATYP_DOMAIN);
    ck_assert_uint_eq(r.fqdn_len, 11);
    ck_assert_str_eq(r.dst_addr.fqdn, "example.com");
    ck_assert_uint_eq(ntohs(r.dst_port), 443);
}
END_TEST

START_TEST(test_request_fqdn_max_len) {
    uint8_t raw[4 + 1 + 255 + 2];
    raw[0] = 0x05; raw[1] = 0x01; raw[2] = 0x00; raw[3] = 0x03; raw[4] = 255;
    memset(raw + 5, 'a', 255);
    raw[260] = 0x00; raw[261] = 0x16;
    uint8_t storage[512];
    buffer  b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    ck_assert_uint_eq(strlen(r.dst_addr.fqdn), 255);
    ck_assert_uint_eq(ntohs(r.dst_port), 22);
}
END_TEST

START_TEST(test_request_byte_by_byte) {
    const uint8_t packet[] = {0x05, 0x01, 0x00, 0x03, 9,
                              'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
                              0x00, 0x50};
    uint8_t storage[1];
    buffer  b;
    struct request        r;
    struct request_parser p = {.request = &r};
    request_parser_init(&p);
    buffer_init(&b, sizeof(storage), storage);

    bool               errored = false;
    enum request_state st      = request_version;
    for (size_t i = 0; i < N(packet); i++) {
        buffer_write(&b, packet[i]);
        st = request_consume(&b, &p, &errored);
        ck_assert(!errored);
        ck_assert(!buffer_can_read(&b));
        if (i + 1 < N(packet)) {
            ck_assert(!request_is_done(st, &errored));
        } else {
            ck_assert(request_is_done(st, &errored));
        }
    }
    ck_assert_int_eq(st, request_done);
    ck_assert_str_eq(r.dst_addr.fqdn, "localhost");
    ck_assert_uint_eq(ntohs(r.dst_port), 80);
}
END_TEST

START_TEST(test_request_pipelining) {
    const uint8_t raw[] = {0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x00, 0x50,
                           'G', 'E', 'T', ' '};
    uint8_t storage[64];
    buffer  b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    // los bytes posteriores quedan intactos para COPY
    ck_assert_uint_eq(buffer_read(&b), 'G');
    ck_assert_uint_eq(buffer_read(&b), 'E');
    ck_assert_uint_eq(buffer_read(&b), 'T');
    ck_assert_uint_eq(buffer_read(&b), ' ');
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST(test_request_unsupported_cmd_parses_whole_message) {
    const uint8_t raw[] = {0x05, SOCKS_REQ_CMD_BIND, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50, 0xAA};
    uint8_t storage[64];
    buffer  b;
    struct request_parser p;
    struct request        r;
    bool errored = true;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert(!errored);
    ck_assert_uint_eq(r.cmd, SOCKS_REQ_CMD_BIND);
    ck_assert_uint_eq(buffer_read(&b), 0xAA);

    const uint8_t udp[] = {0x05, SOCKS_REQ_CMD_UDP, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    st = parse_all(udp, N(udp), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_done);
    ck_assert_uint_eq(r.cmd, SOCKS_REQ_CMD_UDP);
}
END_TEST

START_TEST(test_request_unsupported_atyp) {
    const uint8_t raw[] = {0x05, 0x01, 0x00, 0x02, 1, 2, 3, 4};
    uint8_t storage[64];
    buffer  b;
    struct request_parser p;
    struct request        r;
    bool errored = false;

    enum request_state st = parse_all(raw, N(raw), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_error_unsupported_atyp);
    ck_assert(errored);
    ck_assert_uint_eq(request_error_to_rep(st), SOCKS_REP_ATYP_UNSUPPORTED);
    // el parser se detiene en el byte inválido
    ck_assert_uint_eq(buffer_read(&b), 1);
}
END_TEST

START_TEST(test_request_bad_version_rsv_and_empty_fqdn) {
    uint8_t storage[64];
    buffer  b;
    struct request_parser p;
    struct request        r;
    bool errored = false;

    const uint8_t bad_ver[] = {0x04, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80};
    enum request_state st = parse_all(bad_ver, N(bad_ver), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_error);
    ck_assert(errored);
    ck_assert_uint_eq(request_error_to_rep(st), SOCKS_REP_GENERAL_FAILURE);

    errored = false;
    const uint8_t bad_rsv[] = {0x05, 0x01, 0x01, 0x01, 1, 2, 3, 4, 0, 80};
    st = parse_all(bad_rsv, N(bad_rsv), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_error);
    ck_assert(errored);
    ck_assert_uint_eq(request_error_to_rep(st), SOCKS_REP_GENERAL_FAILURE);

    errored = false;
    const uint8_t empty_fqdn[] = {0x05, 0x01, 0x00, 0x03, 0x00, 0, 80};
    st = parse_all(empty_fqdn, N(empty_fqdn), storage, N(storage), &b, &p, &r, &errored);
    ck_assert_int_eq(st, request_error);
    ck_assert(errored);

    // consumir tras un estado terminal no avanza
    st = request_consume(&b, &p, &errored);
    ck_assert_int_eq(st, request_error);
}
END_TEST

START_TEST(test_request_marshall_ipv4) {
    uint8_t storage[32];
    buffer  b;
    buffer_init(&b, N(storage), storage);

    struct sockaddr_in in;
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_port   = htons(4321);
    inet_pton(AF_INET, "10.1.2.3", &in.sin_addr);

    ck_assert_int_eq(request_marshall(&b, SOCKS_REP_SUCCEEDED, (struct sockaddr *)&in), 10);
    const uint8_t expected[] = {0x05, 0x00, 0x00, 0x01, 10, 1, 2, 3, 0x10, 0xE1};
    size_t   n;
    uint8_t *ptr = buffer_read_ptr(&b, &n);
    ck_assert_uint_eq(n, N(expected));
    ck_assert(memcmp(ptr, expected, n) == 0);
}
END_TEST

START_TEST(test_request_marshall_ipv6) {
    uint8_t storage[32];
    buffer  b;
    buffer_init(&b, N(storage), storage);

    struct sockaddr_in6 in6;
    memset(&in6, 0, sizeof(in6));
    in6.sin6_family = AF_INET6;
    in6.sin6_port   = htons(80);
    in6.sin6_addr   = in6addr_loopback;

    ck_assert_int_eq(request_marshall(&b, SOCKS_REP_SUCCEEDED, (struct sockaddr *)&in6), 22);
    size_t   n;
    uint8_t *ptr = buffer_read_ptr(&b, &n);
    ck_assert_uint_eq(n, 22);
    ck_assert_uint_eq(ptr[0], 0x05);
    ck_assert_uint_eq(ptr[1], 0x00);
    ck_assert_uint_eq(ptr[3], SOCKS_ATYP_IPV6);
    ck_assert(memcmp(ptr + 4, &in6addr_loopback, 16) == 0);
    ck_assert_uint_eq(ptr[20], 0x00);
    ck_assert_uint_eq(ptr[21], 0x50);
}
END_TEST

START_TEST(test_request_marshall_error_and_no_space) {
    uint8_t storage[10];
    buffer  b;
    buffer_init(&b, N(storage), storage);

    ck_assert_int_eq(request_marshall(&b, SOCKS_REP_CONNECTION_REFUSED, NULL), 10);
    const uint8_t expected[] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    size_t   n;
    uint8_t *ptr = buffer_read_ptr(&b, &n);
    ck_assert_uint_eq(n, N(expected));
    ck_assert(memcmp(ptr, expected, n) == 0);

    // sin espacio suficiente
    ck_assert_int_eq(request_marshall(&b, SOCKS_REP_GENERAL_FAILURE, NULL), -1);

    uint8_t small[4];
    buffer_init(&b, N(small), small);
    ck_assert_int_eq(request_marshall(&b, SOCKS_REP_GENERAL_FAILURE, NULL), -1);
    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST(test_request_error_mappings) {
    ck_assert_uint_eq(errno_to_rep(0), SOCKS_REP_SUCCEEDED);
    ck_assert_uint_eq(errno_to_rep(ECONNREFUSED), SOCKS_REP_CONNECTION_REFUSED);
    ck_assert_uint_eq(errno_to_rep(ENETUNREACH), SOCKS_REP_NETWORK_UNREACHABLE);
    ck_assert_uint_eq(errno_to_rep(EHOSTUNREACH), SOCKS_REP_HOST_UNREACHABLE);
    ck_assert_uint_eq(errno_to_rep(ETIMEDOUT), SOCKS_REP_TTL_EXPIRED);
    ck_assert_uint_eq(errno_to_rep(EAFNOSUPPORT), SOCKS_REP_ATYP_UNSUPPORTED);
    ck_assert_uint_eq(errno_to_rep(ENOMEM), SOCKS_REP_GENERAL_FAILURE);

    ck_assert_uint_eq(gai_error_to_rep(EAI_NONAME, 0), SOCKS_REP_HOST_UNREACHABLE);
    ck_assert_uint_eq(gai_error_to_rep(EAI_AGAIN, 0), SOCKS_REP_HOST_UNREACHABLE);
    ck_assert_uint_eq(gai_error_to_rep(EAI_SYSTEM, ECONNREFUSED), SOCKS_REP_CONNECTION_REFUSED);
    ck_assert_uint_eq(gai_error_to_rep(EAI_MEMORY, 0), SOCKS_REP_GENERAL_FAILURE);
}
END_TEST

static Suite *
request_suite(void) {
    Suite *s  = suite_create("request");
    TCase *tc = tcase_create("request");

    tcase_add_test(tc, test_request_ipv4);
    tcase_add_test(tc, test_request_ipv6);
    tcase_add_test(tc, test_request_fqdn);
    tcase_add_test(tc, test_request_fqdn_max_len);
    tcase_add_test(tc, test_request_byte_by_byte);
    tcase_add_test(tc, test_request_pipelining);
    tcase_add_test(tc, test_request_unsupported_cmd_parses_whole_message);
    tcase_add_test(tc, test_request_unsupported_atyp);
    tcase_add_test(tc, test_request_bad_version_rsv_and_empty_fqdn);
    tcase_add_test(tc, test_request_marshall_ipv4);
    tcase_add_test(tc, test_request_marshall_ipv6);
    tcase_add_test(tc, test_request_marshall_error_and_no_space);
    tcase_add_test(tc, test_request_error_mappings);
    suite_add_tcase(s, tc);
    return s;
}

int
main(void) {
    SRunner *sr = srunner_create(request_suite());
    srunner_run_all(sr, CK_NORMAL);
    const int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
