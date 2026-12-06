#include <check.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "auth.h"
#include "buffer.h"
#include "tests.h"

START_TEST(test_auth_normal_and_pipelining) {
    struct auth_parser p;
    auth_parser_init(&p);

    // VER=1, ULEN=5, "alice", PLEN=6, "secret", + 2 bytes extra
    uint8_t raw[] = {
        0x01,
        0x05, 'a', 'l', 'i', 'c', 'e',
        0x06, 's', 'e', 'c', 'r', 'e', 't',
        0x05, 0x01
    };
    buffer b;
    buffer_init(&b, N(raw), raw);
    buffer_write_adv(&b, (ssize_t)N(raw));

    bool            errored = false;
    enum auth_state st      = auth_consume(&b, &p, &errored);
    ck_assert_int_eq(st, auth_done);
    ck_assert(auth_is_done(st, &errored));
    ck_assert(!errored);

    ck_assert_uint_eq(p.ulen, 5);
    ck_assert_str_eq(p.uname, "alice");
    ck_assert_uint_eq(p.plen, 6);
    ck_assert_str_eq(p.passwd, "secret");

    // Bytes extra intactos en buffer
    ck_assert_uint_eq(buffer_read(&b), 0x05);
    ck_assert_uint_eq(buffer_read(&b), 0x01);
    ck_assert(!buffer_can_read(&b));

    // Limpieza de contraseña en memoria
    auth_parser_close(&p);
    for (size_t i = 0; i < sizeof(p.passwd); i++) {
        ck_assert_uint_eq((uint8_t)p.passwd[i], 0);
    }
}
END_TEST

START_TEST(test_auth_byte_by_byte) {
    struct auth_parser p;
    auth_parser_init(&p);

    const uint8_t packet[] = {
        0x01,
        0x03, 'b', 'o', 'b',
        0x04, 'p', '4', 's', 's'
    };
    uint8_t storage[1];
    buffer  b;
    buffer_init(&b, sizeof(storage), storage);

    bool            errored = false;
    enum auth_state st      = auth_version;
    for (size_t i = 0; i < N(packet); i++) {
        buffer_write(&b, packet[i]);
        st = auth_consume(&b, &p, &errored);
        ck_assert(!errored);
        if (i + 1 < N(packet)) {
            ck_assert(!auth_is_done(st, &errored));
        } else {
            ck_assert(auth_is_done(st, &errored));
        }
    }

    ck_assert_int_eq(st, auth_done);
    ck_assert_str_eq(p.uname, "bob");
    ck_assert_str_eq(p.passwd, "p4ss");
}
END_TEST

START_TEST(test_auth_max_lengths) {
    struct auth_parser p;
    auth_parser_init(&p);

    uint8_t raw[1 + 1 + 255 + 1 + 255];
    size_t  idx = 0;
    raw[idx++]  = 0x01;
    raw[idx++]  = 255;
    memset(raw + idx, 'u', 255);
    idx += 255;
    raw[idx++] = 255;
    memset(raw + idx, 'p', 255);
    idx += 255;

    buffer b;
    buffer_init(&b, sizeof(raw), raw);
    buffer_write_adv(&b, (ssize_t)sizeof(raw));

    bool errored = false;
    ck_assert_int_eq(auth_consume(&b, &p, &errored), auth_done);
    ck_assert(!errored);
    ck_assert_uint_eq(p.ulen, 255);
    ck_assert_uint_eq(p.plen, 255);
    ck_assert_uint_eq(strlen(p.uname), 255);
    ck_assert_uint_eq(strlen(p.passwd), 255);
}
END_TEST

START_TEST(test_auth_errors) {
    struct auth_parser p;
    bool               errored = false;
    buffer             b;

    // Versión inválida
    auth_parser_init(&p);
    uint8_t bad_ver[] = { 0x02, 0x01, 'a', 0x01, 'b' };
    buffer_init(&b, N(bad_ver), bad_ver);
    buffer_write_adv(&b, (ssize_t)N(bad_ver));
    ck_assert_int_eq(auth_consume(&b, &p, &errored), auth_error_unsupported_version);
    ck_assert(errored);

    // ULEN == 0
    auth_parser_init(&p);
    errored = false;
    uint8_t bad_ulen[] = { 0x01, 0x00, 0x01, 'b' };
    buffer_init(&b, N(bad_ulen), bad_ulen);
    buffer_write_adv(&b, (ssize_t)N(bad_ulen));
    ck_assert_int_eq(auth_consume(&b, &p, &errored), auth_error_invalid_length);
    ck_assert(errored);

    // PLEN == 0
    auth_parser_init(&p);
    errored = false;
    uint8_t bad_plen[] = { 0x01, 0x01, 'a', 0x00 };
    buffer_init(&b, N(bad_plen), bad_plen);
    buffer_write_adv(&b, (ssize_t)N(bad_plen));
    ck_assert_int_eq(auth_consume(&b, &p, &errored), auth_error_invalid_length);
    ck_assert(errored);
}
END_TEST

START_TEST(test_auth_marshall) {
    uint8_t raw[4];
    buffer  b;
    buffer_init(&b, sizeof(raw), raw);

    ck_assert_int_eq(auth_marshall(&b, SOCKS_AUTH_SUCCESS), 2);
    ck_assert_uint_eq(buffer_read(&b), 0x01);
    ck_assert_uint_eq(buffer_read(&b), 0x00);

    ck_assert_int_eq(auth_marshall(&b, SOCKS_AUTH_FAILURE), 2);
    ck_assert_uint_eq(buffer_read(&b), 0x01);
    ck_assert_uint_eq(buffer_read(&b), 0x01);

    uint8_t tiny[1];
    buffer_init(&b, sizeof(tiny), tiny);
    ck_assert_int_eq(auth_marshall(&b, SOCKS_AUTH_SUCCESS), -1);
}
END_TEST

static Suite *
auth_suite(void) {
    Suite *s  = suite_create("auth");
    TCase *tc = tcase_create("core");

    tcase_add_test(tc, test_auth_normal_and_pipelining);
    tcase_add_test(tc, test_auth_byte_by_byte);
    tcase_add_test(tc, test_auth_max_lengths);
    tcase_add_test(tc, test_auth_errors);
    tcase_add_test(tc, test_auth_marshall);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    Suite   *s  = auth_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
