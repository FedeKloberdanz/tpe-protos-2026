#include <check.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "hello.h"
#include "tests.h"

struct method_recorder {
    uint8_t methods[256];
    size_t  count;
};

static void
record_method(struct hello_parser *p, const uint8_t method) {
    struct method_recorder *rec = p->data;
    if (rec->count < N(rec->methods)) {
        rec->methods[rec->count++] = method;
    }
}

START_TEST(test_hello_normal_and_pipelining) {
    struct method_recorder rec = {0};
    struct hello_parser    p   = {
        .on_authentication_method = record_method,
        .data                     = &rec,
    };
    hello_parser_init(&p);

    uint8_t raw[] = { 0x05, 0x03, 0x00, 0x02, 0x01, 0xAA, 0xBB };
    buffer  b;
    buffer_init(&b, N(raw), raw);
    buffer_write_adv(&b, (ssize_t)N(raw));

    bool             errored = false;
    enum hello_state st      = hello_consume(&b, &p, &errored);
    ck_assert_int_eq(st, hello_done);
    ck_assert(hello_is_done(st, &errored));
    ck_assert(!errored);

    ck_assert_uint_eq(rec.count, 3);
    ck_assert_uint_eq(rec.methods[0], 0x00);
    ck_assert_uint_eq(rec.methods[1], 0x02);
    ck_assert_uint_eq(rec.methods[2], 0x01);

    // Los 2 bytes extra deben seguir sin consumir en el buffer
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(buffer_read(&b), 0xAA);
    ck_assert_uint_eq(buffer_read(&b), 0xBB);
    ck_assert(!buffer_can_read(&b));

    hello_parser_close(&p);
}
END_TEST

START_TEST(test_hello_byte_by_byte) {
    struct method_recorder rec = {0};
    struct hello_parser    p   = {
        .on_authentication_method = record_method,
        .data                     = &rec,
    };
    hello_parser_init(&p);

    const uint8_t packet[] = { 0x05, 0x02, 0x00, 0x02 };
    uint8_t       storage[1];
    buffer        b;
    buffer_init(&b, sizeof(storage), storage);

    bool             errored = false;
    enum hello_state st      = hello_version;
    for (size_t i = 0; i < N(packet); i++) {
        buffer_write(&b, packet[i]);
        st = hello_consume(&b, &p, &errored);
        ck_assert(!errored);
        if (i + 1 < N(packet)) {
            ck_assert(!hello_is_done(st, &errored));
        } else {
            ck_assert(hello_is_done(st, &errored));
        }
    }

    ck_assert_int_eq(st, hello_done);
    ck_assert_uint_eq(rec.count, 2);
    ck_assert_uint_eq(rec.methods[0], 0x00);
    ck_assert_uint_eq(rec.methods[1], 0x02);
}
END_TEST

START_TEST(test_hello_zero_and_max_methods) {
    struct method_recorder rec = {0};
    struct hello_parser    p   = {
        .on_authentication_method = record_method,
        .data                     = &rec,
    };
    hello_parser_init(&p);

    // NMETHODS = 0
    uint8_t zero_pkt[] = { 0x05, 0x00 };
    buffer  b;
    buffer_init(&b, N(zero_pkt), zero_pkt);
    buffer_write_adv(&b, (ssize_t)N(zero_pkt));

    bool errored = false;
    ck_assert_int_eq(hello_consume(&b, &p, &errored), hello_done);
    ck_assert(!errored);
    ck_assert_uint_eq(rec.count, 0);

    // NMETHODS = 255
    memset(&rec, 0, sizeof(rec));
    hello_parser_init(&p);
    uint8_t max_pkt[2 + 255];
    max_pkt[0] = 0x05;
    max_pkt[1] = 255;
    for (int i = 0; i < 255; i++) {
        max_pkt[2 + i] = (uint8_t)i;
    }
    buffer_init(&b, sizeof(max_pkt), max_pkt);
    buffer_write_adv(&b, (ssize_t)sizeof(max_pkt));

    ck_assert_int_eq(hello_consume(&b, &p, &errored), hello_done);
    ck_assert(!errored);
    ck_assert_uint_eq(rec.count, 255);
    ck_assert_uint_eq(rec.methods[0], 0);
    ck_assert_uint_eq(rec.methods[254], 254);
}
END_TEST

START_TEST(test_hello_unsupported_version) {
    struct hello_parser p = {0};
    hello_parser_init(&p);

    uint8_t bad[] = { 0x04, 0x01, 0x00 };
    buffer  b;
    buffer_init(&b, N(bad), bad);
    buffer_write_adv(&b, (ssize_t)N(bad));

    bool             errored = false;
    enum hello_state st      = hello_consume(&b, &p, &errored);
    ck_assert_int_eq(st, hello_error_unsupported_version);
    ck_assert(hello_is_done(st, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST(test_hello_marshall) {
    uint8_t raw[4];
    buffer  b;
    buffer_init(&b, sizeof(raw), raw);

    ck_assert_int_eq(hello_marshall(&b, SOCKS_HELLO_USERNAME_PASSWORD), 2);
    ck_assert_uint_eq(buffer_read(&b), 0x05);
    ck_assert_uint_eq(buffer_read(&b), 0x02);

    ck_assert_int_eq(hello_marshall(&b, SOCKS_HELLO_NO_ACCEPTABLE_METHODS), 2);
    ck_assert_uint_eq(buffer_read(&b), 0x05);
    ck_assert_uint_eq(buffer_read(&b), 0xFF);

    // Buffer insuficiente (solo 1 byte libre)
    uint8_t tiny[1];
    buffer_init(&b, sizeof(tiny), tiny);
    ck_assert_int_eq(hello_marshall(&b, SOCKS_HELLO_NOAUTHENTICATION_REQUIRED), -1);
}
END_TEST

static Suite *
hello_suite(void) {
    Suite *s  = suite_create("hello");
    TCase *tc = tcase_create("core");

    tcase_add_test(tc, test_hello_normal_and_pipelining);
    tcase_add_test(tc, test_hello_byte_by_byte);
    tcase_add_test(tc, test_hello_zero_and_max_methods);
    tcase_add_test(tc, test_hello_unsupported_version);
    tcase_add_test(tc, test_hello_marshall);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    Suite   *s  = hello_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
