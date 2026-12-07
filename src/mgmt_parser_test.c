#include <check.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "mgmt_parser.h"
#include "tests.h"

static enum mgmt_parser_state
parse_str(struct mgmt_parser *p, const char *s, bool *errored) {
    mgmt_parser_init(p);
    size_t   len = strlen(s);
    uint8_t  raw[MGMT_MAX_LINE_LEN + 64];
    ck_assert_uint_le(len, sizeof(raw));
    memcpy(raw, s, len);

    buffer b;
    buffer_init(&b, sizeof(raw), raw);
    buffer_write_adv(&b, (ssize_t)len);

    return mgmt_parser_consume(&b, p, errored);
}

START_TEST(test_mgmt_valid_commands) {
    struct mgmt_parser p;
    bool               errored = false;

    ck_assert_int_eq(parse_str(&p, "AUTH admin Secret123\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_AUTH);
    ck_assert_str_eq(p.arg1, "admin");
    ck_assert_str_eq(p.arg2, "Secret123");

    ck_assert_int_eq(parse_str(&p, "METRICS\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_METRICS);

    ck_assert_int_eq(parse_str(&p, "USERS LIST\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_USERS_LIST);

    ck_assert_int_eq(parse_str(&p, "USERS ADD Alice P@ssW0rd\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_USERS_ADD);
    ck_assert_str_eq(p.arg1, "Alice");
    ck_assert_str_eq(p.arg2, "P@ssW0rd");

    ck_assert_int_eq(parse_str(&p, "USERS DEL Alice\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_USERS_DEL);
    ck_assert_str_eq(p.arg1, "Alice");

    ck_assert_int_eq(parse_str(&p, "CONFIG GET\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_GET);

    ck_assert_int_eq(parse_str(&p, "CONFIG SET BUFSIZE 16384\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_BUFSIZE);
    ck_assert_uint_eq(p.bufsize_val, 16384);

    ck_assert_int_eq(parse_str(&p, "CONFIG SET DISECTORS on\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_DISECTORS);
    ck_assert(p.disectors_val);

    ck_assert_int_eq(parse_str(&p, "CONFIG SET DISECTORS off\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_DISECTORS);
    ck_assert(!p.disectors_val);

    ck_assert_int_eq(parse_str(&p, "QUIT\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_QUIT);
}
END_TEST

START_TEST(test_mgmt_case_insensitivity_and_cred_case) {
    struct mgmt_parser p;
    bool               errored = false;

    ck_assert_int_eq(parse_str(&p, "auth AdminUser MyPass!\r\n", &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_AUTH);
    ck_assert_str_eq(p.arg1, "AdminUser");
    ck_assert_str_eq(p.arg2, "MyPass!");

    ck_assert_int_eq(parse_str(&p, "MeTrIcS\r\n", &errored), mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_METRICS);

    ck_assert_int_eq(parse_str(&p, "users add BoB SeCrEt\r\n", &errored), mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_USERS_ADD);
    ck_assert_str_eq(p.arg1, "BoB");
    ck_assert_str_eq(p.arg2, "SeCrEt");

    ck_assert_int_eq(parse_str(&p, "config set disectors OFF\r\n", &errored), mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_DISECTORS);
    ck_assert(!p.disectors_val);

    ck_assert_int_eq(parse_str(&p, "Config Set Disectors On\r\n", &errored), mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_DISECTORS);
    ck_assert(p.disectors_val);

    ck_assert_int_eq(parse_str(&p, "quit\r\n", &errored), mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_QUIT);
}
END_TEST

START_TEST(test_mgmt_byte_by_byte) {
    struct mgmt_parser p;
    mgmt_parser_init(&p);

    const char *msg = "CONFIG SET BUFSIZE 8192\r\n";
    size_t      len = strlen(msg);
    uint8_t     storage[1];
    buffer      b;
    buffer_init(&b, sizeof(storage), storage);

    bool                   errored = false;
    enum mgmt_parser_state st      = mgmt_line_body;
    for (size_t i = 0; i < len; i++) {
        buffer_write(&b, (uint8_t)msg[i]);
        st = mgmt_parser_consume(&b, &p, &errored);
        ck_assert(!errored);
        if (i + 1 < len) {
            ck_assert(!mgmt_parser_is_done(st, &errored));
        } else {
            ck_assert(mgmt_parser_is_done(st, &errored));
        }
    }

    ck_assert_int_eq(st, mgmt_parser_done);
    ck_assert_int_eq(p.cmd, MGMT_CMD_CONFIG_SET_BUFSIZE);
    ck_assert_uint_eq(p.bufsize_val, 8192);
}
END_TEST

START_TEST(test_mgmt_pipelining) {
    const char *stream = "AUTH admin s3cr3t\r\nBADCMD\r\nMETRICS\r\nQUIT\r\n";
    uint8_t     raw[128];
    size_t      len = strlen(stream);
    memcpy(raw, stream, len);

    buffer b;
    buffer_init(&b, sizeof(raw), raw);
    buffer_write_adv(&b, (ssize_t)len);

    struct mgmt_parser p;
    bool               errored = false;

    /* 1. AUTH */
    mgmt_parser_init(&p);
    ck_assert_int_eq(mgmt_parser_consume(&b, &p, &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_AUTH);
    ck_assert_str_eq(p.arg1, "admin");
    ck_assert_str_eq(p.arg2, "s3cr3t");

    /* Verificar limpieza de contraseña */
    mgmt_parser_close(&p);
    for (size_t i = 0; i < sizeof(p.line); i++) {
        ck_assert_uint_eq((uint8_t)p.line[i], 0);
    }

    /* 2. BADCMD (error no fatal, no consume el comando siguiente) */
    mgmt_parser_init(&p);
    enum mgmt_parser_state st = mgmt_parser_consume(&b, &p, &errored);
    ck_assert_int_eq(st, mgmt_error_unknown_cmd);
    ck_assert(errored);
    ck_assert(!mgmt_parser_is_fatal(st));

    /* 3. METRICS */
    mgmt_parser_init(&p);
    ck_assert_int_eq(mgmt_parser_consume(&b, &p, &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_METRICS);

    /* 4. QUIT */
    mgmt_parser_init(&p);
    ck_assert_int_eq(mgmt_parser_consume(&b, &p, &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_QUIT);

    ck_assert(!buffer_can_read(&b));
}
END_TEST

START_TEST(test_mgmt_line_length_limits) {
    struct mgmt_parser p;
    bool               errored = false;

    /* RFC 1929 max: USERS ADD <255> <255>\r\n = 10 + 255 + 1 + 255 + 2 = 523 <= 1024 */
    char max_user[256];
    char max_pass[256];
    memset(max_user, 'u', 255);
    max_user[255] = '\0';
    memset(max_pass, 'p', 255);
    max_pass[255] = '\0';

    char rfc_line[600];
    snprintf(rfc_line, sizeof(rfc_line), "USERS ADD %s %s\r\n", max_user, max_pass);
    ck_assert_int_eq(parse_str(&p, rfc_line, &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_USERS_ADD);
    ck_assert_str_eq(p.arg1, max_user);
    ck_assert_str_eq(p.arg2, max_pass);

    /* Exactamente 1024 bytes en el cable (1022 de cuerpo + "\r\n"): válido */
    char exact_1024[MGMT_MAX_LINE_LEN + 1];
    /* "AUTH " (5) + 500 'a' + " " (1) + 516 'b' = 1022 bytes + "\r\n" = 1024 */
    memcpy(exact_1024, "AUTH ", 5);
    memset(exact_1024 + 5, 'a', 500);
    exact_1024[505] = ' ';
    memset(exact_1024 + 506, 'b', 516);
    exact_1024[1022] = '\r';
    exact_1024[1023] = '\n';
    exact_1024[1024] = '\0';

    ck_assert_int_eq(parse_str(&p, exact_1024, &errored), mgmt_parser_done);
    ck_assert(!errored);
    ck_assert_int_eq(p.cmd, MGMT_CMD_AUTH);
    ck_assert_uint_eq(strlen(p.arg1), 500);
    ck_assert_uint_eq(strlen(p.arg2), 516);

    /* 1025 bytes en el cable (1023 de cuerpo + "\r\n"): fatal mgmt_error_line_too_long */
    char over_1024[MGMT_MAX_LINE_LEN + 8];
    memcpy(over_1024, "AUTH ", 5);
    memset(over_1024 + 5, 'a', 500);
    over_1024[505] = ' ';
    memset(over_1024 + 506, 'b', 517);
    over_1024[1023] = '\r';
    over_1024[1024] = '\n';
    over_1024[1025] = '\0';

    enum mgmt_parser_state st = parse_str(&p, over_1024, &errored);
    ck_assert_int_eq(st, mgmt_error_line_too_long);
    ck_assert(errored);
    ck_assert(mgmt_parser_is_fatal(st));
}
END_TEST

START_TEST(test_mgmt_framing_errors) {
    struct mgmt_parser     p;
    bool                   errored = false;
    enum mgmt_parser_state st;

    /* LF suelto sin CR */
    st = parse_str(&p, "METRICS\n", &errored);
    ck_assert_int_eq(st, mgmt_error_framing);
    ck_assert(errored);
    ck_assert(mgmt_parser_is_fatal(st));

    /* CR seguido de carácter distinto de LF */
    st = parse_str(&p, "METRICS\rX", &errored);
    ck_assert_int_eq(st, mgmt_error_framing);
    ck_assert(errored);
    ck_assert(mgmt_parser_is_fatal(st));

    /* Byte NUL embebido */
    mgmt_parser_init(&p);
    uint8_t nul_raw[] = { 'M', 'E', 'T', '\0', 'R', '\r', '\n' };
    buffer  b;
    buffer_init(&b, N(nul_raw), nul_raw);
    buffer_write_adv(&b, (ssize_t)N(nul_raw));
    st = mgmt_parser_consume(&b, &p, &errored);
    ck_assert_int_eq(st, mgmt_error_framing);
    ck_assert(errored);
    ck_assert(mgmt_parser_is_fatal(st));
}
END_TEST

START_TEST(test_mgmt_invalid_args_and_unknown_cmds) {
    struct mgmt_parser     p;
    bool                   errored = false;
    enum mgmt_parser_state st;

    const char *empty_cases[] = {
        "\r\n",
        "   \r\n",
    };
    for (size_t i = 0; i < N(empty_cases); i++) {
        st = parse_str(&p, empty_cases[i], &errored);
        ck_assert_int_eq(st, mgmt_error_empty_line);
        ck_assert(errored);
        ck_assert(!mgmt_parser_is_fatal(st));
    }

    const char *unknown_cases[] = {
        "FOO\r\n",
        "USERS FOO\r\n",
        "CONFIG FOO\r\n",
        "CONFIG SET FOO 1\r\n",
    };
    for (size_t i = 0; i < N(unknown_cases); i++) {
        st = parse_str(&p, unknown_cases[i], &errored);
        ck_assert_int_eq(st, mgmt_error_unknown_cmd);
        ck_assert(errored);
        ck_assert(!mgmt_parser_is_fatal(st));
    }

    const char *bad_args_cases[] = {
        "AUTH\r\n",
        "AUTH admin\r\n",
        "AUTH admin pass extra\r\n",
        "METRICS extra\r\n",
        "USERS\r\n",
        "USERS LIST extra\r\n",
        "USERS ADD onlyuser\r\n",
        "USERS ADD u p extra\r\n",
        "USERS DEL\r\n",
        "USERS DEL u extra\r\n",
        "CONFIG\r\n",
        "CONFIG GET extra\r\n",
        "CONFIG SET\r\n",
        "CONFIG SET BUFSIZE\r\n",
        "CONFIG SET BUFSIZE 4096 extra\r\n",
        "CONFIG SET DISECTORS\r\n",
        "CONFIG SET DISECTORS on extra\r\n",
        "QUIT now\r\n",
        " METRICS\r\n",
        "METRICS \r\n",
        "AUTH  admin pass\r\n",
        "AUTH\tadmin\tpass\r\n",
    };
    for (size_t i = 0; i < N(bad_args_cases); i++) {
        st = parse_str(&p, bad_args_cases[i], &errored);
        ck_assert_msg(st == mgmt_error_invalid_args,
                      "case '%s' returned state %d", bad_args_cases[i], (int)st);
        ck_assert(errored);
        ck_assert(!mgmt_parser_is_fatal(st));
    }

    /* Valores inválidos específicos para BUFSIZE y DISECTORS */
    const char *bad_bufsize[] = {
        "CONFIG SET BUFSIZE abc\r\n",
        "CONFIG SET BUFSIZE -1024\r\n",
        "CONFIG SET BUFSIZE 1024x\r\n",
        "CONFIG SET BUFSIZE 99999999999999999999999999999\r\n",
    };
    for (size_t i = 0; i < N(bad_bufsize); i++) {
        st = parse_str(&p, bad_bufsize[i], &errored);
        ck_assert_int_eq(st, mgmt_error_invalid_bufsize);
        ck_assert(errored);
        ck_assert(!mgmt_parser_is_fatal(st));
    }

    const char *bad_disectors[] = {
        "CONFIG SET DISECTORS maybe\r\n",
        "CONFIG SET DISECTORS 1\r\n",
        "CONFIG SET DISECTORS true\r\n",
    };
    for (size_t i = 0; i < N(bad_disectors); i++) {
        st = parse_str(&p, bad_disectors[i], &errored);
        ck_assert_int_eq(st, mgmt_error_invalid_disectors);
        ck_assert(errored);
        ck_assert(!mgmt_parser_is_fatal(st));
    }
}
END_TEST

static Suite *
mgmt_parser_suite(void) {
    Suite *s  = suite_create("mgmt_parser");
    TCase *tc = tcase_create("core");

    tcase_add_test(tc, test_mgmt_valid_commands);
    tcase_add_test(tc, test_mgmt_case_insensitivity_and_cred_case);
    tcase_add_test(tc, test_mgmt_byte_by_byte);
    tcase_add_test(tc, test_mgmt_pipelining);
    tcase_add_test(tc, test_mgmt_line_length_limits);
    tcase_add_test(tc, test_mgmt_framing_errors);
    tcase_add_test(tc, test_mgmt_invalid_args_and_unknown_cmds);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    Suite   *s  = mgmt_parser_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
