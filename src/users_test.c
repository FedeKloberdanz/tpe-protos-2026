#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "users.h"

START_TEST(test_users_add_validate_remove) {
    users_init();
    ck_assert_uint_eq(users_count(), 0);
    ck_assert(!users_auth_required());

    ck_assert_int_eq(users_add("alice", "secret"), USERS_OK);
    ck_assert_int_eq(users_add("bob", "pass123"), USERS_OK);
    ck_assert_uint_eq(users_count(), 2);
    ck_assert(users_auth_required());

    ck_assert(users_validate("alice", "secret"));
    ck_assert(users_validate("bob", "pass123"));
    ck_assert(!users_validate("alice", "wrong"));
    ck_assert(!users_validate("alice", "secre"));
    ck_assert(!users_validate("alice", "secret1"));
    ck_assert(!users_validate("eve", "secret"));
    ck_assert(!users_validate(NULL, "secret"));
    ck_assert(!users_validate("alice", NULL));

    // Duplicado rechazado
    ck_assert_int_eq(users_add("alice", "other"), USERS_ALREADY_EXISTS);
    ck_assert(users_validate("alice", "secret"));

    // Baja
    ck_assert_int_eq(users_remove("alice"), USERS_OK);
    ck_assert_uint_eq(users_count(), 1);
    ck_assert(!users_validate("alice", "secret"));
    ck_assert(users_validate("bob", "pass123"));
    ck_assert_int_eq(users_remove("alice"), USERS_NOT_FOUND);

    // Borrar el último usuario no desactiva auth_required
    ck_assert_int_eq(users_remove("bob"), USERS_OK);
    ck_assert_uint_eq(users_count(), 0);
    ck_assert(users_auth_required());

    users_destroy();
    ck_assert(!users_auth_required());
}
END_TEST

START_TEST(test_users_invalid_args) {
    users_init();

    ck_assert_int_eq(users_add(NULL, "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("user", NULL), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("", "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("user", ""), USERS_INVALID_ARG);
    ck_assert_int_eq(users_remove(NULL), USERS_INVALID_ARG);
    ck_assert_int_eq(users_remove(""), USERS_INVALID_ARG);

    // Espacios y caracteres de control rechazados en usuario y contraseña
    ck_assert_int_eq(users_add("bad user", "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("user", "bad pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("bad\ruser", "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("bad\nuser", "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("user", "bad\tpass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("bad\x7fuser", "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_remove("bad user"), USERS_INVALID_ARG);
    ck_assert(!users_validate("bad user", "pass"));

    // Caracteres imprimibles sin espacios (incluyendo '.' y ':') son válidos
    ck_assert_int_eq(users_add(".dotuser", "pa:ss!"), USERS_OK);
    ck_assert(users_validate(".dotuser", "pa:ss!"));
    ck_assert_int_eq(users_remove(".dotuser"), USERS_OK);

    // Longitud máxima RFC 1929 = 255 ok, 256 inválida
    char max_ok[USERS_MAX_LEN + 1];
    memset(max_ok, 'a', USERS_MAX_LEN);
    max_ok[USERS_MAX_LEN] = '\0';

    char too_long[USERS_MAX_LEN + 2];
    memset(too_long, 'b', USERS_MAX_LEN + 1);
    too_long[USERS_MAX_LEN + 1] = '\0';

    ck_assert_int_eq(users_add(too_long, "pass"), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add("user", too_long), USERS_INVALID_ARG);
    ck_assert_int_eq(users_add(max_ok, max_ok), USERS_OK);
    ck_assert(users_validate(max_ok, max_ok));

    users_destroy();
}
END_TEST

START_TEST(test_users_list_and_dynamic_growth) {
    users_init();

    const size_t total = 300;
    char uname[32];
    char upass[32];

    for (size_t i = 0; i < total; i++) {
        snprintf(uname, sizeof(uname), "user_%zu", i);
        snprintf(upass, sizeof(upass), "pass_%zu", i);
        ck_assert_int_eq(users_add(uname, upass), USERS_OK);
    }
    ck_assert_uint_eq(users_count(), total);

    for (size_t i = 0; i < total; i++) {
        snprintf(uname, sizeof(uname), "user_%zu", i);
        snprintf(upass, sizeof(upass), "pass_%zu", i);
        ck_assert(users_validate(uname, upass));
    }

    // Listado acotado
    const char *partial[10];
    ck_assert_uint_eq(users_list(partial, 10), 10);
    ck_assert_str_eq(partial[0], "user_0");
    ck_assert_str_eq(partial[9], "user_9");
    ck_assert_uint_eq(users_list(NULL, 10), 0);
    ck_assert_uint_eq(users_list(partial, 0), 0);

    // Listado completo
    const char *all[300];
    ck_assert_uint_eq(users_list(all, 300), total);
    ck_assert_str_eq(all[299], "user_299");

    // Bajas parciales y verificación
    for (size_t i = 0; i < total; i += 2) {
        snprintf(uname, sizeof(uname), "user_%zu", i);
        ck_assert_int_eq(users_remove(uname), USERS_OK);
    }
    ck_assert_uint_eq(users_count(), total / 2);

    for (size_t i = 0; i < total; i++) {
        snprintf(uname, sizeof(uname), "user_%zu", i);
        snprintf(upass, sizeof(upass), "pass_%zu", i);
        if (i % 2 == 0) {
            ck_assert(!users_validate(uname, upass));
        } else {
            ck_assert(users_validate(uname, upass));
        }
    }

    users_destroy();
}
END_TEST

static Suite *
users_suite(void) {
    Suite *s  = suite_create("users");
    TCase *tc = tcase_create("core");

    tcase_add_test(tc, test_users_add_validate_remove);
    tcase_add_test(tc, test_users_invalid_args);
    tcase_add_test(tc, test_users_list_and_dynamic_growth);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    Suite   *s  = users_suite();
    SRunner *sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
