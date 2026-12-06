#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdlib.h>
#include <check.h>

#define INITIAL_SIZE ((size_t) 1024)

// para poder testear las funciones estaticas
#include "selector.c"

START_TEST (test_selector_error) {
    const selector_status data[] = {
        SELECTOR_SUCCESS,
        SELECTOR_ENOMEM,
        SELECTOR_MAXFD,
        SELECTOR_IARGS,
        SELECTOR_FDINUSE,
        SELECTOR_IO,
    };
    // verifica que `selector_error' tiene mensajes especificos
    for(unsigned i = 0 ; i < N(data); i++) {
        ck_assert_str_ne(ERROR_DEFAULT_MSG, selector_error(data[i]));
    }
}
END_TEST

START_TEST (test_next_capacity) {
    const size_t data[] = {
         0,  1,
         1,  2,
         2,  4,
         3,  4,
         4,  8,
         7,  8,
         8, 16,
        15, 16,
        31, 32,
        16, 32,
        ITEMS_MAX_SIZE, ITEMS_MAX_SIZE,
        ITEMS_MAX_SIZE + 1, ITEMS_MAX_SIZE,
    };
    for(unsigned i = 0; i < N(data) / 2; i++ ) {
        ck_assert_uint_eq(data[i * 2 + 1] + 1, next_capacity(data[i*2]));
    }
}
END_TEST

START_TEST (test_ensure_capacity) {
    fd_selector s = selector_new(0);
    for(size_t i = 0; i < s->fd_size; i++) {
        ck_assert_int_eq(FD_UNUSED, s->fds[i].fd);
    }

    size_t n = 1;
    ck_assert_int_eq(SELECTOR_SUCCESS, ensure_capacity(s, n));
    ck_assert_uint_ge(s->fd_size, n);

    n = 10;
    ck_assert_int_eq(SELECTOR_SUCCESS, ensure_capacity(s, n));
    ck_assert_uint_ge(s->fd_size, n);

    const size_t last_size = s->fd_size;
    n = ITEMS_MAX_SIZE + 1;
    ck_assert_int_eq(SELECTOR_MAXFD, ensure_capacity(s, n));
    ck_assert_uint_eq(last_size, s->fd_size);

    for(size_t i = 0; i < s->fd_size; i++) {
        ck_assert_int_eq(FD_UNUSED, s->fds[i].fd);
    }

    selector_destroy(s);

    ck_assert_ptr_null(selector_new(ITEMS_MAX_SIZE + 1));
}
END_TEST

// callbacks de prueba
static void *data_mark = (void *)0x0FF1CE;
static unsigned destroy_count = 0;
static void
destroy_callback(struct selector_key *key) {
    ck_assert_ptr_nonnull(key->s);
    ck_assert_int_ge(key->fd, 0);
    ck_assert_int_lt(key->fd, ITEMS_MAX_SIZE);

    ck_assert_ptr_eq(data_mark, key->data);
    destroy_count++;
}

START_TEST (test_selector_register_fd) {
    destroy_count = 0;
    fd_selector s = selector_new(INITIAL_SIZE);
    ck_assert_ptr_nonnull(s);

    ck_assert_uint_eq(SELECTOR_IARGS,   selector_register(0, -1, 0, 0, data_mark));

    const struct fd_handler h = {
        .handle_read   = NULL,
        .handle_write  = NULL,
        .handle_close  = destroy_callback,
    };
    int fd = ITEMS_MAX_SIZE - 1;
    ck_assert_uint_eq(SELECTOR_SUCCESS,
                      selector_register(s, fd, &h, 0, data_mark));
    const struct item *item = s->fds + fd;
    ck_assert_int_eq (fd,         s->max_fd);
    ck_assert_int_eq (fd,         item->fd);
    ck_assert_ptr_eq (&h,         item->handler);
    ck_assert_uint_eq(0,          item->interest);
    ck_assert_ptr_eq (data_mark,  item->data);
    ck_assert_uint_eq(0,          s->master_nfds);

    selector_destroy(s);
    // destroy desregistró?
    ck_assert_uint_eq(1,          destroy_count);

}
END_TEST

START_TEST (test_selector_register_unregister_register) {
    destroy_count = 0;
    fd_selector s = selector_new(INITIAL_SIZE);
    ck_assert_ptr_nonnull(s);

    const struct fd_handler h = {
        .handle_read   = NULL,
        .handle_write  = NULL,
        .handle_close  = destroy_callback,
    };
    int fd = ITEMS_MAX_SIZE - 1;
    ck_assert_uint_eq(SELECTOR_SUCCESS,
                      selector_register(s, fd, &h, 0, data_mark));
    ck_assert_uint_eq(SELECTOR_SUCCESS,
                      selector_unregister_fd(s, fd));

    const struct item *item = s->fds + fd;
    ck_assert_int_eq (0,             s->max_fd);
    ck_assert_int_eq (FD_UNUSED,     item->fd);
    ck_assert_ptr_eq (0x00,          item->handler);
    ck_assert_uint_eq(0,             item->interest);
    ck_assert_ptr_eq (0x00,          item->data);
    ck_assert_uint_eq(POLL_IDX_NONE, item->poll_idx);

    ck_assert_uint_eq(SELECTOR_SUCCESS,
                      selector_register(s, fd, &h, 0, data_mark));
    item = s->fds + fd;
    ck_assert_int_eq (fd,         s->max_fd);
    ck_assert_int_eq (fd,         item->fd);
    ck_assert_ptr_eq (&h,         item->handler);
    ck_assert_uint_eq(0,          item->interest);
    ck_assert_ptr_eq (data_mark,  item->data);

    selector_destroy(s);
    ck_assert_uint_eq(2,          destroy_count);

}
END_TEST

START_TEST (test_selector_register_boundary) {
    // verifica el fix ufd >= s->fd_size
    fd_selector s = selector_new(0);
    ck_assert_ptr_nonnull(s);

    const struct fd_handler h = {
        .handle_read  = NULL,
        .handle_write = NULL,
        .handle_close = NULL,
    };
    const int boundary_fd = (int)s->fd_size;
    ck_assert_uint_eq(SELECTOR_SUCCESS,
                      selector_register(s, boundary_fd, &h, OP_READ, NULL));
    ck_assert_uint_gt(s->fd_size, (size_t)boundary_fd);
    ck_assert_int_eq(boundary_fd, s->fds[boundary_fd].fd);
    ck_assert_uint_eq(1, s->master_nfds);

    selector_destroy(s);
}
END_TEST

START_TEST (test_selector_above_fd_setsize) {
    // verifica soporte para fds > 1024 y swap-with-last en master_fds
    fd_selector s = selector_new(16);
    ck_assert_ptr_nonnull(s);

    const struct fd_handler h = {
        .handle_read  = NULL,
        .handle_write = NULL,
        .handle_close = NULL,
    };
    const int fd1 = 1500;
    const int fd2 = 2048;
    const int fd3 = 4096;

    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_register(s, fd1, &h, OP_READ, NULL));
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_register(s, fd2, &h, OP_WRITE, NULL));
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_register(s, fd3, &h, OP_READ | OP_WRITE, NULL));
    ck_assert_uint_eq(3, s->master_nfds);
    ck_assert_int_eq(fd3, s->max_fd);

    // pasar fd1 a OP_NOOP debe removerlo con swap-with-last y actualizar poll_idx de fd3
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_set_interest(s, fd1, OP_NOOP));
    ck_assert_uint_eq(2, s->master_nfds);
    ck_assert_uint_eq(POLL_IDX_NONE, s->fds[fd1].poll_idx);
    ck_assert_uint_eq(0, s->fds[fd3].poll_idx);
    ck_assert_int_eq(fd3, s->master_fds[0].fd);
    ck_assert_int_eq(POLLIN | POLLOUT, s->master_fds[0].events);

    // desregistrar fd3 debe actualizar max_fd a fd2
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_unregister_fd(s, fd3));
    ck_assert_uint_eq(1, s->master_nfds);
    ck_assert_int_eq(fd2, s->max_fd);
    ck_assert_uint_eq(0, s->fds[fd2].poll_idx);
    ck_assert_int_eq(fd2, s->master_fds[0].fd);

    selector_destroy(s);
}
END_TEST

START_TEST (test_selector_fd_set_nio) {
    int fds[2];
    ck_assert_int_eq(0, pipe(fds));

    ck_assert_int_eq(0, selector_fd_set_nio(fds[0]));
    int flags = fcntl(fds[0], F_GETFL, 0);
    ck_assert_int_ne(-1, flags);
    ck_assert_int_ne(0, flags & O_NONBLOCK);

    close(fds[0]);
    close(fds[1]);
}
END_TEST

struct pipe_test_ctx {
    int  read_calls;
    int  write_calls;
    int  block_calls;
    char received;
};

static void
pipe_handle_read(struct selector_key *key) {
    struct pipe_test_ctx *ctx = key->data;
    ssize_t n = read(key->fd, &ctx->received, 1);
    ck_assert_int_eq(1, n);
    ctx->read_calls++;
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_set_interest_key(key, OP_NOOP));
}

static void
pipe_handle_write(struct selector_key *key) {
    struct pipe_test_ctx *ctx = key->data;
    const char c = 'Z';
    ssize_t n = write(key->fd, &c, 1);
    ck_assert_int_eq(1, n);
    ctx->write_calls++;
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_set_interest_key(key, OP_NOOP));
}

static void
pipe_handle_block(struct selector_key *key) {
    struct pipe_test_ctx *ctx = key->data;
    ctx->block_calls++;
}

struct block_thread_args {
    fd_selector s;
    int         fd;
};

static void *
block_worker(void *arg) {
    struct block_thread_args *a = arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L }; // 20 ms
    nanosleep(&ts, NULL);
    selector_notify_block(a->s, a->fd);
    return NULL;
}

START_TEST (test_selector_ppoll_io_and_block) {
    const struct selector_init init_conf = {
        .signal = SIGALRM,
        .select_timeout = {
            .tv_sec  = 2,
            .tv_nsec = 0,
        },
    };
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_init(&init_conf));

    fd_selector s = selector_new(16);
    ck_assert_ptr_nonnull(s);

    int pfd[2];
    ck_assert_int_eq(0, pipe(pfd));
    ck_assert_int_eq(0, selector_fd_set_nio(pfd[0]));
    ck_assert_int_eq(0, selector_fd_set_nio(pfd[1]));

    struct pipe_test_ctx ctx = {0};
    const struct fd_handler h = {
        .handle_read  = pipe_handle_read,
        .handle_write = pipe_handle_write,
        .handle_block = pipe_handle_block,
        .handle_close = NULL,
    };

    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_register(s, pfd[0], &h, OP_READ,  &ctx));
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_register(s, pfd[1], &h, OP_WRITE, &ctx));

    // 1. Primera iteración: pipe writable -> escribe 'Z'
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_select(s));
    ck_assert_int_eq(1, ctx.write_calls);

    // 2. Segunda iteración: pipe readable -> lee 'Z'
    if(ctx.read_calls == 0) {
        ck_assert_uint_eq(SELECTOR_SUCCESS, selector_select(s));
    }
    ck_assert_int_eq(1, ctx.read_calls);
    ck_assert_int_eq('Z', ctx.received);
    ck_assert_uint_eq(0, s->master_nfds);

    // 3. Notificación de trabajo bloqueante desde otro hilo despierta ppoll()
    struct block_thread_args args = { .s = s, .fd = pfd[0] };
    pthread_t tid;
    ck_assert_int_eq(0, pthread_create(&tid, NULL, block_worker, &args));
    ck_assert_uint_eq(SELECTOR_SUCCESS, selector_select(s));
    ck_assert_int_eq(0, pthread_join(tid, NULL));
    ck_assert_int_eq(1, ctx.block_calls);

    selector_destroy(s);
    selector_close();
    close(pfd[0]);
    close(pfd[1]);
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("nio");
    TCase *tc = tcase_create("nio");

    tcase_add_test(tc, test_next_capacity);
    tcase_add_test(tc, test_selector_error);
    tcase_add_test(tc, test_ensure_capacity);
    tcase_add_test(tc, test_selector_register_fd);
    tcase_add_test(tc, test_selector_register_unregister_register);
    tcase_add_test(tc, test_selector_register_boundary);
    tcase_add_test(tc, test_selector_above_fd_setsize);
    tcase_add_test(tc, test_selector_fd_set_nio);
    tcase_add_test(tc, test_selector_ppoll_io_and_block);
    suite_add_tcase(s, tc);

    return s;
}

int
main(void) {
    int number_failed;
    SRunner *sr = srunner_create(suite());

    srunner_run_all(sr, CK_NORMAL);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
