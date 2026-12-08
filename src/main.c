/**
 * main.c - servidor proxy SOCKSv5 concurrente no bloqueante
 *
 * Interpreta los argumentos de línea de comandos POSIX, inicializa el almacén
 * de usuarios y monta sockets pasivos (IPv4 / IPv6) sobre el selector.
 */
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "args.h"
#include "config.h"
#include "logger.h"
#include "metrics.h"
#include "mgmt.h"
#include "netutils.h"
#include "selector.h"
#include "socks5nio.h"
#include "users.h"

#define MAX_PASSIVE_FDS 8

static volatile sig_atomic_t done = 0;

static void
sigterm_handler(const int sig) {
    (void)sig;
    done = 1;
}

static int
bind_passive_sockets(const char *addr, unsigned short port, int *fds, size_t max_fds) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    const int gai_err    = getaddrinfo(addr, port_str, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "unable to resolve %s:%u: %s\n", addr, (unsigned)port,
                gai_strerror(gai_err));
        return -1;
    }

    const bool single_result = (res != NULL && res->ai_next == NULL);
    int        count         = 0;
    int        last_errno    = 0;

    struct bind_failure {
        char        addr_str[SOCKADDR_TO_HUMAN_MIN];
        const char *op;
        int         err;
    };
    struct bind_failure failures[MAX_PASSIVE_FDS];
    size_t              n_failures = 0;

    for (struct addrinfo *rp = res; rp != NULL && (size_t)count < max_fds; rp = rp->ai_next) {
        const int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }

        const int reuse = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

        if (rp->ai_family == AF_INET6) {
            int v6only = 1;
            if (single_result && rp->ai_addrlen >= sizeof(struct sockaddr_in6)) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)rp->ai_addr;
                if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
                    // Wildcard "::" único: habilitar dual-stack IPv4+IPv6
                    v6only = 0;
                }
            }
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
            last_errno = errno;
            if (n_failures < MAX_PASSIVE_FDS) {
                sockaddr_to_human(failures[n_failures].addr_str,
                                  sizeof(failures[n_failures].addr_str), rp->ai_addr);
                failures[n_failures].op  = "bind";
                failures[n_failures].err = last_errno;
                n_failures++;
            }
            close(fd);
            continue;
        }

        if (listen(fd, SOMAXCONN) < 0) {
            last_errno = errno;
            if (n_failures < MAX_PASSIVE_FDS) {
                sockaddr_to_human(failures[n_failures].addr_str,
                                  sizeof(failures[n_failures].addr_str), rp->ai_addr);
                failures[n_failures].op  = "listen";
                failures[n_failures].err = last_errno;
                n_failures++;
            }
            close(fd);
            continue;
        }

        if (selector_fd_set_nio(fd) == -1) {
            last_errno = errno;
            close(fd);
            continue;
        }

        char human[SOCKADDR_TO_HUMAN_MIN];
        fprintf(stdout, "Listening on TCP %s\n",
                sockaddr_to_human(human, sizeof(human), rp->ai_addr));
        fflush(stdout);

        fds[count++] = fd;
    }

    freeaddrinfo(res);

    if (count > 0 && n_failures > 0) {
        for (size_t i = 0; i < n_failures; i++) {
            fprintf(stderr, "warning: %s failed on %s: %s\n",
                    failures[i].op, failures[i].addr_str, strerror(failures[i].err));
        }
    }

    if (count == 0) {
        errno = (last_errno != 0) ? last_errno : EADDRNOTAVAIL;
    }
    return count;
}

int
main(const int argc, char **argv) {
    struct socks5args args;
    parse_args(argc, argv, &args);

    // No tenemos nada que leer de stdin
    close(0);

    // Ignorar SIGPIPE para manejar cierres abruptos de clientes con EPIPE
    signal(SIGPIPE, SIG_IGN);

    int             ret                  = 0;
    const char     *err_msg              = NULL;
    selector_status ss                   = SELECTOR_SUCCESS;
    fd_selector     selector             = NULL;
    bool            selector_initialized = false;
    int             server_fds[MAX_PASSIVE_FDS];
    int             n_servers            = 0;
    int             mng_fds[MAX_PASSIVE_FDS];
    int             n_mng                = 0;

    config_init();
    config_set_disectors_enabled(args.disectors_enabled);
    metrics_init();
    users_init();
    for (int i = 0; i < MAX_USERS && args.users[i].name != NULL; i++) {
        const enum users_status us = users_add(args.users[i].name, args.users[i].pass);
        if (us != USERS_OK) {
            fprintf(stderr, "error registering user '%s' (code %d)\n",
                    args.users[i].name, (int)us);
            ret = 1;
            goto finally;
        }
    }

    n_servers = bind_passive_sockets(args.socks_addr, args.socks_port,
                                     server_fds, MAX_PASSIVE_FDS);
    if (n_servers < 0) {
        // Error ya reportado por getaddrinfo
        ret = 1;
        goto finally;
    }
    if (n_servers == 0) {
        err_msg = "unable to bind/listen passive socket";
        goto finally;
    }

    n_mng = bind_passive_sockets(args.mng_addr, args.mng_port,
                                 mng_fds, MAX_PASSIVE_FDS);
    if (n_mng < 0) {
        // Error ya reportado por getaddrinfo
        ret = 1;
        goto finally;
    }
    if (n_mng == 0) {
        err_msg = "unable to bind/listen management passive socket";
        goto finally;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigterm_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    // Bloquear SIGTERM/SIGINT fuera de ppoll() para evitar la carrera entre
    // chequear `!done` y entrar a ppoll() (que las desbloquea atómicamente).
    sigset_t term_set;
    sigemptyset(&term_set);
    sigaddset(&term_set, SIGTERM);
    sigaddset(&term_set, SIGINT);
    sigprocmask(SIG_BLOCK, &term_set, NULL);

    const struct selector_init conf = {
        .signal = SIGALRM,
        .select_timeout = {
            .tv_sec  = 10,
            .tv_nsec = 0,
        },
    };
    ss = selector_init(&conf);
    if (SELECTOR_SUCCESS != ss) {
        err_msg = "initializing selector";
        goto finally;
    }
    selector_initialized = true;

    selector = selector_new(1024);
    if (selector == NULL) {
        err_msg = "unable to create selector";
        goto finally;
    }

    // Vaciar el buffer de stdio antes de pasar STDOUT_FILENO a write(2) no bloqueante
    fflush(stdout);
    logger_init(selector);
    socksv5_init();
    mgmt_init();

    const struct fd_handler socksv5 = {
        .handle_read  = socksv5_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL,
    };

    const struct fd_handler mgmt = {
        .handle_read  = mgmt_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL,
    };

    for (int i = 0; i < n_servers; i++) {
        ss = selector_register(selector, server_fds[i], &socksv5, OP_READ, NULL);
        if (ss != SELECTOR_SUCCESS) {
            err_msg = "registering passive fd";
            goto finally;
        }
    }

    for (int i = 0; i < n_mng; i++) {
        ss = selector_register(selector, mng_fds[i], &mgmt, OP_READ, NULL);
        if (ss != SELECTOR_SUCCESS) {
            err_msg = "registering management passive fd";
            goto finally;
        }
    }

    for (; !done;) {
        ss = selector_select(selector);
        if (ss != SELECTOR_SUCCESS) {
            err_msg = "serving";
            goto finally;
        }
    }

finally:
    if (ss != SELECTOR_SUCCESS) {
        fprintf(stderr, "%s: %s\n", (err_msg == NULL) ? "" : err_msg,
                ss == SELECTOR_IO ? strerror(errno) : selector_error(ss));
        ret = 2;
    } else if (err_msg != NULL) {
        perror(err_msg);
        ret = 1;
    }

    logger_close();

    if (selector != NULL) {
        selector_destroy(selector);
    }
    if (selector_initialized) {
        selector_close();
    }

    mgmt_destroy();
    socksv5_pool_destroy();
    users_destroy();

    for (int i = 0; i < n_servers; i++) {
        if (server_fds[i] >= 0) {
            close(server_fds[i]);
        }
    }
    for (int i = 0; i < n_mng; i++) {
        if (mng_fds[i] >= 0) {
            close(mng_fds[i]);
        }
    }

    return ret;
}
