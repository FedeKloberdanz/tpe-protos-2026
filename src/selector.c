/**
 * selector.c - un multiplexor de entrada salida basado en ppoll(2)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>  // perror, fprintf
#include <stdlib.h> // malloc, calloc, realloc, free
#include <string.h> // memset, memcpy
#include <assert.h> // assert
#include <errno.h>  // errno
#include <pthread.h>

#include <stdint.h> // SIZE_MAX
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include "selector.h"

#define N(x) (sizeof(x)/sizeof((x)[0]))

#define ERROR_DEFAULT_MSG "something failed"

/** retorna una descripción humana del fallo */
const char *
selector_error(const selector_status status) {
    const char *msg;
    switch(status) {
        case SELECTOR_SUCCESS:
            msg = "Success";
            break;
        case SELECTOR_ENOMEM:
            msg = "Not enough memory";
            break;
        case SELECTOR_MAXFD:
            msg = "Can't handle any more file descriptors";
            break;
        case SELECTOR_IARGS:
            msg = "Illegal argument";
            break;
        case SELECTOR_FDINUSE:
            msg = "File descriptor already in use";
            break;
        case SELECTOR_IO:
            msg = "I/O error";
            break;
        default:
            msg = ERROR_DEFAULT_MSG;
    }
    return msg;
}


static void
wake_handler(const int signal) {
    // nada que hacer. está solo para interrumpir el ppoll
    (void)signal;
}

// señal a usar para las notificaciones de resolución
struct selector_init conf;
static sigset_t emptyset, blockset;

selector_status
selector_init(const struct selector_init *c) {
    memcpy(&conf, c, sizeof(conf));

    // inicializamos el sistema de comunicación entre threads y el selector
    // principal. La técnica se encuentra descripta en
    // "The new pselect() system call" <https://lwn.net/Articles/176911/>
    // aplicada de forma equivalente a ppoll(2).
    selector_status   ret = SELECTOR_SUCCESS;
    struct sigaction act = {
        .sa_handler = wake_handler,
    };

    // 0. calculamos mascara para evitar que se interrumpa antes de llegar al
    //    ppoll
    sigemptyset(&blockset);
    sigaddset  (&blockset, conf.signal);
    if(-1 == sigprocmask(SIG_BLOCK, &blockset, NULL)) {
        ret = SELECTOR_IO;
        goto finally;
    }

    // 1. Registramos una función que atenderá la señal de interrupción
    //    del selector.
    //    Esta interrupción es útil en entornos multi-hilos.
    if (sigaction(conf.signal, &act, 0)) {
        ret = SELECTOR_IO;
        goto finally;
    }
    sigemptyset(&emptyset);

finally:
    return ret;
}

selector_status
selector_close(void) {
    // Nada para liberar.
    return SELECTOR_SUCCESS;
}

// estructuras internas
struct item {
    int                 fd;
    fd_interest         interest;
    const fd_handler   *handler;
    void               *data;
    size_t              poll_idx;
    uint64_t            generation;
};

/* tarea bloqueante */
struct blocking_job {
    /** selector dueño de la resolucion */
    fd_selector  s;
    /** file descriptor dueño de la resolucion */
    int fd;
    /** generación del registro del fd al momento de notificar */
    uint64_t generation;

    /** datos del trabajo provisto por el usuario */
    void *data;

    /** el siguiente en la lista */
    struct blocking_job *next;
};

/** marca para usar en item->fd para saber que no está en uso */
static const int FD_UNUSED = -1;

/** marca para indicar que el item no está en master_fds */
static const size_t POLL_IDX_NONE = SIZE_MAX;

/** verifica si el item está usado */
#define ITEM_USED(i) ( ( FD_UNUSED != (i)->fd) )

struct fdselector {
    // almacenamos en una jump table donde la entrada es el file descriptor.
    struct item    *fds;
    size_t          fd_size;  // cantidad de elementos posibles de fds

    /** fd máximo registrado */
    int max_fd;  // max(.fds[].fd)

    /** arreglo compacto de descriptores activos (interest != OP_NOOP) para ppoll */
    struct pollfd  *master_fds;
    nfds_t          master_nfds;

    /** copia de master_fds usada durante ppoll() e iteración de callbacks */
    struct pollfd  *slave_fds;
    /** generación de cada entrada en slave_fds para ignorar FDs reutilizados */
    uint64_t       *slave_gen;
    size_t          slave_cap;

    /** contador monotónico de registros */
    uint64_t        next_generation;

    /** timeout prototípico para usar en ppoll() */
    struct timespec master_t;
    /** copia del timeout para cada llamada a ppoll() */
    struct timespec slave_t;

    // notificaciones entre blocking jobs y el selector
    pthread_t               selector_thread;
    /** protege el acceso a resolution_jobs */
    pthread_mutex_t         resolution_mutex;
    /**
     * lista de trabajos bloqueantes que finalizaron y que pueden ser
     * notificados.
     */
    struct blocking_job    *resolution_jobs;
};

/**
 * cantidad máxima de file descriptors que maneja el selector.
 * Sin la limitación de FD_SETSIZE (1024) propia de select(2).
 */
#define ITEMS_MAX_SIZE      65536

/**
 * determina el tamaño a crecer, generando algo de slack para no tener
 * que realocar constantemente.
 */
static
size_t next_capacity(const size_t n) {
    unsigned bits = 0;
    size_t tmp = n;
    while(tmp != 0) {
        tmp >>= 1;
        bits++;
    }
    tmp = 1UL << bits;

    assert(tmp >= n);
    if(tmp > ITEMS_MAX_SIZE) {
        tmp = ITEMS_MAX_SIZE;
    }

    return tmp + 1;
}

static inline void
item_init(struct item *item) {
    item->fd       = FD_UNUSED;
    item->poll_idx = POLL_IDX_NONE;
}

/**
 * inicializa los nuevos items. `last' es el indice anterior.
 * asume que ya está blanqueada la memoria.
 */
static void
items_init(fd_selector s, const size_t last) {
    assert(last <= s->fd_size);
    for(size_t i = last; i < s->fd_size; i++) {
        item_init(s->fds + i);
    }
}

/**
 * calcula el fd máximo registrado recorriendo hacia abajo desde max_fd
 */
static int
items_max_fd(fd_selector s) {
    int max = 0;
    for(int i = s->max_fd; i >= 0; i--) {
        struct item *item = s->fds + i;
        if(ITEM_USED(item)) {
            max = i;
            break;
        }
    }
    return max;
}

static short
interest_to_events(const fd_interest interest) {
    short events = 0;
    if(interest & OP_READ) {
        events |= POLLIN;
    }
    if(interest & OP_WRITE) {
        events |= POLLOUT;
    }
    return events;
}

/**
 * mantiene actualizado el arreglo compacto master_fds en O(1) usando swap-with-last.
 * Los fds con OP_NOOP se omiten para evitar eventos espurios (POLLHUP/POLLERR).
 */
static void
items_update_pollfd_for_fd(fd_selector s, struct item *item) {
    const short events = ITEM_USED(item) ? interest_to_events(item->interest) : 0;

    if(events != 0) {
        if(item->poll_idx == POLL_IDX_NONE) {
            assert(s->master_nfds < s->fd_size);
            const size_t idx = s->master_nfds++;
            s->master_fds[idx].fd      = item->fd;
            s->master_fds[idx].events  = events;
            s->master_fds[idx].revents = 0;
            item->poll_idx             = idx;
        } else {
            assert(item->poll_idx < s->master_nfds);
            s->master_fds[item->poll_idx].events = events;
        }
    } else if(item->poll_idx != POLL_IDX_NONE) {
        const size_t idx  = item->poll_idx;
        const size_t last = --s->master_nfds;
        if(idx != last) {
            s->master_fds[idx] = s->master_fds[last];
            const int moved_fd = s->master_fds[idx].fd;
            s->fds[moved_fd].poll_idx = idx;
        }
        item->poll_idx = POLL_IDX_NONE;
    }
}

/**
 * garantizar cierta cantidad de elementos en `fds' y `master_fds'.
 * Se asegura de que `n' sea un número que el selector soporta.
 * Debe invocarse con `s->resolution_mutex` tomado.
 */
static selector_status
ensure_capacity_locked(fd_selector s, const size_t n) {
    selector_status ret = SELECTOR_SUCCESS;

    const size_t element_size = sizeof(*s->fds);
    const size_t pollfd_size  = sizeof(*s->master_fds);
    if(n < s->fd_size) {
        // nada para hacer, entra...
        ret = SELECTOR_SUCCESS;
    } else if(n > ITEMS_MAX_SIZE) {
        // me estás pidiendo más de lo que se puede.
        ret = SELECTOR_MAXFD;
    } else if(NULL == s->fds) {
        // primera vez.. alocamos
        const size_t new_size = next_capacity(n);

        struct item   *fds        = calloc(new_size, element_size);
        struct pollfd *master_fds = calloc(new_size, pollfd_size);
        if(NULL == fds || NULL == master_fds) {
            free(fds);
            free(master_fds);
            ret = SELECTOR_ENOMEM;
        } else {
            s->fds        = fds;
            s->master_fds = master_fds;
            s->fd_size    = new_size;
            items_init(s, 0);
        }
    } else {
        // hay que agrandar...
        const size_t new_size = next_capacity(n);
        if (new_size > SIZE_MAX / element_size || new_size > SIZE_MAX / pollfd_size) { // ver MEM07-C
            ret = SELECTOR_ENOMEM;
        } else {
            struct pollfd *tmp_poll = realloc(s->master_fds, new_size * pollfd_size);
            if(NULL == tmp_poll) {
                ret = SELECTOR_ENOMEM;
            } else {
                s->master_fds = tmp_poll;
                struct item *tmp = realloc(s->fds, new_size * element_size);
                if(NULL == tmp) {
                    ret = SELECTOR_ENOMEM;
                } else {
                    s->fds = tmp;
                    const size_t old_size = s->fd_size;
                    s->fd_size = new_size;

                    items_init(s, old_size);
                }
            }
        }
    }

    return ret;
}

static selector_status
ensure_capacity(fd_selector s, const size_t n) {
    pthread_mutex_lock(&s->resolution_mutex);
    const selector_status ret = ensure_capacity_locked(s, n);
    pthread_mutex_unlock(&s->resolution_mutex);
    return ret;
}

fd_selector
selector_new(const size_t initial_elements) {
    size_t size = sizeof(struct fdselector);
    fd_selector ret = malloc(size);
    if(ret != NULL) {
        memset(ret, 0x00, size);
        ret->master_t.tv_sec  = conf.select_timeout.tv_sec;
        ret->master_t.tv_nsec = conf.select_timeout.tv_nsec;
        assert(ret->max_fd == 0);
        ret->selector_thread  = pthread_self();
        ret->resolution_jobs  = NULL;
        pthread_mutex_init(&ret->resolution_mutex, 0);
        if(0 != ensure_capacity(ret, initial_elements)) {
            selector_destroy(ret);
            ret = NULL;
        }
    }
    return ret;
}

void
selector_destroy(fd_selector s) {
    // lean ya que se llama desde los casos fallidos de _new.
    if(s != NULL) {
        if(s->fds != NULL) {
            for(size_t i = 0; i < s->fd_size; i++) {
                if(ITEM_USED(s->fds + i)) {
                    selector_unregister_fd(s, (int)i);
                }
            }
            struct blocking_job *j = s->resolution_jobs;
            while (j != NULL) {
                struct blocking_job *aux = j;
                j = j->next;
                free(aux);
            }
            free(s->fds);
            s->fds     = NULL;
            s->fd_size = 0;
        }
        free(s->master_fds);
        s->master_fds  = NULL;
        s->master_nfds = 0;
        free(s->slave_fds);
        s->slave_fds   = NULL;
        free(s->slave_gen);
        s->slave_gen   = NULL;
        s->slave_cap   = 0;
        pthread_mutex_destroy(&s->resolution_mutex);
        free(s);
    }
}

#define INVALID_FD(fd)  ((fd) < 0 || (fd) >= ITEMS_MAX_SIZE)

selector_status
selector_register(fd_selector        s,
                  const int          fd,
                  const fd_handler  *handler,
                  const fd_interest  interest,
                  void *data) {
    selector_status ret = SELECTOR_SUCCESS;
    // 0. validación de argumentos
    if(s == NULL || INVALID_FD(fd) || handler == NULL) {
        ret = SELECTOR_IARGS;
        goto finally;
    }
    // 1. tenemos espacio? (bajo resolution_mutex para sincronizar fds/generation con selector_notify_block)
    pthread_mutex_lock(&s->resolution_mutex);
    size_t ufd = (size_t)fd;
    if(ufd >= s->fd_size) {
        ret = ensure_capacity_locked(s, ufd);
        if(SELECTOR_SUCCESS != ret) {
            pthread_mutex_unlock(&s->resolution_mutex);
            goto finally;
        }
    }

    // 2. registración
    struct item *item = s->fds + ufd;
    if(ITEM_USED(item)) {
        ret = SELECTOR_FDINUSE;
        pthread_mutex_unlock(&s->resolution_mutex);
        goto finally;
    } else {
        item->fd         = fd;
        item->handler    = handler;
        item->interest   = interest;
        item->data       = data;
        item->generation = ++s->next_generation;

        // actualizo colaterales
        if(fd > s->max_fd) {
            s->max_fd = fd;
        }
        items_update_pollfd_for_fd(s, item);
    }
    pthread_mutex_unlock(&s->resolution_mutex);

finally:
    return ret;
}

selector_status
selector_unregister_fd(fd_selector s,
                       const int   fd) {
    selector_status ret = SELECTOR_SUCCESS;

    if(NULL == s || INVALID_FD(fd) || (size_t)fd >= s->fd_size) {
        ret = SELECTOR_IARGS;
        goto finally;
    }

    struct item *item = s->fds + fd;
    if(!ITEM_USED(item)) {
        ret = SELECTOR_IARGS;
        goto finally;
    }

    if(item->handler->handle_close != NULL) {
        struct selector_key key = {
            .s    = s,
            .fd   = item->fd,
            .data = item->data,
        };
        item->handler->handle_close(&key);
    }

    pthread_mutex_lock(&s->resolution_mutex);
    // re-obtener puntero por si handle_close provocó un realloc
    item = s->fds + fd;
    item->interest = OP_NOOP;
    items_update_pollfd_for_fd(s, item);

    memset(item, 0x00, sizeof(*item));
    item_init(item);
    if(fd == s->max_fd) {
        s->max_fd = items_max_fd(s);
    }
    pthread_mutex_unlock(&s->resolution_mutex);

finally:
    return ret;
}

selector_status
selector_set_interest(fd_selector s, int fd, fd_interest i) {
    selector_status ret = SELECTOR_SUCCESS;

    if(NULL == s || INVALID_FD(fd) || (size_t)fd >= s->fd_size) {
        ret = SELECTOR_IARGS;
        goto finally;
    }
    struct item *item = s->fds + fd;
    if(!ITEM_USED(item)) {
        ret = SELECTOR_IARGS;
        goto finally;
    }
    item->interest = i;
    items_update_pollfd_for_fd(s, item);
finally:
    return ret;
}

selector_status
selector_set_interest_key(struct selector_key *key, fd_interest i) {
    selector_status ret;

    if(NULL == key || NULL == key->s || INVALID_FD(key->fd)) {
        ret = SELECTOR_IARGS;
    } else {
        ret = selector_set_interest(key->s, key->fd, i);
    }

    return ret;
}

/**
 * se encarga de manejar los resultados del ppoll.
 * se encuentra separado para facilitar el testing
 */
static selector_status
handle_iteration(fd_selector s, const nfds_t nfds, int ready) {
    selector_status ret = SELECTOR_SUCCESS;
    struct selector_key key = {
        .s = s,
    };

    for (nfds_t i = 0; i < nfds && ready > 0; i++) {
        const short revents = s->slave_fds[i].revents;
        if(revents == 0) {
            continue;
        }
        ready--;

        const int      fd  = s->slave_fds[i].fd;
        const uint64_t gen = s->slave_gen[i];
        if(revents & POLLNVAL) {
            fprintf(stderr, "Bad descriptor detected: %d\n", fd);
            errno = EBADF;
            ret   = SELECTOR_IO;
            continue;
        }

        struct item *item = s->fds + fd;
        if(!ITEM_USED(item) || item->generation != gen) {
            continue;
        }

        if(revents & (POLLIN | POLLERR | POLLHUP)) {
            if(OP_READ & item->interest) {
                if(NULL == item->handler->handle_read) {
                    assert(0 && "OP_READ arrived but no handler. bug!");
                } else {
                    key.fd   = item->fd;
                    key.data = item->data;
                    item->handler->handle_read(&key);
                }
            }
        }

        // re-obtener item por si handle_read desregistró/reutilizó el fd o provocó realloc
        item = s->fds + fd;
        if(!ITEM_USED(item) || item->generation != gen) {
            continue;
        }

        if(revents & (POLLOUT | POLLERR | POLLHUP)) {
            if(OP_WRITE & item->interest) {
                if(NULL == item->handler->handle_write) {
                    assert(0 && "OP_WRITE arrived but no handler. bug!");
                } else {
                    key.fd   = item->fd;
                    key.data = item->data;
                    item->handler->handle_write(&key);
                }
            }
        }
    }

    return ret;
}

static void
handle_block_notifications(fd_selector s) {
    struct selector_key key = {
        .s = s,
    };
    pthread_mutex_lock(&s->resolution_mutex);
    struct blocking_job *j = s->resolution_jobs;
    s->resolution_jobs = NULL;
    pthread_mutex_unlock(&s->resolution_mutex);

    while (j != NULL) {
        if(j->fd >= 0 && (size_t)j->fd < s->fd_size) {
            struct item *item = s->fds + j->fd;
            if (ITEM_USED(item) && item->generation == j->generation
                && item->handler->handle_block != NULL) {
                key.fd   = item->fd;
                key.data = item->data;
                item->handler->handle_block(&key);
            }
        }

        struct blocking_job *aux = j;
        j = j->next;
        free(aux);
    }
}


selector_status
selector_notify_block(fd_selector s,
                      const int   fd) {
    selector_status ret = SELECTOR_SUCCESS;

    if(s == NULL || INVALID_FD(fd)) {
        ret = SELECTOR_IARGS;
        goto finally;
    }

    // TODO(juan): usar un pool
    struct blocking_job *job = malloc(sizeof(*job));
    if(job == NULL) {
        ret = SELECTOR_ENOMEM;
        goto finally;
    }
    job->s    = s;
    job->fd   = fd;
    job->data = NULL;

    // encolamos en el selector los resultados capturando la generación actual del fd
    pthread_mutex_lock(&s->resolution_mutex);
    if ((size_t)fd >= s->fd_size || !ITEM_USED(s->fds + fd)) {
        pthread_mutex_unlock(&s->resolution_mutex);
        free(job);
        ret = SELECTOR_IARGS;
        goto finally;
    }
    job->generation    = s->fds[fd].generation;
    job->next          = s->resolution_jobs;
    s->resolution_jobs = job;
    const pthread_t target = s->selector_thread;
    pthread_mutex_unlock(&s->resolution_mutex);

    // notificamos al hilo principal
    pthread_kill(target, conf.signal);

finally:
    return ret;
}

selector_status
selector_select(fd_selector s) {
    selector_status ret = SELECTOR_SUCCESS;

    if(NULL == s) {
        return SELECTOR_IARGS;
    }

    const nfds_t slave_nfds = s->master_nfds;
    if(slave_nfds > s->slave_cap) {
        const size_t new_cap = s->fd_size;
        struct pollfd *tmp = realloc(s->slave_fds, new_cap * sizeof(*s->slave_fds));
        if(NULL == tmp) {
            ret = SELECTOR_ENOMEM;
            goto finally;
        }
        s->slave_fds = tmp;
        uint64_t *tmp_gen = realloc(s->slave_gen, new_cap * sizeof(*s->slave_gen));
        if(NULL == tmp_gen) {
            ret = SELECTOR_ENOMEM;
            goto finally;
        }
        s->slave_gen = tmp_gen;
        s->slave_cap = new_cap;
    }
    if(slave_nfds > 0) {
        memcpy(s->slave_fds, s->master_fds, slave_nfds * sizeof(*s->slave_fds));
        for(nfds_t i = 0; i < slave_nfds; i++) {
            s->slave_gen[i] = s->fds[s->slave_fds[i].fd].generation;
        }
    }
    memcpy(&s->slave_t, &s->master_t, sizeof(s->slave_t));

    pthread_mutex_lock(&s->resolution_mutex);
    s->selector_thread = pthread_self();
    pthread_mutex_unlock(&s->resolution_mutex);

    int fds = ppoll(slave_nfds > 0 ? s->slave_fds : NULL,
                    slave_nfds, &s->slave_t, &emptyset);
    if(-1 == fds) {
        switch(errno) {
            case EAGAIN:
            case EINTR:
                // si una señal nos interrumpio. ok!
                break;
            default:
                ret = SELECTOR_IO;
                goto finally;
        }
    } else if(fds > 0) {
        ret = handle_iteration(s, slave_nfds, fds);
    }
    if(ret == SELECTOR_SUCCESS) {
        handle_block_notifications(s);
    }
finally:
    return ret;
}

int
selector_fd_set_nio(const int fd) {
    int ret = 0;
    int flags = fcntl(fd, F_GETFL, 0);
    if(flags == -1) {
        ret = -1;
    } else {
        if(fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
            ret = -1;
        }
    }
    return ret;
}
