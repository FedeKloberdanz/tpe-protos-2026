#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "resolver.h"

struct dns_job {
    /** referencias vivas: hilo + conexión (protegido por `lock`) */
    unsigned refs;
    /** la conexión ya no espera el resultado (protegido por `lock`) */
    bool     cancelled;
    /** el hilo terminó getaddrinfo() (protegido por `lock`) */
    bool     done;

    fd_selector s;
    int         notify_fd;
    char        host[NI_MAXHOST];
    char        port[8];

    struct addrinfo *result;
    int              gai_err;
    int              sys_errno;
};

/** Un único mutex para todos los jobs: la sección crítica es mínima. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void
job_free(struct dns_job *job) {
    if (job->result != NULL) {
        freeaddrinfo(job->result);
    }
    free(job);
}

/** Suelta una referencia. Debe llamarse con `lock` tomado. Retorna true si era la última. */
static bool
job_unref_locked(struct dns_job *job) {
    job->refs--;
    return job->refs == 0;
}

static void *
resolver_thread(void *arg) {
    struct dns_job *job = arg;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags    = AI_NUMERICSERV;

    struct addrinfo *res = NULL;
    const int        err = getaddrinfo(job->host, job->port, &hints, &res);
    const int        sys = errno;

    pthread_mutex_lock(&lock);
    job->result    = (err == 0) ? res : NULL;
    job->gai_err   = err;
    job->sys_errno = sys;
    job->done      = true;
    if (!job->cancelled) {
        // bajo el mutex: la conexión no puede haber cerrado notify_fd todavía
        selector_notify_block(job->s, job->notify_fd);
    }
    const bool last = job_unref_locked(job);
    pthread_mutex_unlock(&lock);

    if (last) {
        job_free(job);
    }
    return NULL;
}

int
resolver_start(fd_selector s, const int notify_fd, const char *host, const in_port_t port_nbo,
               struct dns_job **out) {
    *out = NULL;

    struct dns_job *job = calloc(1, sizeof(*job));
    if (job == NULL) {
        return -1;
    }
    job->refs      = 2;
    job->s         = s;
    job->notify_fd = notify_fd;
    snprintf(job->host, sizeof(job->host), "%s", host);
    snprintf(job->port, sizeof(job->port), "%u", (unsigned)ntohs(port_nbo));

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        free(job);
        return -1;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

    // El hilo hereda la máscara: se bloquean todas las señales para que
    // SIGTERM/SIGINT/SIGALRM siempre lleguen al hilo del selector.
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);

    pthread_t  tid;
    const int  rc = pthread_create(&tid, &attr, resolver_thread, job);

    pthread_sigmask(SIG_SETMASK, &old, NULL);
    pthread_attr_destroy(&attr);

    if (rc != 0) {
        free(job);
        return -1;
    }
    *out = job;
    return 0;
}

bool
resolver_take_result(struct dns_job *job, struct addrinfo **res, int *gai_err, int *sys_errno) {
    bool ready = false;

    pthread_mutex_lock(&lock);
    if (job->done) {
        ready       = true;
        *res        = job->result;
        *gai_err    = job->gai_err;
        *sys_errno  = job->sys_errno;
        job->result = NULL;  // ownership transferido al llamador
    }
    pthread_mutex_unlock(&lock);

    return ready;
}

void
resolver_release(struct dns_job *job) {
    if (job == NULL) {
        return;
    }
    pthread_mutex_lock(&lock);
    job->cancelled  = true;
    const bool last = job_unref_locked(job);
    pthread_mutex_unlock(&lock);

    if (last) {
        job_free(job);
    }
}
