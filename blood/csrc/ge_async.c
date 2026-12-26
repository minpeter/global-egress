#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "ge_async.h"
#include "ge_tor.h"
#include "ge_wgtunnel.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

typedef enum {
    GE_ASYNC_KIND_WG = 1,
    GE_ASYNC_KIND_TOR = 2
} ge_async_kind_t;

typedef struct {
    pthread_mutex_t mu;
    ge_async_kind_t kind;
    void *backend;
    char host[256];
    size_t host_len;
    uint16_t port;
    int64_t timeout_ms;
    int64_t dns_ttl_ms;
    char session_key[256];
    size_t session_len;
    char exit_country[8];
    size_t cc_len;

    int notify_fd;
    int done;
    int cancelled;
    int32_t result_fd;
    uint64_t rtt_ns;
    uint8_t err_buf[512];
    size_t err_len;
} ge_async_job_t;

static void job_destroy_unlocked(ge_async_job_t *j) {
    if (j->notify_fd >= 0) {
        close(j->notify_fd);
        j->notify_fd = -1;
    }
    pthread_mutex_destroy(&j->mu);
    free(j);
}

static void *async_worker_main(void *arg) {
    ge_async_job_t *j = (ge_async_job_t *)arg;
    uint64_t rtt_ns = 0;
    uint8_t err_buf[512];
    size_t err_len = 0;
    int32_t res = -1;

    if (j->kind == GE_ASYNC_KIND_WG) {
        res = ge_wg_dial_tcp_measured(
            j->backend,
            (const uint8_t *)j->host,
            j->host_len,
            j->port,
            j->timeout_ms,
            j->dns_ttl_ms,
            &rtt_ns,
            err_buf,
            sizeof(err_buf),
            &err_len
        );
        ge_wg_tunnel_release(j->backend);
    } else if (j->kind == GE_ASYNC_KIND_TOR) {
        res = ge_tor_dial(
            j->backend,
            (const uint8_t *)j->host,
            j->host_len,
            j->port,
            (const uint8_t *)j->session_key,
            j->session_len,
            (const uint8_t *)j->exit_country,
            j->cc_len,
            j->timeout_ms,
            err_buf,
            sizeof(err_buf),
            &err_len
        );
        ge_tor_release(j->backend);
    }

    pthread_mutex_lock(&j->mu);
    j->result_fd = res;
    j->rtt_ns = rtt_ns;
    if (err_len > sizeof(j->err_buf)) err_len = sizeof(j->err_buf);
    if (err_len > 0) memcpy(j->err_buf, err_buf, err_len);
    j->err_len = err_len;
    j->done = 1;

    if (j->cancelled) {
        if (j->result_fd >= 0) {
            close(j->result_fd);
            j->result_fd = -1;
        }
        pthread_mutex_unlock(&j->mu);
        job_destroy_unlocked(j);
        return NULL;
    }

    int nfd = j->notify_fd;
    if (nfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(nfd, &one, sizeof(one));
        (void)wr;
    }
    pthread_mutex_unlock(&j->mu);
    return NULL;
}

static void *spawn_job(ge_async_job_t *j, int32_t *notify_fd_out) {
    int nfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (nfd < 0) return NULL;
    j->notify_fd = nfd;
    if (notify_fd_out) *notify_fd_out = nfd;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    (void)pthread_attr_setstacksize(&attr, 512u * 1024u);

    pthread_t th;
    int rc = pthread_create(&th, &attr, async_worker_main, j);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(nfd);
        j->notify_fd = -1;
        if (notify_fd_out) *notify_fd_out = -1;
        return NULL;
    }
    return (void *)j;
}

void *ge_async_dial_wg(
    void *wg_handle,
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    int64_t dns_ttl_ms,
    int32_t *notify_fd_out
) {
    if (notify_fd_out) *notify_fd_out = -1;
    if (!wg_handle || !host || host_len == 0 || host_len >= sizeof(((ge_async_job_t *)0)->host) || port == 0) {
        return NULL;
    }
    ge_async_job_t *j = (ge_async_job_t *)calloc(1, sizeof(*j));
    if (!j) return NULL;
    pthread_mutex_init(&j->mu, NULL);
    j->kind = GE_ASYNC_KIND_WG;
    j->backend = wg_handle;
    memcpy(j->host, host, host_len);
    j->host[host_len] = '\0';
    j->host_len = host_len;
    j->port = port;
    j->timeout_ms = timeout_ms;
    j->dns_ttl_ms = dns_ttl_ms;
    j->notify_fd = -1;
    j->result_fd = -1;

    ge_wg_tunnel_retain(wg_handle);
    if (!spawn_job(j, notify_fd_out)) {
        ge_wg_tunnel_release(wg_handle);
        pthread_mutex_destroy(&j->mu);
        free(j);
        return NULL;
    }
    return (void *)j;
}

void *ge_async_dial_tor(
    void *tor_handle,
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    const uint8_t *session_key,
    size_t session_len,
    const uint8_t *exit_country,
    size_t cc_len,
    int64_t timeout_ms,
    int32_t *notify_fd_out
) {
    if (notify_fd_out) *notify_fd_out = -1;
    if (!tor_handle || !host || host_len == 0 || host_len >= sizeof(((ge_async_job_t *)0)->host) || port == 0) {
        return NULL;
    }
    if (session_len >= sizeof(((ge_async_job_t *)0)->session_key)) return NULL;
    if (cc_len >= sizeof(((ge_async_job_t *)0)->exit_country)) return NULL;

    ge_async_job_t *j = (ge_async_job_t *)calloc(1, sizeof(*j));
    if (!j) return NULL;
    pthread_mutex_init(&j->mu, NULL);
    j->kind = GE_ASYNC_KIND_TOR;
    j->backend = tor_handle;
    memcpy(j->host, host, host_len);
    j->host[host_len] = '\0';
    j->host_len = host_len;
    j->port = port;
    if (session_key && session_len > 0) {
        memcpy(j->session_key, session_key, session_len);
        j->session_key[session_len] = '\0';
        j->session_len = session_len;
    }
    if (exit_country && cc_len > 0) {
        memcpy(j->exit_country, exit_country, cc_len);
        j->exit_country[cc_len] = '\0';
        j->cc_len = cc_len;
    }
    j->timeout_ms = timeout_ms;
    j->notify_fd = -1;
    j->result_fd = -1;

    ge_tor_retain(tor_handle);
    if (!spawn_job(j, notify_fd_out)) {
        ge_tor_release(tor_handle);
        pthread_mutex_destroy(&j->mu);
        free(j);
        return NULL;
    }
    return (void *)j;
}

int32_t ge_async_dial_is_ready(void *job) {
    if (!job) return 1;
    ge_async_job_t *j = (ge_async_job_t *)job;
    pthread_mutex_lock(&j->mu);
    int ready = j->done;
    pthread_mutex_unlock(&j->mu);
    return ready ? 1 : 0;
}

int32_t ge_async_dial_take(
    void *job,
    uint64_t *rtt_ns_out,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
) {
    if (rtt_ns_out) *rtt_ns_out = 0;
    if (err_len_out) *err_len_out = 0;
    if (!job) return -1;
    ge_async_job_t *j = (ge_async_job_t *)job;

    pthread_mutex_lock(&j->mu);
    if (!j->done) {
        pthread_mutex_unlock(&j->mu);
        return GE_ASYNC_PENDING;
    }
    int32_t res = j->result_fd;
    if (rtt_ns_out) *rtt_ns_out = j->rtt_ns;
    if (err_buf && err_cap > 0 && j->err_len > 0) {
        size_t n = (j->err_len < err_cap) ? j->err_len : err_cap;
        memcpy(err_buf, j->err_buf, n);
        if (err_len_out) *err_len_out = n;
    }
    pthread_mutex_unlock(&j->mu);
    job_destroy_unlocked(j);
    return res;
}

void ge_async_dial_cancel(void *job) {
    if (!job) return;
    ge_async_job_t *j = (ge_async_job_t *)job;
    pthread_mutex_lock(&j->mu);
    j->cancelled = 1;
    if (j->done) {
        if (j->result_fd >= 0) {
            close(j->result_fd);
            j->result_fd = -1;
        }
        pthread_mutex_unlock(&j->mu);
        job_destroy_unlocked(j);
        return;
    }
    pthread_mutex_unlock(&j->mu);
}
