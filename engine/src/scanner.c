#include "scanner.h"
#include "tcp_scan.h"
#include "udp_scan.h"
#include "banner.h"
#include "dns.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

#define MAX_THREADS 256

typedef struct {
    const scan_config_t *cfg;
    uint16_t             port;
    port_result_t       *out;
} thread_arg_t;

static void *scan_port_thread(void *arg) {
    thread_arg_t  *a   = arg;
    port_result_t *res = a->out;

    res->port = a->port;

    if (a->cfg->tcp_syn)
        res->state = tcp_syn_scan(a->cfg->target_ip, a->port, a->cfg->timeout);
    else
        res->state = PORT_FILTERED;

    if (res->state == PORT_OPEN && a->cfg->banner_grab) {
        service_detect(res);
        banner_grab(a->cfg->target_ip, a->port, res);
    }

    free(a);
    return NULL;
}

scan_result_t *scan_run(const scan_config_t *cfg) {
    scan_result_t *result = calloc(1, sizeof(scan_result_t));
    if (!result) return NULL;

    result->config = *cfg;

    int total = cfg->port_end - cfg->port_start + 1;
    result->results = calloc(total, sizeof(port_result_t));
    if (!result->results) {
        free(result);
        return NULL;
    }

    /* Reverse DNS */
    char hostname[256] = {0};
    if (dns_reverse_lookup(cfg->target_ip, hostname, sizeof(hostname)))
        strncpy(result->config.hostname, hostname, sizeof(result->config.hostname) - 1);
    else
        strncpy(result->config.hostname, cfg->target_ip, sizeof(result->config.hostname) - 1);

    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    /* Threaded scan — up to MAX_THREADS in flight at once */
    pthread_t  threads[MAX_THREADS];
    int        thread_idx = 0;
    int        result_idx = 0;

    for (uint16_t port = cfg->port_start; port <= cfg->port_end; port++) {
        thread_arg_t *arg = malloc(sizeof(thread_arg_t));
        arg->cfg  = cfg;
        arg->port = port;
        arg->out  = &result->results[result_idx++];

        pthread_create(&threads[thread_idx++ % MAX_THREADS], NULL,
                       scan_port_thread, arg);

        /* Flush batch when full */
        if (thread_idx == MAX_THREADS) {
            for (int i = 0; i < MAX_THREADS; i++)
                pthread_join(threads[i], NULL);
            thread_idx = 0;
        }
    }
    /* Join remaining */
    for (int i = 0; i < thread_idx; i++)
        pthread_join(threads[i], NULL);

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    result->scan_duration_ms =
        (t_end.tv_sec - t_start.tv_sec) * 1000 +
        (t_end.tv_nsec - t_start.tv_nsec) / 1000000;

    /* Count only open ports in result_count for JSON output */
    int open_count = 0;
    for (int i = 0; i < total; i++) {
        if (result->results[i].state == PORT_OPEN)
            result->results[open_count++] = result->results[i];
    }
    result->result_count = open_count;

    return result;
}

void scan_free(scan_result_t *result) {
    if (!result) return;
    free(result->results);
    free(result);
}
