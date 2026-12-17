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

    if (cfg->port_start < 1 || cfg->port_start > cfg->port_end) {
        result->error_code = 3;
        snprintf(result->error_message, sizeof(result->error_message),
                 "invalid port range %u-%u (expected 1-65535 with start <= end)",
                 cfg->port_start, cfg->port_end);
        return result;
    }

    if (cfg->tcp_syn && !tcp_raw_socket_available()) {
        result->error_code = 1;
        snprintf(result->error_message, sizeof(result->error_message),
                 "CAP_NET_RAW is required for TCP SYN scanning");
        return result;
    }

    size_t total = (size_t)(cfg->port_end - cfg->port_start) + 1;
    result->results = calloc(total, sizeof(port_result_t));
    if (!result->results) {
        free(result);
        return NULL;
    }
    /* calloc gives state=0 (PORT_OPEN); start every slot as filtered. */
    for (size_t i = 0; i < total; i++)
        result->results[i].state = PORT_FILTERED;

    /* Reverse DNS */
    char hostname[256] = {0};
    if (dns_reverse_lookup(cfg->target_ip, hostname, sizeof(hostname)))
        snprintf(result->config.hostname, sizeof(result->config.hostname), "%s", hostname);
    else
        snprintf(result->config.hostname, sizeof(result->config.hostname), "%s", cfg->target_ip);

    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    /* Threaded scan — up to MAX_THREADS in flight at once */
    pthread_t threads[MAX_THREADS];
    int in_flight = 0;

    for (int port = (int)cfg->port_start; port <= (int)cfg->port_end; port++) {
        int idx = port - (int)cfg->port_start;
        thread_arg_t *arg = malloc(sizeof(thread_arg_t));
        if (!arg) continue;
        arg->cfg  = cfg;
        arg->port = (uint16_t)port;
        arg->out  = &result->results[idx];

        int slot = in_flight % MAX_THREADS;
        if (pthread_create(&threads[slot], NULL, scan_port_thread, arg) != 0) {
            free(arg);
            continue;
        }
        in_flight++;

        /* Flush batch when full */
        if (in_flight == MAX_THREADS) {
            for (int i = 0; i < MAX_THREADS; i++)
                pthread_join(threads[i], NULL);
            in_flight = 0;
        }
    }
    /* Join remaining */
    for (int i = 0; i < in_flight; i++)
        pthread_join(threads[i], NULL);

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    result->scan_duration_ms =
        (t_end.tv_sec - t_start.tv_sec) * 1000 +
        (t_end.tv_nsec - t_start.tv_nsec) / 1000000;

    int error_count = 0;
    for (size_t i = 0; i < total; i++) {
        if (result->results[i].state == PORT_ERROR)
            error_count++;
    }
    if (error_count > 0 && result->error_code == 0) {
        result->error_code = 2;
        snprintf(result->error_message, sizeof(result->error_message),
                 "raw socket operation failed on %d port(s)", error_count);
    }

    /* Count only open ports in result_count for JSON output */
    int open_count = 0;
    for (size_t i = 0; i < total; i++) {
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
