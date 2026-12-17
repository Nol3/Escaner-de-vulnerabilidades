#ifndef SCANNER_H
#define SCANNER_H

#include <stdint.h>

#define MAX_PORTS    65535
#define SCAN_TIMEOUT 2  /* seconds */
#define MAX_BANNER   1024

typedef enum {
    PORT_OPEN,
    PORT_CLOSED,
    PORT_FILTERED,
    PORT_ERROR,
} port_state_t;

typedef struct {
    uint16_t   port;
    port_state_t state;
    char       banner[MAX_BANNER];
    char       service[64];
    char       version[128];
} port_result_t;

typedef struct {
    char         target_ip[16];
    char         hostname[256];
    uint16_t     port_start;
    uint16_t     port_end;
    int          tcp_syn;
    int          udp;
    int          banner_grab;
    int          timeout;
} scan_config_t;

typedef struct {
    scan_config_t  config;
    port_result_t *results;
    int            result_count;
    long           scan_duration_ms;
    int            error_code;    /* 0 ok, 1 CAP_NET_RAW, 2 raw I/O error */
    char           error_message[160];
} scan_result_t;

scan_result_t *scan_run(const scan_config_t *cfg);
void           scan_free(scan_result_t *result);

#endif /* SCANNER_H */
