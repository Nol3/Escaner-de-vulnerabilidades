#ifndef TCP_SCAN_H
#define TCP_SCAN_H

#include "scanner.h"
#include <stdint.h>

/* TCP header for raw socket construction */
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack_seq;
    uint8_t  doff;
    uint8_t  flags;
    uint16_t window;
    uint16_t check;
    uint16_t urg_ptr;
} tcp_header_t;

/* IP header */
typedef struct {
    uint8_t  ihl_ver;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} ip_header_t;

#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_ACK 0x10

port_state_t tcp_syn_scan(const char *target_ip, uint16_t port, int timeout_sec);
int          tcp_raw_socket_available(void);
uint16_t     checksum(void *data, int len);

#endif /* TCP_SCAN_H */
