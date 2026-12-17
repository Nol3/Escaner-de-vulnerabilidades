#include "tcp_scan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/ip.h>
#include <sys/select.h>
#include <time.h>
#include <errno.h>

uint16_t checksum(void *data, int len) {
    uint16_t *buf = data;
    uint32_t  sum = 0;

    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }
    if (len)
        sum += *(uint8_t *)buf;

    sum  = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

/* Pseudo-header for TCP checksum calculation */
typedef struct {
    uint32_t saddr;
    uint32_t daddr;
    uint8_t  zero;
    uint8_t  protocol;
    uint16_t tcp_len;
} pseudo_header_t;

static uint16_t tcp_checksum(ip_header_t *ip, tcp_header_t *tcp) {
    char            buf[sizeof(pseudo_header_t) + sizeof(tcp_header_t)];
    pseudo_header_t ph;

    ph.saddr    = ip->saddr;
    ph.daddr    = ip->daddr;
    ph.zero     = 0;
    ph.protocol = IPPROTO_TCP;
    ph.tcp_len  = htons(sizeof(tcp_header_t));

    memcpy(buf, &ph, sizeof(ph));
    memcpy(buf + sizeof(ph), tcp, sizeof(tcp_header_t));

    return checksum(buf, sizeof(buf));
}

int tcp_raw_socket_available(void) {
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (s < 0) return 0;
    close(s);
    return 1;
}

port_state_t tcp_syn_scan(const char *target_ip, uint16_t port, int timeout_sec) {
    int raw_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (raw_sock < 0) {
        return PORT_ERROR;
    }

    int one = 1;
    if (setsockopt(raw_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        close(raw_sock);
        return PORT_ERROR;
    }

    /* Build packet */
    char packet[sizeof(ip_header_t) + sizeof(tcp_header_t)];
    memset(packet, 0, sizeof(packet));

    ip_header_t  *ip  = (ip_header_t *)packet;
    tcp_header_t *tcp = (tcp_header_t *)(packet + sizeof(ip_header_t));

    /* Source port: random ephemeral */
    uint16_t src_port = (uint16_t)(49152 + (rand() % 16383));

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port   = htons(port),
    };
    inet_pton(AF_INET, target_ip, &dest.sin_addr);

    /* Get local IP via connect trick */
    int tmp_sock = socket(AF_INET, SOCK_DGRAM, 0);
    connect(tmp_sock, (struct sockaddr *)&dest, sizeof(dest));
    struct sockaddr_in local;
    socklen_t local_len = sizeof(local);
    getsockname(tmp_sock, (struct sockaddr *)&local, &local_len);
    close(tmp_sock);

    /* IP header */
    ip->ihl_ver  = 0x45;
    ip->tos      = 0;
    ip->tot_len  = htons(sizeof(packet));
    ip->id       = htons((uint16_t)rand());
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr    = local.sin_addr.s_addr;
    ip->daddr    = dest.sin_addr.s_addr;
    ip->check    = checksum(ip, sizeof(ip_header_t));

    /* TCP SYN header */
    tcp->src_port = htons(src_port);
    tcp->dst_port = htons(port);
    tcp->seq      = htonl((uint32_t)rand());
    tcp->ack_seq  = 0;
    tcp->doff     = (sizeof(tcp_header_t) / 4) << 4;
    tcp->flags    = TCP_FLAG_SYN;
    tcp->window   = htons(65535);
    tcp->urg_ptr  = 0;
    tcp->check    = tcp_checksum(ip, tcp);

    sendto(raw_sock, packet, sizeof(packet), 0,
           (struct sockaddr *)&dest, sizeof(dest));

    /* Wait for the matching response until the deadline.
     *
     * Raw TCP sockets in the same network namespace receive every TCP packet
     * on the host. With several scans running concurrently, the first packet
     * may belong to another scan; keep reading until the matching SYN-ACK/RST
     * arrives or the timeout expires instead of returning FILTERED early. */
    port_state_t state = PORT_FILTERED;
    struct timespec now, deadline;
    clock_gettime(CLOCK_MONOTONIC, &now);
    deadline.tv_sec = now.tv_sec + timeout_sec;
    deadline.tv_nsec = now.tv_nsec;

    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long remain_us =
            (long long)(deadline.tv_sec - now.tv_sec) * 1000000LL +
            (deadline.tv_nsec - now.tv_nsec) / 1000LL;
        if (remain_us <= 0)
            break;

        fd_set fds;
        struct timeval tv = {
            .tv_sec = (time_t)(remain_us / 1000000LL),
            .tv_usec = (suseconds_t)(remain_us % 1000000LL),
        };
        FD_ZERO(&fds);
        FD_SET(raw_sock, &fds);

        int ready = select(raw_sock + 1, &fds, NULL, NULL, &tv);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (ready == 0)
            break;

        char recv_buf[65535];
        ssize_t bytes = recv(raw_sock, recv_buf, sizeof(recv_buf), 0);
        if (bytes <= 0)
            continue;

        if (bytes < (ssize_t)(sizeof(ip_header_t) + sizeof(tcp_header_t)))
            continue;

        ip_header_t *recv_ip = (ip_header_t *)recv_buf;
        if (recv_ip->protocol != IPPROTO_TCP)
            continue;
        int ip_len = (recv_ip->ihl_ver & 0x0f) * 4;
        if (ip_len < 20 || bytes < ip_len + (ssize_t)sizeof(tcp_header_t))
            continue;
        if (recv_ip->saddr != dest.sin_addr.s_addr ||
            recv_ip->daddr != ip->saddr)
            continue;

        tcp_header_t *recv_tcp = (tcp_header_t *)(recv_buf + ip_len);
        if (ntohs(recv_tcp->dst_port) != src_port ||
            ntohs(recv_tcp->src_port) != port)
            continue;

        if ((recv_tcp->flags & TCP_FLAG_SYN) && (recv_tcp->flags & TCP_FLAG_ACK)) {
            state = PORT_OPEN;

            /* Send RST to clean up */
            tcp->flags   = TCP_FLAG_RST;
            tcp->seq     = recv_tcp->ack_seq;
            tcp->check   = 0;
            tcp->check   = tcp_checksum(ip, tcp);
            sendto(raw_sock, packet, sizeof(packet), 0,
                   (struct sockaddr *)&dest, sizeof(dest));
            break;
        }
        if (recv_tcp->flags & TCP_FLAG_RST) {
            state = PORT_CLOSED;
            break;
        }
    }

    close(raw_sock);
    return state;
}
