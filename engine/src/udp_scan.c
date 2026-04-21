#include "udp_scan.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/select.h>
#include <errno.h>

port_state_t udp_scan(const char *target_ip, uint16_t port, int timeout_sec) {
    int udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_sock < 0) return PORT_FILTERED;

    /* ICMP socket to catch "port unreachable" responses */
    int icmp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (icmp_sock < 0) {
        close(udp_sock);
        return PORT_FILTERED;
    }

    struct sockaddr_in dest = {
        .sin_family = AF_INET,
        .sin_port   = htons(port),
    };
    inet_pton(AF_INET, target_ip, &dest.sin_addr);

    /* Send empty UDP probe */
    char empty[1] = {0};
    sendto(udp_sock, empty, sizeof(empty), 0,
           (struct sockaddr *)&dest, sizeof(dest));

    /* Wait for ICMP port unreachable */
    fd_set         fds;
    struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
    FD_ZERO(&fds);
    FD_SET(icmp_sock, &fds);

    port_state_t state = PORT_OPEN;  /* No ICMP response = open|filtered */

    if (select(icmp_sock + 1, &fds, NULL, NULL, &tv) > 0) {
        char     buf[1024];
        ssize_t  bytes = recv(icmp_sock, buf, sizeof(buf), 0);

        if (bytes > 0) {
            struct icmphdr *icmp = (struct icmphdr *)(buf + 20); /* skip IP header */
            if (icmp->type == ICMP_DEST_UNREACH &&
                icmp->code == ICMP_PORT_UNREACH) {
                state = PORT_CLOSED;
            }
        }
    }

    close(udp_sock);
    close(icmp_sock);
    return state;
}
