#include "dns.h"
#include <stdio.h>
#include <string.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>

int dns_reverse_lookup(const char *ip, char *hostname, int hostname_len) {
    struct sockaddr_in sa;
    sa.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &sa.sin_addr);

    int ret = getnameinfo((struct sockaddr *)&sa, sizeof(sa),
                          hostname, hostname_len,
                          NULL, 0, NI_NAMEREQD);
    return (ret == 0) ? 1 : 0;
}
