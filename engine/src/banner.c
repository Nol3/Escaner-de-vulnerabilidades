#include "banner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>

/* HTTP probe to force a response banner from web servers */
static const char *HTTP_PROBE =
    "HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n";

/* Well-known port → service name mapping */
static const struct { uint16_t port; const char *name; } PORT_SERVICES[] = {
    { 21,   "ftp"    },
    { 22,   "ssh"    },
    { 23,   "telnet" },
    { 25,   "smtp"   },
    { 53,   "dns"    },
    { 80,   "http"   },
    { 110,  "pop3"   },
    { 143,  "imap"   },
    { 443,  "https"  },
    { 445,  "smb"    },
    { 3306, "mysql"  },
    { 5432, "pgsql"  },
    { 6379, "redis"  },
    { 8080, "http"   },
    { 8443, "https"  },
    { 0,    NULL     },
};

void service_detect(port_result_t *result) {
    for (int i = 0; PORT_SERVICES[i].name; i++) {
        if (PORT_SERVICES[i].port == result->port) {
            snprintf(result->service, sizeof(result->service),
                     "%s", PORT_SERVICES[i].name);
            return;
        }
    }
    snprintf(result->service, sizeof(result->service), "unknown");
}

void banner_grab(const char *target_ip, uint16_t port, port_result_t *result) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return;

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port   = htons(port),
    };
    inet_pton(AF_INET, target_ip, &addr.sin_addr);

    /* Non-blocking connect with 3s timeout */
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return;
    }

    /* HTTP ports: send probe first */
    if (port == 80 || port == 8080 || port == 8443 || port == 443)
        send(sock, HTTP_PROBE, strlen(HTTP_PROBE), 0);

    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sock, &fds);
    struct timeval wait = { .tv_sec = 3, .tv_usec = 0 };

    if (select(sock + 1, &fds, NULL, NULL, &wait) > 0) {
        ssize_t n = recv(sock, result->banner, MAX_BANNER - 1, 0);
        if (n > 0) {
            result->banner[n] = '\0';
            /* Strip trailing whitespace */
            for (ssize_t i = n - 1; i >= 0 && (result->banner[i] == '\r' ||
                 result->banner[i] == '\n'); i--)
                result->banner[i] = '\0';
        }
    }

    close(sock);

    /* Extract version from banner: look for "Service/version" patterns */
    if (strlen(result->banner) > 0) {
        char *slash = strchr(result->banner, '/');
        if (slash) {
            char *space = strchr(slash, ' ');
            size_t len = space ? (size_t)(space - slash - 1)
                               : strlen(slash + 1);
            if (len > 0 && len < sizeof(result->version))
                strncpy(result->version, slash + 1, len);
        }
        /* SSH: "SSH-2.0-OpenSSH_8.9" */
        if (strncmp(result->banner, "SSH-", 4) == 0) {
            char *dash = strrchr(result->banner, '-');
            if (dash)
                snprintf(result->version, sizeof(result->version),
                         "%s", dash + 1);
        }
    }
}
