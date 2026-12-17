#define _GNU_SOURCE
#include "banner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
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

void banner_parse(const char *banner, port_result_t *result) {
    if (!banner || !*banner) return;

    /* HTTP response: prefer the Server header (e.g. "Server: nginx/1.24.0")
       instead of the HTTP protocol version from the status line. */
    if (strncasecmp(banner, "HTTP/", 5) == 0) {
        const char *server = NULL;
        for (const char *p = banner; *p; p++) {
            if (strncasecmp(p, "server:", 7) == 0) {
                server = p + 7;
                break;
            }
        }
        if (server) {
            while (*server == ' ' || *server == '\t') server++;
            char token[128];
            size_t i = 0;
            while (*server && *server != '\r' && *server != '\n' &&
                   *server != ' ' && *server != '\t' &&
                   i + 1 < sizeof(token)) {
                token[i++] = (char)tolower((unsigned char)*server++);
            }
            token[i] = '\0';
            char *slash = strchr(token, '/');
            if (slash) {
                char ver[64];
                snprintf(ver, sizeof(ver), "%s", slash + 1);
                *slash = '\0';
                if (strcmp(token, "httpd") == 0) {
                    snprintf(token, sizeof(token), "%s", "apache");
                } else if (strcmp(token, "microsoft-iis") == 0) {
                    snprintf(token, sizeof(token), "%s", "iis");
                }
                if (token[0] && ver[0]) {
                    snprintf(result->service, sizeof(result->service), "%s", token);
                    snprintf(result->version, sizeof(result->version), "%s", ver);
                    return;
                }
            } else if (token[0]) {
                snprintf(result->service, sizeof(result->service), "%s", token);
                result->version[0] = '\0';
                return;
            }
        }
        /* No usable Server header: never treat HTTP/1.1 as a product version. */
        if (strncmp(result->version, "1.", 2) == 0 ||
            strncmp(result->version, "2.", 2) == 0) {
            result->version[0] = '\0';
        }
        return;
    }

    /* SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-..." -> openssh + 8.9p1 */
    if (strncmp(banner, "SSH-", 4) == 0) {
        const char *product = strcasestr(banner, "OpenSSH_");
        if (product) {
            product += strlen("OpenSSH_");
            snprintf(result->service, sizeof(result->service), "openssh");
        } else {
            const char *dash = strrchr(banner, '-');
            product = dash ? dash + 1 : banner;
        }
        size_t vlen = 0;
        while (product[vlen] &&
               (isalnum((unsigned char)product[vlen]) || product[vlen] == '.') &&
               vlen + 1 < sizeof(result->version)) {
            result->version[vlen] = product[vlen];
            vlen++;
        }
        result->version[vlen] = '\0';
        return;
    }

    /* Generic "Product/version" banner, keeping the port-derived service. */
    char *slash = strchr(banner, '/');
    if (slash) {
        char *space = strchr(slash, ' ');
        size_t len = space ? (size_t)(space - slash - 1)
                           : strlen(slash + 1);
        if (len > 0 && len < sizeof(result->version)) {
            memcpy(result->version, slash + 1, len);
            result->version[len] = '\0';
        }
    }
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

    banner_parse(result->banner, result);
}
