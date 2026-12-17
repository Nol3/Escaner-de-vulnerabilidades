#include "banner.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void parse(const char *raw, const char *want_service, const char *want_version) {
    port_result_t result;
    memset(&result, 0, sizeof(result));
    snprintf(result.service, sizeof(result.service), "http");
    banner_parse(raw, &result);
    if (strcmp(result.service, want_service) != 0 ||
        strcmp(result.version, want_version) != 0) {
        fprintf(stderr, "banner_parse(\"%.40s\"): got %s/%s, want %s/%s\n",
                raw, result.service, result.version, want_service, want_version);
        assert(0);
    }
}

int main(void) {
    parse("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: x\r\n\r\n",
          "nginx", "1.24.0");
    parse("HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Debian)\r\n\r\n",
          "apache", "2.4.49");
    parse("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n",
          "iis", "10.0");
    parse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "http", "");
    parse("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", "openssh", "8.9p1");
    printf("banner_parse tests OK\n");
    return 0;
}
