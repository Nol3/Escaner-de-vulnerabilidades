#include "json_output.h"
#include <stdio.h>
#include <string.h>

static const char *state_str(port_state_t s) {
    switch (s) {
        case PORT_OPEN:     return "open";
        case PORT_CLOSED:   return "closed";
        case PORT_FILTERED: return "filtered";
        default:            return "unknown";
    }
}

/* Escape special JSON characters in-place into dst buffer */
static void json_escape(const char *src, char *dst, int dst_len) {
    int j = 0;
    for (int i = 0; src[i] && j < dst_len - 2; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
        } else if (c == '\n') {
            dst[j++] = '\\';
            dst[j++] = 'n';
            continue;
        } else if (c == '\r') {
            dst[j++] = '\\';
            dst[j++] = 'r';
            continue;
        } else if ((unsigned char)c < 0x20) {
            continue; /* skip other control chars */
        }
        dst[j++] = c;
    }
    dst[j] = '\0';
}

static void print_json(FILE *f, const scan_result_t *r) {
    char esc_banner[MAX_BANNER * 2];
    char esc_version[256];
    char esc_service[128];

    fprintf(f, "{\n");
    fprintf(f, "  \"target\": \"%s\",\n", r->config.target_ip);
    fprintf(f, "  \"hostname\": \"%s\",\n", r->config.hostname);
    fprintf(f, "  \"scan_duration_ms\": %ld,\n", r->scan_duration_ms);
    fprintf(f, "  \"ports\": [\n");

    for (int i = 0; i < r->result_count; i++) {
        const port_result_t *p = &r->results[i];

        json_escape(p->banner,  esc_banner,  sizeof(esc_banner));
        json_escape(p->version, esc_version, sizeof(esc_version));
        json_escape(p->service, esc_service, sizeof(esc_service));

        fprintf(f, "    {\n");
        fprintf(f, "      \"port\": %d,\n", p->port);
        fprintf(f, "      \"state\": \"%s\",\n", state_str(p->state));
        fprintf(f, "      \"service\": \"%s\",\n", esc_service);
        fprintf(f, "      \"version\": \"%s\",\n", esc_version);
        fprintf(f, "      \"banner\": \"%s\"\n", esc_banner);
        fprintf(f, "    }%s\n", (i < r->result_count - 1) ? "," : "");
    }

    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
}

void json_print(const scan_result_t *result) {
    print_json(stdout, result);
}

int json_write(const scan_result_t *result, const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    print_json(f, result);
    fclose(f);
    return 0;
}
