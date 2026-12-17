#include "json_output.h"
#include <stdio.h>
#include <string.h>

static const char *state_str(port_state_t s) {
    switch (s) {
        case PORT_OPEN:     return "open";
        case PORT_CLOSED:   return "closed";
        case PORT_FILTERED: return "filtered";
        case PORT_ERROR:    return "error";
        default:            return "unknown";
    }
}

/* Escape special JSON characters into dst buffer (always NUL-terminates). */
static void json_escape(const char *src, char *dst, int dst_len) {
    int j = 0;
    if (dst_len <= 0) return;
    for (int i = 0; src[i] && j < dst_len - 2; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_len) break;
            dst[j++] = '\\';
            dst[j++] = c;
            continue;
        } else if (c == '\n') {
            if (j + 2 >= dst_len) break;
            dst[j++] = '\\';
            dst[j++] = 'n';
            continue;
        } else if (c == '\r') {
            if (j + 2 >= dst_len) break;
            dst[j++] = '\\';
            dst[j++] = 'r';
            continue;
        } else if (c == '\t') {
            if (j + 2 >= dst_len) break;
            dst[j++] = '\\';
            dst[j++] = 't';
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
    char esc_target[64];
    char esc_hostname[512];
    char esc_error[512];

    json_escape(r->config.target_ip, esc_target, sizeof(esc_target));
    json_escape(r->config.hostname,  esc_hostname, sizeof(esc_hostname));
    json_escape(r->error_message,    esc_error, sizeof(esc_error));

    fprintf(f, "{\n");
    fprintf(f, "  \"schema_version\": 1,\n");
    fprintf(f, "  \"target\": \"%s\",\n", esc_target);
    fprintf(f, "  \"hostname\": \"%s\",\n", esc_hostname);
    fprintf(f, "  \"scan_duration_ms\": %ld,\n", r->scan_duration_ms);
    fprintf(f, "  \"error_code\": %d,\n", r->error_code);
    fprintf(f, "  \"error_message\": \"%s\",\n", esc_error);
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
    if (fclose(f) != 0) return -1;
    return 0;
}
