#include "scanner.h"
#include "json_output.h"
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] <target-ipv4>\n"
        "  -p <start>-<end>  Port range, 1-65535 (default: 1-1024)\n"
        "  -T                TCP SYN scan (default: on)\n"
        "  -b                Banner grabbing\n"
        "  -t <sec>          Timeout per port, 1-60 (default: 2)\n"
        "  -o <file>         Output JSON to file (default: stdout)\n"
        "\nRequires root or CAP_NET_RAW for TCP SYN scanning.\n",
        prog);
}

static int parse_long(const char *s, long *out) {
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return 0;
    *out = v;
    return 1;
}

int main(int argc, char *argv[]) {
    scan_config_t cfg = {
        .port_start  = 1,
        .port_end    = 1024,
        .tcp_syn     = 1,
        .udp         = 0,
        .banner_grab = 0,
        .timeout     = SCAN_TIMEOUT,
    };
    char output_file[256] = {0};

    int opt;
    while ((opt = getopt(argc, argv, "p:TUbt:o:h")) != -1) {
        switch (opt) {
            case 'p': {
                char *dash = strchr(optarg, '-');
                long start = 0, end = 0;
                if (dash) {
                    *dash = '\0';
                    if (!parse_long(optarg, &start) || !parse_long(dash + 1, &end)) {
                        fprintf(stderr, "Error: invalid port range\n");
                        return 2;
                    }
                } else {
                    if (!parse_long(optarg, &start)) {
                        fprintf(stderr, "Error: invalid port\n");
                        return 2;
                    }
                    end = start;
                }
                if (start < 1 || end > 65535 || start > end) {
                    fprintf(stderr, "Error: port range must be 1-65535 with start <= end\n");
                    return 2;
                }
                cfg.port_start = (uint16_t)start;
                cfg.port_end   = (uint16_t)end;
                break;
            }
            case 'T': cfg.tcp_syn     = 1; break;
            case 'U':
                fprintf(stderr, "Error: UDP scanning is not supported\n");
                return 2;
            case 'b': cfg.banner_grab = 1; break;
            case 't': {
                long t = 0;
                if (!parse_long(optarg, &t) || t < 1 || t > 60) {
                    fprintf(stderr, "Error: timeout must be 1-60 seconds\n");
                    return 2;
                }
                cfg.timeout = (int)t;
                break;
            }
            case 'o':
                if (snprintf(output_file, sizeof(output_file), "%s", optarg) >=
                    (int)sizeof(output_file)) {
                    fprintf(stderr, "Error: output path too long\n");
                    return 2;
                }
                break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 2;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "Error: target IP required\n");
        usage(argv[0]);
        return 2;
    }

    struct in_addr parsed;
    if (inet_pton(AF_INET, argv[optind], &parsed) != 1) {
        fprintf(stderr, "Error: target must be a valid IPv4 address\n");
        return 2;
    }
    snprintf(cfg.target_ip, sizeof(cfg.target_ip), "%s", argv[optind]);

    srand((unsigned int)(time(NULL) ^ (unsigned int)getpid()));

    fprintf(stderr, "Scanning %s ports %d-%d ...\n",
            cfg.target_ip, cfg.port_start, cfg.port_end);

    scan_result_t *result = scan_run(&cfg);
    if (!result) {
        fprintf(stderr, "Error: out of memory\n");
        return 1;
    }

    int exit_code = 0;
    if (result->error_code != 0) {
        fprintf(stderr, "Error: %s\n", result->error_message);
        exit_code = 2;
    } else {
        fprintf(stderr, "Found %d open ports in %ldms\n",
                result->result_count, result->scan_duration_ms);
    }

    int write_rc;
    if (output_file[0])
        write_rc = json_write(result, output_file);
    else {
        json_print(result);
        write_rc = 0;
    }
    if (write_rc != 0) {
        fprintf(stderr, "Error: could not write JSON output\n");
        exit_code = 1;
    }

    scan_free(result);
    return exit_code;
}
