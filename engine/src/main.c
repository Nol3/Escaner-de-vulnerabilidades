#include "scanner.h"
#include "json_output.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] <target-ip>\n"
        "  -p <start>-<end>  Port range (default: 1-1024)\n"
        "  -T                TCP SYN scan (default: on)\n"
        "  -U                UDP scan\n"
        "  -b                Banner grabbing\n"
        "  -t <sec>          Timeout per port (default: 2)\n"
        "  -o <file>         Output JSON to file (default: stdout)\n"
        "\nRequires root or CAP_NET_RAW for TCP SYN scan.\n",
        prog);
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
                if (dash) {
                    cfg.port_start = (uint16_t)atoi(optarg);
                    cfg.port_end   = (uint16_t)atoi(dash + 1);
                } else {
                    cfg.port_start = cfg.port_end = (uint16_t)atoi(optarg);
                }
                break;
            }
            case 'T': cfg.tcp_syn     = 1; break;
            case 'U': cfg.udp         = 1; break;
            case 'b': cfg.banner_grab = 1; break;
            case 't': cfg.timeout     = atoi(optarg); break;
            case 'o': strncpy(output_file, optarg, sizeof(output_file) - 1); break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 1;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "Error: target IP required\n");
        usage(argv[0]);
        return 1;
    }

    strncpy(cfg.target_ip, argv[optind], sizeof(cfg.target_ip) - 1);

    fprintf(stderr, "Scanning %s ports %d-%d ...\n",
            cfg.target_ip, cfg.port_start, cfg.port_end);

    scan_result_t *result = scan_run(&cfg);
    if (!result) {
        fprintf(stderr, "Scan failed\n");
        return 1;
    }

    fprintf(stderr, "Found %d open ports in %ldms\n",
            result->result_count, result->scan_duration_ms);

    if (output_file[0])
        json_write(result, output_file);
    else
        json_print(result);

    scan_free(result);
    return 0;
}
