#ifndef UDP_SCAN_H
#define UDP_SCAN_H

#include "scanner.h"
#include <stdint.h>

port_state_t udp_scan(const char *target_ip, uint16_t port, int timeout_sec);

#endif /* UDP_SCAN_H */
