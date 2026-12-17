#ifndef BANNER_H
#define BANNER_H

#include "scanner.h"
#include <stdint.h>

void banner_grab(const char *target_ip, uint16_t port, port_result_t *result);
void service_detect(port_result_t *result);
void banner_parse(const char *banner, port_result_t *result);

#endif /* BANNER_H */
