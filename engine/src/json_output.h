#ifndef JSON_OUTPUT_H
#define JSON_OUTPUT_H

#include "scanner.h"

/* Print scan result as JSON to stdout */
void json_print(const scan_result_t *result);

/* Write scan result as JSON to file */
int json_write(const scan_result_t *result, const char *path);

#endif /* JSON_OUTPUT_H */
