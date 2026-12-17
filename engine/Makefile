CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -pthread
TARGET  = vuln-scanner
SRCS    = src/main.c src/scanner.c src/tcp_scan.c src/udp_scan.c \
          src/banner.c src/dns.c src/json_output.c

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(TARGET) tests/test_banner

test: src/banner.c tests/test_banner.c
	$(CC) $(CFLAGS) -Isrc src/banner.c tests/test_banner.c -o tests/test_banner
	./tests/test_banner

.PHONY: clean test
