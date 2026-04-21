CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -pthread
TARGET  = vuln-scanner
SRCS    = src/main.c src/scanner.c src/tcp_scan.c src/udp_scan.c \
          src/banner.c src/dns.c src/json_output.c

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(TARGET)

.PHONY: clean
