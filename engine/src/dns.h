#ifndef DNS_H
#define DNS_H

/* Reverse DNS lookup: ip → hostname. Returns 1 on success, 0 on failure. */
int dns_reverse_lookup(const char *ip, char *hostname, int hostname_len);

#endif /* DNS_H */
