/* Shared setup for the siege libFuzzer harnesses (mayhem/harnesses/). */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H
#include <config.h>
#include <stddef.h>
#include <stdint.h>
#include <setup.h>
#include <sock.h>
#include <url.h>

/* Initialise the global `struct CONFIG my` the way init_config() does (defaults only; no
 * $HOME/.siege, no siegerc), with one set of credentials so auth challenges are answered. */
void  fuzz_init(void);
/* NUL-terminated, writable copy of the fuzz input (siege's parsers write into their strings). */
char *fuzz_cstr(const uint8_t *data, size_t size);
/* A CONN whose socket is one end of a socketpair; the input has been written to the other end,
 * which is then shut down, so siege's socket_read() sees exactly the input followed by EOF.
 * Returns NULL if the socketpair cannot be created. */
CONN *fuzz_conn(const uint8_t *data, size_t size);
void  fuzz_conn_free(CONN *C);
/* Inputs larger than this would not fit the socketpair's buffer in one non-blocking write. */
#define FUZZ_SOCK_MAX 65536
#endif
