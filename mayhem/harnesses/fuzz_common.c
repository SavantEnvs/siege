/* Defines siege's global `struct CONFIG my` (main.c does this with INTERN) for the harnesses. */
#define INTERN 1
#include "fuzz_common.h"
#include <auth.h>
#include <creds.h>
#include <array.h>
#include <cache.h>
#include <response.h>
#include <page.h>
#include <memory.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <stdio.h>

void
fuzz_init(void)
{
  static int done = 0;
  char cred_http[] = "user:pass";
  char cred_ftp[]  = "ftpuser:ftppass";
  if (done) return;
  done = 1;
  memset(&my, 0, sizeof(my));
  my.debug     = FALSE;
  my.quiet     = TRUE;
  my.get       = FALSE;
  my.print     = FALSE;
  my.color     = FALSE;
  my.escape    = TRUE;
  my.parser    = TRUE;
  my.secs      = -1;
  my.limit     = 255;
  my.bids      = 5;
  my.timeout   = 2;
  my.chunked   = TRUE;
  my.unique    = TRUE;
  my.follow    = TRUE;
  my.zero_ok   = TRUE;
  my.cache     = TRUE;  /* store Last-Modified/ETag/Expires (cache.c), as with cache = true */
  my.auth      = new_auth();
  auth_set_proxy_required(my.auth, FALSE);
  auth_set_proxy_port(my.auth, 3128);
  auth_add(my.auth, new_creds(HTTP, cred_http));
  auth_add(my.auth, new_creds(FTP, cred_ftp));
  my.lurl      = new_array();
  my.aurl      = new_array();
  my.nomap     = xcalloc(1, sizeof(LINES));
  pthread_mutex_init(&my.lock, NULL);
  pthread_cond_init(&my.cond, NULL);
}

char *
fuzz_cstr(const uint8_t *data, size_t size)
{
  char *s = malloc(size + 1);
  memcpy(s, data, size);
  s[size] = '\0';
  return s;
}

static int peer_fd = -1;

CONN *
fuzz_conn(const uint8_t *data, size_t size)
{
  int sv[2];
  int sz = 4 * FUZZ_SOCK_MAX;
  CONN *C;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return NULL;
  setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
  setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(sv[1], data + off, size - off);
    if (n <= 0) break;
    off += (size_t)n;
  }
  /* EOF for siege's reads; the peer stays open so siege's own writes (FTP commands, requests)
   * land in its unread receive buffer instead of raising SIGPIPE. Closed in fuzz_conn_free(). */
  shutdown(sv[1], SHUT_WR);
  peer_fd = sv[1];
  C = xcalloc(1, sizeof(CONN));
  C->sock    = sv[0];
  C->encrypt = FALSE;
  C->scheme  = HTTP;
  C->page    = new_page("");
  C->cache   = new_cache();
  C->content.transfer  = NONE;
  C->content.length    = (size_t)~0L; /* as browser.c sets before each request */
  C->connection.reuse  = FALSE;
  C->connection.status = 1;
  return C;
}

void
fuzz_conn_free(CONN *C)
{
  if (!C) return;
  close(C->sock);
  if (peer_fd >= 0) { close(peer_fd); peer_fd = -1; }
  page_destroy(C->page);
  cache_destroy(C->cache);
  xfree(C);
}

/* main.c (not linked) defines display_help(); cfg.c calls it only when the urls file cannot be
 * opened, just before exit(). The harness always passes a file it has just written. */
void
display_help(void)
{
  fprintf(stderr, "siege harness: usage help is not available here\n");
}
