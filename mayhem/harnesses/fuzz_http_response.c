/* HTTP response from the server: http_read_headers() (status line, every response_set_* header
 * parser, Set-Cookie, keep-alive, WWW/Proxy-Authenticate) then http_read() (Content-Length,
 * chunked and gzip/deflate bodies), as browser.c does after a request. Input = the raw bytes the
 * server sends on the socket. */
#include "fuzz_common.h"
#include <http.h>
#include <response.h>
#include <facts.h>
#include <page.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char url[] = "http://www.example.com/a/index.html";
  fuzz_init();
  if (size > FUZZ_SOCK_MAX) return -1;
  CONN *C = fuzz_conn(data, size);
  if (!C) return 0;
  URL U = new_url(url);
  FACTS F = new_facts(1, NULL);
  RESPONSE resp = http_read_headers(C, U, F);
  if (resp != NULL) {
    (void)response_get_code(resp);
    (void)response_get_location(resp);
    (void)http_read(C, resp);
    resp = response_destroy(resp);
  }
  facts_destroy(F);
  url_destroy(U);
  fuzz_conn_free(C);
  return 0;
}
