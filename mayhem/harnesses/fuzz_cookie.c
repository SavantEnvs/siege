/* Set-Cookie value from the server: new_cookie() parses name/value and attributes (expires,
 * max-age, domain, path, secure), cookies_add() stores it, cookies_header() builds the Cookie
 * header for a later request to the same site. */
#include "fuzz_common.h"
#include <cookie.h>
#include <cookies.h>
#include <facts.h>
#include <stdlib.h>
#include <string.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char host[] = "www.example.com";
  char url[]  = "http://www.example.com/a/index.html";
  fuzz_init();
  char *buf = fuzz_cstr(data, size);
  FACTS F = new_facts(1, NULL);
  set_cookie(F, buf, host);
  URL U = new_url(url);
  char out[MAX_COOKIE_SIZE];
  memset(out, 0, sizeof(out));
  cookies_header(F, U, out);
  url_destroy(U);
  facts_destroy(F);
  free(buf);
  return 0;
}
