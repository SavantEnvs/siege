/* URLs: new_url() parses a URL line (scheme, credentials, host, port, path, query, POST/PUT
 * directives) as from urls.txt or the command line; the part after the first newline is a
 * Location header value resolved against it with url_normalize(), as on a redirect. */
#include "fuzz_common.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  fuzz_init();
  char *buf = fuzz_cstr(data, size);
  char *loc = strchr(buf, '\n');
  if (loc) *loc++ = '\0';
  /* siege only builds a URL from a non-blank string: read_cfg_file() drops blank lines (cfg.c:134)
   * and main.c needs a URL argument. new_url() of a blank string is outside that contract. */
  const char *q = buf;
  while (*q && isspace((unsigned char)*q)) q++;
  if (*q == '\0') { free(buf); return -1; }
  URL a = new_url(buf);
  if (a) {
    (void)url_get_absolute(a);
    (void)url_get_display(a);
    (void)url_get_request(a);
    (void)url_get_port(a);
    (void)url_get_query(a);
    if (loc) {
      URL b = url_normalize(a, loc);
      if (b) { (void)url_get_absolute(b); url_destroy(b); }
    }
    url_destroy(a);
  }
  free(buf);
  return 0;
}
