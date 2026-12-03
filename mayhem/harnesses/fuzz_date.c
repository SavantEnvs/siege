/* HTTP dates and ETags from the server (Last-Modified, Expires, cookie expires): new_date(),
 * new_etag() and the formatters the cache uses. */
#include "fuzz_common.h"
#include <date.h>
#include <stdlib.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  fuzz_init();
  char *buf = fuzz_cstr(data, size);
  DATE d = new_date(buf);
  if (d) {
    (void)date_get_rfc850(d);
    (void)date_stamp(d);
    (void)date_expired(d);
    date_destroy(d);
  }
  DATE e = new_etag(buf);
  if (e) { (void)date_get_etag(e); date_destroy(e); }
  free(buf);
  return 0;
}
