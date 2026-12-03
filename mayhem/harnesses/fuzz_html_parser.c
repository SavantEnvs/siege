/* HTML page from the server: html_parser() extracts sub-resource URLs (src/href/meta refresh)
 * and normalises them against the page URL, as browser.c does when parsing is on. */
#include "fuzz_common.h"
#include <parser.h>
#include <array.h>
#include <stdlib.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char base_s[] = "http://www.example.com/a/b/index.html";
  fuzz_init();
  char *page = fuzz_cstr(data, size);
  URL base = new_url(base_s);
  ARRAY arr = new_array();
  html_parser(arr, base, page);
  URL u;
  while ((u = (URL)array_pop(arr)) != NULL) {
    (void)url_get_absolute(u);
    url_destroy(u);
  }
  array_destroy(arr);
  url_destroy(base);
  free(page);
  return 0;
}
