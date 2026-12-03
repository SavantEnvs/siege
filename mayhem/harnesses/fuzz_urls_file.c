/* urls.txt: read_cfg_file() reads the file (comments, VAR=value definitions, $VAR expansion),
 * then each line becomes a URL via new_url(), as main.c's URL setup does. */
#include "fuzz_common.h"
#include <cfg.h>
#include <memory.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char path[512];
  const char *tmp = getenv("TMPDIR");
  fuzz_init();
  snprintf(path, sizeof(path), "%s/siege-urls-XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
  int fd = mkstemp(path);
  if (fd < 0) return 0;
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, data + off, size - off);
    if (n <= 0) break;
    off += (size_t)n;
  }
  close(fd);
  LINES *l = xcalloc(1, sizeof(LINES));
  l->index = 0;
  l->line  = NULL;
  read_cfg_file(l, path);
  for (int i = 0; i < l->index; i++) {
    URL u = new_url(l->line[i]);
    if (u) url_destroy(u);
    free(l->line[i]);
  }
  free(l->line);
  free(l);
  unlink(path);
  return 0;
}
