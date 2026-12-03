/* FTP control-channel replies from the server: ftp_login() (USER/PASS), ftp_binary(),
 * ftp_size() and ftp_pasv() each read and parse a (possibly multi-line) reply, as browser.c's
 * FTP path does. Input = everything the server sends. */
#include "fuzz_common.h"
#include <ftp.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char url[] = "ftp://ftpuser:ftppass@ftp.example.com/pub/file.txt";
  fuzz_init();
  if (size > FUZZ_SOCK_MAX) return -1;
  CONN *C = fuzz_conn(data, size);
  if (!C) return 0;
  C->scheme = FTP;
  URL U = new_url(url);
  if (ftp_login(C, U) && ftp_binary(C) && ftp_size(C, U))
    (void)ftp_pasv(C);
  url_destroy(U);
  fuzz_conn_free(C);
  return 0;
}
