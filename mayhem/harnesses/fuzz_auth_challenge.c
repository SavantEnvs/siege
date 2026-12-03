/* WWW-Authenticate challenge from the server: response_set_www_authenticate() splits the header,
 * then (as browser.c's 401 handler and http.c's request builder do) the Digest challenge is parsed
 * by auth_set_digest_header() and answered by auth_get_digest_header(), and an NTLM type-2 message
 * goes through auth_set_ntlm_header()/auth_get_ntlm_header(). Input = the whole header line as
 * http_read_headers() hands it over (CR/LF stripped).
 *
 * Each input gets its own AUTH (new_auth() + the same HTTP credentials as auth), destroyed at
 * the end: auth_set_ntlm_header() advances the AUTH's NTLM handshake state and nonce, and the
 * get_*_header() calls store their result in it, so a shared AUTH would make each input's
 * behaviour depend on the ones before it. */
#include "fuzz_common.h"
#include <auth.h>
#include <response.h>
#include <memory.h>
#include <cookie.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <creds.h>

/* auth.c's private DIGEST_CRED / DIGEST_CHLG, verbatim, so the harness can free what
 * auth_set_digest_header() allocates (siege has no destructor for them). */
struct DIGEST_CRED {
  char *username;
  char *password;
  char *cnonce_value;
  char *h_a1;
  char nc[9];
  unsigned int nc_value;
};
struct DIGEST_CHLG {
 char *realm;
 char *domain;
 char *nonce;
 char *opaque;
 char *stale;
 char *algorithm;
 char *qop;
};

static void
free_digest(DCHLG *chlg, DCRED *cred)
{
  if (chlg) {
    free(chlg->realm); free(chlg->domain); free(chlg->nonce); free(chlg->opaque);
    free(chlg->stale); free(chlg->algorithm); free(chlg->qop); free(chlg);
  }
  if (cred) {
    /* h_a1 is only kept here for MD5-sess; for MD5 auth_get_digest_header() frees its own. */
    free(cred->username); free(cred->password); free(cred->cnonce_value); free(cred->h_a1);
    free(cred);
  }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  fuzz_init();
  /* http_read_headers() parses each header in place in its char line[MAX_COOKIE_SIZE] buffer,
   * keeping at most MAX_COOKIE_SIZE-1 bytes per line, cut at the first '\n'; and http.c:519 only
   * passes lines that start with "www-authenticate" (case-insensitive). Mirror that buffer (zeroed
   * here, so bytes past the line are deterministic) and that dispatch condition. */
  if (size > MAX_COOKIE_SIZE - 1 || memchr(data, '\n', size) || memchr(data, '\0', size))
    return -1;
  char *line = calloc(1, MAX_COOKIE_SIZE);
  memcpy(line, data, size);
  if (strncasecmp(line, WWW_AUTHENTICATE, strlen(WWW_AUTHENTICATE)) != 0) {
    free(line);
    return -1;
  }
  /* One CREDS for the whole run; auth_add() stores a shallow copy, which auth_destroy() frees
   * without touching the strings it shares with this one. */
  static CREDS creds = NULL;
  if (creds == NULL) {
    char cred_http[] = "user:pass";
    creds = new_creds(HTTP, cred_http);
  }
  AUTH auth = new_auth();
  auth_set_proxy_required(auth, FALSE);
  auth_add(auth, creds);
  RESPONSE resp = new_response();
  response_set_www_authenticate(resp, line);
  DCHLG *chlg = NULL;
  DCRED *cred = NULL;
  unsigned int seed = 1;
  switch (response_get_www_auth_type(resp)) {
    case DIGEST:
      if (auth_set_digest_header(auth, &chlg, &cred, &seed,
            response_get_www_auth_realm(resp), response_get_www_auth_challenge(resp))) {
        (void)auth_get_digest_header(auth, HTTP, chlg, cred, "GET", "/a/index.html");
      }
      break;
    case NTLM:
      if (auth_set_ntlm_header(auth, HTTP, response_get_www_auth_challenge(resp),
            response_get_www_auth_realm(resp))) {
        (void)auth_get_ntlm_header(auth, HTTP);
      }
      break;
    case BASIC:
      if (auth_set_basic_header(auth, HTTP, response_get_www_auth_realm(resp)))
        (void)auth_get_basic_header(auth, HTTP);
      break;
  }
  free_digest(chlg, cred);
  response_destroy(resp);
  auth_destroy(auth);
  free(line);
  return 0;
}
