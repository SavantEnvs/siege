/* Known-answer self-test of siege's parsers (built with normal flags by mayhem/build.sh).
 * Prints one `name=value` line per check; mayhem/test.sh diffs them against
 * mayhem/tests/selftest.expected, one test per line. */
#include "../harnesses/fuzz_common.h"
#include <auth.h>
#include <response.h>
#include <http.h>
#include <facts.h>
#include <cookie.h>
#include <cookies.h>
#include <parser.h>
#include <array.h>
#include <date.h>
#include <page.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S(x) ((x) ? (x) : "(null)")

static void
url_case(const char *tag, const char *s)
{
  char *b = strdup(s);
  URL u = new_url(b);
  printf("%s.scheme=%s\n", tag, S(url_get_scheme_name(u)));
  printf("%s.user=%s\n", tag, S(url_get_username(u)));
  printf("%s.pass=%s\n", tag, S(url_get_password(u)));
  printf("%s.host=%s\n", tag, S(url_get_hostname(u)));
  printf("%s.port=%d\n", tag, url_get_port(u));
  printf("%s.path=%s\n", tag, S(url_get_path(u)));
  printf("%s.file=%s\n", tag, S(url_get_file(u)));
  printf("%s.query=%s\n", tag, S(url_get_query(u)));
  printf("%s.method=%s\n", tag, S(url_get_method_name(u)));
  printf("%s.postlen=%zu\n", tag, url_get_postlen(u));
  printf("%s.absolute=%s\n", tag, S(url_get_absolute(u)));
  url_destroy(u);
  free(b);
}

static void
norm_case(const char *tag, const char *base, const char *loc)
{
  char *b = strdup(base), *l = strdup(loc);
  URL u = new_url(b);
  URL n = url_normalize(u, l);
  printf("%s=%s\n", tag, n ? S(url_get_absolute(n)) : "(null)");
  if (n) url_destroy(n);
  url_destroy(u);
  free(b); free(l);
}

int
main(void)
{
  fuzz_init();

  url_case("url1", "http://user:pw@www.example.com:8080/dir/file.html?x=1&y=2");
  url_case("url2", "https://example.org");
  url_case("url3", "http://example.net/form.cgi POST a=1&b=2");
  url_case("url4", "ftp://anon:secret@ftp.example.com/pub/README");

  norm_case("norm.relative", "http://www.example.com/a/b/c.html", "../d/e.html");
  norm_case("norm.absolute_path", "http://www.example.com/a/b/c.html", "/x/y.html");
  norm_case("norm.full", "http://www.example.com/a/b/c.html", "https://other.example.org:444/z");

  {
    char base_s[] = "http://www.example.com/dir/index.html";
    char page[] = "<html><head><link href=\"style.css\"><script src=\"/js/app.js\"></script></head>"
                  "<body><img src=\"img/logo.png\"><img src=\"http://cdn.example.org/a.gif\"></body></html>";
    URL base = new_url(base_s);
    ARRAY arr = new_array();
    html_parser(arr, base, page);
    printf("html.count=%zu\n", array_length(arr));
    for (size_t i = 0; i < array_length(arr); i++)
      printf("html.url%zu=%s\n", i, S(url_get_absolute((URL)array_get(arr, i))));
    url_destroy(base);
  }

  {
    char c1[] = "SESSIONID=abc123; Path=/app; Domain=.example.com";
    char host[] = "www.example.com";
    COOKIE c = new_cookie(c1, host);
    printf("cookie.name=%s\n", c ? S(cookie_get_name(c)) : "(null)");
    printf("cookie.value=%s\n", c ? S(cookie_get_value(c)) : "(null)");
    printf("cookie.domain=%s\n", c ? S(cookie_get_domain(c)) : "(null)");
    printf("cookie.path=%s\n", c ? S(cookie_get_path(c)) : "(null)");
    if (c) cookie_destroy(c);

    FACTS F = new_facts(1, NULL);
    char c2[] = "lang=en; Path=/";
    char c3[] = "theme=dark; Path=/";
    set_cookie(F, c2, host);
    set_cookie(F, c3, host);
    char url[] = "http://www.example.com/index.html";
    URL U = new_url(url);
    char out[MAX_COOKIE_SIZE];
    memset(out, 0, sizeof(out));
    cookies_header(F, U, out);
    printf("cookie.header=%s\n", out);
    url_destroy(U);
    facts_destroy(F);
  }

  {
    const char *dates[] = { "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT",
                            "Sun Nov  6 08:49:37 1994" };
    for (int i = 0; i < 3; i++) {
      DATE d = new_date(dates[i]);
      printf("date%d.rfc850=%s\n", i, d ? S(date_get_rfc850(d)) : "(null)");
      if (d) date_destroy(d);
    }
    char et[] = "\"abc123\"";
    DATE e = new_etag(et);
    printf("etag=%s\n", e ? S(date_get_etag(e)) : "(null)");
    if (e) date_destroy(e);
  }
  {
    DATE d = new_date("Sun, 06 Nov 1994 08:49:37 GMT");
    printf("date.expired=%d\n", d ? (int)date_expired(d) : -1);
    if (d) date_destroy(d);
  }

  {
    char line[] = "WWW-Authenticate: Digest realm=\"testrealm@host.com\", qop=\"auth\", "
                  "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\", algorithm=MD5";
    RESPONSE r = new_response();
    response_set_www_authenticate(r, line);
    printf("auth.type=%d\n", (int)response_get_www_auth_type(r));
    printf("auth.realm=%s\n", S(response_get_www_auth_realm(r)));
    DCHLG *ch = NULL; DCRED *cr = NULL; unsigned int seed = 42;
    BOOLEAN ok = auth_set_digest_header(my.auth, &ch, &cr, &seed,
                   response_get_www_auth_realm(r), response_get_www_auth_challenge(r));
    printf("auth.digest_set=%d\n", (int)ok);
    char *h = ok ? auth_get_digest_header(my.auth, HTTP, ch, cr, "GET", "/dir/index.html") : NULL;
    printf("auth.has_response=%d\n", h && strstr(h, "response=\"") ? 1 : 0);
    printf("auth.has_user=%d\n", h && strstr(h, "username=\"user\"") ? 1 : 0);
    printf("auth.has_nonce=%d\n", h && strstr(h, "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"") ? 1 : 0);
    response_destroy(r);

    char bline[] = "WWW-Authenticate: Basic realm=\"site\"";
    r = new_response();
    response_set_www_authenticate(r, bline);
    printf("auth.basic_type=%d\n", (int)response_get_www_auth_type(r));
    if (auth_set_basic_header(my.auth, HTTP, response_get_www_auth_realm(r)))
      printf("auth.basic=%s\n", S(auth_get_basic_header(my.auth, HTTP)));
    response_destroy(r);
  }

  {
    const char resp[] = "HTTP/1.1 302 Found\r\nContent-Type: text/html; charset=utf-8\r\n"
                        "Location: /moved/here.html\r\nContent-Length: 11\r\n"
                        "Set-Cookie: sid=xyz; Path=/\r\n\r\nhello world";
    CONN *C = fuzz_conn((const uint8_t *)resp, sizeof(resp) - 1);
    char url[] = "http://www.example.com/a/index.html";
    URL U = new_url(url);
    FACTS F = new_facts(1, NULL);
    RESPONSE r = http_read_headers(C, U, F);
    printf("http.code=%d\n", r ? response_get_code(r) : -1);
    printf("http.type=%s\n", r ? S(response_get_content_type(r)) : "(null)");
    printf("http.charset=%s\n", r ? S(response_get_charset(r)) : "(null)");
    printf("http.location=%s\n", r ? S(response_get_location(r)) : "(null)");
    printf("http.length=%d\n", r ? response_get_content_length(r) : -1);
    printf("http.body=%zd\n", r ? http_read(C, r) : (ssize_t)-1);
    printf("http.cookies=%s\n", S(get_cookies(F)));
    if (r) response_destroy(r);
    facts_destroy(F);
    url_destroy(U);
    fuzz_conn_free(C);
  }

  {
    const char resp[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    CONN *C = fuzz_conn((const uint8_t *)resp, sizeof(resp) - 1);
    char url[] = "http://www.example.com/";
    URL U = new_url(url);
    FACTS F = new_facts(1, NULL);
    RESPONSE r = http_read_headers(C, U, F);
    printf("chunked.code=%d\n", r ? response_get_code(r) : -1);
    printf("chunked.body=%zd\n", r ? http_read(C, r) : (ssize_t)-1);
    if (r) response_destroy(r);
    facts_destroy(F);
    url_destroy(U);
    fuzz_conn_free(C);
  }
  return 0;
}
