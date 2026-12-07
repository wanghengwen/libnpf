/* Fixed-format parsers replacing scanf: cursor/buffer bounds, HTTP status,
 * route/MAC fields, HOST:PORT. The times for people (npf/platform.h) against
 * the C library's calendar. */
#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <time.h>

#include "npf/platform.h"
#include "npf/text.h"
#include "test.h"

/* s both ways, in UTC and as this build has its times (local, or UTC with a Z) */
static void time_at(int64_t s)
{
    char a[20], b[32], c[20];
    time_t t = (time_t)s;
    struct tm g, l;
    const char *z;
    int64_t back;
    gmtime_r(&t, &g);
    localtime_r(&t, &l);
    strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S", &g);
    npf_utc_text(s, a);
    CHECK(!strcmp(a, b), "utc text of %lld: %s, not %s", (long long)s, a, b);
    CHECK(npf_utc_of(g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour, g.tm_min) == s - g.tm_sec,
          "utc seconds of %s", b);
    z = npf_time_text(s, c);
    if (*z) {
        l = g;
        l.tm_isdst = 0;
    }
    if (l.tm_year < 70 || l.tm_year > 8099) {       /* (this zone's year is another) */
        CHECK(c[0] == '?', "time text of %lld: %s", (long long)s, c);
        return;
    }
    strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S", &l);
    CHECK((!*z || !strcmp(z, "Z")) && !strcmp(c, b), "time text of %lld: %s%s, not %s", (long long)s, c, z, b);
    back = npf_time_of(l.tm_year + 1900, l.tm_mon + 1, l.tm_mday, l.tm_hour, l.tm_min);
    {                                       /* (an hour that comes twice: either is right) */
        CHECK(back == s - l.tm_sec || back == s - l.tm_sec - 3600 || back == s - l.tm_sec + 3600,
              "time seconds of %s: %lld", b, (long long)back);
    }
}


int test_text(void)
{
    const char *p, *start;
    char word[8], num[80];
    unsigned char mac[6];
    unsigned long hex;
    int n, m;
    size_t i;

    p = " \talpha beta";
    EXPECT(npf_text_word(&p, word, sizeof word) == 0 && !strcmp(word, "alpha") && !strcmp(p, " beta"));
    EXPECT(npf_text_word(&p, word, sizeof word) == 0 && !strcmp(word, "beta") && !*p);
    EXPECT(npf_text_word(&p, word, sizeof word) < 0);
    start = p = "12345678 next";
    EXPECT(npf_text_word(&p, word, sizeof word) < 0 && p == start);
    EXPECT(npf_text_word(&p, word, 0) < 0 && p == start);
    p = "  +25,500";
    EXPECT(npf_text_int(&p, &n) == 0 && n == 25 && *p++ == ',' && npf_text_int(&p, &m) == 0 && m == 500 && !*p);
    snprintf(num, sizeof num, "%d", INT_MIN); p = num;
    EXPECT(npf_text_int(&p, &n) == 0 && n == INT_MIN && !*p);
    snprintf(num, sizeof num, "%d", INT_MAX); p = num;
    EXPECT(npf_text_int(&p, &n) == 0 && n == INT_MAX && !*p);
    snprintf(num, sizeof num, "%llu", (unsigned long long)INT_MAX + 1); start = p = num;
    EXPECT(npf_text_int(&p, &n) < 0 && p == start);
    start = p = " +no";
    EXPECT(npf_text_int(&p, &n) < 0 && p == start);

    p = "eth0\t00000000\t0101A8C0\t0003\t0";
    EXPECT(npf_text_word(&p, word, sizeof word) == 0 && !strcmp(word, "eth0"));
    EXPECT(npf_text_hex(&p, &hex) == 0 && hex == 0);
    EXPECT(npf_text_hex(&p, &hex) == 0 && hex == 0x0101a8c0UL);
    EXPECT(npf_text_hex(&p, &hex) == 0 && hex == 3);
    snprintf(num, sizeof num, "%lx", ULONG_MAX); p = num;
    EXPECT(npf_text_hex(&p, &hex) == 0 && hex == ULONG_MAX && !*p);
    strcat(num, "0"); start = p = num;
    EXPECT(npf_text_hex(&p, &hex) < 0 && p == start);
    start = p = "-1";
    EXPECT(npf_text_hex(&p, &hex) < 0 && p == start);
    EXPECT(npf_text_mac("01:23:45:67:89:aB", mac) == 0 && !memcmp(mac, "\x01\x23\x45\x67\x89\xab", 6));
    EXPECT(npf_text_mac("01:23:45:67:89", mac) < 0);
    EXPECT(npf_text_mac("01:23:45:67:89:100", mac) < 0);
    EXPECT(npf_text_mac("01:23:45:67:89:ab:cd", mac) < 0);

    {   /* HOST:PORT, [V6]:PORT: digits only, no leading zero, 0..65535, a host that fits */
        static const char *const bad[] = {"h", "h:", ":80", "[]:80", "[::1]80", "[::1:80", "h:+80", "h: 80", "h:080",
                                          "h:00", "h:65536", "h:99999999999", "h:80x", "toolonghost:1"};
        char h[8];
        uint16_t port;
        EXPECT(npf_hostport("a.b:65535", h, sizeof h, &port) == 0 && !strcmp(h, "a.b") && port == 65535);
        EXPECT(npf_hostport("[::1]:0", h, sizeof h, &port) == 0 && !strcmp(h, "::1") && port == 0);
        EXPECT(npf_hostport("::1:5", h, sizeof h, &port) == 0 && !strcmp(h, "::1") && port == 5);
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++)
            EXPECT(npf_hostport(bad[i], h, sizeof h, &port) < 0);
    }

    EXPECT(npf_http_status("HTTP/1.1 200 OK\r\n") == 200);
    EXPECT(npf_http_status("HTTP/1.0 404\r\n") == 404);
    EXPECT(npf_http_status("HTTP/1.1 2000 OK\r\n") < 0);
    EXPECT(npf_http_status("HTTP/1.x 200 OK\r\n") < 0);
    EXPECT(npf_http_status("HTTP/1.1 +200 OK\r\n") < 0);
    EXPECT(npf_http_status("HTTP/1.1 20x OK\r\n") < 0);
    for (i = 0; i <= 12; i++) {
        memcpy(num, "HTTP/1.1 200 OK", i); num[i] = 0;
        EXPECT(npf_http_status(num) < 0);
    }

    EXPECT(npf_prefix_nocase("content-LENGTH: 5", "Content-Length:"));
    EXPECT(npf_prefix_nocase("abc", "") && npf_prefix_nocase("", ""));
    EXPECT(!npf_prefix_nocase("Content-Lengt", "Content-Length:"));    /* shorter: no read past it */
    EXPECT(!npf_prefix_nocase("Content_Length:", "Content-Length:"));
    EXPECT(!npf_prefix_nocase("\xc4", "\xe4") && !npf_prefix_nocase("@[", "`{"));    /* ASCII letters only */
    EXPECT(!npf_prefix_nocase("\xc3\x89t", "\xe9t"));

    {   /* a peer's name made safe to show (UT-70) */
        char s[64];
        snprintf(s, sizeof s, "%s", "  家里的 NAS ");
        EXPECT(npf_text_display(s, 128) == (int)strlen("家里的 NAS") && !strcmp(s, "家里的 NAS"));
        snprintf(s, sizeof s, "%s", "a" "\xe2\x80\xae" "b" "\x1b" "[31mc" "\x7f" "\xc2\x85" "d" "\xe2\x81\xa6" "e"
                                  "\xef\xbb\xbf" "f" "\xe2\x80\x8b" "\xd8\x9c" "g");
        EXPECT(npf_text_display(s, 128) == 11 && !strcmp(s, "ab[31mcdefg"));    /* bidi, ESC, DEL, C1, isolate, BOM, ZWSP, ALM */
        snprintf(s, sizeof s, "%s", "ok" "\xc0\xaf" "ok");                    /* overlong */
        EXPECT(npf_text_display(s, 128) < 0 && !s[0]);
        snprintf(s, sizeof s, "%s", "\xed\xa0\x80");                    /* a surrogate */
        EXPECT(npf_text_display(s, 128) < 0);
        snprintf(s, sizeof s, "%s", "\xf4\x90\x80\x80");               /* past U+10FFFF */
        EXPECT(npf_text_display(s, 128) < 0);
        snprintf(s, sizeof s, "%s", "ab" "\xe5\xae");                       /* cut */
        EXPECT(npf_text_display(s, 128) < 0);
        snprintf(s, sizeof s, "%s", "ab家里");                            /* at most 5 bytes: cut at a character */
        EXPECT(npf_text_display(s, 5) == 5 && !strcmp(s, "ab家"));
        snprintf(s, sizeof s, "%s", "ab家" "\xff");                          /* past the cut still checked */
        EXPECT(npf_text_display(s, 3) < 0);
        snprintf(s, sizeof s, "%s", "\xe2\x80\xae" " " "\xe2\x80\x8f");    /* nothing to show */
        EXPECT(npf_text_display(s, 128) == 0 && !s[0]);
        snprintf(s, sizeof s, "%s", "\xf0\x9f\x8f\xa0" " NAS");           /* four bytes kept */
        EXPECT(npf_text_display(s, 128) == 8);
    }

    {   /* around the ends of months, years and centuries; then every 41 days and a bit to the year 9999 */
        static const int64_t at[] = {0, 59, 86399, 86400, 951782399, 951782400, 951868800, 4102444799LL, 4107542400LL,
                                     1798761599, 1798761600, 253402300799LL};
        char a[20];
        int64_t t;
        for (i = 0; i < sizeof at / sizeof at[0]; i++)
            time_at(at[i]);
        for (t = 1; t < 253402300800LL; t += 3550003)
            time_at(t);
        npf_utc_text(-1, a);
        EXPECT(strlen(a) == 19 && a[0] == '?' && a[4] == '-' && a[13] == ':');
        npf_utc_text(253402300800LL, a);
        EXPECT(a[0] == '?' && npf_time_text(-864000, a) && a[18] == '?');
        EXPECT(npf_utc_of(1969, 12, 31, 23, 59) == -1 && npf_utc_of(10000, 1, 1, 0, 0) == -1
               && npf_utc_of(2026, 13, 1, 0, 0) == -1 && npf_utc_of(2026, 0, 1, 0, 0) == -1
               && npf_utc_of(2026, 1, 32, 0, 0) == -1 && npf_utc_of(2026, 1, 1, 24, 0) == -1
               && npf_utc_of(2026, 1, 1, 0, 60) == -1 && npf_time_of(2026, 2, 0, 0, 0) == -1);
        EXPECT(npf_utc_of(1970, 1, 1, 0, 0) == 0 && npf_utc_of(2026, 2, 31, 12, 0) == npf_utc_of(2026, 3, 3, 12, 0));
    }

    return fails;
}
