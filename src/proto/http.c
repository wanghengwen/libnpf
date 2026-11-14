/* Minimal asynchronous HTTP(S) GET (npf/http.h). */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/text.h"
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf/http.h"
#include "npf/out.h"
#include "npf/tcp.h"

enum { H_CONNECTING, H_SEND, H_READ };     /* H_CONNECTING: npf_tcp (TLS too) */
enum { C_SIZE, C_DATA, C_END, C_TRAILER }; /* a streamed chunked body: the line or data awaited */

struct npf_http {
    npf_loop    *loop;
    int          state;
    npf_tcp      tcp;
    npf_timer   *t;
    char         host[256];
    char         req[1024];
    size_t       req_len, req_off;
    uint8_t     *in;
    size_t       in_len, in_cap, max;
    /* the head (h_head) */
    size_t       body_off;
    int          status, chunked, have_length;
    size_t       length;
    /* a streamed body (npf_http_get_stream): handed to data as it arrives,
     * "in" then holds the piece just read only */
    npf_http_data_fn data;
    int          streaming;         /* the head is done */
    int          in_data, cancelled;/* data is running; it cancelled the request */
    size_t       got;               /* body bytes handed on */
    int          cstate;            /* chunked: C_* */
    size_t       cleft;             /* ... what is left of the chunk */
    char         cline[128];        /* ... a size or trailer line being read */
    size_t       cline_len;
    npf_http_fn  fn;
    void        *arg;
};

static void h_free(npf_http *h)
{
    npf_timer_cancel(h->loop, h->t);
    npf_tcp_close(&h->tcp);
    free(h->in);
    free(h);
}

static void h_done(npf_http *h, int status, const uint8_t *body, size_t len, const char *err)
{
    npf_http_fn fn = h->fn;
    void *arg = h->arg;
    h->fn = NULL;
    fn(status, body, len, err, arg);
}

static void h_fail(npf_http *h, const char *err)
{
    h_done(h, -1, NULL, 0, err);
    h_free(h);
}

/* decode a chunked body in place; -1 when malformed or incomplete */
/* the first CRLF in b[i..n): its index, n when none */
static size_t crlf(const uint8_t *b, size_t i, size_t n)
{
    for (; i + 1 < n; i++)
        if (b[i] == '\r' && b[i + 1] == '\n')
            return i;
    return n;
}

static long chunk_body(uint8_t *b, size_t n, int decode)
{
    size_t r = 0, w = 0;
    for (;;) {
        size_t sz = 0, e = crlf(b, r, n), i;
        if (e == n)
            return -1;
        for (i = r; i < e; i++) {
            int v = npf_hexval(b[i]);
            if (v < 0)
                break;
            if (sz > (SIZE_MAX - (size_t)v) / 16)
                return -1;
            sz = sz * 16 + v;
        }
        if (i == r || (i < e && b[i] != ';'))     /* no digits, or not an extension after them */
            return -1;
        r = e + 2;
        if (sz == 0) {
            /* The trailer section ends with an empty line. */
            for (;;) {
                if ((e = crlf(b, r, n)) == n)
                    return -1;
                if (e == r)
                    return (long)w;
                if (!memchr(b + r, ':', e - r))
                    return -1;
                r = e + 2;
            }
        }
        if (n - r < 2 || sz > n - r - 2 || b[r + sz] != '\r' || b[r + sz + 1] != '\n')
            return -1;
        if (decode)
            memmove(b + w, b + r, sz);
        w += sz;
        r += sz + 2;
    }
}

/* the status line and the headers, for the end of the body and for the
 * response alike: 1 (the fields above set), 0 not all in yet, -1 malformed */
static int h_head(npf_http *h)
{
    char *s = (char *)h->in, *end, *line;
    h->chunked = h->have_length = 0;
    h->length = 0;
    if (!s || !(end = strstr(s, "\r\n\r\n")))
        return 0;
    if ((h->status = npf_http_status(s)) < 0)       /* reads s, NUL-terminated, only */
        return -1;
    for (line = strstr(s, "\r\n") + 2; line < end; line = strstr(line, "\r\n") + 2) {
        char *eol = strstr(line, "\r\n");
        if (npf_prefix_nocase(line, "Transfer-Encoding:")) {
            char *v = strstr(line + 18, "chunked");
            h->chunked = v && v < eol;
        } else if (npf_prefix_nocase(line, "Content-Length:")) {
            char *p = line + 15;
            size_t value = 0;
            while (p < eol && (*p == ' ' || *p == '\t')) p++;
            if (p == eol || *p < '0' || *p > '9') return -1;
            while (p < eol && *p >= '0' && *p <= '9') {
                unsigned digit = (unsigned)(*p++ - '0');
                if (value > (SIZE_MAX - digit) / 10) return -1;
                value = value * 10 + digit;
            }
            while (p < eol && (*p == ' ' || *p == '\t')) p++;
            if (p != eol || (h->have_length && h->length != value)) return -1;
            h->length = value;
            h->have_length = 1;
        }
    }
    h->body_off = (size_t)(end + 4 - s);
    return 1;
}

/* A framed response ends independently of the TLS connection. In particular,
 * some HTTP servers close TCP without sending TLS close_notify afterwards.
 * A malformed head ends it too (h_response fails it). */
static int h_body_complete(npf_http *h)
{
    int r = h_head(h);
    size_t blen;
    if (r <= 0)
        return r < 0;
    blen = h->in_len - h->body_off;
    return h->chunked ? chunk_body(h->in + h->body_off, blen, 0) >= 0 : h->have_length && blen >= h->length;
}

/* the whole response is in: status line, headers, body */
static void h_response(npf_http *h)
{
    uint8_t *body;
    size_t blen;
    if (h_head(h) <= 0) {
        h_fail(h, "bad response");
        return;
    }
    body = h->in + h->body_off;
    blen = h->in_len - h->body_off;
    if (h->chunked) {
        long n = chunk_body(body, blen, 1);
        if (n < 0) {
            h_fail(h, "bad chunked body");
            return;
        }
        blen = (size_t)n;
    } else if (h->have_length && h->length < blen) {
        blen = h->length;
    } else if (h->have_length && h->length > blen) {
        h_fail(h, "body cut short");
        return;
    }
    if (blen > h->max) {
        h_fail(h, "response too large");
        return;
    }
    h_done(h, h->status, body, blen, NULL);
    h_free(h);
}

/* ---- a streamed body ---- */

static int h_stream_end(npf_http *h)
{
    h_done(h, h->status, NULL, h->got, NULL);
    h_free(h);
    return 1;
}

static int h_stream_fail(npf_http *h, const char *err)
{
    h_fail(h, err);
    return -1;
}

/* a framing line of a chunked body is in (without its CRLF): 1 the body is
 * complete, 0 go on, -1 malformed */
static int h_chunk_line(npf_http *h, const char *l, size_t len)
{
    size_t sz = 0, i;
    switch (h->cstate) {
    case C_SIZE:
        for (i = 0; i < len; i++) {
            int v = npf_hexval(l[i]);
            if (v < 0)
                break;
            if (sz > (SIZE_MAX - (size_t)v) / 16)
                return -1;
            sz = sz * 16 + (size_t)v;
        }
        if (i == 0 || (i < len && l[i] != ';'))     /* no digits, or not an extension after them */
            return -1;
        h->cleft = sz;
        h->cstate = sz ? C_DATA : C_TRAILER;
        return 0;
    case C_END:                             /* the CRLF after a chunk's data */
        h->cstate = C_SIZE;
        return len ? -1 : 0;
    default:                                /* the trailer section ends with an empty line */
        return !len ? 1 : memchr(l, ':', len) ? 0 : -1;
    }
}

/* n more bytes of a streamed body, as received: 1 the response is complete
 * (fn has run), 0 more to come, -1 failed (fn has run, or the request was
 * cancelled from data); h is gone unless 0 */
static int h_stream(npf_http *h, const uint8_t *p, size_t n)
{
    for (;;) {
        size_t k = n;
        int r;
        if (!h->chunked && h->have_length && h->got == h->length)
            return h_stream_end(h);         /* anything after it is not the body's */
        if (!n)
            return 0;
        if (h->chunked && h->cstate != C_DATA) {
            char c = (char)*p++;
            n--;
            if (c != '\n') {
                if (h->cline_len + 1 >= sizeof h->cline)
                    return h_stream_fail(h, "bad chunked body");
                h->cline[h->cline_len++] = c;
                continue;
            }
            if (!h->cline_len || h->cline[h->cline_len - 1] != '\r'
                || (r = h_chunk_line(h, h->cline, h->cline_len - 1)) < 0)
                return h_stream_fail(h, "bad chunked body");
            h->cline_len = 0;
            if (r)
                return h_stream_end(h);
            continue;
        }
        if (h->chunked && k > h->cleft)
            k = h->cleft;
        else if (!h->chunked && h->have_length && k > h->length - h->got)
            k = h->length - h->got;
        if (k > h->max - h->got)
            return h_stream_fail(h, "response too large");
        h->in_data = 1;
        r = h->data(p, k, h->arg);
        h->in_data = 0;
        if (h->cancelled) {                 /* npf_http_cancel from data: fn does not run */
            h_free(h);
            return -1;
        }
        if (r)
            return h_stream_fail(h, "aborted");
        h->got += k;
        p += k;
        n -= k;
        if (h->chunked && !(h->cleft -= k))
            h->cstate = C_END;
    }
}

/* the connection ended under a streamed body */
static void h_stream_eof(npf_http *h)
{
    if (h->chunked)
        h_fail(h, "bad chunked body");
    else if (h->have_length)                /* h_stream ended a complete one */
        h_fail(h, "body cut short");
    else
        h_stream_end(h);
}

/* the head of a response whose body is streamed is in, with n bytes after
 * it: as h_stream. Another status than 200: the result at once, without
 * its body. */
static int h_stream_begin(npf_http *h)
{
    size_t off = h->body_off, n = h->in_len - off;
    if (h->status != 200) {
        h_done(h, h->status, NULL, 0, NULL);
        h_free(h);
        return 1;
    }
    if (h->have_length && h->length > h->max)
        return h_stream_fail(h, "response too large");
    h->streaming = 1;
    h->in_len = 0;
    return h_stream(h, h->in + off, n);
}

static void h_io(npf_loop *loop, int fd, unsigned ev, void *arg)
{
    npf_http *h = arg;
    (void)loop;
    (void)fd;
    if (h->state == H_CONNECTING) {
        if (npf_tcp_step(&h->tcp, ev) <= 0)
            return;
        h->state = H_SEND;
    }
    if (h->state == H_SEND) {
        while (h->req_off < h->req_len) {
            ssize_t w = npf_tcp_write(&h->tcp, h->req + h->req_off, h->req_len - h->req_off);
            if (w == NPF_TLS_WANT_WRITE || w == NPF_TLS_WANT_READ) {
                npf_loop_mod(h->loop, h->tcp.fd, NPF_EV_READ | NPF_EV_WRITE);
                return;
            }
            if (w <= 0) {
                h_fail(h, "write failed");
                return;
            }
            h->req_off += (size_t)w;
        }
        h->state = H_READ;
        npf_loop_mod(h->loop, h->tcp.fd, NPF_EV_READ);
    }
    for (;;) {
        ssize_t r;
        /* in_len is within max + 16 KB (below) */
        if (npf_grow(&h->in, &h->in_cap, h->in_len + 4096 + 1, 1, 16384) < 0) {
            h_fail(h, "no memory");
            return;
        }
        r = npf_tcp_read(&h->tcp, h->in + h->in_len, h->in_cap - h->in_len - 1);
        if (r == NPF_TLS_WANT_READ || r == NPF_TLS_WANT_WRITE)
            return;
        if (r < 0) {
            h_fail(h, "read failed");
            return;
        }
        if (h->streaming) {
            if (r == 0)
                h_stream_eof(h);
            if (r == 0 || h_stream(h, h->in, (size_t)r))
                return;
            continue;
        }
        if (r == 0) {               /* Connection: close: the response is complete */
            h->in[h->in_len] = 0;
            h_response(h);
            return;
        }
        h->in_len += (size_t)r;
        h->in[h->in_len] = 0;
        /* max of body, headers within 16 KB: not twice that; streamed: the head alone */
        if (h->in_len > (h->data ? 0 : h->max) + 16384) {
            h_fail(h, "response too large");
            return;
        }
        if (h->data) {
            int k = h_head(h);
            if (k < 0)
                h_fail(h, "bad response");
            if (k < 0 || (k > 0 && h_stream_begin(h)))
                return;
            continue;
        }
        if (h_body_complete(h)) {
            h_response(h);
            return;
        }
    }
}

static void h_timeout(npf_loop *loop, void *arg)
{
    npf_http *h = arg;
    (void)loop;
    h->t = NULL;
    h_fail(h, "timeout");
}

static void h_tcp_failed(void *arg, const char *why)
{
    h_fail(arg, why);
}

npf_http *npf_http_get_stream(npf_loop *loop, const char *url, const struct sockaddr_storage *addr, const char *accept,
                              size_t max, int timeout_ms, npf_http_data_fn data, npf_http_fn fn, void *arg)
{
    npf_http *h = calloc(1, sizeof *h);
    char path[700];
    int n;
    if (!h)
        return NULL;
    h->loop = loop;
    h->fn = fn;
    h->data = data;
    h->arg = arg;
    h->max = max;
    npf_tcp_init(&h->tcp, loop, h->host, h_io, h_tcp_failed, h);
    if (npf_url_parse(url, &h->tcp.use_tls, h->host, sizeof h->host, &h->tcp.port, path, sizeof path) < 0
        || (h->tcp.use_tls && !npf_tls_available())) {
        free(h);
        return NULL;
    }
    n = snprintf(h->req, sizeof h->req,
                 "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: npf\r\nAccept: %s\r\nConnection: close\r\n\r\n", path,
                 h->host, accept ? accept : "*/*");
    if (n < 0 || n >= (int)sizeof h->req) {
        free(h);
        return NULL;
    }
    h->req_len = (size_t)n;
    h->t = npf_timer_add(loop, timeout_ms > 0 ? timeout_ms : 15000, h_timeout, h);
    if (!h->t || npf_tcp_start(&h->tcp, addr) < 0) {
        h->fn = NULL;
        h_free(h);
        return NULL;
    }
    return h;
}

npf_http *npf_http_get(npf_loop *loop, const char *url, const struct sockaddr_storage *addr, const char *accept,
                       size_t max, int timeout_ms, npf_http_fn fn, void *arg)
{
    return npf_http_get_stream(loop, url, addr, accept, max, timeout_ms, NULL, fn, arg);
}

void npf_http_cancel(npf_http *h)
{
    /* Completion already owns the final free while fn is running; h_stream
     * frees a request cancelled from its data. */
    if (h && h->in_data)
        h->cancelled = 1;
    else if (h && h->fn)
        h_free(h);
}
