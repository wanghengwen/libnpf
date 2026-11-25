/* What a tcp service with capabilities is told of each connection
 * (resources.h, data-channel.md 7.3): a PROXY protocol v2 header, command
 * PROXY, no addresses (family UNSPEC: the service keeps the connection's
 * own), three TLVs of the application range. */
#include "npf/sys.h"
#include <string.h>

#include "npf/resources.h"

static const uint8_t k_sig[12] = {0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a};

static size_t tlv(uint8_t *b, size_t at, int type, const char *v)
{
    size_t l = strlen(v);
    b[at] = (uint8_t)type;
    b[at + 1] = (uint8_t)(l >> 8);
    b[at + 2] = (uint8_t)l;
    memcpy(b + at + 3, v, l);
    return at + 3 + l;
}

size_t npf_preface_write(uint8_t *buf, size_t cap, const npf_preface *p)
{
    size_t n = 16;
    if (cap < 16 + 9 + strlen(p->can) + strlen(p->res) + strlen(p->from))
        return 0;
    memcpy(buf, k_sig, 12);
    buf[12] = 0x21;                 /* version 2, PROXY */
    buf[13] = 0x00;                 /* UNSPEC: no address block */
    n = tlv(buf, n, NPF_PP2_CAN, p->can);
    n = tlv(buf, n, NPF_PP2_RES, p->res);
    n = tlv(buf, n, NPF_PP2_FROM, p->from);
    buf[14] = (uint8_t)((n - 16) >> 8);
    buf[15] = (uint8_t)(n - 16);
    return n;
}

/* a TLV's value as text: cut to what fits, control bytes not kept */
static void text(char *dst, size_t cap, const uint8_t *v, size_t l)
{
    size_t i;
    if (l > cap - 1)
        l = cap - 1;
    for (i = 0; i < l; i++)
        dst[i] = v[i] < 0x20 || v[i] == 0x7f ? '?' : (char)v[i];
    dst[l] = 0;
}

int npf_preface_read(const uint8_t *b, size_t n, npf_preface *out, size_t *len)
{
    size_t l, at, skip;
    if (memcmp(b, k_sig, n < 12 ? n : 12) != 0)
        return -1;
    if (n < 16)
        return 0;
    l = ((size_t)b[14] << 8) | b[15];
    /* the addresses of a header that is not ours (another proxy before the service) are passed over */
    skip = b[13] == 0x00 ? 0 : (b[13] >> 4) == 1 ? 12 : (b[13] >> 4) == 2 ? 36 : (b[13] >> 4) == 3 ? 216 : SIZE_MAX;
    if ((b[12] != 0x21 && b[12] != 0x20) || 16 + l > NPF_PREFACE_MAX || skip > l)
        return -2;
    if (n < 16 + l)
        return 0;
    memset(out, 0, sizeof *out);
    for (at = 16 + skip; b[12] == 0x21 && at < 16 + l;) {
        size_t vl;
        if (16 + l - at < 3 || (vl = ((size_t)b[at + 1] << 8) | b[at + 2]) > 16 + l - at - 3)
            return -2;
        if (b[at] == NPF_PP2_CAN)
            text(out->can, sizeof out->can, b + at + 3, vl);
        else if (b[at] == NPF_PP2_RES)
            text(out->res, sizeof out->res, b + at + 3, vl);
        else if (b[at] == NPF_PP2_FROM)
            text(out->from, sizeof out->from, b + at + 3, vl);
        at += 3 + vl;
    }
    *len = 16 + l;
    return 1;
}

int npf_preface_can(const npf_preface *p, const char *cap)
{
    size_t l = strlen(cap);
    const char *s = p->can;
    while (*s) {
        const char *e = strchr(s, ' ');
        size_t sl = e ? (size_t)(e - s) : strlen(s);
        if (sl == l && memcmp(s, cap, l) == 0)
            return 1;
        s += sl + (e ? 1 : 0);
    }
    return 0;
}
