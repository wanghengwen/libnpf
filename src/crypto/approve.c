/* The approval channel (npf/approve.h, device-account.md 0.4). */
#include <string.h>

#include "monocypher.h"
#include "npf/approve.h"
#include "npf/crypto.h"
#include "npf/platform.h"

#define HDR      1                          /* seq(1) */
#define M3_PLAIN (1 + 4 + 4 + 32 + NPF_ACCT_CRED_LEN)

static const size_t msg_len[5] = {0, HDR + 32, HDR + 32 + 32 + 16, HDR + M3_PLAIN + 16, HDR + 16};

void npf_approve_sid(uint8_t sid[32], uint64_t account, const uint8_t p_dh[32], const uint8_t t_dh[32],
                     const uint8_t req[16])
{
    uint8_t b[14 + 8 + 32 + 32 + 16];
    memcpy(b, "npf-approve-v1", 14);
    npf_le64(b + 14, account);
    memcpy(b + 22, p_dh, 32);
    memcpy(b + 54, t_dh, 32);
    memcpy(b + 86, req, 16);
    npf_kdf(sid, NULL, 0, b, sizeof b);
}

int npf_approve_seq(const uint8_t *msg, size_t len)
{
    return len >= HDR && msg[0] >= 1 && msg[0] <= 4 && len == msg_len[msg[0]] ? msg[0] : 0;
}

int npf_approve_digits_ok(const char *digits)
{
    int i;
    for (i = 0; i < NPF_APPROVE_DIGITS; i++)
        if (digits[i] < '0' || digits[i] > '9')
            return 0;
    return digits[i] == 0;
}

void npf_approve_digits_new(char out[NPF_APPROVE_DIGITS + 1])
{
    uint32_t v;
    uint8_t b[4];
    do {
        npf_random(b, 4);
        v = npf_rd32(b);
    } while (v >= 4294000000u);             /* a multiple of 10^6: no modulo bias */
    v %= 1000000;
    for (int i = NPF_APPROVE_DIGITS - 1; i >= 0; i--, v /= 10)
        out[i] = (char)('0' + v % 10);
    out[NPF_APPROVE_DIGITS] = 0;
    npf_wipe(b, sizeof b);
}

/* k_t | k_p of the ISK */
static void keys(npf_approve *a, const uint8_t isk[32])
{
    uint8_t k[64];
    crypto_blake2b_keyed(k, 64, isk, 32, (const uint8_t *)"npf-approve-keys-v1", 19);
    memcpy(a->kt, k, 32);
    memcpy(a->kp, k + 32, 32);
    crypto_wipe(k, sizeof k);
}

static void nonce_ad(const npf_approve *a, int seq, uint8_t nonce[12], uint8_t ad[97])
{
    memset(nonce, 0, 4);
    npf_le64(nonce + 4, (uint64_t)seq);
    memcpy(ad, a->sid, 32);
    memcpy(ad + 32, a->ya, 32);
    memcpy(ad + 64, a->yb, 32);
    ad[96] = (uint8_t)seq;
}

static int seal(npf_approve *a, int seq, const uint8_t key[32], const uint8_t *plain, size_t len, uint8_t *out)
{
    uint8_t nonce[12], ad[97];
    nonce_ad(a, seq, nonce, ad);
    return npf_aead_seal(key, nonce, ad, sizeof ad, plain, len, out);
}

static int open_(npf_approve *a, int seq, const uint8_t key[32], const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t nonce[12], ad[97];
    nonce_ad(a, seq, nonce, ad);
    return npf_aead_open(key, nonce, ad, sizeof ad, in, len, out);
}

/* in is message seq of this run */
static int is(const npf_approve *a, int seq, const uint8_t *in, size_t len)
{
    return a->next == seq && npf_approve_seq(in, len) == seq;
}

int npf_approve_p_start(npf_approve *a, const char *digits, uint64_t account, const uint8_t p_dh[32],
                        const uint8_t t_dh[32], const uint8_t req[16], const uint8_t *y, uint8_t *out, size_t *outlen)
{
    int r;
    memset(a, 0, sizeof *a);
    if (!npf_approve_digits_ok(digits))
        return -1;
    a->role = NPF_APPROVE_P;
    a->account = account;
    memcpy(a->req, req, 16);
    npf_approve_sid(a->sid, account, p_dh, t_dh, req);
    r = y ? npf_cpace_start_fixed(&a->cp, digits, NPF_APPROVE_DIGITS, a->sid, 32, y, a->ya)
          : npf_cpace_start(&a->cp, digits, NPF_APPROVE_DIGITS, a->sid, 32, a->ya);
    if (r < 0) {
        npf_approve_wipe(a);
        return -1;
    }
    out[0] = 1;
    memcpy(out + HDR, a->ya, 32);
    *outlen = msg_len[1];
    a->next = 2;
    return 0;
}

int npf_approve_t_answer(npf_approve *a, const char *digits, uint64_t account, const uint8_t p_dh[32],
                         const uint8_t t_dh[32], const uint8_t req[16], const uint8_t standby[32], const uint8_t *y,
                         const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen)
{
    uint8_t isk[32];
    int ok;
    memset(a, 0, sizeof *a);
    if (!npf_approve_digits_ok(digits) || npf_approve_seq(in, inlen) != 1)
        return -1;
    a->role = NPF_APPROVE_T;
    a->account = account;
    memcpy(a->req, req, 16);
    memcpy(a->ya, in + HDR, 32);
    memcpy(a->standby, standby, 32);
    npf_approve_sid(a->sid, account, p_dh, t_dh, req);
    ok = (y ? npf_cpace_start_fixed(&a->cp, digits, NPF_APPROVE_DIGITS, a->sid, 32, y, a->yb)
            : npf_cpace_start(&a->cp, digits, NPF_APPROVE_DIGITS, a->sid, 32, a->yb)) == 0
         && npf_cpace_finish(&a->cp, a->ya, 0, isk) == 0;
    if (ok) {
        keys(a, isk);
        out[0] = 2;
        memcpy(out + HDR, a->yb, 32);
        ok = seal(a, 2, a->kt, standby, 32, out + HDR + 32) == 0;
    }
    crypto_wipe(isk, sizeof isk);
    if (!ok) {
        npf_approve_wipe(a);
        return -1;
    }
    *outlen = msg_len[2];
    a->next = 3;
    return 0;
}

int npf_approve_p_open2(npf_approve *a, const uint8_t *in, size_t len)
{
    uint8_t isk[32];
    int ok;
    if (a->role != NPF_APPROVE_P || !is(a, 2, in, len))
        return -1;
    memcpy(a->yb, in + HDR, 32);
    ok = npf_cpace_finish(&a->cp, a->yb, 1, isk) == 0;
    if (ok) {
        keys(a, isk);
        ok = open_(a, 2, a->kt, in + HDR + 32, 32 + 16, a->standby) == 0;
    }
    crypto_wipe(isk, sizeof isk);
    crypto_wipe(&a->cp, sizeof a->cp);
    if (!ok) {
        npf_approve_wipe(a);                /* one try: the run is over */
        return -1;
    }
    a->next = 4;                            /* (message 3 is P's to send now) */
    return 0;
}

int npf_approve_p_seal3(npf_approve *a, const npf_approve_grant *g, uint8_t *out, size_t *outlen)
{
    uint8_t p[M3_PLAIN];
    int r;
    if (a->role != NPF_APPROVE_P || a->next != 4 || a->sealed3
        || (g->type != NPF_APPROVE_TCERT && g->type != NPF_APPROVE_SUCC))
        return -1;
    p[0] = (uint8_t)g->type;
    npf_le32(p + 1, g->gen);
    npf_le32(p + 5, g->kgen);
    memcpy(p + 9, g->apk, 32);
    memcpy(p + 41, g->cred, NPF_ACCT_CRED_LEN);
    out[0] = 3;
    r = seal(a, 3, a->kp, p, sizeof p, out + HDR);
    crypto_wipe(p, sizeof p);
    if (r < 0)
        return -1;
    a->sealed3 = 1;
    *outlen = msg_len[3];
    return 0;
}

int npf_approve_t_open3(npf_approve *a, const uint8_t *in, size_t len, npf_approve_grant *g, uint8_t *out,
                        size_t *outlen)
{
    uint8_t p[M3_PLAIN];
    if (a->role != NPF_APPROVE_T || !is(a, 3, in, len) || open_(a, 3, a->kp, in + HDR, len - HDR, p) < 0)
        return -1;
    g->type = p[0];
    g->gen = npf_rd32(p + 1);
    g->kgen = npf_rd32(p + 5);
    memcpy(g->apk, p + 9, 32);
    memcpy(g->cred, p + 41, NPF_ACCT_CRED_LEN);
    crypto_wipe(p, sizeof p);
    out[0] = 4;
    if (seal(a, 4, a->kt, NULL, 0, out + HDR) < 0)
        return -1;
    *outlen = msg_len[4];
    a->next = 0;                            /* T's part is over */
    return 0;
}

int npf_approve_p_open4(npf_approve *a, const uint8_t *in, size_t len)
{
    uint8_t none[1];
    if (a->role != NPF_APPROVE_P || !is(a, 4, in, len) || open_(a, 4, a->kt, in + HDR, len - HDR, none) < 0)
        return -1;
    a->next = 0;
    return 0;
}

void npf_approve_wipe(npf_approve *a)
{
    crypto_wipe(a, sizeof *a);
}
