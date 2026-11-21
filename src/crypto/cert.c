#include <string.h>

#include "npf/cert.h"
#include "npf/crypto.h"

#define CERT_FIXED 32
#define CERT_TAIL  128
static const char cert_domain[] = "npf-cert-v1";
static const char list_domain[] = "npf-serverlist-v1";
static const char update_domain[] = "npf-update-v1";


int npf_cert_parse(const uint8_t *b, size_t len, npf_cert *c)
{
    size_t el, n, p;
    const uint8_t *e, *end;
    if (len < CERT_FIXED + CERT_TAIL || b[0] != 1)
        return -1;
    el = npf_rd16(b + 30);
    n = CERT_FIXED + el + CERT_TAIL;
    if (n > len || n > NPF_CERT_MAX)
        return -1;
    memset(c, 0, sizeof *c);
    c->type = b[1];
    c->issuer_key = npf_rd32(b + 2);
    c->serial = npf_rd64(b + 6);
    c->subject = npf_rd64(b + 14);
    c->not_before = npf_rd32(b + 22);
    c->not_after = npf_rd32(b + 26);
    e = b + CERT_FIXED;
    end = e + el;
    while (e < end) {
        unsigned t, l;
        if (end - e < 2 || (size_t)(end - e - 2) < e[1])
            return -1;
        t = e[0];
        l = e[1];
        if (t == 1 && l == 4) c->key_gen = npf_rd32(e + 2);
        else if (t == 2 && l == 4) c->vendor = npf_rd32(e + 2);
        else if (t == 3 && l == 4) c->product = npf_rd32(e + 2);
        else if (t == 4 && l == 8) c->account = npf_rd64(e + 2);
        else if (t == 5 && l == 2) c->perms = npf_rd16(e + 2);
        else if (t == 6 && l == 1) c->hosted = e[2] != 0;
        else if (t <= 6) return -1;     /* known type, wrong length */
        e += 2 + l;
    }
    p = CERT_FIXED + el;
    memcpy(c->sign_pub, b + p, 32);
    memcpy(c->dh_pub, b + p + 32, 32);
    memcpy(c->sig, b + p + 64, 64);
    c->raw = b;
    c->raw_len = n;
    return (int)n;
}

/* signature check against an issuer key (key id must match); 0 if valid */
static int npf_cert_check_sig(const npf_cert *c, const uint8_t issuer_pub[32])
{
    if ((uint32_t)npf_fp(issuer_pub) != c->issuer_key)
        return -1;
    return npf_verify2(c->sig, issuer_pub, cert_domain, sizeof cert_domain - 1, c->raw, c->raw_len - 64);
}

static int valid_at(const npf_cert *c, int64_t now)
{
    return now == 0 || (now >= c->not_before && now <= c->not_after);
}

/* Verify an intermediate against the root keys (and, when leaf != NULL, the
 * leaf against the intermediate). now == 0 skips validity periods.
 * Returns 0 if valid. */
static int npf_cert_chain_verify(const uint8_t (*roots)[32], int nroots, const npf_cert *inter,
                                 unsigned perm, const npf_cert *leaf, int64_t now)
{
    int i, ok = 0;
    for (i = 0; i < nroots && !ok; i++)
        ok = npf_cert_check_sig(inter, roots[i]) == 0;
    if (!ok || inter->type != NPF_CERT_INTERMEDIATE || !(inter->perms & perm) || !valid_at(inter, now))
        return -1;
    if (leaf) {
        /* the leaf's type is perm's bit (npf_cert_chain_parse) */
        if (npf_cert_check_sig(leaf, inter->sign_pub) || !valid_at(leaf, now))
            return -1;
    }
    return 0;
}

int npf_cert_chain_parse(const uint8_t (*roots)[32], int nroots, const uint8_t *buf, size_t len,
                         npf_cert *inter, npf_cert *leaf, int64_t now)
{
    int n1, n2;
    n1 = npf_cert_parse(buf, len, inter);
    if (n1 < 0)
        return -1;
    n2 = npf_cert_parse(buf + n1, len - (size_t)n1, leaf);
    if (n2 < 0 || (size_t)(n1 + n2) != len || leaf->type >= 16)   /* a permission bit, below */
        return -1;
    return npf_cert_chain_verify(roots, nroots, inter, 1u << leaf->type, leaf, now);
}

/* ver(1) | flags(1) | inter_len(2) | inter | payload_len(4) | payload | sig(64), the intermediate
 * with perm, the signature over perm's domain | payload */
int npf_signed_verify(const uint8_t (*roots)[32], int nroots, unsigned perm, const uint8_t *blob, size_t len,
                      const uint8_t **payload, size_t *payload_len)
{
    const char *domain = perm == NPF_PERM_SERVERLIST ? list_domain : perm == NPF_PERM_UPDATE ? update_domain : NULL;
    npf_cert inter;
    size_t il, pl, p;
    if (!domain || len < 8 + 64 || blob[0] != 1)
        return -1;
    il = npf_rd16(blob + 2);
    if (4 + il + 4 > len)
        return -1;
    if (npf_cert_parse(blob + 4, il, &inter) != (int)il)
        return -1;
    if (npf_cert_chain_verify(roots, nroots, &inter, perm, NULL, 0))
        return -1;
    pl = npf_rd32(blob + 4 + il);
    p = 8 + il;
    if (pl > len || p + pl + 64 != len)
        return -1;
    if (npf_verify2(blob + p + pl, inter.sign_pub, domain, strlen(domain), blob + p, pl))
        return -1;
    *payload = blob + p;
    *payload_len = pl;
    return 0;
}

int npf_grant_verify(const uint8_t *b, size_t len, const uint8_t issuer_pub[32], npf_grant *g)
{
    static const char *const dom[] = {NULL, "npf-grant-v1", "npf-grant-hosted-v1", "npf-grant-ident-v1",
                                      "npf-grant-verify-v1"};
    size_t p = 2, tl, q;
    if (len < 2 + 8 + 32 + 8 + 4 + 8 + 2 + 4 + 64 || len > NPF_GRANT_MAX || b[0] != 2 || b[1] < 1 || b[1] > 4)
        return -1;
    memset(g, 0, sizeof *g);
    g->kind = b[1];
    g->number = npf_rd64(b + p);
    p += 8;
    memcpy(g->caller_dh, b + p, 32);
    p += 32;
    g->account = npf_rd64(b + p);
    p += 8;
    g->gen = npf_rd32(b + p);
    p += 4;
    if (g->kind == NPF_GRANT_ACCOUNT || g->kind == NPF_GRANT_IDENT) {
        if (len < p + 36 + 8 + 2 + 4 + 64)
            return -1;
        g->kgen = npf_rd32(b + p);
        memcpy(g->apk, b + p + 4, 32);
        p += 36;
    }
    g->issued = npf_rd32(b + p);
    g->expires = npf_rd32(b + p + 4);
    p += 8;
    tl = npf_rd16(b + p);
    p += 2;
    if (p + tl + 4 + 64 != len)
        return -1;
    g->targets = b + p;
    g->tlen = tl;
    if (g->kind == NPF_GRANT_VERIFY ? tl != 16 : g->kind != NPF_GRANT_HOSTED && tl)
        return -1;
    for (q = 0; g->kind == NPF_GRANT_HOSTED && q < tl;) {   /* well-formed target list */
        size_t hl = b[p + q];
        if (q + 1 + hl + 2 > tl)
            return -1;
        q += 1 + hl + 2;
    }
    p += tl;
    if (npf_rd32(b + p) != (uint32_t)npf_fp(issuer_pub))
        return -1;
    p += 4;
    return npf_verify2(b + p, issuer_pub, dom[g->kind], strlen(dom[g->kind]), b, p);
}

void npf_terminal_statement(uint8_t out[NPF_STATEMENT_LEN], const uint8_t sign_sk[64], uint64_t number,
                            const npf_grant *g, uint32_t time_s)
{
    out[0] = 1;
    npf_le64(out + 1, number);
    npf_le64(out + 9, g->account);
    npf_le32(out + 17, g->gen);
    memcpy(out + 21, g->caller_dh, 32);
    memcpy(out + 53, g->targets, 16);
    npf_le32(out + 69, time_s);
    npf_sign2(out + 73, sign_sk, "npf-terminal-v1", 15, out, 73);
}

int npf_grant_target_allowed(const npf_grant *g, const char *host, uint16_t port)
{
    size_t q, hl = strlen(host);
    for (q = 0; q < g->tlen;) {
        size_t l = g->targets[q];
        if (l == hl && memcmp(g->targets + q + 1, host, hl) == 0 && npf_rd16(g->targets + q + 1 + l) == port)
            return 1;
        q += 1 + l + 2;
    }
    return 0;
}

size_t npf_bind_proof_msg(uint8_t out[NPF_BIND_MSG_LEN], uint64_t number, uint32_t key_gen, uint64_t account,
                          const uint8_t op[16], const uint8_t challenge[16], int64_t expires, uint32_t row, uint32_t gen)
{
    npf_le64(out, number);
    npf_le32(out + 8, key_gen);
    npf_le64(out + 12, account);
    memcpy(out + 20, op, 16);
    memcpy(out + 36, challenge, 16);
    npf_le64(out + 52, (uint64_t)expires);
    npf_le32(out + 60, row);
    npf_le32(out + 64, gen);
    return NPF_BIND_MSG_LEN;
}

static const char *acct_dom(int type)
{
    return type == NPF_TCERT ? "npf-tcert-v1" : "npf-succ-v1";
}

void npf_acct_cred_sign(uint8_t out[NPF_ACCT_CRED_LEN], int type, const npf_acct_cred *c, const uint8_t sk[64])
{
    out[0] = 1;
    npf_le64(out + 1, c->account);
    npf_le32(out + 9, c->gen);
    npf_le32(out + 13, c->kgen);
    memcpy(out + 17, c->key, 32);
    npf_sign2(out + 49, sk, acct_dom(type), strlen(acct_dom(type)), out, 49);
}

int npf_acct_cred_verify(const uint8_t *b, size_t len, int type, const uint8_t pub[32], npf_acct_cred *c)
{
    if (len != NPF_ACCT_CRED_LEN || b[0] != 1 || (type != NPF_TCERT && type != NPF_SUCC)
        || npf_verify2(b + 49, pub, acct_dom(type), strlen(acct_dom(type)), b, 49) != 0)
        return -1;
    c->account = npf_rd64(b + 1);
    c->gen = npf_rd32(b + 9);
    c->kgen = npf_rd32(b + 13);
    memcpy(c->key, b + 17, 32);
    return 0;
}

int npf_acct_succ_find(const uint8_t *entries, int n, uint64_t account, uint32_t gen, uint32_t kgen,
                       const uint8_t apk[32], npf_acct_cred *next)
{
    int i;
    for (i = 0; entries && i < n; i++) {
        const uint8_t *b = entries + (size_t)i * NPF_ACCT_CRED_LEN;
        /* (its fields first: only the one for the next generation is verified) */
        if (npf_rd64(b + 1) != account || npf_rd32(b + 9) != gen || npf_rd32(b + 13) != kgen + 1)
            continue;
        if (kgen != UINT32_MAX && npf_acct_cred_verify(b, NPF_ACCT_CRED_LEN, NPF_SUCC, apk, next) == 0)
            return i;
    }
    return -1;
}
