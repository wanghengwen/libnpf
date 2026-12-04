/* libnpf: the devices' certificate chains grant_get gave, kept for the
 * calls after it (docs/design/call-grant.md 4.1).
 *
 * A session of the account starts with the platform's grant. The terminal
 * need not ask for it first: it sends the call to the device's certified
 * key and the platform signs the grant to the call.
 * The key comes from the chain kept here, checked again before each use as
 * grant_get's is (the roots now, the node's time, the leaf number's node
 * certificate): an expired chain or a root taken away sends the next
 * session back to grant_get. The chain is no leave to call: the platform
 * still decides each call, the device still checks the grant.
 *
 * callee-certs.json beside local.json: {"account": "N", "certs": [{"n":
 * "NUMBER", "c": "CHAIN"}, ...]}, the oldest first; at most CERTS_MAX, the
 * oldest goes. Another account's (a login of another) is dropped whole; a
 * logout removes the file (npf_peers_certs_wipe). Written only when one
 * is added or removed. */
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf/conf.h"
#include "npf/json.h"
#include "npf/log.h"
#include "peers_internal.h"

#define CERTS_MAX  128
#define CHAIN_MAX  1024             /* two certificates, NPF_CERT_MAX each */
#define CERTS_FILE "callee-certs.json"

typedef struct {
    uint64_t number;
    uint16_t len;
    uint8_t  chain[CHAIN_MAX];
} cert_ent;

struct peers_certs {
    uint64_t account;               /* whose (0: nobody's yet) */
    int      n;
    cert_ent e[CERTS_MAX];          /* the oldest first */
    char     path[1100];            /* "" no file: no local.json */
};

static void certs_path(const npf_peers *ps, char *out, size_t cap)
{
    const char *s, *slash = NULL;
    out[0] = 0;
    if (!ps->lc || !ps->lc->path[0])
        return;
    for (s = ps->lc->path; *s; s++)
        if (*s == '/' || *s == '\\')
            slash = s;
    if (slash)
        snprintf(out, cap, "%.*s%s", (int)(slash - ps->lc->path + 1), ps->lc->path, CERTS_FILE);
    else
        snprintf(out, cap, "%s", CERTS_FILE);
}

static void certs_load(struct peers_certs *k)
{
    char *s = NULL, num[24];
    long len;
    npf_json j;
    uint64_t a;
    int arr, i, t, cl;
    if (!k->path[0] || (len = npf_file_read(k->path, &s)) < 0)
        return;
    if (npf_json_parse_big(&j, s, (size_t)len) == 0) {
        if (npf_json_get_str(&j, 0, "account", num, sizeof num) > 0)
            k->account = strtoull(num, NULL, 10);
        arr = npf_json_get(&j, 0, "certs");
        for (i = 0; k->n < CERTS_MAX && (t = npf_json_item(&j, arr, i)) >= 0; i++) {
            cert_ent *e = &k->e[k->n];
            if (npf_json_get_str(&j, t, "n", num, sizeof num) <= 0 || !(a = strtoull(num, NULL, 10))
                || (cl = npf_json_get_b64(&j, t, "c", e->chain, sizeof e->chain)) <= 0)
                continue;
            e->number = a;
            e->len = (uint16_t)cl;
            k->n++;
        }
    }
    npf_json_free(&j);
    free(s);
}

static void certs_save(struct peers_certs *k)
{
    npf_out o = {0};
    char num[24];
    int i;
    if (!k->path[0])
        return;
    npf_out_jobj(&o);
    snprintf(num, sizeof num, "%llu", (unsigned long long)k->account);
    npf_out_kstr(&o, "account", num);
    npf_out_jkey(&o, "certs");
    npf_out_jarr(&o);
    for (i = 0; i < k->n; i++) {
        npf_out_jobj(&o);
        snprintf(num, sizeof num, "%llu", (unsigned long long)k->e[i].number);
        npf_out_kstr(&o, "n", num);
        npf_out_kb64(&o, "c", k->e[i].chain, k->e[i].len);
        npf_out_jend(&o);
    }
    npf_out_jend(&o);
    npf_out_jend(&o);
    if (o.failed || npf_file_write(k->path, o.p, o.len, 0600) < 0)
        npf_logw("cannot write %s", k->path);
    npf_out_free(&o);
}

/* the account's table: loaded the first time; another account's dropped */
static struct peers_certs *certs_of(npf_peers *ps)
{
    struct peers_certs *k = ps->certs;
    uint64_t acct = ps->n->account_id;
    if (!acct)
        return NULL;
    if (!k) {
        if (!(k = ps->certs = calloc(1, sizeof *k)))
            return NULL;
        certs_path(ps, k->path, sizeof k->path);
        certs_load(k);
    }
    if (k->account != acct) {
        k->n = 0;
        k->account = acct;
        if (k->path[0])
            npf_remove(k->path);
    }
    return k;
}

static int find(const struct peers_certs *k, uint64_t number)
{
    int i;
    for (i = 0; i < k->n; i++)
        if (k->e[i].number == number)
            return i;
    return -1;
}

static void del_at(struct peers_certs *k, int i)
{
    memmove(&k->e[i], &k->e[i + 1], (size_t)(k->n - i - 1) * sizeof k->e[0]);
    k->n--;
}

int peers_cert_key(npf_peers *ps, uint64_t number, uint8_t dh_pub[32])
{
    struct peers_certs *k = certs_of(ps);
    int i;
    if (!k || (i = find(k, number)) < 0)
        return -1;
    if (npf_call_cert_key(ps->n, number, k->e[i].chain, k->e[i].len, dh_pub) == 0)
        return 0;
    npf_log("the certificate kept for %llu no longer verifies: the platform's again", (unsigned long long)number);
    del_at(k, i);
    certs_save(k);
    return -1;
}

void peers_cert_put(npf_peers *ps, uint64_t number, const uint8_t *chain, size_t len)
{
    struct peers_certs *k = certs_of(ps);
    int i;
    if (!k || len == 0 || len > CHAIN_MAX)
        return;
    if ((i = find(k, number)) >= 0) {
        if (k->e[i].len == len && memcmp(k->e[i].chain, chain, len) == 0)
            return;                         /* (nothing new: not written) */
        del_at(k, i);
    }
    if (k->n == CERTS_MAX)
        del_at(k, 0);
    k->e[k->n].number = number;
    k->e[k->n].len = (uint16_t)len;
    memcpy(k->e[k->n].chain, chain, len);
    k->n++;
    certs_save(k);
}

void peers_cert_drop(npf_peers *ps, uint64_t number)
{
    struct peers_certs *k = certs_of(ps);
    int i;
    if (k && (i = find(k, number)) >= 0) {
        del_at(k, i);
        certs_save(k);
    }
}

void npf_peers_certs_wipe(npf_peers *ps)
{
    char path[1100];
    if (!ps)
        return;
    if (ps->certs)
        ps->certs->n = 0, ps->certs->account = 0;
    certs_path(ps, path, sizeof path);
    if (path[0])
        npf_remove(path);
}

void peers_certs_free(npf_peers *ps)
{
    free(ps->certs);
    ps->certs = NULL;
}
