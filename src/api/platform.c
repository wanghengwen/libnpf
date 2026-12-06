/* libnpf: requests to the platform (npf_request). Replies come back through
 * the caller's callback on the library thread. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/text.h"
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"


char *npf_json_with(const char *data, const char *member)
{
    npf_json j;
    size_t end, at, l = strlen(member);
    char *buf;
    int some;
    if (!data || !*data)
        data = "{}";
    if ((end = strlen(data)) >= NPF_JSON_MAX_SIZE || npf_json_parse_big(&j, data, end) < 0)
        return NULL;
    end = j.tok[0].type == NPF_JT_OBJECT ? (size_t)j.tok[0].end : 0;
    some = j.tok[0].size > 0;
    npf_json_free(&j);
    if (!end || end + l + 2 > NPF_JSON_MAX_SIZE || !(buf = malloc(end + l + 2)))    /* (a comma, the NUL) */
        return NULL;
    at = end - 1;                           /* its '}' */
    memcpy(buf, data, at);
    if (some)
        buf[at++] = ',';
    memcpy(buf + at, member, l);
    memcpy(buf + at + l, "}", 2);
    return buf;
}

/* sign_pub and key_sig = Ed25519(sign key, "npf-client-key-v1" | Noise
 * handshake hash) */
char *npf_plat_key_proof(npf_node *n, const char *data)
{
    uint8_t sig[64];
    char pub64[NPF_B64_LEN(32) + 1], sig64[NPF_B64_LEN(64) + 1], member[200];
    if (!node_sig(n))
        return NULL;
    npf_sign2(sig, n->id.sign_sk, "npf-client-key-v1", 17, npf_sig_hash(node_sig(n)), 64);
    pub64[npf_b64url_encode(n->id.sign_pub, 32, pub64)] = 0;
    sig64[npf_b64url_encode(sig, 64, sig64)] = 0;
    snprintf(member, sizeof member, "\"sign_pub\":\"%s\",\"key_sig\":\"%s\"", pub64, sig64);
    return npf_json_with(data, member);
}

/* data of a relayed request: one JSON object, nothing after it */
static int json_object_ok(const char *data)
{
    npf_jtok *tok = malloc(NPF_JSON_MAX_TOKENS * sizeof *tok);
    npf_json j;
    int ok;
    if (!tok)
        return 0;
    ok = npf_json_parse(&j, data, strlen(data), tok, NPF_JSON_MAX_TOKENS) == 0 && tok[0].type == NPF_JT_OBJECT;
    free(tok);
    return ok;
}

/* ---- the application's requests (npf_request): any type the platform has
 * (it takes from an application only its platform requests: "app"). The
 * library knows none of their names: the requests that log in and out are
 * npf_account_login's and npf_account_logout's (session.c) ---- */

void npf_plat_relay(npf_reply_cb cb, void *user, const npf_env *e, int ok)
{
    char *t;
    if (!cb)
        return;
    if (!e) {
        cb(user, 0, NULL);
        return;
    }
    if ((t = malloc(e->j->len + 1))) {
        memcpy(t, e->j->s, e->j->len);
        t[e->j->len] = 0;
    }
    cb(user, ok, t ? t : "{}");
    free(t);
}

typedef struct relay {
    npf_reply_cb cb;
    void        *user;
} relay;

static void relay_done(npf_node *n, const npf_env *e, int ok, void *arg)
{
    relay *r = arg;
    (void)n;
    npf_plat_relay(r->cb, r->user, e, ok);
    free(r);
}

int npf_plat_request(npf_t *c, const char *type, const char *data, int proof, npf_reply_cb cb, void *user, npf_out *err)
{
    char *proved = NULL;
    relay *r;
    int rc;
    if (!*type || strlen(type) > 31) {      /* (the reply's envelope holds 31 bytes) */
        npf_out_printf(err, "not a request type\n");
        return NPF_EINVAL;
    }
    if (!c->node.online) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    if (data && *data && !json_object_ok(data)) {
        /* sent as it is inside the envelope: the server would drop the
         * whole signaling connection over it (and every request in flight) */
        npf_out_printf(err, "bad request data (not a JSON object)\n");
        return NPF_EINVAL;
    }
    if (proof && !(proved = npf_plat_key_proof(&c->node, data))) {
        npf_out_printf(err, "bad request data\n");
        rc = NPF_EINVAL;
    } else if (!(r = calloc(1, sizeof *r))) {
        rc = NPF_ENOMEM;
    } else {
        r->cb = cb;
        r->user = user;
        if (npf_node_app_request(&c->node, type, proof ? proved : data && *data ? data : NULL, relay_done, r) < 0) {
            free(r);
            npf_out_printf(err, "cannot send the request\n");
            rc = NPF_ESTATE;
        } else {
            rc = NPF_OK;
        }
    }
    if (proved)                             /* (a password may be in it) */
        npf_wipe_free(proved, strlen(proved));
    return rc;
}
