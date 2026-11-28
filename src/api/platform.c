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


/* data (a JSON object) with the key proof of this connection added
 * (npf_acct_with): sign_pub and key_sig = Ed25519(sign key,
 * "npf-client-key-v1" | Noise handshake hash); NULL: bad, or no connection */
static char *with_key_proof(npf_node *n, const char *data)
{
    uint8_t sig[64];
    char pub64[NPF_B64_LEN(32) + 1], sig64[NPF_B64_LEN(64) + 1], member[200];
    if (!node_sig(n))
        return NULL;
    npf_sign2(sig, n->id.sign_sk, "npf-client-key-v1", 17, npf_sig_hash(node_sig(n)), 64);
    pub64[npf_b64url_encode(n->id.sign_pub, 32, pub64)] = 0;
    sig64[npf_b64url_encode(sig, 64, sig64)] = 0;
    snprintf(member, sizeof member, "\"sign_pub\":\"%s\",\"key_sig\":\"%s\"", pub64, sig64);
    return npf_acct_with(data, member);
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

/* ---- the application's requests (npf_request) ---- */

typedef struct relay {
    npf_reply_cb cb;
    void        *user;
    npf_t       *c;
    int          login;             /* a request that logs in (node.login_asked) */
    int          reg;               /* account_register: the account key made after it */
} relay;

static void relay_done(npf_node *n, const npf_env *e, int ok, void *arg)
{
    relay *r = arg;
    char *t = NULL;
    npf_acct_sess sess;
    if (r->login && n->login_asked > 0)
        n->login_asked--;
    /* a login's answer carries the session's state too (its "account" event came first) */
    if (r->login && e && ok && n->account_id && npf_acct_sess_parse(e->j, e->data, &sess) == 0) {
        n->sess = sess;
        npf_acct_session(r->c);
    }
    if (e && (t = malloc(e->j->len + 1))) {
        memcpy(t, e->j->s, e->j->len);
        t[e->j->len] = 0;
    }
    if (r->reg && e && ok && t)             /* (cb from there) */
        npf_acct_registered(r->c, t, r->cb, r->user);
    else if (r->cb)
        r->cb(r->user, e ? ok : 0, e ? (t ? t : "{}") : NULL);
    free(t);
    free(r);
}

/* an operation-numbered request's answer (acct.c) to the application */
static void op_done(npf_t *c, const npf_env *e, int ok, void *arg)
{
    relay *r = arg;
    (void)c;
    relay_done(&r->c->node, e, ok, r);
}

/* a request that logs in (its session makes the account this node's owner;
 * an account session begins only from one of these: device-account.md 0.5) */
static int logs_in(const char *type)
{
    static const char *const t[] = {"account_login", "account_register", "auth_finish", "password_reset_finish",
                                    "hosted_login"};
    size_t i;
    for (i = 0; i < sizeof t / sizeof t[0]; i++)
        if (strcmp(type, t[i]) == 0)
            return 1;
    return 0;
}

/* a request's data made here (npf_acct_with) goes, wiped: a password may be in it */
static void data_free(char *s)
{
    if (s)
        npf_wipe_free(s, strlen(s));
}

int npf_plat_request(npf_t *c, const char *type, const char *data, int proof, npf_reply_cb cb, void *user, npf_out *err)
{
    char *taken = NULL, *proved = NULL;
    relay *r;
    int rc;
    /* any type the platform has (it takes from an application only its
     * platform requests: "app"); the reply's envelope holds 31 bytes */
    if (!*type || strlen(type) > 31) {
        npf_out_printf(err, "not a request type\n");
        return NPF_EINVAL;
    }
    if (strcmp(type, "account_logout") == 0 && npf_acct_logout(c, cb, user, &rc, err))
        return rc;                          /* (offline too) */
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
    if (logs_in(type) && strcmp(type, "hosted_login") != 0 && c->node.acct_ver < 2) {
        /* a platform before device-account.md 0: its login makes the
         * account this computer's owner at once; nothing is sent (0.8) */
        npf_out_printf(err, "platform_mismatch: the platform's version does not match this program's: not logged in\n");
        return NPF_EUNAVAIL;
    }
    /* the primary's requests whose content is made here (primary.c) */
    if (strcmp(type, "recovery_set") == 0)
        return npf_prim_recovery_set(c, data, cb, user, err);
    if (strcmp(type, "trust_reset_preview") == 0)
        return npf_prim_preview(c, data, cb, user, err);
    if (strcmp(type, "trust_reset") == 0)
        return npf_prim_reset(c, data, cb, user, err);
    if (strcmp(type, "primary_set") == 0 || strcmp(type, "primary_offer") == 0 || strcmp(type, "primary_init") == 0) {
        npf_out_printf(err, "%s is the library's own (npf_primary_*, npf_terminal_approve)\n", type);
        return NPF_EINVAL;
    }
    if (npf_acct_op_type(type)) {           /* with an operation number (acct.c) */
        if (!(r = calloc(1, sizeof *r)))
            return NPF_ENOMEM;
        r->cb = cb;
        r->user = user;
        r->c = c;
        if ((rc = npf_acct_op(c, type, data, ACCT_OP_ONCE, op_done, r, err)) != NPF_OK)
            free(r);
        return rc;
    }
    if (c->by_login && logs_in(type)) {
        /* an owner reset this connection has yet to ask of the platform would
         * take the new owner with it (asked: it is there before this
         * request; a client's connection of the identity changes no owner) */
        if (c->callee && c->node.cfg.callable && c->callee->owner_reset_pending && !c->callee->owner_reset_asked) {
            npf_out_printf(err, "the logout before is not finished at the platform yet: try again in a moment\n");
            return NPF_EBUSY;
        }
        /* the session was lost, not left: the one who logs in now takes the
         * device (the same account: nothing changes), as its login page said */
        if (npf_user_locked(c) && !(data && strstr(data, "\"takeover\""))) {   /* (the page's own is sent as it is) */
            if (!(taken = npf_acct_with(data, "\"takeover\":true"))) {
                npf_out_printf(err, "bad request data\n");
                return NPF_EINVAL;
            }
            data = taken;
        }
    }
    if (proof && !(proved = with_key_proof(&c->node, data))) {
        npf_out_printf(err, "bad request data\n");
        rc = NPF_EINVAL;
    } else if (!(r = calloc(1, sizeof *r))) {
        rc = NPF_ENOMEM;
    } else {
        r->cb = cb;
        r->user = user;
        r->c = c;
        r->login = logs_in(type);
        r->reg = strcmp(type, "account_register") == 0;
        if (npf_node_app_request(&c->node, type, proof ? proved : data && *data ? data : NULL, relay_done, r) < 0) {
            free(r);
            npf_out_printf(err, "cannot send the request\n");
            rc = NPF_ESTATE;
        } else {
            c->node.login_asked += r->login;
            rc = NPF_OK;
        }
    }
    data_free(proved);
    data_free(taken);
    return rc;
}
