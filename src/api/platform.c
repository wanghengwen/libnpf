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


/* data (a JSON object) with the key proof of this connection added:
 * sign_pub and key_sig = Ed25519(sign key, "npf-client-key-v1" | Noise handshake hash) */
static int add_key_proof(npf_node *n, const char *data, char *out, size_t cap)
{
    uint8_t sig[64];
    char pub64[NPF_B64_LEN(32) + 1], sig64[NPF_B64_LEN(64) + 1];
    size_t l = strlen(data);
    int r;
    while (l && data[l - 1] != '}')
        l--;
    if (!l || !node_sig(n))
        return -1;
    npf_sign2(sig, n->id.sign_sk, "npf-client-key-v1", 17, npf_sig_hash(node_sig(n)), 64);
    pub64[npf_b64url_encode(n->id.sign_pub, 32, pub64)] = 0;
    sig64[npf_b64url_encode(sig, 64, sig64)] = 0;
    r = snprintf(out, cap, "%.*s%s\"sign_pub\":\"%s\",\"key_sig\":\"%s\"}", (int)(l - 1), data,
                 strchr(data, ':') ? "," : "", pub64, sig64);
    return r < 0 || (size_t)r >= cap ? -1 : 0;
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
    npf_t       *c;                 /* a request whose answer changes this terminal (verified) */
    int          login;             /* a login of this program's own (n->login_asked) */
} relay;

static void relay_done(npf_node *n, const npf_env *e, int ok, void *arg)
{
    relay *r = arg;
    if (r->login && n->login_asked > 0)
        n->login_asked--;
    if (r->c && e && ok)                    /* the recovery code taken, the trust reset: verified from now */
        npf_user_verified_set(r->c, 1);
    if (r->cb) {
        if (e) {
            char *t = malloc(e->j->len + 1);
            if (t) {
                memcpy(t, e->j->s, e->j->len);
                t[e->j->len] = 0;
            }
            r->cb(r->user, ok, t ? t : "{}");
            free(t);
        } else {
            r->cb(r->user, 0, NULL);
        }
    }
    free(r);
}

/* ---- by_login: the account's data here goes with the logout (userdata.c) ---- */

/* account_logout where the owner is the account logged in: the sessions to
 * its devices end and its data here goes (userdata.c), then, with a session
 * and the platform: account_logout, whose "account" event ends the session
 * here. Otherwise (offline, or a session the platform ended before): gone
 * here at once, and a node's owner is forgotten by the platform when it
 * hears of it (owner_reset, asked until answered), which ends there the
 * session this device held. The devices are told nothing: they list the
 * account, and the platform revokes this terminal. 1 taken (rc in *rc),
 * 0 nothing of an account here (the platform answers as ever). */
static void logout_later(npf_loop *loop, void *arg)
{
    relay *r = arg;
    (void)loop;
    if (r->cb)                              /* (never inside the request's own call) */
        r->cb(r->user, 1, "{\"v\":1,\"type\":\"account_logout\",\"status\":\"ok\",\"data\":{\"later\":true}}");
    free(r);
}

static int logout(npf_t *c, npf_reply_cb cb, void *user, int *rc)
{
    relay *r;
    if (!c->by_login || (!npf_user_session(c) && !c->lc.account && !npf_user_owner(c)))
        return 0;
    if (!(r = calloc(1, sizeof *r))) {
        *rc = NPF_ENOMEM;
        return 1;
    }
    r->cb = cb;
    r->user = user;
    *rc = NPF_OK;
    npf_user_wipe(c);
    if (c->node.online && c->node.account_id
        && npf_node_app_request(&c->node, "account_logout", NULL, relay_done, r) == 0) {
        /* a node's identity on a client's connection (a one-off run): the
         * platform has no node to take the owner from there; the node asks */
        if (c->callee && !c->node.cfg.callable)
            npf_callee_owner_reset(c->callee);
        return 1;
    }
    if (c->callee)
        npf_callee_owner_reset(c->callee);
    if (npf_user_session(c)) {
        npf_forget_account(c);
        npf_mods_account(c, 0);
    }
    npf_log("logged out here; the platform hears of it at the next login");
    if (!npf_timer_add(c->loop, 0, logout_later, r))
        logout_later(c->loop, r);
    return 1;
}

/* a request that logs in (its session makes the account this node's owner) */
static int logs_in(const char *type)
{
    static const char *const t[] = {"account_login", "account_register", "auth_finish", "password_reset_finish"};
    size_t i;
    for (i = 0; i < sizeof t / sizeof t[0]; i++)
        if (strcmp(type, t[i]) == 0)
            return 1;
    return 0;
}

/* data (a JSON object, NULL: {}) with member added before its end, in a
 * buffer of NPF_JSON_MAX_SIZE (wiped by the caller: passwords); NULL: bad */
static char *with_member(const char *data, const char *member)
{
    char *buf = malloc(NPF_JSON_MAX_SIZE);
    size_t l;
    int r;
    if (!data || !*data)
        data = "{}";
    for (l = strlen(data); l && data[l - 1] != '}'; l--)
        ;
    if (!buf || !l)
        return buf;
    r = snprintf(buf, NPF_JSON_MAX_SIZE, "%.*s%s%s}", (int)(l - 1), data, strchr(data, ':') ? "," : "", member);
    if (r < 0 || r >= NPF_JSON_MAX_SIZE) {
        npf_wipe_free(buf, NPF_JSON_MAX_SIZE);
        return NULL;
    }
    return buf;
}

int npf_plat_request(npf_t *c, const char *type, const char *data, int proof, npf_reply_cb cb, void *user, npf_out *err)
{
    char *buf = NULL, *taken = NULL;
    relay *r;
    int rc;
    /* any type the platform has (it takes from an application only its
     * platform requests: "app"); the reply's envelope holds 31 bytes */
    if (!*type || strlen(type) > 31) {
        npf_out_printf(err, "not a request type\n");
        return NPF_EINVAL;
    }
    if (strcmp(type, "account_logout") == 0 && logout(c, cb, user, &rc))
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
            if (!(taken = with_member(data, "\"takeover\":true"))) {
                npf_out_printf(err, "bad request data\n");
                return NPF_EINVAL;
            }
            data = taken;
        }
    }
    if (proof && (!(buf = malloc(NPF_JSON_MAX_SIZE))
                  || add_key_proof(&c->node, data && *data ? data : "{}", buf, NPF_JSON_MAX_SIZE) < 0)) {
        npf_wipe_free(buf, NPF_JSON_MAX_SIZE);
        npf_wipe_free(taken, NPF_JSON_MAX_SIZE);
        npf_out_printf(err, "bad request data\n");
        return NPF_EINVAL;
    }
    if (!(r = calloc(1, sizeof *r))) {
        npf_wipe_free(buf, NPF_JSON_MAX_SIZE);
        npf_wipe_free(taken, NPF_JSON_MAX_SIZE);
        return NPF_ENOMEM;
    }
    r->cb = cb;
    r->user = user;
    if (strcmp(type, "terminal_recover") == 0 || strcmp(type, "trust_reset") == 0)
        r->c = c;
    /* the account session it brings is taken (node_signal.c session_of): its
     * "account" event comes before the reply */
    r->login = logs_in(type) || strcmp(type, "hosted_login") == 0;
    rc = npf_node_app_request(&c->node, type, proof ? buf : data && *data ? data : NULL, relay_done, r);
    npf_wipe_free(buf, NPF_JSON_MAX_SIZE);  /* passwords */
    npf_wipe_free(taken, NPF_JSON_MAX_SIZE);
    if (rc == 0 && r->login)
        c->node.login_asked++;
    if (rc < 0) {
        free(r);
        npf_out_printf(err, "cannot send the request\n");
        return NPF_ESTATE;
    }
    return NPF_OK;
}
