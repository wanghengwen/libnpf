/* libnpf: this terminal verified for its account with a device's pairing
 * password (npf_terminal_verify; docs/design/security.md 8.2,
 * docs/protocol/signaling.md "终端").
 *
 * A login proves the account's password. To stand for the account towards
 * its devices the terminal proves one thing more, here: that it knows the
 * pairing password of a device the account owns or administers.
 *
 *   terminal_verify_begin{device}     the platform's challenge and its
 *                                     credential for it (this key, that device)
 *   a pairing with the password,      the device checks both and signs its
 *     showing the credential          statement; the session carries nothing
 *   terminal_statement (the tunnel)   the statement
 *   terminal_verify{statement}        the platform checks it: verified
 *
 * The other ways (a code typed on a verified terminal, the recovery code,
 * a trust reset) are requests to the platform alone: npf_request. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf/cert.h"

#include "api_internal.h"

#define VERIFY_MS 40000         /* a verification, from its start to the platform's answer */

typedef struct npf_term npf_term;
struct npf_term {
    npf_t       *n;
    npf_timer   *t;
    npf_call    *call;          /* the pairing on its way; NULL: none (before, after) */
    uint64_t     number;
    char         password[NPF_PASSWORD_MAX + 1];
    npf_reply_cb cb;
    void        *user;
    int          asked;         /* terminal_statement asked in the tunnel */
};

static void term_stated(npf_call *call, const npf_env *e, int ok, void *arg);

/* over: cb once (reply: the platform's, or one made here with err), the call ended */
static void term_end(npf_term *v, int ok, const char *reply, const char *err, const char *message)
{
    npf_t *n = v->n;
    npf_call *call = v->call;
    npf_out o = {0};
    n->term = NULL;
    v->call = NULL;
    npf_timer_cancel(n->node.loop, v->t);
    npf_node_cancel_requests(&n->node, v);
    if (call) {
        npf_call_ctl_forget(call, term_stated, v);
        npf_call_end(call, "closed");
    }
    if (!reply) {
        npf_out_jobj(&o);
        npf_out_kint(&o, "v", 1);
        npf_out_kstr(&o, "type", "terminal_verify");
        npf_out_kstr(&o, "status", ok ? "ok" : "error");
        if (!ok) {
            npf_out_kstr(&o, "error", err);
            npf_out_kstr(&o, "message", message ? message : "");
        }
        npf_out_jkey(&o, "data");
        npf_out_jobj(&o);
        npf_out_jend(&o);
        npf_out_jend(&o);
        reply = o.failed ? "{}" : o.p;
    }
    if (!ok)
        npf_logw("terminal verification with %llu failed: %s%s%s", (unsigned long long)v->number, err ? err : "refused",
                 message ? ": " : "", message ? message : "");
    if (v->cb)
        v->cb(v->user, ok, reply);
    npf_out_free(&o);
    npf_wipe_free(v, sizeof *v);
}

static void term_timeout(npf_loop *loop, void *arg)
{
    npf_term *v = arg;
    (void)loop;
    v->t = NULL;
    term_end(v, 0, NULL, "timeout", "the device or the platform did not answer in time");
}

/* the platform's verdict on the statement */
static void term_verified(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_term *v = arg;
    char *t = NULL;
    if (!e) {
        term_end(v, 0, NULL, "offline", "the connection to the platform was lost");
        return;
    }
    if (ok) {
        npf_log("this terminal is verified for the account (with %llu's password)", (unsigned long long)v->number);
        npf_user_verified_set(v->n, 1);
    }
    if ((t = malloc(e->j->len + 1))) {
        memcpy(t, e->j->s, e->j->len);
        t[e->j->len] = 0;
    }
    (void)node;
    term_end(v, ok, t, e->error, NULL);
    free(t);
}

/* the device's statement came through the tunnel: to the platform */
static void term_stated(npf_call *call, const npf_env *e, int ok, void *arg)
{
    npf_term *v = arg;
    uint8_t st[NPF_STATEMENT_LEN];
    char b[NPF_B64_LEN(NPF_STATEMENT_LEN) + 1], data[NPF_B64_LEN(NPF_STATEMENT_LEN) + 32];
    if (!e || !ok || npf_json_get_b64(e->j, e->data, "statement", st, sizeof st) != NPF_STATEMENT_LEN) {
        /* (e NULL: the session ended first: term_call_state says why) */
        if (e)
            term_end(v, 0, NULL, ok ? "bad_reply" : e->error, "the device gave no statement");
        return;
    }
    v->call = NULL;                         /* the session's work is done */
    npf_call_end(call, "closed");
    b[npf_b64url_encode(st, sizeof st, b)] = 0;
    snprintf(data, sizeof data, "{\"statement\":\"%s\"}", b);
    if (npf_node_app_request(&v->n->node, "terminal_verify", data, term_verified, v) < 0)
        term_end(v, 0, NULL, "offline", "not connected to the platform");
}

/* the challenge and the credential came: the pairing that shows it */
static void term_begun(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_term *v = arg;
    uint8_t grant[NPF_GRANT_MAX];
    int gl;
    if (!e || !ok) {
        const char *err = e ? e->error : "offline";
        term_end(v, 0, NULL, err, !e ? "the connection to the platform was lost"
                 : strcmp(err, "unavailable") == 0
                 ? "this account is neither the owner nor an admin of that device (or the device is itself waiting "
                   "to be verified): its password cannot verify this terminal"
                 : NULL);
        return;
    }
    if ((gl = npf_json_get_b64(e->j, e->data, "grant", grant, sizeof grant)) <= 0
        || !(v->call = npf_call_start(node, v->number, v->password, NULL, grant, (size_t)gl)))
        term_end(v, 0, NULL, "internal_error", "the pairing with the device could not start");
    npf_wipe(grant, sizeof grant);
}

int npf_term_call_state(npf_t *n, npf_call *call, int st, const char *why)
{
    npf_term *v = n->term;
    if (!v || v->call != call)
        return 0;
    if (st == NPF_CALL_ESTABLISHED && !v->asked) {
        v->asked = 1;
        if (npf_call_ctl_request(call, "terminal_statement", NULL, term_stated, v) < 0)
            term_end(v, 0, NULL, "internal_error", "the request to the device could not be sent");
    } else if (st == NPF_CALL_CLOSED) {
        v->call = NULL;
        npf_call_ctl_forget(call, term_stated, v);
        /* the device refused: the password (auth_failed, locked), or the
         * account there (forbidden); or it was not reached */
        why = why && *why ? why : "closed";
        term_end(v, 0, NULL, strcmp(why, "auth_failed") == 0 ? "wrong_password" : why,
                 strcmp(why, "auth_failed") == 0 ? "the device did not accept the password"
                 : strcmp(why, "locked") == 0 ? "the device's pairing is locked after wrong passwords: try later"
                 : strcmp(why, "forbidden") == 0 ? "the device does not list this account as its owner or an admin"
                 : "the session to the device ended before it answered");
    }
    return 1;
}

int npf_term_call(npf_t *n, npf_call *call)
{
    return n->term && n->term->call == call;
}

int npf_term_verifying(npf_t *n, uint64_t number)
{
    return n->term && n->term->call && n->term->number == number;
}

int npf_term_verify(npf_t *n, uint64_t number, const char *password, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_term *v;
    char data[64];
    if (!password || !*password || strlen(password) > NPF_PASSWORD_MAX || npf_share_parse(password, NULL, NULL) == 0) {
        npf_out_printf(err, "a device's pairing password is needed (not a share code)\n");
        return NPF_EINVAL;
    }
    if (!n->node.account_id) {
        npf_out_printf(err, "need_account: log in to an account first\n");
        return NPF_EACCOUNT;
    }
    if (!n->node.online || !npf_node_udp_ready(&n->node)) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    if (n->term) {
        npf_out_printf(err, "a verification is in progress\n");
        return NPF_EBUSY;
    }
    if (!(v = calloc(1, sizeof *v)))
        return NPF_ENOMEM;
    v->n = n;
    v->number = number;
    v->cb = cb;
    v->user = user;
    snprintf(v->password, sizeof v->password, "%s", password);
    snprintf(data, sizeof data, "{\"device\":\"%llu\"}", (unsigned long long)number);
    if (npf_node_app_request(&n->node, "terminal_verify_begin", data, term_begun, v) < 0) {
        npf_wipe_free(v, sizeof *v);
        npf_out_printf(err, "cannot send the request\n");
        return NPF_ESTATE;
    }
    n->term = v;
    v->t = npf_timer_add(n->node.loop, VERIFY_MS, term_timeout, v);
    return NPF_OK;
}

void npf_term_free(npf_t *n)
{
    npf_term *v = n->term;
    n->term = NULL;
    if (!v)
        return;
    if (n->loop)
        npf_timer_cancel(n->loop, v->t);
    npf_wipe_free(v, sizeof *v);
}
