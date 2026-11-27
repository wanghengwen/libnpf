/* libnpf: a new terminal approved by the account's primary (docs/design/
 * device-account.md 0.4), the channel (npf/approve.h) carried by the
 * platform's terminal_msg, one run at a time per instance:
 *
 *   T (the new one)                          P (the primary)
 *   npf_terminal_code: six digits made here,
 *   terminal_wait -> {req, expires}; shown
 *                                            npf_terminal_approve(T, digits):
 *                                            terminal_list -> T's dh_pub, req
 *                                            (or its answer kept: below)
 *                    <-- 1  Ya
 *   answered once per digits; a stand-by
 *   account key (in memory: a transfer's)
 *                    2  Yb, standby -->
 *                                            opened: T knows the digits (else
 *                                            a failure: nothing was signed)
 *                    <-- 3  tcert, apk, generation
 *   kept, not enabled (acct.c's wait)
 *                    4  confirmation -->
 *                                            terminal_approve{id, req, tcert, op}
 *   enabled when the platform shows the
 *   same tcert by this record (its
 *   approved_req: req): its "account"
 *   event, or account_get every few
 *   seconds until the record expires
 *
 * Either side: 30 s without the next message is a failure, counted for the
 * back-off (acct.c: 1 min, doubling, to 24 h); T's digits and record are
 * void then, P runs a record (req) once.
 *
 * A transfer of the primary role (0.6): P first asks the platform for the
 * right (primary_offer{to, req, password or code}: 10 minutes, bound to
 * T's login; a second try with new digits within them needs no password),
 * then the same channel: message 3 of type 2 carries the succ P signed for
 * the stand-by key of message 2. T keeps that key and the succ (primary.c)
 * before message 4 goes, then commits the succession itself (primary_set);
 * P submits nothing, and stays the primary until it follows the new
 * generation (acct.c).
 *
 * P's terminal_list before message 1 (a round trip: the platform may be
 * 1 s away) is skipped when an answer seen a moment before still holds:
 * the console module reads the list at every event "terminal" or
 * "account" (its popup) and gives the answer back (npf_term_list_seen).
 * It holds only while nothing came since its request went: tl_gen moves
 * at every event "terminal" or "account", login and loss of the
 * connection (npf_term_list_void), and an answer to a request that went
 * before such a move is not kept. The race: T shows new digits
 * (terminal_wait: a new req) after the platform read the list; its event
 * "terminal" is sent once that commit took, so after the read, so after
 * the request went: it comes before the answer (the answer not kept) or
 * after it (the answer void). The digits reach the user on T with
 * terminal_wait's answer, sent as that event is: typed here only after it,
 * unless P's connection lags a whole typing behind (then message 1 carries
 * the req before, T does not answer it, the run times out as with digits
 * mistyped). The req's own expiry is checked too; dh_pub is checked
 * against the id, and the platform checks req again at terminal_approve,
 * as for a list read now. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

#define STEP_MS 30000                       /* the next message, at most */
#define SHOWN_MAX_S 600                     /* T: digits shown at most, whatever expiry the platform names (its record: 5 minutes) */
#define POLL_MS 3000                        /* T: account_get while the platform has not shown the tcert */

enum { R_SHOWING = 1, R_ANSWERED, R_CONFIRMED, R_LISTING, R_SENT1, R_SENT3, R_SUBMITTED, R_OFFERING };

typedef struct npf_apr {
    npf_t       *n;
    uint64_t     account;                   /* the session's it began in */
    int          role;                      /* NPF_APPROVE_T, _P */
    int          st;                        /* R_* */
    npf_approve  ch;
    char         digits[NPF_APPROVE_DIGITS + 1];
    uint8_t      req[16];
    int64_t      expires;                   /* T: the record's, Unix s */
    char         peer[24];                  /* the other terminal's id */
    uint8_t      peer_dh[32];
    uint8_t      tcert[NPF_ACCT_CRED_LEN];  /* P: the one in message 3 */
    int          transfer;                  /* P: message 3 is the succ (type 2) */
    char        *auth;                      /* P: primary_offer's password or code (JSON members), wiped */
    uint8_t      seed[32];                  /* T: the stand-by key's seed, until message 3 */
    npf_timer   *t;
    npf_reply_cb cb;                        /* the caller's, once */
    void        *user;
} npf_apr;

static const char *const st_names[] = {"", "showing", "answered", "confirmed", "listing", "asked", "signed", "submitted",
                                       "offering"};

static int64_t now_unix(npf_t *n)
{
    return npf_node_time(&n->node) / 1000;
}

/* (err may be the platform's word, an answer's error: written as a JSON string, escaped) */
static void emit(npf_t *n, int role, const char *state, const char *err)
{
    npf_out o = {0};
    npf_out_jobj(&o);
    npf_out_kstr(&o, "role", role == NPF_APPROVE_T ? "new" : "primary");
    npf_out_kstr(&o, "state", state);
    if (err)
        npf_out_kstr(&o, "error", err);
    npf_out_jend(&o);
    if (!o.failed && o.p)
        npf_emit(n, "approval", "%s", o.p);
    npf_out_free(&o);
}

/* a reply of npf_reply_cb's form made here */
static void answer(npf_apr *r, const char *type, int ok, const char *err, const char *msg, const char *data)
{
    npf_out o = {.secret = 1};
    npf_reply_cb cb = r->cb;
    r->cb = NULL;
    if (!cb)
        return;
    npf_out_jobj(&o);
    npf_out_kint(&o, "v", 1);
    npf_out_kstr(&o, "type", type);
    npf_out_kstr(&o, "status", ok ? "ok" : "error");
    if (!ok) {
        npf_out_kstr(&o, "error", err);
        npf_out_kstr(&o, "message", msg ? msg : "");
    }
    npf_out_jkey(&o, "data");
    npf_out_jraw(&o, data ? data : "{}");
    npf_out_jend(&o);
    cb(r->user, ok, o.failed ? "{}" : o.p);
    npf_out_free(&o);
}

/* a run's memory goes, wiped: the channel's secrets, a transfer's password or code (auth) */
static void apr_free(npf_apr *r)
{
    npf_approve_wipe(&r->ch);
    if (r->auth)
        npf_wipe_free(r->auth, strlen(r->auth));
    npf_wipe_free(r, sizeof *r);
}

/* the run is over: told once, its secrets wiped */
static void over(npf_apr *r, const char *err, const char *msg)
{
    npf_t *n = r->n;
    if (n->apr == r)
        n->apr = NULL;
    npf_timer_cancel(n->loop, r->t);
    npf_node_cancel_requests(&n->node, r);
    if (n->acct && n->acct->op_arg == r) {  /* a submitted approval: its answer comes to nobody */
        n->acct->op_fn = NULL;
        n->acct->op_arg = NULL;
    }
    if (err)
        npf_logw("approval (%s): %s%s%s", r->role == NPF_APPROVE_T ? "this terminal" : "as the primary", err,
                 msg ? ": " : "", msg ? msg : "");
    /* (the status says it, npf_term_status; a run replaced or ended by a logout is no failure:
     * a login again shows new digits by itself) */
    if (r->role == NPF_APPROVE_T && err && strcmp(err, "replaced") != 0 && strcmp(err, "logged_out") != 0) {
        n->apr_end_account = r->account;
        snprintf(n->apr_end_err, sizeof n->apr_end_err, "%s", err);
    }
    emit(n, r->role, err ? "failed" : "done", err);
    answer(r, r->role == NPF_APPROVE_T ? "terminal_code" : "terminal_approve", !err, err, msg, NULL);
    apr_free(r);
}

/* a failure of the channel: counted for the back-off, the run over */
static void failed(npf_apr *r, const char *err, const char *msg)
{
    npf_acct_fail(r->n, r->role == NPF_APPROVE_T ? ACCT_T : ACCT_P, 1);
    over(r, err, msg);
}

static void step_timeout(npf_loop *loop, void *arg)
{
    npf_apr *r = arg;
    (void)loop;
    r->t = NULL;
    if (r->st == R_SHOWING)
        over(r, "expired", "the digits expired (5 minutes): show new ones");
    else
        failed(r, "timeout", r->role == NPF_APPROVE_T ? "the primary did not finish in 30 s: show new digits"
                                                      : "the new terminal did not answer in 30 s: ask it to show new digits");
}

static void arm(npf_apr *r, int64_t ms, npf_timer_fn fn)
{
    npf_timer_cancel(r->n->loop, r->t);
    r->t = npf_timer_add(r->n->loop, ms, fn, r);
}

static void msg_sent(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_apr *r = arg;
    (void)node;
    if (e && !ok && r->role == NPF_APPROVE_P)   /* (T waits: its timer says) */
        over(r, e->error, "the platform did not pass the message on");
}

static int send_msg(npf_apr *r, const uint8_t *m, size_t len)
{
    char b[NPF_B64_LEN(NPF_APPROVE_MSG_MAX) + 1], data[sizeof b + 64];
    b[npf_b64url_encode(m, len, b)] = 0;
    snprintf(data, sizeof data, "{\"to\":\"%s\",\"data\":\"%s\"}", r->peer, b);
    return npf_acct_send(r->n, "terminal_msg", data, msg_sent, r);
}

static uint64_t self_id(npf_t *n)
{
    return npf_fp(n->node.id.dh_pub);
}

/* the checks both sides make first: NPF_OK, else the reason in err */
static int can_run(npf_t *n, int side, npf_out *err)
{
    int64_t wait;
    if (!n->acct || !n->node.account_id || !n->node.sess.has) {
        npf_out_printf(err, "need_account: log in to an account first\n");
        return NPF_EACCOUNT;
    }
    if (!n->node.online) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    /* the primary asks nobody (a console that took it for a terminal not
     * approved, before its session's word was taken, would put a wait of
     * its own at the platform: the 0.9.20 report) */
    if (side == ACCT_T && npf_acct_primary(n)) {
        npf_out_printf(err, "primary: this terminal is the account's primary: it approves the others, none approves it\n");
        return NPF_EFORBIDDEN;
    }
    if ((wait = npf_acct_backoff(n, side)) > 0) {
        npf_out_printf(err, "backoff: wrong digits or unfinished approvals before: try again in %lld s\n",
                       (long long)wait);
        return NPF_EBUSY;
    }
    if (n->apr && n->apr->role != (side == ACCT_T ? NPF_APPROVE_T : NPF_APPROVE_P)) {
        npf_out_printf(err, "busy: an approval is on its way\n");
        return NPF_EBUSY;
    }
    return NPF_OK;
}

/* ---- T ---- */

static void t_poll(npf_loop *loop, void *arg)
{
    npf_apr *r = arg;
    npf_t *n = r->n;
    (void)loop;
    r->t = NULL;
    if (npf_acct_wait_took(n, r->req)) {
        npf_log("approved for account %llu", (unsigned long long)n->node.account_id);
        over(r, NULL, NULL);
        return;
    }
    if (npf_node_time(&n->node) / 1000 >= r->expires) {
        over(r, "expired", "the platform did not show the primary's approval before the digits expired: show new ones");
        return;
    }
    npf_account_info(n);                    /* the platform's tcert (account_get): acct.c enables it */
    arm(r, POLL_MS, t_poll);
}

static void t_waited(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_apr *r = arg;
    npf_reply_cb cb;
    char data[160], id[24];
    int64_t exp = 0, now;
    (void)node;
    if (!e || !ok || npf_json_get_b64(e->j, e->data, "req", r->req, 16) != 16
        || npf_json_get_int(e->j, e->data, "expires", 0, INT64_MAX, &exp) < 0) {
        over(r, e ? (ok ? "bad_reply" : e->error) : "offline", e ? e->message : "the connection to the platform was lost");
        return;
    }
    r->expires = exp;
    r->st = R_SHOWING;
    snprintf(id, sizeof id, "%llu", (unsigned long long)self_id(r->n));
    snprintf(data, sizeof data, "{\"digits\":\"%s\",\"id\":\"%s\",\"expires\":%lld}", r->digits, id, (long long)exp);
    now = now_unix(r->n);                   /* (expires is the platform's word: no arithmetic on it as it came) */
    arm(r, (exp > now + SHOWN_MAX_S ? SHOWN_MAX_S : exp > now ? exp - now : 0) * 1000, step_timeout);
    emit(r->n, NPF_APPROVE_T, "showing", NULL);
    cb = r->cb;
    answer(r, "terminal_code", 1, NULL, NULL, data);
    r->cb = cb;                             /* (its end comes too) */
}

int npf_term_code(npf_t *n, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_apr *r;
    int rc = can_run(n, ACCT_T, err);
    if (rc != NPF_OK)
        return rc;
    if (n->apr)                             /* new digits void the ones before */
        over(n->apr, "replaced", "new digits were shown");
    if (!(r = calloc(1, sizeof *r)))
        return NPF_ENOMEM;
    r->n = n;
    r->account = n->node.account_id;
    r->role = NPF_APPROVE_T;
    r->cb = cb;
    r->user = user;
    npf_approve_digits_new(r->digits);
    if (npf_acct_send(n, "terminal_wait", "{}", t_waited, r) < 0) {
        apr_free(r);
        npf_out_printf(err, "cannot send the request\n");
        return NPF_ESTATE;
    }
    n->apr = r;
    n->apr_end_account = 0;                 /* (the failure before is no longer the status') */
    arm(r, STEP_MS, step_timeout);          /* (until terminal_wait answers) */
    return NPF_OK;
}

static void t_msg(npf_apr *r, int seq, const uint8_t *m, size_t len, const char *from, const uint8_t from_dh[32])
{
    npf_t *n = r->n;
    uint8_t out[NPF_APPROVE_MSG_MAX], sk[64], pub[32];
    size_t ol;
    npf_approve_grant g;
    int rc;
    if (seq == 1 && r->st == R_SHOWING) {
        /* answered once: the stand-by key in memory, kept only when message 3 is a transfer's */
        npf_random(r->seed, sizeof r->seed);
        npf_acct_key(sk, pub, r->seed);
        npf_wipe(sk, sizeof sk);
        if (npf_approve_t_answer(&r->ch, r->digits, n->node.account_id, from_dh, n->node.id.dh_pub, r->req, pub, NULL,
                                 m, len, out, &ol) < 0)
            return;                         /* not message 1 of this record */
        snprintf(r->peer, sizeof r->peer, "%s", from);
        memcpy(r->peer_dh, from_dh, 32);
        npf_wipe(r->digits, sizeof r->digits);  /* one answer per digits */
        r->st = R_ANSWERED;
        arm(r, STEP_MS, step_timeout);
        emit(n, NPF_APPROVE_T, "answered", NULL);
        send_msg(r, out, ol);
        return;
    }
    if (seq != 3 || r->st != R_ANSWERED || strcmp(from, r->peer) != 0
        || npf_approve_t_open3(&r->ch, m, len, &g, out, &ol) < 0)
        return;                             /* (not the one that knew the digits: the timer runs on) */
    if (g.type == NPF_APPROVE_SUCC) {
        /* the primary role: the key and succ kept before message 4 goes */
        if ((rc = npf_prim_transfer_in(n, r->seed, &g)) < 0) {
            npf_wipe(r->seed, sizeof r->seed);
            if (rc == -2)
                over(r, "not_saved", "this terminal's state cannot be written (a full disk?): not confirmed; "
                                     "show new digits once it can");
            else
                failed(r, "bad_credential", "the primary's succession is not one to this terminal's stand-by key");
            return;
        }
        npf_wipe(r->seed, sizeof r->seed);
        npf_acct_fail(n, ACCT_T, 0);
        send_msg(r, out, ol);
        emit(n, NPF_APPROVE_T, "confirmed", NULL);
        answer(r, "terminal_code", 1, NULL, NULL, "{\"transfer\":true}");
        over(r, NULL, NULL);
        return;
    }
    npf_wipe(r->seed, sizeof r->seed);
    if ((rc = npf_acct_wait_set(n, &g, r->req, r->expires)) < 0) {
        if (rc == -2)                       /* (not the primary's doing: no back-off) */
            over(r, "not_saved", "this terminal's state cannot be written (a full disk?): not confirmed; "
                                 "show new digits once it can");
        else
            failed(r, "bad_credential", "the primary's credential is not one for this terminal");
        return;
    }
    npf_acct_fail(n, ACCT_T, 0);
    r->st = R_CONFIRMED;
    send_msg(r, out, ol);
    emit(n, NPF_APPROVE_T, "confirmed", NULL);
    npf_acct_session(n);                    /* (the platform may have it already: the run is over then) */
    if (r == n->apr)
        arm(r, POLL_MS, t_poll);
}

/* ---- P ---- */

static void p_submitted(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_apr *r = arg;
    char data[96];
    (void)n;
    if (!e) {
        over(r, "pending", "the platform's answer did not come: the approval is sent again as it is");
        return;
    }
    if (ok) {
        snprintf(data, sizeof data, "{\"id\":\"%s\"}", r->peer);
        npf_log("approved terminal %s", r->peer);
        answer(r, "terminal_approve", 1, NULL, NULL, data);
        over(r, NULL, NULL);
        return;
    }
    over(r, e->error, strcmp(e->error, "not_found") == 0
                      ? "that terminal no longer waits with these digits (it logged out, its login expired, or it showed new ones)"
                      : strcmp(e->error, "terminal_limit") == 0 ? "the account has 32 approved terminals: let one go first"
                      : strcmp(e->error, "not_primary") == 0 ? "this terminal is not the account's primary" : e->message);
}

static void p_msg(npf_apr *r, int seq, const uint8_t *m, size_t len, const char *from)
{
    npf_t *n = r->n;
    uint8_t out[NPF_APPROVE_MSG_MAX], sk[64], pub[32];
    size_t ol;
    npf_approve_grant g;
    npf_acct_cred c;
    npf_out w = {0}, err = {0};
    int rc;
    if (strcmp(from, r->peer) != 0)
        return;
    if (seq == 2 && r->st == R_SENT1) {
        if (npf_approve_p_open2(&r->ch, m, len) < 0) {
            failed(r, "wrong_digits", "the digits do not match the ones the terminal shows (nothing was signed): "
                                      "ask it to show new digits");
            return;
        }
        /* T knows the digits: its key is the one listed, the record the one shown */
        if (npf_acct_sk(n, sk, pub) < 0) {
            over(r, "not_primary", "this terminal no longer holds the account key");
            return;
        }
        if (r->transfer) {                  /* the succ to T's stand-by key (message 2's) */
            c = (npf_acct_cred){n->acct->account, n->acct->gen, n->acct->kgen + 1, {0}};
            memcpy(c.key, r->ch.standby, 32);
            npf_acct_cred_sign(r->tcert, NPF_SUCC, &c, sk);
        } else {
            c = (npf_acct_cred){n->acct->account, n->acct->gen, n->acct->kgen, {0}};
            memcpy(c.key, r->peer_dh, 32);
            npf_acct_cred_sign(r->tcert, NPF_TCERT, &c, sk);
        }
        npf_wipe(sk, sizeof sk);
        g = (npf_approve_grant){r->transfer ? NPF_APPROVE_SUCC : NPF_APPROVE_TCERT, n->acct->gen, n->acct->kgen, {0}, {0}};
        memcpy(g.apk, pub, 32);
        memcpy(g.cred, r->tcert, NPF_ACCT_CRED_LEN);
        if (npf_approve_p_seal3(&r->ch, &g, out, &ol) < 0) {
            over(r, "internal_error", NULL);
            return;
        }
        r->st = R_SENT3;
        arm(r, STEP_MS, step_timeout);
        emit(n, NPF_APPROVE_P, "signed", NULL);
        send_msg(r, out, ol);
        return;
    }
    if (seq != 4 || r->st != R_SENT3 || npf_approve_p_open4(&r->ch, m, len) < 0)
        return;
    npf_acct_fail(n, ACCT_P, 0);
    npf_timer_stop(n->loop, &r->t);
    if (r->transfer) {                      /* T commits the succession itself (primary_set) */
        char data[96];
        snprintf(data, sizeof data, "{\"id\":\"%s\",\"transfer\":true}", r->peer);
        npf_log("the primary role offered to terminal %s: it takes it over now", r->peer);
        answer(r, "terminal_approve", 1, NULL, NULL, data);
        over(r, NULL, NULL);
        return;
    }
    npf_out_jobj(&w);
    npf_out_kstr(&w, "id", r->peer);
    npf_out_kb64(&w, "req", r->req, 16);
    npf_out_kb64(&w, "tcert", r->tcert, NPF_ACCT_CRED_LEN);
    npf_out_jend(&w);
    rc = w.failed ? NPF_ENOMEM : npf_acct_op(n, "terminal_approve", w.p, ACCT_OP_KEEP, p_submitted, r, &err);
    npf_out_free(&w);
    if (rc != NPF_OK) {
        over(r, "not_sent", err.p ? err.p : "the approval could not be sent");
        npf_out_free(&err);
        return;
    }
    npf_out_free(&err);
    r->st = R_SUBMITTED;
}

static void p_start(npf_apr *r);

/* P: the right to hand the role to terminal id is the platform's still (primary_offer before, 10 minutes) */
/* P: the platform's right for terminal id to take the primary role over
 * (primary_offer) still holds: made by this primary for id, within its 10
 * minutes, under the account key in effect (any primary_set or trust reset
 * since voids it, and changes the key). A retry after wrong digits needs
 * only the digits then (design 0.10, scenario 4); a password given still
 * asks again (finding 7 of the sixth review) */
static int offered(npf_t *n, const char *id)
{
    const npf_acct *a = n->acct;
    return a->offer_to[0] && strcmp(a->offer_to, id) == 0 && now_unix(n) < a->offer_until && a->offer_gen == a->gen
           && a->offer_kgen == a->kgen && a->offer_ever == n->node.sess.escrow_ver && npf_acct_primary(n);
}

static void p_offered(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_apr *r = arg;
    if (!e) {
        over(r, "pending", "the platform's answer to primary_offer did not come: try again in a moment");
        return;
    }
    if (!r->auth && !ok && npf_acct_err(e, "expired", "right")) {
        /* the check: the platform voided the right (a new recovery code, a
         * recovery_get, a login of either side since): the account proved
         * again (finding 6 of the seventh review) */
        npf_acct_offer_void(n);
        over(r, "need_password", "the right to hand the primary role over is void: the account's password (or "
                                 "its confirmation) is needed again");
        return;
    }
    if (!ok) {
        over(r, e->error, strcmp(e->error, "not_found") == 0
                          ? "that terminal no longer waits with these digits (it logged out, its login expired, or it showed new ones)"
                          : strcmp(e->error, "auth_failed") == 0 || strcmp(e->error, "forbidden") == 0
                          ? "the account's password (or the code) is not right"
                          : strcmp(e->error, "not_primary") == 0 ? "this terminal is not the account's primary" : e->message);
        return;
    }
    if (r->auth) {                          /* (a check holds the right as it was: its 10 minutes not renewed) */
        snprintf(n->acct->offer_to, sizeof n->acct->offer_to, "%s", r->peer);
        n->acct->offer_until = now_unix(n) + 600;
        n->acct->offer_gen = n->acct->gen;
        n->acct->offer_kgen = n->acct->kgen;
        n->acct->offer_ever = n->node.sess.escrow_ver;
        npf_log("primary_offer: the platform lets terminal %s take the primary role over (10 minutes)", r->peer);
    }
    p_start(r);
}

/* P: primary_offer{to, req, password or code} (not kept: the password);
 * without them, the right held here checked: the platform's still, or
 * void (expired / right) */
static void p_offer(npf_apr *r)
{
    npf_out w = {.secret = 1}, err = {0};
    char *full = NULL;
    int rc;
    if (!r->auth && !offered(r->n, r->peer)) {
        over(r, "need_password", "the account's password is needed to hand the primary role over");
        return;
    }
    npf_out_jobj(&w);
    npf_out_kstr(&w, "to", r->peer);
    npf_out_kb64(&w, "req", r->req, 16);
    npf_out_jend(&w);
    rc = w.failed || !(full = r->auth ? npf_acct_with(w.p, r->auth) : strdup(w.p))
             ? NPF_ENOMEM
             : npf_acct_op(r->n, "primary_offer", full, ACCT_OP_ONCE, p_offered, r, &err);
    npf_out_free(&w);
    if (full)
        npf_wipe_free(full, strlen(full));
    if (rc != NPF_OK)
        over(r, "not_sent", err.p ? err.p : "primary_offer could not be sent");
    else
        r->st = R_OFFERING;
    npf_out_free(&err);
}

/* P: T's dh_pub and req known (read now, or the answer kept): the same
 * checks either way */
static void p_have(npf_apr *r)
{
    npf_t *n = r->n;
    if (npf_fp(r->peer_dh) != strtoull(r->peer, NULL, 10)) {
        over(r, "not_found", "no such terminal of the account (npf terminal ls)");
        return;
    }
    if (npf_acct_req_used(n, r->req)) {    /* (taken by p_start: a right refused first leaves them) */
        over(r, "used", "these digits were tried once already: ask the terminal to show new ones");
        return;
    }
    if (r->transfer) {
        p_offer(r);                         /* the right first (primary_offer), then the channel: asked again */
        return;                             /* whenever a password comes, else the one held checked (the */
    }                                       /* platform voids it: a new code, a recovery_get, a login since) */
    p_start(r);
}

static void p_listed(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_apr *r = arg;
    char id[24];
    int arr, i, it = -1;
    (void)node;
    if (!e || !ok) {
        over(r, e ? e->error : "offline", e ? e->message : "the connection to the platform was lost");
        return;
    }
    arr = npf_json_get(e->j, e->data, "terminals");
    for (i = 0; arr >= 0 && i < e->j->tok[arr].size; i++) {
        int t = npf_json_item(e->j, arr, i);
        if (npf_json_get_str(e->j, t, "id", id, sizeof id) > 0 && strcmp(id, r->peer) == 0)
            it = t;
    }
    if (it < 0 || npf_json_get_b64(e->j, it, "dh_pub", r->peer_dh, 32) != 32) {
        over(r, "not_found", "no such terminal of the account (npf terminal ls)");
        return;
    }
    if (npf_json_get_b64(e->j, it, "req", r->req, 16) != 16) {
        over(r, "not_waiting", "that terminal shows no digits now: show them there first (npf terminal code)");
        return;
    }
    p_have(r);
}

/* P: the answer kept named T waiting: on the next turn (the caller hears
 * nothing inside its own call) */
static void p_cached(npf_loop *loop, void *arg)
{
    npf_apr *r = arg;
    (void)loop;
    r->t = NULL;
    arm(r, STEP_MS, step_timeout);
    p_have(r);
}

/* T's dh_pub and req from the answer kept, still good (its digits a few
 * seconds from their end: read again): 0, -1 none */
static int p_kept(npf_apr *r)
{
    npf_acct *a = r->n->acct;
    uint64_t id = strtoull(r->peer, NULL, 10);
    int i;
    for (i = 0; a->tl_has && i < a->ntl; i++)
        if (a->tl[i].id == id && a->tl[i].expires > now_unix(r->n) + 5) {
            memcpy(r->peer_dh, a->tl[i].dh, 32);
            memcpy(r->req, a->tl[i].req, 16);
            return 0;
        }
    return -1;
}

uint64_t npf_term_list_mark(npf_t *n)
{
    return n->acct ? n->acct->tl_gen : 0;
}

void npf_term_list_seen(npf_t *n, uint64_t mark, const npf_json *j, int d)
{
    npf_acct *a = n->acct;
    int arr, i, k = 0;
    if (!a || mark != a->tl_gen || d < 0)
        return;                             /* (something came since it went: not kept) */
    arr = npf_json_get(j, d, "terminals");
    for (i = 0; arr >= 0 && i < j->tok[arr].size && k < (int)(sizeof a->tl / sizeof a->tl[0]); i++) {
        int t = npf_json_item(j, arr, i);
        char id[24];
        if (npf_json_get_str(j, t, "id", id, sizeof id) <= 0 || npf_json_get_b64(j, t, "dh_pub", a->tl[k].dh, 32) != 32
            || npf_json_get_b64(j, t, "req", a->tl[k].req, 16) != 16
            || npf_json_get_int(j, t, "expires", 1, INT64_MAX, &a->tl[k].expires) < 0)
            continue;
        a->tl[k++].id = strtoull(id, NULL, 10);
    }
    a->ntl = k;
    a->tl_has = 1;
}

void npf_term_list_void(npf_t *n)
{
    if (!n->acct)
        return;
    n->acct->tl_gen++;
    n->acct->tl_has = 0;
}

/* P: message 1. The record is used up here, once the transfer's right
 * holds: a right the platform voided (need_password) or a wrong password
 * leaves the digits for the retry with it, as nothing was sent to T
 * (third-party review, 2) */
static void p_start(npf_apr *r)
{
    npf_t *n = r->n;
    uint8_t out[NPF_APPROVE_MSG_MAX];
    size_t ol;
    if (npf_acct_req_take(n, r->req) < 0) {
        over(r, "used", "these digits were tried once already: ask the terminal to show new ones");
        return;
    }
    if (npf_approve_p_start(&r->ch, r->digits, n->node.account_id, n->node.id.dh_pub, r->peer_dh, r->req, NULL, out,
                            &ol) < 0) {
        over(r, "internal_error", NULL);
        return;
    }
    npf_wipe(r->digits, sizeof r->digits);
    r->st = R_SENT1;
    arm(r, STEP_MS, step_timeout);
    emit(n, NPF_APPROVE_P, "asked", NULL);
    if (send_msg(r, out, ol) < 0)
        over(r, "offline", "not connected to the platform");
}

int npf_term_approve(npf_t *n, const char *terminal, const char *digits, int transfer, const char *auth,
                     npf_reply_cb cb, void *user, npf_out *err)
{
    npf_apr *r;
    int rc;
    if (!terminal || !*terminal || strlen(terminal) >= sizeof r->peer || !strtoull(terminal, NULL, 10)
        || !digits || !npf_approve_digits_ok(digits)) {
        npf_out_printf(err, "a terminal's id (npf terminal ls) and the six digits it shows are needed\n");
        return NPF_EINVAL;
    }
    if ((rc = can_run(n, ACCT_P, err)) != NPF_OK)
        return rc;
    if (!npf_acct_primary(n)) {
        npf_out_printf(err, "not_primary: only the account's primary approves a terminal\n");
        return NPF_EFORBIDDEN;
    }
    if (n->apr) {
        npf_out_printf(err, "busy: an approval is on its way\n");
        return NPF_EBUSY;
    }
    if (!(r = calloc(1, sizeof *r)))
        return NPF_ENOMEM;
    r->n = n;
    r->account = n->node.account_id;
    r->role = NPF_APPROVE_P;
    r->st = R_LISTING;
    r->cb = cb;
    r->user = user;
    snprintf(r->peer, sizeof r->peer, "%s", terminal);
    snprintf(r->digits, sizeof r->digits, "%s", digits);
    r->transfer = transfer;
    if (transfer && auth && *auth) {        /* {"password": ...} or {"transaction_id", "code"}: its members */
        const char *b = strchr(auth, '{'), *e = strrchr(auth, '}');
        if (b && e && e > b + 1) {
            if (!(r->auth = malloc((size_t)(e - b)))) {     /* (no strndup on Windows) */
                apr_free(r);
                return NPF_ENOMEM;
            }
            memcpy(r->auth, b + 1, (size_t)(e - b - 1));
            r->auth[e - b - 1] = 0;
        }
    }
    if (transfer && !r->auth && !offered(n, terminal)) {
        apr_free(r);
        npf_out_printf(err, "need_password: the account's password is needed to hand the primary role over\n");
        return NPF_EINVAL;
    }
    if (p_kept(r) == 0) {                   /* (no terminal_list: the answer kept holds) */
        n->apr = r;
        arm(r, 0, p_cached);
        return NPF_OK;
    }
    if (npf_acct_send(n, "terminal_list", "{}", p_listed, r) < 0) {
        apr_free(r);
        npf_out_printf(err, "cannot send the request\n");
        return NPF_ESTATE;
    }
    n->apr = r;
    arm(r, STEP_MS, step_timeout);
    return NPF_OK;
}

/* ---- the platform's event ---- */

void npf_term_msg(npf_t *n, const npf_json *j, int d)
{
    npf_apr *r = n->apr;
    char from[24];
    uint8_t dh[32], m[NPF_APPROVE_MSG_MAX];
    int len, seq;
    if (!r || npf_json_get_str(j, d, "from", from, sizeof from) <= 0
        || npf_json_get_b64(j, d, "from_dh", dh, sizeof dh) != 32 || npf_fp(dh) != strtoull(from, NULL, 10)
        || (len = npf_json_get_b64(j, d, "data", m, sizeof m)) <= 0 || !(seq = npf_approve_seq(m, (size_t)len)))
        return;
    if (r->role == NPF_APPROVE_T)
        t_msg(r, seq, m, (size_t)len, from, dh);
    else
        p_msg(r, seq, m, (size_t)len, from);
}

/* the session changed: of another account (or none), the run is void; T's
 * run is done only by its own end: its message 3 enabled (the platform
 * showed that tcert by this record), never by the session saying this
 * terminal is approved (an approved one shows digits for the primary role,
 * or to be confirmed again: finding 6 of the fourth review) */
void npf_term_session(npf_t *n)
{
    npf_apr *r = n->apr;
    if (r && n->node.account_id != r->account)
        over(r, "logged_out", "the account session ended");
    else if (r && r->role == NPF_APPROVE_T && r->st == R_CONFIRMED && npf_acct_wait_took(n, r->req))
        over(r, NULL, NULL);
}

void npf_term_status(npf_t *n, npf_out *o)
{
    npf_apr *r = n->apr;
    char id[24];
    if (!r && n->apr_end_account && n->apr_end_account == n->node.account_id && n->node.approved != 1) {
        npf_out_jkey(o, "approval");        /* this terminal's last run failed: show new digits */
        npf_out_jobj(o);
        npf_out_kstr(o, "role", "new");
        npf_out_kstr(o, "state", "failed");
        npf_out_kstr(o, "error", n->apr_end_err);
        npf_out_jend(o);
    }
    if (n->acct && n->acct->offer_to[0] && offered(n, n->acct->offer_to)) {
        npf_out_jkey(o, "transfer_offer");  /* P: the right of primary_offer held (a retry: the digits only) */
        npf_out_jobj(o);
        npf_out_kstr(o, "to", n->acct->offer_to);
        npf_out_kint(o, "expires", n->acct->offer_until);
        npf_out_jend(o);
    }
    if (!r)
        return;
    npf_out_jkey(o, "approval");
    npf_out_jobj(o);
    npf_out_kstr(o, "role", r->role == NPF_APPROVE_T ? "new" : "primary");
    npf_out_kstr(o, "state", st_names[r->st]);
    if (r->role == NPF_APPROVE_T && r->st == R_SHOWING) {
        snprintf(id, sizeof id, "%llu", (unsigned long long)self_id(n));
        npf_out_ksecret(o, "digits", r->digits);
        npf_out_kstr(o, "id", id);
        npf_out_kint(o, "expires", r->expires);
    }
    npf_out_jend(o);
}

void npf_term_free(npf_t *n)
{
    npf_apr *r = n->apr;
    n->apr = NULL;
    if (!r)
        return;
    if (n->loop)
        npf_timer_cancel(n->loop, r->t);
    apr_free(r);
}
